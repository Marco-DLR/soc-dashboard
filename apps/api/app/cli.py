import argparse
from datetime import datetime
import getpass
import json
import uuid
from alembic.runtime.migration import MigrationContext
from app.db import engine, SessionLocal
from app.models import Server, Agent
from app.auth import generate_token, hash_token
from app.human_auth import _lock_admin_changes, bootstrap_admin, create_user, digest
from app.models import AuthAuditEvent, User
from app.config import settings

def main():
    if settings.sentinel_migration_mode:
        raise SystemExit("The Sentinel application CLI is unavailable in migrator mode")
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create-agent")
    create.add_argument("--server-name", required=True)
    create.add_argument("--environment", default="production")
    create.add_argument("--hostname", required=True)
    sub.add_parser("db-version", help="Print the Alembic revision currently recorded by the database")
    sub.add_parser("bootstrap-admin", help="Create the first human administrator; password is prompted securely")
    create_user_cmd = sub.add_parser("create-user", help="Provision a human user; password is prompted securely")
    create_user_cmd.add_argument("--username", required=True)
    create_user_cmd.add_argument("--role", choices=("viewer", "responder", "admin"), required=True)
    activate = sub.add_parser("set-user-active", help="Enable or disable a human user")
    activate.add_argument("--username", required=True)
    activate.add_argument("--active", choices=("true", "false"), required=True)
    set_role = sub.add_parser("set-user-role", help="Change a human user's role")
    set_role.add_argument("--username", required=True)
    set_role.add_argument("--role", choices=("viewer", "responder", "admin"), required=True)
    sync = sub.add_parser("wazuh-sync", help="Manually inspect or run bounded Wazuh Indexer synchronization")
    sync_sub = sync.add_subparsers(dest="sync_command", required=True)
    sync_run = sync_sub.add_parser("run", help="Run one bounded incremental Wazuh synchronization")
    sync_run.add_argument("--from", dest="date_from", help="Optional ISO-8601 start (must include timezone)")
    sync_run.add_argument("--to", dest="date_to", help="Optional ISO-8601 end (must include timezone)")
    sync_sub.add_parser("status", help="Show the durable checkpoint and last run counters")
    args = parser.parse_args()
    if args.command == "db-version":
        try:
            with engine.connect() as connection:
                revision = MigrationContext.configure(connection).get_current_revision()
        except Exception:
            raise SystemExit("Could not read database migration version; check database availability") from None
        print(revision if revision is not None else "unbaselined (no alembic_version revision)")
        return

    if args.command in {"bootstrap-admin", "create-user"}:
        password = getpass.getpass("New user password (12-128 characters): ")
        confirmation = getpass.getpass("Confirm password: ")
        if password != confirmation:
            raise SystemExit("Passwords did not match")
        try:
            with SessionLocal() as db:
                user = (bootstrap_admin(db, input("Administrator username: "), password)
                        if args.command == "bootstrap-admin"
                        else create_user(db, args.username, password, args.role))
                if args.command == "create-user":
                    db.add(AuthAuditEvent(
                        user_id=None, action="user_provisioned", outcome="success",
                        username_hash=digest(user.username), source_hash=None,
                        resource_type="user", resource_id=str(user.id),
                    ))
                    db.commit()
                print(f"USER_ID={user.id}")
                print(f"USERNAME={user.username}")
                print(f"ROLE={user.role}")
        except Exception as exc:
            raise SystemExit(f"User provisioning failed ({type(exc).__name__}); details omitted") from None
        return

    if args.command in {"set-user-active", "set-user-role"}:
        with SessionLocal() as db:
            user = db.query(User).filter_by(username=args.username.strip().casefold()).first()
            if user is None:
                raise SystemExit("User not found")
            _lock_admin_changes(db)
            db.refresh(user)
            if user.role == "admin" and user.is_active and (
                (args.command == "set-user-active" and args.active == "false")
                or (args.command == "set-user-role" and args.role != "admin")
            ) and db.query(User).filter_by(role="admin", is_active=True).count() <= 1:
                db.add(AuthAuditEvent(
                    user_id=None, action="last_admin_change_rejected", outcome="rejected",
                    username_hash=digest(user.username), source_hash=None,
                    resource_type="user", resource_id=str(user.id),
                ))
                db.commit()
                raise SystemExit("Cannot disable or demote the last active administrator")
            if args.command == "set-user-active":
                user.is_active = args.active == "true"
                if not user.is_active:
                    from app.models import UserSession
                    from sqlalchemy import update
                    from app.models import utcnow
                    db.execute(update(UserSession).where(
                        UserSession.user_id == user.id, UserSession.revoked_at.is_(None),
                    ).values(revoked_at=utcnow()))
                action = "user_activated" if user.is_active else "user_deactivated"
            else:
                user.role = args.role
                action = "user_role_changed"
            db.add(AuthAuditEvent(
                user_id=None, action=action, outcome="success",
                username_hash=digest(user.username), source_hash=None,
                resource_type="user", resource_id=str(user.id),
            ))
            db.commit()
            print(f"USER_ID={user.id}")
            print(f"ROLE={user.role}")
            print(f"ACTIVE={str(user.is_active).lower()}")
        return

    if args.command == "wazuh-sync":
        from app.clickhouse import insert_wazuh_alerts
        from app.integrations.wazuh.indexer.service import build_wazuh_indexer_service
        from app.integrations.wazuh.sync.service import WazuhSyncService

        parse_date = lambda value: datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None
        with SessionLocal() as db:
            if args.sync_command == "status":
                print(WazuhSyncService(
                    db, None, insert_wazuh_alerts,
                    initial_history_days=settings.wazuh_sync_initial_history_days,
                    overlap_seconds=settings.wazuh_sync_overlap_seconds,
                    page_size=settings.wazuh_sync_page_size,
                    max_retries=settings.wazuh_sync_max_retries,
                ).status().model_dump_json())
                return
            client = None
            try:
                indexer = build_wazuh_indexer_service(settings)
                client = indexer.client
                result = WazuhSyncService(
                    db, indexer, insert_wazuh_alerts,
                    initial_history_days=settings.wazuh_sync_initial_history_days,
                    overlap_seconds=settings.wazuh_sync_overlap_seconds,
                    page_size=settings.wazuh_sync_page_size,
                    max_retries=settings.wazuh_sync_max_retries,
                ).run(date_from=parse_date(args.date_from), date_to=parse_date(args.date_to))
                print(result.model_dump_json())
            except Exception as exc:
                raise SystemExit(f"Wazuh synchronization failed ({type(exc).__name__}); details omitted") from None
            finally:
                if client is not None:
                    client.close()
        return

    token = generate_token()
    agent_id = str(uuid.uuid4())
    with SessionLocal() as db:
        server = db.query(Server).filter_by(name=args.server_name).first()
        if server is None:
            server = Server(name=args.server_name, hostname=args.hostname, environment=args.environment)
            db.add(server)
            db.flush()
        db.add(Agent(public_id=agent_id, server_id=server.id, token_hash=hash_token(token)))
        db.commit()
    print(f"AGENT_ID={agent_id}")
    print(f"AGENT_TOKEN={token}")
    print("Guarda el token ahora; no se almacena en claro.")

if __name__ == "__main__":
    main()
