from datetime import timedelta
from pathlib import Path
import secrets
import sys
import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

ROOT = Path(__file__).resolve().parents[1]
API_ROOT = ROOT / "apps" / "api"
sys.path.insert(0, str(API_ROOT))

from app.auth import generate_token, hash_token  # noqa: E402
from app.config import settings  # noqa: E402
from app.db import Base, get_db  # noqa: E402
from app.event_queries.routes import get_event_query_service  # noqa: E402
from app.event_queries.schemas import (  # noqa: E402
    EventPage, EventSummary, ServerActivityResponse, TimelineResponse, TopNetworkResponse,
)
from app.human_auth import (  # noqa: E402
    SESSION_COOKIE, bootstrap_admin, create_user, digest, hash_password,
)
from app.main import app  # noqa: E402
from app.models import AuthAuditEvent, LoginAttempt, User, UserSession, utcnow  # noqa: E402


class FakeEventQueryService:
    def search(self, query):
        return EventPage(items=[], page_size=query.page_size)

    def summary(self, query):
        return EventSummary(total=0, by_severity=[], by_category=[], by_server=[], by_agent=[])

    def timeline(self, query):
        return TimelineResponse(bucket="hour", points=[])

    def top_rules(self, query):
        return []

    def top_network(self, query):
        return TopNetworkResponse(source_ips=[], destination_ips=[], protocols=[], source_ports=[], destination_ports=[])

    def by_server(self, query, *, limit=100):
        return ServerActivityResponse(items=[])

    def get_event(self, event_id, query):
        return None


class HumanAuthAndRBACTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, autoflush=False, autocommit=False)

        def override_get_db():
            db = self.Session()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = override_get_db
        app.dependency_overrides[get_event_query_service] = lambda: FakeEventQueryService()
        self.client = TestClient(app, base_url="https://testserver")
        with self.Session() as db:
            for username, role in (("admin@example.test", "admin"),
                                   ("viewer@example.test", "viewer"),
                                   ("responder@example.test", "responder")):
                db.add(create_user(db, username, "CorrectHorseBattery42", role))
            db.commit()

    def tearDown(self):
        self.client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def login(self, username="viewer@example.test", password="CorrectHorseBattery42", client=None):
        client = client or self.client
        return client.post("/api/v1/auth/login", json={"username": username, "password": password},
                           headers={"Origin": "https://testserver"})

    def test_login_argon2_session_cookie_me_and_logout_revocation_audit(self):
        response = self.login()
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("token", response.json())
        self.assertEqual(response.json()["user"]["role"], "viewer")
        self.assertIn("created_at", response.json()["user"])
        self.assertIsNotNone(response.json()["user"]["last_login_at"])
        cookie_header = response.headers["set-cookie"].lower()
        for value in ("httponly", "secure", "samesite=strict", "path=/api/v1"):
            self.assertIn(value, cookie_header)
        raw_token = self.client.cookies.get(SESSION_COOKIE)
        self.assertTrue(raw_token)
        with self.Session() as db:
            user = db.query(User).filter_by(username="viewer@example.test").one()
            session = db.query(UserSession).filter_by(user_id=user.id).one()
            self.assertTrue(user.password_hash.startswith("$argon2id$"))
            self.assertNotEqual(user.password_hash, "CorrectHorseBattery42")
            self.assertEqual(session.token_hash, digest(raw_token))
            self.assertNotIn(raw_token, session.token_hash)
        self.assertEqual(self.client.get("/api/v1/auth/me").status_code, 200)
        logout = self.client.post("/api/v1/auth/logout", headers={"Origin": "https://testserver"})
        self.assertEqual(logout.status_code, 204)
        self.assertEqual(self.client.get("/api/v1/auth/me").status_code, 401)
        with self.Session() as db:
            self.assertEqual(db.query(UserSession).filter(UserSession.revoked_at.is_not(None)).count(), 1)
            actions = {row.action for row in db.query(AuthAuditEvent).all()}
            self.assertTrue({"login", "logout"}.issubset(actions))

    def test_invalid_credentials_and_rate_limit_are_audited_without_raw_identifier(self):
        known_user_failure = self.login(username="viewer@example.test", password="incorrect-password")
        self.assertEqual(known_user_failure.status_code, 401)
        for _ in range(settings.auth_login_max_attempts - 1):
            response = self.login(username="Unknown@example.test", password="incorrect-password")
            self.assertEqual(response.status_code, 401)
            self.assertEqual(response.json()["detail"], "Invalid username or password")
        throttled = self.login(username="Unknown@example.test", password="incorrect-password")
        self.assertEqual(throttled.status_code, 429)
        with self.Session() as db:
            self.assertEqual(db.query(LoginAttempt).filter_by(succeeded=False).count(), settings.auth_login_max_attempts)
            audit = db.query(AuthAuditEvent).all()
            self.assertTrue(any(item.action == "login_rate_limited" for item in audit))
            self.assertTrue(all(item.username_hash != "unknown@example.test" for item in audit))
            self.assertTrue(all("incorrect-password" not in item.username_hash for item in audit))

    def test_sessions_expire_and_disabled_users_cannot_authenticate(self):
        with self.Session() as db:
            user = db.query(User).filter_by(username="viewer@example.test").one()
            expired_token = secrets.token_urlsafe(32)
            expired = UserSession(
                id="expired-session", user_id=user.id, token_hash=digest(expired_token),
                created_at=utcnow() - timedelta(days=1), expires_at=utcnow() - timedelta(seconds=1),
                last_seen_at=utcnow() - timedelta(days=1),
            )
            db.add(expired)
            db.commit()
        expired_client = TestClient(app, base_url="https://testserver")
        self.assertEqual(expired_client.get("/api/v1/auth/me", headers={
            "Cookie": f"{SESSION_COOKIE}={expired_token}",
        }).status_code, 401)
        expired_client.close()
        with self.Session() as db:
            user = db.query(User).filter_by(username="responder@example.test").one()
            user.is_active = False
            db.commit()
        self.assertEqual(self.login(username="responder@example.test").status_code, 401)
        with self.Session() as db:
            self.assertIsNotNone(db.get(UserSession, "expired-session").revoked_at)
            self.assertTrue(db.query(AuthAuditEvent).filter_by(action="session_expired").count())

    def test_user_can_list_and_revoke_individual_sessions(self):
        first = TestClient(app, base_url="https://testserver")
        second = TestClient(app, base_url="https://testserver")
        self.assertEqual(self.login(client=first).status_code, 200)
        self.assertEqual(self.login(client=second).status_code, 200)
        sessions = first.get("/api/v1/auth/sessions")
        self.assertEqual(sessions.status_code, 200)
        self.assertEqual(sessions.headers["cache-control"], "no-store")
        target = next(row for row in sessions.json()
                      if row["id"] != db_session_id(first.cookies.get(SESSION_COOKIE), self.Session))
        revoked = first.delete(f"/api/v1/auth/sessions/{target['id']}",
                                headers={"Origin": "https://testserver"})
        self.assertEqual(revoked.status_code, 204)
        self.assertEqual(second.get("/api/v1/auth/me").status_code, 401)
        with self.Session() as db:
            self.assertTrue(db.query(AuthAuditEvent).filter_by(action="session_revoked").count())
        first.close()
        second.close()

    def test_bootstrap_is_one_time_and_no_default_credentials_exist(self):
        bootstrap_db = self.Session()
        try:
            with self.assertRaisesRegex(ValueError, "already exists"):
                bootstrap_admin(bootstrap_db, "another-admin", "ThisIsAStrongPassword42")
        finally:
            bootstrap_db.close()
        with self.Session() as db:
            self.assertFalse(db.query(User).filter_by(username="admin").count())
            self.assertEqual(db.query(User).count(), 3)

    def test_bootstrap_audits_created_user_resource_without_actor_or_secret(self):
        isolated = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(isolated)
        IsolatedSession = sessionmaker(bind=isolated, autoflush=False, autocommit=False)
        try:
            with IsolatedSession() as db:
                user = bootstrap_admin(db, "first-admin", "StrongBootstrapPassword42")
                audit = db.query(AuthAuditEvent).filter_by(action="admin_bootstrap").one()
                self.assertEqual(audit.resource_type, "user")
                self.assertEqual(audit.resource_id, str(user.id))
                self.assertIsNone(audit.source_hash)
                self.assertNotIn("StrongBootstrapPassword42", str(audit.__dict__))
        finally:
            Base.metadata.drop_all(isolated)
            isolated.dispose()

    def test_admin_can_provision_and_change_roles_but_cannot_remove_last_admin(self):
        admin_client = TestClient(app, base_url="https://testserver")
        viewer_client = TestClient(app, base_url="https://testserver")
        self.assertEqual(self.login("admin@example.test", client=admin_client).status_code, 200)
        self.assertEqual(self.login("viewer@example.test", client=viewer_client).status_code, 200)
        self.assertEqual(viewer_client.get("/api/v1/auth/users").status_code, 403)
        create_response = admin_client.post("/api/v1/auth/users", headers={"Origin": "https://testserver"}, json={
            "username": "new@example.test", "password": "ASeparateStrongPassword58", "role": "responder",
        })
        self.assertEqual(create_response.status_code, 201)
        self.assertNotIn("password", create_response.json())
        new_user_client = TestClient(app, base_url="https://testserver")
        self.assertEqual(self.login("new@example.test", "ASeparateStrongPassword58", client=new_user_client).status_code, 200)
        update_response = admin_client.patch(
            f"/api/v1/auth/users/{create_response.json()['id']}",
            headers={"Origin": "https://testserver"}, json={"role": "viewer", "is_active": False},
        )
        self.assertEqual(update_response.status_code, 200)
        self.assertFalse(update_response.json()["is_active"])
        self.assertEqual(new_user_client.get("/api/v1/auth/me").status_code, 401)
        new_user_client.close()
        admins = admin_client.get("/api/v1/auth/users").json()
        admin_id = next(item["id"] for item in admins if item["role"] == "admin")
        last_admin = admin_client.patch(f"/api/v1/auth/users/{admin_id}",
                                        headers={"Origin": "https://testserver"}, json={"is_active": False})
        self.assertEqual(last_admin.status_code, 409)
        admin_client.close()
        viewer_client.close()

    def test_all_roles_can_read_events_but_agent_credentials_and_anonymous_access_cannot(self):
        params = {"date_from": "2026-12-02T00:00:00Z", "date_to": "2026-12-02T12:00:00Z"}
        protected_paths = (
            "/api/v1/events", "/api/v1/events/summary", "/api/v1/events/timeline",
            "/api/v1/events/top-rules", "/api/v1/events/top-ips",
            "/api/v1/events/by-server", "/api/v1/events/nonexistent-event",
        )
        for path in protected_paths:
            self.assertEqual(self.client.get(path, params=params).status_code, 401, path)
        self.assertEqual(self.client.get("/api/v1/events", params=params, headers={
            "X-Agent-ID": "agent", "X-Agent-Token": generate_token(),
        }).status_code, 401)
        for role, username in (("viewer", "viewer@example.test"),
                               ("responder", "responder@example.test"),
                               ("admin", "admin@example.test")):
            client = TestClient(app, base_url="https://testserver")
            self.assertEqual(self.login(username, client=client).status_code, 200)
            response = client.get("/api/v1/events", params=params)
            self.assertEqual(response.status_code, 200, role)
            self.assertEqual(response.headers["cache-control"], "no-store")
            self.assertEqual(client.get("/api/v1/events/summary", params=params).status_code, 200, role)
            client.close()
        event_paths = {path: operations for path, operations in app.openapi()["paths"].items()
                       if path.startswith("/api/v1/events")}
        self.assertTrue(event_paths)
        for path, operations in event_paths.items():
            self.assertEqual(set(operations), {"get"}, path)


def db_session_id(token, session_factory):
    with session_factory() as db:
        return db.query(UserSession).filter_by(token_hash=digest(token)).one().id


if __name__ == "__main__":
    unittest.main()
