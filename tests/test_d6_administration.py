from datetime import timedelta
from pathlib import Path
import secrets
import sys
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "apps" / "api"))

from app.auth import generate_token  # noqa: E402
from app.db import Base, get_db  # noqa: E402
from app.human_auth import SESSION_COOKIE, create_user, digest  # noqa: E402
from app.main import app  # noqa: E402
from app.models import AuthAuditEvent, User, UserSession, utcnow  # noqa: E402


class AdministrationTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, autoflush=False, autocommit=False)

        def override_db():
            db = self.Session()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = override_db
        self.client = TestClient(app, base_url="https://testserver")
        self.clients = [self.client]
        with self.Session() as db:
            for username, role in (("admin@example.test", "admin"), ("viewer@example.test", "viewer"),
                                   ("responder@example.test", "responder")):
                db.add(create_user(db, username, "StrongPassphraseForTests24", role))
            db.commit()
        self.admin = self.login("admin@example.test")
        self.viewer = self.login("viewer@example.test")
        self.responder = self.login("responder@example.test")

    def tearDown(self):
        for client in self.clients:
            client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def login(self, username):
        client = TestClient(app, base_url="https://testserver")
        self.clients.append(client)
        response = client.post("/api/v1/auth/login", json={
            "username": username, "password": "StrongPassphraseForTests24",
        }, headers={"Origin": "https://testserver"})
        self.assertEqual(response.status_code, 200)
        return client

    @staticmethod
    def origin():
        return {"Origin": "https://testserver"}

    def test_anonymous_agent_credentials_and_non_admin_roles_are_denied(self):
        paths = ("/api/v1/administration/users", "/api/v1/administration/roles",
                 "/api/v1/administration/sessions", "/api/v1/administration/audit")
        for path in paths:
            self.assertEqual(self.client.get(path).status_code, 401)
            self.assertEqual(self.client.get(path, headers={
                "X-Agent-ID": "agent", "X-Agent-Token": generate_token(),
            }).status_code, 401)
            for user_client in (self.viewer, self.responder):
                self.assertEqual(user_client.get(path).status_code, 403, path)
            self.assertEqual(self.admin.get(path).status_code, 200, path)
        write_path = "/api/v1/administration/sessions/12345678-1234-4234-8234-123456789abc/revoke"
        self.assertEqual(self.client.post(write_path, headers=self.origin()).status_code, 401)
        self.assertEqual(self.viewer.post(write_path, headers=self.origin()).status_code, 403)
        self.assertEqual(self.responder.post(write_path, headers=self.origin()).status_code, 403)

    def test_user_search_filters_pagination_detail_and_no_hashes(self):
        listing = self.admin.get("/api/v1/administration/users?limit=2&sort_by=username")
        self.assertEqual(listing.status_code, 200)
        self.assertEqual(listing.json()["total"], 3)
        self.assertEqual(len(listing.json()["items"]), 2)
        self.assertEqual(listing.headers["cache-control"], "no-store")
        filtered = self.admin.get("/api/v1/administration/users?search=viewer&role=viewer&active=true")
        self.assertEqual([row["username"] for row in filtered.json()["items"]], ["viewer@example.test"])
        self.assertIn("last_activity_at", filtered.json()["items"][0])
        detail = self.admin.get(f"/api/v1/administration/users/{filtered.json()['items'][0]['id']}")
        self.assertEqual(detail.status_code, 200)
        for forbidden in ("password", "password_hash", "token_hash", "email"):
            self.assertNotIn(forbidden, str(detail.json()).lower())
        self.assertEqual(self.admin.get("/api/v1/administration/users?limit=201").status_code, 422)
        self.assertEqual(len(self.admin.get("/api/v1/auth/users?limit=1").json()), 1)
        self.assertEqual(self.admin.get("/api/v1/auth/users?limit=201").status_code, 422)

    def test_create_duplicate_rename_role_deactivate_and_argon2(self):
        created = self.admin.post("/api/v1/auth/users", headers=self.origin(), json={
            "username": "new-user", "password": "InitialStrongPassword928", "role": "viewer",
        })
        self.assertEqual(created.status_code, 201)
        self.assertNotIn("password_hash", created.text)
        with self.Session() as db:
            user = db.query(User).filter_by(username="new-user").one()
            user_id = user.id
            self.assertTrue(user.password_hash.startswith("$argon2id$"))
            self.assertNotEqual(user.password_hash, "InitialStrongPassword928")
        duplicate = self.admin.post("/api/v1/auth/users", headers=self.origin(), json={
            "username": "new-user", "password": "InitialStrongPassword928", "role": "viewer",
        })
        self.assertEqual(duplicate.status_code, 409)
        updated = self.admin.patch(f"/api/v1/auth/users/{user_id}", headers=self.origin(), json={
            "username": "renamed-user", "role": "responder",
        })
        self.assertEqual(updated.status_code, 200)
        self.assertEqual(updated.json()["username"], "renamed-user")
        disabled = self.admin.patch(f"/api/v1/auth/users/{user_id}", headers=self.origin(), json={"is_active": False})
        self.assertEqual(disabled.status_code, 200)
        self.assertFalse(disabled.json()["is_active"])
        with self.Session() as db:
            events = db.query(AuthAuditEvent).filter(AuthAuditEvent.resource_id == str(user_id)).all()
            self.assertTrue(any(event.action == "user_provisioned" for event in events))
            self.assertTrue(any(event.action == "user_renamed" for event in events))
            self.assertTrue(any(event.action == "user_deactivated" for event in events))

    def test_prevents_self_deactivation_and_last_admin_demotion(self):
        user_id = self.admin.get("/api/v1/auth/me").json()["id"]
        self_deactivation = self.admin.patch(f"/api/v1/auth/users/{user_id}", headers=self.origin(), json={"is_active": False})
        self.assertEqual(self_deactivation.status_code, 409)
        with self.Session() as db:
            db.add(create_user(db, "second-admin", "AnotherStrongPassword263", "admin"))
            db.commit()
        second_id = self.admin.get("/api/v1/administration/users?search=second-admin").json()["items"][0]["id"]
        self.assertEqual(self.admin.patch(f"/api/v1/auth/users/{second_id}", headers=self.origin(), json={"is_active": False}).status_code, 200)
        last_admin_demotion = self.admin.patch(f"/api/v1/auth/users/{user_id}", headers=self.origin(), json={"role": "viewer"})
        self.assertEqual(last_admin_demotion.status_code, 409)
        with self.Session() as db:
            self.assertTrue(db.query(AuthAuditEvent).filter_by(action="last_admin_change_rejected", outcome="rejected").count())

    def test_roles_show_real_permissions(self):
        items = self.admin.get("/api/v1/administration/roles").json()["items"]
        by_role = {item["role"]: set(item["permissions"]) for item in items}
        self.assertEqual(by_role["viewer"], {"events:read", "infrastructure:read", "sessions:self:read", "sessions:self:revoke"})
        self.assertEqual(by_role["responder"], by_role["viewer"])
        self.assertTrue({"users:manage", "sessions:manage", "audit:read", "roles:read"}.issubset(by_role["admin"]))
        self.assertIn("no hay acciones de respuesta", next(item["description"] for item in items if item["role"] == "responder"))

    def test_session_listing_filter_revoke_one_and_all_invalidates_backend_sessions(self):
        with self.Session() as db:
            target = db.query(User).filter_by(username="viewer@example.test").one()
            db.query(UserSession).filter_by(user_id=target.id).update({"revoked_at": utcnow()})
            ids = []
            tokens = []
            for _ in range(2):
                token = secrets.token_urlsafe(32)
                row = UserSession(id=__import__("uuid").uuid4().__str__(), user_id=target.id,
                                  token_hash=digest(token), created_at=utcnow(),
                                  expires_at=utcnow() + timedelta(hours=1), last_seen_at=utcnow())
                db.add(row)
                ids.append(row.id)
                tokens.append(token)
            db.commit()
            target_id = target.id
        listing = self.admin.get(f"/api/v1/administration/sessions?user_id={target_id}&state=active")
        self.assertEqual(listing.status_code, 200)
        self.assertEqual(listing.json()["total"], 2)
        self.assertEqual(listing.json()["items"][0]["state"], "active")
        for secret in tokens:
            self.assertNotIn(secret, listing.text)
        one = self.admin.post(f"/api/v1/administration/sessions/{ids[0]}/revoke", headers=self.origin())
        self.assertEqual(one.status_code, 200)
        self.assertEqual(self.client.get("/api/v1/auth/me", headers={"Cookie": f"{SESSION_COOKIE}={tokens[0]}"}).status_code, 401)
        all_result = self.admin.post(f"/api/v1/administration/users/{target_id}/revoke-sessions", headers=self.origin())
        self.assertEqual(all_result.json()["count"], 1)
        for token in tokens:
            probe = TestClient(app, base_url="https://testserver")
            self.clients.append(probe)
            self.assertEqual(probe.get("/api/v1/auth/me", headers={"Cookie": f"{SESSION_COOKIE}={token}"}).status_code, 401)
        with self.Session() as db:
            self.assertEqual(db.query(UserSession).filter(UserSession.user_id == target_id,
                                                          UserSession.revoked_at.is_not(None)).count(), 3)
            self.assertTrue(db.query(AuthAuditEvent).filter_by(action="admin_session_revoked").count())
            self.assertTrue(db.query(AuthAuditEvent).filter_by(action="admin_user_sessions_revoked").count())

    def test_audit_filters_pagination_and_redacts_hashes(self):
        page = self.admin.get("/api/v1/administration/audit?limit=1&sort_order=desc")
        self.assertEqual(page.status_code, 200)
        self.assertEqual(page.json()["limit"], 1)
        self.assertGreater(page.json()["total"], 0)
        self.assertNotIn("source_hash", page.text)
        self.assertNotIn("username_hash", page.text)
        admin_id = self.admin.get("/api/v1/auth/me").json()["id"]
        with self.Session() as db:
            row = AuthAuditEvent(user_id=admin_id, action="admin_test_marker", outcome="success",
                                 username_hash=digest("subject"), source_hash=digest("127.0.0.1"),
                                 resource_type="user", resource_id="777", occurred_at=utcnow())
            db.add(row)
            db.add(AuthAuditEvent(user_id=admin_id, action="login", outcome="failure",
                                  username_hash=digest("attempted-account"), source_hash=digest("127.0.0.2"),
                                  occurred_at=utcnow()))
            db.commit()
        filtered = self.admin.get(f"/api/v1/administration/audit?user_id={admin_id}&action=admin_test_marker&resource_type=user&resource_id=777&outcome=success")
        self.assertEqual(filtered.json()["total"], 1)
        self.assertEqual(filtered.json()["items"][0]["resource_id"], "777")
        self.assertEqual(filtered.json()["items"][0]["actor_username"], "admin@example.test")
        failed_login = self.admin.get("/api/v1/administration/audit?action=login&outcome=failure").json()["items"][0]
        self.assertIsNone(failed_login["actor_user_id"])
        self.assertIsNone(failed_login["actor_username"])
        self.assertEqual(self.admin.get("/api/v1/administration/audit?since=2026-12-04T00:00:00Z&until=2026-12-03T00:00:00Z").status_code, 422)

    def test_database_query_failure_returns_generic_503(self):
        with patch("app.administration.routes.list_users", side_effect=OperationalError("SELECT", {}, Exception("private db detail"))):
            response = self.admin.get("/api/v1/administration/users")
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("private db detail", response.text)

    def test_administration_openapi_has_only_declared_methods(self):
        operations = app.openapi()["paths"]
        expected = {"/api/v1/administration/users", "/api/v1/administration/users/{user_id}",
                    "/api/v1/administration/roles", "/api/v1/administration/sessions",
                    "/api/v1/administration/sessions/{session_id}/revoke",
                    "/api/v1/administration/users/{user_id}/revoke-sessions",
                    "/api/v1/administration/audit"}
        self.assertTrue(expected.issubset(operations))
        for path in expected:
            allowed = {"get", "post"} if "revoke" in path else {"get"}
            self.assertTrue(set(operations[path]).issubset(allowed), path)


if __name__ == "__main__":
    unittest.main()
