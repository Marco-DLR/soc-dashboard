import importlib.util
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock


AGENT_PATH = Path(__file__).resolve().parents[1] / "agents" / "sentinel-agent" / "agent.py"
SPEC = importlib.util.spec_from_file_location("sentinel_agent", AGENT_PATH)
agent_module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(agent_module)
Agent = agent_module.Agent


class AgentJsonlTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.log_path = self.root / "events.jsonl"
        self.db_path = self.root / "agent.sqlite"
        self.cfg = {
            "agent_id": "test-agent",
            "api_url": "https://localhost",
            "token": "t" * 48,
            "state_db": str(self.db_path),
        }
        self.agent = Agent(self.cfg)
        self.source = {"name": "test-source", "path": str(self.log_path)}

    def tearDown(self):
        self.agent.db.close()
        self.tempdir.cleanup()

    def events(self):
        rows = self.agent.db.execute("SELECT body FROM outbox ORDER BY id").fetchall()
        return [json.loads(row[0]) for row in rows]

    def write_event(self, event_type):
        return (json.dumps({"event_type": event_type, "timestamp": "2026-01-01T00:00:00Z"}) + "\n").encode()

    def test_reads_one_complete_jsonl_line(self):
        self.log_path.write_bytes(self.write_event("one"))

        self.agent.collect_jsonl(self.source)

        self.assertEqual([event["event_type"] for event in self.events()], ["one"])

    def test_reads_multiple_jsonl_lines(self):
        self.log_path.write_bytes(self.write_event("one") + self.write_event("two"))

        self.agent.collect_jsonl(self.source)

        self.assertEqual([event["event_type"] for event in self.events()], ["one", "two"])

    def test_partial_line_is_not_consumed(self):
        self.log_path.write_bytes(b'{"event_type":"partial"')

        self.agent.collect_jsonl(self.source)

        self.assertEqual(self.events(), [])
        self.assertEqual(self.agent.db.execute("SELECT offset FROM cursors").fetchone()[0], 0)

    def test_partial_line_is_read_after_completion(self):
        self.log_path.write_bytes(b'{"event_type":"partial"')
        self.agent.collect_jsonl(self.source)
        with self.log_path.open("ab") as log:
            log.write(b'}\n')

        self.agent.collect_jsonl(self.source)

        self.assertEqual([event["event_type"] for event in self.events()], ["partial"])

    def test_inode_rotation_starts_reading_new_file(self):
        self.log_path.write_bytes(self.write_event("before-rotation"))
        self.agent.collect_jsonl(self.source)
        previous_inode = self.agent.db.execute("SELECT inode FROM cursors").fetchone()[0]

        replacement = self.root / "replacement.jsonl"
        replacement.write_bytes(self.write_event("after-rotation"))
        replacement_inode = replacement.stat().st_ino
        if replacement_inode == previous_inode:
            self.skipTest("El sistema de archivos reutilizó el inode; no se puede simular rotación aquí")
        replacement.replace(self.log_path)

        self.agent.collect_jsonl(self.source)

        self.assertEqual(
            [event["event_type"] for event in self.events()],
            ["before-rotation", "after-rotation"],
        )

    def test_cursor_persists_across_agent_restart(self):
        self.log_path.write_bytes(self.write_event("first"))
        self.agent.collect_jsonl(self.source)
        cursor_before_restart = self.agent.db.execute(
            "SELECT inode, offset FROM cursors WHERE source=?", (self.source["name"],)
        ).fetchone()
        self.agent.db.close()

        restarted = Agent(self.cfg)
        with self.log_path.open("ab") as log:
            log.write(self.write_event("second"))
        restarted.collect_jsonl(self.source)

        rows = restarted.db.execute("SELECT body FROM outbox ORDER BY id").fetchall()
        event_types = [json.loads(row[0])["event_type"] for row in rows]
        cursor_after_restart = restarted.db.execute(
            "SELECT inode, offset FROM cursors WHERE source=?", (self.source["name"],)
        ).fetchone()
        self.agent.db = restarted.db

        self.assertEqual(event_types, ["first", "second"])
        self.assertEqual(cursor_after_restart[0], cursor_before_restart[0])
        self.assertGreater(cursor_after_restart[1], cursor_before_restart[1])


if __name__ == "__main__":
    unittest.main()


class AgentSecurityReliabilityTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.cfg = {
            "agent_id": "test-agent",
            "api_url": "https://localhost",
            "token": "t" * 48,
            "state_db": str(self.root / "agent.sqlite"),
        }
        self.agent = Agent(self.cfg)

    def tearDown(self):
        try:
            self.agent.db.close()
        except sqlite3.ProgrammingError:
            pass
        self.tempdir.cleanup()

    def test_rejects_remote_http(self):
        cfg = {**self.cfg, "api_url": "http://sentinel.example"}
        with self.assertRaisesRegex(ValueError, "localhost"):
            Agent(cfg)

    def test_requires_explicit_localhost_http_exception(self):
        cfg = {**self.cfg, "api_url": "http://127.0.0.1:8000"}
        with self.assertRaisesRegex(ValueError, "allow_insecure_localhost"):
            Agent(cfg)
        local = Agent({**cfg, "allow_insecure_localhost": True,
                       "state_db": str(self.root / "local-agent.sqlite")})
        self.assertTrue(local.http.verify)
        local.db.close()

    def test_accepts_https_and_keeps_certificate_verification_enabled(self):
        self.assertTrue(self.agent.http.verify)

    def test_rejects_disabled_tls_verification(self):
        with self.assertRaisesRegex(ValueError, "cannot be disabled"):
            Agent({**self.cfg, "verify_tls": False})

    def test_validates_interval_batch_paths_and_credentials(self):
        invalid_configs = [
            ({"interval_seconds": 0}, "interval_seconds"),
            ({"batch_size": 0}, "batch_size"),
            ({"batch_size": 4, "max_batch_size": 2}, "batch_size"),
            ({"max_batches_per_cycle": 0}, "max_batches_per_cycle"),
            ({"max_batches_per_cycle": True}, "max_batches_per_cycle"),
            ({"state_db": "relative.db"}, "state_db"),
            ({"state_db": str(Path(self.root))}, "file, not a directory"),
            ({"token": "short"}, "token"),
            ({"sources": [{"name": "logs", "path": "relative.log"}]}, "path"),
            ({"sources": [{"name": "logs", "path": str(self.root)}]}, "point to a file"),
            ({"api_url": "https://example.test:invalid"}, "invalid port"),
        ]
        for changes, message in invalid_configs:
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, message):
                cfg = {**self.cfg, **changes}
                if "state_db" not in changes:
                    cfg["state_db"] = str(self.root / "invalid.sqlite")
                Agent(cfg)

    def test_outbox_cap_retains_existing_events_and_refuses_new_ones(self):
        capped = Agent({**self.cfg, "max_outbox_bytes": 64 * 1024,
                        "state_db": str(self.root / "capped.sqlite")})
        capped.enqueue({"event_id": "confirmed-later", "payload": {"ok": True}})
        with self.assertRaises(agent_module.OutboxFullError):
            capped.enqueue({"event_id": "too-large", "payload": {"data": "x" * (128 * 1024)}})
        saved = capped.db.execute("SELECT event_id FROM outbox").fetchall()
        self.assertEqual(saved, [("confirmed-later",)])
        capped.db.close()

    def test_outbox_full_does_not_advance_source_cursor(self):
        capped = Agent({**self.cfg, "max_outbox_bytes": 64 * 1024,
                        "state_db": str(self.root / "cursor-capped.sqlite")})
        source_path = self.root / "large.jsonl"
        source_path.write_text(json.dumps({"event_type": "large", "payload": {"data": "x" * (128 * 1024)}}) + "\n")
        with self.assertRaises(agent_module.OutboxFullError):
            capped.collect_jsonl({"name": "large-source", "path": str(source_path)})
        self.assertIsNone(capped.db.execute("SELECT offset FROM cursors").fetchone())
        self.assertEqual(capped.db.execute("SELECT count(*) FROM outbox").fetchone()[0], 0)
        capped.db.close()

    def test_cycle_flushes_pending_events_after_outbox_fills(self):
        source_path = self.root / "cycle-large.jsonl"
        source_path.write_text(json.dumps({"event_type": "large", "payload": {"data": "x" * (128 * 1024)}}) + "\n")
        capped = Agent({**self.cfg, "max_outbox_bytes": 64 * 1024,
                        "state_db": str(self.root / "cycle-capped.sqlite"),
                        "sources": [{"name": "large-source", "path": str(source_path)}]})
        capped.enqueue({"event_id": "already-queued", "payload": {"ok": True}})
        capped.flush = Mock()
        capped.heartbeat = Mock()

        capped.cycle()

        capped.flush.assert_called_once_with()
        capped.heartbeat.assert_called_once_with()
        self.assertEqual(capped.db.execute("SELECT event_id FROM outbox").fetchall(), [("already-queued",)])
        capped.db.close()

    def test_cycle_collects_new_logs_and_flushes_multiple_bounded_batches(self):
        source_path = self.root / "pending-and-new.jsonl"
        original_time = "2026-01-01T00:00:00Z"
        source_path.write_text(json.dumps({"event_type": "new-log", "timestamp": original_time}) + "\n")
        agent = Agent({**self.cfg, "batch_size": 1, "max_batches_per_cycle": 2,
                       "state_db": str(self.root / "bounded-drain.sqlite"),
                       "sources": [{"name": "auth", "path": str(source_path), "format": "jsonl"}]})
        for number in range(4):
            agent.enqueue({"event_id": f"queued-{number}", "payload": {"n": number}})
        accepted = Mock()
        accepted.status_code = 200
        accepted.raise_for_status.return_value = None
        accepted.json.return_value = {"status": "accepted", "accepted": 1}
        agent.http.post = Mock(return_value=accepted)
        agent.heartbeat = Mock()

        try:
            agent.cycle()

            sent_ids = [call.kwargs["json"]["events"][0]["event_id"]
                        for call in agent.http.post.call_args_list]
            remaining = agent.db.execute("SELECT event_id,body FROM outbox ORDER BY id").fetchall()
            self.assertEqual(sent_ids, ["queued-0", "queued-1"])
            self.assertEqual(len(remaining), 3)
            self.assertEqual([row[0] for row in remaining[:2]], ["queued-2", "queued-3"])
            newly_collected = json.loads(remaining[2][1])
            self.assertEqual(newly_collected["event_type"], "new-log")
            self.assertEqual(newly_collected["event_time"], original_time)
            cursor = agent.db.execute("SELECT inode,offset FROM cursors WHERE source='auth'").fetchone()
            self.assertEqual(cursor, (source_path.stat().st_ino, source_path.stat().st_size))
        finally:
            agent.db.close()

    def test_outbox_persists_and_only_acknowledges_successful_flush(self):
        self.agent.enqueue({"event_id": "retry-event", "payload": {"n": 1}})
        self.agent.db.close()
        recovered = Agent(self.cfg)
        self.agent.db = recovered.db

        failed = Mock()
        failed.status_code = 503
        failed.raise_for_status.side_effect = agent_module.requests.ConnectionError("offline")
        self.agent.http.post = Mock(return_value=failed)
        with self.assertRaises(agent_module.requests.ConnectionError):
            self.agent.flush()
        self.assertEqual(self.agent.db.execute("SELECT count(*) FROM outbox").fetchone()[0], 1)

        acknowledged = Mock()
        acknowledged.status_code = 200
        acknowledged.raise_for_status.return_value = None
        acknowledged.json.return_value = {"status": "accepted", "accepted": 1}
        self.agent.http.post = Mock(return_value=acknowledged)
        self.agent.flush()
        self.assertEqual(self.agent.db.execute("SELECT count(*) FROM outbox").fetchone()[0], 0)

    def test_http_413_reduces_batch_and_preserves_order_until_ack(self):
        agent = Agent({**self.cfg, "batch_size": 4,
                       "state_db": str(self.root / "batch-413.sqlite")})
        for number in range(4):
            agent.enqueue({"event_id": f"event-{number}", "payload": {"n": number}})
        too_large, accepted_two, accepted_two_again = Mock(), Mock(), Mock()
        too_large.status_code = 413
        accepted_two.status_code = accepted_two_again.status_code = 200
        accepted_two.raise_for_status.return_value = None
        accepted_two_again.raise_for_status.return_value = None
        accepted_two.json.return_value = {"status": "accepted", "accepted": 2}
        accepted_two_again.json.return_value = {"status": "accepted", "accepted": 2}
        agent.http.post = Mock(side_effect=[too_large, accepted_two, accepted_two_again])

        agent.flush()

        sent = [call.kwargs["json"]["events"] for call in agent.http.post.call_args_list]
        sent_ids = [[event["event_id"] for event in batch] for batch in sent]
        self.assertEqual(sent_ids, [["event-0", "event-1", "event-2", "event-3"],
                                    ["event-0", "event-1"], ["event-2", "event-3"]])
        self.assertEqual(agent.db.execute("SELECT count(*) FROM outbox").fetchone()[0], 0)
        agent.db.close()

    def test_single_event_413_is_persistently_blocked_without_retries_or_loss(self):
        agent = Agent({**self.cfg, "batch_size": 1,
                       "state_db": str(self.root / "single-413.sqlite")})
        agent.enqueue({"event_id": "too-large", "payload": {"n": 1}})
        rejected = Mock()
        rejected.status_code = 413
        agent.http.post = Mock(return_value=rejected)

        with self.assertRaises(agent_module.AgentPayloadBlockedError):
            agent.flush()
        self.assertEqual(agent.db.execute("SELECT event_id,blocked FROM outbox").fetchall(),
                         [("too-large", 1)])
        agent.db.close()

        recovered = Agent({**self.cfg, "batch_size": 1,
                           "state_db": str(self.root / "single-413.sqlite")})
        recovered.http.post = Mock()
        recovered.flush()
        recovered.http.post.assert_not_called()
        self.assertEqual(recovered.db.execute("SELECT event_id,blocked FROM outbox").fetchall(),
                         [("too-large", 1)])
        recovered.db.close()

    def test_existing_outbox_schema_is_upgraded_additively(self):
        old_path = self.root / "old-outbox.sqlite"
        connection = sqlite3.connect(old_path)
        connection.execute("CREATE TABLE outbox (id INTEGER PRIMARY KEY, event_id TEXT UNIQUE, body TEXT, created_at TEXT)")
        connection.execute("INSERT INTO outbox VALUES (1, 'legacy', '{\"event_id\":\"legacy\"}', '2026-01-01T00:00:00Z')")
        connection.commit()
        connection.close()

        upgraded = Agent({**self.cfg, "state_db": str(old_path)})

        self.assertEqual(upgraded.db.execute("SELECT event_id,blocked FROM outbox").fetchall(),
                         [("legacy", 0)])
        upgraded.db.close()

    def test_partial_or_missing_ack_does_not_delete_outbox_event(self):
        self.agent.enqueue({"event_id": "ack-event", "payload": {"n": 1}})
        response = Mock()
        response.status_code = 200
        response.raise_for_status.return_value = None
        response.json.return_value = {"status": "accepted", "accepted": 0}
        self.agent.http.post = Mock(return_value=response)
        with self.assertRaises(agent_module.requests.RequestException):
            self.agent.flush()
        self.assertEqual(self.agent.db.execute("SELECT count(*) FROM outbox").fetchone()[0], 1)

    def test_refuses_redirect_without_forwarding_agent_credentials(self):
        self.agent.enqueue({"event_id": "redirect-event", "payload": {"n": 1}})
        response = Mock()
        response.status_code = 302
        response.headers = {"Location": "http://attacker.example/collect"}
        self.agent.http.post = Mock(return_value=response)
        with self.assertRaisesRegex(agent_module.requests.RequestException, "redirects are refused"):
            self.agent.flush()
        self.agent.http.post.assert_called_once()
        self.assertFalse(self.agent.http.post.call_args.kwargs["allow_redirects"])
        self.assertEqual(self.agent.db.execute("SELECT count(*) FROM outbox").fetchone()[0], 1)

    def test_outbox_enqueue_is_idempotent_for_same_event_id(self):
        event = {"event_id": "duplicate-event", "payload": {"n": 1}}
        self.agent.enqueue(event)
        self.agent.enqueue(event)
        self.assertEqual(self.agent.db.execute("SELECT count(*) FROM outbox").fetchone()[0], 1)
