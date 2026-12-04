from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

sys.path.insert(0, str(Path(__file__).resolve().parents[5]))

from app.db import Base
from app.integrations.wazuh.indexer.exceptions import IndexerAuthenticationError, IndexerPitExpired
from app.integrations.wazuh.indexer.schemas import AlertPage, WazuhAlert
from app.integrations.wazuh.sync.exceptions import (
    WazuhSyncConfigurationError, WazuhSyncEventError, WazuhSyncPaginationError,
)
from app.integrations.wazuh.sync.service import WazuhSyncService
from app.integrations.wazuh.sync.transform import deterministic_event_id, to_clickhouse_row
from app.models import WazuhSyncRun, WazuhSyncState


UTC = timezone.utc
NOW = datetime(2026, 12, 2, 12, tzinfo=UTC)


def alert(doc_id="doc-1", index="wazuh-alerts-4.x-2026.12.02", **fields):
    values = dict(
        event_id="event-1", wazuh_document_id=doc_id, wazuh_index=index,
        agent_id="007", agent_name="host-a", event_time=NOW - timedelta(minutes=1),
        ingestion_time=NOW, rule_id="5710", rule_level=10,
        rule_description="login failed", source_ip="203.0.113.9",
        destination_ip=None, user="alice", category=["authentication"],
        raw_event={"same": "payload"},
    )
    values.update(fields)
    return WazuhAlert(**values)


def page(items=(), *, pit="pit-1", cursor=None, warning=None):
    return AlertPage(items=list(items), pit_id=pit, next_search_after=cursor,
                     pagination_warning=warning)


class FakeIndexer:
    max_range_days = 31

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []
        self.client = Mock()

    def alerts(self, query, *, page_size, pit_id=None, search_after=None):
        self.calls.append((query, page_size, pit_id, search_after))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


class WazuhSyncTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        self.db = self.Session()
        self.inserted_batches = []

    def tearDown(self):
        self.db.close()
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def service(self, responses, *, writer=None, **kwargs):
        self.indexer = FakeIndexer(responses)
        def insert(rows):
            if writer:
                return writer(rows)
            self.inserted_batches.append(rows)
            return len(rows)
        return WazuhSyncService(
            self.db, self.indexer, insert, now=lambda: NOW, sleep=lambda _delay: None,
            **kwargs,
        )

    def test_first_run_uses_configured_limited_historical_window(self):
        service = self.service([page([alert()])], initial_history_days=2, overlap_seconds=0)
        result = service.run()
        self.assertEqual(result.window_from, NOW - timedelta(days=2))
        self.assertEqual(result.window_to, NOW)
        self.assertEqual(result.events_processed, 1)
        self.assertEqual(service.status().watermark, NOW)
        self.assertEqual(service.status().status, "idle")
        self.assertEqual(self.db.query(WazuhSyncRun).count(), 1)

    def test_incremental_run_uses_overlap_and_captures_late_alert(self):
        state = WazuhSyncState(source="wazuh_indexer", index_pattern="wazuh-alerts-*",
                               watermark=NOW - timedelta(minutes=1), status="idle")
        self.db.add(state)
        self.db.commit()
        late = alert(event_time=NOW - timedelta(minutes=1, seconds=30))
        service = self.service([page([late])], overlap_seconds=300)
        result = service.run()
        self.assertEqual(service.indexer.calls[0][0].date_from, NOW - timedelta(minutes=6))
        self.assertEqual(result.events_reprocessed, 1)
        self.assertEqual(result.watermark, NOW)

    def test_multiple_pages_use_search_after_and_one_pit_then_close(self):
        first_cursor = ["2026-12-02T11:00:00Z", "event-1", "wazuh-alerts-4.x-2026.12.02"]
        second_cursor = ["2026-12-02T10:59:00Z", "event-2", "wazuh-alerts-4.x-2026.12.02"]
        service = self.service([page([alert()], cursor=first_cursor),
                                page([alert(doc_id="doc-2")], cursor=second_cursor), page([])],
                               page_size=1, overlap_seconds=0)
        result = service.run()
        self.assertEqual(result.events_processed, 2)
        self.assertIsNone(service.indexer.calls[0][2])
        self.assertEqual(service.indexer.calls[1][2], "pit-1")
        self.assertEqual(service.indexer.calls[1][3], first_cursor)
        self.assertEqual(service.indexer.calls[2][3], second_cursor)
        service.indexer.client.close_point_in_time.assert_called_once_with("pit-1")

    def test_pit_expiration_restarts_the_bounded_window_and_replays_idempotently(self):
        cursor = ["date", "event", "index"]
        service = self.service([page([alert()], cursor=cursor), IndexerPitExpired(),
                                page([alert()], cursor=cursor), page([])],
                               page_size=1, overlap_seconds=0)
        result = service.run()
        self.assertEqual(len(service.indexer.calls), 4)
        self.assertIsNone(service.indexer.calls[2][2])
        first_id = self.inserted_batches[0][0]["event_id"]
        replayed_id = self.inserted_batches[1][0]["event_id"]
        self.assertEqual(first_id, replayed_id)
        self.assertEqual(result.events_processed, 2)
        self.assertEqual(result.events_reprocessed, 1)

    def test_clickhouse_failure_never_advances_checkpoint(self):
        attempts = []
        def fail(_rows):
            attempts.append(1)
            raise RuntimeError("simulated ClickHouse failure with secret")
        service = self.service([page([alert()])], writer=fail, max_retries=2, overlap_seconds=0)
        with self.assertRaises(RuntimeError):
            service.run()
        state = self.db.query(WazuhSyncState).one()
        run = self.db.query(WazuhSyncRun).one()
        self.assertEqual(len(attempts), 3)
        self.assertIsNone(state.watermark)
        self.assertEqual(state.status, "failed")
        self.assertEqual(state.last_error_code, "RuntimeError")
        self.assertEqual(run.status, "failed")
        self.assertNotIn("secret", state.last_error_code)

    def test_transient_clickhouse_failure_retries_same_batch_then_completes(self):
        attempts = []
        def flaky(rows):
            attempts.append(rows)
            if len(attempts) == 1:
                raise RuntimeError("temporary insert response loss")
            return len(rows)
        service = self.service([page([alert()])], writer=flaky, max_retries=2, overlap_seconds=0)
        result = service.run()
        self.assertEqual(len(attempts), 2)
        self.assertEqual(attempts[0][0]["event_id"], attempts[1][0]["event_id"])
        self.assertEqual(result.events_inserted, 1)
        self.assertEqual(result.events_reprocessed, 1)
        self.assertEqual(result.watermark, NOW)

    def test_clickhouse_ack_then_postgres_checkpoint_failure_replays_same_logical_id(self):
        service = self.service([page([alert()]), page([alert()])], overlap_seconds=0)
        real_commit = self.db.commit
        commits = []
        def fail_final_commit_once():
            commits.append(1)
            if len(commits) == 4:
                raise RuntimeError("simulated checkpoint commit failure")
            real_commit()
        self.db.commit = fail_final_commit_once
        with self.assertRaises(RuntimeError):
            service.run()
        self.db.commit = real_commit
        self.assertIsNone(self.db.query(WazuhSyncState).one().watermark)
        first_key = self.inserted_batches[0][0]["event_id"]
        service.run()
        self.assertEqual(self.inserted_batches[1][0]["event_id"], first_key)
        self.assertEqual(service.status().watermark, NOW)

    def test_reprocessed_document_has_stable_deterministic_id(self):
        self.assertEqual(deterministic_event_id("index-a", "doc-a"),
                         deterministic_event_id("index-a", "doc-a"))
        self.assertNotEqual(deterministic_event_id("index-a", "doc-a"),
                            deterministic_event_id("index-a", "doc-b"))
        self.assertNotEqual(deterministic_event_id("index-a", "doc-a"),
                            deterministic_event_id("index-b", "doc-a"))

    def test_different_documents_with_identical_content_are_preserved(self):
        service = self.service([page([alert(doc_id="doc-a"), alert(doc_id="doc-b")])],
                               page_size=3, overlap_seconds=0)
        service.run()
        keys = [row["event_id"] for row in self.inserted_batches[0]]
        self.assertEqual(len(set(keys)), 2)

    def test_service_restart_resumes_from_persisted_checkpoint_with_overlap(self):
        first = self.service([page([])], overlap_seconds=0)
        first.run()
        second = self.service([page([])], overlap_seconds=60)
        result = second.run()
        self.assertEqual(second.indexer.calls[0][0].date_from, NOW - timedelta(seconds=60))
        self.assertEqual(result.watermark, NOW)

    def test_optional_fields_stay_null_and_timestamps_are_normalized_to_utc(self):
        item = alert(agent_id=None, agent_name=None, ingestion_time=None, rule_id=None,
                     rule_level=None, rule_description=None, source_ip=None,
                     destination_ip=None, user=None, category=None,
                     event_time=datetime(2026, 12, 2, 6, tzinfo=timezone(timedelta(hours=-6))))
        row = to_clickhouse_row(item, ingested_at=NOW)
        self.assertEqual(row["event_time"].tzinfo, UTC)
        self.assertEqual(row["event_time"].hour, 12)
        for key in ("agent_name", "rule_id", "rule_description", "source_ip", "destination_ip", "user_name"):
            self.assertIsNone(row[key])
        self.assertIsNone(row["wazuh_ingestion_time"])
        self.assertEqual(row["category"], [])
        self.assertEqual(row["agent_id"], "")

    def test_missing_event_timestamp_is_rejected_without_checkpoint_advance(self):
        service = self.service([page([alert(event_time=None)])], overlap_seconds=0)
        with self.assertRaises(WazuhSyncEventError):
            service.run()
        self.assertIsNone(self.db.query(WazuhSyncState).one().watermark)

    def test_empty_query_still_confirms_empty_window_and_advances_watermark(self):
        result = self.service([page([])], overlap_seconds=0).run()
        self.assertEqual(result.events_processed, 0)
        self.assertEqual(result.events_inserted, 0)
        self.assertEqual(result.watermark, NOW)
        self.assertEqual(self.inserted_batches, [])

    def test_pagination_sort_tie_fails_closed_without_checkpoint_advance(self):
        service = self.service([page([alert()], warning="duplicate sort values")],
                               page_size=1, overlap_seconds=0)
        with self.assertRaises(WazuhSyncPaginationError):
            service.run()
        self.assertIsNone(self.db.query(WazuhSyncState).one().watermark)

    def test_authentication_error_is_not_retried_or_checkpointed(self):
        service = self.service([IndexerAuthenticationError("credentials invalid")],
                               max_retries=3, overlap_seconds=0)
        with self.assertRaises(IndexerAuthenticationError):
            service.run()
        self.assertEqual(len(service.indexer.calls), 1)
        self.assertIsNone(self.db.query(WazuhSyncState).one().watermark)

    def test_manual_range_is_timezone_aware_and_bounded(self):
        service = self.service([page([])], overlap_seconds=0)
        with self.assertRaises(WazuhSyncConfigurationError):
            service.run(date_from=NOW.replace(tzinfo=None), date_to=NOW)
        with self.assertRaises(WazuhSyncConfigurationError):
            service.run(date_from=NOW - timedelta(days=32), date_to=NOW)

    def test_manual_historical_reprocess_does_not_rewind_checkpoint(self):
        state = WazuhSyncState(source="wazuh_indexer", index_pattern="wazuh-alerts-*",
                               watermark=NOW, status="idle")
        self.db.add(state)
        self.db.commit()
        earlier_end = NOW - timedelta(days=1)
        service = self.service([page([])], overlap_seconds=0)
        result = service.run(date_from=earlier_end - timedelta(hours=1), date_to=earlier_end)
        self.assertEqual(result.watermark, NOW)
        self.assertEqual(service.status().watermark, NOW)


if __name__ == "__main__":
    unittest.main()
