from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest

from pydantic import ValidationError

ROOT = Path(__file__).resolve().parents[1]
API_ROOT = ROOT / "apps" / "api"
sys.path.insert(0, str(API_ROOT))

from app.event_queries.schemas import EventSearchQuery, EventFilters, TimelineQuery, TopQuery  # noqa: E402
from app.event_queries.service import (  # noqa: E402
    ClickHouseEventQueryService, EventStoreUnavailable, normalize_event,
)


NOW = datetime(2026, 12, 2, 12, tzinfo=timezone.utc)


def filters(**overrides):
    data = {"date_from": NOW - timedelta(hours=12), "date_to": NOW}
    data.update(overrides)
    return data


class QueryResult:
    def __init__(self, rows, names=None):
        self.column_names = names or (list(rows[0]) if rows else [])
        self.result_rows = [tuple(row.get(name) for name in self.column_names) for row in rows]


class FakeClient:
    def __init__(self, result=None, error=None):
        self.result = result or QueryResult([])
        self.error = error
        self.calls = []
        self.closed = False

    def query(self, sql, *, parameters, settings):
        self.calls.append((sql, parameters, settings))
        if self.error:
            raise self.error
        return self.result

    def close(self):
        self.closed = True


def event_row(**overrides):
    row = {
        "event_id": "logical-event-1", "event_time": NOW, "agent_id": "001",
        "server_id": 12, "source": "wazuh_indexer", "severity": "10",
        "payload": '{"rule":{"level":10},"data":{"srcport":"443","protocol":"tcp"}}',
        "wazuh_index": "wazuh-alerts-4.x-2026.12.02", "wazuh_document_id": "doc-1",
        "agent_name": "host-a", "rule_id": "5710", "rule_description": "login alert",
        "source_ip": "203.0.113.5", "destination_ip": "198.51.100.3", "user_name": "alice",
        "category": ["authentication"], "raw_event": '{"rule":{"level":10},"data":{"srcport":"443","protocol":"tcp"}}',
        "wazuh_ingestion_time": NOW, "ingested_at": NOW,
    }
    row.update(overrides)
    return row


class EventQueryServiceTests(unittest.TestCase):
    def test_search_uses_bounded_parameterized_filters_and_keyset_cursor(self):
        injection = "x' OR 1=1 --"
        first = FakeClient(QueryResult([
            event_row(), event_row(event_id="logical-event-2", event_time=NOW - timedelta(minutes=1)),
        ]))
        second = FakeClient(QueryResult([event_row(event_id="logical-event-2", event_time=NOW - timedelta(minutes=1))]))
        clients = iter([first, second])
        service = ClickHouseEventQueryService(client_factory=lambda: next(clients))
        query = EventSearchQuery(**filters(
            agent_id=injection, server_id=12, severity="10", rule_id="5710",
            category="authentication", source_ip="203.0.113.5", destination_ip="198.51.100.3",
            protocol="tcp", search="login", page_size=1,
        ))
        page1 = service.search(query)
        sql, params, settings = first.calls[0]
        self.assertIn("FROM security_events FINAL", sql)
        self.assertIn("has(category, {category:String})", sql)
        self.assertIn("positionCaseInsensitive(payload, {search:String})", sql)
        self.assertNotIn(injection, sql)
        self.assertEqual(params["agent_id"], injection)
        self.assertEqual(params["limit"], 2)
        self.assertEqual(settings["max_execution_time"], 10)
        self.assertIsNotNone(page1.next_cursor)
        self.assertEqual(page1.items[0].wazuh_document_id, "doc-1")
        next_query = EventSearchQuery(**{**query.model_dump(), "cursor": page1.next_cursor})
        page2 = service.search(next_query)
        self.assertEqual(page2.items[0].event_id, "logical-event-2")
        self.assertIn("tuple(event_time, server_id, source, event_id) < tuple(", second.calls[0][0])
        self.assertTrue(first.closed and second.closed)

    def test_invalid_or_reused_cursor_fails_before_clickhouse(self):
        client = FakeClient()
        service = ClickHouseEventQueryService(client_factory=lambda: client)
        with self.assertRaises(ValueError):
            service.search(EventSearchQuery(**filters(cursor="not-a-cursor")))
        self.assertEqual(client.calls, [])

    def test_search_and_statistics_count_logical_events_not_physical_rows(self):
        result = QueryResult([
            {"dimension": "total", "value": "", "event_count": 2},
            {"dimension": "severity", "value": "10", "event_count": 2},
            {"dimension": "category", "value": "authentication", "event_count": 1},
            {"dimension": "server", "value": "12", "event_count": 2},
            {"dimension": "agent", "value": "001", "event_count": 1},
        ])
        client = FakeClient(result)
        summary = ClickHouseEventQueryService(client_factory=lambda: client).summary(EventFilters(**filters()))
        sql = client.calls[0][0]
        self.assertIn("uniqExact(tuple(server_id, source, event_id))", sql)
        self.assertNotIn("FINAL", sql)
        self.assertEqual(summary.total, 2)
        self.assertEqual(summary.by_severity[0].count, 2)
        self.assertEqual(summary.by_server[0].server_id, 12)
        self.assertEqual(summary.by_agent[0].agent_id, "001")
        self.assertEqual(sql.count("uniqExact(tuple(server_id, source, event_id))"), 5)

    def test_summary_maps_empty_severity_to_unknown_without_numeric_invention(self):
        client = FakeClient(QueryResult([
            {"dimension": "total", "value": "", "event_count": 2},
            {"dimension": "severity", "value": "", "event_count": 2},
        ]))
        result = ClickHouseEventQueryService(client_factory=lambda: client).summary(EventFilters(**filters()))
        self.assertEqual(result.total, 2)
        self.assertEqual(result.by_severity[0].value, "unknown")
        self.assertEqual(result.by_severity[0].count, 2)
        self.assertNotIn("rule_level", result.model_dump())
        self.assertIn("uniqExact(tuple(server_id, source, event_id))", client.calls[0][0])

    def test_summary_preserves_known_severity(self):
        client = FakeClient(QueryResult([
            {"dimension": "total", "value": "", "event_count": 3},
            {"dimension": "severity", "value": "10", "event_count": 3},
        ]))
        result = ClickHouseEventQueryService(client_factory=lambda: client).summary(EventFilters(**filters()))
        self.assertEqual(result.total, 3)
        self.assertEqual(result.by_severity[0].value, "10")
        self.assertEqual(result.by_severity[0].count, 3)

    def test_timeline_chooses_hourly_bucket_and_compares_equal_nonoverlapping_period(self):
        client = FakeClient(QueryResult([{
            "period": "current", "bucket_time": NOW, "severity": "10", "event_count": 3,
        }]))
        compare_from = NOW - timedelta(days=1, hours=12)
        compare_to = compare_from + timedelta(hours=12)
        query = TimelineQuery(**filters(compare_from=compare_from, compare_to=compare_to))
        result = ClickHouseEventQueryService(client_factory=lambda: client).timeline(query)
        sql, params, _ = client.calls[0]
        self.assertEqual(result.bucket, "hour")
        self.assertIn("toStartOfHour(event_time)", sql)
        self.assertIn("if(severity = '', 'unknown', severity) AS severity", sql)
        self.assertIn("AND event_time < {compare_to:DateTime64(3, 'UTC')}", sql)
        self.assertEqual(params["compare_from"], compare_from)
        self.assertEqual(result.points[0].count, 3)

    def test_top_rules_network_activity_and_server_distribution(self):
        top_result = QueryResult([{"rule_id": "5710", "description": "failed login", "rule_level": 10, "event_count": 8}])
        top_client = FakeClient(top_result)
        network_client = FakeClient(QueryResult([{"value": "value", "event_count": 2}]))
        server_client = FakeClient(QueryResult([
            {"server_id": 0, "severity": "10", "event_count": 2},
            {"server_id": 12, "severity": "high", "event_count": 3},
            {"server_id": 12, "severity": "", "event_count": 2},
        ]))
        clients = [top_client, network_client, server_client]
        service = ClickHouseEventQueryService(client_factory=lambda: clients.pop(0))
        rules = service.top_rules(TopQuery(**filters(sort_by="severity")))
        self.assertEqual(rules[0].rule_level, 10)
        self.assertIn("ORDER BY rule_level DESC, event_count DESC", top_client.calls[0][0])
        network = service.top_network(TopQuery(**filters(protocol="tcp")))
        self.assertEqual(len(network.source_ips), 1)
        self.assertEqual(len(network.protocols), 1)
        self.assertEqual(len(network.source_ports), 1)
        self.assertEqual(len(network_client.calls), 5)
        by_server = service.by_server(EventFilters(**filters()))
        self.assertIn("top_servers AS", server_client.calls[0][0])
        self.assertEqual(server_client.calls[0][1]["limit"], 100)
        self.assertEqual(by_server.items[0].server_id, 12)
        self.assertEqual(by_server.items[1].server_id, 0)
        self.assertEqual(by_server.items[0].total, 5)
        self.assertEqual(sum(item.count for item in by_server.items[0].by_severity), 5)
        self.assertIn("unknown", [item.severity for item in by_server.items[0].by_severity])
        self.assertEqual(len(clients), 0)

    def test_clickhouse_errors_are_generic_and_connection_is_closed(self):
        client = FakeClient(error=RuntimeError("private connection string"))
        with self.assertRaisesRegex(EventStoreUnavailable, "Event storage query failed") as error:
            ClickHouseEventQueryService(client_factory=lambda: client).search(EventSearchQuery(**filters()))
        self.assertNotIn("private connection", str(error.exception))
        self.assertTrue(client.closed)

    def test_normalization_preserves_document_identity_and_missing_fields(self):
        event = normalize_event(event_row())
        self.assertEqual(event.event_id, "logical-event-1")
        self.assertEqual(event.wazuh_document_id, "doc-1")
        self.assertEqual(event.rule_level, 10)
        self.assertEqual(event.source_port, 443)
        self.assertEqual(event.protocol, "tcp")
        self.assertEqual(event.event_category, ["authentication"])
        self.assertEqual(event.raw_event["rule"]["level"], 10)
        sparse = normalize_event(event_row(agent_id="", source_ip=None, rule_id=None,
                                           category=[], raw_event="{}", payload="{}", severity=""))
        self.assertIsNone(sparse.agent_id)
        self.assertIsNone(sparse.source_ip)
        self.assertIsNone(sparse.rule_level)
        self.assertIsNone(sparse.event_category)
        self.assertEqual(sparse.raw_event, {})


class EventQueryValidationTests(unittest.TestCase):
    def test_required_utc_interval_and_maximum_range(self):
        with self.assertRaises(ValidationError):
            EventFilters(date_from="2026-12-02T00:00:00", date_to=NOW)
        with self.assertRaises(ValidationError):
            EventFilters(date_from=NOW, date_to=NOW)
        with self.assertRaises(ValidationError):
            EventFilters(**filters(date_from=NOW - timedelta(days=32)))

    def test_ip_protocol_page_and_comparison_validation(self):
        with self.assertRaises(ValidationError):
            EventFilters(**filters(source_ip="not-an-ip"))
        with self.assertRaises(ValidationError):
            EventSearchQuery(**filters(page_size=201))
        with self.assertRaises(ValidationError):
            TimelineQuery(**filters(compare_from=NOW - timedelta(days=2), compare_to=NOW - timedelta(days=1)))


if __name__ == "__main__":
    unittest.main()
