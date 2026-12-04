import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from typing import Any, Callable

import clickhouse_connect

from app.config import settings
from app.event_queries.schemas import (
    AgentCount, DimensionCount, EventFilters, EventPage, EventRecord, EventSearchQuery,
    EventSummary, ServerActivity, ServerActivityResponse, ServerCount,
    ServerSeverityCount, TimelinePoint, TimelineQuery, TimelineResponse,
    TopNetworkResponse, TopQuery, TopRule, TopValue,
)


class EventStoreUnavailable(RuntimeError):
    """Safe public error for ClickHouse query failures."""


class ClickHouseEventQueryService:
    """Read-only, time-bounded event queries. SQL values are always bound parameters."""

    def __init__(self, *, client_factory: Callable | None = None, timeout_seconds: float | None = None,
                 max_range_days: int | None = None):
        self.client_factory = client_factory or _client_factory
        self.timeout_seconds = timeout_seconds or settings.event_query_timeout_seconds
        self.max_range_days = max_range_days or settings.event_query_max_range_days

    def search(self, query: EventSearchQuery) -> EventPage:
        self._check_range(query)
        params, clauses = _filters(query)
        cursor = _decode_cursor(query.cursor, query) if query.cursor else None
        if cursor:
            params.update({
                "cursor_time": cursor.event_time,
                "cursor_server": cursor.server_id,
                "cursor_source": cursor.source,
                "cursor_event": cursor.event_id,
            })
            operator = ">" if query.sort_order == "asc" else "<"
            clauses.append(
                "tuple(event_time, server_id, source, event_id) "
                f"{operator} tuple({{cursor_time:DateTime64(3, 'UTC')}}, "
                "{cursor_server:UInt64}, {cursor_source:String}, {cursor_event:String})"
            )
        direction = "ASC" if query.sort_order == "asc" else "DESC"
        params["limit"] = query.page_size + 1
        sql = (
            "SELECT event_id, event_time, agent_id, server_id, source, severity, payload, "
            "wazuh_index, wazuh_document_id, agent_name, rule_id, rule_description, source_ip, "
            "destination_ip, user_name, category, raw_event, wazuh_ingestion_time, ingested_at "
            "FROM security_events FINAL WHERE " + " AND ".join(clauses) +
            " ORDER BY event_time " + direction + ", server_id " + direction +
            ", source " + direction + ", event_id " + direction +
            " LIMIT {limit:UInt32}"
        )
        with self._client() as client:
            result = self._query(client, sql, params)
        raw_rows = _rows(result)
        has_more = len(raw_rows) > query.page_size
        page_rows = raw_rows[:query.page_size]
        items = [normalize_event(row) for row in page_rows]
        next_cursor = None
        if has_more and page_rows:
            last = page_rows[-1]
            next_cursor = _encode_cursor(
                event_time=_utc(last["event_time"]),
                server_id=int(last["server_id"]), source=str(last["source"]),
                event_id=str(last["event_id"]), query=query,
            )
        return EventPage(items=items, next_cursor=next_cursor, page_size=query.page_size)

    def get_event(self, event_id: str, query: EventFilters) -> EventRecord | None:
        self._check_range(query)
        params, clauses = _filters(query)
        params.update({"event_id": event_id, "limit": 1})
        clauses.append("event_id = {event_id:String}")
        sql = (
            "SELECT event_id, event_time, agent_id, server_id, source, severity, payload, "
            "wazuh_index, wazuh_document_id, agent_name, rule_id, rule_description, source_ip, "
            "destination_ip, user_name, category, raw_event, wazuh_ingestion_time, ingested_at "
            "FROM security_events FINAL WHERE " + " AND ".join(clauses) +
            " ORDER BY ingested_at DESC LIMIT {limit:UInt32}"
        )
        with self._client() as client:
            result = self._query(client, sql, params)
        rows = _rows(result)
        return normalize_event(rows[0]) if rows else None

    def summary(self, query: EventFilters) -> EventSummary:
        self._check_range(query)
        params, clauses = _filters(query)
        where = " AND ".join(clauses)
        logical = "uniqExact(tuple(server_id, source, event_id))"
        sql = f"""
            SELECT 'total' AS dimension, '' AS value, {logical} AS event_count
              FROM security_events WHERE {where}
            UNION ALL
            SELECT 'severity' AS dimension, severity AS value, {logical} AS event_count
              FROM security_events WHERE {where} GROUP BY severity
            UNION ALL
            SELECT 'category' AS dimension, category_value AS value, {logical} AS event_count
              FROM security_events ARRAY JOIN category AS category_value
             WHERE {where} AND category_value != '' GROUP BY category_value
            UNION ALL
            SELECT 'server' AS dimension, toString(server_id) AS value, {logical} AS event_count
              FROM security_events WHERE {where} GROUP BY server_id
            UNION ALL
            SELECT 'agent' AS dimension, agent_id AS value, {logical} AS event_count
              FROM security_events WHERE {where} AND agent_id != '' GROUP BY agent_id
        """
        with self._client() as client:
            rows = _rows(self._query(client, sql, params))
        dimensions: dict[str, list[dict[str, Any]]] = {
            "severity": [], "category": [], "server": [], "agent": [],
        }
        total = 0
        for row in rows:
            kind, value, count = row["dimension"], row.get("value"), int(row["event_count"])
            if kind == "total":
                total = count
            elif kind in dimensions:
                if kind == "severity":
                    # D3 stores an empty string when Wazuh has no rule level.
                    # Keep it visible without inventing a numeric level.
                    value = "unknown" if value is None or value == "" else str(value)
                dimensions[kind].append({"value": value or None, "count": count})
        return EventSummary(
            total=total,
            by_severity=[DimensionCount(**item) for item in dimensions["severity"]],
            by_category=[DimensionCount(**item) for item in dimensions["category"]],
            by_server=[ServerCount(server_id=int(item["value"]), count=item["count"])
                       for item in dimensions["server"]],
            by_agent=[AgentCount(agent_id=item["value"], count=item["count"])
                      for item in dimensions["agent"] if item["value"]],
        )

    def timeline(self, query: TimelineQuery) -> TimelineResponse:
        self._check_range(query)
        bucket = query.bucket
        if bucket == "auto":
            bucket = "hour" if (query.date_to - query.date_from).total_seconds() <= 72 * 3600 else "day"
        bucket_expr = "toStartOfHour(event_time)" if bucket == "hour" else "toStartOfDay(event_time)"
        params, clauses = _filters(query)
        period_expr = "'current'"
        if query.compare_from is not None and query.compare_to is not None:
            params.update({"compare_from": query.compare_from, "compare_to": query.compare_to})
            clauses = [
                "((event_time >= {date_from:DateTime64(3, 'UTC')} "
                "AND event_time < {date_to:DateTime64(3, 'UTC')}) OR "
                "(event_time >= {compare_from:DateTime64(3, 'UTC')} "
                "AND event_time < {compare_to:DateTime64(3, 'UTC')}))"
            ] + clauses[2:]
            period_expr = (
                "if(event_time >= {compare_from:DateTime64(3, 'UTC')} "
                "AND event_time < {compare_to:DateTime64(3, 'UTC')}, 'comparison', 'current')"
            )
        logical = "uniqExact(tuple(server_id, source, event_id))"
        sql = (
            f"SELECT {period_expr} AS period, {bucket_expr} AS bucket_time, "
            f"if(severity = '', 'unknown', severity) AS severity, {logical} AS event_count "
            "FROM security_events WHERE " + " AND ".join(clauses) +
            " GROUP BY period, bucket_time, severity ORDER BY period, bucket_time, severity"
        )
        with self._client() as client:
            rows = _rows(self._query(client, sql, params))
        return TimelineResponse(bucket=bucket, points=[TimelinePoint(
            period=row["period"], bucket_time=row["bucket_time"], severity=row.get("severity"),
            count=int(row["event_count"]),
        ) for row in rows])

    def top_rules(self, query: TopQuery) -> list[TopRule]:
        self._check_range(query)
        params, clauses = _filters(query)
        params["limit"] = query.limit
        order_by = (
            "rule_level DESC, event_count DESC, rule_id ASC"
            if query.sort_by == "severity"
            else "event_count DESC, rule_level DESC, rule_id ASC"
        )
        sql = (
            "SELECT rule_id, argMax(rule_description, ingested_at) AS description, "
            "max(toUInt8OrNull(severity)) AS rule_level, "
            "uniqExact(tuple(server_id, source, event_id)) AS event_count "
            "FROM security_events WHERE " + " AND ".join(clauses) +
            " AND rule_id IS NOT NULL AND rule_id != '' GROUP BY rule_id "
            "ORDER BY " + order_by + " LIMIT {limit:UInt16}"
        )
        with self._client() as client:
            rows = _rows(self._query(client, sql, params))
        return [TopRule(rule_id=row["rule_id"], description=row.get("description"),
                        rule_level=row.get("rule_level"), count=int(row["event_count"])) for row in rows]

    def top_network(self, query: TopQuery) -> TopNetworkResponse:
        self._check_range(query)
        base_params, clauses = _filters(query, omit_protocol=True)
        where = " AND ".join(clauses)
        params = dict(base_params)
        params["limit"] = query.limit
        logical = "uniqExact(tuple(server_id, source, event_id))"
        metrics = {
            "source_ips": "source_ip",
            "destination_ips": "destination_ip",
            "protocols": _PROTOCOL_EXPR,
            "source_ports": _SOURCE_PORT_EXPR,
            "destination_ports": _DESTINATION_PORT_EXPR,
        }
        values = {}
        with self._client() as client:
            for name, expression in metrics.items():
                metric_where = where + f" AND ({expression}) != ''"
                if query.protocol:
                    metric_where += f" AND ({_PROTOCOL_EXPR}) = {{protocol:String}}"
                    params["protocol"] = query.protocol
                sql = (
                    f"SELECT toString({expression}) AS value, {logical} AS event_count "
                    "FROM security_events WHERE " + metric_where +
                    " GROUP BY value ORDER BY event_count DESC, value ASC LIMIT {limit:UInt16}"
                )
                values[name] = [TopValue(value=row["value"], count=int(row["event_count"]))
                                for row in _rows(self._query(client, sql, params))]
        return TopNetworkResponse(**values)

    def by_server(self, query: EventFilters, *, limit: int = 100) -> ServerActivityResponse:
        self._check_range(query)
        if not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        params, clauses = _filters(query)
        params["limit"] = limit
        where = " AND ".join(clauses)
        sql = (
            "WITH per_severity AS ("
            " SELECT server_id, severity, uniqExact(tuple(server_id, source, event_id)) AS event_count "
            " FROM security_events WHERE " + where + " GROUP BY server_id, severity"
            "), top_servers AS ("
            " SELECT server_id, sum(event_count) AS total FROM per_severity "
            " GROUP BY server_id ORDER BY total DESC, server_id ASC LIMIT {limit:UInt16}"
            ") SELECT per_severity.server_id, per_severity.severity, per_severity.event_count "
            "FROM per_severity INNER JOIN top_servers USING (server_id) "
            "ORDER BY top_servers.total DESC, per_severity.server_id, per_severity.severity"
        )
        with self._client() as client:
            rows = _rows(self._query(client, sql, params))
        grouped: dict[int, list[ServerSeverityCount]] = {}
        totals: dict[int, int] = {}
        for row in rows:
            server_id = int(row["server_id"])
            count = int(row["event_count"])
            totals[server_id] = totals.get(server_id, 0) + count
            severity = row.get("severity")
            if severity is None or severity == "":
                severity = "unknown"
            grouped.setdefault(server_id, []).append(ServerSeverityCount(
                severity=str(severity), count=count,
            ))
        return ServerActivityResponse(items=[
            ServerActivity(server_id=server_id, total=total,
                           by_severity=grouped.get(server_id, []))
            for server_id, total in sorted(totals.items(), key=lambda item: (-item[1], item[0]))
        ])

    def _check_range(self, query: EventFilters) -> None:
        if (query.date_to - query.date_from).total_seconds() > self.max_range_days * 86400:
            raise ValueError(f"Date range cannot exceed {self.max_range_days} days")

    @contextmanager
    def _client(self):
        client = None
        try:
            client = self.client_factory()
            yield client
        except EventStoreUnavailable:
            raise
        except Exception:
            raise EventStoreUnavailable("Event storage is unavailable") from None
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass

    def _query(self, client, sql: str, params: dict):
        try:
            return client.query(
                sql, parameters=params,
                settings={"max_execution_time": max(1, int(self.timeout_seconds))},
            )
        except Exception:
            raise EventStoreUnavailable("Event storage query failed") from None


def _client_factory():
    timeout = settings.event_query_timeout_seconds
    return clickhouse_connect.get_client(
        host=settings.clickhouse_host, port=settings.clickhouse_port,
        username=settings.sentinel_clickhouse_user, password=settings.sentinel_clickhouse_password,
        database=settings.clickhouse_database, connect_timeout=timeout,
        send_receive_timeout=timeout, query_retries=0,
    )


def _filters(query: EventFilters, *, omit_protocol: bool = False):
    clauses = [
        "event_time >= {date_from:DateTime64(3, 'UTC')}",
        "event_time < {date_to:DateTime64(3, 'UTC')}",
    ]
    params: dict[str, Any] = {"date_from": query.date_from, "date_to": query.date_to}
    for attr, column, clickhouse_type in (
        ("server_id", "server_id", "UInt64"), ("agent_id", "agent_id", "String"),
        ("severity", "severity", "String"), ("rule_id", "rule_id", "String"),
        ("source_ip", "source_ip", "String"),
        ("destination_ip", "destination_ip", "String"),
    ):
        value = getattr(query, attr, None)
        if value is not None:
            clauses.append(f"{column} = {{{attr}:{clickhouse_type}}}")
            params[attr] = value
    category = getattr(query, "category", None)
    if category:
        clauses.append("has(category, {category:String})")
        params["category"] = category
    protocol = getattr(query, "protocol", None)
    if protocol and not omit_protocol:
        clauses.append(f"({_PROTOCOL_EXPR}) = {{protocol:String}}")
        params["protocol"] = protocol
    search = getattr(query, "search", None)
    if search:
        clauses.append("positionCaseInsensitive(payload, {search:String}) > 0")
        params["search"] = search
    return params, clauses


def _rows(result) -> list[dict[str, Any]]:
    names = list(result.column_names)
    return [dict(zip(names, values)) for values in result.result_rows]


def _decode_json(value):
    if isinstance(value, (dict, list)):
        return value
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = json.loads(value)
        return parsed if isinstance(parsed, (dict, list)) else None
    except (TypeError, json.JSONDecodeError):
        return None


def normalize_event(row: dict[str, Any]) -> EventRecord:
    raw_event = _decode_json(row.get("raw_event"))
    payload = _decode_json(row.get("payload"))
    source_event = raw_event if isinstance(raw_event, (dict, list)) and raw_event else payload
    obj = source_event if isinstance(source_event, dict) else {}
    category = row.get("category")
    if not isinstance(category, (list, tuple)) or not category:
        category = None
    else:
        category = [item for item in category if isinstance(item, str)] or None
    severity = row.get("severity") or None
    rule_level = _int_or_none(_path(obj, ("rule", "level")))
    if rule_level is None:
        rule_level = _int_or_none(severity)
    src_port = _int_first(obj, (("data", "srcport"), ("data", "src_port"), ("srcport",), ("source_port",)))
    dst_port = _int_first(obj, (("data", "dstport"), ("data", "dst_port"), ("dstport",), ("destination_port",)))
    source_ip = row.get("source_ip") or _str_first(obj, (("data", "srcip"), ("data", "src_ip"), ("source_ip",)))
    destination_ip = row.get("destination_ip") or _str_first(obj, (("data", "dstip"), ("data", "dst_ip"), ("destination_ip",)))
    user = row.get("user_name") or _str_first(obj, (("data", "dstuser"), ("data", "srcuser"), ("user", "name"), ("username",)))
    hostname = row.get("agent_name") or _str_first(obj, (("agent", "name"), ("host", "name"), ("hostname",)))
    protocol = _str_first(obj, (("data", "protocol"), ("protocol",), ("network", "transport"), ("network", "protocol")))
    location = _path(obj, ("GeoLocation",)) or _path(obj, ("geoip",)) or _path(obj, ("location",))
    decoder = _str_first(obj, (("decoder", "name"), ("decoder",)))
    manager = _str_first(obj, (("manager", "name"), ("manager",)))
    event_time = row.get("event_time")
    if isinstance(event_time, datetime) and event_time.tzinfo is None:
        event_time = event_time.replace(tzinfo=timezone.utc)
    return EventRecord(
        event_id=str(row["event_id"]), event_time=event_time,
        agent_id=str(row["agent_id"]) if row.get("agent_id") else None,
        server_id=int(row["server_id"]), source=str(row["source"]), severity=severity,
        rule_id=row.get("rule_id") or _str_first(obj, (("rule", "id"),)),
        rule_level=rule_level,
        rule_description=row.get("rule_description") or _str_first(obj, (("rule", "description"),)),
        event_category=list(category) if category is not None else None,
        source_ip=str(source_ip) if source_ip else None,
        destination_ip=str(destination_ip) if destination_ip else None,
        source_port=src_port, destination_port=dst_port, protocol=protocol,
        hostname=str(hostname) if hostname else None, username=str(user) if user else None,
        location=location, decoder=decoder, manager=manager,
        index_name=row.get("wazuh_index"), wazuh_document_id=row.get("wazuh_document_id"),
        raw_event=source_event,
    )


def _path(value, path):
    for part in path:
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def _str_first(value, paths):
    for path in paths:
        found = _path(value, path)
        if isinstance(found, str) and found:
            return found
    return None


def _int_first(value, paths):
    for path in paths:
        found = _int_or_none(_path(value, path))
        if found is not None and 0 <= found <= 65535:
            return found
    return None


def _int_or_none(value):
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _utc(value: datetime) -> datetime:
    if not isinstance(value, datetime):
        value = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


class _CursorData:
    def __init__(self, data):
        try:
            if data.get("v") != 1 or data["sort"] not in {"asc", "desc"}:
                raise ValueError
            self.event_time = datetime.fromisoformat(data["time"].replace("Z", "+00:00"))
            if self.event_time.tzinfo is None:
                raise ValueError
            self.server_id = int(data["server"])
            self.source = data["source"]
            self.event_id = data["event"]
            self.fingerprint = data["filter"]
            self.sort = data["sort"]
            if self.server_id < 0 or not isinstance(self.source, str) or not self.source:
                raise ValueError
            if not isinstance(self.event_id, str) or not self.event_id or len(self.event_id) > 128:
                raise ValueError
            if not isinstance(self.fingerprint, str) or len(self.fingerprint) != 64:
                raise ValueError
        except (AttributeError, KeyError, TypeError, ValueError):
            raise ValueError("Invalid event cursor") from None


def _fingerprint(query: EventSearchQuery) -> str:
    data = query.model_dump(mode="json", exclude={"cursor", "page_size"})
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _encode_cursor(*, event_time, server_id, source, event_id, query):
    data = {
        "v": 1, "time": _utc(event_time).isoformat(timespec="milliseconds"),
        "server": server_id, "source": source, "event": event_id,
        "sort": query.sort_order, "filter": _fingerprint(query),
    }
    return base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode()).rstrip(b"=").decode()


def _decode_cursor(token: str, query: EventSearchQuery) -> _CursorData:
    try:
        if not token or len(token) > 4096 or any(char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-" for char in token):
            raise ValueError
        data = json.loads(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)))
        cursor = _CursorData(data)
        if cursor.fingerprint != _fingerprint(query) or cursor.sort != query.sort_order:
            raise ValueError
        return cursor
    except (ValueError, TypeError, json.JSONDecodeError):
        raise ValueError("Invalid event cursor or cursor does not match these filters") from None


_PROTOCOL_EXPR = (
    "multiIf(JSONExtractString(payload, 'data', 'protocol') != '', JSONExtractString(payload, 'data', 'protocol'), "
    "JSONExtractString(payload, 'protocol') != '', JSONExtractString(payload, 'protocol'), "
    "JSONExtractString(payload, 'network', 'transport') != '', JSONExtractString(payload, 'network', 'transport'), "
    "JSONExtractString(payload, 'network', 'protocol'))"
)
_SOURCE_PORT_EXPR = (
    "multiIf(JSONExtractString(payload, 'data', 'srcport') != '', JSONExtractString(payload, 'data', 'srcport'), "
    "JSONExtractString(payload, 'data', 'src_port') != '', JSONExtractString(payload, 'data', 'src_port'), "
    "JSONExtractUInt(payload, 'data', 'srcport') > 0, toString(JSONExtractUInt(payload, 'data', 'srcport')), "
    "JSONExtractString(payload, 'source_port'))"
)
_DESTINATION_PORT_EXPR = (
    "multiIf(JSONExtractString(payload, 'data', 'dstport') != '', JSONExtractString(payload, 'data', 'dstport'), "
    "JSONExtractString(payload, 'data', 'dst_port') != '', JSONExtractString(payload, 'data', 'dst_port'), "
    "JSONExtractUInt(payload, 'data', 'dstport') > 0, toString(JSONExtractUInt(payload, 'data', 'dstport')), "
    "JSONExtractString(payload, 'destination_port'))"
)
