from datetime import datetime
from typing import Any

from app.integrations.wazuh.indexer.client import WazuhIndexerClient
from app.integrations.wazuh.indexer.exceptions import IndexerProtocolError
from app.integrations.wazuh.indexer.schemas import AlertPage, AlertQuery, IndexerInfo, WazuhAlert


class WazuhIndexerService:
    """Build bounded OpenSearch queries and normalize only requested alert hits."""

    def __init__(self, client: WazuhIndexerClient, *, max_range_days: int = 31,
                 page_size_max: int = 500, pit_keep_alive: str = "1m"):
        self.client = client
        self.max_range_days = max_range_days
        self.page_size_max = min(page_size_max, 500)
        self.pit_keep_alive = pit_keep_alive

    def availability(self) -> IndexerInfo:
        response = self.client.availability()
        version = response.get("version", {})
        return IndexerInfo(
            cluster_name=response.get("cluster_name"),
            node_name=response.get("name"),
            reported_version=version.get("number") if isinstance(version, dict) else None,
            tagline=response.get("tagline"),
        )

    def alerts(self, query: AlertQuery, *, page_size: int = 100,
               pit_id: str | None = None,
               search_after: list[Any] | None = None) -> AlertPage:
        if not 1 <= page_size <= self.page_size_max:
            raise ValueError(f"page_size must be between 1 and {self.page_size_max}")
        if (query.date_to - query.date_from).total_seconds() > self.max_range_days * 86400:
            raise ValueError(f"Alert time range exceeds {self.max_range_days} days")
        if search_after is not None and (
            pit_id is None or len(search_after) != 3
            or not all(_valid_sort_value(value) for value in search_after)
        ):
            raise ValueError("search_after requires a PIT id and timestamp/event-id sort values")
        if pit_id is None:
            pit_id = self.client.open_point_in_time(self.pit_keep_alive)

        body: dict[str, Any] = {
            "size": page_size,
            "track_total_hits": 10000,
            "query": {"bool": {"filter": _filters(query)}},
            # `id` is the Wazuh alert event id, mapped as keyword by the 4.x template.
            # `_id` is returned separately but OpenSearch does not support sorting it efficiently.
            "sort": [
                {"timestamp": {"order": query.sort_order, "unmapped_type": "date"}},
                {"id": {"order": "asc", "unmapped_type": "keyword", "missing": "_last"}},
                {"_index": {"order": "asc"}},
            ],
            "pit": {"id": pit_id, "keep_alive": self.pit_keep_alive},
            "_source": True,
        }
        if search_after is not None:
            body["search_after"] = search_after

        response = self.client.search(body)
        hits_obj = response.get("hits")
        if not isinstance(hits_obj, dict) or not isinstance(hits_obj.get("hits"), list):
            raise IndexerProtocolError("Wazuh Indexer search response is incomplete")
        raw_hits = hits_obj["hits"]
        items = [_normalize_hit(hit) for hit in raw_hits if isinstance(hit, dict)]
        total_obj = hits_obj.get("total", 0)
        if isinstance(total_obj, dict):
            total = total_obj.get("value", 0)
            relation = total_obj.get("relation", "eq")
        else:
            total, relation = total_obj, "eq"
        if not isinstance(total, int):
            total = 0
        last_sort = raw_hits[-1].get("sort") if raw_hits and isinstance(raw_hits[-1], dict) else None
        last_source = raw_hits[-1].get("_source", {}) if raw_hits and isinstance(raw_hits[-1], dict) else {}
        has_event_id = isinstance(last_source, dict) and isinstance(last_source.get("id"), str)
        sort_keys = [tuple(hit["sort"]) for hit in raw_hits if isinstance(hit, dict) and isinstance(hit.get("sort"), list)]
        page_has_sort_ties = len(sort_keys) != len(set(sort_keys))
        next_search_after = (
            last_sort if len(raw_hits) == page_size and has_event_id
            and isinstance(last_sort, list) and len(last_sort) == 3
            and all(_valid_sort_value(value) for value in last_sort)
            and not page_has_sort_ties
            else None
        )
        return AlertPage(
            items=items, total=total, total_relation=relation,
            pit_id=response.get("pit_id", pit_id), next_search_after=next_search_after,
            pagination_warning=("Non-unique Wazuh sort values in this page; cursor withheld to avoid skipping repeated alerts."
                                if page_has_sort_ties else None),
        )


def _valid_sort_value(value: Any) -> bool:
    # OpenSearch may serialize date sort values as epoch milliseconds.
    return isinstance(value, (str, int, float)) and not isinstance(value, bool)


def build_wazuh_indexer_service(settings) -> WazuhIndexerService:
    return WazuhIndexerService(
        WazuhIndexerClient.from_settings(settings),
        max_range_days=settings.wazuh_indexer_max_range_days,
    )


def _filters(query: AlertQuery) -> list[dict[str, Any]]:
    filters: list[dict[str, Any]] = [
        {"range": {"timestamp": {"gte": query.date_from.isoformat(), "lte": query.date_to.isoformat()}}}
    ]
    if query.agent_id:
        filters.append({"term": {"agent.id": query.agent_id}})
    if query.rule_id:
        filters.append({"term": {"rule.id": query.rule_id}})
    if query.category:
        filters.append({"term": {"rule.groups": query.category}})
    if query.rule_level_min is not None or query.rule_level_max is not None:
        levels: dict[str, int] = {}
        if query.rule_level_min is not None:
            levels["gte"] = query.rule_level_min
        if query.rule_level_max is not None:
            levels["lte"] = query.rule_level_max
        filters.append({"range": {"rule.level": levels}})
    for value, fields in (
        (query.source_ip, ("data.srcip", "srcip")),
        (query.destination_ip, ("data.dstip", "dstip")),
    ):
        if value:
            filters.append({"bool": {"should": [{"term": {field: value}} for field in fields], "minimum_should_match": 1}})
    return filters


def _normalize_hit(hit: dict[str, Any]) -> WazuhAlert:
    source = hit.get("_source") if isinstance(hit.get("_source"), dict) else {}
    agent = _object(source.get("agent"))
    rule = _object(source.get("rule"))
    data = _object(source.get("data"))
    categories = rule.get("groups")
    if isinstance(categories, str):
        categories = [categories]
    elif not isinstance(categories, list):
        categories = None
    elif not all(isinstance(category, str) for category in categories):
        categories = [category for category in categories if isinstance(category, str)]
    user = data.get("dstuser") or data.get("srcuser")
    if user is None:
        user = _object(source.get("user")).get("name")
    document_id = hit.get("_id")
    if not isinstance(document_id, str) or not document_id:
        raise IndexerProtocolError("Wazuh Indexer hit is missing its document id")
    return WazuhAlert(
        event_id=_optional_str(source.get("id")),
        wazuh_document_id=document_id,
        wazuh_index=_optional_str(hit.get("_index")),
        agent_id=_optional_str(agent.get("id")),
        agent_name=_optional_str(agent.get("name")),
        event_time=_optional_date(source.get("timestamp")),
        ingestion_time=_optional_date(source.get("@timestamp")),
        rule_id=_optional_str(rule.get("id")),
        rule_level=rule.get("level") if isinstance(rule.get("level"), int) else None,
        rule_description=_optional_str(rule.get("description")),
        source_ip=_optional_str(data.get("srcip") or data.get("src_ip") or source.get("srcip")),
        destination_ip=_optional_str(data.get("dstip") or data.get("dst_ip") or source.get("dstip")),
        user=_optional_str(user),
        category=categories,
        raw_event=source,
    )


def _object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _optional_str(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _optional_date(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
