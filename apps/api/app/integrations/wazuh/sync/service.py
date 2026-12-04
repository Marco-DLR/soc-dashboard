from datetime import datetime, timedelta, timezone
from contextlib import contextmanager
import time
from typing import Callable

from sqlalchemy.orm import Session
from sqlalchemy import text

from app.integrations.wazuh.indexer.exceptions import (
    IndexerPitExpired, IndexerTimeoutError, IndexerUnavailableError,
)
from app.integrations.wazuh.indexer.schemas import AlertQuery
from app.integrations.wazuh.indexer.service import WazuhIndexerService
from app.integrations.wazuh.sync.exceptions import WazuhSyncConfigurationError, WazuhSyncPaginationError
from app.integrations.wazuh.sync.schemas import SyncResult, SyncStatus
from app.integrations.wazuh.sync.transform import to_clickhouse_row
from app.models import WazuhSyncRun, WazuhSyncState, utcnow


SOURCE = "wazuh_indexer"
INDEX_PATTERN = "wazuh-alerts-*"


class WazuhSyncService:
    """Bounded, resumable sync. The watermark commits only after ClickHouse confirms."""

    def __init__(self, db: Session, indexer: WazuhIndexerService,
                 insert_batch: Callable[[list[dict]], int], *,
                 initial_history_days: int = 1, overlap_seconds: int = 300,
                 page_size: int = 250, max_retries: int = 2,
                 now: Callable[[], datetime] = utcnow,
                 sleep: Callable[[float], None] = time.sleep):
        if not 1 <= initial_history_days <= 31:
            raise ValueError("initial_history_days must be between 1 and 31")
        if not 0 <= overlap_seconds <= 86400:
            raise ValueError("overlap_seconds must be between 0 and 86400")
        if not 1 <= page_size <= 500:
            raise ValueError("page_size must be between 1 and 500")
        if not 0 <= max_retries <= 5:
            raise ValueError("max_retries must be between 0 and 5")
        self.db = db
        self.indexer = indexer
        self.insert_batch = insert_batch
        self.initial_history_days = initial_history_days
        self.overlap = timedelta(seconds=overlap_seconds)
        self.page_size = page_size
        self.max_retries = max_retries
        self.now = now
        self.sleep = sleep

    def status(self) -> SyncStatus:
        state = self._state()
        return SyncStatus(
            source=state.source, index_pattern=state.index_pattern, watermark=_database_utc_or_none(state.watermark),
            last_success_at=_database_utc_or_none(state.last_success_at), status=state.status,
            last_error_code=state.last_error_code, events_processed=state.events_processed,
            events_inserted=state.events_inserted, events_reprocessed=state.events_reprocessed,
        )

    def run(self, *, date_from: datetime | None = None, date_to: datetime | None = None) -> SyncResult:
        with self._run_lock():
            return self._run_locked(date_from=date_from, date_to=date_to)

    def _run_locked(self, *, date_from: datetime | None = None, date_to: datetime | None = None) -> SyncResult:
        now = _utc(self.now())
        end = _utc(date_to) if date_to else now
        state = self._state(create=True)
        prior_watermark = _database_utc_or_none(state.watermark)
        start = _utc(date_from) if date_from else (
            prior_watermark - self.overlap if prior_watermark else end - timedelta(days=self.initial_history_days)
        )
        if start >= end:
            raise WazuhSyncConfigurationError("Synchronization start must precede its end")
        if end - start > timedelta(days=self.indexer.max_range_days):
            raise WazuhSyncConfigurationError("Synchronization range exceeds the configured Indexer limit")

        run = WazuhSyncRun(
            source=SOURCE, index_pattern=INDEX_PATTERN, started_at=now, status="running",
            window_from=start, window_to=end,
        )
        state.status = "running"
        state.last_error_code = None
        state.updated_at = now
        self.db.add(run)
        self.db.commit()
        self.db.refresh(run)

        processed = inserted = reprocessed = 0
        progress = {"processed": 0, "inserted": 0, "reprocessed": 0}

        def save_progress(done: int, written: int, replayed: int) -> None:
            progress.update(processed=done, inserted=written, reprocessed=replayed)
            run.events_processed = done
            run.events_inserted = written
            run.events_reprocessed = replayed
            self.db.commit()

        try:
            processed, inserted, reprocessed = self._scan_window(
                start, end, prior_watermark, on_progress=save_progress,
            )
            finished = _utc(self.now())
            # The durable high-water mark advances only after every ClickHouse batch
            # returned successfully. PostgreSQL and ClickHouse are not one transaction.
            checkpoint = max(prior_watermark, end) if prior_watermark else end
            state.watermark = checkpoint
            state.last_success_at = finished
            state.status = "idle"
            state.last_error_code = None
            state.events_processed = processed
            state.events_inserted = inserted
            state.events_reprocessed = reprocessed
            state.updated_at = finished
            run.status = "succeeded"
            run.finished_at = finished
            run.events_processed = processed
            run.events_inserted = inserted
            run.events_reprocessed = reprocessed
            self.db.commit()
            return SyncResult(
                status="succeeded", window_from=start, window_to=end, events_processed=processed,
                events_inserted=inserted, events_reprocessed=reprocessed, watermark=checkpoint, run_id=run.id,
            )
        except Exception as exc:
            self.db.rollback()
            failed_at = _utc(self.now())
            state = self._state(create=True)
            state.status = "failed"
            state.last_error_code = _safe_error_code(exc)
            state.updated_at = failed_at
            run = self.db.get(WazuhSyncRun, run.id)
            if run:
                run.status = "failed"
                run.finished_at = failed_at
                run.events_processed = progress["processed"]
                run.events_inserted = progress["inserted"]
                run.events_reprocessed = progress["reprocessed"]
                run.error_code = _safe_error_code(exc)
            self.db.commit()
            raise

    @contextmanager
    def _run_lock(self):
        # Session-scoped advisory lock serializes multiple CLI invocations on PostgreSQL.
        # SQLite unit tests use a single process and skip the PostgreSQL-specific lock.
        if self.db.get_bind().dialect.name != "postgresql":
            yield
            return
        lock_id = 741928164
        lock_connection = self.db.get_bind().connect()
        acquired = False
        try:
            acquired = bool(lock_connection.execute(
                text("SELECT pg_try_advisory_lock(:lock_id)"), {"lock_id": lock_id},
            ).scalar())
            lock_connection.commit()
            if not acquired:
                raise WazuhSyncConfigurationError("A Wazuh synchronization is already running")
            yield
        finally:
            if acquired:
                try:
                    lock_connection.execute(text("SELECT pg_advisory_unlock(:lock_id)"),
                                            {"lock_id": lock_id})
                    lock_connection.commit()
                except Exception:
                    lock_connection.rollback()
            lock_connection.close()

    def _scan_window(self, start: datetime, end: datetime,
                     prior_watermark: datetime | None,
                     on_progress: Callable[[int, int, int], None] | None = None) -> tuple[int, int, int]:
        query = AlertQuery(date_from=start, date_to=end)
        processed = inserted = reprocessed = 0
        for restart in range(self.max_retries + 1):
            pit_id = None
            cursor = None
            seen_cursors: set[tuple] = set()
            try:
                while True:
                    page = self._retry_indexer(lambda: self.indexer.alerts(
                        query, page_size=self.page_size, pit_id=pit_id, search_after=cursor,
                    ))
                    pit_id = page.pit_id or pit_id
                    rows = [to_clickhouse_row(alert, ingested_at=_utc(self.now())) for alert in page.items]
                    if rows:
                        def retry_batch(rows=rows):
                            nonlocal reprocessed
                            reprocessed += len(rows)
                            if on_progress:
                                on_progress(processed, inserted, reprocessed)

                        acknowledged = self._retry(
                            lambda rows=rows: self.insert_batch(rows), on_retry=retry_batch,
                        )
                        if acknowledged != len(rows):
                            raise RuntimeError("ClickHouse did not confirm the complete Wazuh batch")
                        processed += len(rows)
                        inserted += acknowledged
                        if prior_watermark is not None:
                            reprocessed += sum(
                                1 for alert in page.items
                                if alert.event_time is not None and _utc(alert.event_time) <= prior_watermark
                            )
                        if on_progress:
                            on_progress(processed, inserted, reprocessed)
                    next_cursor = page.next_search_after
                    if next_cursor is None:
                        if len(page.items) >= self.page_size:
                            raise WazuhSyncPaginationError("Indexer page cannot be continued without risking skipped events")
                        return processed, inserted, reprocessed
                    cursor_key = tuple(next_cursor)
                    if cursor_key in seen_cursors:
                        raise WazuhSyncPaginationError("Indexer repeated a pagination cursor")
                    seen_cursors.add(cursor_key)
                    cursor = next_cursor
            except IndexerPitExpired:
                if restart >= self.max_retries:
                    raise
                # Restart the full bounded window from its start. Earlier ClickHouse
                # batches are safe to replay because the event key is deterministic.
                reprocessed += processed
                if on_progress:
                    on_progress(processed, inserted, reprocessed)
                continue
            finally:
                if pit_id:
                    try:
                        self.indexer.client.close_point_in_time(pit_id)
                    except Exception:
                        # PITs have a short server-side keep-alive; cleanup failure must
                        # not turn confirmed storage into an uncommitted checkpoint.
                        pass
        return processed, inserted, reprocessed

    def _retry(self, operation, *, on_retry=None):
        for attempt in range(self.max_retries + 1):
            try:
                return operation()
            except (IndexerTimeoutError, IndexerUnavailableError):
                if attempt >= self.max_retries:
                    raise
                if on_retry:
                    on_retry()
                self.sleep(0.1 * (2 ** attempt))
            except Exception:
                # A ClickHouse insert may have committed before the client lost its
                # response. Retrying the exact batch is required and is idempotent.
                if attempt >= self.max_retries:
                    raise
                if on_retry:
                    on_retry()
                self.sleep(0.1 * (2 ** attempt))

    def _retry_indexer(self, operation):
        for attempt in range(self.max_retries + 1):
            try:
                return operation()
            except IndexerPitExpired:
                raise
            except (IndexerTimeoutError, IndexerUnavailableError):
                if attempt >= self.max_retries:
                    raise
                self.sleep(0.1 * (2 ** attempt))

    def _state(self, *, create: bool = False) -> WazuhSyncState:
        state = self.db.query(WazuhSyncState).filter_by(source=SOURCE, index_pattern=INDEX_PATTERN).first()
        if state is None and create:
            state = WazuhSyncState(source=SOURCE, index_pattern=INDEX_PATTERN, status="idle")
            self.db.add(state)
            self.db.commit()
            self.db.refresh(state)
        if state is None:
            # Status is useful before the first run and doesn't persist an empty row.
            return WazuhSyncState(
                source=SOURCE, index_pattern=INDEX_PATTERN, status="idle",
                events_processed=0, events_inserted=0, events_reprocessed=0,
            )
        return state


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise WazuhSyncConfigurationError("Synchronization dates must include a timezone")
    return value.astimezone(timezone.utc)


def _utc_or_none(value: datetime | None) -> datetime | None:
    return _utc(value) if value else None


def _database_utc_or_none(value: datetime | None) -> datetime | None:
    # SQLite drops timezone metadata for DateTime(timezone=True); interpret stored
    # naive values as UTC, matching the PostgreSQL timestamptz contract.
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _safe_error_code(exc: Exception) -> str:
    # Store only a stable class code, never exception text or remote response bodies.
    return type(exc).__name__[:50]
