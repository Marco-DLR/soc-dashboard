import json, os, platform, socket, sqlite3, time, uuid
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit
import requests

CONFIG_PATH = os.environ.get("SENTINEL_CONFIG", "/etc/sentinel-agent/config.json")
VERSION = "0.1.0"
DEFAULT_MAX_OUTBOX_BYTES = 256 * 1024 * 1024
MIN_OUTBOX_BYTES = 64 * 1024
MAX_BATCH_SIZE = 1000


class OutboxFullError(RuntimeError):
    """Raised without dropping queued events when SQLite reaches its configured cap."""


class AgentPayloadBlockedError(RuntimeError):
    """Raised once when the oldest event is individually rejected and retained."""


def _is_loopback(hostname):
    if hostname.lower().rstrip(".") == "localhost":
        return True
    try:
        return ip_address(hostname).is_loopback
    except ValueError:
        return False


def validate_config(cfg):
    if not isinstance(cfg, dict):
        raise ValueError("Agent configuration must be a JSON object")

    agent_id = cfg.get("agent_id")
    if (not isinstance(agent_id, str) or not agent_id.strip() or len(agent_id) > 64
            or any(ord(c) < 32 for c in agent_id)):
        raise ValueError("agent_id must be a non-empty string of at most 64 characters")
    token = cfg.get("token")
    if not isinstance(token, str) or len(token) < 32 or len(token) > 512 or any(ord(c) < 32 for c in token):
        raise ValueError("token must contain 32 to 512 printable characters")

    api_url = cfg.get("api_url")
    if not isinstance(api_url, str):
        raise ValueError("api_url must be an absolute HTTPS URL")
    try:
        parsed = urlsplit(api_url)
        hostname = parsed.hostname
    except ValueError as exc:
        raise ValueError("api_url is not a valid absolute URL") from exc
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("api_url contains an invalid port") from exc
    if not hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("api_url must include a hostname and must not contain credentials, query, or fragment")
    if parsed.scheme == "https":
        pass
    elif parsed.scheme == "http" and _is_loopback(hostname) and cfg.get("allow_insecure_localhost") is True:
        pass
    elif parsed.scheme == "http":
        raise ValueError("HTTP is allowed only for localhost when allow_insecure_localhost is true")
    else:
        raise ValueError("api_url must use HTTPS")
    if cfg.get("verify_tls", True) is not True:
        raise ValueError("TLS certificate verification cannot be disabled")

    interval = cfg.get("interval_seconds", 15)
    if type(interval) is not int or not 1 <= interval <= 3600:
        raise ValueError("interval_seconds must be an integer from 1 to 3600")
    batch_size = cfg.get("batch_size", 250)
    server_batch_limit = cfg.get("max_batch_size", MAX_BATCH_SIZE)
    if type(server_batch_limit) is not int or not 1 <= server_batch_limit <= MAX_BATCH_SIZE:
        raise ValueError(f"max_batch_size must be an integer from 1 to {MAX_BATCH_SIZE}")
    if type(batch_size) is not int or not 1 <= batch_size <= server_batch_limit:
        raise ValueError("batch_size must be a positive integer no greater than max_batch_size")
    max_batches_per_cycle = cfg.get("max_batches_per_cycle", 10)
    if type(max_batches_per_cycle) is not int or not 1 <= max_batches_per_cycle <= 100:
        raise ValueError("max_batches_per_cycle must be an integer from 1 to 100")

    state_db = cfg.get("state_db", "/var/lib/sentinel-agent/agent.db")
    if not isinstance(state_db, str) or not state_db or "\x00" in state_db or not Path(state_db).is_absolute():
        raise ValueError("state_db must be an absolute filesystem path")
    db_path = Path(state_db)
    if db_path.exists() and not db_path.is_file():
        raise ValueError("state_db must point to a file, not a directory")
    if db_path.parent.exists() and not db_path.parent.is_dir():
        raise ValueError("state_db parent path must be a directory")
    if db_path.parent.exists() and not os.access(db_path.parent, os.W_OK):
        raise ValueError("state_db parent directory is not writable by the agent user")
    if db_path.exists() and not os.access(db_path, os.W_OK):
        raise ValueError("state_db is not writable by the agent user")

    max_outbox_bytes = cfg.get("max_outbox_bytes", DEFAULT_MAX_OUTBOX_BYTES)
    if type(max_outbox_bytes) is not int or not MIN_OUTBOX_BYTES <= max_outbox_bytes <= 4 * 1024**3:
        raise ValueError(f"max_outbox_bytes must be between {MIN_OUTBOX_BYTES} and 4294967296")

    sources = cfg.get("sources", [])
    if not isinstance(sources, list) or len(sources) > 64:
        raise ValueError("sources must be a list containing at most 64 entries")
    names = set()
    for source in sources:
        if not isinstance(source, dict):
            raise ValueError("each source must be an object")
        name, source_path = source.get("name"), source.get("path")
        if not isinstance(name, str) or not name.strip() or len(name) > 80 or name in names:
            raise ValueError("source names must be unique non-empty strings of at most 80 characters")
        names.add(name)
        if not isinstance(source_path, str) or not source_path or "\x00" in source_path or not Path(source_path).is_absolute():
            raise ValueError(f"source {name!r} path must be an absolute filesystem path")
        path = Path(source_path)
        if path.exists() and not path.is_file():
            raise ValueError(f"source {name!r} path must point to a file")
        if path.exists() and not os.access(path, os.R_OK):
            raise ValueError(f"source {name!r} path is not readable by the agent user")
        if source.get("format", "jsonl") != "jsonl":
            raise ValueError(f"source {name!r} uses an unsupported format; only jsonl is supported")
        if type(source.get("enabled", True)) is not bool:
            raise ValueError(f"source {name!r} enabled must be a boolean")

    return cfg

def now():
    return datetime.now(timezone.utc).isoformat()

class Agent:
    def __init__(self, cfg):
        self.cfg = validate_config(cfg)
        self.agent_id = cfg["agent_id"]
        self.base = cfg["api_url"].rstrip("/")
        self.headers = {"X-Agent-ID": self.agent_id, "X-Agent-Token": cfg["token"]}
        dbpath = Path(cfg.get("state_db", "/var/lib/sentinel-agent/agent.db"))
        dbpath.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(dbpath)
        self.max_outbox_bytes = cfg.get("max_outbox_bytes", DEFAULT_MAX_OUTBOX_BYTES)
        self.db.execute("CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY, event_id TEXT UNIQUE, body TEXT, created_at TEXT, blocked INTEGER NOT NULL DEFAULT 0)")
        outbox_columns = {row[1] for row in self.db.execute("PRAGMA table_info(outbox)")}
        if "blocked" not in outbox_columns:
            self.db.execute("ALTER TABLE outbox ADD COLUMN blocked INTEGER NOT NULL DEFAULT 0")
        self.db.execute("CREATE TABLE IF NOT EXISTS cursors (source TEXT PRIMARY KEY, inode INTEGER, offset INTEGER)")
        self.db.commit()
        page_size = self.db.execute("PRAGMA page_size").fetchone()[0]
        page_limit = self.max_outbox_bytes // page_size
        page_count = self.db.execute("PRAGMA page_count").fetchone()[0]
        if page_count > page_limit:
            self.db.close()
            raise ValueError("Existing SQLite state exceeds max_outbox_bytes; increase the limit to preserve queued events")
        self.db.execute(f"PRAGMA max_page_count={page_limit}")
        self.http = requests.Session()
        self.http.verify = True

    def post(self, url, **kwargs):
        # Never forward the custom agent token header through an HTTP redirect.
        response = self.http.post(url, allow_redirects=False, **kwargs)
        if 300 <= response.status_code < 400:
            raise requests.RequestException("API redirects are refused to protect agent credentials")
        return response

    def enqueue(self, event):
        body = json.dumps(event, separators=(",", ":"), ensure_ascii=False)
        try:
            self.db.execute("INSERT OR IGNORE INTO outbox(event_id,body,created_at) VALUES(?,?,?)",
                            (event["event_id"], body, now()))
            self.db.commit()
        except sqlite3.OperationalError as exc:
            self.db.rollback()
            if "full" in str(exc).lower():
                raise OutboxFullError("SQLite outbox reached max_outbox_bytes; queued events were retained") from exc
            raise

    def collect_jsonl(self, source):
        path = Path(source["path"])
        if not path.exists():
            return
        try:
            st = path.stat()
            row = self.db.execute("SELECT inode,offset FROM cursors WHERE source=?", (source["name"],)).fetchone()
            inode, offset = (st.st_ino, 0) if row is None or row[0] != st.st_ino else row
            with path.open("rb") as f:
                f.seek(offset)
                while True:
                    start = f.tell()
                    line = f.readline()
                    if not line:
                        break
                    # No consumir una última línea incompleta: puede seguir escribiéndose.
                    if not line.endswith(b"\n"):
                        f.seek(start)
                        break
                    try:
                        raw = json.loads(line.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        # Línea completa pero inválida: avanzar para no bloquear el cursor.
                        offset = f.tell()
                        continue
                    event_id = str(uuid.uuid5(uuid.NAMESPACE_URL,
                        f"{self.agent_id}:{source['name']}:{st.st_ino}:{start}"))
                    alert = raw.get("alert", {})
                    sev = alert.get("severity")
                    severity = "high" if sev == 1 else "medium" if sev == 2 else "low"
                    self.enqueue({
                        "event_id": event_id, "source": source["name"],
                        "event_type": raw.get("event_type", "event"),
                        "severity": severity, "event_time": raw.get("timestamp", now()),
                        "payload": raw
                    })
                    offset = f.tell()
            self.db.execute(
                "INSERT INTO cursors(source,inode,offset) VALUES(?,?,?) "
                "ON CONFLICT(source) DO UPDATE SET inode=excluded.inode,offset=excluded.offset",
                (source["name"], st.st_ino, offset))
            self.db.commit()
        except PermissionError:
            print(f"[WARN] No permission to read {path}", flush=True)
        except OSError as exc:
            print(f"[WARN] Read error {path}: {exc}", flush=True)

    def heartbeat(self):
        self.post(self.base + "/api/v1/agents/heartbeat", headers=self.headers,
            json={"version": VERSION, "hostname": socket.gethostname()}, timeout=10).raise_for_status()
        self.post(self.base + "/api/v1/agents/inventory", headers=self.headers,
            json={"hostname": socket.gethostname(),
                  "operating_system": platform.platform(),
                  "architecture": platform.machine(),
                  "facts": {"python": platform.python_version(), "cpu_count": os.cpu_count()}},
            timeout=10).raise_for_status()

    def flush(self):
        size = min(self.cfg.get("batch_size", 250), getattr(self, "_batch_size_hint", self.cfg.get("batch_size", 250)))
        max_batches = self.cfg.get("max_batches_per_cycle", 10)
        acknowledged_batches = 0

        while acknowledged_batches < max_batches:
            rows = self.db.execute(
                "SELECT event_id,body,blocked FROM outbox ORDER BY id LIMIT ?", (size,)
            ).fetchall()
            if not rows or rows[0][2]:
                return

            pending = rows
            while pending and acknowledged_batches < max_batches:
                if pending[0][2]:
                    return
                batch = pending[:size]
                response = self.post(self.base + "/api/v1/agents/events", headers=self.headers,
                                     json={"events": [json.loads(row[1]) for row in batch]}, timeout=30)
                if response.status_code == 413:
                    if len(batch) == 1:
                        self.db.execute("UPDATE outbox SET blocked=1 WHERE event_id=?", (batch[0][0],))
                        self.db.commit()
                        raise AgentPayloadBlockedError(
                            "A single event was rejected with HTTP 413; it remains in the outbox and blocks later events to preserve FIFO order"
                        )
                    size = max(1, len(batch) // 2)
                    self._batch_size_hint = size
                    continue

                response.raise_for_status()
                acknowledgment = response.json()
                if (not isinstance(acknowledgment, dict)
                        or acknowledgment.get("status") != "accepted"
                        or acknowledgment.get("accepted") != len(batch)):
                    raise requests.RequestException("API did not acknowledge the complete event batch")
                self.db.executemany("DELETE FROM outbox WHERE event_id=?", [(row[0],) for row in batch])
                self.db.commit()
                acknowledged_batches += 1
                pending = pending[len(batch):]

    def cycle(self):
        for src in self.cfg.get("sources", []):
            if src.get("enabled", True) and src.get("format") == "jsonl":
                try:
                    self.collect_jsonl(src)
                except OutboxFullError as exc:
                    print(f"[WARN] {exc}", flush=True)
                    break
        # Still flush already queued records so a full outbox can recover after ACK.
        self.flush()
        self.heartbeat()

    def run(self):
        while True:
            try:
                self.cycle()
            except AgentPayloadBlockedError as exc:
                print(f"[ERROR] {exc}", flush=True)
            except requests.RequestException as exc:
                print(f"[WARN] API unavailable; outbox retained: {exc}", flush=True)
            except Exception as exc:
                print(f"[ERROR] Agent cycle: {exc}", flush=True)
            time.sleep(int(self.cfg.get("interval_seconds", 15)))

def main():
    with open(CONFIG_PATH, encoding="utf-8") as f:
        Agent(json.load(f)).run()

if __name__ == "__main__":
    main()
