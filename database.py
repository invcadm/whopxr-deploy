"""
Plan-based system backed by MySQL on Railway.
All functions are synchronous — callers wrap with asyncio.to_thread if needed.
"""

import os
import time
import secrets
import string
import json
import logging
from datetime import datetime, timezone
from urllib.parse import urlparse

import pymysql
from pymysql.cursors import DictCursor

import re
import sqlite3
import threading

logger = logging.getLogger(__name__)

# Set True when no MySQL server is reachable; all calls then go to a local
# SQLite file instead. Toggled by _parse_url/_maybe_fallback.
_USE_SQLITE = False
_SQLITE_PATH = os.getenv(
    "LOCAL_SQLITE_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "local.db"),
)

_UPSERT_TARGETS = {
    "plans": "plan_key",
    "premium_users": "user_id",
    "bot_settings": "skey",
}


def _translate(query: str) -> str:
    q = query
    if "AUTO_INCREMENT" in q:
        q = re.sub(r"BIGINT AUTO_INCREMENT PRIMARY KEY", "INTEGER PRIMARY KEY AUTOINCREMENT", q)
        q = re.sub(r"AUTO_INCREMENT", "AUTOINCREMENT", q)
    if re.search(r"\bJSON\b", q):
        q = re.sub(r"\bJSON\b", "TEXT", q)
    q = q.replace("FOR UPDATE", "")
    q = q.replace("%s", "?")
    # SQLite can't take inline INDEX/UNIQUE KEY clauses in CREATE TABLE; they
    # are stripped here and re-created by _SqliteCursor._emit_inline_indexes.
    q = re.sub(r",?\s*UNIQUE KEY\s+\w+\s*\([^)]*\)", "", q)
    q = re.sub(r",?\s*(?:UNIQUE\s+)?(?:KEY|INDEX)\s+\w+\s*\([^)]*\)", "", q)
    q = re.sub(r",\s*\)", ")", q)
    if "INSERT IGNORE" in q:
        q = q.replace("INSERT IGNORE", "INSERT OR IGNORE")
    m = re.search(r"INSERT INTO\s+`?(\w+)`?", q)
    if "ON DUPLICATE KEY UPDATE" in q and m:
        target = _UPSERT_TARGETS.get(m.group(1))
        dup = re.search(r"ON DUPLICATE KEY UPDATE\s+(.+)$", q, re.S)
        if target and dup:
            # Keep the trailing "col=?" placeholders so the original arg list
            # (which re-passes those values) still binds 1:1.
            sets = dup.group(1).strip()
            q = re.sub(
                r"ON DUPLICATE KEY UPDATE\s+.+$",
                f"ON CONFLICT({target}) DO UPDATE SET {sets}",
                q,
                flags=re.S,
            )
    return q


class _SqliteCursor:
    def __init__(self, cur: sqlite3.Cursor):
        self._cur = cur
        self.lastrowid = cur.lastrowid

    def execute(self, query, args=None):
        try:
            if args is None:
                self._cur.execute(_translate(query))
            else:
                self._cur.execute(_translate(query), args)
            self._emit_inline_indexes(query)
        except sqlite3.Error as exc:
            raise pymysql.OperationalError(0, str(exc)) from exc
        self.lastrowid = self._cur.lastrowid
        return self._cur.rowcount

    def _emit_inline_indexes(self, original: str):
        if not original.lstrip().upper().startswith("CREATE TABLE"):
            return
        tm = re.search(r"CREATE TABLE IF NOT EXISTS\s+(\w+)", original, re.I)
        if not tm:
            return
        table = tm.group(1)
        for um in re.finditer(r"UNIQUE KEY\s+(\w+)\s*\(([^)]*)\)", original, re.I):
            self._cur.execute(
                f"CREATE UNIQUE INDEX IF NOT EXISTS {um.group(1)} ON {table} ({um.group(2)})"
            )
        for im in re.finditer(r"(?<!UNIQUE )KEY\s+(\w+)\s*\(([^)]*)\)|(?<!UNIQUE )INDEX\s+(\w+)\s*\(([^)]*)\)", original, re.I):
            name = im.group(1) or im.group(3)
            cols = im.group(2) or im.group(4)
            self._cur.execute(
                f"CREATE INDEX IF NOT EXISTS {name} ON {table} ({cols})"
            )

    def executemany(self, query, args_list):
        try:
            self._cur.executemany(_translate(query), args_list)
        except sqlite3.Error as exc:
            raise pymysql.OperationalError(0, str(exc)) from exc

    def fetchone(self):
        row = self._cur.fetchone()
        return dict(row) if row is not None else None

    def fetchall(self):
        return [dict(r) for r in self._cur.fetchall()]

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self._cur.close()
        return False


class _SqliteConn:
    """Mimics the pymysql Connection surface used by this module."""

    def __init__(self):
        self._conn = sqlite3.connect(
            _SQLITE_PATH, timeout=30, check_same_thread=False, isolation_level=None
        )
        self._conn.row_factory = sqlite3.Row
        try:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA busy_timeout=30000")
        except sqlite3.Error:
            pass

    def cursor(self):
        return _SqliteCursor(self._conn.cursor())

    def autocommit(self, value):
        self._conn.isolation_level = None if value else "DEFERRED"

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def ping(self, reconnect=False):
        try:
            self._conn.execute("SELECT 1")
        except sqlite3.Error as exc:
            raise pymysql.OperationalError(0, str(exc)) from exc

    def close(self):
        try:
            self._conn.close()
        except Exception:
            pass

MYSQL_URL = os.getenv("MYSQL_URL", "")

KEY_PREFIX = "Null-"
KEY_RANDOM_LEN = 6

# Legacy MySQL (pre-2026-08 Railway plugin). Used once by _migrate_legacy_once
# to pull existing data into the current MYSQL_URL database.
LEGACY_MYSQL_URL = os.getenv("LEGACY_MYSQL_URL", "")

LOCAL_MYSQL_URL = os.getenv(
    "LOCAL_MYSQL_URL",
    "mysql://root:@127.0.0.1:3306/railway",
)

DEFAULT_PLANS = {
    "1": {"name": "Basic",    "days": 7,  "workers": 3, "credits": 1000, "price": "$5"},
    "2": {"name": "Standard", "days": 15, "workers": 5, "credits": 2500, "price": "$10"},
    "3": {"name": "Premium",  "days": 30, "workers": 8, "credits": 4000, "price": "$20"},
}

# ---------------------------------------------------------------------------
# Connection helpers
# ---------------------------------------------------------------------------

_conn_kwargs: dict | None = None
_active_url: str | None = None


def _kwargs_for(url: str) -> dict:
    parsed = urlparse(url)
    return {
        "host": parsed.hostname,
        "port": parsed.port or 3306,
        "user": parsed.username,
        "password": parsed.password,
        "database": parsed.path.lstrip("/"),
        "charset": "utf8mb4",
        "cursorclass": DictCursor,
        "connect_timeout": 10,
        "read_timeout": 30,
        "write_timeout": 30,
        "autocommit": True,
    }


def _probe(url: str) -> bool:
    try:
        kw = _kwargs_for(url)
        kw["connect_timeout"] = 5
        c = pymysql.connect(**kw)
        c.close()
        return True
    except Exception:
        return False


def _parse_url() -> dict:
    global _conn_kwargs, _active_url
    if _conn_kwargs is not None:
        return _conn_kwargs
    if _probe(MYSQL_URL):
        _active_url = MYSQL_URL
        logger.info("DB: using primary MYSQL_URL")
    elif LOCAL_MYSQL_URL and _probe(LOCAL_MYSQL_URL):
        _active_url = LOCAL_MYSQL_URL
        logger.warning("DB: primary MYSQL_URL unreachable, falling back to LOCAL_MYSQL_URL (%s)", LOCAL_MYSQL_URL)
    else:
        global _USE_SQLITE
        _USE_SQLITE = True
        _active_url = None
        logger.warning("DB: no MySQL reachable, using local SQLite at %s", _SQLITE_PATH)
    _conn_kwargs = None if _USE_SQLITE else _kwargs_for(_active_url)
    return _conn_kwargs


import threading
import queue

# Max idle connections kept for reuse. The pool grows elastically beyond this
# under burst load (extra connections are opened on demand and closed on return
# once the idle pool is full), so this is a "warm cache" size, not a hard cap.
_pool_size = int(os.getenv("DB_POOL_SIZE", "30"))
_pool: queue.Queue | None = None
_pool_lock = threading.Lock()

# ponytail: a pooled connection is pinged only once it has been idle for this
# long. The DB is reached through Railway's public TCP proxy, so pinging on
# every checkout adds a full round-trip (~15-60ms) on top of the query itself
# and doubles the round-trips of _exec under load.
_CONN_PING_IDLE_AFTER = 30.0


def _init_pool():
    global _pool
    if _pool is not None:
        return
    with _pool_lock:
        if _pool is not None:
            return
        p: queue.Queue = queue.Queue(maxsize=_pool_size)
        # Pre-open a warm batch; the rest are created lazily on demand so startup
        # doesn't stall opening dozens of TCP connections to a remote MySQL.
        for _ in range(min(10, _pool_size)):
            try:
                p.put_nowait(_SqliteConn() if _USE_SQLITE else pymysql.connect(**_parse_url()))
            except Exception:
                break
        _pool = p


def _get_conn() -> pymysql.Connection:
    """Get a connection from the pool, creating one on demand if the pool is empty.

    Pooled checkouts are pinged only after _CONN_PING_IDLE_AFTER idle: that
    still catches a connection silently dropped proxy-side, but a busy lane
    pays query RTT alone. Connections created right here skip the ping.
    """
    _init_pool()
    try:
        conn = _pool.get_nowait()
    except queue.Empty:
        return _SqliteConn() if _USE_SQLITE else pymysql.connect(**_parse_url())
    idle_ts = getattr(conn, "_st_idle_ts", None)
    if idle_ts is None or time.monotonic() - idle_ts <= _CONN_PING_IDLE_AFTER:
        return conn
    # Idle pooled connections can be silently dropped proxy-side; a ping here
    # avoids a full retry cycle when the peer is gone.
    try:
        conn.ping(reconnect=False)
    except (pymysql.OperationalError, pymysql.InterfaceError, OSError):
        try:
            conn.close()
        except Exception:
            pass
        return _SqliteConn() if _USE_SQLITE else pymysql.connect(**_parse_url())
    return conn


def _put_conn(conn):
    """Return a connection to the idle pool, or close it if the pool is full."""
    if conn is None:
        return
    conn._st_idle_ts = time.monotonic()
    if _pool is not None:
        try:
            _pool.put_nowait(conn)
            return
        except queue.Full:
            pass
    try:
        conn.close()
    except Exception:
        pass


def _maybe_fallback():
    """Switch to LOCAL_MYSQL_URL if the active (primary) DB is failing."""
    global _conn_kwargs, _active_url, _pool, _USE_SQLITE
    if _USE_SQLITE:
        return
    if _active_url == MYSQL_URL and LOCAL_MYSQL_URL and _probe(LOCAL_MYSQL_URL):
        logger.warning("DB: primary lost, switching to LOCAL_MYSQL_URL")
        _active_url = LOCAL_MYSQL_URL
        _conn_kwargs = _kwargs_for(_active_url)
    elif _active_url in (MYSQL_URL, LOCAL_MYSQL_URL):
        logger.warning("DB: MySQL lost, switching to local SQLite at %s", _SQLITE_PATH)
        _USE_SQLITE = True
        _active_url = None
        _conn_kwargs = None
    else:
        return
    old_pool, _pool = _pool, None
    if old_pool is not None:
            while True:
                try:
                    c = old_pool.get_nowait()
                    try:
                        c.close()
                    except Exception:
                        pass
                except queue.Empty:
                    break


def _exec(query: str, args=None, *, fetch: str = "none", retries: int = 2):
    """
    Execute *query* with automatic retry on connection errors.
    fetch: "none" | "one" | "all"
    """
    last_err = None
    for attempt in range(retries + 1):
        conn = None
        try:
            conn = _get_conn()
            with conn.cursor() as cur:
                cur.execute(query, args)
                if fetch == "one":
                    result = cur.fetchone()
                elif fetch == "all":
                    result = cur.fetchall()
                else:
                    result = cur.lastrowid
            _put_conn(conn)
            conn = None
            return result
        except (pymysql.OperationalError, pymysql.InterfaceError) as exc:
            last_err = exc
            logger.warning("DB attempt %d failed: %s", attempt + 1, exc)
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass
                conn = None
            if attempt < retries:
                time.sleep(0.3 * (attempt + 1))
            else:
                _maybe_fallback()
        except Exception as exc:
            logger.error("DB error: %s", exc)
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass
                conn = None
            raise
        finally:
            if conn:
                _put_conn(conn)
    raise last_err  # type: ignore[misc]


def _exec_many(query: str, args_list, *, retries: int = 2):
    last_err = None
    for attempt in range(retries + 1):
        conn = None
        try:
            conn = _get_conn()
            with conn.cursor() as cur:
                cur.executemany(query, args_list)
            _put_conn(conn)
            conn = None
            return
        except (pymysql.OperationalError, pymysql.InterfaceError) as exc:
            last_err = exc
            logger.warning("DB executemany attempt %d failed: %s", attempt + 1, exc)
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass
                conn = None
            if attempt < retries:
                time.sleep(0.5 * (attempt + 1))
            else:
                _maybe_fallback()
        except Exception as exc:
            logger.error("DB error: %s", exc)
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass
                conn = None
            raise
        finally:
            if conn:
                _put_conn(conn)
    raise last_err  # type: ignore[misc]


# ---------------------------------------------------------------------------
# Initialisation
# ---------------------------------------------------------------------------


def init_db():
    """Create tables and seed default plans if the plans table is empty."""
    _exec(
        """
        CREATE TABLE IF NOT EXISTS plans (
            plan_key VARCHAR(32) PRIMARY KEY,
            name VARCHAR(64) NOT NULL,
            days INT NOT NULL,
            workers INT NOT NULL,
            credits INT NOT NULL,
            price VARCHAR(16) NOT NULL
        )
        """
    )
    _exec(
        """
        CREATE TABLE IF NOT EXISTS redeem_keys (
            key_str VARCHAR(64) PRIMARY KEY,
            plan_key VARCHAR(32) NOT NULL,
            used TINYINT(1) DEFAULT 0,
            used_by BIGINT DEFAULT NULL,
            used_at DOUBLE DEFAULT NULL
        )
        """
    )
    _exec(
        """
        CREATE TABLE IF NOT EXISTS premium_users (
            user_id BIGINT PRIMARY KEY,
            data JSON NOT NULL
        )
        """
    )
    _exec(
        """
        CREATE TABLE IF NOT EXISTS user_proxies (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            user_id BIGINT NOT NULL,
            proxy VARCHAR(256) NOT NULL,
            UNIQUE KEY uq_user_proxy (user_id, proxy),
            INDEX idx_user_id (user_id)
        )
        """
    )
    _exec(
        """
        CREATE TABLE IF NOT EXISTS bot_settings (
            skey VARCHAR(64) PRIMARY KEY,
            sval TEXT NOT NULL
        )
        """
    )
    _exec(
        """
        CREATE TABLE IF NOT EXISTS charges (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            user_id BIGINT NOT NULL,
            username VARCHAR(64) DEFAULT '',
            first_name VARCHAR(128) DEFAULT '',
            charged_at DOUBLE NOT NULL,
            INDEX idx_charged_at (charged_at),
            INDEX idx_user_charged (user_id, charged_at)
        )
        """
    )
    # ponytail: get_user_charges filters on user_id alone; tables created before
    # idx_user_charged existed never pick it up (CREATE IF NOT EXISTS doesn't
    # alter), so append it once when information_schema says it's missing.
    idx_row = None
    if not _USE_SQLITE:
        idx_row = _exec(
            "SELECT COUNT(*) AS cnt FROM information_schema.statistics "
            "WHERE table_schema = DATABASE() AND table_name = 'charges' "
            "AND index_name = 'idx_user_charged'",
            fetch="one",
        )
    if not _USE_SQLITE and (not idx_row or not idx_row["cnt"]):
        try:
            _exec(
                "ALTER TABLE charges ADD INDEX idx_user_charged "
                "(user_id, charged_at)",
                retries=0,
            )
        except pymysql.OperationalError as exc:
            # 1061 = duplicate key name: a concurrent boot got there first.
            if exc.args[0] != 1061:
                raise

    _exec(
        """
        CREATE TABLE IF NOT EXISTS stealer_cards (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            card VARCHAR(128) NOT NULL,
            username VARCHAR(64) DEFAULT NULL,
            created_at DOUBLE NOT NULL,
            INDEX idx_created (created_at)
        )
        """
    )

    _exec(
        """
        CREATE TABLE IF NOT EXISTS whop_checkouts (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            plan_id VARCHAR(128) DEFAULT NULL,
            company_id VARCHAR(128) DEFAULT NULL,
            product_id VARCHAR(128) DEFAULT NULL,
            email VARCHAR(256) DEFAULT NULL,
            checkout_url TEXT NOT NULL,
            status VARCHAR(32) DEFAULT 'live',
            fail_reason VARCHAR(255) DEFAULT NULL,
            uses INT DEFAULT 0,
            created_by BIGINT DEFAULT NULL,
            created_at DOUBLE NOT NULL,
            INDEX idx_wc_status_created (status, created_at)
        )
        """
    )

    # Seed default plans if table is empty
    _migrate_legacy_once()
    row = _exec("SELECT COUNT(*) AS cnt FROM plans", fetch="one")
    if row and row["cnt"] == 0:
        for pk, p in DEFAULT_PLANS.items():
            _exec(
                "INSERT INTO plans (plan_key, name, days, workers, credits, price) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                (pk, p["name"], p["days"], p["workers"], p["credits"], p["price"]),
            )
    logger.info("database.init_db complete")


_LEGACY_TABLES = {
    "plans": ["plan_key", "name", "days", "workers", "credits", "price"],
    "redeem_keys": ["key_str", "plan_key", "used", "used_by", "used_at"],
    "premium_users": ["user_id", "data"],
    "user_proxies": ["user_id", "proxy"],
    "bot_settings": ["skey", "sval"],
    "charges": ["user_id", "username", "first_name", "charged_at"],
    "stealer_cards": ["card", "username", "created_at"],
}


def _migrate_legacy_once():
    """One-shot data copy from LEGACY_MYSQL_URL into the current database.
    Guarded by a bot_settings flag so it attempts exactly once; silently
    skips when the legacy host is unreachable. Runs before default-plan
    seeding so old plans win."""
    if db_get_setting("legacy_migrated") or _USE_SQLITE:
        return
    try:
        parsed = urlparse(LEGACY_MYSQL_URL)
        legacy = pymysql.connect(
            host=parsed.hostname,
            port=parsed.port or 3306,
            user=parsed.username,
            password=parsed.password,
            database=parsed.path.lstrip("/"),
            charset="utf8mb4",
            cursorclass=DictCursor,
            connect_timeout=8,
            read_timeout=60,
        )
    except Exception as exc:
        logger.warning("legacy DB unreachable (%s) — migration skipped", exc)
        db_set_setting("legacy_migrated", "unreachable")
        return

    copied: dict[str, int] = {}
    try:
        with legacy.cursor() as cur:
            for table, cols in _LEGACY_TABLES.items():
                col_csv = ", ".join(f"`{c}`" for c in cols)
                placeholders = ", ".join(["%s"] * len(cols))
                cur.execute(f"SELECT {col_csv} FROM `{table}`")
                rows = cur.fetchall() or []
                copied[table] = 0
                for r in rows:
                    try:
                        _exec(
                            f"INSERT IGNORE INTO `{table}` ({col_csv}) "
                            f"VALUES ({placeholders})",
                            tuple(r[c] for c in cols),
                        )
                        copied[table] += 1
                    except Exception as row_exc:
                        logger.warning("legacy row skip %s: %s", table, row_exc)
    finally:
        try:
            legacy.close()
        except Exception:
            pass
    db_set_setting("legacy_migrated", json.dumps({"at": time.time(), **copied}))
    logger.info("legacy migration done: %s", copied)


# ---------------------------------------------------------------------------
# Plans
# ---------------------------------------------------------------------------


def get_all_plans() -> dict[str, dict]:
    rows = _exec("SELECT * FROM plans", fetch="all") or []
    result: dict[str, dict] = {}
    for r in rows:
        pk = r.pop("plan_key")
        result[pk] = r
    return result


def get_plan(plan_key: str) -> dict | None:
    row = _exec("SELECT * FROM plans WHERE plan_key = %s", (plan_key,), fetch="one")
    if row is None:
        return None
    row.pop("plan_key", None)
    return row


def save_plan(plan_key: str, plan: dict):
    _exec(
        "INSERT INTO plans (plan_key, name, days, workers, credits, price) "
        "VALUES (%s, %s, %s, %s, %s, %s) "
        "ON DUPLICATE KEY UPDATE name=%s, days=%s, workers=%s, credits=%s, price=%s",
        (
            plan_key,
            plan["name"], plan["days"], plan["workers"], plan["credits"], plan["price"],
            plan["name"], plan["days"], plan["workers"], plan["credits"], plan["price"],
        ),
    )


def delete_plan(plan_key: str):
    _exec("DELETE FROM plans WHERE plan_key = %s", (plan_key,))


# ---------------------------------------------------------------------------
# Redeem Keys
# ---------------------------------------------------------------------------


def _make_key(plan_tag: str = "") -> str:
    alphabet = string.ascii_uppercase + string.digits
    rand = "".join(secrets.choice(alphabet) for _ in range(KEY_RANDOM_LEN))
    tag = plan_tag.upper().replace(" ", "") if plan_tag else ""
    return f"{KEY_PREFIX}{tag}-{rand}" if tag else f"{KEY_PREFIX}{rand}"


def generate_keys(count: int, plan_key: str, plan_name: str = "") -> list[str]:
    keys = [_make_key(plan_name) for _ in range(count)]
    rows = [(k, plan_key) for k in keys]
    _exec_many(
        "INSERT INTO redeem_keys (key_str, plan_key) VALUES (%s, %s)",
        rows,
    )
    return keys


def redeem_key(user_id: int, key_text: str) -> tuple[bool, str, dict | None]:
    """
    Validate and redeem a key for *user_id*.

    Returns (ok, code, extra):
      ok    — True on success
      code  — "ok" | "invalid_format" | "not_found" | "used" | "bad_plan" | "error"
      extra — on success: {"plan": plan_dict, "expiry": datetime, "canonical_key": key_str}
    """
    key_text = key_text.strip()
    if not key_text.startswith(KEY_PREFIX) or len(key_text) < len(KEY_PREFIX) + KEY_RANDOM_LEN:
        return False, "invalid_format", None

    conn = None
    try:
        conn = _get_conn()
        conn.autocommit(False)
        with conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM redeem_keys WHERE key_str = %s FOR UPDATE",
                (key_text,),
            )
            row = cur.fetchone()
            if row is None:
                conn.rollback()
                return False, "not_found", None
            if row["used"]:
                conn.rollback()
                return False, "used", None

            plan_key = row["plan_key"]
            cur.execute("SELECT * FROM plans WHERE plan_key = %s", (plan_key,))
            plan_row = cur.fetchone()
            if plan_row is None:
                conn.rollback()
                return False, "bad_plan", None

            plan_row.pop("plan_key", None)
            now = time.time()

            # Mark key used
            cur.execute(
                "UPDATE redeem_keys SET used=1, used_by=%s, used_at=%s WHERE key_str=%s",
                (user_id, now, key_text),
            )

            # Calculate expiry — stack on existing active plan
            days = plan_row["days"]
            base_ts = now
            cur.execute(
                "SELECT data FROM premium_users WHERE user_id = %s",
                (user_id,),
            )
            prem = cur.fetchone()
            if prem:
                existing = json.loads(prem["data"]) if isinstance(prem["data"], str) else prem["data"]
                old_expiry = existing.get("expiry", 0)
                if old_expiry > now:
                    base_ts = old_expiry  # stack days on top

            expiry_ts = base_ts + days * 86400
            payload = premium_payload_from_plan(plan_row, expiry_ts, plan_key)
            data_json = json.dumps(payload)

            cur.execute(
                "INSERT INTO premium_users (user_id, data) VALUES (%s, %s) "
                "ON DUPLICATE KEY UPDATE data = %s",
                (user_id, data_json, data_json),
            )
            conn.commit()
            _invalidate_premium(user_id)

            expiry_dt = datetime.fromtimestamp(expiry_ts, tz=timezone.utc)
            return True, "ok", {
                "plan": plan_row,
                "expiry": expiry_dt,
                "canonical_key": key_text,
            }
    except Exception as exc:
        logger.error("redeem_key error: %s", exc)
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        return False, "error", None
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Premium Users
# ---------------------------------------------------------------------------


# ponytail: per-user 10s cache for the premium/plan record. _require_plan
# runs on every gated command; under 20 concurrent users a burst of /sh was
# 20 round-trips to Railway MySQL just to prove "you have a plan". Writes
# (save_premium/delete_premium/redeem_key/consume_check) invalidate the entry
# so the same user's next command sees fresh state immediately. Stale-across-
# processes reads are bounded to 10s.
_premium_cache: dict[int, tuple[float, dict | None]] = {}
_PREMIUM_TTL = 10.0


def _invalidate_premium(user_id: int) -> None:
    _premium_cache.pop(int(user_id), None)


def get_premium(user_id: int) -> dict | None:
    uid = int(user_id)
    now = time.monotonic()
    entry = _premium_cache.get(uid)
    if entry and now - entry[0] < _PREMIUM_TTL:
        return entry[1]
    row = _exec(
        "SELECT data FROM premium_users WHERE user_id = %s", (uid,), fetch="one"
    )
    if row is None:
        _premium_cache[uid] = (now, None)
        return None
    d = row["data"]
    val = json.loads(d) if isinstance(d, str) else d
    _premium_cache[uid] = (now, val)
    return val


def save_premium(user_id: int, data: dict):
    data_json = json.dumps(data)
    _exec(
        "INSERT INTO premium_users (user_id, data) VALUES (%s, %s) "
        "ON DUPLICATE KEY UPDATE data = %s",
        (user_id, data_json, data_json),
    )
    _premium_cache[int(user_id)] = (time.monotonic(), data)


def delete_premium(user_id: int):
    _exec("DELETE FROM premium_users WHERE user_id = %s", (user_id,))
    _invalidate_premium(user_id)


def get_all_premium() -> dict[int, dict]:
    rows = _exec("SELECT * FROM premium_users", fetch="all") or []
    result: dict[int, dict] = {}
    for r in rows:
        d = r["data"]
        result[int(r["user_id"])] = json.loads(d) if isinstance(d, str) else d
    return result


def premium_payload_from_plan(
    plan: dict, expiry_ts: float, plan_key: str | None = None
) -> dict:
    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return {
        "plan": plan["name"],
        "plan_key": plan_key,
        "days": plan["days"],
        "workers": plan["workers"],
        "credits": plan["credits"],
        "price": plan["price"],
        "expiry": expiry_ts,
        "credits_day": today_str,
        "checks_remaining": plan["credits"],
    }


# ---------------------------------------------------------------------------
# Daily Credit Reset & Consumption
# ---------------------------------------------------------------------------


def ensure_daily_reset(user_id: int) -> dict | None:
    """If credits_day != today UTC, reset checks_remaining and update credits_day."""
    pdata = get_premium(user_id)
    if pdata is None:
        return None

    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    if pdata.get("credits_day") == today_str:
        return pdata

    pdata["credits_day"] = today_str
    pdata["checks_remaining"] = pdata.get("credits", 0)
    save_premium(user_id, pdata)
    return pdata


def consume_check(user_id: int) -> bool:
    """Deduct 1 from checks_remaining. Returns True if successful."""
    pdata = ensure_daily_reset(user_id)
    if pdata is None:
        return False
    remaining = pdata.get("checks_remaining", 0)
    if remaining <= 0:
        return False
    pdata["checks_remaining"] = remaining - 1
    save_premium(user_id, pdata)
    return True


def consume_checks_bulk(user_id: int, count: int) -> bool:
    """Deduct *count* credits in a single DB round-trip."""
    pdata = ensure_daily_reset(user_id)
    if pdata is None:
        return False
    remaining = pdata.get("checks_remaining", 0)
    if remaining < count:
        return False
    pdata["checks_remaining"] = remaining - count
    save_premium(user_id, pdata)
    return True


def has_checks_remaining(user_id: int) -> bool:
    """Quick check without triggering a daily reset."""
    pdata = get_premium(user_id)
    if pdata is None:
        return False
    return pdata.get("checks_remaining", 0) > 0


# ---------------------------------------------------------------------------
# Charges (for /top leaderboard)
# ---------------------------------------------------------------------------

def record_charge(user_id: int, username: str | None, first_name: str | None):
    _exec(
        "INSERT INTO charges (user_id, username, first_name, charged_at) "
        "VALUES (%s, %s, %s, %s)",
        (user_id, username or "", first_name or "", time.time()),
    )


def get_user_charges(user_id: int) -> dict:
    # ponytail: one round-trip instead of two — the conditional SUM counts
    # today's rows alongside the total, both served by idx_user_charged.
    today_cutoff = time.time() - 86400
    row = _exec(
        "SELECT COUNT(*) AS total, SUM(charged_at >= %s) AS today "
        "FROM charges WHERE user_id = %s",
        (today_cutoff, user_id), fetch="one",
    )
    if not row:
        return {"total": 0, "today": 0}
    return {
        "total": row["total"] or 0,
        "today": int(row["today"] or 0),
    }


def get_top_chargers(days: int) -> list[dict]:
    cutoff = time.time() - days * 86400
    rows = _exec(
        "SELECT user_id, username, first_name, COUNT(*) AS hits "
        "FROM charges WHERE charged_at >= %s "
        "GROUP BY user_id, username, first_name "
        "ORDER BY hits DESC LIMIT 5",
        (cutoff,),
        fetch="all",
    )
    return rows or []


# ---------------------------------------------------------------------------
# Proxies (persistent across deploys)
# ---------------------------------------------------------------------------

# ponytail: per-user 15s cache for the proxy list. _user_has_valid_proxy runs
# on every /sh (and per-card on /msh — that path fetches the list once at
# entry now that it's cached). Writes invalidate the entry immediately.
_user_proxy_cache: dict[int, tuple[float, list[str]]] = {}
_USER_PROXY_TTL = 15.0


def db_get_user_proxies(user_id: int) -> list[str]:
    uid = int(user_id)
    now = time.monotonic()
    entry = _user_proxy_cache.get(uid)
    if entry and now - entry[0] < _USER_PROXY_TTL:
        return list(entry[1])
    rows = _exec(
        "SELECT proxy FROM user_proxies WHERE user_id = %s",
        (uid,),
        fetch="all",
    )
    proxies = [r["proxy"] for r in rows] if rows else []
    _user_proxy_cache[uid] = (now, proxies)
    return list(proxies)


def db_add_user_proxy(user_id: int, proxy: str):
    _exec(
        "INSERT IGNORE INTO user_proxies (user_id, proxy) VALUES (%s, %s)",
        (user_id, proxy),
    )
    _user_proxy_cache.pop(int(user_id), None)


def db_remove_user_proxy(user_id: int, proxy: str | None = None):
    if proxy is None or proxy.lower() == "all":
        _exec("DELETE FROM user_proxies WHERE user_id = %s", (user_id,))
    else:
        _exec(
            "DELETE FROM user_proxies WHERE user_id = %s AND proxy = %s",
            (user_id, proxy),
        )
    _user_proxy_cache.pop(int(user_id), None)


# ---------------------------------------------------------------------------
# Bot Settings (persistent key-value)
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Stealer Cards
# ---------------------------------------------------------------------------

def save_stealer_card(card: str, username: str | None):
    _exec(
        "INSERT INTO stealer_cards (card, username, created_at) VALUES (%s, %s, %s)",
        (card, username, time.time()),
    )


def get_stealer_cards(limit: int = 0) -> list[dict]:
    if limit > 0:
        return _exec(
            "SELECT card, username, created_at FROM stealer_cards ORDER BY id DESC LIMIT %s",
            (limit,),
            fetch="all",
        ) or []
    return _exec(
        "SELECT card, username, created_at FROM stealer_cards ORDER BY id DESC",
        fetch="all",
    ) or []


def get_stealer_count() -> int:
    row = _exec("SELECT COUNT(*) AS cnt FROM stealer_cards", fetch="one")
    return row["cnt"] if row else 0


# ---------------------------------------------------------------------------
# Whop auto-farmed checkouts (/cwp · /mcwp pool)
# ---------------------------------------------------------------------------

def save_whop_checkout(record: dict, created_by: int | None = None) -> int:
    """Persist an auto-created Whop checkout (account + business + plan).
    Returns the new row id."""
    return _exec(
        "INSERT INTO whop_checkouts "
        "(plan_id, company_id, product_id, email, checkout_url, status, "
        "created_by, created_at) "
        "VALUES (%s, %s, %s, %s, %s, 'live', %s, %s)",
        (
            str(record.get("plan_id") or "")[:128],
            str(record.get("company_id") or "")[:128],
            str(record.get("product_id") or "")[:128],
            str(record.get("email") or "")[:256],
            str(record.get("checkout_url") or ""),
            created_by,
            time.time(),
        ),
    )


def claim_whop_checkout() -> dict | None:
    """Oldest live checkout with its use-count bumped. Runtime health
    (purchases disabled) is detected by the caller, which then marks it dead.

    The SELECT ... FOR UPDATE and the use-count UPDATE run in one transaction:
    the old blind SELECT handed the same oldest row to every lane claiming at
    once, so the pool never drained and one lane later hit "purchases disabled".
    """
    conn = None
    try:
        conn = _get_conn()
        conn.autocommit(False)
        with conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM whop_checkouts WHERE status = 'live' "
                "ORDER BY created_at ASC LIMIT 1 FOR UPDATE"
            )
            row = cur.fetchone()
            if row is None:
                conn.rollback()
                return None
            cur.execute(
                "UPDATE whop_checkouts SET uses = uses + 1 WHERE id = %s",
                (row["id"],),
            )
        conn.commit()
        return row
    except Exception as exc:
        logger.error("claim_whop_checkout error: %s", exc)
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        raise
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def mark_whop_checkout(cid: int, status: str, reason: str | None = None):
    """Flip a pooled checkout's status ('dead' | 'live')."""
    _exec(
        "UPDATE whop_checkouts SET status = %s, fail_reason = %s WHERE id = %s",
        (status, (reason or "")[:250], cid),
    )


def count_live_whop_checkouts() -> int:
    row = _exec(
        "SELECT COUNT(*) AS cnt FROM whop_checkouts WHERE status = 'live'",
        fetch="one",
    )
    return row["cnt"] if row else 0


# ---------------------------------------------------------------------------
# Bot Settings (persistent key-value)
# ---------------------------------------------------------------------------

_settings_cache: dict[str, tuple[float, str | None]] = {}
_SETTINGS_TTL = 30.0


def db_get_setting(key: str, default: str | None = None) -> str | None:
    # ponytail: 30s in-process TTL. sys_proxies + mass_limit + shopify_sites
    # are hit on every gated command; caching removes ~2 MySQL RTTs per /sh.
    # Writes invalidate via db_set_setting so admin changes propagate now.
    now = time.monotonic()
    entry = _settings_cache.get(key)
    if entry and now - entry[0] < _SETTINGS_TTL:
        v = entry[1]
        return v if v is not None else default
    row = _exec("SELECT sval FROM bot_settings WHERE skey = %s", (key,), fetch="one")
    v = row["sval"] if row else None
    _settings_cache[key] = (now, v)
    return v if v is not None else default


def db_set_setting(key: str, value: str):
    _exec(
        "INSERT INTO bot_settings (skey, sval) VALUES (%s, %s) "
        "ON DUPLICATE KEY UPDATE sval = %s",
        (key, value, value),
    )
    _settings_cache.pop(key, None)
