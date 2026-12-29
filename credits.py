import json
import os
import tempfile
import shutil

_DIR = os.path.dirname(os.path.abspath(__file__))
_DATA_DIR = "/data" if os.path.isdir("/data") else _DIR
CREDITS_FILE = os.path.join(_DATA_DIR, "credits.json")
SETTINGS_FILE = os.path.join(_DATA_DIR, "settings.json")


def _load_credits() -> dict:
    try:
        if os.path.exists(CREDITS_FILE):
            with open(CREDITS_FILE, "r") as f:
                return json.load(f)
    except Exception:
        pass
    return {}


def _save_credits(data: dict) -> None:
    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".json") as tmp:
        json.dump(data, tmp, indent=2)
    shutil.move(tmp.name, CREDITS_FILE)


def get_credits(user_id: int) -> int:
    data = _load_credits()
    return data.get(str(user_id), 0)


def user_exists(user_id: int) -> bool:
    data = _load_credits()
    return str(user_id) in data


def add_credits(user_id: int, amount: int) -> None:
    data = _load_credits()
    key = str(user_id)
    data[key] = data.get(key, 0) + amount
    _save_credits(data)


def consume_credit(user_id: int) -> bool:
    data = _load_credits()
    key = str(user_id)
    bal = data.get(key, 0)
    if bal < 1:
        return False
    data[key] = bal - 1
    _save_credits(data)
    return True


_settings_cache: dict = {}
_settings_mtime: float = -1.0


def get_settings() -> dict:
    # ponytail: mtime-cached — settings.json was being re-read on every gated
    # command (main.py: sh/msh/ady/co/broadcast/menu). Under 20 concurrent
    # users that's 20 blocking disk reads per second on the event loop.
    global _settings_cache, _settings_mtime
    try:
        m = os.path.getmtime(SETTINGS_FILE)
        if m != _settings_mtime:
            with open(SETTINGS_FILE, "r") as f:
                _settings_cache = json.load(f)
            _settings_mtime = m
        return _settings_cache
    except Exception:
        return _settings_cache or {"credit_price": 1.0}


def set_setting(key: str, value) -> None:
    global _settings_cache, _settings_mtime
    settings = get_settings()
    settings[key] = value
    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".json") as tmp:
        json.dump(settings, tmp, indent=2)
    shutil.move(tmp.name, SETTINGS_FILE)
    _settings_cache = settings
    try:
        _settings_mtime = os.path.getmtime(SETTINGS_FILE)
    except Exception:
        _settings_mtime = -1.0


# ── Orders ────────────────────────────────────────────────────────────────────

ORDERS_FILE = os.path.join(_DATA_DIR, "orders.json")


def _load_orders() -> dict:
    try:
        if os.path.exists(ORDERS_FILE):
            with open(ORDERS_FILE, "r") as f:
                return json.load(f)
    except Exception:
        pass
    return {"next_id": 1, "orders": {}}


def _save_orders(data: dict):
    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".json") as tmp:
        json.dump(data, tmp, indent=2)
    shutil.move(tmp.name, ORDERS_FILE)


def create_order(user_id: int, plan_price: int, plan_tries: int, tx_id: str, user_info: dict) -> dict:
    data = _load_orders()
    oid = data["next_id"]
    data["next_id"] = oid + 1
    order = {
        "id": oid, "user_id": user_id, "price": plan_price, "tries": plan_tries,
        "tx_id": tx_id, "status": "pending", "user_info": user_info,
    }
    data["orders"][str(oid)] = order
    _save_orders(data)
    return order


def get_order(oid: int) -> dict | None:
    data = _load_orders()
    return data["orders"].get(str(oid))


def update_order_status(oid: int, status: str):
    data = _load_orders()
    if str(oid) in data["orders"]:
        data["orders"][str(oid)]["status"] = status
        _save_orders(data)


def is_spoiler_enabled(user_id: int) -> bool:
    settings = get_settings()
    return int(user_id) in settings.get("spoiler_users", [])


def set_spoiler(user_id: int, enabled: bool) -> None:
    settings = get_settings()
    users = settings.get("spoiler_users", [])
    uid = int(user_id)
    if enabled and uid not in users:
        users.append(uid)
        set_setting("spoiler_users", users)
    elif not enabled and uid in users:
        users.remove(uid)
        set_setting("spoiler_users", users)
