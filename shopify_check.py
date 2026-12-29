"""HTTP client for the external Shopify check API with load balancing."""

import json
import threading
import time
from typing import Any
from urllib.parse import quote_plus

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

API_ENDPOINTS = [
    "https://nullapis.com/",
    "https://valiant-renewal-production-b5f6.up.railway.app/",
]

_lock = threading.Lock()
_idx = 0
_failures: dict[int, int] = {}
_backoff_until: dict[int, float] = {}

_FAIL_THRESHOLD = 5
_BACKOFF_SECS = 30


def _pick_api() -> str:
    global _idx
    now = time.time()
    with _lock:
        n = len(API_ENDPOINTS)
        for _ in range(n):
            i = _idx % n
            _idx += 1
            if _backoff_until.get(i, 0) <= now:
                return API_ENDPOINTS[i]
        _failures.clear()
        _backoff_until.clear()
        _idx = 0
        return API_ENDPOINTS[0]


def _report_ok(api_idx: int):
    with _lock:
        _failures.pop(api_idx, None)
        _backoff_until.pop(api_idx, None)


def _report_fail(api_idx: int):
    with _lock:
        count = _failures.get(api_idx, 0) + 1
        _failures[api_idx] = count
        if count >= _FAIL_THRESHOLD:
            _backoff_until[api_idx] = time.time() + _BACKOFF_SECS
            _failures[api_idx] = 0


def _format_proxy_for_api(proxy_raw: str) -> str:
    parts = proxy_raw.strip().split(":")
    if len(parts) == 4:
        host, port, user, passwd = parts
        return f"{user}:{passwd}@{host}:{port}"
    return proxy_raw


def call_shopify_api(card: str, site_url: str, proxy_raw: str | None) -> dict[str, Any]:
    api_base = _pick_api()
    api_idx = API_ENDPOINTS.index(api_base)
    t0 = time.perf_counter()
    url = f"{api_base.rstrip('/')}/?url={quote_plus(site_url)}&cc={quote_plus(card)}"
    if proxy_raw:
        url += f"&proxy={quote_plus(_format_proxy_for_api(proxy_raw))}"
    try:
        r = requests.get(url, timeout=(5, 25), verify=False)
        elapsed = f"{round((time.perf_counter() - t0) * 1000)}ms"
        text = (r.text or "").strip()
        try:
            data = r.json()
        except json.JSONDecodeError:
            _report_fail(api_idx)
            return {
                "status": "ERROR",
                "response": text[:500] or f"HTTP {r.status_code}",
                "price": "N/A",
                "gate": "N/A",
                "site": site_url,
                "time": elapsed,
            }
        _report_ok(api_idx)
        resp_msg = str(data.get("Response", data.get("response", "")) or "")
        price = str(data.get("Price", data.get("price", "N/A")) or "N/A")
        gate = str(data.get("Gate", data.get("gate", "Shopify Payments")) or "Shopify Payments")
        site = str(data.get("Site", data.get("site", site_url)) or site_url)
        ok = "order completed" in resp_msg.lower()
        status = "APPROVED" if ok else "DECLINED"
        return {
            "status": status,
            "response": "Order Placed" if ok else resp_msg,
            "price": price,
            "gate": gate,
            "site": site,
            "time": elapsed,
        }
    except requests.RequestException as e:
        _report_fail(api_idx)
        elapsed = f"{round((time.perf_counter() - t0) * 1000)}ms"
        return {
            "status": "ERROR",
            "response": str(e)[:400],
            "price": "N/A",
            "gate": "N/A",
            "site": site_url,
            "time": elapsed,
        }
