import asyncio
import json
from urllib import request, error

_BIN_CACHE: dict[str, dict] = {}


def _extract_bin6(bin_template: str) -> str | None:
    digits = "".join(ch for ch in (bin_template or "") if ch.isdigit())
    if len(digits) < 6:
        return None
    return digits[:6]


def _fetch_bin_sync(bin6: str) -> dict:
    sources = [
        ("https://lookup.binlist.net/{bin}", "binlist"),
        ("https://bins.antipublic.cc/bins/{bin}", "antipublic"),
        ("https://data.handyapi.com/bin/{bin}", "handyapi"),
    ]

    headers = {"Accept-Version": "3", "User-Agent": "Mozilla/5.0"}
    results: list[dict] = []
    for url_tpl, source in sources:
        req = request.Request(url_tpl.format(bin=bin6), headers=headers)
        try:
            with request.urlopen(req, timeout=6) as resp:
                payload = resp.read().decode("utf-8", errors="ignore")
                data = json.loads(payload)
        except (error.URLError, error.HTTPError, TimeoutError, json.JSONDecodeError):
            continue

        if source == "binlist":
            scheme = (data.get("scheme") or "Unknown").upper()
            btype = data.get("type") or "Unknown"
            bank = (data.get("bank") or {}).get("name") or "Unknown"
            country_obj = data.get("country") or {}
            country = country_obj.get("name") or "Unknown"
            emoji = country_obj.get("emoji") or ""
        elif source == "antipublic":
            scheme = str(data.get("brand") or "Unknown").upper()
            btype = data.get("type") or "Unknown"
            bank = data.get("bank") or "Unknown"
            country = data.get("country_name") or data.get("country") or "Unknown"
            emoji = data.get("country_flag") or ""
        else:
            scheme = str(data.get("Scheme") or data.get("scheme") or "Unknown").upper()
            btype = data.get("Type") or data.get("type") or "Unknown"
            bank = data.get("Issuer") or data.get("bank") or "Unknown"
            country = data.get("Country", {}).get("Name") if isinstance(data.get("Country"), dict) else (data.get("country") or "Unknown")
            emoji = data.get("Country", {}).get("A2") if isinstance(data.get("Country"), dict) else ""

        results.append({
            "bin": bin6,
            "scheme": scheme,
            "type": btype,
            "bank": bank,
            "country": country,
            "emoji": emoji or "",
        })

    if not results:
        return {}

    def _is_known(v: str) -> bool:
        return bool(v and str(v).strip() and str(v).strip().lower() != "unknown")

    merged = {
        "bin": bin6,
        "scheme": "Unknown",
        "type": "Unknown",
        "bank": "Unknown",
        "country": "Unknown",
        "emoji": "",
    }

    for key in ("scheme", "type", "bank", "country", "emoji"):
        for r in results:
            if _is_known(r.get(key, "")):
                merged[key] = r[key]
                break

    return merged


async def lookup_bin_info(bin_template: str) -> dict:
    bin6 = _extract_bin6(bin_template)
    if not bin6:
        return {}
    if bin6 in _BIN_CACHE:
        return _BIN_CACHE[bin6]
    info = await asyncio.to_thread(_fetch_bin_sync, bin6)
    if info:
        _BIN_CACHE[bin6] = info
    return info
