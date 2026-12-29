import asyncio
import aiohttp

from database import db_get_user_proxies, db_add_user_proxy, db_remove_user_proxy


def get_user_proxies(user_id: int) -> list:
    return db_get_user_proxies(user_id)


def add_user_proxy(user_id: int, proxy: str) -> None:
    db_add_user_proxy(user_id, proxy)


def remove_user_proxy(user_id: int, proxy: str | None = None) -> bool:
    db_remove_user_proxy(user_id, proxy)
    return True


def format_proxy(proxy: str) -> str | None:
    if not proxy:
        return None
    parts = proxy.split(":")
    if len(parts) == 4:
        return f"http://{parts[2]}:{parts[3]}@{parts[0]}:{parts[1]}"
    if len(parts) == 2:
        return f"http://{parts[0]}:{parts[1]}"
    return None


def get_user_proxy_url(user_id: int) -> str | None:
    for raw in get_user_proxies(user_id):
        url = format_proxy(raw)
        if url:
            return url
    return None


async def validate_proxy(proxy_str: str) -> dict:
    result = {"proxy": proxy_str, "status": "Dead", "response_time": None, "ip": None, "error": None}
    proxy_url = format_proxy(proxy_str)
    if not proxy_url:
        result["error"] = "Invalid format"
        return result
    try:
        import time
        start = time.perf_counter()
        async with aiohttp.ClientSession() as s:
            async with s.get(
                "https://api.ipify.org?format=json",
                proxy=proxy_url,
                timeout=aiohttp.ClientTimeout(total=20),
            ) as r:
                elapsed = round((time.perf_counter() - start) * 1000, 2)
                if r.status == 200:
                    d = await r.json()
                    result.update({"status": "Alive", "response_time": f"{elapsed}ms", "ip": d.get("ip", "")})
    except asyncio.TimeoutError:
        result["error"] = "Timeout"
    except Exception as e:
        result["error"] = str(e)[:50]
    return result
