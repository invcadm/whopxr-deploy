"""Fetch private runtime assets for the Render deploy build.

Pulls data files that are not committed to the public deploy repository from the
private assets repository using ASSETS_TOKEN (GitHub token with repo read).
"""
import os
import sys
import urllib.parse
import urllib.request

TOKEN = os.environ.get("ASSETS_TOKEN", "").strip()
REPO = os.environ.get("ASSETS_REPO", "invcadm/whopxr-bot").strip()
BRANCH = os.environ.get("ASSETS_BRANCH", "main").strip()
BASE = os.environ.get("ASSETS_BASE_URL", "https://raw.githubusercontent.com").rstrip("/")
FILES = [
    "emails_pool.txt",
    "settings.json",
    "credits.json",
    "local.db",
    "sardine_signals.json",
    "sardine_device.json",
    "whop_device.json",
    "whop/accounts.jsonl",
]


def fetch(path: str) -> bytes:
    url = f"{BASE}/{REPO}/{BRANCH}/" + urllib.parse.quote(path)
    headers = {"User-Agent": "whopxr-render-build"}
    if TOKEN:
        headers["Authorization"] = "Bearer " + TOKEN
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def main() -> int:
    root = os.path.dirname(os.path.abspath(__file__))
    if not TOKEN:
        print("fetch_assets: ASSETS_TOKEN is empty; private assets cannot be fetched", file=sys.stderr)
        return 1
    for rel in FILES:
        try:
            data = fetch(rel)
        except Exception as exc:
            if rel in ("emails_pool.txt", "settings.json"):
                print(f"fetch_assets: required asset {rel} failed: {exc}", file=sys.stderr)
                return 1
            print(f"fetch_assets: optional asset {rel} skipped: {exc}", file=sys.stderr)
            continue
        dst = os.path.join(root, *rel.split("/"))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "wb") as fh:
            fh.write(data)
        print(f"fetch_assets: {rel} ({len(data)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
