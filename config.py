import os

BOT_TOKEN = os.environ.get("BOT_TOKEN", "")
OWNER_ID = int(os.environ.get("OWNER_ID", "0"))
PROXY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "proxies.json")

ALLOWED_GROUP = -1003276323757
REQUIRED_CHANNEL = -1001925618643
GROUP_JOIN_LINK = "https://t.me/+B_8Nt6N6T39jMzM9"
CHANNEL_JOIN_LINK = "https://t.me/+os1YSvHHF71jZWVl"
