import argparse
import json
import re
import secrets
import sys
import time
import urllib.parse
import uuid
import random

from curl_cffi import requests as creq

WHOP_BASE = 'https://whop.com'
MAIL_BASE = 'https://www.emailnator.com'
UA = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
      '(KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36')

CODE_RE = re.compile(r'\b(\d{6})\b')


def log(msg):
    print(f'[{time.strftime("%H:%M:%S")}] {msg}', flush=True)


class EmailNator:
    """emailnator.com client — ported to the new Next.js API (site rebuild).

    Old Laravel flow (root-level /generate-email + XSRF-TOKEN cookie) is dead:
    the homepage now sets zero cookies and the old routes 404. New endpoints,
    no auth needed:

        POST /api/generate-email   {"ids": [type_id, ...]}
        POST /api/generate-bulk-email {"ids": [...], "count": n}
        POST /api/message-list     {"email": addr, "limit": 20}
        GET  /api/message/{id}     (single message body)
        DELETE /api/delete-message/{id}

    Type ids (from the site bundle): domain=1, plusGmail=2, dotGmail=3,
    googleMail=8. Real inboxes only (no fake fallback) — Whop mails an OTP
    that must actually be received."""

    TYPES = ['domain', 'plusGmail', 'dotGmail', 'googleMail']
    _TYPE_IDS = {'domain': 1, 'plusGmail': 2, 'dotGmail': 3, 'googleMail': 8}

    def __init__(self, email_options=None, timeout=20, max_retries=6,
                 proxies=None):
        self.email_options = email_options or ['dotGmail', 'googleMail']
        self.timeout = timeout
        self.max_retries = max_retries
        self._proxies = proxies
        self.session = creq.Session(impersonate='chrome')
        if proxies:
            self.session.proxies.update(proxies)
        self._init_session()

    def _browser_headers(self):
        # ponytail: full Chrome/Windows fingerprint so Cloudflare's bot
        # heuristic sees a real navigation, mirrors Email.py.
        return {
            'user-agent': UA,
            'accept': ('text/html,application/xhtml+xml,application/xml;q=0.9,'
                       'image/avif,image/webp,image/apng,*/*;q=0.8,'
                       'application/signed-exchange;v=b3;q=0.7'),
            'accept-language': 'en-US,en;q=0.9',
            'accept-encoding': 'gzip, deflate, br, zstd',
            'sec-ch-ua': '"Google Chrome";v="138", "Chromium";v="138", "Not)A;Brand";v="24"',
            'sec-ch-ua-mobile': '?0',
            'sec-ch-ua-platform': '"Windows"',
            'sec-fetch-dest': 'document',
            'sec-fetch-mode': 'navigate',
            'sec-fetch-site': 'none',
            'sec-fetch-user': '?1',
            'upgrade-insecure-requests': '1',
        }

    def _api_headers(self):
        return {
            'accept': 'application/json, text/plain, */*',
            'content-type': 'application/json',
            'x-requested-with': 'XMLHttpRequest',
            'origin': MAIL_BASE,
            'referer': f'{MAIL_BASE}/',
        }

    def _init_session(self):
        """Warm-up hit on the homepage to pick up any Cloudflare cookies.
        The new site sets no session/XSRF cookies — a 200 non-challenge page
        is success. Alternates proxy/direct across attempts since either
        egress can be challenge-walled independently (no geo requirement —
        only the checkout request must be IP-consistent)."""
        last_err = None
        for attempt in range(1, self.max_retries + 1):
            self.session.headers.clear()
            self.session.headers.update(self._browser_headers())
            req_proxies = self._proxies if attempt % 2 == 1 else None
            try:
                r = self.session.get(f'{MAIL_BASE}/', timeout=self.timeout,
                                     proxies=req_proxies)
            except Exception as exc:
                last_err = f'homepage error: {exc}'
                if attempt < self.max_retries:
                    time.sleep(1.5 * attempt)
                continue
            if r.status_code == 200:
                body_head = (r.text or '')[:4000]
                if (r.headers.get('cf-mitigated')
                        or 'Just a moment' in body_head
                        or 'challenge-platform' in body_head):
                    last_err = 'cloudflare challenge page (200)'
                    if attempt < self.max_retries:
                        time.sleep(2.5 * attempt)
                    continue
                return
            last_err = f'homepage failed: {r.status_code}'
            if attempt < self.max_retries:
                time.sleep(1.5 * attempt)
        raise RuntimeError(f'emailnator init failed: {last_err}')

    def generate_email(self):
        payload = {'ids': [self._TYPE_IDS.get(t) for t in self.email_options
                           if t in self._TYPE_IDS] or [3, 8]}
        last_err = None
        for attempt in range(1, self.max_retries + 1):
            req_proxies = self._proxies if attempt % 2 == 1 else None
            try:
                r = self.session.post(
                    f'{MAIL_BASE}/api/generate-email',
                    headers=self._api_headers(),
                    json=payload,
                    timeout=self.timeout,
                    proxies=req_proxies,
                )
                if r.status_code == 429 or r.status_code >= 500:
                    last_err = f'generate-email HTTP {r.status_code}'
                    if attempt < self.max_retries:
                        time.sleep(1.5 * attempt)
                    continue
                if r.status_code != 200:
                    raise RuntimeError(f'generate-email {r.status_code}: '
                                       f'{(r.text or "")[:120]}')
                addr = r.json().get('email')
                if addr and isinstance(addr, str) and '@' in addr:
                    return addr
                raise RuntimeError(f'no address in response: '
                                   f'{(r.text or "")[:120]}')
            except RuntimeError:
                raise
            except Exception as exc:
                last_err = str(exc)
                if attempt < self.max_retries:
                    time.sleep(1.5 * attempt)
        raise RuntimeError(f'generate-email failed: {last_err}')

    @staticmethod
    def _unwrap(raw):
        if isinstance(raw, dict):
            raw = raw.get('messageData') or raw.get('messages') or []
        if not isinstance(raw, list):
            return []
        out = []
        for m in raw:
            if not isinstance(m, dict):
                continue
            # Site UI ad rows / premium-upsell rows aren't real mail.
            if m.get('locked') or m.get('messageID') == 'ADSVPN':
                continue
            # New API keys each message `id` (encrypted blob); the bot's OTP
            # scanner keys on `messageID` — alias it.
            if 'messageID' not in m and m.get('id') is not None:
                m['messageID'] = m['id']
            out.append(m)
        return out

    def get_messages(self, email_address):
        for attempt in range(1, self.max_retries + 1):
            req_proxies = self._proxies if attempt % 2 == 1 else None
            try:
                r = self.session.post(
                    f'{MAIL_BASE}/api/message-list',
                    headers=self._api_headers(),
                    json={'email': email_address, 'limit': 20},
                    timeout=self.timeout,
                    proxies=req_proxies,
                )
                if r.status_code == 429 or r.status_code >= 500:
                    if attempt < self.max_retries:
                        time.sleep(1.5 * attempt)
                    continue
                if r.status_code != 200:
                    return []
                return self._unwrap(r.json())
            except Exception:
                if attempt < self.max_retries:
                    time.sleep(1.5 * attempt)
                    continue
                return []
        return []

    def fetch_body(self, message_id):
        """Fetch one message body by id — GET /api/message/{id}."""
        msg_path = urllib.parse.quote(str(message_id), safe='')
        try:
            r = self.session.get(
                f'{MAIL_BASE}/api/message/{msg_path}',
                headers=self._api_headers(),
                timeout=self.timeout,
                proxies=self._proxies,
            )
        except Exception:
            return ''
        if r.status_code != 200:
            return ''
        try:
            data = r.json()
        except Exception:
            return r.text
        if isinstance(data, dict):
            for k in ('content', 'html', 'body', 'text', 'message'):
                if data.get(k):
                    return str(data[k])
            return json.dumps(data)
        return str(data)


def new_inbox(email_types=None, tries=4, proxies=None):
    last_err = None
    client = None
    for _ in range(tries):
        # The constructor pays emailnator's 6-attempt Cloudflare warm-up, so
        # build it once and only retry the address request; a raise from the
        # constructor itself (warm-up failed) rebuilds on the next try.
        if client is None:
            try:
                client = EmailNator(email_options=email_types, proxies=proxies)
            except Exception as exc:
                last_err = str(exc)
                time.sleep(2)
                continue
        try:
            addr = client.generate_email()
            if addr and '@' in addr:
                return client, addr
            last_err = 'no address returned'
        except Exception as exc:
            last_err = str(exc)
        time.sleep(2)
    raise RuntimeError(f'temp mail unavailable: {last_err}')


def new_whop_session(proxies=None):
    session = creq.Session(impersonate='chrome')
    if proxies:
        session.proxies.update(proxies)
    session.cookies.set('whop-core.device-token', secrets.token_hex(32),
                        domain='.whop.com')
    r = session.get(f'{WHOP_BASE}/', headers={
        'user-agent': UA,
        'accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'accept-language': 'en-US,en;q=0.9',
    }, timeout=30)
    log(f'whop homepage -> {r.status_code}')
    if r.status_code == 403:
        raise RuntimeError('whop.com Cloudflare-blocked; need residential proxy')
    return session


def api_headers(session=None, extra=None):
    h = {
        'accept': '*/*',
        'accept-language': 'en-US,en;q=0.9',
        'content-type': 'application/json',
        'origin': WHOP_BASE,
        'referer': f'{WHOP_BASE}/dashboard',
        'user-agent': UA,
        'x-whop-app-name': 'web',
        'whop-private-schema': 'true',
        'api-version-date': '2026-08-21',
        'x-fern-language': 'JavaScript',
        'x-fern-runtime': 'browser',
        'x-fern-runtime-version': UA,
    }
    if extra:
        h.update(extra)
    return h


def api_post(session, path, payload):
    r = session.post(f'{WHOP_BASE}{path}', headers=api_headers(),
                     json=payload, timeout=30)
    try:
        body = r.json()
    except Exception:
        body = {'raw': r.text[:500]}
    return r.status_code, body


_ADJECTIVES = [
    'quantum', 'neon', 'cosmic', 'velvet', 'crimson', 'lunar', 'solar',
    'arctic', 'ember', 'frost', 'golden', 'silver', 'shadow', 'storm',
    'nova', 'orbit', 'pixel', 'vapor', 'cyber', 'astro', 'midnight',
    'royal', 'iron', 'cobalt', 'amber', 'jade', 'onyx', 'quartz',
]
_NOUNS = [
    'falcon', 'dragon', 'phoenix', 'wolf', 'tiger', 'raven', 'otter',
    'badger', 'hawk', 'lynx', 'puma', 'bison', 'orca', 'heron',
    'forge', 'harbor', 'summit', 'cascade', 'meadow', 'canyon',
    'atlas', 'beacon', 'citadel', 'horizon', 'vertex', 'apex',
]


def random_name():
    return f'{random.choice(_ADJECTIVES)} {random.choice(_NOUNS)} {random.randint(1000, 9999)}'


def create_business(session, name=None):
    name = name or random_name()
    code, body = api_post(session, '/api/v1/companies', {
        'title': name,
        'send_customer_emails': True,
    })
    if not (200 <= code < 300):
        raise RuntimeError(f'createCompany failed {code}: {str(body)[:300]}')
    print(f'business created: {body.get("id")} "{name}"')
    return body


def create_product(session, company_id, title=None):
    title = title or random_name()
    code, body = api_post(session, '/api/v1/products', {
        'title': title,
        'account_id': company_id,
        'visibility': 'visible',
    })
    if not (200 <= code < 300):
        raise RuntimeError(f'createProduct failed {code}: {str(body)[:300]}')
    print(f'product created: {body.get("id")} "{title}"')
    return body


def create_plan(session, company_id, product_id, price=10.00, currency='usd'):
    code, body = api_post(session, '/api/v1/plans', {
        'product_id': product_id,
        'account_id': company_id,
        'plan_type': 'one_time',
        'initial_price': price,
        'currency': currency,
        'unlimited_stock': True,
        'visibility': 'visible',
    })
    if not (200 <= code < 300):
        raise RuntimeError(f'createPlan failed {code}: {str(body)[:300]}')
    print(f'plan created: {body.get("id")} ${price} one-time')
    return body


def create_checkout(session, company_id, plan_id):
    code, body = api_post(session, '/api/v1/checkout_configurations', {
        'plan_id': plan_id,
        'account_id': company_id,
        'mode': 'payment',
        'currency': 'usd',
    })
    if not (200 <= code < 300):
        raise RuntimeError(f'checkoutConfiguration failed {code}: {str(body)[:300]}')
    url = body.get('purchase_url') or f'{WHOP_BASE}/checkout/{plan_id}'
    print(f'checkout ready: {url}')
    return body, url


def setup_full_business(session, price=10.00, tries=2):
    """createCompany -> createProduct -> createPlan -> createCheckout.

    Retried on the same session: a transient 5xx used to throw away the
    already-authenticated account (~35s of inbox + OTP + verify), and ids
    created by a failed try are reused instead of rebuilt."""
    last_err = RuntimeError('business setup failed')
    name = random_name()
    company = product = plan = None
    for attempt in range(1, tries + 1):
        try:
            if company is None:
                company = create_business(session, name)
            if product is None:
                product = create_product(session, company['id'], name)
            if plan is None:
                plan = create_plan(session, company['id'], product['id'], price)
            _, checkout_url = create_checkout(session, company['id'], plan['id'])
            return {
                'business_name': name,
                'company_id': company.get('id'),
                'product_id': product.get('id'),
                'plan_id': plan.get('id'),
                'price_usd': price,
                'checkout_url': checkout_url,
            }
        except Exception as exc:
            last_err = exc
            if attempt < tries:
                time.sleep(2)
    raise last_err


def find_key(obj, key):
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            found = find_key(v, key)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for v in obj:
            found = find_key(v, key)
            if found is not None:
                return found
    return None


def request_otp(session, email, anon_id):
    code, body = api_post(session, '/api/auth/login', {
        'email': email,
        'anonymous_id': anon_id,
        'verify_email': True,
    })
    text = json.dumps(body).lower()
    if code == 200 and find_key(body, 'ticket'):
        return 'OK', find_key(body, 'ticket')
    if 'already logged in' in text:
        return 'SESSION_AUTHED', None
    if code == 403:
        log(f'login 403: {text[:300]}')
        return 'ABORT', None
    if code == 429:
        log('login rate-limited (429)')
        return 'RATE', None
    log(f'login {code}: {text[:300]}')
    return 'NEW_EMAIL', None


def snapshot_inbox(client, email):
    return {m.get('messageID') for m in client.get_messages(email)
            if isinstance(m, dict) and m.get('messageID')}


def extract_code(text):
    m = CODE_RE.search(text or '')
    return m.group(1) if m else None


def wait_for_otp(client, email, seen, timeout, interval, should_stop=None):
    deadline = time.time() + timeout
    while True:
        # A single get_messages retries 6x with 20s timeouts, so re-check the
        # deadline (and the stop flag) *before* every poll — otherwise one slow
        # call overruns the budget by ~150s.
        if time.time() >= deadline:
            break
        if should_stop and should_stop():
            break
        for m in client.get_messages(email):
            if not isinstance(m, dict):
                continue
            mid = m.get('messageID')
            if not mid or mid in seen:
                continue
            seen.add(mid)
            sender = str(m.get('from', '')).lower()
            subject = str(m.get('subject', ''))
            if 'whop' not in sender and 'whop' not in subject.lower():
                continue
            log(f'mail from {m.get("from")} subj={subject!r}')
            code = extract_code(subject)
            if not code:
                code = extract_code(client.fetch_body(mid))
            if code:
                return code
        remaining = int(deadline - time.time())
        if remaining <= 0:
            break
        log(f'waiting for OTP... {remaining}s left')
        time.sleep(interval)
    return None


def verify_otp(session, ticket, otp):
    code, body = api_post(session, '/api/auth/verify', {
        'ticket': ticket,
        'otp': str(otp),
    })
    return code, body


def whoami(session):
    h = api_headers()
    h.pop('content-type', None)
    r = session.get(f'{WHOP_BASE}/api/v1/users/me', headers=h, timeout=30)
    try:
        return r.status_code, r.json()
    except Exception:
        return r.status_code, {}


def save_account(out_path, record):
    with open(out_path, 'a', encoding='utf-8') as f:
        f.write(json.dumps(record) + '\n')


def create_checkout_account(proxies=None, price=10.00, otp_timeout=180,
                            poll_interval=2, max_attempts=5,
                            email_types=None, should_stop=None,
                            out_path=None):
    """Farm one Whop account end-to-end: temp-mail OTP login -> business ->
    product -> $price one-time plan -> checkout URL. Returns the record dict
    (email, tokens, checkout_url, ...). Raises RuntimeError when no account
    could be created within max_attempts.

    proxies      — requests-style {'http': url, 'https': url} dict (whop.com
                   is Cloudflare-fronted; residential strongly recommended)
    should_stop  — optional callable returning True to abort early; polled
                   between attempts and while waiting for the OTP
    out_path     — optionally append the JSON record to a .jsonl file"""
    anon_id = str(uuid.uuid4())
    tried = set()
    last_err = 'no attempts made'
    session = new_whop_session(proxies)

    # Whop's disposable-email classifier has progressively burned emailnator's
    # shared inbox pool — first dotGmail's @gmail.com form, then googleMail's
    # @googlemail.com form (both return 400 "disposable" or the generic
    # "we couldn't complete this request"). plusGmail hands out canonical
    # @gmail.com addresses with a +tag subaddress (e.g. name+x7k@gmail.com)
    # which Gmail routes to a real mailbox but doesn't flag as disposable
    # the way the bare-dot or shared-inbox forms do.
    if email_types is None:
        email_types = ['plusGmail', 'googleMail']

    for attempt in range(1, max_attempts + 1):
        if should_stop and should_stop():
            raise RuntimeError('stopped')
        try:
            client, email = new_inbox(email_types, proxies=proxies)
        except RuntimeError as exc:
            last_err = str(exc)
            log(f'[attempt {attempt}/{max_attempts}] {exc}')
            time.sleep(2)
            continue
        if email.lower() in tried:
            continue
        tried.add(email.lower())
        log(f'[attempt {attempt}/{max_attempts}] email={email}')

        seen = snapshot_inbox(client, email)
        status, ticket = request_otp(session, email, anon_id)

        if status == 'ABORT':
            last_err = 'login 403 (Cloudflare / bot block) — rotate proxy'
            session = new_whop_session(proxies)
            continue
        if status == 'SESSION_AUTHED':
            session = new_whop_session(proxies)
            continue
        if status == 'RATE':
            time.sleep(15)
            continue
        if status != 'OK':
            time.sleep(2)
            continue

        otp = None
        if not (should_stop and should_stop()):
            # Retries past the first burn the full otp_timeout on an inbox the
            # disposable-email classifier likely already killed (5 attempts
            # would otherwise cost 900s); cap them.
            otp_wait = otp_timeout if attempt == 1 else min(otp_timeout, 60)
            otp = wait_for_otp(client, email, seen, otp_wait, poll_interval,
                               should_stop=should_stop)
        if not otp:
            last_err = f'no OTP arrived for {email}'
            continue

        code, body = verify_otp(session, ticket, otp)
        if not (200 <= code < 300):
            last_err = f'verify failed {code}: {json.dumps(body)[:200]}'
            continue
        log(f'verify ok ({code})')

        cookies = session.cookies.get_dict()
        record = {
            'created_at': time.strftime('%Y-%m-%d %H:%M:%S'),
            'email': email,
            'user_id': cookies.get('whop-core.user-id'),
            'access_token': cookies.get('whop-core.access-token'),
            'refresh_token': cookies.get('whop-core.refresh-token'),
        }
        me_code, me = whoami(session)
        if me_code == 200:
            record['username'] = me.get('username')

        try:
            record.update(setup_full_business(session, price=price))
        except Exception as exc:
            # Session is authenticated — fall through to the next attempt
            # instead of killing the whole farm on a transient 5xx.
            last_err = f'business setup failed: {exc}'
            log(f'[attempt {attempt}/{max_attempts}] {last_err}')
            continue

        if out_path:
            try:
                save_account(out_path, record)
            except OSError:
                pass
        return record

    raise RuntimeError(f'account creation failed: {last_err}')


def run(max_attempts=6, otp_timeout=180, poll_interval=5,
        out_path='accounts.jsonl', email_types=None, price=10.00):
    try:
        record = create_checkout_account(
            price=price, otp_timeout=otp_timeout,
            poll_interval=poll_interval, max_attempts=max_attempts,
            email_types=email_types, out_path=out_path,
        )
        log(f'saved -> {out_path}')
        log(f'checkout live: {record["checkout_url"]}')
        return 0
    except RuntimeError as exc:
        log(str(exc))
        return 1


def main():
    p = argparse.ArgumentParser(description='Whop: temp mail -> account -> business -> $10 checkout')
    p.add_argument('--attempts', type=int, default=6,
                   help='max temp-email attempts (default 6)')
    p.add_argument('--otp-timeout', type=int, default=180,
                   help='seconds to wait for OTP email (default 180)')
    p.add_argument('--interval', type=float, default=5,
                   help='inbox poll seconds (default 5)')
    p.add_argument('--price', type=float, default=10.00,
                   help='checkout price USD (default 10)')
    p.add_argument('--out', default='accounts.jsonl',
                   help='output jsonl file (default accounts.jsonl)')
    p.add_argument('--types', nargs='+', default=None, choices=EmailNator.TYPES,
                   help='emailnator email types')
    args = p.parse_args()
    sys.exit(run(args.attempts, args.otp_timeout, args.interval,
                 args.out, args.types, args.price))


if __name__ == '__main__':
    main()
