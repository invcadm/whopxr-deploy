import json
import time
import urllib.parse

# ponytail: emailnator is Cloudflare-fronted with Bot Fight Mode. Plain
# `requests` uses Python's default TLS handshake, which Cloudflare's JA3
# fingerprint check flags as non-browser and 403s regardless of proxy or
# headers. curl_cffi impersonates a real Chrome TLS + HTTP/2 fingerprint,
# so the challenge passes with just cookies. RequestException is aliased
# from the underlying requests package for the callers that catch it.
from curl_cffi import requests as requests  # module-level swap; API is source-compatible

try:
    from fake_useragent import UserAgent
    _UA = UserAgent()
except Exception:
    _UA = None

BASE = 'https://www.emailnator.com'
GENERATE_URL = f'{BASE}/generate-email'
MESSAGE_URL = f'{BASE}/message-list'

EMAIL_TYPES = ['domain', 'plusGmail', 'dotGmail', 'googleMail']

_DEFAULT_EMAIL_OPTIONS = ['dotGmail', 'googleMail']


class EmailNator:
    """emailnator.com client — new Next.js API (site rebuild).

    Old Laravel flow (XSRF-TOKEN cookie + root /generate-email, /message-list)
    is dead: the homepage sets zero cookies and the old routes 404. New
    endpoints need no auth:

        POST /api/generate-email   {"ids": [type_id, ...]}
        POST /api/message-list     {"email": addr, "limit": 20}
        GET  /api/message/{id}     (single message body)
        DELETE /api/delete-message/{id}

    Type ids (site bundle): domain=1, plusGmail=2, dotGmail=3, googleMail=8.
    Usage:
        client = EmailNator()
        addr  = client.generate_email()
        msgs  = client.get_messages(addr)
    """

    EMAIL_TYPES = ['domain', 'plusGmail', 'dotGmail', 'googleMail']
    _TYPE_IDS = {'domain': 1, 'plusGmail': 2, 'dotGmail': 3, 'googleMail': 8}

    def __init__(self, email_options=None, timeout=20, max_retries=3, proxies=None):
        self.email_options = email_options or list(_DEFAULT_EMAIL_OPTIONS)
        self.timeout = timeout
        self.max_retries = max_retries
        self._proxies = proxies
        self.session = requests.Session(impersonate='chrome')
        if proxies:
            self.session.proxies.update(proxies)
        try:
            self._init_session()
        except RuntimeError:
            # Init is best-effort — the API needs no cookies, only a clean
            # egress. generate_email() will surface the real error if any.
            pass

    def _user_agent(self):
        if _UA is not None:
            try:
                return _UA.chrome
            except Exception:
                pass
        return ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
                'AppleWebKit/537.36 (KHTML, like Gecko) '
                'Chrome/138.0.0.0 Safari/537.36')

    def _browser_headers(self):
        """Full Chrome/Windows fingerprint headers — a bare Mozilla UA on a
        Cloudflare-fronted site trips the bot heuristic."""
        return {
            'user-agent': self._user_agent(),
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
            'origin': BASE,
            'referer': f'{BASE}/',
        }

    def _init_session(self):
        """Warm-up homepage hit to pick up Cloudflare cookies. 200 non-challenge
        = success (the new site sets no session/XSRF cookies). Alternates
        proxy/direct across attempts — either egress can be challenge-walled
        independently, and emailnator has no geo requirement."""
        last_err = None
        for attempt in range(1, self.max_retries + 1):
            self.session.headers.clear()
            self.session.headers.update(self._browser_headers())
            req_proxies = self._proxies if attempt % 2 == 1 else None
            try:
                r = self.session.get(f'{BASE}/', timeout=self.timeout,
                                     proxies=req_proxies)
            except Exception as exc:
                last_err = f'homepage GET error: {exc}'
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
            last_err = f'homepage GET failed: {r.status_code}'
            if attempt < self.max_retries:
                time.sleep(1.5 * attempt)
        raise RuntimeError(last_err or 'emailnator init failed')

    def _fallback_email(self):
        """Local Gmail-style address (no inbox access). Kept for manual use —
        generate_email() returns None instead, since this address can never
        receive the OTP the caller is waiting for."""
        import random as _r
        firsts = ['james', 'john', 'sarah', 'emily', 'michael', 'jessica', 'david',
                  'lisa', 'robert', 'karen', 'mark', 'amanda', 'brian', 'nicole',
                  'chris', 'lauren', 'kevin', 'rachel', 'jason', 'megan', 'ryan',
                  'ashley', 'justin', 'steph', 'tyler', 'hannah', 'jordan', 'alexis']
        lasts = ['smith', 'brown', 'johnson', 'davis', 'wilson', 'miller', 'moore',
                 'taylor', 'anderson', 'thomas', 'lee', 'walker', 'clark', 'lewis',
                 'young', 'king', 'wright', 'scott', 'green', 'baker', 'adams']
        style = _r.randint(0, 4)
        f = _r.choice(firsts)
        l = _r.choice(lasts)
        if style == 0:
            local = f'{f}.{l}'
        elif style == 1:
            local = f'{f}{l}'
        elif style == 2:
            local = f'{f[0]}.{l}'
        elif style == 3:
            local = f'{f}.{l[0]}'
        else:
            local = f'{f}{l}{_r.randint(10, 999)}'
        if _r.random() < 0.3 and '.' not in local:
            mid = len(local) // 2
            local = local[:mid] + '.' + local[mid:]
        return f'{local}@gmail.com'

    def generate_email(self):
        """Generate one address via POST /api/generate-email {"ids": [...]}.

        Returns the address, or None when no inbox could be created — callers
        must treat None as "no email generated", not as an address.
        """
        payload = {'ids': [self._TYPE_IDS.get(t) for t in self.email_options
                           if t in self._TYPE_IDS] or [3, 8]}
        last_err = None
        for attempt in range(1, self.max_retries + 1):
            req_proxies = self._proxies if attempt % 2 == 1 else None
            try:
                r = self.session.post(
                    f'{BASE}/api/generate-email',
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
                    # Permanent (non-429 4xx): retrying only burns the caller's
                    # budget, and no inbox exists to hand back.
                    return None
                addr = r.json().get('email')
                if addr and isinstance(addr, str) and '@' in addr:
                    return addr
                last_err = f'no address in response: {(r.text or "")[:120]}'
                if attempt < self.max_retries:
                    time.sleep(1.5 * attempt)
            except Exception as exc:
                last_err = str(exc)
                if attempt < self.max_retries:
                    time.sleep(1.5 * attempt)
        # Exhausted: no inbox was ever created, so there is no address to
        # return. A fabricated one would fail later at OTP time instead.
        return None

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
            # UI ad rows / premium-upsell rows aren't real mail.
            if m.get('locked') or m.get('messageID') == 'ADSVPN':
                continue
            # New API keys each message `id`; alias to `messageID`.
            if 'messageID' not in m and m.get('id') is not None:
                m['messageID'] = m['id']
            out.append(m)
        return out

    def get_messages(self, email_address):
        """Fetch inbox messages — POST /api/message-list {"email", "limit"}."""
        for attempt in range(1, self.max_retries + 1):
            req_proxies = self._proxies if attempt % 2 == 1 else None
            try:
                r = self.session.post(
                    f'{BASE}/api/message-list',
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
        """Fetch one message body — GET /api/message/{id}."""
        msg_path = urllib.parse.quote(str(message_id), safe='')
        for attempt in range(1, self.max_retries + 1):
            try:
                r = self.session.get(
                    f'{BASE}/api/message/{msg_path}',
                    headers=self._api_headers(),
                    timeout=self.timeout,
                    proxies=self._proxies,
                )
                if r.status_code == 429 or r.status_code >= 500:
                    if attempt < self.max_retries:
                        time.sleep(1.5 * attempt)
                    continue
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
            except Exception:
                if attempt < self.max_retries:
                    time.sleep(1.5 * attempt)
                    continue
                return ''
        return ''


def generate_email(email_options=None):
    """Convenience wrapper: build client, return single email address."""
    client = EmailNator(email_options=email_options)
    return client.generate_email()


def generate_emails(count, email_options=None, delay=0.5):
    """Generate up to `count` email addresses. Returns list of strings.

    A fresh session is used per email to maximize reliability.
    """
    results = []
    for _ in range(count):
        try:
            client = EmailNator(email_options=email_options)
            addr = client.generate_email()
        except Exception:
            addr = None
        if addr:
            results.append(addr)
            print(addr)
        time.sleep(delay)
    return results


def _loop(count=None, delay=1.0, email_options=None):
    """Continuously generate and print emails.

    count = None  -> infinite loop (Ctrl+C to stop)
    count = int   -> stop after that many
    """
    n = 0
    try:
        while count is None or n < count:
            try:
                client = EmailNator(email_options=email_options)
                addr = client.generate_email()
            except Exception as exc:
                addr = None
                print(f'[error] {exc}')
            if addr:
                n += 1
                print(f'[{n:>4}] {addr}')
            else:
                print('[error] no email returned')
            time.sleep(delay)
    except KeyboardInterrupt:
        print('\nstopped')


if __name__ == '__main__':
    import argparse

    p = argparse.ArgumentParser(description='Generate emails via emailnator.com')
    p.add_argument('-n', '--count', type=int, default=None,
                   help='number of emails (default: infinite)')
    p.add_argument('-d', '--delay', type=float, default=1.0,
                   help='seconds between generations (default: 1.0)')
    p.add_argument('--types', nargs='+', default=_DEFAULT_EMAIL_OPTIONS,
                   choices=EMAIL_TYPES,
                   help='email types to request')
    args = p.parse_args()

    _loop(count=args.count, delay=args.delay, email_options=args.types)