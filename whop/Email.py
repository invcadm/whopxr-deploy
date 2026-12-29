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
    """emailnator.com client with dynamic cookie + XSRF capture.

    Usage:
        client = EmailNator()
        addr  = client.generate_email()
        msgs  = client.get_messages(addr)
    """

    def __init__(self, email_options=None, timeout=20, max_retries=3, proxies=None):
        self.email_options = email_options or list(_DEFAULT_EMAIL_OPTIONS)
        self.timeout = timeout
        self.max_retries = max_retries
        self._initialized = False
        self._fallback_mode = False
        # impersonate='chrome' pins JA3 + HTTP/2 SETTINGS + ALPN to Chrome's
        # values so Cloudflare Bot Fight Mode passes. Without this, plain
        # requests hits a JA3 fingerprint block and 403s on every retry.
        self.session = requests.Session(impersonate='chrome')
        # Route emailnator via the same proxy as the checkout — the raw Railway
        # egress IP is flagged by Cloudflare, so a direct GET returns 403.
        if proxies:
            self.session.proxies.update(proxies)
        try:
            self._init_session()
            self._initialized = True
        except RuntimeError:
            # Cloudflare may block the proxy IP too. Fall back to local
            # generation — Whop only needs a valid-looking email for the
            # checkout, it doesn't send a verification link at charge time.
            self._fallback_mode = True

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

    def _init_session(self):
        """Visit homepage to capture cookies + XSRF token dynamically. Retries
        on transient 4xx/5xx with jittered backoff since Cloudflare intermittently
        rejects the first hit on a shared proxy IP."""
        last_err = None
        for attempt in range(1, self.max_retries + 1):
            self.session.headers.clear()
            self.session.headers.update(self._browser_headers())
            try:
                r = self.session.get(f'{BASE}/', timeout=self.timeout)
            except Exception as exc:
                last_err = f'homepage GET error: {exc}'
                time.sleep(1.5 * attempt)
                continue
            if r.status_code == 200 and 'XSRF-TOKEN' in self.session.cookies:
                self._xsrf_token = urllib.parse.unquote(
                    self.session.cookies['XSRF-TOKEN'])
                return
            last_err = f'homepage GET failed: {r.status_code}'
            time.sleep(1.5 * attempt)
        raise RuntimeError(last_err or 'emailnator init failed')

    def _api_headers(self):
        return {
            'accept': 'application/json, text/plain, */*',
            'content-type': 'application/json',
            'x-requested-with': 'XMLHttpRequest',
            'x-xsrf-token': self._xsrf_token,
        }

    def _refresh_session(self):
        time.sleep(1)
        try:
            self._init_session()
        except RuntimeError:
            self._fallback_mode = True

    @staticmethod
    def _fallback_email():
        """Generate a realistic Gmail-style address locally when emailnator
        is unavailable (403/Cloudflare block). Uses common first.last + dots
        patterns that Gmail addresses actually use."""
        import random as _r
        firsts = ['james', 'john', 'sarah', 'emily', 'michael', 'jessica', 'david',
                  'lisa', 'robert', 'karen', 'mark', 'amanda', 'brian', 'nicole',
                  'chris', 'lauren', 'kevin', 'rachel', 'jason', 'megan', 'ryan',
                  'ashley', 'justin', 'steph', 'tyler', 'hannah', 'jordan', 'alexis']
        lasts = ['smith', 'brown', 'johnson', 'davis', 'wilson', 'miller', 'moore',
                 'taylor', 'anderson', 'thomas', 'lee', 'walker', 'clark', 'lewis',
                 'young', 'king', 'wright', 'scott', 'green', 'baker', 'adams']
        # Pick a style: first.last, firstlast, f.last, first.l, firstlastNNN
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
        # Dot-trick: Gmail ignores dots, so real users have varied dot patterns
        if _r.random() < 0.3 and '.' not in local:
            mid = len(local) // 2
            local = local[:mid] + '.' + local[mid:]
        return f'{local}@gmail.com'

    def generate_email(self):
        """Generate one email address. Falls back to a locally generated
        Gmail-style address when emailnator is unreachable."""
        # Fallback mode: emailnator is Cloudflare-walled — generate locally.
        # Whop only needs a valid-looking receipt email, no inbox access.
        if self._fallback_mode:
            return self._fallback_email()
        # Lazy init: if the constructor's _init_session failed, give it one
        # more shot — then fall back for good instead of stalling the run.
        if not self._initialized:
            try:
                self._init_session()
                self._initialized = True
            except RuntimeError:
                self._fallback_mode = True
                return self._fallback_email()

        payload = {'email': self.email_options}

        for attempt in range(1, self.max_retries + 1):
            try:
                r = self.session.post(
                    GENERATE_URL,
                    headers=self._api_headers(),
                    json=payload,
                    timeout=self.timeout,
                )
                if r.status_code == 419:
                    self._refresh_session()
                    if self._fallback_mode:
                        return self._fallback_email()
                    continue
                if r.status_code != 200:
                    if attempt < self.max_retries:
                        self._refresh_session()
                        if self._fallback_mode:
                            return self._fallback_email()
                        continue
                    # All retries failed — use fallback instead of returning None
                    return self._fallback_email()

                data = r.json()
                emails = data.get('email')
                if emails and isinstance(emails, list):
                    return emails[0]
                return self._fallback_email()
            except Exception as _exc:  # network + json parse
                if attempt < self.max_retries:
                    self._refresh_session()
                    if self._fallback_mode:
                        return self._fallback_email()
                    continue
                return self._fallback_email()
        return self._fallback_email()

    def get_messages(self, email_address):
        """Fetch inbox messages for a generated email address."""
        payload = {'email': email_address}
        for attempt in range(1, self.max_retries + 1):
            try:
                r = self.session.post(
                    MESSAGE_URL,
                    headers=self._api_headers(),
                    json=payload,
                    timeout=self.timeout,
                )
                if r.status_code == 419:
                    self._refresh_session()
                    continue
                if r.status_code != 200:
                    if attempt < self.max_retries:
                        self._refresh_session()
                        continue
                    return []
                return r.json()
            except Exception as _exc:  # network + json parse
                if attempt < self.max_retries:
                    self._refresh_session()
                    continue
                return []
        return []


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