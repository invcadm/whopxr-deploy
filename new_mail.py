"""mail.cx temp-mail client.

Drop-in replacement for the emailnator client on the Whop flows (/wp, /cwp,
/mcwp and the /cwp account farmer). mail.cx is a free, no-signup temp-mail
service; its web UI talks to the same REST backend as the paid API but on the
site origin and keyed only by a browser-generated `X-Client-ID` — no token.

Reverse-engineered endpoints (base https://mail.cx):

    GET  /v1/config                      -> {"system_domains":[...],
                                             "local_part_rules":{...},
                                             "ttl_seconds":3600}
    GET  /v1/inbox/{addr}                long-poll one address; blocks up to
                                         25 s, then 204. 200:
                                         {"emails":[{id, from_email, subject,
                                          preview_text, created_at}],
                                          "next_since": "..."}
    GET  /v1/email/{id}                  full parsed email (text + html +
                                         attachments)
    DELETE /v1/inbox/{addr}              clear every email at the address

Nothing to create — a mailbox is implicit; mail buffers the moment the SMTP
gateway accepts it. Addresses are local-part + a system domain from
/v1/config.

Same method surface as `Email.EmailNator` (generate_email / get_messages /
fetch_body) so callers can swap the class with no other change.
"""
import json
import random
import string
import time
import urllib.parse
import uuid

# ponytail: curl_cffi Chrome fingerprint, matching Email.py — mail.cx is
# Cloudflare-fronted and a bare requests TLS handshake can be 403'd there.
from curl_cffi import requests as requests

BASE = 'https://mail.cx'
_CONFIG_URL = f'{BASE}/v1/config'

# Fallback domains used only when /v1/config is unreachable.
_FALLBACK_DOMAINS = ['uqu.me', '9k3r.com', 'ddker.com']
_ALPHABET = string.ascii_lowercase + string.digits

_UA = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
       '(KHTML, like Gecko) Chrome/153.0.0.0 Safari/537.36')


class MailCxMail:
    """mail.cx client (EmailNator-compatible surface)."""

    TYPES = _FALLBACK_DOMAINS

    def __init__(self, email_options=None, timeout=35, max_retries=3,
                 proxies=None):
        # email_options is accepted for EmailNator API-compat and ignored:
        # mail.cx picks the domain itself from its system list.
        self.timeout = timeout
        self.max_retries = max_retries
        self._proxies = proxies
        self._config: dict | None = None
        self._bodies: dict[str, str] = {}
        self._client_id = str(uuid.uuid4())
        self.session = requests.Session(impersonate='chrome')
        if proxies:
            self.session.proxies.update(proxies)

    def _headers(self):
        return {
            'accept': 'application/json, text/plain, */*',
            'accept-language': 'en-US,en;q=0.9',
            'referer': f'{BASE}/',
            'x-client-id': self._client_id,
            'user-agent': _UA,
            'sec-ch-ua': '"Google Chrome";v="153", "Not_A Brand";v="8", "Chromium";v="153"',
            'sec-ch-ua-mobile': '?0',
            'sec-ch-ua-platform': '"Windows"',
        }

    def _req(self, method, url, params=None, timeout=None):
        """One request with proxy/retry handling. Returns the response or None."""
        for attempt in range(1, self.max_retries + 1):
            req_proxies = self._proxies if attempt % 2 == 1 else None
            try:
                r = self.session.request(
                    method, url,
                    headers=self._headers(),
                    params=params,
                    timeout=timeout or self.timeout,
                    proxies=req_proxies,
                )
                if r.status_code == 429 or r.status_code >= 500:
                    if attempt < self.max_retries:
                        time.sleep(1.5 * attempt)
                    continue
                return r
            except Exception:
                if attempt < self.max_retries:
                    time.sleep(1.5 * attempt)
        return None

    def _get_config(self) -> dict:
        if self._config is not None:
            return self._config
        r = self._req('GET', _CONFIG_URL)
        self._config = r.json() if (r is not None and r.status_code == 200) else {}
        return self._config

    def generate_email(self):
        """Return a fresh address: random local part + the default system
        domain from /v1/config. Returns None only if /v1/config is unreachable
        and no fallback domain is usable (callers treat None as failure)."""
        cfg = self._get_config()
        domains = [d.get('domain') for d in (cfg.get('system_domains') or [])
                   if isinstance(d, dict) and d.get('domain')]
        default = next((d.get('domain') for d in (cfg.get('system_domains') or [])
                        if isinstance(d, dict) and d.get('default')), None)
        if not default:
            default = domains[0] if domains else random.choice(_FALLBACK_DOMAINS)
        rules = cfg.get('local_part_rules') or {}
        try:
            lo = max(2, int(rules.get('min_length') or 3))
            hi = min(20, int(rules.get('max_length') or 20))
        except (TypeError, ValueError):
            lo, hi = 3, 20
        reserved = set(rules.get('reserved') or [])
        for _ in range(30):
            n = random.randint(lo, hi)
            local = ''.join(random.choice(_ALPHABET) for _ in range(n))
            if local not in reserved:
                return f'{local}@{default}'
        return None

    @staticmethod
    def _unwrap(raw):
        if isinstance(raw, dict):
            raw = raw.get('emails') or raw.get('data') or raw.get('messages') or []
        if not isinstance(raw, list):
            return []
        out = []
        for m in raw:
            if not isinstance(m, dict):
                continue
            # mail.cx keys each message `id` and the sender `from_email`; the
            # OTP scanner keys on `messageID` / `from` — alias them.
            if 'messageID' not in m and m.get('id') is not None:
                m['messageID'] = m['id']
            if 'from' not in m and m.get('from_email'):
                m['from'] = m['from_email']
            out.append(m)
        return out

    def get_messages(self, email_address):
        """Long-poll the inbox — GET /v1/inbox/{addr}. Blocks up to ~25 s then
        returns [] on 204; returns parsed messages as soon as mail lands."""
        path = urllib.parse.quote(str(email_address), safe='')
        r = self._req('GET', f'{BASE}/v1/inbox/{path}',
                      params={'limit': 20}, timeout=max(30.0, self.timeout))
        if r is None or r.status_code != 200:
            return []
        try:
            data = r.json()
        except Exception:
            return []
        return self._unwrap(data)

    def fetch_body(self, message_id):
        """Fetch a full parsed body — GET /v1/email/{id}. Bodies are not sent
        with the inbox list, so this is a second round-trip (cached)."""
        key = str(message_id)
        if key in self._bodies:
            return self._bodies[key]
        path = urllib.parse.quote(key, safe='')
        r = self._req('GET', f'{BASE}/v1/email/{path}')
        if r is None or r.status_code != 200:
            return ''
        try:
            data = r.json()
        except Exception:
            return r.text or ''
        body = ''
        if isinstance(data, dict):
            for k in ('html_body', 'text_body', 'html', 'text', 'body',
                      'content', 'message'):
                if data.get(k):
                    body = str(data[k])
                    break
            else:
                body = json.dumps(data)
        else:
            body = str(data)
        self._bodies[key] = body
        return body
