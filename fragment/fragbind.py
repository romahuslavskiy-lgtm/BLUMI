"""
Вхід у Fragment (fragment.com) від імені адміністратора магазину і виклики API Fragment.

  1. вхід QR-кодом або за номером телефону (новий вхід Telegram OpenID, tglogin.py);
  2. Fragment logIn → сесія fragment.com (cookies stel_ssid / stel_token);
  3. підключення гаманця магазину до сесії: ton_proof підписується ключем гаманця (без Tonkeeper);
  4. виклики /api?hash=… (пошук отримувача, рахунок на Stars / Premium).

Лише стандартна бібліотека Python. Усі запити до fragment.com ідуть через Fragment proxy (net.py), якщо він заданий.
"""
import base64
import json
import re
import urllib.error
import urllib.parse
import urllib.request

from . import net
from .tglogin import LoginError, TgLogin, fragment_auth_param

FRAGMENT = "https://fragment.com"
FRAGMENT_BOT_ID = "5444323279"
UA = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"


class BindError(Exception):
    pass


# ================================================================ HTTP з куками
def _req(url, data=None, cookies=None, headers=None, timeout=20):
    """→ (status, headers, body:str). Редіректи не виконуємо — з них треба взяти куки й tgAuthResult."""
    hdr = {"User-Agent": UA, **(headers or {})}
    if cookies:
        hdr["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items() if v)
    body = urllib.parse.urlencode(data).encode() if isinstance(data, dict) else data
    if body is not None:
        hdr.setdefault("Content-Type", "application/x-www-form-urlencoded")
    rq = urllib.request.Request(url, data=body, headers=hdr, method="POST" if body is not None else "GET")
    try:
        r = net.opener().open(rq, timeout=timeout)  # через Fragment proxy, якщо задано
        return r.status, r.headers, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, (e.read() or b"").decode("utf-8", "replace")
    except Exception as e:
        raise BindError(f"мережа: {e}")


def _set_cookies(headers, jar):
    for c in headers.get_all("Set-Cookie") or []:
        nv = c.split(";", 1)[0]
        if "=" in nv:
            k, v = nv.split("=", 1)
            if v and v != "DELETED":
                jar[k.strip()] = v.strip()
            else:
                jar.pop(k.strip(), None)


# ================================================================ вхід у Fragment
class FragmentLogin:
    def __init__(self, phone, log=print):
        self.phone = "+" + re.sub(r"\D", "", phone)
        self.log = log
        self.oauth = {}
        self.frag = {"stel_dt": "-120"}
        self.hash = None
        self.user = None

    def send_request(self):
        """Telegram надсилає в застосунок «Запит на вхід» на fragment.com (новий вхід OpenID)."""
        self.tg = TgLogin(FRAGMENT_BOT_ID, FRAGMENT, log=self.log)
        try:
            self.tg.request(self.phone)
        except LoginError as e:
            raise BindError(str(e))

    def qr_start(self):
        """Вхід QR-кодом: → посилання tg://… (показуємо QR або відкриваємо в Telegram на цьому ж пристрої)."""
        self.tg = TgLogin(FRAGMENT_BOT_ID, FRAGMENT, log=self.log)
        try:
            return self.tg.qr_start()
        except LoginError as e:
            raise BindError(str(e))

    def confirmed(self):
        try:
            s = self.tg.poll()
        except LoginError as e:
            raise BindError(str(e))
        if s.startswith("error") or s in ("declined", "canceled", "cancelled", "expired", "rejected"):
            raise BindError(f"вхід не підтверджено ({s})")
        return s == "ok" or bool(self.tg.id_token)

    @staticmethod
    def _auth_from(headers, body):
        loc = headers.get("Location") or ""
        m = re.search(r"tgAuthResult=([A-Za-z0-9+/=%_-]+)", loc) or re.search(r"tgAuthResult[\"':\s=]+[\"']([A-Za-z0-9+/=%]+)[\"']", body or "")
        if m:
            return urllib.parse.unquote(m.group(1))
        m = re.search(r"\{[^{}]*\"id\"\s*:\s*\d+[^{}]*\"hash\"\s*:\s*\"[a-f0-9]{64}\"[^{}]*\}", body or "")
        if m:
            return base64.b64encode(urllib.parse.quote(m.group(0), safe="").encode()).decode()
        return None

    def _fragment_page(self, path=None):
        path = path or getattr(self, "ref", "/")
        self.ref = path
        # Hash belongs to one rendered page only; never reuse it across checkouts.
        self.hash = None
        st, h, html = _req(FRAGMENT + path, cookies=self.frag, headers={"Accept": "text/html", "Referer": FRAGMENT + "/"})
        _set_cookies(h, self.frag)
        m = re.search(r'"apiUrl":"\\/api\?hash=([a-f0-9]+)"', html)
        if not m:
            raise BindError(f"Fragment не видав свіжий API hash для {path} (HTTP {st})")
        self.hash = m.group(1)
        return html

    def _api(self, method, **params):
        if not self.hash:
            self._fragment_page()
        for attempt in range(2):
            st, h, body = _req(f"{FRAGMENT}/api?hash={self.hash}", {"method": method, **params}, self.frag,
                               {"Accept": "application/json, text/javascript, */*; q=0.01", "X-Requested-With": "XMLHttpRequest",
                                "X-Aj-Referer": FRAGMENT + getattr(self, "ref", "/"), "Origin": FRAGMENT,
                                "Referer": FRAGMENT + getattr(self, "ref", "/")})
            _set_cookies(h, self.frag)
            try:
                j = json.loads(body)
            except ValueError:
                safe_body = re.sub(r'(?i)(stel_[a-z0-9_]+|token|hash|cookie|authorization)(["\\s:=]+)[^,}\\s"]+', r'\\1\\2[REDACTED]', body[:300])
                self.log(
                    f"Fragment API {method}: не JSON; HTTP={st}; ref={getattr(self, 'ref', '/')}; "
                    f"content_type={h.get('Content-Type', 'unknown')}; body={safe_body[:250]}"
                )
                raise BindError(f"Fragment API {method}: відповідь не JSON (HTTP {st}, {h.get('Content-Type', 'unknown')})")
            if j.get("error"):
                detail = re.sub(r'<[^>]+>', '', str(j.get("error")))[:300]
                self.log(
                    f"Fragment API помилка: method={method}; HTTP={st}; error={detail}; "
                    f"ref={getattr(self, 'ref', '/')}; hash_len={len(self.hash or '')}; "
                    f"session={'yes' if self.frag.get('stel_token') else 'no'}; "
                    f"wallet={'yes' if self.frag.get('stel_ton_token') else 'no'}; "
                    f"response_keys={','.join(sorted(str(k) for k in j.keys())[:20])}"
                )
                # initBuyStarsRequest is retried only by the checkout layer,
                # which first refreshes the page and obtains a new recipient.
                if attempt == 0 and method != "initBuyStarsRequest":
                    self._fragment_page()
                    continue
            return j
        return j

    def login(self):
        """Після підтвердження: id_token → Fragment logIn → сесія на fragment.com."""
        try:
            res = self.tg.finish()
        except LoginError as e:
            raise BindError(str(e))
        self.user = res.get("user") or {}
        self._fragment_page()
        r = self._api("logIn", auth=fragment_auth_param(res))
        if r.get("error"):
            raise BindError(f"Fragment не впустив: {r['error']}")
        if not self.frag.get("stel_token"):
            raise BindError("Fragment не створив сесію")

    def connect_wallet(self, wallet):
        """Підключити до цієї сесії Fragment гаманець бота: ton_proof підписуємо ключем з .env (без Tonkeeper)."""
        if self.frag.get("stel_ton_token"):
            return True
        html = self._fragment_page()
        pm = re.search(r'"ton_proof"\s*:\s*"([^"]*)"', html)
        if not pm:
            raise BindError("Fragment не видав ton_proof")
        account, device, proof = wallet.ton_proof(pm.group(1), "fragment.com")
        self.check_proof(account, device, proof)
        return True

    def check_proof(self, account, device, proof):
        r = self._api("checkTonProofAuth", account=json.dumps(account, separators=(",", ":")),
                      device=json.dumps(device, separators=(",", ":")), proof=json.dumps(proof, separators=(",", ":")))
        if not r.get("verified"):
            raise BindError(f"Fragment не підтвердив гаманець: {r.get('error') or r}")
        return r
