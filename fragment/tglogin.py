"""
Новий вхід Telegram на сайти (OpenID, telegram-login.js) — так, як тепер входить fragment.com.

Старий вхід (bot_id + /auth/request) Telegram вимкнув: відповідає «deprecated».
Новий шлях (з'ясовано fragment_probe на живому fragment.com):
  1. GET  oauth.telegram.org/auth?response_type=post_message&client_id=…&redirect_uri=…&scope=openid profile
     → сторінка вікна входу; з неї беремо точні адреси /auth/request, /auth/login і confirmUrl (/auth/auth?…);
  2. POST /auth/request  phone=+…        → Telegram надсилає в застосунок «Запит на вхід»;
  3. POST /auth/login (кожні 3 с)        → {"status":"waiting"} … поки людина не натисне «Прийняти»;
  4. GET  confirmUrl                     → сторінка з id_token (JWT), який вікно передає сайту (postMessage);
  5. сайт (fragment.com) отримує {id_token, user} і робить logIn.

Лише стандартна бібліотека Python. Запити йдуть через Fragment proxy (net.py), якщо він заданий.
"""
import base64
import html as _html
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from . import net

OAUTH = "https://oauth.telegram.org"
UA = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}")


class LoginError(Exception):
    pass


def jwt_payload(token):
    try:
        p = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    except Exception:
        return None


class TgLogin:
    def __init__(self, client_id, origin, redirect_uri=None, scope="openid profile", log=None):
        self.client_id, self.origin = str(client_id), origin.rstrip("/")
        self.redirect_uri = redirect_uri or self.origin + "/"
        self.scope = scope
        self.log = log or (lambda *a: None)
        self.jar = {}
        self.page = ""
        self.urls = {}
        self.id_token = self.user = None
        self.last = None
        self.qtoken = self.qr_link = self.match_code = None
        self.consumed = False
        self.subpage = ""

    # ---------- HTTP ----------
    def _req(self, path, data=None, ajax=True, timeout=20):
        url = path if path.startswith("http") else OAUTH + path
        hdr = {"User-Agent": UA, "Accept-Language": "ru,uk;q=0.9,en;q=0.8"}
        if ajax:
            hdr.update({"Origin": OAUTH, "Referer": self.urls.get("page", OAUTH + "/auth"), "X-Requested-With": "XMLHttpRequest",
                        "Accept": "application/json, text/javascript, */*; q=0.01"})
        else:
            hdr.update({"Accept": "text/html,application/xhtml+xml,*/*;q=0.8", "Referer": self.origin + "/"})
        if self.jar:
            hdr["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.jar.items() if v)
        body = urllib.parse.urlencode(data).encode() if isinstance(data, dict) else data
        if body is not None:
            hdr["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8"
        rq = urllib.request.Request(url, data=body, headers=hdr, method="POST" if body is not None else "GET")
        try:
            r = net.opener().open(rq, timeout=timeout)  # через Fragment proxy, якщо задано
            st, h, b = r.status, r.headers, r.read()
        except urllib.error.HTTPError as e:
            st, h, b = e.code, e.headers, e.read() or b""
        except Exception as e:
            raise LoginError(f"мережа: {e}")
        for c in h.get_all("Set-Cookie") or []:
            nv = c.split(";", 1)[0]
            if "=" in nv:
                k, v = nv.split("=", 1)
                if v.strip() and v.strip() != "DELETED":
                    self.jar[k.strip()] = v.strip()
                else:
                    self.jar.pop(k.strip(), None)
        return st, h, b.decode("utf-8", "replace")

    @staticmethod
    def _js_url(s):
        return _html.unescape(s.replace("\\/", "/").replace("\\x26", "&").replace("\\u0026", "&"))

    # ---------- 1. вікно входу ----------
    def open(self):
        q = urllib.parse.urlencode({"response_type": "post_message", "client_id": self.client_id,
                                    "redirect_uri": self.redirect_uri, "scope": self.scope}, quote_via=urllib.parse.quote)
        self.urls["page"] = f"{OAUTH}/auth?{q}"
        st, h, page = self._req(self.urls["page"], ajax=False)
        self.page = page
        self.log(f"TG-вхід: вікно {st}, {len(page)} байт")
        if st != 200 or "<" not in page:
            raise LoginError(f"Telegram не відкрив вікно входу: {st} {page[:120]}")
        for key, pat in (("request", r"['\"](/auth/request\?[^'\"]+)['\"]"), ("login", r"['\"](/auth/login\?[^'\"]+)['\"]"),
                         ("confirm", r"confirmUrl\s*=\s*['\"]([^'\"]+)['\"]")):
            m = re.search(pat, page)
            if m:
                self.urls[key] = self._js_url(m.group(1))
        self.urls.setdefault("request", f"/auth/request?{q}")
        self.urls.setdefault("login", f"/auth/login?{q}")
        return self

    # ---------- 2. запит у застосунок ----------
    @property
    def q(self):
        """Параметри вікна так, як їх пише сам Telegram (з адреси /auth/login на сторінці)."""
        return self.urls.get("login", "").split("?", 1)[1] if "?" in self.urls.get("login", "") else self.urls["page"].split("?", 1)[1]

    def _subpage(self, extra):
        st, h, page = self._req(f"/auth/auth?{self.q}&{extra}", ajax=False)
        loc = h.get("Location") or ""
        if loc and st in (301, 302, 303):
            st, h, page = self._req(urllib.parse.urljoin(OAUTH, loc), ajax=False)
        self.log(f"TG-вхід: /auth/auth&{extra} → {st}, {len(page)} байт")
        for key, pat in (("request", r"['\"](/auth/request\?[^'\"]+)['\"]"), ("login", r"['\"](/auth/login\?[^'\"]+)['\"]")):
            m = re.search(pat, page)
            if m:
                self.urls[key] = self._js_url(m.group(1))
        self.subpage = page
        return page

    def request(self, phone):
        if not self.page:
            self.open()
        try:
            self._subpage("phone_login=1")  # як кнопка «Увійти за номером» у вікні
        except LoginError:
            pass
        phone = "+" + re.sub(r"\D", "", str(phone))
        st, h, body = self._req(self.urls["request"], {"phone": phone})
        self.log(f"TG-вхід: /auth/request → {st} {body[:120]}")
        b = body.strip()
        if st != 200 or b in ("", "false", "deprecated") or "error" in b.lower()[:40]:
            try:
                err = json.loads(b).get("error") if b.startswith("{") else b
            except ValueError:
                err = b
            raise LoginError(f"Telegram не прийняв номер: {err or st}")
        return True

    # ---------- 2б. QR-код (force_qr) ----------
    def qr_start(self):
        """→ посилання для входу (його ж показуємо QR-кодом). Telegram оновлює його — дивись self.qr_link після poll()."""
        if not self.page:
            self.open()
        page = self._subpage("force_qr=1")
        def grab(*pats):
            for pat in pats:
                m = re.search(pat, page)
                if m:
                    return self._js_url(m.group(1))
            return None
        self.qtoken = grab(r"window\.qtoken\s*=\s*['\"]([^'\"]+)", r"setToken\(\s*['\"]([^'\"]+)", r"qtoken['\"]?\s*[:=]\s*['\"]([^'\"]+)")
        self.qr_link = grab(r"setDirectLink\(\s*['\"]([^'\"]+)", r"['\"]((?:tg:|https:)\\?/\\?/[^'\"]*login[^'\"]*token=[^'\"]+)['\"]",
                            r"href=['\"](tg://[^'\"]+)['\"]", r"setQrLink\(\s*['\"]([^'\"]+)")
        self.log(f"TG-вхід: QR qtoken={'є' if self.qtoken else 'нема'}, посилання={'є' if self.qr_link else 'нема'}")
        if not self.qr_link and not self.qtoken:
            raise LoginError("Telegram не дав QR-код")
        return self.qr_link

    # ---------- 3. очікування підтвердження ----------
    def poll(self):
        """→ 'waiting' | 'ok' | 'declined' | інший статус. Після 'ok' — finish()."""
        url = self.urls["login"]
        if self.qtoken and not self.consumed:
            url += "&qtoken=" + urllib.parse.quote(self.qtoken)
        st, h, body = self._req(url, b"")
        self.last = body.strip()[:300]
        try:
            j = json.loads(body)
        except ValueError:
            j = {"status": "ok" if body.strip() == "true" else body.strip()[:40] or "waiting"}
        if not isinstance(j, dict):
            j = {"status": "ok" if j is True else "waiting"}
        tok = JWT_RE.search(body)
        if tok:
            self.id_token = tok.group(0)
        s = str(j.get("status") or ("ok" if j.get("result") or j.get("ok") else "waiting")).lower()
        if s == "refresh":  # QR застарів — Telegram видав новий
            self.qr_link = j.get("url") or self.qr_link
            self.qtoken = j.get("qtoken") or self.qtoken
            return "refresh"
        if s == "consumed":  # QR відскановано; може треба вибрати код у Telegram
            self.consumed = True
            if j.get("match_code") and not self.match_code:
                self.match_code = str(j["match_code"]) if not isinstance(j["match_code"], bool) else ""
                try:
                    _, _, pg = self._req(f"/auth?{self.q}&quick_auth_token={urllib.parse.quote(self.qtoken or '')}", ajax=False)
                    m = re.search(r'class="[^"]*match[^"]*code[^"]*"[^>]*>\s*([^<]{1,16})<', pg)
                    if m and not self.match_code:
                        self.match_code = m.group(1).strip()
                    self.log(f"TG-вхід: потрібно вибрати код у Telegram: {self.match_code or '?'}")
                except LoginError:
                    pass
            return "consumed"
        if s == "confirmed":
            return "ok"
        if j.get("error"):
            s = "error:" + str(j["error"])[:80]
        for k in ("redirect", "redirect_to", "url", "confirm_url"):
            if isinstance(j.get(k), str) and "/auth" in j[k]:
                self.urls["confirm"] = self._js_url(j[k])
        return "ok" if s in ("ok", "success", "confirmed", "authorized", "logged_in", "done") else s

    def wait(self, timeout=180, every=3, on_tick=None):
        t0 = time.time()
        while time.time() - t0 < timeout:
            time.sleep(every)
            s = self.poll()
            if on_tick:
                on_tick(s)
            if s == "ok" or self.id_token:
                return True
            if s.startswith("error") or s in ("declined", "canceled", "cancelled", "expired", "rejected"):
                raise LoginError(f"Вхід не підтверджено: {s}")
        raise LoginError("Час на підтвердження минув")

    # ---------- 4. id_token ----------
    def finish(self):
        if not self.id_token:
            tries = [(f"/auth/push?{self.q}", None)]  # так робить сторінка після «confirmed»
            if self.urls.get("confirm"):
                tries += [(self.urls["confirm"], None), (self.urls["confirm"], b"")]
            tries += [(self.urls["page"], None)]
            for url, data in tries:
                st, h, body = self._req(url, data, ajax=data is not None)
                loc = h.get("Location") or ""
                m = JWT_RE.search(loc) or JWT_RE.search(body)
                self.log(f"TG-вхід: {url.split('?')[0]} → {st} {'id_token є' if m else 'без id_token'}"
                         + (f", Location={loc[:80]}" if loc else ""))
                if m:
                    self.id_token = m.group(0)
                    break
                if loc and "/auth" in loc:
                    st, h, body = self._req(urllib.parse.urljoin(OAUTH, loc), None, ajax=False)
                    m = JWT_RE.search(h.get("Location") or "") or JWT_RE.search(body)
                    if m:
                        self.id_token = m.group(0)
                        break
        if not self.id_token:
            raise LoginError("Telegram не віддав id_token після підтвердження")
        self.user = jwt_payload(self.id_token) or {}
        return {"id_token": self.id_token, "user": self.user}


def fragment_auth_param(result):
    """fragment.com: auth = btoa(encodeURIComponent(JSON.stringify({id_token, user})))."""
    s = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
    enc = urllib.parse.quote(s, safe="-_.!~*'()")
    return base64.b64encode(enc.encode()).decode()
