"""
Fragment proxy: усі запити до fragment.com і oauth.telegram.org (вхід і купівля) йдуть через нього.
Задається в Адмін-панелі → Fragment → Проксі (або змінною середовища FRAGMENT_PROXY).
Формат: http://host:port або http://логін:пароль@host:port. Порожньо — напряму.
TON-мережа (toncenter / tonapi) через проксі не ходить.
"""
import re
import time
import urllib.error
import urllib.parse
import urllib.request

_PROXY = ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


def normalize(url):
    """Перевіряє і нормалізує адресу проксі. Порожній рядок — без проксі."""
    url = str(url or "").strip()
    if not url:
        return ""
    if "://" not in url:
        url = "http://" + url
    p = urllib.parse.urlsplit(url)
    if p.scheme not in ("http", "https"):
        raise ValueError("Підтримуються лише HTTP/HTTPS-проксі (http://host:port)")
    if not p.hostname or not p.port:
        raise ValueError("Вкажіть проксі у форматі http://host:port або http://логін:пароль@host:port")
    return url


def set_proxy(url):
    global _PROXY
    _PROXY = normalize(url)


def get_proxy():
    return _PROXY


def masked(url=None):
    url = _PROXY if url is None else url
    return re.sub(r"//([^:@/]+):([^@/]+)@", r"//\1:•••@", url) if url else ""


def opener(follow_redirects=False):
    handlers = [] if follow_redirects else [_NoRedirect]
    handlers.append(urllib.request.ProxyHandler({"http": _PROXY, "https": _PROXY} if _PROXY else {}))
    return urllib.request.build_opener(*handlers)


def check(url=None, timeout=15):
    """Перевірка проксі: відкриваємо fragment.com через нього. → (ok, текст)."""
    saved = _PROXY
    try:
        if url is not None:
            set_proxy(url)
        t0 = time.time()
        rq = urllib.request.Request("https://fragment.com/", headers={"User-Agent": "Mozilla/5.0"})
        try:
            r = opener().open(rq, timeout=timeout)
            st = r.status
        except urllib.error.HTTPError as e:
            st = e.code
        ms = int((time.time() - t0) * 1000)
        via = "через проксі" if _PROXY else "напряму"
        return st < 500, f"fragment.com відповів {st} {via} за {ms} мс"
    except Exception as e:
        return False, f"fragment.com недоступний: {e}"
    finally:
        globals()["_PROXY"] = saved

