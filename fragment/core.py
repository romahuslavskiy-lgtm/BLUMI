"""
Автовидача Telegram Stars і Premium через Fragment (перенесено з vsepogodniy v127).

Вхід у Fragment — з Адмін-панелі Mini App:
  • QR-код: Fragment дає посилання входу, його показуємо QR-кодом і кнопкою в чаті з ботом;
  • номер телефону: Telegram надсилає «Запит на вхід», його треба підтвердити в застосунку;
  • cookies з fragment.com (запасний спосіб).
Оплату Fragment бот підписує сам ключем гаманця магазину (12 або 24 слова з Адмін-панелі) —
підтверджувати в Tonkeeper нічого не треба. Усі запити до fragment.com ідуть через Fragment proxy, якщо він заданий.
"""
import json
import re
import threading
import time
import urllib.parse
import urllib.request

from .fragbind import FragmentLogin
from .tonwallet import WALLET_LOCK


class Fragment:
    def __init__(self, S, log, load_session, save_session, clear_session, on_event=None):
        """S — налаштування (FRAGMENT_SEED, FRAGMENT_WALLET, TONCENTER_API_KEY…);
        load/save/clear_session — де зберігати сесію fragment.com (у боті: зашифровано в БД)."""
        self.S, self.log = S, log
        self._load_session, self._save_session, self._clear_session = load_session, save_session, clear_session
        self.on_event = on_event or (lambda text: None)
        self.cookies = self._load()
        self.state = {"step": "ok" if self.cookies else "idle"}
        self.bal = {"ton": None, "t": 0}
        self.on_link = None  # бот надсилає адміну кнопку з посиланням входу (tg:// з Mini App не відкривається)
        self.wallet = None  # TonWallet магазину — ним платимо і підключаємо гаманець до Fragment (ton_proof)

    # ---------- стан ----------
    @property
    def configured(self):
        return bool(self.S.FRAGMENT_SEED)

    @property
    def ready(self):
        return self.configured and bool(self.cookies) and self.state.get("step") != "expired"

    def info(self):
        return {"configured": self.configured, "connected": bool(self.cookies), "ready": self.ready,
                "state": {k: v for k, v in self.state.items() if k in ("step", "method", "qr", "code", "error", "user", "via", "ton", "at")},
                "wallet": self.S.FRAGMENT_WALLET, "balance": self.bal["ton"]}

    def _load(self):
        try:
            data = self._load_session()
            return data if isinstance(data, dict) and data.get("stel_ssid") else None
        except Exception:
            return None

    def _save(self, cookies):
        self.cookies = dict(cookies)
        self._save_session(self.cookies)

    # ---------- вхід через cookies з fragment.com ----------
    @staticmethod
    def parse_cookies(text):
        """Приймає: експорт Cookie-Editor (JSON-масив), JSON-об'єкт {назва: значення} або рядок «stel_ssid=…; stel_token=…»."""
        text = str(text or "").strip()
        jar = {}
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if isinstance(data, list):
            for c in data:
                if isinstance(c, dict) and c.get("name") and c.get("value") is not None:
                    jar[str(c["name"]).strip()] = str(c["value"]).strip()
        elif isinstance(data, dict):
            src = data.get("cookies") if isinstance(data.get("cookies"), (dict, list)) else data
            if isinstance(src, list):
                return Fragment.parse_cookies(json.dumps(src))
            jar = {str(k).strip(): str(v).strip() for k, v in src.items() if isinstance(v, (str, int))}
        else:
            for part in re.split(r"[;\n]+", text.replace("Cookie:", "")):
                if "=" in part:
                    k, v = part.split("=", 1)
                    if k.strip():
                        jar[k.strip()] = v.strip()
        stel = {k: v for k, v in jar.items() if k.startswith("stel_") and v}
        return stel or {k: v for k, v in jar.items() if v}

    def set_cookies(self, text):
        jar = self.parse_cookies(text)
        if not jar.get("stel_ssid") or not jar.get("stel_token"):
            raise RuntimeError("У cookies немає stel_ssid і stel_token — увійдіть на fragment.com і скопіюйте cookies ще раз")
        jar.setdefault("stel_dt", "-120")
        self._save(jar)
        self.state = {"step": "ok", "at": int(time.time()), "via": "cookies", "ton": bool(jar.get("stel_ton_token"))}
        self.log("Fragment: сесію додано з cookies" + ("" if jar.get("stel_ton_token") else " (без stel_ton_token — гаманець підключиться під час першої покупки)"))
        self.on_event("✅ Fragment підключено (cookies). Автовидача Stars і Premium працює.")
        return jar

    def logout(self):
        self.cookies = None
        self.state = {"step": "idle"}
        try:
            self._clear_session()
        except Exception as e:
            self.log("Fragment: не вдалося видалити сесію:", e)

    # ---------- баланс гаманця (для плашки в Адмін-панелі) ----------
    def balance(self, force=False):
        if not self.S.FRAGMENT_WALLET:
            return None
        if not force and self.bal["ton"] is not None and time.time() - self.bal["t"] < 60:
            return self.bal["ton"]
        try:
            url = "https://toncenter.com/api/v2/getAddressBalance?address=" + urllib.parse.quote(self.S.FRAGMENT_WALLET)
            hdr = {"User-Agent": "Mozilla/5.0"}
            if self.S.TONCENTER_API_KEY:
                hdr["X-API-Key"] = self.S.TONCENTER_API_KEY
            with urllib.request.urlopen(urllib.request.Request(url, headers=hdr), timeout=10) as r:
                self.bal = {"ton": int(json.loads(r.read())["result"]) / 1e9, "t": time.time()}
        except Exception as e:
            self.log("Fragment: баланс гаманця не отримано:", repr(e))
        return self.bal["ton"]

    # ---------- вхід: QR або номер ----------
    def start_login(self, phone=None):
        if not self.configured:
            raise RuntimeError("Спочатку додайте гаманець: 12 або 24 слова (розділ «Гаманець» нижче)")
        if self.state.get("step") in ("starting", "qr", "phone_wait") and time.time() - self.state.get("started", 0) < 300:
            raise RuntimeError("Вхід уже триває — підтвердіть його в Telegram або зачекайте")
        if phone:
            self.state = {"step": "phone_wait", "method": "phone", "started": int(time.time())}
        else:
            self.state = {"step": "starting", "method": "qr", "started": int(time.time())}
        threading.Thread(target=self._phone_login, args=(phone,), daemon=True).start()

    def _link(self, link, first=False):
        if self.on_link and link:
            try:
                self.on_link(link, first)
            except Exception as e:
                self.log("Fragment: посилання входу адміну:", e)

    def _phone_login(self, phone):
        try:
            fl = FragmentLogin(phone or "0", self.log)
            if phone:
                fl.send_request()
                self.log("Fragment: запит на вхід надіслано в Telegram")
            else:
                link = fl.qr_start()
                self.state = {**self.state, "step": "qr", "qr": link}
                self._link(link, True)
            end = time.time() + (180 if phone else 300)
            while not fl.confirmed():
                if time.time() > end:
                    raise RuntimeError("Час вийшов: вхід не підтвердили в Telegram" + ("" if phone else " — отримайте QR ще раз"))
                if not phone and fl.tg.qr_link and fl.tg.qr_link != self.state.get("qr"):
                    self.state = {**self.state, "qr": fl.tg.qr_link}  # Telegram оновив QR
                    self._link(fl.tg.qr_link)
                if fl.tg.match_code and self.state.get("code") != fl.tg.match_code:
                    self.state = {**self.state, "code": fl.tg.match_code}
                time.sleep(2 if not phone else 3)
            fl.login()
            ton = False
            if self.wallet:
                try:
                    ton = fl.connect_wallet(self.wallet)
                except Exception as e:
                    self.log("Fragment: гаманець магазину не підключено:", e)
            jar = {k: v for k, v in fl.frag.items() if v}
            jar.setdefault("stel_dt", "-120")
            self._save(jar)
            who = (fl.user or {}).get("preferred_username") or (fl.user or {}).get("name") or ""
            self.state = {"step": "ok", "at": int(time.time()), "via": "phone" if phone else "qr",
                          "ton": bool(jar.get("stel_ton_token")), "user": who}
            self.log(f"Fragment: вхід виконано ({who or 'акаунт'}), гаманець {'підключено' if jar.get('stel_ton_token') else 'НЕ підключено'}")
            self.on_event(f"✅ Fragment підключено{' (@' + who + ')' if who else ''}. "
                          + ("Автовидача Stars і Premium працює." if jar.get("stel_ton_token") or ton
                             else "⚠️ Гаманець до Fragment не підключився — він підключиться під час першої покупки."))
        except Exception as e:
            self.state = {"step": "error", "error": str(e)[:300]}
            self.log("Fragment: помилка входу:", e)

    # ---------- історія замовлень Fragment (тільки читання) ----------
    def orders_history(self, max_pages=30):
        """Try ten independent, read-only Fragment history paths in parallel.

        A successful strategy is remembered for later clicks. Every probe gets
        its own FragmentLogin/cookie copy so API hashes and Set-Cookie updates
        cannot race with one another.
        """
        if not self.cookies:
            raise RuntimeError("Fragment не підключено")

        from concurrent.futures import ThreadPoolExecutor, as_completed
        from html import unescape

        def clean(value):
            value = re.sub(r"<[^>]+>", " ", str(value or ""))
            return re.sub(r"\s+", " ", unescape(value)).strip()

        def parse_html(document):
            html = str(document or "")
            found = []
            rows = re.findall(r"<tr\b[^>]*>(.*?)</tr>", html, flags=re.I | re.S)
            if not rows:
                rows = re.findall(
                    r"<(?:div|li|article)\b[^>]*(?:history|transaction|order|row|item)[^>]*>(.*?)</(?:div|li|article)>",
                    html, flags=re.I | re.S,
                )
            for row in rows:
                text = clean(row)
                if not text:
                    continue
                recipient = ""
                link = re.search(
                    r"""href=["']https?://t\.me/([^"']+)["'][^>]*>(.*?)</a>""",
                    row, flags=re.I | re.S,
                )
                if link:
                    recipient = clean(link.group(2)).lstrip("@") or link.group(1).strip("/")
                if not recipient:
                    m = re.search(
                        r"""class=["'][^"']*(?:tm-inline-nowrap|username)[^"']*["'][^>]*>(.*?)</""",
                        row, flags=re.I | re.S,
                    )
                    recipient = clean(m.group(1)).lstrip("@") if m else ""
                amount = ""
                for pattern in (
                    r"""class=["'][^"']*tm-value[^"']*["'][^>]*>(.*?)</""",
                    r"""(?:Stars|Зірок|звёзд|⭐)\s*([0-9][0-9 ,.]*)""",
                    r"""([0-9][0-9 ,.]*)\s*(?:Stars|зірок|звёзд|⭐)""",
                ):
                    m = re.search(pattern, row if "<" in pattern else text, flags=re.I | re.S)
                    if m:
                        amount = re.sub(r"[^0-9]", "", clean(m.group(1)))
                        if amount:
                            break
                date = ""
                m = re.search(r"""<time\b[^>]*datetime=["']([^"']+)["']""", row, flags=re.I)
                if m:
                    date = unescape(m.group(1))
                if recipient or amount:
                    found.append({
                        "recipient": recipient,
                        "stars": int(amount) if amount else None,
                        "price_ton": "",
                        "date": date,
                    })
            return found

        def parse_json(payload):
            found = []
            seen = set()
            recipient_keys = ("recipient", "username", "user_name", "peer", "to", "receiver")
            amount_keys = ("stars", "amount", "quantity", "count", "num_stars", "value")
            date_keys = ("date", "created_at", "createdAt", "timestamp", "time")
            price_keys = ("price_ton", "ton", "price", "amount_ton")

            def walk(obj):
                if isinstance(obj, dict):
                    keys = {str(k).lower(): k for k in obj}
                    recipient = next((obj[keys[k]] for k in recipient_keys if k in keys), "")
                    amount = next((obj[keys[k]] for k in amount_keys if k in keys), None)
                    if recipient or amount is not None:
                        recipient_text = clean(recipient).lstrip("@")
                        digits = re.sub(r"[^0-9]", "", str(amount or ""))
                        date = next((str(obj[keys[k]]) for k in date_keys if k in keys), "")
                        price = next((str(obj[keys[k]]) for k in price_keys if k in keys), "")
                        ident = (recipient_text, digits, date, price)
                        if ident not in seen and (recipient_text or digits):
                            seen.add(ident)
                            try:
                                stars = int(digits) if digits else None
                            except ValueError:
                                stars = None
                            found.append({
                                "recipient": recipient_text,
                                "stars": stars,
                                "price_ton": price,
                                "date": date,
                            })
                    for value in obj.values():
                        walk(value)
                elif isinstance(obj, list):
                    for value in obj:
                        walk(value)
                elif isinstance(obj, str) and ("<tr" in obj or "<table" in obj):
                    found.extend(parse_html(obj))

            walk(payload)
            return found

        # Keep the last known working path first on future button presses,
        # but still launch all remaining fallbacks if that path stops working.
        strategies = [
            ("html_stars_history", "html", "/stars/history", None, {}),
            ("api_orders_stars", "api", "/stars/history", "getOrdersHistory", {"type": "stars"}),
            ("api_orders_star", "api", "/stars/history", "getOrdersHistory", {"type": "star"}),
            ("api_orders_premium", "api", "/premium", "getOrdersHistory", {"type": "premium"}),
            ("api_orders_gift", "api", "/premium", "getOrdersHistory", {"type": "gift"}),
            ("api_premium_history", "api", "/premium", "getPremiumHistory", {"type": "premium"}),
            ("api_premium_history_all", "api", "/premium", "getPremiumHistory", {}),
            ("html_stars_buy", "html", "/stars/buy", None, {}),
            ("html_premium_gift", "html", "/premium/gift", None, {}),
            ("html_account_home", "html", "/", None, {}),
        ]
        preferred = getattr(self, "_history_strategy", None)
        if preferred:
            strategies.sort(key=lambda item: item[0] != preferred)

        def probe(strategy):
            name, mode, path, method, params = strategy
            fl = FragmentLogin("0", self.log)
            fl.frag = dict(self.cookies)
            try:
                page = fl._fragment_page(path)
                if mode == "api":
                    response = fl._api(method, **params)
                    transactions = parse_json(response)
                    if not transactions:
                        for key in ("html", "content", "result_html", "data_html"):
                            if isinstance(response, dict) and response.get(key):
                                transactions.extend(parse_html(response[key]))
                else:
                    transactions = parse_html(page)
                return {
                    "name": name,
                    "transactions": transactions,
                    "cookies": dict(fl.frag),
                    "error": "" if transactions else "відповідь отримана, але записів не розпізнано",
                }
            except Exception as exc:
                return {"name": name, "transactions": [], "cookies": None,
                        "error": f"{type(exc).__name__}: {str(exc)[:180]}"}

        results = []
        with ThreadPoolExecutor(max_workers=10, thread_name_prefix="fragment-history") as pool:
            futures = [pool.submit(probe, item) for item in strategies]
            for future in as_completed(futures):
                results.append(future.result())

        successful = [item for item in results if item["transactions"]]
        if successful:
            # Prefer the strategy yielding the most rows; cache it for next time.
            best = max(successful, key=lambda item: len(item["transactions"]))
            self._history_strategy = best["name"]
            if best.get("cookies"):
                self._save(best["cookies"])
            transactions = best["transactions"][:max(1, int(max_pages) * 50)]
            # Group repeat purchases under one username, but retain every
            # transaction in the count and Stars total.
            users = {}
            total_stars = 0
            for tx in transactions:
                username = str(tx.get("recipient") or "").strip().lstrip("@")
                stars = int(tx.get("stars") or 0)
                total_stars += stars
                if not username:
                    continue
                key = username.casefold()
                if key not in users:
                    users[key] = {"recipient": username, "purchases": 0, "stars": 0}
                users[key]["purchases"] += 1
                users[key]["stars"] += stars
            # Show each recipient once, ranked by total Stars purchased (highest first).
            grouped_users = sorted(
                users.values(),
                key=lambda item: (-int(item.get("stars") or 0), item["recipient"].casefold()),
            )
            self.log(
                f"Fragment history: success via {best['name']}; "
                f"rows={len(transactions)}; unique_users={len(grouped_users)}; "
                f"successful methods={len(successful)}/10"
            )
            # Keep the response shape expected by the existing Mini App UI.
            return {
                "pages": [{"transactions": transactions}],
                "transactions": transactions,
                "transaction_count": len(transactions),
                "total_stars": total_stars,
                "users": grouped_users,
                "count": len(transactions),
                "source": best["name"],
                "successful_methods": len(successful),
            }

        diagnostics = "; ".join(
            f"{item['name']}: {item['error'] or 'порожньо'}"
            for item in sorted(results, key=lambda item: item["name"])
        )
        self.log("Fragment history: усі 10 способів не повернули записи: " + diagnostics[:1800])
        raise RuntimeError(
            "Fragment не віддав історію жодним із 10 способів. "
            "Перевірте сесію Fragment; деталі 10 спроб записані в лог."
        )

    # ---------- покупка: напряму через API fragment.com ----------
    def buy(self, kind, username, qty):
        """Синхронний виклик (з окремого потоку). Повертає dict: ok, tx, uncertain, auth, kyc, error."""
        with WALLET_LOCK:  # по одній транзакції з гаманця магазину
            try:
                return self._buy_direct(kind, str(username).lstrip("@"), int(qty))
            except Exception as e:
                return self._buy_error(e)

    @staticmethod
    def _payment_method(html):
        """Спосіб оплати з форми Fragment (поле payment_method): беремо TON. None — якщо поля на сторінці немає."""
        vals = re.findall(r'name="payment_method"[^>]*?value="([^"]*)"', html) + re.findall(r'value="([^"]*)"[^>]*?name="payment_method"', html)
        if not vals:
            return None
        for v in vals:
            if v.lower() in ("ton", "gram"):
                return v
        for v in vals:
            if "ton" in v.lower() and "usdt" not in v.lower():
                return v
        return vals[0]

    def _buy_error(self, e, sent=False):
        name = type(e).__name__
        res = {"ok": False, "error": f"{e}" if name in ("RuntimeError", "BindError") else f"{name}: {e}"}
        low = str(e).lower()
        if sent:
            res["uncertain"] = True
        if "kyc" in low or "verif" in low:
            res["kyc"] = True
        if not sent and any(w in low for w in ("log in", "login", "unauthorized", "авториз")):
            res["auth"] = True
            self.state = {"step": "expired", "error": res["error"]}
            self.on_event("⚠️ Сесія Fragment завершилась. Адмін-панель → Fragment → увійдіть знову (QR або номер).")
        return res

    def _buy_direct(self, kind, username, qty):
        if not self.cookies:
            raise RuntimeError("Fragment не підключено")
        if not self.wallet:
            raise RuntimeError("Гаманець магазину не налаштовано")
        fl = FragmentLogin("0", self.log)
        fl.frag = dict(self.cookies)
        purchase_page = "/stars/buy" if kind == "stars" else "/premium/gift"

        def persist_session():
            # Зберігаємо лише довготривалі cookies Fragment; API hash/ref лишаються
            # локальними для цього одного замовлення й не переносяться між покупками.
            if fl.frag != self.cookies:
                self._save(dict(fl.frag))

        stage = "відкриття сторінки покупки"
        self.log(f"Fragment діагностика: замовлення {kind}, крок={stage}")
        def refresh_purchase_state():
            nonlocal pm, stage
            # Кожна покупка починається зі свіжої сторінки саме свого checkout.
            stage = "оновлення сторінки та API-сесії"
            self.log(f"Fragment діагностика: крок={stage}")
            fl.hash = None
            page = fl._fragment_page(purchase_page)
            persist_session()
            pm = self._payment_method(page) or "ton"
            self.log(f"Fragment діагностика: спосіб оплати={pm} (TON за замовчуванням, якщо поле не знайдено); session={'є' if fl.frag.get('stel_token') else 'нема'}; wallet={'є' if fl.frag.get('stel_ton_token') else 'нема'}")

        # Отримуємо свіжу сторінку покупки перед кожним замовленням.
        page = fl._fragment_page(purchase_page)
        persist_session()
        pm = self._payment_method(page) or "ton"
        self.log(f"Fragment діагностика: сторінку покупки відкрито; спосіб оплати={pm} (TON за замовчуванням, якщо поле не знайдено); HTTP сторінки успішний")
        if not fl.frag.get("stel_ton_token"):
            try:
                fl.connect_wallet(self.wallet)
                persist_session()
                self.log("Fragment: гаманець магазину підключено до сесії")
            except Exception as e:
                # Не продовжуємо до виставлення рахунку без TON-підключення.
                raise RuntimeError(f"Fragment не вдалося підключити гаманець: {e}") from e

        # Після ton_proof повертаємося на сторінку покупки й отримуємо свіжий API hash.
        refresh_purchase_state()

        def api(method, **kw):
            # Не повторюємо API-виклик з даними, які могли стати застарілими
            # після оновлення checkout/session. Відновлення робиться на рівні
            # конкретного кроку покупки, де можна заново отримати recipient.
            nonlocal stage
            stage = f"API {method}"
            self.log(f"Fragment діагностика: початок кроку={stage}")
            r = fl._api(method, **kw)
            persist_session()
            if r.get("error"):
                current_diag = f"(гаманець у сесії: {'є' if fl.frag.get('stel_ton_token') else 'нема'})"
                detail = re.sub('<[^>]+>', '', str(r['error']))
                self.log(f"Fragment діагностика: ПОМИЛКА крок={stage}; відповідь={detail[:300]}; {current_diag}")
                raise RuntimeError(
                    f"Fragment {method}: {detail[:200]} {current_diag}"
                )
            self.log(f"Fragment діагностика: крок={stage} завершено; поля відповіді={','.join(sorted(str(k) for k in r.keys())[:20])}")
            return r

        def init_stars_request(recipient):
            # Fragment's documented RPC schema accepts only recipient + quantity
            # here. Payment method is not an initBuyStarsRequest parameter.
            try:
                return api("initBuyStarsRequest", recipient=recipient, quantity=str(qty),
                           **({"payment_method": pm} if pm is not None else {}))
            except RuntimeError as e:
                if "Access denied" not in str(e):
                    raise
                # Access denied: refresh the page hash and resolve a new recipient,
                # then retry the documented search -> init sequence once.
                self.log("Fragment: Access denied на initBuyStarsRequest — оновлюю сторінку та повторно шукаю отримувача")
                refresh_purchase_state()
                fresh = api("searchStarsRecipient", query=username, quantity=str(qty))
                fresh_rec = (fresh.get("found") or {}).get("recipient")
                if not fresh_rec:
                    raise RuntimeError(f"Fragment після оновлення сесії не знайшов @{username}")
                return api("initBuyStarsRequest", recipient=fresh_rec, quantity=str(qty),
                           **({"payment_method": pm} if pm is not None else {}))

        if kind == "stars":
            stage = "пошук отримувача Stars"
            r = api("searchStarsRecipient", query=username, quantity=str(qty))
            rec = (r.get("found") or {}).get("recipient")
            if not rec:
                raise RuntimeError(f"Fragment не знайшов @{username} для Stars")
            stage = "створення заявки Stars"
            r = init_stars_request(rec)
            link_method = "getBuyStarsLink"
        else:
            r = api("searchPremiumGiftRecipient", query=username, months=str(qty))
            rec = (r.get("found") or {}).get("recipient")
            if not rec:
                raise RuntimeError(f"Fragment не знайшов @{username} для Premium (можливо, Premium уже активний)")
            r = api("initGiftPremiumRequest", recipient=rec, months=str(qty), **({"payment_method": pm} if pm is not None else {}))
            link_method = "getGiftPremiumLink"
        stage = "перевірка створеної заявки"
        req_id = r.get("req_id")
        if not req_id:
            raise RuntimeError(f"Fragment не створив запит на покупку: {json.dumps(r)[:150]}")
        link_params = {"id": req_id, "show_sender": "1", "transaction": "1"}
        if kind == "stars":
            # TonConnect identity is part of Fragment's Stars payment-link RPC.
            account, device, _proof = self.wallet.ton_proof("", "fragment.com")
            link_params["account"] = json.dumps(account, separators=(",", ":"))
            link_params["device"] = json.dumps(device, separators=(",", ":"))
        stage = f"отримання платіжного посилання ({link_method})"
        r = api(link_method, **link_params)  # показувати профіль відправника
        if r.get("need_verify"):
            raise RuntimeError("Fragment вимагає верифікацію (KYC) акаунта — пройдіть її на fragment.com")
        msgs = (r.get("transaction") or {}).get("messages") or []
        if len(msgs) != 1:
            raise RuntimeError(f"Fragment повернув {len(msgs)} повідомлень замість 1 — оплату скасовано")
        m = msgs[0]
        stage = "підготовка та відправлення TON"
        nano = int(m["amount"])
        self.log(f"Fragment діагностика: крок={stage}; повідомлень=1; сума={nano / 1e9:.4f} TON")
        self.log(f"Fragment: оплата {kind} {qty} → @{username}: {nano / 1e9:.4f} TON")
        sent = self.wallet.send(m["address"], nano, payload=m.get("payload"))  # автосписання з гаманця магазину
        self.bal["t"] = 0
        if sent.get("ok"):
            stage = "підтвердження транзакції у Fragment"
            self.log(f"Fragment діагностика: TON відправлено; крок={stage}")
            cm, cp = r.get("confirm_method"), r.get("confirm_params") or {}
            if not cm or not sent.get("boc"):
                return {
                    "ok": False, "uncertain": True,
                    "error": "TON відправлено, але Fragment не повернув дані для підтвердження; повторна оплата заборонена",
                }
            try:
                c = fl._api(cm, **{k: str(v) for k, v in cp.items()}, boc=sent["boc"])
                persist_session()
                self.log(f"Fragment {cm}:", json.dumps(c, ensure_ascii=False)[:200])
                if not isinstance(c, dict) or c.get("ok") is not True:
                    return {
                        "ok": False, "uncertain": True,
                        "error": f"TON відправлено, але Fragment не підтвердив транзакцію: {str(c)[:200]}",
                    }
            except Exception as e:
                return {
                    "ok": False, "uncertain": True,
                    "error": f"TON відправлено, помилка підтвердження Fragment: {e}",
                }
            return {"ok": True, "tx": f"seqno {sent.get('seqno')}, {nano / 1e9:.4f} TON", "nano": nano}
        if sent.get("uncertain"):
            return {"ok": False, "uncertain": True, "error": sent.get("error")}
        return {"ok": False, "error": sent.get("error")}
