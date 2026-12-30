"""
TON-гаманець магазину для оплати Fragment (Stars / Premium).

Сид-фраза (12 або 24 слова) вводиться в Адмін-панелі Mini App і зберігається на сервері зашифрованою.
Лише стандартна бібліотека Python: ed25519, комірки/BOC і повідомлення гаманців V4R2 / V5R1 написані тут.
Захист від помилок:
  • ключ із сид-фрази звіряється з публічним ключем гаманця в блокчейні — якщо не збігся, нічого не відправляється;
  • повідомлення діє 2 хв (valid_until): якщо seqno за цей час не змінився — переказ точно не пройшов;
  • одна транзакція за раз (WALLET_LOCK), щоб не зламати seqno.
"""
import base64
import hashlib
import hmac
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

WALLET_LOCK = threading.RLock()  # спільний для всіх відправок з гаманця бота (і для Fragment)

# ---------------------------------------------------------------- ed25519 (RFC 8032)
_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _inv(x):
    return pow(x, _P - 2, _P)


def _xrecover(y, sign):
    x2 = (y * y - 1) * _inv(_D * y * y + 1) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _I % _P
    if x & 1 != sign:
        x = _P - x
    return x


_GY = 4 * _inv(5) % _P
_GX = _xrecover(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def _add(a, b):
    A = (a[1] - a[0]) * (b[1] - b[0]) % _P
    B = (a[1] + a[0]) * (b[1] + b[0]) % _P
    C = 2 * a[3] * b[3] * _D % _P
    D = 2 * a[2] * b[2] % _P
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _P, G * H % _P, F * G % _P, E * H % _P)


def _mul(s, pt):
    q = (0, 1, 1, 0)
    while s:
        if s & 1:
            q = _add(q, pt)
        pt = _add(pt, pt)
        s >>= 1
    return q


def _enc(pt):
    zi = _inv(pt[2])
    x, y = pt[0] * zi % _P, pt[1] * zi % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _expand(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def ed_public(seed):
    return _enc(_mul(_expand(seed)[0], _G))


def ed_sign(seed, msg):
    a, prefix = _expand(seed)
    pub = _enc(_mul(a, _G))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _L
    R = _enc(_mul(r, _G))
    k = int.from_bytes(hashlib.sha512(R + pub + msg).digest(), "little") % _L
    return R + ((r + k * a) % _L).to_bytes(32, "little")


# ---------------------------------------------------------------- сид-фраза → ключ
def keys_from_mnemonic(words):
    """Кандидати ключа: нативна TON-фраза (Tonkeeper, 24 слова) і BIP39 m/44'/607'/0' (12/24 слова в деяких гаманцях).
    Який правильний — вирішує звірка з публічним ключем гаманця в блокчейні."""
    phrase = " ".join(words)
    out = []
    ent = hmac.new(phrase.encode(), b"", hashlib.sha512).digest()
    out.append(("ton", hashlib.pbkdf2_hmac("sha512", ent, b"TON default seed", 100000)[:32]))
    seed = hashlib.pbkdf2_hmac("sha512", phrase.encode(), b"mnemonic", 2048)
    I = hmac.new(b"ed25519 seed", seed, hashlib.sha512).digest()
    k, c = I[:32], I[32:]
    for idx in (44, 607, 0):
        I = hmac.new(c, b"\x00" + k + (idx | 0x80000000).to_bytes(4, "big"), hashlib.sha512).digest()
        k, c = I[:32], I[32:]
    out.append(("bip39", k))
    return [(kind, sk, ed_public(sk)) for kind, sk in out]


# ---------------------------------------------------------------- комірки та BOC
class Cell:
    def __init__(self):
        self.v, self.n, self.refs, self._h = 0, 0, [], None

    def u(self, val, bits):
        if not 0 <= val < (1 << bits):
            raise ValueError("value out of range")
        self.v, self.n = (self.v << bits) | val, self.n + bits
        if self.n > 1023:
            raise ValueError("cell overflow")
        return self

    def b(self, data):
        return self.u(int.from_bytes(data, "big"), 8 * len(data)) if data else self

    def coins(self, val):
        if not val:
            return self.u(0, 4)
        ln = (val.bit_length() + 7) // 8
        return self.u(ln, 4).u(val, 8 * ln)

    def addr(self, wc, h):
        return self.u(2, 2).u(0, 1).u(wc & 0xFF, 8).b(h)

    def ref(self, c):
        self.refs.append(c)
        return self

    def data(self):
        full, r = divmod(self.n, 8)
        if not r:
            return self.v.to_bytes(full, "big") if full else b""
        return (((self.v << 1) | 1) << (7 - r)).to_bytes(full + 1, "big")

    def d1d2(self):
        return bytes([len(self.refs), (self.n + 7) // 8 + self.n // 8])

    def depth(self):
        return 0 if not self.refs else 1 + max(c.depth() for c in self.refs)

    def hash(self):
        if self._h is None:
            self._h = hashlib.sha256(self.d1d2() + self.data() + b"".join(c.depth().to_bytes(2, "big") for c in self.refs)
                                     + b"".join(c.hash() for c in self.refs)).digest()
        return self._h


def _crc32c(data):
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return (crc ^ 0xFFFFFFFF).to_bytes(4, "little")


def boc(root):
    seen, post = set(), []

    def dfs(c):
        if c.hash() in seen:
            return
        seen.add(c.hash())
        for r in c.refs:
            dfs(r)
        post.append(c)

    dfs(root)
    cells = post[::-1]  # корінь перший, батьки раніше за дітей
    idx = {c.hash(): i for i, c in enumerate(cells)}
    sz = max(1, (len(cells).bit_length() + 7) // 8)
    payload = b"".join(c.d1d2() + c.data() + b"".join(idx[r.hash()].to_bytes(sz, "big") for r in c.refs) for c in cells)
    off = max(1, (len(payload).bit_length() + 7) // 8)
    out = (bytes.fromhex("b5ee9c72") + bytes([0x40 | sz, off]) + len(cells).to_bytes(sz, "big") + (1).to_bytes(sz, "big")
           + (0).to_bytes(sz, "big") + len(payload).to_bytes(off, "big") + (0).to_bytes(sz, "big") + payload)
    return out + _crc32c(out)


def parse_boc(b):
    """BOC → Cell (звичайні комірки; для коду гаманця з блокчейну)."""
    if b[:4] != bytes.fromhex("b5ee9c72"):
        raise ValueError("не BOC")
    flags, off = b[4], b[5]
    sz, p = flags & 7, 6

    def rd(n):
        nonlocal p
        v = int.from_bytes(b[p:p + n], "big")
        p += n
        return v

    ncells, nroots, _absent, _tot = rd(sz), rd(sz), rd(sz), rd(off)
    roots = [rd(sz) for _ in range(nroots)]
    if flags & 0x80:
        p += ncells * off
    raw = []
    for _ in range(ncells):
        d1, d2 = b[p], b[p + 1]
        p += 2
        ln = (d2 + 1) // 2
        data = b[p:p + ln]
        p += ln
        raw.append((d2, data, [rd(sz) for _ in range(d1 & 7)]))
    cells = [Cell() for _ in range(ncells)]
    for i, (d2, data, refs) in enumerate(raw):
        v, n = int.from_bytes(data, "big") if data else 0, len(data) * 8
        if d2 % 2:  # неповний байт: прибираємо біт-завершувач
            tz = (v & -v).bit_length() - 1
            v, n = v >> (tz + 1), n - tz - 1
        cells[i].v, cells[i].n, cells[i].refs = v, n, [cells[r] for r in refs]
    return cells[roots[0]]


# ---------------------------------------------------------------- адреси
def _crc16(data):
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def parse_addr(s):
    """→ (workchain, hash32, bounceable). Приймає 0:hex і EQ…/UQ… (base64 / base64url)."""
    s = str(s or "").strip()
    if ":" in s:
        wc, h = s.split(":", 1)
        h = bytes.fromhex(h)
        if len(h) != 32:
            raise ValueError("bad address")
        return int(wc), h, True
    raw = base64.urlsafe_b64decode(s.replace("+", "-").replace("/", "_") + "=" * (-len(s) % 4))
    if len(raw) != 36 or _crc16(raw[:34]) != int.from_bytes(raw[34:], "big"):
        raise ValueError("bad address checksum")
    if raw[0] & 0x80:
        raise ValueError("testnet address")
    wc = raw[1] - 256 if raw[1] > 127 else raw[1]
    return wc, raw[2:34], not raw[0] & 0x40


def friendly(wc, h, bounceable=False):
    raw = bytes([0x11 if bounceable else 0x51, wc & 0xFF]) + h
    return base64.urlsafe_b64encode(raw + _crc16(raw).to_bytes(2, "big")).decode()


# ---------------------------------------------------------------- суми
def to_nano(v):
    """Точна сума TON → nanoTON без float: «0.341706422», «0,5 GRAM», 1.25 → int.
    У TON рівно 9 знаків після коми. Якщо платіжка просить більше — не округлюємо (сума-ідентифікатор зламалась би), а відмовляємо."""
    from decimal import Decimal, InvalidOperation
    import re as _re
    m = _re.search(r"\d+(?:[.,]\d+)?", str(v if v is not None else "").replace("\u00a0", "").replace(" ", ""))
    if not m:
        raise ValueError(f"немає суми: {v!r}")
    txt = m.group(0).replace(",", ".")
    frac = txt.split(".")[1] if "." in txt else ""
    if len(frac.rstrip("0")) > 9:
        raise ValueError(f"сума {txt} має більше 9 знаків після коми — в TON так не відправити точно")
    try:
        nano = int(Decimal(txt) * 10 ** 9)
    except InvalidOperation:
        raise ValueError(f"невірна сума: {txt}")
    if nano <= 0:
        raise ValueError("сума має бути більшою за 0")
    return nano


# ---------------------------------------------------------------- гаманець
class WalletError(Exception):
    pass


class TonWallet:
    TTL = 120  # скільки діє підписане повідомлення

    def __init__(self, S, log):
        self.S, self.log = S, log
        self.sk = self.pub = None
        self.wc = self.h = None
        self.version = None
        self._last = 0.0

    @property
    def configured(self):
        return bool(self.S.FRAGMENT_SEED)

    # ---------- мережа ----------
    def _http(self, url, body=None, headers=None, timeout=20):
        hdr = {"User-Agent": "Mozilla/5.0", "Accept": "application/json", **(headers or {})}
        data = None
        if body is not None:
            data, hdr["Content-Type"] = json.dumps(body).encode(), "application/json"
        try:
            with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=hdr), timeout=timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            raise WalletError(f"HTTP {e.code}: {e.read()[:200]!r}")
        except Exception as e:
            raise WalletError(f"мережа: {e}")

    def _tc(self, method, params=None, body=None):
        key = self.S.TONCENTER_API_KEY
        gap = 0.15 if key else 1.1  # без ключа toncenter пускає 1 запит/с
        for attempt in range(4):
            wait = self._last + gap - time.time()
            if wait > 0:
                time.sleep(wait)
            self._last = time.time()
            url = "https://toncenter.com/api/v2/" + method + ("?" + urllib.parse.urlencode(params) if params else "")
            try:
                j = self._http(url, body, {"X-API-Key": key} if key else None)
            except WalletError as e:
                if "429" in str(e) and attempt < 3:
                    time.sleep(1.5)
                    continue
                raise
            if not j.get("ok"):
                raise WalletError(f"toncenter: {j.get('error') or j}")
            return j["result"]
        raise WalletError("toncenter: ліміт запитів")

    def _get(self, method):
        r = self._tc("runGetMethod", body={"address": self.raw, "method": method, "stack": []})
        if r.get("exit_code") not in (0, 1) or not r.get("stack"):
            raise WalletError(f"get-метод {method}: exit_code {r.get('exit_code')}")
        return int(r["stack"][0][1], 16)

    @property
    def raw(self):
        return f"{self.wc}:{self.h.hex()}"

    @property
    def address(self):
        return friendly(self.wc, self.h) if self.h else ""

    # ---------- налаштування: знайти гаманець і перевірити ключ ----------
    def _state(self, wc, h):
        info = self._tc("getAddressInformation", {"address": f"{wc}:{h.hex()}"})
        return str(info.get("state", "")), int(info.get("balance", 0) or 0)

    def _discover(self, cands):
        """Активні гаманці V4R2/V5R1 з цим ключем (через tonapi), найбільший баланс першим."""
        found = []
        hdr = {"Authorization": "Bearer " + self.S.TONAPI_KEY} if self.S.TONAPI_KEY else None
        for kind, sk, pub in cands:
            j = None
            for attempt in range(3):  # без ключа tonapi пускає ~1 запит/с
                try:
                    j = self._http(f"https://tonapi.io/v2/pubkeys/{pub.hex()}/wallets", headers=hdr)
                    break
                except WalletError as e:
                    self.log(f"TON: tonapi ({kind}):", e)
                    time.sleep(1.5)
            if not j:
                continue
            for a in j.get("accounts", []):
                ifs = [str(x).lower() for x in a.get("interfaces", [])]
                ver = "V5R1" if "wallet_v5r1" in ifs else "V4R2" if "wallet_v4r2" in ifs else None
                if ver:
                    found.append((int(a.get("balance", 0)), a["address"], sk, pub, ver))
        return sorted(found, key=lambda x: -x[0])

    def _use(self, addr, sk, pub, ver):
        self.wc, self.h, _ = parse_addr(addr)
        if self._get("get_public_key").to_bytes(32, "big") != pub:
            raise WalletError("Ключ гаманця не збігся з блокчейном — відправку заблоковано")
        self.sk, self.pub, self.version = sk, pub, ver

    # ---------- налаштування: знайти гаманець і перевірити ключ ----------
    def setup(self):
        if self.sk:
            return
        if not self.configured:
            raise WalletError("Сид-фразу гаманця не задано (Адмін-панель → Fragment → Гаманець)")
        cands = keys_from_mnemonic(self.S.FRAGMENT_SEED.split())
        given = None
        if self.S.FRAGMENT_WALLET:
            try:
                given = parse_addr(self.S.FRAGMENT_WALLET)
            except ValueError:
                raise WalletError("Адреса гаманця вказана невірно")
            state, bal = self._state(given[0], given[1])
            if state == "active":
                self.wc, self.h = given[0], given[1]
                onchain = self._get("get_public_key").to_bytes(32, "big")
                hit = next((c for c in cands if c[2] == onchain), None)
                if not hit:
                    self.wc = self.h = None
                    raise WalletError("Сид-фраза не від цього гаманця — відправку заблоковано")
                ver = self.S.FRAGMENT_WALLET_VERSION if self.S.FRAGMENT_WALLET_VERSION in ("V4R2", "V5R1") else "V5R1"
                for c in self._discover([hit]):  # версію беремо з блокчейну, якщо tonapi доступний
                    if parse_addr(c[1])[1] == given[1]:
                        ver = c[4]
                self.sk, self.pub, self.version = hit[1], hit[2], ver
                self.log(f"TON-гаманець бота: {self.address} ({self.version})")
                return
        # адресу не вказано або гаманець за нею ще не активний — шукаємо активний гаманець з цим ключем
        for bal_, addr, sk, pub, ver in self._discover(cands):
            wc, h, _ = parse_addr(addr)
            if self._state(wc, h)[0] == "active":
                self._use(addr, sk, pub, ver)
                if given and h != given[1]:
                    self.log(f"TON: FRAGMENT_WALLET не активний, використовую активний гаманець з тим самим ключем: {self.address}")
                self.log(f"TON-гаманець бота: {self.address} ({self.version})")
                return
        if given:
            raise WalletError(f"Гаманець {friendly(given[0], given[1])} ще не активований ({state}, {bal / 1e9:.4f} TON). "
                              "У Tonkeeper зроби з нього будь-який вихідний переказ (наприклад 0.01 TON собі) — після цього бот платитиме сам")
        raise WalletError("Не знайшов активний гаманець для цієї сид-фрази. Або гаманець ще не активований "
                          "(зроби з нього в Tonkeeper будь-який вихідний переказ, напр. 0.01 TON собі), "
                          "або вкажіть адресу гаманця в Адмін-панелі — тоді бот покаже точну причину")

    def balance_nano(self):
        self.setup()
        info = self._tc("getAddressInformation", {"address": self.raw})
        if info.get("state") != "active":
            raise WalletError(f"Гаманець бота не активний ({info.get('state')}) — зроби з нього хоча б один переказ у Tonkeeper")
        return int(info.get("balance", 0))

    # ---------- TonConnect ton_proof від імені гаманця бота (Fragment: підключити гаманець без Tonkeeper) ----------
    def state_init_b64(self):
        """StateInit: код гаманця з блокчейну + початкові дані. Хеш мусить збігтися з адресою — інакше помилка."""
        self.setup()
        info = self._tc("getAddressInformation", {"address": self.raw})
        code = parse_boc(base64.b64decode(info["code"]))
        try:
            wid = self._get("get_subwallet_id")
        except WalletError:
            wid = 2147483409 if self.version == "V5R1" else 698983191
        data = (Cell().u(1, 1).u(0, 32).u(wid, 32).b(self.pub).u(0, 1) if self.version == "V5R1"
                else Cell().u(0, 32).u(wid, 32).b(self.pub).u(0, 1))
        si = Cell().u(0, 2).u(1, 1).u(1, 1).u(0, 1).ref(code).ref(data)
        if si.hash() != self.h:
            raise WalletError("StateInit гаманця не збігся з адресою")
        return base64.b64encode(boc(si)).decode()

    def ton_proof(self, payload, domain):
        """→ (account, device, proof) у форматі TonConnect — як їх віддає Tonkeeper сайту."""
        self.setup()
        ts, dom = int(time.time()), domain.encode()
        msg = (b"ton-proof-item-v2/" + (self.wc & 0xFFFFFFFF).to_bytes(4, "big") + self.h + len(dom).to_bytes(4, "little") + dom
               + ts.to_bytes(8, "little") + payload.encode())
        sig = ed_sign(self.sk, hashlib.sha256(b"\xff\xff" + b"ton-connect" + hashlib.sha256(msg).digest()).digest())
        account = {"address": self.raw, "chain": "-239", "walletStateInit": self.state_init_b64(), "publicKey": self.pub.hex()}
        device = {"platform": "android", "appName": "Tonkeeper", "appVersion": "5.0.0", "maxProtocolVersion": 2,
                  "features": ["SendTransaction", {"name": "SendTransaction", "maxMessages": 4}]}
        proof = {"timestamp": ts, "domain": {"lengthBytes": len(dom), "value": domain},
                 "signature": base64.b64encode(sig).decode(), "payload": payload}
        return account, device, proof

    # ---------- переказ ----------
    @staticmethod
    def _internal(dest, nano, comment, payload=None):
        wc, h, bounce = parse_addr(dest)
        m = (Cell().u(0, 1).u(1, 1).u(1 if bounce else 0, 1).u(0, 1).u(0, 2).addr(wc, h)
             .coins(nano).u(0, 1).coins(0).coins(0).u(0, 64).u(0, 32).u(0, 1))
        if payload:  # готове тіло повідомлення (BOC base64) — як у TonConnect-транзакції від сайту (Fragment)
            raw = payload.strip()
            raw += "=" * (-len(raw) % 4)
            body = parse_boc(base64.b64decode(raw.replace("-", "+").replace("_", "/")))
            return m.u(1, 1).ref(body)
        if not comment:
            return m.u(0, 1)  # без memo — переказ зовсім без тіла, як у Tonkeeper без коментаря
        data = comment.encode()
        body, tail = Cell().u(0, 32), None  # текстовий коментар; довгий — ланцюжком комірок
        body.b(data[:123])
        rest, cur = data[123:], body
        while rest:
            nxt = Cell().b(rest[:127])
            cur.ref(nxt)
            cur, rest = nxt, rest[127:]
        return m.u(1, 1).ref(body)

    def _body(self, seqno, wallet_id, msg, mode=3):
        valid = int(time.time()) + self.TTL
        if self.version == "V5R1":
            actions = Cell().ref(Cell()).u(0x0EC3C86D, 32).u(mode, 8).ref(msg)
            uns = Cell().u(0x7369676E, 32).u(wallet_id, 32).u(valid, 32).u(seqno, 32).u(1, 1).ref(actions).u(0, 1)
            sig = ed_sign(self.sk, uns.hash())
            body = Cell().u(0x7369676E, 32).u(wallet_id, 32).u(valid, 32).u(seqno, 32).u(1, 1).ref(actions).u(0, 1).b(sig)
        else:
            uns = Cell().u(wallet_id, 32).u(valid, 32).u(seqno, 32).u(0, 8).u(mode, 8).ref(msg)
            sig = ed_sign(self.sk, uns.hash())
            body = Cell().b(sig).u(wallet_id, 32).u(valid, 32).u(seqno, 32).u(0, 8).u(mode, 8).ref(msg)
        return body, valid

    def send(self, dest, nano, comment="", payload=None):
        """Переказ TON. → {"ok": True, "seqno"} | {"ok": False, "error", "uncertain"?}.
        uncertain=True — повідомлення пішло в мережу, але підтвердження немає: повторювати не можна."""
        with WALLET_LOCK:
            try:
                self.setup()
                nano = int(nano)
                if nano <= 0:
                    raise WalletError("Сума має бути більшою за 0")
                bal = self.balance_nano()
                if bal < nano + 50_000_000:
                    raise WalletError(f"На гаманці бота {bal / 1e9:.4f} TON, а треба {nano / 1e9:.4f} + ~0.05 на комісію")
                seqno = self._get("seqno")
                try:
                    wallet_id = self._get("get_subwallet_id")
                except WalletError:
                    wallet_id = 2147483409 if self.version == "V5R1" else 698983191
                body, valid = self._body(seqno, wallet_id, self._internal(dest, nano, comment, payload))
                ext = Cell().u(2, 2).u(0, 2).addr(self.wc, self.h).coins(0).u(0, 1).u(1, 1).ref(body)
            except WalletError as e:
                return {"ok": False, "error": str(e)}
            except ValueError as e:
                return {"ok": False, "error": f"Невірні дані переказу: {e}"}
            try:
                ext_b64 = base64.b64encode(boc(ext)).decode()
                self._tc("sendBoc", body={"boc": ext_b64})
            except WalletError as e:
                self.log("TON: sendBoc —", e)  # могло дійти — нижче перевіримо за seqno
            while True:
                time.sleep(4)
                try:
                    cur = self._get("seqno")
                except WalletError:
                    cur = None
                if cur is not None and cur > seqno:
                    self.log(f"TON: відправлено {nano / 1e9:.4f} → {dest} ({comment})")
                    return {"ok": True, "seqno": seqno, "boc": ext_b64}
                if cur is not None and time.time() > valid + 30:  # повідомлення протерміноване — точно не виконається
                    return {"ok": False, "error": "Мережа не прийняла переказ (seqno не змінився) — гроші не списані"}
                if time.time() > valid + 600:
                    return {"ok": False, "uncertain": True, "error": "Не вдалося перевірити seqno гаманця (toncenter недоступний)"}
