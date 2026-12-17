"""Bank yadrosi (oldin C++ da edi). Telegram yoki veb haqida hech narsa bilmaydi."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

MAX = 10**9
PROVIDERS = {"mobil": ["Uzmobile", "Beeline", "Ucell", "Mobiuz"],
             "elektr": ["Hududiy elektr tarmoqlari"],
             "gaz": ["Hududgaztaminot"],
             "internet": ["Uztelecom", "Sarkor", "Turon Telecom"]}
CASHBACK = {"mobil": 15, "elektr": 20, "gaz": 20, "internet": 15}   # promille: 15 = 1.5%
SENS = {"yechish", "otkazma", "tolov"}                              # PIN talab qiladi
METHODS = {"ochish": "ochish", "qoyish": "qoyish", "yechish": "yechish", "otkazma": "otkazma",
           "tolov": "tolov", "keshbek": "keshbek_olish", "setpin": "setpin",
           "ai": "bankir"}
DIG = re.compile(r"[0-9]{1,10}")


def load_env(path):
    """.env faylidan KALIT=qiymat qatorlarini o'qiydi (kod ichida sirlar bo'lmasligi uchun)."""
    p = Path(path)
    if p.exists():
        for q in p.read_text("utf-8").splitlines():
            if "=" in q and not q.lstrip().startswith("#"):
                k, v = q.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"'))


class BankError(Exception):
    """C++ dagi throw runtime_error o'rnida."""


def son(x, lo, hi):
    if not DIG.fullmatch(str(x)):
        raise BankError("Son kiriting!")
    n = int(x)
    if not lo <= n <= hi:
        raise BankError(f"Son {lo} dan {hi} gacha bo'lishi kerak!")
    return n


class Bank:
    def __init__(self, path=None, secret=None):
        if not secret or len(secret) < 32:
            raise ValueError("BANK_SECRET kamida 32 belgi bo'lishi kerak")
        s = secret.encode()
        # Bitta sirdan ikkita alohida kalit: fayl shifrlash va PIN "pepper"i
        self._fernet = Fernet(base64.urlsafe_b64encode(hmac.new(s, b"enc", hashlib.sha256).digest()))
        self._pepper = hmac.new(s, b"pin", hashlib.sha256).digest()
        self.path = Path(path) if path else None
        self.alog = self.path.with_name("audit.log") if self.path else None
        self.d = {"accounts": [], "users": {}}
        if self.path and self.path.exists():
            raw = self.path.read_bytes()
            if raw.lstrip()[:1] == b"{":         # eski shifrlanmagan fayl: shifrlab ko'chiramiz
                self.d = json.loads(raw)
                self._migrate()
                self.save()
            else:
                try:
                    self.d = json.loads(self._fernet.decrypt(raw))
                except InvalidToken:
                    raise RuntimeError("bank.json ochilmadi: BANK_SECRET noto'g'ri yoki fayl buzilgan") from None

    def _migrate(self):
        for a in self.d["accounts"]:
            card = a.pop("card", "")
            a["last4"] = card[-4:] if card else "0000"   # to'liq karta raqami o'chiriladi
        for u in self.d["users"].values():
            if not u["pin"].startswith("v2$"):
                u["pin"] = ""                             # eski PIN hash'i yaroqsiz: qayta o'rnatiladi

    def save(self):
        if self.path:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_bytes(self._fernet.encrypt(json.dumps(self.d, ensure_ascii=False).encode()))
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            tmp.replace(self.path)

    def user(self, uid):
        return self.d["users"].setdefault(
            str(uid), {"pin": "", "fails": 0, "rounds": 0, "lock": 0, "cashback": 0, "tx": []})

    def log(self, uid, kind, summa, text):
        tx = self.user(uid)["tx"]
        tx.append({"t": int(time.time()), "kind": kind, "summa": summa, "text": text})
        del tx[:-50]

    def mine(self, uid):
        return [a for a in self.d["accounts"] if a["owner"] == uid]

    def find(self, id_):
        for a in self.d["accounts"]:
            if a["id"] == id_:
                return a
        raise BankError("Bunday hisob raqami yo'q!")

    def own(self, uid, id_):
        a = self.find(son(id_, 1, MAX))
        if a["owner"] != uid:
            raise BankError("Bu hisob sizniki emas!")
        return a

    # ---------- PIN (2-omil: Telegram shaxsi + PIN) ----------
    def _hash(self, pin, salt):
        k = hmac.new(self._pepper, salt + pin.encode(), hashlib.sha256).digest()   # pepper faylda emas
        return hashlib.scrypt(k, salt=salt, n=2**14, r=8, p=1).hex()

    def pin(self, uid, pin):
        u = self.user(uid)
        if not u["pin"]:
            raise BankError("Avval PIN o'rnating (Profil bo'limida)!")
        if u["lock"] > time.time():
            raise BankError(f"Ko'p xato urinish. {int(u['lock'] - time.time())} soniyadan keyin urinib ko'ring.")
        _, salt, h = u["pin"].split("$")
        if not re.fullmatch(r"[0-9]{4}", str(pin)) or \
                not hmac.compare_digest(self._hash(str(pin), bytes.fromhex(salt)), h):
            u["fails"] += 1
            if u["fails"] >= 5:      # bloklash vaqti har safar 2 baravar oshadi (5 daqiqa ... 24 soat)
                u["rounds"] = u.get("rounds", 0) + 1
                u["fails"], u["lock"] = 0, time.time() + min(300 * 2 ** (u["rounds"] - 1), 86400)
            self.save()
            raise BankError("PIN noto'g'ri!")
        u["fails"] = u["rounds"] = 0

    def setpin(self, uid, yangi, eski=None):
        u = self.user(uid)
        if not re.fullmatch(r"[0-9]{4}", str(yangi)):
            raise BankError("PIN 4 ta raqamdan iborat bo'lishi kerak!")
        if u["pin"]:
            self.pin(uid, eski)
        salt = secrets.token_bytes(16)
        u["pin"] = "v2$" + salt.hex() + "$" + self._hash(str(yangi), salt)
        self.save()
        return "PIN o'rnatildi."

    # ---------- Amallar ----------
    def ochish(self, uid, ism, summa):
        ism = " ".join(str(ism).split())
        if not ism or len(ism) > 50:
            raise BankError("Ism noto'g'ri!")
        s = son(summa, 0, MAX)
        id_ = max((a["id"] for a in self.d["accounts"]), default=1000) + 1
        last4 = "".join(secrets.choice("0123456789") for _ in range(4))   # to'liq karta raqami saqlanmaydi
        self.d["accounts"].append({"id": id_, "ism": ism, "balans": s, "owner": uid, "last4": last4})
        self.log(uid, "ochish", s, f"Hisob {id_} ochildi")
        self.save()
        return f"Hisob ochildi. Hisob raqami: {id_}"

    def qoyish(self, uid, id_, summa):
        a = self.find(son(id_, 1, MAX))
        s = son(summa, 1, MAX)
        a["balans"] += s
        self.log(uid, "qoyish", s, f"Hisob {a['id']} ga +{s}")
        self.save()
        return f"Yangi balans: {a['balans']}" if a["owner"] == uid else "Pul qo'yildi."

    def yechish(self, uid, id_, summa):
        a = self.own(uid, id_)
        s = son(summa, 1, MAX)
        if s > a["balans"]:
            raise BankError("Mablag' yetarli emas!")
        a["balans"] -= s
        self.log(uid, "yechish", s, f"Hisob {a['id']} dan -{s}")
        self.save()
        return f"Yangi balans: {a['balans']}"

    def otkazma(self, uid, kimdan, kimga, summa):
        a = self.own(uid, kimdan)               # avval hamma tekshiruv...
        b = self.find(son(kimga, 1, MAX))
        s = son(summa, 1, MAX)
        if a is b:
            raise BankError("Bir hisobning o'ziga o'tkazib bo'lmaydi!")
        if s > a["balans"]:
            raise BankError("Mablag' yetarli emas!")
        a["balans"] -= s                         # ...keyin o'zgarish (atomarlik)
        b["balans"] += s
        self.log(uid, "otkazma", s, f"{a['id']} dan {b['id']} ga {s}")
        self.save()
        return "O'tkazma bajarildi."

    def tolov(self, uid, id_, cat, prov, raqam, summa):
        if cat not in PROVIDERS or prov not in PROVIDERS[cat]:
            raise BankError("Xizmat topilmadi!")
        if not re.fullmatch(r"[0-9]{5,12}", str(raqam)):
            raise BankError("Telefon yoki abonent raqami noto'g'ri!")
        a = self.own(uid, id_)
        s = son(summa, 1, MAX)
        if s > a["balans"]:
            raise BankError("Mablag' yetarli emas!")
        a["balans"] -= s
        cb = s * CASHBACK[cat] // 1000
        self.user(uid)["cashback"] += cb
        self.log(uid, "tolov", s, f"{prov}: {s} so'm (keshbek +{cb})")
        self.save()
        return f"To'lov bajarildi: {prov}. Keshbek: +{cb} so'm"

    def keshbek_olish(self, uid, id_):
        u = self.user(uid)
        if u["cashback"] <= 0:
            raise BankError("Keshbek hali yo'q!")
        a = self.own(uid, id_)
        cb, u["cashback"] = u["cashback"], 0
        a["balans"] += cb
        self.log(uid, "keshbek", cb, f"Keshbek {cb} so'm hisob {a['id']} ga")
        self.save()
        return f"Keshbek {cb} so'm hisobga o'tkazildi."

    # ---------- Holat va yordamchi ----------
    def state(self, uid):
        u = self.user(uid)
        return {"accounts": [{"id": a["id"], "ism": a["ism"], "balans": a["balans"],
                              "card": "•••• •••• •••• " + a["last4"]}
                             for a in self.mine(uid)],
                "cashback": u["cashback"], "has_pin": bool(u["pin"]),
                "tx": u["tx"][-15:][::-1], "providers": PROVIDERS, "rates": CASHBACK}

    def bankir(self, uid, savol):
        """Qoidalarga asoslangan yordamchi (sun'iy intellekt modeli emas)."""
        q = str(savol).lower()[:200]
        u, jami = self.user(uid), sum(a["balans"] for a in self.mine(uid))
        sarf = sum(t["summa"] for t in u["tx"]
                   if t["kind"] in ("yechish", "otkazma", "tolov") and t["t"] > time.time() - 30 * 86400)
        has = lambda *w: any(x in q for x in w)
        if has("balans", "qancha pul", "hisobim"):
            return f"Jami balansingiz: {jami} so'm ({len(self.mine(uid))} ta hisob)."
        if has("keshbek", "cashback"):
            return (f"Keshbekingiz: {u['cashback']} so'm. To'lovlarda 1.5-2% qaytadi: "
                    "mobil va internet 1.5%, elektr va gaz 2%.")
        if has("sarf", "xarajat", "chiqim"):
            return f"So'nggi 30 kunda {sarf} so'm sarfladingiz (yechish, o'tkazma, to'lov)."
        if has("tarix", "oxirgi", "amal"):
            return "\n".join(t["text"] for t in u["tx"][-5:][::-1]) or "Hozircha amal yo'q."
        if has("firib", "xavfsiz", "himoya", "pin", "kod", "soxta"):
            return ("1) PIN va SMS kodni hech kimga aytmang, bank ularni so'ramaydi.\n"
                    "2) \"Kartangiz bloklandi\" degan qo'ng'iroq va havolalarga ishonmang.\n"
                    "3) Notanish odamga pul o'tkazmang, avval o'zingiz qo'ng'iroq qilib tekshiring.")
        if has("tejash", "maslahat", "jamg"):
            return (f"Balansingizning 10% ini ({jami // 10} so'm) alohida hisobga o'tkazib, "
                    "tegmasdan saqlashni boshlang. Bu 30 kunda " f"{sarf} so'm sarflaganingizga qarab moslanadi.")
        return "Men balans, keshbek, xarajat, tarix, xavfsizlik va tejash haqida javob bera olaman."

    def bajar(self, uid, kind, a=(), pin=None):
        """Bitta kirish nuqtasi: (kind, argumentlar) -> matn. Xatoda BankError."""
        if kind not in METHODS:
            raise BankError("Noma'lum amal!")
        if kind in SENS:
            self.pin(uid, pin)
        try:
            return getattr(self, METHODS[kind])(uid, *a)
        except TypeError:
            raise BankError("Ma'lumot to'liq emas!") from None

    # ---------- Audit jurnali ----------
    def audit(self, uid, kind, ok, info=""):
        """Shifrlangan, zanjirband jurnal: PIN va summalar yozilmaydi; o'rtadan o'zgartirilsa bilinadi."""
        if not self.alog:
            return
        prev = hashlib.sha256(self._last_line()).hexdigest()
        e = {"t": int(time.time()), "uid": uid, "kind": kind, "ok": ok, "info": info[:120], "prev": prev}
        with self.alog.open("ab") as f:
            f.write(self._fernet.encrypt(json.dumps(e, ensure_ascii=False).encode()) + b"\n")

    def _last_line(self):
        lines = self.alog.read_bytes().splitlines() if self.alog.exists() else []
        return lines[-1] if lines else b""

    def audit_oku(self):
        out, prev, ok = [], hashlib.sha256(b"").hexdigest(), True
        for line in (self.alog.read_bytes().splitlines() if self.alog and self.alog.exists() else []):
            try:
                e = json.loads(self._fernet.decrypt(line))
            except InvalidToken:
                ok = False
                continue
            ok = ok and e["prev"] == prev
            prev = hashlib.sha256(line).hexdigest()
            out.append(e)
        return out, ok


if __name__ == "__main__":      # python bank.py audit
    import sys
    load_env(Path(__file__).with_name(".env"))
    if sys.argv[1:] == ["audit"]:
        rows, butun = Bank(Path(__file__).with_name("bank.json"), os.environ.get("BANK_SECRET")).audit_oku()
        for e in rows:
            print(time.strftime("%d.%m %H:%M:%S", time.localtime(e["t"])), e["uid"], e["kind"],
                  "OK" if e["ok"] else "XATO", e["info"])
        print("Zanjir:", "butun" if butun else "BUZILGAN!")
