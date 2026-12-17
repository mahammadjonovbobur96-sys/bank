import asyncio
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from aiohttp import web
from aiogram import Bot, Dispatcher
from aiogram.filters import Command, CommandObject
from aiogram.types import (InlineKeyboardButton, InlineKeyboardMarkup,
                           MenuButtonWebApp, Message, WebAppInfo)
from aiogram.utils.web_app import safe_parse_webapp_init_data

from bank import METHODS, Bank, BankError, load_env

DIR = Path(__file__).resolve().parent
load_env(DIR / ".env")                      # sirlar kodda emas, .env faylida
TOKEN = os.environ.get("BOT_TOKEN")
if not TOKEN:
    raise SystemExit("BOT_TOKEN topilmadi. .env fayliga yozing: BOT_TOKEN=tokeningiz")
WEBAPP_URL = os.environ.get("WEBAPP_URL", "")   # https://....trycloudflare.com
PORT = 8080

DIR = Path(__file__).resolve().parent


def secret():
    s = os.environ.get("BANK_SECRET")
    if s:
        return s
    if (DIR / "bank.json").exists():
        raise SystemExit("BANK_SECRET topilmadi! .env ga yozing, aks holda ma'lumot ochilmaydi.")
    s = secrets.token_urlsafe(48)
    with open(DIR / ".env", "a") as f:
        f.write(f"\nBANK_SECRET={s}\n")
    print("Yangi BANK_SECRET .env ga yozildi. .env ni zaxiralang: yo'qolsa ma'lumot tiklanmaydi!")
    return s


B = Bank(DIR / "bank.json", secret())
dp = Dispatcher()
HELP = ("/app - mini ilova (to'lov, yechish, o'tkazma, PIN)\n"
        "/ochish Ali 100\n/royxat\n/qoyish 1001 30")


def run(uid, kind, a=(), pin=None):
    try:
        r = B.bajar(uid, kind, a, pin)
        B.audit(uid, kind, True)
        return True, r
    except BankError as e:
        B.audit(uid, kind, False, str(e))
        return False, f"Xato: {e}"


# ---------- Telegram buyruqlari ----------
@dp.message(Command("start", "help"))
async def start(m: Message):
    await m.answer("Bank boti:\n" + HELP)


@dp.message(Command("app"))
async def app(m: Message):
    if not WEBAPP_URL:
        return await m.answer("WEBAPP_URL sozlanmagan (README ga qarang).")
    kb = InlineKeyboardMarkup(inline_keyboard=[[
        InlineKeyboardButton(text="🏦 Bankni ochish", web_app=WebAppInfo(url=WEBAPP_URL))]])
    await m.answer("Mini ilova:", reply_markup=kb)


@dp.message(Command("ochish"))
async def ochish(m: Message, command: CommandObject):
    a = (command.args or "").split()
    if len(a) < 2:
        return await m.answer("Namuna: /ochish Ali 100")
    await m.answer(run(m.from_user.id, "ochish", [" ".join(a[:-1]), a[-1]])[1])


@dp.message(Command("royxat"))
async def royxat(m: Message):
    mine = [f"{x['id']} | {x['ism']} | {x['balans']} so'm" for x in B.state(m.from_user.id)["accounts"]]
    await m.answer("\n".join(mine) or "Sizda hisob yo'q")


@dp.message(Command("qoyish"))
async def qoyish(m: Message, command: CommandObject):
    a = (command.args or "").split()
    await m.answer(run(m.from_user.id, "qoyish", a)[1] if len(a) == 2 else "Namuna: /qoyish 1001 30")


@dp.message(Command("yechish", "otkazma"))
async def xavfsiz(m: Message):
    await m.answer("Xavfsizlik uchun pul yechish va o'tkazma faqat /app (PIN bilan) orqali.")


@dp.message()
async def other(m: Message):
    await m.answer(HELP)


# ---------- Mini App serveri ----------
async def body_uid(req):
    """So'rovni o'qiydi va Telegram imzosi (initData) orqali foydalanuvchini aniqlaydi."""
    try:
        d = await req.json()
        r = safe_parse_webapp_init_data(TOKEN, str(d["initData"]))
        when = r.auth_date if r.auth_date.tzinfo else r.auth_date.replace(tzinfo=timezone.utc)
        ok = r.user is not None and datetime.now(timezone.utc) - when < timedelta(hours=24)
    except Exception:
        ok = False
    if not ok:
        raise web.HTTPUnauthorized()
    return d, r.user.id


async def index(req):
    return web.FileResponse(DIR / "index.html", headers={"Cache-Control": "no-store"})


async def api_state(req):
    _, uid = await body_uid(req)
    return web.json_response(B.state(uid))


async def api_do(req):
    d, uid = await body_uid(req)
    a = d.get("args")
    if d.get("kind") not in METHODS or not isinstance(a, list) or len(a) > 6:
        raise web.HTTPBadRequest()
    ok, msg = run(uid, d["kind"], a, d.get("pin"))
    return web.json_response({**B.state(uid), "ok": ok, "msg": msg})


def make_app():
    w = web.Application(client_max_size=4096)
    w.add_routes([web.get("/", index), web.post("/api/state", api_state),
                  web.post("/api/do", api_do)])
    return w


async def main():
    bot = Bot(TOKEN)
    runner = web.AppRunner(make_app())
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", PORT).start()
    if WEBAPP_URL:
        await bot.set_chat_menu_button(menu_button=MenuButtonWebApp(
            text="Bank", web_app=WebAppInfo(url=WEBAPP_URL)))
    await dp.start_polling(bot)


if __name__ == "__main__":
    asyncio.run(main())
