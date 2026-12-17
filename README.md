# Bank (Python)

- `bank.py` - bank yadrosi; `bot.py` - Telegram bot + Mini App serveri; `index.html` - Mini App sahifasi.

## Ishga tushirish
    pip install aiogram cryptography
    # .env faylini yarating (.env.example ga qarang): BOT_TOKEN=...
    cloudflared tunnel --url http://localhost:8080      # 1-oyna
    $env:WEBAPP_URL="https://....trycloudflare.com"     # 2-oyna
    python bot.py
    python bank.py audit        # audit jurnalini o'qish va tekshirish

## Xavfsizlik
- `bank.json` va `audit.log` BANK_SECRET dan olingan kalit bilan shifrlangan (Fernet).
- PIN: scrypt + pepper (pepper faylda emas). Xato urinishda bloklash vaqti 5 daqiqadan 24 soatgacha oshadi.
- To'liq karta raqami saqlanmaydi (oxirgi 4 ta raqam).
- Sirlar (`.env`) GitHub'ga yuklanmaydi (`.gitignore`). `.env` ni zaxiralang.
