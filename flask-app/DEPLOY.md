# Деплой на Render.com (бесплатно)

1. Загрузи весь архив на github (или прямо zip в Render)
2. Зайди на https://render.com → New → Web Service
3. Выбери репозиторий → Render найдёт render.yaml автоматически
4. Жми Create — через 3-5 минут сайт будет онлайн на blackdev.onrender.com

## OAuth (Google / Discord) — опционально
В Render → Environment добавь:
- GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET (из console.cloud.google.com)
- DISCORD_CLIENT_ID, DISCORD_CLIENT_SECRET (из discord.com/developers)
- Redirect URI для обоих: https://ТВОЙ-САЙТ.onrender.com/auth/callback/google (и /discord)

## CryptoBot (для крипто-пополнений)
- CRYPTOBOT_TOKEN — получить у @CryptoBot в Telegram → Crypto Pay → Create App

## База данных
SQLite на персистентном диске /data — данные НЕ стираются при рестарте.
