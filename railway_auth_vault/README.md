# Railway Ready — Personal Auth & Recovery Vault

## Railway ga qo'yish (5 qadam)

1. Loyiha papkasini GitHub repository ga yuklang (yoki Railway CLI orqali `railway up` bering).
2. Railway loyihasida **Volume** qo'shing va Mount Path ni **`/data`** qilib belgilang.
3. Railway **Variables** bo'limiga quyidagilarni kiriting:
   - `ALLOWED_EMAILS` = `sizning.email@gmail.com`
   - `MASTER_PASSWORD_HASH` = master parolingizning SHA-256 qiymati
   - `SECRET_KEY` = tasodifiy uzun kalit (masalan 64 belgilik hex)
   - `SMTP_HOST` = `smtp.gmail.com`
   - `SMTP_PORT` = `587`
   - `SMTP_USER` = `sizning.email@gmail.com`
   - `SMTP_PASS` = `16-belgili-gmail-app-password`
   - `DB_PATH` = `/data/auth_vault.db`
   - `COOKIE_SECURE` = `true`
4. Deploy tugagach **Settings -> Networking -> Generate Domain** orqali HTTPS domen oling.
5. Domen orqali saytga kirib, Telegram akkaunt(lar)ingizni emailga bog'lang.
