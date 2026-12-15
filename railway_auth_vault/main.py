import hashlib
import hmac
import json
import os
import secrets
import smtplib
from datetime import timedelta
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import aiosqlite
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from database import init_db, utc_iso, utc_now

BASE_DIR = Path(__file__).resolve().parent


def load_dotenv_if_present(env_path: Path) -> None:
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        os.environ.setdefault(key, val)


load_dotenv_if_present(BASE_DIR / ".env")

ALLOWED_EMAILS: set[str] = {
    e.strip().lower()
    for e in os.getenv("ALLOWED_EMAILS", "").split(",")
    if e.strip()
}
MASTER_PASSWORD_HASH: str = os.getenv("MASTER_PASSWORD_HASH", "").strip().lower()
SECRET_KEY: str = os.getenv("SECRET_KEY", "").strip()
if not SECRET_KEY:
    SECRET_KEY = secrets.token_hex(32)

SMTP_HOST: str = os.getenv("SMTP_HOST", "smtp.gmail.com").strip()
SMTP_PORT: int = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER: str = os.getenv("SMTP_USER", "").strip()
SMTP_PASS: str = os.getenv("SMTP_PASS", "").strip()
SMTP_FROM: str = os.getenv("SMTP_FROM", SMTP_USER).strip()

DB_PATH: str = os.getenv("DB_PATH", str(BASE_DIR / "auth_vault.db")).strip()
OTP_EXPIRE_MINUTES: int = int(os.getenv("OTP_EXPIRE_MINUTES", "10"))
RECOVERY_CODE_EXPIRE_MINUTES: int = int(os.getenv("RECOVERY_CODE_EXPIRE_MINUTES", "5"))
MAX_OTP_ATTEMPTS: int = int(os.getenv("MAX_OTP_ATTEMPTS", "5"))
OTP_RATE_LIMIT_SECONDS: int = int(os.getenv("OTP_RATE_LIMIT_SECONDS", "45"))
COOKIE_SECURE: bool = os.getenv("COOKIE_SECURE", "true").strip().lower() in {"1", "true", "yes"}

SESSION_COOKIE_NAME = "vault_session"

app = FastAPI(title="Personal Telegram + Email Recovery Vault")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


async def open_db() -> aiosqlite.Connection:
    conn = await aiosqlite.connect(DB_PATH, timeout=30)
    await conn.execute("PRAGMA busy_timeout = 30000;")
    await conn.execute("PRAGMA journal_mode = WAL;")
    return conn


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def generate_numeric_otp(digits: int = 6) -> str:
    return "".join(str(secrets.randbelow(10)) for _ in range(digits))


def generate_recovery_token() -> str:
    part1 = generate_numeric_otp(4)
    part2 = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(4))
    return f"TG-{part1}-{part2}"


def sign_session_cookie(email: str) -> str:
    exp = int((utc_now() + timedelta(hours=12)).timestamp())
    payload = f"{email.lower()}|{exp}"
    sig = hmac.new(SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{email.lower()}|{exp}|{sig}"


def verify_session_cookie(cookie_val: str | None) -> str | None:
    if not cookie_val:
        return None
    parts = cookie_val.split("|")
    if len(parts) != 3:
        return None
    email, exp_str, sig = parts
    try:
        exp = int(exp_str)
    except ValueError:
        return None
    if int(utc_now().timestamp()) > exp:
        return None
    payload = f"{email}|{exp}"
    expected_sig = hmac.new(SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return None
    if ALLOWED_EMAILS and email not in ALLOWED_EMAILS:
        return None
    return email


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


async def write_audit_log(
    db: aiosqlite.Connection,
    request: Request,
    event_type: str,
    email: str = "",
    telegram_user_id: int | None = None,
    details: str = "",
) -> None:
    await db.execute(
        """
        INSERT INTO audit_logs (event_type, email, telegram_user_id, details, ip_address, user_agent, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event_type,
            email.lower(),
            telegram_user_id,
            details,
            get_client_ip(request),
            request.headers.get("user-agent", "")[:240],
            utc_iso(),
        ),
    )


def dispatch_email_otp(to_email: str, subject: str, otp_code: str, purpose_label: str, expire_min: int) -> tuple[bool, str]:
    if not SMTP_HOST or not SMTP_USER or not SMTP_PASS:
        return False, "SMTP sozlanmagan (SMTP_HOST, SMTP_USER, SMTP_PASS ni Railway Variables ga kiriting)."
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = SMTP_FROM or SMTP_USER
    msg["To"] = to_email
    msg.set_content(
        f"Assalomu alaykum!\n\n"
        f"Amal: {purpose_label}\n"
        f"Tasdiqlash kodi: {otp_code}\n"
        f"Amal qilish muddati: {expire_min} daqiqa.\n\n"
        f"Agar ushbu so'rovni siz yubormagan bo'lsangiz, darhol xavfsizlikni tekshiring."
    )
    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(SMTP_USER, SMTP_PASS)
            server.send_message(msg)
        return True, "Kod emailingizga yuborildi."
    except Exception as exc:
        return False, f"Email yuborishda xatolik: {exc}"


async def create_and_send_otp(
    db: aiosqlite.Connection,
    request: Request,
    email: str,
    purpose: str,
    purpose_label: str,
    payload: dict[str, Any] | None = None,
    expire_minutes: int | None = None,
) -> tuple[bool, str]:
    email_norm = email.strip().lower()
    if ALLOWED_EMAILS and email_norm not in ALLOWED_EMAILS:
        await write_audit_log(db, request, "blocked_email_attempt", email=email_norm, details=f"purpose={purpose}")
        await db.commit()
        return False, "Bu email ruxsat etilgan shaxsiy ro'yxatda (ALLOWED_EMAILS) yo'q."

    cursor = await db.execute(
        """
        SELECT created_at FROM otp_challenges
        WHERE email = ? AND purpose = ?
        ORDER BY id DESC LIMIT 1
        """,
        (email_norm, purpose),
    )
    row = await cursor.fetchone()
    if row and row[0]:
        last_dt = utc_now().fromisoformat(row[0])
        elapsed = (utc_now() - last_dt).total_seconds()
        if elapsed < OTP_RATE_LIMIT_SECONDS:
            wait_sec = int(OTP_RATE_LIMIT_SECONDS - elapsed) + 1
            return False, f"Yangi kod so'rash uchun {wait_sec} soniya kuting."

    otp_code = generate_numeric_otp(6)
    ttl = expire_minutes or OTP_EXPIRE_MINUTES
    expires_at = utc_iso(utc_now() + timedelta(minutes=ttl))

    sent, msg = dispatch_email_otp(
        to_email=email_norm,
        subject=f"Auth Vault — {purpose_label} kodi",
        otp_code=otp_code,
        purpose_label=purpose_label,
        expire_min=ttl,
    )
    if not sent:
        await write_audit_log(db, request, "smtp_error", email=email_norm, details=msg)
        await db.commit()
        return False, msg

    await db.execute(
        "UPDATE otp_challenges SET is_used = 1 WHERE email = ? AND purpose = ? AND is_used = 0",
        (email_norm, purpose),
    )
    await db.execute(
        """
        INSERT INTO otp_challenges (email, purpose, payload_json, code_hash, expires_at, attempts, max_attempts, is_used, created_at)
        VALUES (?, ?, ?, ?, ?, 0, ?, 0, ?)
        """,
        (
            email_norm,
            purpose,
            json.dumps(payload or {}, ensure_ascii=False),
            sha256_hex(otp_code),
            expires_at,
            MAX_OTP_ATTEMPTS,
            utc_iso(),
        ),
    )
    await write_audit_log(db, request, "otp_sent", email=email_norm, details=f"purpose={purpose}")
    await db.commit()
    return True, f"6 xonali tasdiqlash kodi {email_norm} manziliga yuborildi ({ttl} daqiqa amal qiladi)."


async def verify_latest_otp(
    db: aiosqlite.Connection,
    request: Request,
    email: str,
    purpose: str,
    submitted_code: str,
) -> tuple[bool, str, dict[str, Any]]:
    email_norm = email.strip().lower()
    code_clean = submitted_code.strip()

    cursor = await db.execute(
        """
        SELECT id, payload_json, code_hash, expires_at, attempts, max_attempts
        FROM otp_challenges
        WHERE email = ? AND purpose = ? AND is_used = 0
        ORDER BY id DESC LIMIT 1
        """,
        (email_norm, purpose),
    )
    row = await cursor.fetchone()
    if not row:
        return False, "Faol tasdiqlash kodi topilmadi. Qaytadan kod so'rang.", {}

    challenge_id, payload_json, expected_hash, expires_at_str, attempts, max_attempts = row
    if utc_now() > utc_now().fromisoformat(expires_at_str):
        await db.execute("UPDATE otp_challenges SET is_used = 1 WHERE id = ?", (challenge_id,))
        await db.commit()
        return False, "Tasdiqlash kodining muddati tugagan.", {}

    if attempts >= max_attempts:
        await db.execute("UPDATE otp_challenges SET is_used = 1 WHERE id = ?", (challenge_id,))
        await db.commit()
        return False, "Noto'g'ri urinishlar limiti tugadi. Yangi kod so'rang.", {}

    await db.execute("UPDATE otp_challenges SET attempts = attempts + 1 WHERE id = ?", (challenge_id,))

    if not hmac.compare_digest(sha256_hex(code_clean), expected_hash):
        await write_audit_log(db, request, "otp_failed", email=email_norm, details=f"purpose={purpose}")
        await db.commit()
        remaining = max_attempts - (attempts + 1)
        return False, f"Kod noto'g'ri. Qolgan urinishlar: {max(0, remaining)}.", {}

    await db.execute("UPDATE otp_challenges SET is_used = 1 WHERE id = ?", (challenge_id,))
    await write_audit_log(db, request, "otp_verified", email=email_norm, details=f"purpose={purpose}")
    await db.commit()
    return True, "Kod tasdiqlandi.", json.loads(payload_json or "{}")


@app.on_event("startup")
async def on_startup() -> None:
    db_parent = Path(DB_PATH).parent
    if str(db_parent) and not db_parent.exists():
        db_parent.mkdir(parents=True, exist_ok=True)
    await init_db(DB_PATH)


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    user_email = verify_session_cookie(request.cookies.get(SESSION_COOKIE_NAME))
    if user_email:
        return RedirectResponse(url="/dashboard", status_code=302)
    return RedirectResponse(url="/login", status_code=302)


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    if verify_session_cookie(request.cookies.get(SESSION_COOKIE_NAME)):
        return RedirectResponse(url="/dashboard", status_code=302)
    return templates.TemplateResponse(
        request,
        "login.html",
        {
            "request": request,
            "allowed_emails": sorted(ALLOWED_EMAILS),
            "master_password_configured": bool(MASTER_PASSWORD_HASH),
            "smtp_configured": bool(SMTP_HOST and SMTP_USER and SMTP_PASS),
        },
    )


@app.post("/auth/request-login-otp")
async def request_login_otp(
    request: Request,
    email: str = Form(...),
    master_password: str = Form(""),
):
    email_norm = email.strip().lower()
    if ALLOWED_EMAILS and email_norm not in ALLOWED_EMAILS:
        raise HTTPException(status_code=403, detail="Bu emailga ruxsat berilmagan.")

    if MASTER_PASSWORD_HASH:
        if not hmac.compare_digest(sha256_hex(master_password), MASTER_PASSWORD_HASH):
            async with await open_db() as db:
                await write_audit_log(db, request, "bad_master_password", email=email_norm)
                await db.commit()
            raise HTTPException(status_code=401, detail="Master parol noto'g'ri.")

    async with await open_db() as db:
        ok, msg = await create_and_send_otp(
            db=db,
            request=request,
            email=email_norm,
            purpose="vault_login",
            purpose_label="Tizimga kirish",
        )
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"ok": True, "message": msg}


@app.post("/auth/verify-login-otp")
async def verify_login_otp(
    request: Request,
    email: str = Form(...),
    otp_code: str = Form(...),
):
    email_norm = email.strip().lower()
    async with await open_db() as db:
        ok, msg, _ = await verify_latest_otp(db, request, email_norm, "vault_login", otp_code)
        if not ok:
            raise HTTPException(status_code=400, detail=msg)
        await write_audit_log(db, request, "vault_login_success", email=email_norm)
        await db.commit()

    is_https = request.headers.get("x-forwarded-proto") == "https" or COOKIE_SECURE
    response = JSONResponse({"ok": True, "redirect_url": "/dashboard", "message": "Muvaffaqiyatli kirdingiz."})
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=sign_session_cookie(email_norm),
        httponly=True,
        samesite="lax",
        secure=is_https,
        max_age=12 * 3600,
    )
    return response


@app.post("/auth/backup-login")
async def backup_login(
    request: Request,
    email: str = Form(...),
    backup_code: str = Form(...),
):
    email_norm = email.strip().lower()
    if ALLOWED_EMAILS and email_norm not in ALLOWED_EMAILS:
        raise HTTPException(status_code=403, detail="Ruxsat etilmagan email.")

    code_hash = sha256_hex(backup_code.strip().upper())
    async with await open_db() as db:
        cursor = await db.execute(
            "SELECT id FROM backup_codes WHERE code_hash = ? AND is_used = 0",
            (code_hash,),
        )
        row = await cursor.fetchone()
        if not row:
            await write_audit_log(db, request, "backup_code_failed", email=email_norm)
            await db.commit()
            raise HTTPException(status_code=400, detail="Zaxira (backup) kod noto'g'ri yoki allaqachon ishlatilgan.")

        await db.execute(
            "UPDATE backup_codes SET is_used = 1, used_at = ? WHERE id = ?",
            (utc_iso(), row[0]),
        )
        await write_audit_log(db, request, "backup_code_login", email=email_norm, details=f"backup_id={row[0]}")
        await db.commit()

    is_https = request.headers.get("x-forwarded-proto") == "https" or COOKIE_SECURE
    response = JSONResponse({"ok": True, "redirect_url": "/dashboard", "message": "Zaxira kod orqali kirdingiz."})
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=sign_session_cookie(email_norm),
        httponly=True,
        samesite="lax",
        secure=is_https,
        max_age=12 * 3600,
    )
    return response


@app.post("/logout")
async def logout(request: Request):
    email = verify_session_cookie(request.cookies.get(SESSION_COOKIE_NAME))
    if email:
        async with await open_db() as db:
            await write_audit_log(db, request, "logout", email=email)
            await db.commit()
    resp = RedirectResponse(url="/login", status_code=302)
    resp.delete_cookie(SESSION_COOKIE_NAME)
    return resp


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    user_email = verify_session_cookie(request.cookies.get(SESSION_COOKIE_NAME))
    if not user_email:
        return RedirectResponse(url="/login", status_code=302)

    async with await open_db() as db:
        db.row_factory = aiosqlite.Row
        acc_rows = await (
            await db.execute("SELECT * FROM telegram_accounts ORDER BY id DESC")
        ).fetchall()
        rec_rows = await (
            await db.execute("SELECT * FROM recovery_codes ORDER BY id DESC LIMIT 20")
        ).fetchall()
        bak_rows = await (
            await db.execute("SELECT id, code_label, is_used, used_at, created_at FROM backup_codes ORDER BY id ASC")
        ).fetchall()
        log_rows = await (
            await db.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 40")
        ).fetchall()

    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "request": request,
            "user_email": user_email,
            "accounts": [dict(r) for r in acc_rows],
            "recovery_history": [dict(r) for r in rec_rows],
            "backup_codes": [dict(r) for r in bak_rows],
            "audit_logs": [dict(r) for r in log_rows],
            "recovery_expire_min": RECOVERY_CODE_EXPIRE_MINUTES,
        },
    )


@app.post("/accounts/request-link-otp")
async def request_link_otp(
    request: Request,
    label: str = Form(...),
    telegram_user_id: int = Form(...),
    telegram_username: str = Form(""),
    email: str = Form(...),
):
    user_email = verify_session_cookie(request.cookies.get(SESSION_COOKIE_NAME))
    if not user_email:
        raise HTTPException(status_code=401, detail="Avval tizimga kiring.")

    target_email = email.strip().lower()
    if ALLOWED_EMAILS and target_email not in ALLOWED_EMAILS:
        raise HTTPException(status_code=403, detail="Faqat ruxsat etilgan emailga bog'lash mumkin.")

    payload = {
        "label": label.strip() or f"TG {telegram_user_id}",
        "telegram_user_id": int(telegram_user_id),
        "telegram_username": telegram_username.strip().lstrip("@"),
        "email": target_email,
    }
    async with await open_db() as db:
        ok, msg = await create_and_send_otp(
            db=db,
            request=request,
            email=target_email,
            purpose="link_telegram",
            purpose_label=f"Telegram ID {telegram_user_id} ni bog'lash",
            payload=payload,
        )
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"ok": True, "message": msg}


@app.post("/accounts/confirm-link-otp")
async def confirm_link_otp(
    request: Request,
    email: str = Form(...),
    otp_code: str = Form(...),
):
    user_email = verify_session_cookie(request.cookies.get(SESSION_COOKIE_NAME))
    if not user_email:
        raise HTTPException(status_code=401, detail="Avval tizimga kiring.")

    async with await open_db() as db:
        ok, msg, payload = await verify_latest_otp(db, request, email.strip().lower(), "link_telegram", otp_code)
        if not ok:
            raise HTTPException(status_code=400, detail=msg)

        tg_id = int(payload["telegram_user_id"])
        tg_user = payload.get("telegram_username", "")
        lbl = payload.get("label", f"TG {tg_id}")
        linked_email = payload["email"]
        now_str = utc_iso()

        await db.execute(
            """
            INSERT INTO telegram_accounts (label, telegram_user_id, telegram_username, linked_email, is_verified, created_at, verified_at)
            VALUES (?, ?, ?, ?, 1, ?, ?)
            ON CONFLICT(telegram_user_id) DO UPDATE SET
                label = excluded.label,
                telegram_username = excluded.telegram_username,
                linked_email = excluded.linked_email,
                is_verified = 1,
                verified_at = excluded.verified_at
            """,
            (lbl, tg_id, tg_user, linked_email, now_str, now_str),
        )
        await write_audit_log(
            db, request, "telegram_linked", email=linked_email, telegram_user_id=tg_id, details=f"label={lbl}"
        )
        await db.commit()

    return {"ok": True, "message": f"Telegram ID {tg_id} ({lbl}) {linked_email} ga muvaffaqiyatli bog'landi."}


@app.post("/accounts/delete/{account_id}")
async def delete_account(request: Request, account_id: int):
    user_email = verify_session_cookie(request.cookies.get(SESSION_COOKIE_NAME))
    if not user_email:
        raise HTTPException(status_code=401, detail="Avval tizimga kiring.")

    async with await open_db() as db:
        cursor = await db.execute("SELECT telegram_user_id, label FROM telegram_accounts WHERE id = ?", (account_id,))
        row = await cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Akkaunt topilmadi.")
        await db.execute("DELETE FROM telegram_accounts WHERE id = ?", (account_id,))
        await write_audit_log(
            db, request, "telegram_unlinked", email=user_email, telegram_user_id=row[0], details=f"label={row[1]}"
        )
        await db.commit()

    return RedirectResponse(url="/dashboard", status_code=302)


@app.post("/recovery/request-otp")
async def recovery_request_otp(
    request: Request,
    account_id: int = Form(...),
):
    user_email = verify_session_cookie(request.cookies.get(SESSION_COOKIE_NAME))
    if not user_email:
        raise HTTPException(status_code=401, detail="Avval tizimga kiring.")

    async with await open_db() as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute("SELECT * FROM telegram_accounts WHERE id = ? AND is_verified = 1", (account_id,))
        acc = await cur.fetchone()
        if not acc:
            raise HTTPException(status_code=404, detail="Tasdiqlangan Telegram akkaunt topilmadi.")

        target_email = acc["linked_email"]
        ok, msg = await create_and_send_otp(
            db=db,
            request=request,
            email=target_email,
            purpose="recovery_code",
            purpose_label=f"Tiklash kodi (TG ID: {acc['telegram_user_id']})",
            payload={
                "account_id": acc["id"],
                "telegram_user_id": acc["telegram_user_id"],
                "label": acc["label"],
            },
        )
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"ok": True, "email": target_email, "message": msg}


@app.post("/recovery/generate-code")
async def recovery_generate_code(
    request: Request,
    email: str = Form(...),
    otp_code: str = Form(...),
):
    user_email = verify_session_cookie(request.cookies.get(SESSION_COOKIE_NAME))
    if not user_email:
        raise HTTPException(status_code=401, detail="Avval tizimga kiring.")

    async with await open_db() as db:
        ok, msg, payload = await verify_latest_otp(db, request, email.strip().lower(), "recovery_code", otp_code)
        if not ok:
            raise HTTPException(status_code=400, detail=msg)

        raw_code = generate_recovery_token()
        expires_at = utc_iso(utc_now() + timedelta(minutes=RECOVERY_CODE_EXPIRE_MINUTES))
        acc_id = int(payload["account_id"])
        tg_id = int(payload["telegram_user_id"])

        await db.execute(
            """
            INSERT INTO recovery_codes (telegram_account_id, telegram_user_id, code_hash, code_hint, expires_at, is_used, created_at)
            VALUES (?, ?, ?, ?, ?, 0, ?)
            """,
            (acc_id, tg_id, sha256_hex(raw_code), raw_code[:7] + "•••", expires_at, utc_iso()),
        )
        await write_audit_log(
            db,
            request,
            "recovery_code_generated",
            email=email.strip().lower(),
            telegram_user_id=tg_id,
            details=f"expires_in={RECOVERY_CODE_EXPIRE_MINUTES}m",
        )
        await db.commit()

    return {
        "ok": True,
        "recovery_code": raw_code,
        "telegram_user_id": tg_id,
        "expires_at": expires_at,
        "message": f"Bir martalik kirish kodi yaratildi ({RECOVERY_CODE_EXPIRE_MINUTES} daqiqa amal qiladi).",
    }


@app.post("/recovery/consume-code")
async def consume_recovery_code(
    request: Request,
    recovery_code: str = Form(...),
):
    code_norm = recovery_code.strip().upper()
    code_hash = sha256_hex(code_norm)

    async with await open_db() as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute(
            "SELECT * FROM recovery_codes WHERE code_hash = ? AND is_used = 0 ORDER BY id DESC LIMIT 1",
            (code_hash,),
        )
        row = await cur.fetchone()
        if not row:
            await write_audit_log(db, request, "recovery_consume_invalid", details=f"hint={code_norm[:6]}")
            await db.commit()
            raise HTTPException(status_code=400, detail="Kod noto'g'ri yoki allaqachon ishlatilgan.")

        if utc_now() > utc_now().fromisoformat(row["expires_at"]):
            await db.execute("UPDATE recovery_codes SET is_used = 1 WHERE id = ?", (row["id"],))
            await db.commit()
            raise HTTPException(status_code=400, detail="Kirish kodining muddati tugagan.")

        await db.execute(
            "UPDATE recovery_codes SET is_used = 1, used_at = ? WHERE id = ?",
            (utc_iso(), row["id"]),
        )
        await write_audit_log(
            db, request, "recovery_code_consumed", telegram_user_id=row["telegram_user_id"], details=f"code_id={row['id']}"
        )
        await db.commit()

    return {
        "ok": True,
        "valid": True,
        "telegram_user_id": row["telegram_user_id"],
        "message": "Kod tasdiqlandi va bir martalik ishlatildi.",
    }


@app.post("/backup-codes/regenerate")
async def regenerate_backup_codes(request: Request):
    user_email = verify_session_cookie(request.cookies.get(SESSION_COOKIE_NAME))
    if not user_email:
        raise HTTPException(status_code=401, detail="Avval tizimga kiring.")

    plain_codes: list[str] = []
    now_str = utc_iso()
    async with await open_db() as db:
        await db.execute("DELETE FROM backup_codes")
        for idx in range(1, 9):
            raw = f"BK-{''.join(str(secrets.randbelow(10)) for _ in range(4))}-{''.join(secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZ23456789') for _ in range(4))}"
            plain_codes.append(raw)
            await db.execute(
                "INSERT INTO backup_codes (code_hash, code_label, is_used, created_at) VALUES (?, ?, 0, ?)",
                (sha256_hex(raw), f"Zaxira #{idx}", now_str),
            )
        await write_audit_log(db, request, "backup_codes_regenerated", email=user_email, details="count=8")
        await db.commit()

    return {"ok": True, "codes": plain_codes}