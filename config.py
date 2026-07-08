import os
from dotenv import load_dotenv
load_dotenv()


from datetime import timedelta

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=15)
    SECRET_KEY          = os.environ.get("SECRET_KEY", "roky-final-2-secret-key-change-in-production")
    SQLALCHEMY_DATABASE_URI = "sqlite:///" + os.path.join(BASE_DIR, "hades_secure.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    UPLOAD_FOLDER       = os.path.join(BASE_DIR, "uploads")
    TRAINED_MODELS_FOLDER = os.path.join(BASE_DIR, "trained_models")
    MAX_CONTENT_LENGTH  = 10 * 1024 * 1024 * 1024  # 10 GB
    ALLOWED_EXTENSIONS  = {"csv"}
    ROKY_ROOT_PASSWORD = "roky_root_secure_2026"
    DB_ENCRYPTION_KEY   = os.environ.get("DB_ENCRYPTION_KEY", "Hades32ByteSuperSecretKey123456!")

    # ── SMTP (Gmail with App Password) ───────────────────────────
    # Falls back to local debug server on port 1025 when not configured.
    SMTP_HOST   = os.environ.get("SMTP_HOST",   "127.0.0.1")
    SMTP_PORT   = int(os.environ.get("SMTP_PORT",   "1025"))
    SMTP_USER   = os.environ.get("SMTP_USER",   "")          # Gmail address
    SMTP_PASS   = os.environ.get("SMTP_PASS",   "")          # 16-char App Password
    SMTP_SENDER = os.environ.get("SMTP_SENDER", "noreply@roky-idps.ai")
    SMTP_USE_TLS = os.environ.get("SMTP_HOST", "") not in ("", "127.0.0.1", "localhost")
