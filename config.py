"""Configuration settings for PHISHGUARD."""

import os

# Base directory of the project
BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# SQLite database path (used in Phase 2)
DATABASE_PATH = os.path.join(BASE_DIR, "phishguard.db")

# Risk score thresholds (0 - 100 scale)
LOW_RISK_MAX = 30        # 0 - 30: Low Risk
MEDIUM_RISK_MAX = 65     # 31 - 65: Medium Risk (66 - 100: High Risk)

# QR upload constraints (used in Phase 3)
MAX_QR_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB
ALLOWED_QR_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}

# Lexical analysis lists (beginner-friendly rule sets)
SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "verification",
    "update",
    "secure",
    "account",
    "banking",
    "confirm",
    "signin",
    "suspend",
    "suspended",
    "password",
    "wallet",
    "free",
    "bonus",
    "invoice",
]

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "adf.ly",
    "cutt.ly",
    "rb.gy",
    "tiny.cc",
}

HIGH_RISK_TLDS = {
    ".zip",
    ".mov",
    ".xyz",
    ".top",
    ".click",
    ".gq",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".work",
}