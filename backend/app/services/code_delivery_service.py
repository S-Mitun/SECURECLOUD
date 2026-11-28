"""
SecureCloud - One-Time Code Delivery

Sends 2FA and password-reset codes by email when SMTP is configured.
When it is not, and DEMO_INLINE_CODES is enabled, the caller returns the code
in the API response so the demo remains usable. The response always says
which channel was used, so the UI never pretends an email was sent.
"""

import logging
import smtplib
from email.message import EmailMessage
from typing import Optional

from backend.app.config import (
    SMTP_ENABLED, SMTP_HOST, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD,
    SMTP_FROM, SMTP_USE_TLS, DEMO_INLINE_CODES,
)

logger = logging.getLogger("securecloud.delivery")


def send_email(to_address: str, subject: str, body: str) -> bool:
    if not SMTP_ENABLED:
        return False
    msg = EmailMessage()
    msg["From"] = SMTP_FROM
    msg["To"] = to_address
    msg["Subject"] = subject
    msg.set_content(body)
    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10) as smtp:
            if SMTP_USE_TLS:
                smtp.starttls()
            if SMTP_USERNAME:
                smtp.login(SMTP_USERNAME, SMTP_PASSWORD)
            smtp.send_message(msg)
        return True
    except Exception as exc:  # pragma: no cover - network dependent
        logger.error("SMTP delivery to %s failed: %s", to_address, type(exc).__name__)
        return False


def deliver_code(to_address: str, purpose: str, code: str, ttl_minutes: int) -> Optional[str]:
    """
    Returns the delivery channel ("email" or "demo-inline"), or None if the code
    could not be delivered at all.
    """
    subject = f"SecureCloud {purpose} code"
    body = (
        f"Your SecureCloud {purpose.lower()} code is: {code}\n\n"
        f"It expires in {ttl_minutes} minutes. If you did not request it, ignore this email."
    )
    if send_email(to_address, subject, body):
        return "email"
    if DEMO_INLINE_CODES:
        return "demo-inline"
    return None
