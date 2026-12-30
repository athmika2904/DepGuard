"""Send verification and recovery codes using Resend API."""

import logging
import httpx

from ..config import settings


def configured():
    return bool(
        settings.resend_api_key
        and settings.resend_from
    )


def failure_reason(exc):
    if isinstance(exc, httpx.HTTPStatusError):
        return (
            f"Resend API error: "
            f"HTTP {exc.response.status_code}"
        )

    if isinstance(exc, httpx.TimeoutException):
        return "Resend API request timed out"

    if isinstance(exc, httpx.RequestError):
        return "Resend API network connection failed"

    return f"Email delivery failed ({type(exc).__name__})"


def send_code(email, code, purpose):
    if not configured():
        raise RuntimeError("Email service not configured.")

    subject = (
        "DepGuard password recovery"
        if purpose == "reset"
        else "DepGuard email verification"
    )

    payload = {
        "from": settings.resend_from,
        "to": [email],
        "subject": subject,
        "text": (
            f"Your DepGuard code is:\n\n{code}\n\n"
            "Enter this code in DepGuard.\n"
            "It expires in 15 minutes and can be used once.\n"
            "If you did not request this, ignore this email."
        ),
    }

    headers = {
        "Authorization": f"Bearer {settings.resend_api_key}",
        "Content-Type": "application/json",
    }

    response = httpx.post(
        "https://api.resend.com/emails",
        headers=headers,
        json=payload,
        timeout=20.0,
    )

    response.raise_for_status()

    logging.info("DepGuard email accepted by Resend.")

