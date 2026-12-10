"""Send account verification and password recovery codes over authenticated TLS SMTP."""
import argparse
import logging
import smtplib
import socket
from contextlib import contextmanager
import ssl
from email.message import EmailMessage
from ..config import settings


def configured():
    return bool(settings.smtp_host and settings.smtp_username and settings.smtp_password and settings.smtp_from)


def failure_reason(exc):
    """Safe operational diagnostics, without raw SMTP replies or PII."""
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return f'SMTP authentication rejected (status {exc.smtp_code}); check sender and app password'
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return 'SMTP recipient rejected by provider'
    if isinstance(exc, smtplib.SMTPSenderRefused):
        return 'SMTP sender rejected by provider'
    if isinstance(exc, ssl.SSLError):
        return 'SMTP TLS certificate or handshake failure'
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return 'SMTP connection or operation timed out'
    if isinstance(exc, socket.gaierror):
        return 'SMTP host DNS resolution failed'
    if isinstance(exc, smtplib.SMTPNotSupportedError):
        return 'SMTP provider does not support required TLS/authentication method'
    if isinstance(exc, smtplib.SMTPResponseException):
        return f'SMTP provider returned status {exc.smtp_code}'
    if isinstance(exc, (OSError, smtplib.SMTPException)):
        return f'SMTP network/protocol failure ({type(exc).__name__})'
    return f'Email service failed ({type(exc).__name__})'


@contextmanager
def authenticated_smtp():
    if not configured():
        raise RuntimeError('Email delivery is not configured.')
    ctx = ssl.create_default_context()
    if settings.smtp_use_ssl:
        connection = smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=15, context=ctx)
    else:
        connection = smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15)
    with connection as smtp:
        if not settings.smtp_use_ssl:
            smtp.ehlo()
            smtp.starttls(context=ctx)
            smtp.ehlo()
        smtp.login(settings.smtp_username, settings.smtp_password)
        yield smtp


def send_code(email, code, purpose):
    msg = EmailMessage()
    msg['From'] = settings.smtp_from
    msg['To'] = email
    msg['Subject'] = 'DepGuard password recovery' if purpose == 'reset' else 'DepGuard email verification'
    msg.set_content(f'Your DepGuard code is:\n\n{code}\n\nCopy this code into the DepGuard form. '
                    'It expires in 15 minutes and can be used only once. '
                    'If you did not request this code, ignore this email. Never share it with anyone.')
    with authenticated_smtp() as smtp:
        smtp.send_message(msg)


def main():
    parser = argparse.ArgumentParser(description='Check DepGuard SMTP configuration and optionally send a test email.')
    parser.add_argument('--to', help='Optional recipient you control; sends a diagnostic message, not a usable code.')
    args = parser.parse_args()
    if not configured():
        print('SMTP is not configured. Check SMTP_HOST, SMTP_USERNAME, SMTP_PASSWORD and SMTP_FROM.')
        return 1
    try:
        with authenticated_smtp() as smtp:
            print('SMTP TLS connection and authentication succeeded.')
            if args.to:
                msg = EmailMessage()
                msg['From'] = settings.smtp_from
                msg['To'] = args.to
                msg['Subject'] = 'DepGuard SMTP diagnostic'
                msg.set_content('DepGuard successfully submitted a diagnostic email to its SMTP provider. This is not a verification code.')
                smtp.send_message(msg)
                print('Provider accepted the message. Check inbox and spam; delivery is not guaranteed.')
        return 0
    except Exception as exc:
        print(failure_reason(exc))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())

