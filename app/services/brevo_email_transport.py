"""Server-only transactional email transport for Render Free.

A successful API response indicates provider acceptance, not inbox delivery.
No fallback, redirects, automatic retries, response body logging or secret output.
"""
from email.headerregistry import Address
from html import escape
from http.client import HTTPSConnection, HTTPException
import json
import ssl

HOST = "api.brevo.com"
PATH = "/v3/smtp/email"
MAX_RESPONSE_BYTES = 65536


class EmailDeliveryError(RuntimeError):
    """Sanitized provider failure; never contains private mail or credentials."""


def _address(value):
    if not isinstance(value, str) or not value or "\r" in value or "\n" in value:
        raise EmailDeliveryError("A valid email address is required")
    try:
        address = Address(addr_spec=value)
        if not address.username or not address.domain:
            raise ValueError("Incomplete address")
        return address.addr_spec
    except (ValueError, TypeError, IndexError):
        raise EmailDeliveryError("A valid email address is required") from None


def send_brevo_email(*, api_key, sender, recipient, subject, body):
    if (not isinstance(api_key, str) or not api_key.strip()
            or not api_key.isascii() or any(c.isspace() for c in api_key)):
        raise EmailDeliveryError("UNITRACK_BREVO_API_KEY is not configured or invalid")
    sender = _address(sender)
    recipient = _address(recipient)
    if not isinstance(subject, str) or not subject.strip() or "\r" in subject or "\n" in subject:
        raise EmailDeliveryError("Invalid email subject")
    if not isinstance(body, str) or not body.strip():
        raise EmailDeliveryError("Invalid email body")

    payload = json.dumps({
        "sender": {"email": sender, "name": "UniTrack Security"},
        "to": [{"email": recipient}],
        "subject": subject,
        "textContent": body,
        "htmlContent": "<html><body><pre>" + escape(body) + "</pre></body></html>",
    }, ensure_ascii=False).encode("utf-8")
    connection = None
    try:
        connection = HTTPSConnection(HOST, 443, timeout=10, context=ssl.create_default_context())
        connection.request("POST", PATH, body=payload, headers={
            "api-key": api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "UniTrack-TransactionalMail/1.0",
        })
        with connection.getresponse() as response:
            if response.status != 201:
                raise EmailDeliveryError(f"Email provider rejected request (HTTP {response.status})")
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise EmailDeliveryError("Email provider response exceeded limit")
            data = json.loads(raw)
            if not isinstance(data, dict) or not isinstance(data.get("messageId"), str) or not data["messageId"].strip():
                raise EmailDeliveryError("Email provider acceptance could not be verified")
        return True
    except (OSError, HTTPException, ValueError, TypeError):
        raise EmailDeliveryError("Email provider transport or response failed") from None
    finally:
        if connection is not None:
            connection.close()
