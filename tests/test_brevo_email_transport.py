"""Offline regression tests. No real mail or network calls."""
import json
import os
import unittest
from unittest.mock import patch

from flask import Flask

from app.services.brevo_email_transport import (
    EmailDeliveryError, HOST, PATH, send_brevo_email,
)
from app.services.email_service import send_email


class BrevoEmailTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.config["MAIL_DEFAULT_SENDER"] = "sender@example.test"
        self.args = {
            "api_key": "offline-fixture-key", "sender": "sender@example.test",
            "recipient": "recipient@example.test", "subject": "Recovery test",
            "body": "One-use link: https://unitrack.example.test/reset?token=synthetic&value=1",
        }
        self.patch = patch("app.services.brevo_email_transport.HTTPSConnection")
        self.https = self.patch.start()
        self.addCleanup(self.patch.stop)
        self.connection = self.https.return_value
        self.response = self.connection.getresponse.return_value.__enter__.return_value
        self.response.status = 201
        self.response.read.return_value = b'{"messageId":"fixture-id"}'

    def test_accepted_request_uses_fixed_tls_host(self):
        self.assertTrue(send_brevo_email(**self.args))
        self.assertEqual(self.https.call_args.args, (HOST, 443))
        context = self.https.call_args.kwargs["context"]
        self.assertTrue(context.check_hostname)
        import ssl
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(self.connection.request.call_args.args, ("POST", PATH))
        kwargs = self.connection.request.call_args.kwargs
        self.assertEqual(kwargs["headers"]["api-key"], self.args["api_key"])
        payload = json.loads(kwargs["body"])
        self.assertEqual(payload["sender"]["email"], self.args["sender"])
        self.assertEqual(payload["to"], [{"email": self.args["recipient"]}])
        self.assertEqual(payload["textContent"], self.args["body"])
        self.assertNotIn("htmlContent", payload)
        self.connection.close.assert_called_once()

    def test_rejected_response_does_not_leak_or_retry(self):
        for status in (301, 400, 401, 429, 500):
            with self.subTest(status=status):
                self.connection.reset_mock()
                self.response.status = status
                self.response.read.return_value = b'{"secret":"private"}'
                with self.assertRaises(EmailDeliveryError) as error:
                    send_brevo_email(**self.args)
                self.assertIn(str(status), str(error.exception))
                self.assertNotIn("private", str(error.exception))
                self.assertNotIn(self.args["api_key"], str(error.exception))
                self.connection.request.assert_called_once()

    def test_malformed_acceptance_is_not_success(self):
        for payload in (b'{}', b'not json', b'[]', b'{"messageId":""}', b'x' * 65537):
            with self.subTest(payload_length=len(payload)):
                self.response.read.return_value = payload
                with self.assertRaises(EmailDeliveryError):
                    send_brevo_email(**self.args)

    def test_missing_or_invalid_settings_refused_before_network(self):
        for field, value in (("api_key", None), ("api_key", "bad\nkey"),
                             ("sender", None), ("recipient", "not-an-email"), ("recipient", "foo@@example.test"),
                             ("recipient", "test@example.test\nBcc: other@example.test"),
                             ("subject", "bad\nsubject"), ("body", "")):
            with self.subTest(field=field), self.assertRaises(EmailDeliveryError):
                send_brevo_email(**{**self.args, field: value})
        self.https.assert_not_called()

    def test_network_error_sanitized_without_retry(self):
        self.connection.request.side_effect = OSError("private transport detail")
        with self.assertRaises(EmailDeliveryError) as error:
            send_brevo_email(**self.args)
        self.assertNotIn("private", str(error.exception))
        self.connection.request.assert_called_once()
        self.connection.close.assert_called_once()

    def test_shared_mail_service_routes_to_https_without_smtp(self):
        with self.app.app_context(), patch.dict(os.environ, {
            "UNITRACK_MAIL_TRANSPORT": "brevo",
            "UNITRACK_BREVO_API_KEY": self.args["api_key"],
        }), patch("app.services.email_service.smtplib.SMTP") as smtp, \
                patch("app.services.email_service.smtplib.SMTP_SSL") as smtp_ssl:
            self.assertTrue(send_email(self.args["recipient"], self.args["subject"], self.args["body"]))
            self.connection.request.assert_called_once()
            smtp.assert_not_called()
            smtp_ssl.assert_not_called()

    def test_unknown_transport_fails_closed(self):
        with self.app.app_context(), patch.dict(os.environ, {"UNITRACK_MAIL_TRANSPORT": "invalid"}):
            with self.assertRaisesRegex(ValueError, "Unsupported"):
                send_email(self.args["recipient"], self.args["subject"], self.args["body"])
        self.https.assert_not_called()


if __name__ == "__main__":
    unittest.main()
