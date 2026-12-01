"""Offline tests for the private Storage transport; no database or network."""
import importlib.util
from io import BytesIO
import json
from pathlib import Path
import unittest
from unittest.mock import MagicMock, patch

from PIL import Image

MODULE = Path(__file__).resolve().parents[1] / "app/services/supabase_photo_storage.py"
spec = importlib.util.spec_from_file_location("unitrack_storage_transport", MODULE)
storage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(storage)

NAME = "photos/profile_" + "a" * 32 + ".jpg"
FAKE_KEY = "sb_secret_offline_fixture_not_real"


class SupabasePhotoStorageTests(unittest.TestCase):
    def setUp(self):
        self.client = storage.SupabasePhotoStorage(FAKE_KEY)
        output = BytesIO()
        Image.new("RGB", (8, 8), "blue").save(output, format="JPEG")
        self.jpeg = output.getvalue()
        self.patcher = patch.object(storage, "HTTPSConnection")
        self.connection_factory = self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.connection = self.connection_factory.return_value
        self.response = MagicMock()
        self.connection.getresponse.return_value.__enter__.return_value = self.response
        self.response.status = 200
        self.response.read.return_value = b"{}"
        self.response.getheader.return_value = "application/json"

    def test_reject_non_secret_keys(self):
        for invalid in ("", None, "sb_publishable_test", "sb_secret_x\nInjected: value"):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    storage.SupabasePhotoStorage(invalid)
        self.connection_factory.assert_not_called()

    def test_reject_untrusted_object_names(self):
        for invalid in ("../secret.jpg", "photos/../secret.jpg", "https://other.example/photo.jpg",
                        NAME + "?x=1", NAME + "/extra", NAME.replace("photos/", "other/"),
                        NAME.replace(".jpg", ".png"), NAME + "\n", None):
            with self.subTest(invalid=invalid):
                for operation in (self.client.download, self.client.delete):
                    with self.assertRaises(ValueError):
                        operation(invalid)
                with self.assertRaises(ValueError):
                    self.client.upload(invalid, self.jpeg)
        self.connection_factory.assert_not_called()

    def test_reject_invalid_upload_payload(self):
        for invalid in (b"", b"not an image", b"\xff\xd8\xff" + b"x" * storage.MAX_BYTES + b"\xff\xd9"):
            with self.assertRaises(ValueError):
                self.client.upload(NAME, invalid)
        self.connection_factory.assert_not_called()

    def test_upload_uses_dedicated_host_and_no_overwrite(self):
        self.assertEqual(self.client.upload(NAME, self.jpeg), NAME)
        self.assertEqual(self.connection_factory.call_args.args, (storage.HOST,))
        self.assertEqual(self.connection_factory.call_args.kwargs["timeout"], 30)
        context = self.connection_factory.call_args.kwargs["context"]
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, storage.ssl.CERT_REQUIRED)
        args, kwargs = self.connection.request.call_args
        self.assertEqual(args, ("POST", "/storage/v1/object/unitrack-photos/" + NAME))
        self.assertEqual(kwargs["headers"]["apikey"], FAKE_KEY)
        self.assertEqual(kwargs["headers"]["x-upsert"], "false")
        self.assertIn("multipart/form-data", kwargs["headers"]["Content-Type"])
        self.assertIn(self.jpeg, kwargs["body"])
        self.assertNotIn(FAKE_KEY.encode(), kwargs["body"])
        self.connection.close.assert_called_once()

    def test_download_uses_authenticated_endpoint_and_exact_bytes(self):
        self.response.read.return_value = self.jpeg
        self.response.getheader.return_value = "image/jpeg"
        self.assertEqual(self.client.download(NAME), self.jpeg)
        self.assertEqual(self.connection.request.call_args.args,
                         ("GET", "/storage/v1/object/authenticated/unitrack-photos/" + NAME))
        self.response.read.assert_called_once_with(storage.MAX_BYTES + 1)

    def test_download_rejects_wrong_content_type(self):
        self.response.read.return_value = self.jpeg
        self.response.getheader.return_value = "text/html"
        with self.assertRaises(storage.StorageError):
            self.client.download(NAME)

    def test_download_rejects_invalid_jpeg(self):
        self.response.read.return_value = b"not a JPEG"
        self.response.getheader.return_value = "image/jpeg"
        with self.assertRaises(storage.StorageError):
            self.client.download(NAME)

    def test_oversized_response_rejected(self):
        self.response.read.return_value = b"x" * (storage.MAX_BYTES + 1)
        with self.assertRaisesRegex(storage.StorageError, "exceeded"):
            self.client.download(NAME)
        self.connection.close.assert_called_once()

    def test_redirect_is_not_followed(self):
        self.response.status = 302
        with self.assertRaisesRegex(storage.StorageError, "HTTP 302"):
            self.client.download(NAME)
        self.connection.request.assert_called_once()
        self.response.read.assert_not_called()

    def test_http_failure_does_not_read_or_leak_error_body(self):
        self.response.status = 403
        self.response.read.return_value = FAKE_KEY.encode()
        with self.assertRaises(storage.StorageError) as failure:
            self.client.download(NAME)
        self.assertNotIn(FAKE_KEY, str(failure.exception))
        self.response.read.assert_not_called()

    def test_transport_error_is_sanitized_and_closed(self):
        self.connection.request.side_effect = OSError(FAKE_KEY)
        with self.assertRaises(storage.StorageError) as failure:
            self.client.download(NAME)
        self.assertNotIn(FAKE_KEY, str(failure.exception))
        self.connection.close.assert_called_once()

    def test_delete_targets_exactly_one_object(self):
        self.client.delete(NAME)
        args, kwargs = self.connection.request.call_args
        self.assertEqual(args, ("DELETE", "/storage/v1/object/unitrack-photos"))
        self.assertEqual(json.loads(kwargs["body"]), {"prefixes": [NAME]})
        self.assertEqual(kwargs["headers"]["Content-Type"], "application/json")


if __name__ == "__main__":
    unittest.main(verbosity=2)
