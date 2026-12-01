"""Offline tests for opt-in photo writes and conservative failure handling.

No actual application factory, network, account data or persistent uploads.
"""
from io import BytesIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from flask import Flask
from PIL import Image
from werkzeug.datastructures import FileStorage

from app.services.cloud_photo_response import EXTENSION
from app.services.profile_photo_service import save_profile_photo, delete_profile_photo
from app.services.supabase_photo_storage import StorageError


class CloudPhotoWriteTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(prefix="unitrack-photo-write-test-")
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        app_root = self.root / "app"
        app_root.mkdir()
        self.app = Flask(__name__, root_path=str(app_root))
        self.context = self.app.app_context()
        self.context.push()
        self.addCleanup(self.context.pop)
        self.backend = Mock()
        self.objects = {}

        def upload(name, data):
            self.assertNotIn(name, self.objects)
            self.objects[name] = data
            return name

        self.backend.upload.side_effect = upload
        self.backend.download.side_effect = self.objects.__getitem__
        self.app.extensions[EXTENSION] = self.backend

    def image(self):
        data = BytesIO()
        Image.new("RGBA", (24, 18), (20, 80, 160, 128)).save(data, format="PNG")
        data.seek(0)
        return FileStorage(stream=data, filename="fixture.png")

    def enable(self):
        self.app.config["UNITRACK_CLOUD_PHOTO_WRITES"] = True

    def assert_no_local_photos(self):
        self.assertFalse((self.root / "private_uploads").exists())

    def test_default_local_even_with_backend_present(self):
        reference = save_profile_photo(self.image(), kind="student")
        self.assertTrue(reference.startswith("private_uploads/profile_photos/student_"))
        self.assertTrue((self.root / reference).is_file())
        self.backend.upload.assert_not_called()
        delete_profile_photo(reference)
        self.assertFalse((self.root / reference).exists())

    def test_cloud_upload_reencodes_and_reads_back(self):
        self.enable()
        reference = save_profile_photo(self.image(), kind="student")
        name = reference.removeprefix("supabase:")
        self.assertRegex(reference, r"^supabase:photos/student_[0-9a-f]{32}\.jpg$")
        self.backend.upload.assert_called_once_with(name, self.objects[name])
        self.backend.download.assert_called_once_with(name)
        with Image.open(BytesIO(self.objects[name])) as image:
            self.assertEqual(image.format, "JPEG")
            self.assertEqual(image.mode, "RGB")
            self.assertEqual(image.size, (24, 18))
        self.assert_no_local_photos()

    def test_enabled_without_backend_fails_closed(self):
        self.enable()
        self.app.extensions.pop(EXTENSION)
        with self.assertRaisesRegex(ValueError, "no está disponible"):
            save_profile_photo(self.image())
        self.assert_no_local_photos()

    def test_invalid_image_never_reaches_cloud(self):
        self.enable()
        with self.assertRaises(ValueError):
            save_profile_photo(FileStorage(stream=BytesIO(b"not an image"), filename="fake.jpg"))
        self.backend.upload.assert_not_called()
        self.backend.download.assert_not_called()
        self.assert_no_local_photos()

    def test_upload_failure_never_falls_back_or_deletes(self):
        self.enable()
        self.backend.upload.side_effect = StorageError("sensitive upstream diagnostic")
        with self.assertRaises(ValueError) as failure:
            save_profile_photo(self.image())
        self.assertNotIn("sensitive", str(failure.exception))
        self.backend.download.assert_not_called()
        self.backend.delete.assert_not_called()
        self.assert_no_local_photos()

    def test_readback_mismatch_retains_uncertain_object(self):
        self.enable()
        self.backend.download.side_effect = None
        self.backend.download.return_value = b"incorrect"
        with self.assertRaises(ValueError):
            save_profile_photo(self.image())
        self.assertEqual(len(self.objects), 1)
        self.backend.delete.assert_not_called()
        self.assert_no_local_photos()

    def test_readback_failure_retains_uncertain_object(self):
        self.enable()
        self.backend.download.side_effect = StorageError("synthetic timeout")
        with self.assertRaises(ValueError):
            save_profile_photo(self.image())
        self.assertEqual(len(self.objects), 1)
        self.backend.delete.assert_not_called()
        self.assert_no_local_photos()

    def test_replacement_and_rollback_cleanup_preserve_cloud_objects(self):
        self.enable()
        previous = save_profile_photo(self.image(), kind="visitor")
        replacement = save_profile_photo(self.image(), kind="visitor")
        self.assertNotEqual(previous, replacement)
        # Existing callers invoke this on rollback and after replacing a visitor.
        delete_profile_photo(replacement)
        delete_profile_photo(previous)
        self.assertEqual(len(self.objects), 2)
        self.backend.delete.assert_not_called()
        self.assert_no_local_photos()


if __name__ == "__main__":
    unittest.main(verbosity=2)
