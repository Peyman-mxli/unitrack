"""Offline startup-configuration tests; no network or database access."""
import os
import unittest
from unittest.mock import patch

from flask import Flask

from app.services.cloud_photo_response import EXTENSION
from app.services.photo_storage_config import (
    configure_photo_storage, MODE_ENV, KEY_ENV,
)
from app.services.supabase_photo_storage import SupabasePhotoStorage


FAKE_KEY = "sb_secret_offline_fixture_not_real"


class PhotoStorageConfigTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.network = patch("app.services.supabase_photo_storage.HTTPSConnection")
        self.connection = self.network.start()
        self.addCleanup(self.network.stop)

    def tearDown(self):
        self.connection.assert_not_called()

    def test_local_default_does_not_activate_cloud(self):
        configure_photo_storage(self.app, {})
        self.assertEqual(self.app.config["UNITRACK_PHOTO_STORAGE_MODE"], "local")
        self.assertIs(self.app.config["UNITRACK_CLOUD_PHOTO_WRITES"], False)
        self.assertNotIn(EXTENSION, self.app.extensions)

    def test_local_ignores_unused_secret(self):
        configure_photo_storage(self.app, {MODE_ENV: "local", KEY_ENV: FAKE_KEY})
        self.assertNotIn(EXTENSION, self.app.extensions)
        self.assertNotIn(FAKE_KEY, repr(self.app.config))

    def test_read_mode_enables_only_cloud_reads(self):
        configure_photo_storage(self.app, {MODE_ENV: "supabase-read", KEY_ENV: FAKE_KEY})
        self.assertIsInstance(self.app.extensions[EXTENSION], SupabasePhotoStorage)
        self.assertIs(self.app.config["UNITRACK_CLOUD_PHOTO_WRITES"], False)
        self.assertNotIn(FAKE_KEY, repr(self.app.config))

    def test_cloud_mode_enables_writes(self):
        configure_photo_storage(self.app, {MODE_ENV: "supabase", KEY_ENV: FAKE_KEY})
        self.assertIsInstance(self.app.extensions[EXTENSION], SupabasePhotoStorage)
        self.assertIs(self.app.config["UNITRACK_CLOUD_PHOTO_WRITES"], True)
        self.assertNotIn(KEY_ENV, self.app.config)
        self.assertNotIn(FAKE_KEY, repr(self.app.config))

    def test_unknown_mode_rejected(self):
        for mode in ("", "SUPABASE", "remote", "supabase "):
            with self.subTest(mode=mode), self.assertRaises(RuntimeError):
                configure_photo_storage(self.app, {MODE_ENV: mode, KEY_ENV: FAKE_KEY})
        self.assertNotIn(EXTENSION, self.app.extensions)

    def test_missing_or_invalid_secret_rejected(self):
        for mode in ("supabase", "supabase-read"):
            for key in (None, "", "sb_publishable_test", "sb_secret_bad\nheader"):
                env = {MODE_ENV: mode}
                if key is not None:
                    env[KEY_ENV] = key
                with self.subTest(mode=mode), self.assertRaises(RuntimeError) as failure:
                    configure_photo_storage(self.app, env)
                self.assertEqual(str(failure.exception),
                                 "Cloud photo storage requires a valid server secret key")
        self.assertNotIn(EXTENSION, self.app.extensions)

    def test_cloud_rejects_debug_mode(self):
        self.app.debug = True
        for mode in ("supabase", "supabase-read"):
            with self.assertRaisesRegex(RuntimeError, "debug mode disabled"):
                configure_photo_storage(self.app, {MODE_ENV: mode, KEY_ENV: FAKE_KEY})
        self.assertNotIn(EXTENSION, self.app.extensions)

    def test_reads_environment_at_configuration_time(self):
        with patch.dict(os.environ, {MODE_ENV: "supabase-read", KEY_ENV: FAKE_KEY}, clear=True):
            configure_photo_storage(self.app)
        self.assertIsInstance(self.app.extensions[EXTENSION], SupabasePhotoStorage)
        with patch.dict(os.environ, {}, clear=True):
            another = Flask(__name__)
            configure_photo_storage(another)
        self.assertNotIn(EXTENSION, another.extensions)
        self.assertFalse(another.config["UNITRACK_CLOUD_PHOTO_WRITES"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
