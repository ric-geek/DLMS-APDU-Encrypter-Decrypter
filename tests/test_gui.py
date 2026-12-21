import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

from dlms_apdu_tool.gui import GREEN_BOOK_AUTH, GREEN_BOOK_ENCRYPT, MainWindow, normalize_hex


class GuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._settings_dir = tempfile.TemporaryDirectory()
        QSettings.setDefaultFormat(QSettings.Format.IniFormat)
        QSettings.setPath(
            QSettings.Format.IniFormat,
            QSettings.Scope.UserScope,
            cls._settings_dir.name,
        )
        cls.app = QApplication.instance() or QApplication([])
        cls.app.setOrganizationName("DLMSTest")
        cls.app.setApplicationName("APDUToolTest")

    @classmethod
    def tearDownClass(cls):
        cls._settings_dir.cleanup()

    def setUp(self):
        self.window = MainWindow()

    def tearDown(self):
        self.window.close()
        self.window.deleteLater()

    def test_normalize_hex_drops_separators(self):
        self.assertEqual(normalize_hex("00 11:22-33\n44"), "0011223344")

    def test_encrypt_and_decrypt_green_book_vector(self):
        self.window.load_example()
        self.window.encrypt()

        expected = "411312FF935A47566827C467BC7D825C3BE4A77C3FCC056B6B"
        self.assertEqual(self.window.cipher_result.toPlainText(), expected)
        self.assertFalse(self.window.error_label.isVisible())

        self.window.apdu_input.setPlainText(expected)
        self.window.decrypt()
        self.assertEqual(self.window.cipher_result.toPlainText(), GREEN_BOOK_ENCRYPT["apdu"])

    def test_verify_green_book_authentication_tag(self):
        self.window.tabs.setCurrentIndex(1)
        self.window.load_example()
        self.window.verify_tag()
        self.assertEqual(self.window.verdict.text(), "Valid tag.")

        self.window.auth_tag.setText("1A52FE7DD3E72748973C1E20")
        self.window.verify_tag()
        self.assertEqual(self.window.verdict.text(), "Invalid tag.")

    def test_compute_tag_matches_the_loaded_vector(self):
        self.window.tabs.setCurrentIndex(1)
        self.window.load_example()
        self.window.auth_tag.clear()
        self.window.compute_tag()
        self.assertEqual(self.window.auth_tag.text(), GREEN_BOOK_AUTH["tag"])

    def test_generate_key_writes_16_bytes(self):
        self.window._generate_encryption_key()
        key = normalize_hex(self.window.encryption_key.text())
        self.assertEqual(len(key), 32)
        int(key, 16)

    def test_save_and_open_round_trip(self):
        self.window.load_example()
        self.window.encrypt()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cipher.txt"
            path.write_text(self.window.cipher_result.toPlainText().lower() + "\n", encoding="utf-8")
            self.window.apdu_input.clear()
            self.window.apdu_input.setPlainText(path.read_text(encoding="utf-8"))
            self.window.decrypt()

        self.assertEqual(self.window.cipher_result.toPlainText(), GREEN_BOOK_ENCRYPT["apdu"])


if __name__ == "__main__":
    unittest.main()
