import contextlib
import io
import unittest

from cryptography.exceptions import InvalidTag

from dlms_apdu_tool.cli import main
from dlms_apdu_tool.crypto import auth_apdu, decrypt_apdu, encrypt_apdu, verify_auth_apdu


class GreenBookVectors(unittest.TestCase):
    EK = "000102030405060708090A0B0C0D0E0F"
    AK = "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF"

    def test_table_40_authenticated_encryption(self):
        system_title = "4D4D4D0000BC614E"
        counter = "01234567"
        apdu = "C0010000080000010000FF0200"
        expected = "411312FF935A47566827C467BC7D825C3BE4A77C3FCC056B6B"

        encrypted = encrypt_apdu(system_title, counter, self.EK, self.AK, apdu)

        self.assertEqual(encrypted.upper(), expected)
        self.assertEqual(decrypt_apdu(system_title, counter, self.EK, self.AK, encrypted).upper(), apdu)

    def test_table_43_hls_gmac_client(self):
        tag = auth_apdu("4D4D4D0000000001", "00000001", self.EK, self.AK, "503677524A323146")
        self.assertEqual(tag.upper(), "1A52FE7DD3E72748973C1E28")

    def test_table_43_hls_gmac_server(self):
        tag = auth_apdu("4D4D4D0000BC614E", "01234567", self.EK, self.AK, "4B35366956616759")
        self.assertEqual(tag.upper(), "FE1466AFB3DBCD4F9389E2B7")

    def test_table_43_hls_gmac_verification(self):
        self.assertTrue(
            verify_auth_apdu(
                "4D4D4D0000000001",
                "00000001",
                self.EK,
                self.AK,
                "503677524A323146",
                "1A52FE7DD3E72748973C1E28",
            )
        )
        self.assertTrue(
            verify_auth_apdu(
                "4D4D4D0000BC614E",
                "01234567",
                self.EK,
                self.AK,
                "4B35366956616759",
                "FE1466AFB3DBCD4F9389E2B7",
            )
        )
        self.assertFalse(
            verify_auth_apdu(
                "4D4D4D0000000001",
                "00000001",
                self.EK,
                self.AK,
                "503677524A323146",
                "1A52FE7DD3E72748973C1E20",
            )
        )
        self.assertFalse(
            verify_auth_apdu(
                "4D4D4D0000000001",
                "00000001",
                self.EK,
                self.AK,
                "503677524A323147",
                "1A52FE7DD3E72748973C1E28",
            )
        )
        with self.assertRaises(ValueError):
            verify_auth_apdu(
                "4D4D4D0000000001",
                "00000001",
                self.EK,
                self.AK,
                "503677524A323146",
                "ABCD",
            )

    def test_table_40_rejects_modified_tag(self):
        system_title = "4D4D4D0000BC614E"
        counter = "01234567"
        apdu = "C0010000080000010000FF0200"
        encrypted = encrypt_apdu(system_title, counter, self.EK, self.AK, apdu)
        replacement = "0" if encrypted[-1] != "0" else "1"
        tampered = encrypted[:-1] + replacement

        with self.assertRaises(InvalidTag):
            decrypt_apdu(system_title, counter, self.EK, self.AK, tampered)


class CliTests(unittest.TestCase):
    def test_encrypt_prints_green_book_vector(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = main(
                [
                    "encrypt",
                    "4D4D4D0000BC614E",
                    "01234567",
                    "000102030405060708090A0B0C0D0E0F",
                    "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF",
                    "C0010000080000010000FF0200",
                ]
            )

        self.assertEqual(code, 0)
        self.assertEqual(stdout.getvalue().strip().upper(), "411312FF935A47566827C467BC7D825C3BE4A77C3FCC056B6B")

    def test_verify_auth_rejects_a_bad_tag(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = main(
                [
                    "verify-auth",
                    "4D4D4D0000000001",
                    "00000001",
                    "000102030405060708090A0B0C0D0E0F",
                    "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF",
                    "503677524A323146",
                    "1A52FE7DD3E72748973C1E20",
                ]
            )

        self.assertEqual(code, 1)
        self.assertEqual(stdout.getvalue().strip(), "invalid")

    def test_key_prints_32_hex_digits(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = main(["key"])

        key = stdout.getvalue().strip()
        self.assertEqual(code, 0)
        self.assertEqual(len(key), 32)
        int(key, 16)


if __name__ == "__main__":
    unittest.main()
