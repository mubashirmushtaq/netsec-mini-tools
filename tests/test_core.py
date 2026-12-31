import unittest

from netsec_tools.core import (identify_hash, password_strength, rtsp_url,
                               score_security_headers, subnet_info)


class TestCore(unittest.TestCase):
    def test_subnet(self):
        info = subnet_info("192.168.1.10/24")
        self.assertEqual(info["network"], "192.168.1.0")
        self.assertEqual(info["usable_hosts"], 254)
        self.assertTrue(info["is_private"])

    def test_rtsp_hikvision_sub(self):
        url = rtsp_url("hikvision", "192.0.2.10", channel=3, stream="sub")
        self.assertIn("/Streaming/Channels/302", url)

    def test_rtsp_dahua_main(self):
        url = rtsp_url("dahua", "192.0.2.10", channel=2, stream="main")
        self.assertIn("channel=2&subtype=0", url)

    def test_hash_id(self):
        self.assertEqual(identify_hash("a" * 64)["likely"], "SHA-256")
        self.assertEqual(identify_hash("$2b$12$abcdefghijklmnopqrstuv")["likely"], "bcrypt")

    def test_password_strength(self):
        self.assertEqual(password_strength("password")["label"], "very weak")
        self.assertIn(password_strength("Tr0ub4dor&3-correct-horse")["label"],
                      ("strong", "very strong"))

    def test_headers(self):
        result = score_security_headers({"Strict-Transport-Security": "max-age=31536000"})
        self.assertEqual(result["score"], "1/6")
        self.assertIn("HSTS", result["present"])


if __name__ == "__main__":
    unittest.main()
