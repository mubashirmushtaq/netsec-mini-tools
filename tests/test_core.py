import unittest
from unittest.mock import patch

from netsec_tools.core import (identify_hash, password_strength, rtsp_url,
                               score_security_headers, subnet_info)


class TestCore(unittest.TestCase):
    def test_subnet(self):
        info = subnet_info("192.168.1.10/24")
        self.assertEqual(info["network"], "192.168.1.0")
        self.assertEqual(info["usable_hosts"], 254)
        self.assertTrue(info["is_private"])

    def test_ipv6_subnet(self):
        self.assertEqual(subnet_info("2001:db8::5/125"), {
            "network": "2001:db8::",
            "broadcast": None,
            "netmask": "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fff8",
            "prefix": 125,
            "total_addresses": 8,
            "usable_hosts": 7,
            "first_host": "2001:db8::1",
            "last_host": "2001:db8::7",
            "is_private": True,
        })

    def test_ipv6_large_subnet(self):
        # The address count is enormous; ensure the calculator never iterates hosts.
        with patch("ipaddress.IPv6Network.hosts", side_effect=AssertionError(
                "subnet calculation must not enumerate hosts")):
            info = subnet_info("2001:db8:1:2::abcd/64")
        self.assertEqual(info, {
            "network": "2001:db8:1:2::",
            "broadcast": None,
            "netmask": "ffff:ffff:ffff:ffff::",
            "prefix": 64,
            "total_addresses": 2 ** 64,
            "usable_hosts": 2 ** 64 - 1,
            "first_host": "2001:db8:1:2::1",
            "last_host": "2001:db8:1:2:ffff:ffff:ffff:ffff",
            "is_private": True,
        })

    def test_ipv6_point_to_point_and_single_address(self):
        for cidr, count, first, last in (
                ("2001:db8::3/127", 2, "2001:db8::2", "2001:db8::3"),
                ("2001:db8::3/128", 1, "2001:db8::3", "2001:db8::3"),
                ("2001:db8::3%test/128", 1, "2001:db8::3%test", "2001:db8::3%test"),
                ("2001:db8::2%test/127", 2, "2001:db8::2", "2001:db8::3")):
            with self.subTest(cidr=cidr):
                info = subnet_info(cidr)
                self.assertIsNone(info["broadcast"])
                self.assertEqual(info["total_addresses"], count)
                self.assertEqual(info["usable_hosts"], count)
                self.assertEqual(info["first_host"], first)
                self.assertEqual(info["last_host"], last)

    def test_ipv4_subnet_boundaries(self):
        for cidr, total, count, first, last in (
                ("192.0.2.3/31", 2, 2, "192.0.2.2", "192.0.2.3"),
                ("192.0.2.3/32", 1, 1, "192.0.2.3", "192.0.2.3"),
                ("192.0.2.3/15", 2 ** 17, 2 ** 17 - 2, "192.0.0.1", "192.1.255.254")):
            with self.subTest(cidr=cidr):
                # For /31 and /32 ipaddress assigns hosts() on the instance.
                with patch("ipaddress.IPv4Network.hosts", side_effect=AssertionError(
                        "subnet calculation must not enumerate hosts")):
                    info = subnet_info(cidr)
                self.assertEqual(info["total_addresses"], total)
                self.assertEqual(info["usable_hosts"], count)
                self.assertEqual(info["first_host"], first)
                self.assertEqual(info["last_host"], last)

    def test_invalid_ipv6_prefix(self):
        with self.assertRaises(ValueError):
            subnet_info("2001:db8::/129")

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
