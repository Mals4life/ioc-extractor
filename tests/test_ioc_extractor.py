import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ioc_extractor import defang, extract_iocs, refang  # noqa: E402

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "phishing_email.txt"


class TestRefang(unittest.TestCase):
    def test_refang_url(self):
        self.assertEqual(refang("hxxps://evil[.]com"), "https://evil.com")

    def test_refang_email(self):
        self.assertEqual(refang("bad[at]evil(.)com"), "bad@evil.com")

    def test_defang_roundtrip(self):
        original = "https://evil.com/path"
        self.assertEqual(refang(defang(original)), original)


class TestExtraction(unittest.TestCase):
    def setUp(self):
        self.iocs = extract_iocs(SAMPLE.read_text())

    def test_url(self):
        self.assertIn("https://login-micros0ft-help.com/verify?id=88213", self.iocs["url"])

    def test_ips(self):
        self.assertIn("203.0.113.45", self.iocs["ipv4"])
        self.assertIn("192.168.1.20", self.iocs["ipv4"])

    def test_invalid_ip_ignored(self):
        self.assertNotIn("ipv4", extract_iocs("version 999.300.1.1"))

    def test_public_only(self):
        iocs = extract_iocs("8.8.8.8 and 192.168.1.20", public_only=True)
        self.assertEqual(iocs["ipv4"], ["8.8.8.8"])

    def test_email(self):
        self.assertIn("support@micros0ft-help.com", self.iocs["email"])

    def test_domain_excludes_filenames(self):
        self.assertIn("micros0ft-help.com", self.iocs["domain"])
        self.assertNotIn("passwordupdate.exe", self.iocs["domain"])

    def test_hashes(self):
        self.assertEqual(self.iocs["md5"], ["44d88612fea8a8f36de82e1278abb02f"])
        self.assertEqual(len(self.iocs["sha256"]), 1)

    def test_sha256_not_split_into_md5(self):
        sha256 = "a" * 64
        iocs = extract_iocs(sha256)
        self.assertEqual(iocs, {"sha256": [sha256]})


if __name__ == "__main__":
    unittest.main()
