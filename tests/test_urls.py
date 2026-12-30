import os
import tempfile
import unittest

import certwatch


class Urls(unittest.TestCase):
    def test_query_and_credentials_are_dropped(self):
        self.assertEqual(certwatch.split("https://bob:pw@example.com:8443?x=1"), ("example.com", 8443))
        self.assertEqual(certwatch.split("example.com#top"), ("example.com", 443))

    def test_password_is_not_reported(self):
        result = certwatch.probe("gopher://bob:s3cret@example.com", 21)
        self.assertNotIn("s3cret", str(result))
        self.assertEqual(result["target"], "gopher://example.com")

    def test_an_unencoded_password_is_not_shown(self):
        for target in ("https://admin:fa/ke@example.com", "admin:fa#ke@example.com",
                       "https://admin:fa?ke@example.com/x"):
            self.assertNotIn("fa", certwatch.redact(target), target)
            self.assertEqual(certwatch.split(target), ("example.com", 443))
        for target in ("example.com:8443/a@b", "[::1]:443/a@b", "https://example.com/a@b"):
            self.assertEqual(certwatch.redact(target), target)


class HashInAList(unittest.TestCase):
    def test_a_password_with_a_hash_is_not_cut_in_half(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "hosts.txt")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("# hosts\nsmtp://bob:Fake#99@mail.invalid  # mail\nexample.com#old\n\t# end\n")
            targets = certwatch.read_list(path)
        self.assertEqual([certwatch.split(t) for t in targets],
                         [("mail.invalid", 587), ("example.com", 443)])
        self.assertNotIn("Fake", certwatch.redact(targets[0]))
