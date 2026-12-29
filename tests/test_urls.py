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
