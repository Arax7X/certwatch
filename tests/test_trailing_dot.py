import unittest
from unittest import mock

import certwatch


class TrailingDotTests(unittest.TestCase):
    def test_the_final_dot_of_a_full_name_is_not_part_of_the_certificate_name(self):
        context = mock.MagicMock()
        context.wrap_socket.return_value.__enter__.return_value.getpeercert.return_value = {
            "notAfter": "Jan  1 00:00:00 2030 GMT"}
        with mock.patch("socket.create_connection") as connect:
            result = certwatch.probe("example.com.:8443", 21, context=context)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(connect.call_args[0][0], ("example.com.", 8443))
        self.assertEqual(context.wrap_socket.call_args[1]["server_hostname"], "example.com")
