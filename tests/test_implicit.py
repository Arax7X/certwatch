import unittest
from unittest import mock

import certwatch


class ImplicitTlsPortTest(unittest.TestCase):
    def upgraded(self, target):
        context = mock.MagicMock()
        context.wrap_socket.return_value.__enter__.return_value.getpeercert.return_value = {
            "notAfter": "Jan  1 00:00:00 2035 GMT"}
        with mock.patch.object(certwatch.socket, "create_connection"), \
                mock.patch.object(certwatch, "starttls") as smtp, \
                mock.patch.object(certwatch, "starttls_imap") as imap:
            certwatch.probe(target, 21, context=context)
        return smtp.called or imap.called

    def test_tls_ports_are_not_asked_to_upgrade(self):
        self.assertFalse(self.upgraded("smtp://mail.example.com:465"))
        self.assertFalse(self.upgraded("imap://mail.example.com:993"))
        self.assertTrue(self.upgraded("smtp://mail.example.com"))
        self.assertTrue(self.upgraded("imap://mail.example.com:143"))


if __name__ == "__main__":
    unittest.main()
