import socket
import unittest

import certwatch


class Pop3(unittest.TestCase):
    def test_asks_for_tls(self):
        self.assertEqual(certwatch.split("pop3://mail.example.com"), ("mail.example.com", 110))
        ours, theirs = socket.socketpair()
        with ours, theirs:
            theirs.sendall(b"+OK ready\r\n+OK begin TLS\r\n")
            certwatch.starttls_pop3(ours)
            self.assertEqual(theirs.recv(100), b"STLS\r\n")

    def test_refusal(self):
        ours, theirs = socket.socketpair()
        with ours, theirs:
            theirs.sendall(b"+OK ready\r\n-ERR no TLS here\r\n")
            with self.assertRaisesRegex(OSError, "no TLS here"):
                certwatch.starttls_pop3(ours)


if __name__ == "__main__":
    unittest.main()
