import socket
import unittest

import certwatch


class Ftp(unittest.TestCase):
    def test_asks_for_tls_after_a_greeting_of_several_lines(self):
        self.assertEqual(certwatch.split("ftp://files.example.com"), ("files.example.com", 21))
        ours, theirs = socket.socketpair()
        with ours, theirs:
            theirs.sendall(b"220-Welcome\r\n free text\r\n220 ready\r\n234 AUTH TLS ok\r\n")
            certwatch.starttls_ftp(ours)
            self.assertEqual(theirs.recv(100), b"AUTH TLS\r\n")

    def test_refusal(self):
        ours, theirs = socket.socketpair()
        with ours, theirs:
            theirs.sendall(b"220 ready\r\n530 Please login with USER and PASS.\r\n")
            with self.assertRaisesRegex(OSError, "530"):
                certwatch.starttls_ftp(ours)


if __name__ == "__main__":
    unittest.main()
