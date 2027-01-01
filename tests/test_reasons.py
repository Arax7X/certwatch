import socket
import ssl
import threading
import unittest

import certwatch


def answer(reply, scheme=""):
    with socket.create_server(("127.0.0.1", 0)) as listener:
        def serve():
            client, _ = listener.accept()
            with client:
                if reply:
                    client.sendall(reply)
                    client.recv(4096)

        threading.Thread(target=serve, daemon=True).start()
        return certwatch.probe(f"{scheme}127.0.0.1:{listener.getsockname()[1]}", 21, timeout=5)


class Reasons(unittest.TestCase):
    def test_a_plain_text_port(self):
        result = answer(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["detail"], "the server does not speak TLS on this port")

    def test_either_way_openssl_words_it(self):
        for message in ("[SSL] record layer failure (_ssl.c:1007)",
                        "[SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1035)"):
            self.assertEqual(certwatch._reason(ssl.SSLError(1, message)),
                             "the server does not speak TLS on this port")

    def test_a_mail_server_that_hangs_up(self):
        for scheme in ("smtp://", "imap://"):
            self.assertEqual(answer(b"", scheme)["detail"], "the mail server closed the connection")


if __name__ == "__main__":
    unittest.main()
