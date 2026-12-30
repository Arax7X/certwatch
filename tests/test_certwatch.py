import contextlib
import io
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import certwatch


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command")
class Local(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.cert = str(Path(cls.folder.name) / "cert.pem")
        key = str(Path(cls.folder.name) / "key.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "10",
             "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
             "-keyout", key, "-out", cls.cert], check=True, capture_output=True)
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(cls.cert, key)
        cls.listener = socket.create_server(("127.0.0.1", 0))
        cls.target = f"localhost:{cls.listener.getsockname()[1]}"

        def serve():
            while True:
                try:
                    client, _ = cls.listener.accept()
                except OSError:
                    return
                try:
                    with server.wrap_socket(client, server_side=True) as tls:
                        tls.recv(1)
                except OSError:
                    pass

        threading.Thread(target=serve, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.listener.close()
        cls.folder.cleanup()

    def probe(self, days):
        context = ssl.create_default_context(cafile=self.cert)
        return certwatch.probe(self.target, days, timeout=5, context=context)

    def test_ok_and_expiring(self):
        self.assertEqual(self.probe(5)["status"], "ok")
        result = self.probe(30)
        self.assertEqual(result["status"], "expiring")
        self.assertIn(result["days_left"], (9, 10))

    def test_untrusted_certificate_is_not_ok(self):
        self.assertEqual(certwatch.probe(self.target, 5, timeout=5)["status"], "invalid")


class Parsing(unittest.TestCase):
    def test_split(self):
        self.assertEqual(certwatch.split("https://example.com/x"), ("example.com", 443))
        self.assertEqual(certwatch.split("http://example.com"), ("example.com", 443))
        self.assertEqual(certwatch.split("example.com:8443"), ("example.com", 8443))
        self.assertEqual(certwatch.split("[::1]:9"), ("::1", 9))
        self.assertEqual(certwatch.split("::1"), ("::1", 443))
        for bad in ("", "a:0", "a:x", "a:70000"):
            with self.assertRaises(ValueError):
                certwatch.split(bad)

    def test_no_hosts_is_not_a_pass(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(certwatch.main([]), 2)

class Postgres(unittest.TestCase):
    def test_asks_for_tls(self):
        self.assertEqual(certwatch.split("postgres://bob:pw@db.invalid/app"), ("db.invalid", 5432))
        for answer in (b"S", b"N"):
            ours, theirs = socket.socketpair()
            with ours, theirs:
                theirs.sendall(answer)
                if answer == b"S":
                    certwatch.starttls_postgres(ours)
                else:
                    with self.assertRaises(OSError):
                        certwatch.starttls_postgres(ours)
                self.assertEqual(theirs.recv(8), bytes.fromhex("0000000804d2162f"))


class AllAddresses(unittest.TestCase):
    def test_each_address_is_checked_and_named(self):
        def lookup(host, port, **kwargs):
            return [(0, 0, 0, "", (ip, port)) for ip in ("192.0.2.1", "192.0.2.2", "192.0.2.1")]

        asked = []

        def connect(address, timeout):
            asked.append(address)
            raise OSError("refused")

        out = io.StringIO()
        with mock.patch("socket.getaddrinfo", lookup), \
                mock.patch("socket.create_connection", connect), contextlib.redirect_stdout(out):
            self.assertEqual(certwatch.main(["--all-addresses", "www.invalid"]), 1)
        self.assertEqual(sorted(asked), [("192.0.2.1", 443), ("192.0.2.2", 443)])
        self.assertIn("www.invalid (192.0.2.2)", out.getvalue())


class Smtp(unittest.TestCase):
    def test_port_and_refusal(self):
        self.assertEqual(certwatch.split("smtp://mail.example.com"), ("mail.example.com", 587))
        listener = socket.create_server(("127.0.0.1", 0))

        def serve():
            client, _ = listener.accept()
            with client:
                client.sendall(b"220 hi\r\n")
                client.recv(100)
                client.sendall(b"250-hi\r\n250 OK\r\n")
                client.recv(100)
                client.sendall(b"454 TLS not available\r\n")

        threading.Thread(target=serve, daemon=True).start()
        with listener:
            target = f"smtp://127.0.0.1:{listener.getsockname()[1]}"
            result = certwatch.probe(target, 5, timeout=5)
        self.assertEqual(result["status"], "error")
        self.assertIn("454", result["detail"])

class Order(unittest.TestCase):
    def test_problems_come_before_healthy_hosts(self):
        out = io.StringIO()
        fake = lambda target, *rest: {"target": target, "status": target, "days_left": 90,
                                      "detail": ""}
        real, certwatch.probe = certwatch.probe, fake
        try:
            with contextlib.redirect_stdout(out):
                certwatch.main(["ok", "expiring"])
        finally:
            certwatch.probe = real
        self.assertLess(out.getvalue().index("expiring"), out.getvalue().index("ok "))

class Markdown(unittest.TestCase):
    def test_table(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            certwatch.main(["a:0", "--markdown"])
        self.assertIn("| a:0 | error |", out.getvalue())

class Imap(unittest.TestCase):
    def test_port_and_refusal(self):
        import socket
        self.assertEqual(certwatch.split("imap://mail.example.com"), ("mail.example.com", 143))
        ours, theirs = socket.socketpair()
        with ours, theirs:
            theirs.sendall(b"* OK ready\r\na1 NO not here\r\n")
            with self.assertRaises(OSError):
                certwatch.starttls_imap(ours)

class Retries(unittest.TestCase):
    def test_only_errors_are_retried(self):
        from unittest import mock
        answers = [{"status": "error"}, {"status": "ok"}, {"status": "ok"}]
        with mock.patch.object(certwatch, "probe", side_effect=answers) as probe:
            self.assertEqual(certwatch.probe_again(3, "x")["status"], "ok")
            self.assertEqual(probe.call_count, 2)

class OnlyProblems(unittest.TestCase):
    def test_healthy_hosts_are_hidden_and_exit_stays_zero(self):
        import contextlib, io, certwatch
        from unittest import mock
        ok = {"target": "a.test", "status": "ok", "days_left": 90, "detail": "fine"}
        with mock.patch.object(certwatch, "probe_again", return_value=ok), contextlib.redirect_stdout(io.StringIO()) as out:
            code = certwatch.main(["a.test", "--only-problems"])
        self.assertEqual((code, out.getvalue()), (0, ""))


class Schemes(unittest.TestCase):
    def test_tls_schemes_reach_the_right_host_and_port(self):
        import certwatch
        self.assertEqual(certwatch.split("smtps://mail.test"), ("mail.test", 465))
        self.assertEqual(certwatch.split("IMAPS://mail.test"), ("mail.test", 993))
        self.assertEqual(certwatch.split("ldaps://dir.test:3269"), ("dir.test", 3269))

    def test_an_unknown_scheme_is_refused_not_looked_up_as_a_host(self):
        import certwatch
        with self.assertRaises(ValueError):
            certwatch.split("ssh://box.test")


class QuietMarkdown(unittest.TestCase):
    def test_no_empty_table_when_all_is_well(self):
        import contextlib, io, certwatch
        from unittest import mock
        ok = {"target": "a.test", "status": "ok", "days_left": 90, "detail": "fine"}
        with mock.patch.object(certwatch, "probe_again", return_value=ok), contextlib.redirect_stdout(io.StringIO()) as out:
            certwatch.main(["a.test", "--only-problems", "--markdown"])
        self.assertEqual(out.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
