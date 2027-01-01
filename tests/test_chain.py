import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

import certwatch


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command")
class Chain(unittest.TestCase):
    def test_an_intermediate_that_expires_first_is_the_date_that_counts(self):
        with tempfile.TemporaryDirectory() as folder:
            def path(name):
                return str(Path(folder) / name)

            def certificate(name, days, issuer=None, extension=("-addext", "keyUsage=critical,keyCertSign,cRLSign")):
                signed = ["-CA", path(issuer + ".pem"), "-CAkey", path(issuer + ".key")] if issuer else []
                subprocess.run(
                    ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", str(days),
                     "-subj", f"/CN={name}", *extension, *signed,
                     "-keyout", path(name + ".key"), "-out", path(name + ".pem")],
                    check=True, capture_output=True)

            certificate("root", 90)
            certificate("middle", 5, "root")
            certificate("localhost", 60, "middle", ("-addext", "subjectAltName=DNS:localhost",
                                                    "-addext", "basicConstraints=CA:FALSE"))
            chain = Path(path("localhost.pem")).read_text() + Path(path("middle.pem")).read_text()
            Path(path("chain.pem")).write_text(chain)
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.load_cert_chain(path("chain.pem"), path("localhost.key"))
            with socket.create_server(("127.0.0.1", 0)) as listener:
                def serve():
                    client, _ = listener.accept()
                    with server.wrap_socket(client, server_side=True) as tls:
                        tls.recv(1)

                threading.Thread(target=serve, daemon=True).start()
                result = certwatch.probe(f"localhost:{listener.getsockname()[1]}", 21, timeout=5,
                                         context=ssl.create_default_context(cafile=path("root.pem")))
        self.assertEqual(result["status"], "expiring", result)
        self.assertIn(result["days_left"], (4, 5))
        self.assertIn("issuer certificate middle", result["detail"])


if __name__ == "__main__":
    unittest.main()
