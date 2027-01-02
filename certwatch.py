"""Warn before a TLS certificate expires."""

import argparse
import json
import csv
import os
import re
import socket
import ssl
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor

__version__ = "0.1.1"
# Scheme to default port. smtp://, imap://, pop3://, ftp:// and postgres:// upgrade to TLS, the rest
# start in it.
PORTS = {"https": 443, "http": 443, "smtp": 587, "imap": 143, "pop3": 110,
         "smtps": 465, "imaps": 993, "pop3s": 995, "ldaps": 636, "ftps": 990, "ftp": 21,
         "postgres": 5432, "postgresql": 5432}


def split(target: str):
    """'example.com', 'example.com:8443' or '[::1]:443' as (host, port)."""
    text = redact(target)
    default = 443
    scheme, found, rest = text.partition("://")
    if found:
        if scheme.lower() not in PORTS:
            raise ValueError(f"unknown scheme {scheme}:// in {redact(target)!r}")
        default, text = PORTS[scheme.lower()], rest
    # Keep the host: drop path, query, fragment and any user name or password.
    text = re.split(r"[/?#]", text, maxsplit=1)[0].rpartition("@")[2]
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port = rest.removeprefix(":")
    elif text.count(":") == 1:
        host, port = text.split(":")
    else:
        host, port = text, ""
    if not host or (port and not (port.isdigit() and 0 < int(port) < 65536)):
        raise ValueError(f"not a host or host:port: {redact(target)!r}")
    return host, int(port or default)


def starttls(sock):
    """Ask an SMTP server to switch this connection to TLS."""
    with sock.makefile("rb") as reader:
        def reply(expected):
            while True:
                line = reader.readline(1000)
                if not line:
                    raise OSError("the mail server closed the connection")
                if not line.startswith(expected):
                    raise OSError(f"mail server said {line.decode('ascii', 'replace').strip()!r}")
                if line[3:4] != b"-":
                    return

        reply(b"220")
        sock.sendall(b"EHLO certwatch.invalid\r\n")
        reply(b"250")
        sock.sendall(b"STARTTLS\r\n")
        reply(b"220")


def starttls_imap(sock):
    """Ask an IMAP server to switch this connection to TLS."""
    with sock.makefile("rb") as reader:
        greeting = reader.readline(1000)
        if not greeting:
            raise OSError("the mail server closed the connection")
        if not greeting.startswith(b"* OK"):
            raise OSError(f"mail server said {greeting.decode('ascii', 'replace').strip()!r}")
        sock.sendall(b"a1 STARTTLS\r\n")
        while True:
            line = reader.readline(1000)
            if line.startswith(b"a1 OK"):
                return
            if not line.startswith(b"* "):
                raise OSError(f"mail server said {line.decode('ascii', 'replace').strip()!r}")


def starttls_pop3(sock):
    """Ask a POP3 server to switch this connection to TLS."""
    with sock.makefile("rb") as reader:
        def reply():
            line = reader.readline(1000)
            if not line:
                raise OSError("the mail server closed the connection")
            if not line.startswith(b"+OK"):
                raise OSError(f"mail server said {line.decode('ascii', 'replace').strip()!r}")

        reply()
        sock.sendall(b"STLS\r\n")
        reply()


def starttls_ftp(sock):
    """Ask an FTP server to switch this connection to TLS."""
    with sock.makefile("rb") as reader:
        def reply(expected):
            first = reader.readline(1000)
            if not first:
                raise OSError("the FTP server closed the connection")
            line = first
            # A longer answer starts with "220-" and ends with a "220 " line.
            while first[3:4] == b"-" and line and not line.startswith(first[:3] + b" "):
                line = reader.readline(1000)
            if not first.startswith(expected) or not line:
                raise OSError(f"FTP server said {first.decode('ascii', 'replace').strip()!r}")

        reply(b"220")
        sock.sendall(b"AUTH TLS\r\n")
        reply(b"234")


def starttls_postgres(sock):
    """Send PostgreSQL's SSLRequest; the server answers with one letter, S for yes."""
    sock.sendall(struct.pack("!II", 8, 80877103))
    if sock.recv(1) != b"S":
        raise OSError("the database server did not offer TLS")


def redact(target: str):
    """A pasted URL may carry a password, which must not reach logs or reports."""
    # A password with / ? or # typed as is: "user:pa#ss@host" has no port after the colon.
    text = re.sub(r"^([^/?#]*://)?[^/?#@\[]*:(?![0-9]*[/?#])[^/?#@]*[/?#].*@", r"\1", target.strip())
    return re.sub(r"^([^/?#]*://)?[^/?#]*@", r"\1", text)


def first_expiry(tls):
    """(seconds, name) of the certificate in the chain that runs out first.

    The name is None for the server's own certificate. One further up that expires
    sooner breaks the connection just the same.
    """
    soonest = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"]), None
    # Python has no public way to read the chain before 3.13, and none to read its dates.
    chain = getattr(getattr(tls, "_sslobj", None), "get_verified_chain", lambda: [])() or []
    for certificate in list(chain)[1:]:
        info = certificate.get_info()
        expires = ssl.cert_time_to_seconds(info["notAfter"])
        if expires < soonest[0]:
            names = dict(pair for part in info.get("subject", ()) for pair in part)
            soonest = expires, names.get("commonName") or names.get("organizationName") or "unnamed"
    return soonest


def _reason(error):
    """The error in words; OpenSSL calls a plain-text answer a "wrong version number"."""
    # Python 3.10 with OpenSSL 3 has the words only in the message, not in error.reason.
    if isinstance(error, ssl.SSLError) and re.search(
            r"wrong[ _]version[ _]number|record[ _]layer[ _]failure|unknown[ _]protocol"
            r"|packet[ _]length[ _]too[ _]long", str(error), re.IGNORECASE):
        return "the server does not speak TLS on this port"
    text = re.sub(r"^_ssl\.c:\d+: | \(_ssl\.c:\d+\)$", "", str(error))
    return text or type(error).__name__


def probe(target: str, warn_days: int, timeout: float = 10, context=None, now=None,
          address=None):
    result = {"target": redact(target), "status": "error", "days_left": None, "detail": ""}
    try:
        host, port = split(target)
        context = context or ssl.create_default_context()
        with socket.create_connection((address or host, port), timeout=timeout) as raw:
            # Ports 465, 990, 993 and 995 talk TLS from the first byte, whatever the address says.
            upgrade = port not in (465, 990, 993, 995)
            if upgrade and target.strip().lower().startswith("smtp://"):
                starttls(raw)
            elif upgrade and target.strip().lower().startswith("imap://"):
                starttls_imap(raw)
            elif upgrade and target.strip().lower().startswith("pop3://"):
                starttls_pop3(raw)
            elif upgrade and target.strip().lower().startswith("ftp://"):
                starttls_ftp(raw)
            elif target.strip().lower().startswith(("postgres://", "postgresql://")):
                starttls_postgres(raw)
            with context.wrap_socket(raw, server_hostname=host.rstrip(".")) as tls:
                expires, issuer = first_expiry(tls)
    except ssl.SSLCertVerificationError as error:
        result.update(status="invalid", detail=error.verify_message)
    except (OSError, ValueError, UnicodeError) as error:
        result["detail"] = _reason(error)
    else:
        days = int((expires - (time.time() if now is None else now)) // 86400)
        result.update(status="expiring" if days < warn_days else "ok", days_left=days,
                      detail=time.strftime("expires %Y-%m-%d", time.gmtime(expires))
                      + (f" (issuer certificate {issuer})" if issuer else ""))
    finally:
        if address:
            result["target"] += f" ({address})"
    return result


def probe_again(retries, *args, **kwargs):
    """A certificate that was read is final; only connection errors are retried."""
    result = probe(*args, **kwargs)
    while result["status"] == "error" and retries > 0:
        retries -= 1
        result = probe(*args, **kwargs)
    return result


def addresses(target: str):
    """Every address behind a name, or [None] to let the normal check report the problem."""
    try:
        host, port = split(target)
        found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, ValueError, UnicodeError):
        return [None]
    return list(dict.fromkeys(entry[4][0] for entry in found)) or [None]


def reachable(address):
    """False when this machine has no route there at all, as with IPv6 on an IPv4-only runner."""
    if address is None or ":" not in address:
        return True
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe_socket:
            probe_socket.connect((address, 9))  # Sends nothing; only looks up a route.
    except OSError:
        return False
    return True


def read_list(path):
    with open(path, encoding="utf-8-sig") as handle:
        # A comment starts the line or follows a space; "pa#ss" in an address is not one.
        lines = [re.sub(r"(^|\s)#.*", "", line).strip() for line in handle]
    return [line for line in lines if line]


def _annotation(r):
    text = f"{r['target']}: {r['status']}, {r['detail']}"
    return "::error title=certwatch::" + text.replace("%", "%25").replace(
        "\r", "%0D").replace("\n", "%0A")


def safe_cell(value):
    """Excel runs a cell that starts with = + - or @ as a formula, so text is quoted."""
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r") and not re.fullmatch(r"-?\d+(\.\d+)?", text):
        return "'" + text
    return text


def calendar(results, stamp):
    """An iCalendar file with each expiry date and a reminder two weeks before."""
    def escape(text):
        return text.replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,").replace("\n", " ")

    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//certwatch//EN"]
    for r in results:
        found = re.match(r"expires (\d{4})-(\d{2})-(\d{2})", r["detail"])
        if not found:
            continue
        title = escape(f"Certificate expires: {r['target']}")
        uid = re.sub(r"[^A-Za-z0-9.-]", "-", r["target"])
        lines += ["BEGIN:VEVENT", f"UID:{uid}@certwatch.invalid", f"DTSTAMP:{stamp}",
                  f"DTSTART;VALUE=DATE:{''.join(found.groups())}", f"SUMMARY:{title}",
                  "BEGIN:VALARM", "TRIGGER:-P14D", "ACTION:DISPLAY", f"DESCRIPTION:{title}", "END:VALARM",
                  "END:VEVENT"]
    return "\r\n".join(lines + ["END:VCALENDAR"]) + "\r\n"


def metrics(results):
    """The results for Prometheus, such as through node_exporter's textfile collector."""
    def label(text):
        return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")

    lines = ["# TYPE certwatch_ok gauge"]
    lines += [f'certwatch_ok{{host="{label(r["target"])}"}} {int(r["status"] == "ok")}' for r in results]
    lines.append("# TYPE certwatch_days_left gauge")
    lines += [f'certwatch_days_left{{host="{label(r["target"])}"}} {r["days_left"]}'
              for r in results if r["days_left"] is not None]
    return "\n".join(lines)


def write_csv(header, rows):
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(header)
    writer.writerows([safe_cell(value) for value in row] for row in rows)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="certwatch", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("targets", nargs="*", help="host or host:port")
    parser.add_argument("--file", help="file with one host per line, # for comments")
    parser.add_argument("--days", type=int, default=21, help="warn below this many days")
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--retries", type=int, default=0,
                        help="try again this often when a host cannot be reached")
    parser.add_argument("--ca-file", help="also trust this CA, for internal services")
    parser.add_argument("--only-problems", action="store_true", help="list only hosts that are not ok")
    parser.add_argument("--all-addresses", action="store_true",
                        help="check every server behind a name, not only the first that answers")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true")
    output.add_argument("--csv", action="store_true", help="for spreadsheets")
    output.add_argument("--prometheus", action="store_true", help="metrics for monitoring")
    output.add_argument("--ics", action="store_true", help="expiry dates to put in a calendar")
    output.add_argument("--markdown", action="store_true", help="a table for reports")
    output.add_argument("--github", action="store_true", help="GitHub Actions annotations")
    args = parser.parse_args(argv)
    if not 0 < args.timeout <= 600:
        parser.error("--timeout must be between 0 and 600 seconds")
    try:
        targets = args.targets + (read_list(args.file) if args.file else [])
        context = ssl.create_default_context()
        if args.ca_file:
            context.load_verify_locations(args.ca_file)
    except (OSError, UnicodeError) as error:
        print(f"certwatch: {error}", file=sys.stderr)
        return 2
    if not targets:
        print("certwatch: no hosts given", file=sys.stderr)
        return 2
    targets = list(dict.fromkeys(targets))
    with ThreadPoolExecutor(max_workers=16) as pool:
        checks = [(t, None) for t in targets]
        if args.all_addresses:
            checks = []
            for target, found in zip(targets, pool.map(addresses, targets)):
                # An address family without a route is skipped, unless it is all there is.
                checks += [(target, a) for a in [a for a in found if reachable(a)] or found]
        results = list(pool.map(
            lambda c: probe_again(args.retries, c[0], args.days, args.timeout, context,
                                  **({"address": c[1]} if c[1] else {})), checks))
    results.sort(key=lambda r: (r["status"] == "ok",
                                float("-inf") if r["days_left"] is None else r["days_left"]))
    healthy = all(r["status"] == "ok" for r in results)
    if args.only_problems:
        results = [r for r in results if r["status"] != "ok"]
    if args.json:
        print(json.dumps(results, indent=2))
    elif args.ics:
        # The calendar format wants CR LF, which Windows must not double.
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(newline="")
        sys.stdout.write(calendar(results, time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())))
    elif args.prometheus:
        print(metrics(results))
    elif args.csv:
        write_csv(["host", "status", "days_left", "detail"],
                  [(r["target"], r["status"], r["days_left"], r["detail"]) for r in results])
    elif args.markdown and (results or not args.only_problems):
        print("| Host | Status | Days left | Detail |\n|---|---|---|---|")
        for r in results:
            cells = (r["target"], r["status"], r["days_left"], r["detail"])
            print("| " + " | ".join(
                "" if c is None else str(c).replace("|", "\\|") for c in cells) + " |")
    elif not args.markdown:
        for r in results:
            if args.github and r["status"] != "ok":
                print(_annotation(r))
            else:
                print(f"{r['status']:8}  {r['target']}  {r['detail']}")
    return 0 if healthy else 1


def run():
    """main(), but quiet when the reader of a pipe stops early, as `head` does."""
    # Redirected output on Windows cannot hold every letter that a name can.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        code = main()
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        # Send what is still buffered nowhere, so that exiting stays quiet too.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141


if __name__ == "__main__":
    sys.exit(run())
