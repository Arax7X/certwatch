# Changelog

## Unreleased

- `--prometheus` prints metrics for monitoring.
- `--ics` writes the expiry dates as calendar events.
- `ftp://host` checks an FTP server that switches to TLS with `AUTH TLS` (port 21).
- `pop3://host` checks a mail server that switches to TLS with STLS (port 110).
- A port without TLS, and a mail server that hangs up, are described in plain words.
- Redirected output on Windows no longer crashes on names with letters outside its codepage.
- Cutting the output short, as with `| head`, no longer ends in an error.
- An intermediate or root certificate that expires before the server's own is warned about.
- A host written with a final dot, as in `example.com.`, is no longer reported as a certificate name mismatch.
- `--all-addresses` checks every server behind a name and lists each one with its IP address.
- `postgres://host` checks the certificate of a PostgreSQL server (port 5432 by default).
- A password with `#` in a hosts file is no longer cut in half and partly printed. A comment now needs a space before the `#`, unless it starts the line.
- `--csv` exports the results for spreadsheets.
- A pasted password with `/`, `?` or `#` in it is no longer printed.
- URLs with a query or a user name are understood, and a password in a URL is never printed.
- `--only-problems --markdown` prints nothing instead of an empty table when all is well.
- `smtps://`, `imaps://`, `ldaps://` and similar addresses work; before, `smtps://host` looked up a host called `smtps`.
- `--only-problems` lists only hosts that need attention.
- `--markdown` prints a table.
- A host listed twice is checked once.
- Problems are listed before healthy hosts.
- `smtp://host:port` checks mail servers through STARTTLS.

## 0.1.1

- `http://` addresses are accepted and bad timeouts are refused

## 0.1.0

- First version
