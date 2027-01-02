# Using Certwatch

Needs Python 3.10 or newer and nothing else.

```sh
pip install git+https://github.com/Arax7X/certwatch
certwatch example.com api.example.com:8443
certwatch --file hosts.txt --days 30
```

The date shown is the first one to run out in the chain, and an issuer's certificate is named.

Exit code 1 means a certificate is expiring, invalid or could not be checked. `--ca-file`
trusts an internal CA, `--json` prints a report.

## On a schedule in GitHub Actions

```yaml
name: Certificates
on:
  schedule:
    - cron: "17 6 * * *"
permissions:
  contents: read
jobs:
  certwatch:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Arax7X/certwatch@v0.1.1
        with:
          file: hosts.txt
          days: 30
```

## Development

```sh
python -m unittest discover -s tests
```

## Mail servers and reports

Use `smtp://mail.example.com` (port 587 by default) to check a server that upgrades with STARTTLS. `--markdown` prints a table for a job summary or a ticket.

## Mail servers and retries

```sh
certwatch imap://mail.example.com smtp://mail.example.com --retries 2
```

`pop3://mail.example.com` does the same for POP3.

`ftp://files.example.com` does the same for an FTP server that offers TLS (`AUTH TLS`, port 21).

## Quiet runs

`--only-problems` prints nothing when every certificate is fine, which suits a daily job.

## Other TLS services

`smtps://`, `imaps://`, `pop3s://`, `ldaps://` and `ftps://` check the usual port of each. An unknown
scheme is reported as an error.

## Databases

`postgres://db.example.com` checks a PostgreSQL server, which switches to TLS after connecting.
A connection string can be pasted as it is; its password is never printed.

## Several servers behind one name

`--all-addresses` checks each IP address a name resolves to, so one server with an old
certificate is not hidden by the others. IPv6 addresses are skipped on a machine without IPv6.

## Spreadsheet export

`--csv > certificates.csv` gives an overview of every host that opens in Excel.
