# Using Certwatch

Needs Python 3.10 or newer and nothing else.

```sh
pip install git+https://github.com/Arax7X/certwatch
certwatch example.com api.example.com:8443
certwatch --file hosts.txt --days 30
```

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
      - uses: Arax7X/certwatch@v0.1.0
        with:
          file: hosts.txt
          days: 30
```

## Development

```sh
python -m unittest discover -s tests
```
