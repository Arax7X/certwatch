# Certwatch

Check a list of hosts and warn before their TLS certificates expire, from the command line or on a schedule in GitHub Actions.

**Why I built it:** An expired certificate takes a site down, and it is completely predictable.

`--ics > renewals.ics` puts every expiry date in your calendar, with a reminder two weeks before.

`--prometheus` prints `certwatch_ok` and `certwatch_days_left` for your monitoring.
