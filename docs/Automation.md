# Automation

Sentinel is designed to run on a schedule, not continuously. Three supported approaches:

## systemd timer (recommended for a homelab/single-host deployment)

`/etc/systemd/system/sentinel.service`:

```ini
[Unit]
Description=Sentinel ASM scan

[Service]
Type=oneshot
WorkingDirectory=/opt/sentinel-asm
EnvironmentFile=/opt/sentinel-asm/.env
ExecStart=/opt/sentinel-asm/.venv/bin/sentinel scan
```

`/etc/systemd/system/sentinel.timer`:

```ini
[Unit]
Description=Run Sentinel ASM scan daily

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
sudo systemctl enable --now sentinel.timer
```

Since v0.4.2 a scan in which every lookup failed exits 3, so the unit shows as failed and `systemctl --failed`, `OnFailure=` or node_exporter's systemd collector can alert on it. A partial scan exits 0; read its UNKNOWN count in the journal. All exit codes are listed in [Installation](Installation.md#exit-codes).

## cron

```
0 6 * * * cd /opt/sentinel-asm && .venv/bin/sentinel scan >> sentinel.log 2>&1
```

## GitHub Actions

Useful if you want scan history tracked in a repo rather than (or in addition to) a local `reports/` directory. Store `SHODAN_API_KEY` and friends as repository secrets, then:

```yaml
name: Sentinel Scan
permissions:
  contents: read
on:
  schedule:
    - cron: "0 6 * * *"
  workflow_dispatch: {}

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
      - run: pip install .
      - run: sentinel scan
        env:
          SHODAN_API_KEY: ${{ secrets.SHODAN_API_KEY }}
      # Keep reports out of public artifact storage. In a private repository,
      # upload them with a short retention-days, or copy them to private storage.
```

Note: this is separate from the CI workflow in [`.github/workflows/`](../.github/workflows/), which runs tests/lint on every push — this one runs the actual scan.
