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

## cron

```
0 6 * * * cd /opt/sentinel-asm && .venv/bin/sentinel scan >> sentinel.log 2>&1
```

## GitHub Actions

Useful if you want scan history tracked in a repo rather than (or in addition to) a local `reports/` directory. Store `SHODAN_API_KEY` and friends as repository secrets, then:

```yaml
name: Sentinel Scan
on:
  schedule:
    - cron: "0 6 * * *"
  workflow_dispatch: {}

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - run: pip install -e .
      - run: sentinel scan
        env:
          SHODAN_API_KEY: ${{ secrets.SHODAN_API_KEY }}
          DISCORD_WEBHOOK: ${{ secrets.DISCORD_WEBHOOK }}
      - uses: actions/upload-artifact@v4
        with:
          name: sentinel-reports
          path: reports/
```

Note: this is separate from the CI workflow in [`.github/workflows/`](../.github/workflows/), which runs tests/lint on every push — this one runs the actual scan.
