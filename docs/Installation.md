# Installation

## Requirements

- Python 3.11+
- A [Shodan API key](https://account.shodan.io/) (check that your plan's API terms and query limits fit your use)
- (Optional) Docker, if you'd rather run it containerized than install locally

## Local install

```bash
git clone https://github.com/ced4568/Sentinel-asm.git
cd Sentinel-asm
python -m venv .venv && source .venv/bin/activate
pip install -e .
```

## Configuration

```bash
cp config/config.example.yaml config/config.yaml
cp .env.example .env
```

Edit `.env` with your Shodan API key at minimum:

```
SHODAN_API_KEY=your-key-here
```

Edit `config/config.yaml` to list the IP addresses you are authorized to monitor (single IPv4/IPv6 addresses; hostnames and CIDR ranges are not supported yet). See [Configuration](Configuration.md) for the full reference.

## Docker install

```bash
docker build -t sentinel-asm -f docker/Dockerfile .
docker run --rm \
  --env-file .env \
  -v "$(pwd)/config/config.yaml:/app/config/config.yaml:ro" \
  -v "$(pwd)/reports:/app/reports" \
  sentinel-asm scan
```

The image runs as an unprivileged user (uid 10001). Make sure the host `reports/` directory is writable by that uid, for example `mkdir -p reports && sudo chown 10001 reports`. Try it without a key: `docker run --rm sentinel-asm scan --demo --dry-run`.

### Read-only root filesystem

The image runs with `--read-only` as long as the paths Sentinel writes are mounted:

```bash
docker run --rm --read-only --tmpfs /tmp \
  --env-file .env \
  -v "$(pwd)/config/config.yaml:/app/config/config.yaml:ro" \
  -v "$(pwd)/reports:/app/reports" \
  -v sentinel-data:/data -e SENTINEL_DB=/data/sentinel.db \
  sentinel-asm scan
```

- Reports go to `reports.output_dir` (`/app/reports`). If it isn't writable, the scan stops with a clear error. History already saved to the database is kept.
- The shipped `config/logging.yaml` also writes `sentinel.log` in the working directory. On a read-only filesystem Sentinel prints a warning and logs to the console instead. Mount a writable file at `/app/sentinel.log`, or your own logging config, to keep a log file.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | The scan ran. Some assets may still be UNKNOWN; check the summary. |
| 1 | Error before or after the scan: config, API key, scope, database or report write. |
| 2 | Command-line usage error. |
| 3 | The scan ran but every lookup failed (no network, provider outage, bad key). It is saved as `failed` and its report is written. |

Schedulers should alert on any non-zero exit.

## Verify

```bash
sentinel scan --target 203.0.113.10 --dry-run   # use an IP you own
```

This runs a single scan against one target without writing a report, so you can confirm your API key and config are valid before scheduling anything. See [Automation](Automation.md) for scheduling a recurring scan.
