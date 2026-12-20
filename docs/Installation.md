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

## Verify

```bash
sentinel scan --target 203.0.113.10 --dry-run   # use an IP you own
```

This runs a single scan against one target without writing a report, so you can confirm your API key and config are valid before scheduling anything. See [Automation](Automation.md) for scheduling a recurring scan.
