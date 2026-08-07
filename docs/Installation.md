# Installation

## Requirements

- Python 3.11+
- A [Shodan API key](https://account.shodan.io/) (the paid "Freelancer" tier or above is recommended for reasonable query limits)
- (Optional) A running NetBox instance, if you want inventory reconciliation
- (Optional) Docker, if you'd rather run it containerized than install locally

## Local install

```bash
git clone https://github.com/ced4568/sentinel-asm.git
cd sentinel-asm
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

Edit `config/config.yaml` to list the targets you want monitored. See [Configuration](Configuration.md) for the full reference.

## Docker install

```bash
docker build -t sentinel-asm -f docker/Dockerfile .
docker run --rm \
  --env-file .env \
  -v "$(pwd)/config/config.yaml:/app/config/config.yaml:ro" \
  -v "$(pwd)/reports:/app/reports" \
  sentinel-asm scan
```

## Verify

```bash
sentinel scan --target example.com --dry-run
```

This runs a single scan against one target without writing a report, so you can confirm your API key and config are valid before scheduling anything. See [Automation](Automation.md) for scheduling a recurring scan.
