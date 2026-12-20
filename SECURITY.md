# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report privately through GitHub's [private vulnerability reporting](https://github.com/ced4568/Sentinel-asm/security/advisories/new) for this repository. If that is unavailable, contact the maintainer through the GitHub profile and ask for a private channel. Do not include exploit details in the first message.

Please include the affected version or commit, the impact, and reproduction steps using synthetic data (RFC 5737/3849 addresses, `example.*` domains). Never include real third-party targets or credentials.

What to expect (best effort; this is a volunteer-maintained project):

- acknowledgement within 7 days;
- an initial assessment within 14 days;
- a fix or mitigation plan agreed with you before any public disclosure;
- credit in the changelog if you want it.

## Supported versions

Until v1.0.0, only the latest tagged release and `main` receive security fixes. The support and migration policy will be defined for v1.0.0.

## Scope

In scope: this repository's code, the Docker image definition, and the CI configuration.

Out of scope: Shodan's data accuracy, vulnerabilities in third-party services, and findings that require an already-compromised host or root access.

## Design guarantees we treat as security bugs if broken

- Sentinel never actively scans, probes or exploits targets. It only reads Shodan's index.
- Demo mode never contacts the network or loads the Shodan SDK, and never mixes synthetic data with live data.
- `/healthz` returns only status and version.
- API keys and webhook URLs never appear in logs, reports, exceptions or the web UI.
- Live data is never served on a non-loopback interface without authentication.
