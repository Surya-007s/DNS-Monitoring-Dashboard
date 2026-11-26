# Security Policy

CyArt Tech LLP builds security software, and we take the security of our own code seriously.

## Supported Versions

| Version | Supported |
|---|---|
| `main` (latest) | Yes |
| Older commits / forks | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Report privately using GitHub's **[Report a vulnerability](https://github.com/CyArt-Tech/DNS-Security-Monitoring-Dashboard/security/advisories/new)** form (Security tab -> Advisories).

Please include:

- A description of the issue and its potential impact
- Affected component, file, or endpoint
- Step-by-step reproduction instructions or a proof of concept
- Any suggested remediation

## Our Commitment

| Stage | Target |
|---|---|
| Acknowledgement of report | within 3 business days |
| Initial triage and severity assessment | within 7 business days |
| Fix or mitigation for Critical / High issues | within 30 days |
| Public disclosure | coordinated with the reporter after a fix is available |

We credit reporters in the release notes unless they prefer to remain anonymous.

## Safe Harbour

Good-faith research that follows this policy, avoids privacy violations and service disruption,
and is limited to your own installation of this project will not be pursued legally by CyArt Tech LLP.

## Responsible Use

This project is provided for **defensive security, education, and authorized testing only**.
Do not use it against systems, networks, data, or accounts you do not own or have explicit written permission to assess.

## Security Controls in 2.0

| Area | Control |
|---|---|
| Network | Offline by default. RDAP is opt-in and sends only the registrable domain (see `docs/PRIVACY.md`). |
| Input | Format detection, schema validation, bounded bad-row ratio, gzip support, Hypothesis fuzz tests. |
| Uploads | Parsed in memory, never written to disk, limited by `app.max_upload_mb` (default 50 MB). |
| API | Static bearer token or `X-API-Key`, compared with `hmac.compare_digest`; anonymous mode is explicit and local-demo only. |
| Response actions | RPZ export requires analyst approval and always removes allowlisted domains. |
| Secrets | No tokens are stored in the repository. `DNSMON_API_TOKEN` is read from the environment. |
| Dependencies | Runtime versions are pinned in `requirements.txt`; CI installs from the same file. |
| Logging | The API does not log request bodies; CLI output does not dump full logs by default. |
| Data at rest | Stores and caches are local files; operators are responsible for permissions and retention. |

## Dependency and Release Checks

Before a release:

```bash
pip install pip-audit
pip-audit -r requirements.txt
python -m pytest -q
python benchmark.py --rows 1000000 --materialise --gate 60
```

`pip-audit` is recommended but not wired into CI because vulnerability feeds
change independently of the code. Review any advisory against actual usage
before upgrading.

## Threat Model Notes

- DNS logs are **untrusted input**. Query names can contain attacker-chosen
  strings; the parser and dashboard treat them as data and HTML-escape them
  before rendering.
- A malicious log can cause resource exhaustion (very large file, huge
  cardinality). Use the upload limit, chunked ingestion, or the streaming
  window.
- The API is read-only by design. It does not expose verdict-write endpoints;
  triage writes go through the local CLI/dashboard.
- Do not expose the dashboard or API directly to the internet without a reverse
  proxy, TLS and authentication appropriate to your environment.

