# CertStream Phishing Infrastructure Hunter

A configurable research tool for triaging Certificate Transparency (CT) domain data and identifying potentially suspicious web infrastructure.

The project uses a staged workflow:

1. **Extract** — normalize, deduplicate and filter domains from `.txt` or `.txt.gz` dumps.
2. **Resolve** — perform DNS A-record checks to prioritize domains that currently resolve.
3. **Probe** — inspect candidate websites for configurable page titles, content markers, redirects and suspicious paths.
4. **Certificate search** — optionally query the public `crt.sh` interface for configurable search terms.

It can also group observed domains by resolved IP address to support infrastructure pivots.

## Intended use

Use this tool for authorized defensive research, threat hunting, and analysis of domain datasets you are permitted to examine. HTTP probing makes requests to candidate domains. Start with small datasets and conservative concurrency.

This tool does not establish that a domain is malicious. Findings are leads for analyst review, not definitive verdicts.

## Features

- Reads plain-text and gzip-compressed domain dumps.
- Supports configurable TLD and keyword filtering.
- Normalizes hostnames and deduplicates registrable-domain approximations.
- Performs DNS resolution before HTTP inspection.
- Checks a configurable set of URL paths.
- Extracts HTML titles and records HTTP status, final URL, response size and resolved IP.
- Scores matches against analyst-defined generic fingerprints.
- Saves CSV results and plain-text hit lists.
- Supports resuming DNS and HTTP stages using output checkpoints.
- Includes optional certificate-transparency keyword searches.

## Project layout

```text
certstream-phishing-hunter/
├── README.md
├── requirements.txt
├── LICENSE
├── .gitignore
├── config/
│   └── fingerprints.json
├── data/
│   └── sample_domains.txt
├── reports/
│   └── .gitkeep
└── src/
    └── certstream_hunter.py
```

## Requirements

- Python 3.10+
- Internet access for DNS, HTTP and optional `crt.sh` lookups
- Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Quick start

Put one domain per line in `data/domains.txt`, then run:

```bash
python src/certstream_hunter.py extract --input data/domains.txt --scope all
python src/certstream_hunter.py resolve
python src/certstream_hunter.py probe
```

For a compressed dump:

```bash
python src/certstream_hunter.py extract --input certstream-dump.txt.gz --scope tld
```

Available extraction scopes:

- `tld` — keep domains whose suffix appears in `config/fingerprints.json`.
- `keyword` — keep domains matching configured research keywords.
- `both` — either condition.
- `all` — all unique domains.

You can select a run directory with `--tag` for `resolve` and `probe`.

## Certificate Transparency search

Search recent certificate entries for configured terms:

```bash
python src/certstream_hunter.py certscan --days 7
```

Terms are read from `config/fingerprints.json`. Use generic, authorized research terms or your own approved investigation keywords. Avoid putting client names or sensitive identifiers in a public repository.

## Output

Each run is written to `runs/<input-name>/`:

| File | Description |
|---|---|
| `candidates.txt` | Unique domains selected from the input dump |
| `resolved.csv` | DNS checkpoint (`domain,alive`) |
| `live.txt` | Domains with a successful A-record lookup |
| `probe_results.csv` | Per-domain HTTP inspection and fingerprint results |
| `hits.txt` | Domains matching one or more configured indicators |
| `ip_clusters.csv` | Domains grouped by observed IP address |

## Fingerprint configuration

Edit `config/fingerprints.json` to tune:

- TLD allowlist
- domain keywords
- suspicious URL paths
- HTML title markers
- body-content markers
- optional certificate search terms

Keep indicators generic and document their source and confidence. Broad terms can create false positives.

## Operational safeguards

- HTTP concurrency is deliberately conservative and configurable.
- TLS certificate verification is enabled.
- No subnet-wide IP scanning is performed.
- The tool only probes domains present in the selected candidate list.
- Response bodies are capped to limit bandwidth and memory use.
- DNS and HTTP stages maintain checkpoints to reduce repeated work.

Do not use this tool to overwhelm services, bypass access controls, or scan infrastructure without authorization.

## Limitations

- A DNS A record does not prove a website is active or malicious.
- A shared hosting IP may contain many unrelated websites.
- Title and content markers can be copied, changed or removed.
- Registrable-domain parsing uses a small configurable suffix list, not a complete Public Suffix List implementation.
- `crt.sh` availability and response formats may change.
- HTTP responses vary by geography, user agent and time.

## Example workflow

1. Obtain a CT/CertStream domain dump from a source you are authorized to use.
2. Extract a manageable candidate set.
3. Resolve candidates.
4. Probe live candidates with low concurrency.
5. Review matched indicators manually.
6. Pivot on shared IPs and certificate metadata using your approved threat-intelligence platforms.
7. Record evidence, timestamps and confidence in your investigation notes.

## Disclaimer

This repository is provided for educational and defensive cybersecurity research. You are responsible for ensuring that your use complies with applicable laws, platform terms and authorization requirements.
