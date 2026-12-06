# IOC Enrichment Tool (VirusTotal)

A small Python command-line tool that enriches indicators of compromise (IOCs) in bulk using the VirusTotal API v3. Built to speed up SOC alert triage: instead of pasting IPs, domains and file hashes into a website one at a time, run them all at once and get a CSV you can attach to a ticket.

## What it does

- Reads a text file with one indicator per line (IPv4/IPv6, domain, MD5/SHA-1/SHA-256 hash).
- Accepts defanged indicators such as `8[.]8[.]8[.]8`.
- Looks each one up on VirusTotal and records detection counts, reputation, country, owner or file name, and a link to the report.
- Handles unknown formats, "not found" results, invalid keys and rate limits without crashing.
- Writes everything to a CSV file.

## Setup

1. Install Python 3.8 or newer.
2. Install the one dependency: `pip install requests`
3. Create a free VirusTotal account and copy your API key.
4. Set the key as an environment variable (never put it in the code):
   - Linux / macOS: `export VT_API_KEY="your_key"`
   - Windows (cmd): `set VT_API_KEY=your_key`

## Usage

```
python ioc_enrich.py iocs.txt -o results.csv
```

The free key allows about 4 lookups per minute, so the script waits 16 seconds between requests by default. Change this with `--delay`.

## Output columns

`indicator, type, status, malicious, suspicious, harmless, undetected, reputation, country, owner_or_name, link`

## Limits and good practice

- A VirusTotal result is one input for triage, not a final verdict. Always review the evidence yourself.
- Do not submit sensitive or internal-only data to a public service.
- The free API key has daily and per-minute limits.

## Possible improvements

- Add AbuseIPDB or URLhaus as extra sources.
- Support URL indicators.
- Cache results so repeated indicators are not looked up twice.
