#!/usr/bin/env python3
"""
ioc_enrich.py - Bulk IOC enrichment using the VirusTotal API v3.

Reads a text file with one indicator per line (IPv4/IPv6 address, domain,
or file hash: MD5 / SHA-1 / SHA-256), looks each one up on VirusTotal, and
writes the results to a CSV file that an analyst can attach to a ticket.

Why: manually pasting IOCs into the VirusTotal website one by one is slow
and error-prone during triage. This script does the same lookups in bulk.

Usage:
    export VT_API_KEY="your_free_api_key"      # Linux / macOS
    set VT_API_KEY=your_free_api_key           # Windows (cmd)
    python ioc_enrich.py iocs.txt -o results.csv

Notes:
    * The free VirusTotal key allows about 4 requests per minute, so the
      script waits between requests (default 16 seconds, see --delay).
    * Only look up indicators you are allowed to share with a third party.
      Do not submit sensitive internal data to public services.
    * A VirusTotal verdict is one input to triage, not a final decision.
      Always review the evidence before deciding true or false positive.
"""

import argparse
import csv
import ipaddress
import os
import re
import sys
import time

import requests

VT_BASE = "https://www.virustotal.com/api/v3"
HASH_PATTERN = re.compile(r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")
DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?!-)(?:[A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,63}$"
)

CSV_FIELDS = [
    "indicator",
    "type",
    "status",
    "malicious",
    "suspicious",
    "harmless",
    "undetected",
    "reputation",
    "country",
    "owner_or_name",
    "link",
]


def classify(indicator: str):
    """Return (type, api_path, gui_path) for an indicator, or None if unknown."""
    try:
        ipaddress.ip_address(indicator)
        return "ip", f"/ip_addresses/{indicator}", f"ip-address/{indicator}"
    except ValueError:
        pass
    if HASH_PATTERN.match(indicator):
        return "hash", f"/files/{indicator}", f"file/{indicator}"
    if DOMAIN_PATTERN.match(indicator):
        return "domain", f"/domains/{indicator}", f"domain/{indicator}"
    return None


def defang(text: str) -> str:
    """Convert common defanged forms (1.2.3[.]4, hxxp) back to normal."""
    return text.replace("[.]", ".").replace("(.)", ".").replace("hxxp", "http")


def lookup(session: requests.Session, api_path: str, retries: int = 3):
    """Call the VirusTotal API. Returns (status_text, json_or_None)."""
    url = VT_BASE + api_path
    for attempt in range(1, retries + 1):
        try:
            resp = session.get(url, timeout=30)
        except requests.RequestException as exc:
            if attempt == retries:
                return f"network error: {exc}", None
            time.sleep(5)
            continue

        if resp.status_code == 200:
            return "ok", resp.json()
        if resp.status_code == 404:
            return "not found on VirusTotal", None
        if resp.status_code == 401:
            return "invalid API key", None
        if resp.status_code == 429:
            # Rate limited: wait a full minute and try again.
            if attempt == retries:
                return "rate limited", None
            time.sleep(60)
            continue
        return f"http {resp.status_code}", None
    return "failed", None


def build_row(indicator: str, kind: str, gui_path: str, status: str, data):
    row = {field: "" for field in CSV_FIELDS}
    row.update(
        indicator=indicator,
        type=kind,
        status=status,
        link=f"https://www.virustotal.com/gui/{gui_path}",
    )
    if data:
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        row["malicious"] = stats.get("malicious", 0)
        row["suspicious"] = stats.get("suspicious", 0)
        row["harmless"] = stats.get("harmless", 0)
        row["undetected"] = stats.get("undetected", 0)
        row["reputation"] = attrs.get("reputation", "")
        row["country"] = attrs.get("country", "")
        row["owner_or_name"] = attrs.get("as_owner") or attrs.get(
            "meaningful_name", ""
        )
    return row


def read_indicators(path: str):
    seen = set()
    indicators = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            value = defang(line.strip())
            if not value or value.startswith("#"):
                continue
            if value not in seen:
                seen.add(value)
                indicators.append(value)
    return indicators


def main():
    parser = argparse.ArgumentParser(description="Enrich IOCs using VirusTotal.")
    parser.add_argument("input", help="text file with one indicator per line")
    parser.add_argument("-o", "--output", default="results.csv", help="CSV output file")
    parser.add_argument(
        "--delay",
        type=float,
        default=16.0,
        help="seconds to wait between requests (free key: keep at 16 or higher)",
    )
    args = parser.parse_args()

    api_key = os.environ.get("VT_API_KEY")
    if not api_key:
        sys.exit("Error: set the VT_API_KEY environment variable first.")

    indicators = read_indicators(args.input)
    if not indicators:
        sys.exit("Error: no indicators found in the input file.")

    session = requests.Session()
    session.headers.update({"x-apikey": api_key, "accept": "application/json"})

    rows = []
    for index, indicator in enumerate(indicators, start=1):
        info = classify(indicator)
        if info is None:
            print(f"[{index}/{len(indicators)}] {indicator}: skipped (unrecognised format)")
            rows.append(build_row(indicator, "unknown", "", "unrecognised format", None))
            continue

        kind, api_path, gui_path = info
        status, data = lookup(session, api_path)
        row = build_row(indicator, kind, gui_path, status, data)
        rows.append(row)
        print(
            f"[{index}/{len(indicators)}] {indicator} ({kind}): {status}"
            + (f" - malicious: {row['malicious']}" if data else "")
        )

        if index < len(indicators):
            time.sleep(args.delay)

    with open(args.output, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    flagged = sum(1 for r in rows if str(r["malicious"]).isdigit() and int(r["malicious"]) > 0)
    print(f"\nDone. {len(rows)} indicators processed, {flagged} flagged malicious by at least one engine.")
    print(f"Results saved to {args.output}")


if __name__ == "__main__":
    main()
