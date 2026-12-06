#!/usr/bin/env python3
"""Render JSON-only Interop Runner artifacts as a PR comment."""

import argparse
from collections import Counter
import html
import json
import os
from pathlib import Path

from ci import PEERS, check_results, selected_tests


SYMBOLS = {"succeeded": "✅", "failed": "❌", "unsupported": "➖", "missing": "❓"}


def text(value):
    value = " ".join(str(value).split())[:240]
    value = html.escape(value, quote=False)
    for character in "\\`*_[]()|@":
        value = value.replace(character, f"&#{ord(character)};")
    return value[:400]


def render_report(artifacts, run, jobs):
    counts = Counter()
    table = ["| Peer | Direction | Passed | Failed | Unsupported | Missing |",
             "| --- | --- | ---: | ---: | ---: | ---: |"]
    sections = []
    matrices = []
    tests = {}
    for peer in PEERS:
        job = next((job for job in jobs if job["name"] == f"interop ({peer})"), None)
        label = f"[{peer}: {text(job['conclusion'])}]({job['html_url']})" if job else peer
        directions = []
        notes = []
        for client, server in (("dquic", peer), (peer, "dquic")):
            path = artifacts / f"interop-results-{peer}" / f"{server}_{client}.json"
            expected = selected_tests(client, server)
            try:
                if path.stat().st_size > 1024 * 1024:
                    raise ValueError("result JSON exceeds 1 MiB")
                data = json.loads(path.read_text())
                plan = data["tests"]
                if not isinstance(plan, dict) or not plan:
                    raise ValueError("missing or invalid test plan")
                declared = tuple(entry["name"] for entry in plan.values())
                if any(not isinstance(name, str) or not name for name in declared) or len(set(declared)) != len(declared):
                    raise ValueError("invalid or duplicate scenario names")
                expected = declared
                rows, _ = check_results(data, client, server, tests=expected)
            except (OSError, ValueError, KeyError, TypeError) as error:
                rows = [(name, "missing", "") for name in expected]
                notes.append(f"{client} → {server}: Missing or invalid results ({text(error)}).")
            results = {}
            for name, status, details in rows:
                status = status if isinstance(status, str) and status in SYMBOLS else "missing"
                results[name] = (status, text(details))
            direction_counts = Counter(status for status, _ in results.values())
            counts.update(direction_counts)
            tests.update(dict.fromkeys(results))
            table.append(f"| {label} | {client} → {server} | " + " | ".join(
                str(direction_counts[status]) for status in SYMBOLS) + " |")
            directions.append(results)
        matrices.append((peer, directions, notes))

    for peer, directions, notes in matrices:
        sections.extend(["<details>", f"<summary>{peer}: individual checks</summary>", "",
                         "| Test | dquic client | dquic server | Details |",
                         "| --- | --- | --- | --- |"])
        for name in tests:
            entries = [direction.get(name, (None, "")) for direction in directions]
            details = "; ".join(f"{role}: {detail}" for role, (_, detail) in
                                zip(("client", "server"), entries) if detail)
            sections.append(f"| {text(name)} | {SYMBOLS.get(entries[0][0], '—')} | {SYMBOLS.get(entries[1][0], '—')} | {details} |")
        sections.extend(["", *notes, "", "</details>", ""])

    url = run["html_url"]
    conclusion = f" · CI: **{text(run['conclusion'])}**" if run.get("conclusion") else ""
    header = ["## QUIC interop", "",
              f"Commit: `{run['head_sha']}` · [Run {run['id']}, attempt {run['run_attempt']}]({url})"
              f"{conclusion}", "",
              f"**{counts['succeeded']} passed · {counts['failed']} failed · "
              f"{counts['unsupported']} unsupported · {counts['missing']} missing**", ""]
    checks = [f"[{text(job['name'])}: {text(job['conclusion'])}]({job['html_url']})"
              for job in jobs if job["name"] in ("regression", "image")]
    if checks:
        header.extend([" · ".join(checks), ""])
    scope = f"Scope: QUIC v1 and the {len(tests)} selected scenarios in both directions ({sum(counts.values())} checks)."
    features = []
    if "keyupdate" in tests:
        features.append("explicit key updates")
    if "http3" in tests:
        features.append("HTTP/3 via h3x")
    if features:
        scope += " Includes " + " and ".join(features) + "."
    return "\n".join([
        *header, *table, "", "✅ passed · ❌ failed · ➖ unsupported · ❓ missing/unrun · — not selected for this peer", "",
        *sections,
        scope + " The endpoint supports "
        "16 supplied certificates by default, including the Runner's nine-certificate chain. "
        "Certificate chains, names and signatures remain verified; ocsp-must-staple is disabled to permit missing OCSP.", "",
        "Outside this matrix: Retry, resumption, 0-RTT, QUIC v2, "
        "preferred-address migration and ECN. Performance measurements are not included in these counts.", "",
        f"[Full logs, packet captures and TLS key logs]({url}#artifacts) (retained for seven days).", "",
    ])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path)
    parser.add_argument("--run", type=Path, help="Actions run JSON; defaults to the workflow_run event")
    parser.add_argument("--jobs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run = (json.loads(args.run.read_text()) if args.run else
           json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())["workflow_run"])
    report = render_report(args.artifacts, run, json.loads(args.jobs.read_text()))
    args.output.write_text(report)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        Path(path).write_text(report)


if __name__ == "__main__":
    main()
