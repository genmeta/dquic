#!/usr/bin/env python3
"""Run both Interop Runner directions and require every selected check to pass."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys


PEERS = ("quic-go", "ngtcp2", "msquic", "quinn", "aioquic")
TESTS = (
    "handshake", "transfer", "longrtt", "multiplexing", "blackhole",
    "amplificationlimit", "handshakeloss", "transferloss",
    "handshakecorruption", "transfercorruption", "ipv6", "rebind-port",
    "rebind-addr", "keyupdate", "http3",
)
MEASUREMENTS = ("goodput", "crosstraffic")


def selected_tests(client, server):
    # MsQuic's QNS entry point exits 127 for http3; its keyupdate is supported.
    if "msquic" in (client, server):
        return tuple(name for name in TESTS if name != "http3")
    return TESTS


def check_results(data, client, server, measurements=False, *, tests=None):
    """Validate a complete matrix; tests defaults to this build's required checks."""
    if data["clients"] != [client] or data["servers"] != [server]:
        raise ValueError("result does not describe the requested client/server pair")
    rows = []
    for category, expected in (
        ("results", selected_tests(client, server) if tests is None else tests),
        ("measurements", MEASUREMENTS if measurements else ()),
    ):
        groups = data[category]
        if len(groups) != 1:
            raise ValueError(f"expected exactly one {category} group")
        if sorted(entry["name"] for entry in groups[0]) != sorted(expected):
            raise ValueError(f"missing, duplicate or unexpected {category}")
        for entry in groups[0]:
            rows.append((entry["name"], entry["result"], entry.get("details", "")))
    return rows, all(status == "succeeded" for _, status, _ in rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runner", type=Path)
    parser.add_argument("peer", choices=PEERS)
    parser.add_argument("--output", type=Path, default=Path("target/interop"))
    parser.add_argument("--measurements", action="store_true")
    args = parser.parse_args()
    runner = args.runner.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)

    manifest = runner / "implementations_quic.json"
    implementations = json.loads(manifest.read_text())
    implementations["dquic"] = {
        "image": "dquic-interop:local",
        "url": "https://github.com/genmeta/dquic",
        "role": "both",
    }
    manifest.write_text(json.dumps(implementations, indent=2) + "\n")
    images = [implementations[args.peer]["image"], "martenseemann/quic-network-simulator"]
    if args.measurements:
        images.append("martenseemann/quic-interop-iperf-endpoint")
    for image in images:
        subprocess.run(["docker", "pull", image], check=True)
    with (output / "images.json").open("w") as file:
        subprocess.run(["docker", "image", "inspect", "dquic-interop:local", *images], stdout=file, check=True)

    tests = [*selected_tests("dquic", args.peer), *(MEASUREMENTS if args.measurements else ())]
    summary = [f"## dquic ↔ {args.peer}", "", "| Client | Server | Test | Result | Details |", "| --- | --- | --- | --- | --- |"]
    failed = False
    for client, server in (("dquic", args.peer), (args.peer, "dquic")):
        name = f"{server}_{client}"
        result = output / f"{name}.json"
        # Peer servers retain the simulator's Version Negotiation probe. dquic
        # signals readiness after its listeners and TLS identities are installed.
        services = {
            "sim": {"environment": {"WAITFORSERVER": "${INTEROP_WAIT_FOR_SERVER}"}},
            "server": {"environment": {"RUST_LOG": "debug"}},
            "client": {"environment": {"RUST_LOG": "debug"}},
        }
        if client == "msquic" and server == "dquic":
            wrapper = Path(__file__).with_name("wait_for_server.sh").resolve()
            # Runner copies /logs only after the case ends. Share a separate
            # readiness line so the client can observe it while the server runs.
            services["server"].update({
                "volumes": ["${SERVER_LOGS}:/server-state"],
                "healthcheck": {
                    "test": ["CMD-SHELL", "grep '^Serving HTTP/' /logs/interop.log > /server-state/ready.log"],
                    "interval": "100ms", "timeout": "1s", "retries": 300,
                },
            })
            services["client"].update({
                "entrypoint": ["/bin/sh", "/wait_for_server.sh", "/server-logs/ready.log", "/run_endpoint.sh"],
                "volumes": [f"{wrapper}:/wait_for_server.sh:ro", "${SERVER_LOGS}:/server-logs:ro"],
            })
        (runner / "docker-compose.override.yml").write_text(json.dumps({"services": services}, indent=2) + "\n")
        command = [
            sys.executable, "run.py", "-d", "-c", client, "-s", server,
            "-t", ",".join(tests), "-n", f"{client},{server}",
            "-l", str(output / name), "-j", str(result),
        ]
        print("Running:", " ".join(command), flush=True)
        log = output / f"{name}.log"
        print("Runner output:", log, flush=True)
        # Run the reverse direction even if this direction fails.
        environment = dict(os.environ, INTEROP_WAIT_FOR_SERVER="" if server == "dquic" else "server:443")
        with log.open("w") as file:
            completed = subprocess.run(command, cwd=runner, env=environment, stdout=file, stderr=subprocess.STDOUT)
        failed |= completed.returncode != 0
        try:
            rows, passed = check_results(json.loads(result.read_text()), client, server, args.measurements)
            failed |= not passed
            for test, status, details in rows:
                summary.append(f"| {client} | {server} | {test} | {status} | {details} |")
        except (OSError, ValueError, KeyError, TypeError) as error:
            summary.append(f"| {client} | {server} | result validation | failed | {error} |")
            failed = True

    report = "\n".join(summary) + "\n"
    (output / "summary.md").write_text(report)
    print(report)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a") as file:
            file.write(report)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
