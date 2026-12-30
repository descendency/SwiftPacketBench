"""Collect reproducible evidence for the offline SwiftPacket and Scapy checks."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys

from PacketLab import inventory

ROOT = Path(__file__).resolve().parents[1]


def verify(binary, engine, local, full, scale=False):
    catalog = inventory()
    report = {
        "platform": platform.platform(),
        "scapyVersion": catalog["scapy"],
        "installedModules": {key: len(catalog[key]) for key in ("layers", "contrib")},
        "binarySHA256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "loopback": local,
        "fullMatrix": full,
        "scale": scale,
        "checks": {},
    }

    def check(name, *args):
        # Reserve the position so parallel checks keep a stable report order.
        report["checks"][name] = None
        waiting.append(pool.submit(run, name, args))

    def finish():
        for item in waiting:
            item.result()
        waiting.clear()

    def run(name, args):
        print(f"Checking {name}", file=sys.stderr, flush=True)
        process = subprocess.run(args, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 text=True)
        if process.returncode:
            print(process.stdout, file=sys.stderr)
            raise RuntimeError(f"{name} failed with status {process.returncode}")
        report["checks"][name] = process.stdout.strip().splitlines()

    # These checks use separate temporary captures and do not measure throughput.
    pool, waiting = ThreadPoolExecutor(3), []
    python = [sys.executable, "-B"]
    check("registry", *python, "Tools/ProtocolInventory.py", "--check")
    check("layers", *python, "Tools/CheckLayers.py", binary)
    check("layouts", *python, "Tools/ScapyCatalog.py", "--verify", binary)
    check("specifications", *python, "Tools/CheckSpecifications.py", binary)
    check("flows", *python, "Tools/CheckFlows.py", binary)
    checker = engine.with_name("flow-check") if engine else None
    if checker and checker.exists():
        check("flowCoverage", checker, "--profile", "Examples/flows-coverage.json", "--count", "4000")
        check("flowOffice", checker, "--profile", "Examples/flows-office.json", "--count", "10000",
              "--script", "Examples/flows-script.json")
    check("workbench", *python, "Tools/CheckLab.py", binary, *(["--loopback"] if local else []),
          *(["--scale"] if scale else []), *(["--flow", engine] if local and engine else []))
    check("enterprise", *python, "Tools/CheckInterop.py", binary)
    finish()
    if local:
        rows = [json.loads(line) for line in report["checks"]["workbench"] if line.startswith("{")]
        if len(rows) != 1 or (engine and "flows" not in rows[0]):
            raise ValueError("Missing shared capture evidence")
        report["serviceCapture"] = rows[0]
    if engine:
        report["flowBinarySHA256"] = hashlib.sha256(engine.read_bytes()).hexdigest()
        # This check reports throughput, so nothing else may run beside it.
        check("scapyFlow", *python, "Tools/CheckScapyFlow.py", binary, engine,
              *(["--scale"] if scale else []))
        finish()
        check("swiftFlow", *python, "Tools/CheckFlow.py", "verify", binary, engine)
    check("matrix", "swift", "Tools/VerifyMatrix.swift", binary, "--all-readers", "--archive",
          *(["--full"] if full else []))
    finish()
    pool.shutdown()
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--flow", type=Path)
    parser.add_argument("--loopback", action="store_true")
    parser.add_argument("--full", action="store_true")
    parser.add_argument("--scale", action="store_true", help="Use 16,000 loopback sessions")
    args = parser.parse_args()
    if args.scale and not args.loopback:
        parser.error("--scale requires --loopback")
    print(json.dumps(verify(args.binary.resolve(), args.flow.resolve() if args.flow else None,
                            args.loopback, args.full, args.scale), indent=2))
