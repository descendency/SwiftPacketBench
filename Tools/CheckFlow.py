"""Exercise both engines and reject intentionally incorrect flow manifests."""
import argparse
import json
import statistics
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def compare(before, after, limit):
    for key in ("captureSHA256", "flows", "packets", "build", "transactions"):
        require(before[key] == after[key], f"Incompatible {key}")
    require([s["workers"] for s in before["series"]] == [s["workers"] for s in after["series"]]
            and before["series"], "Incompatible engines")
    failed = False
    for old, new in zip(before["series"], after["series"]):
        a, b = old["nanoseconds"], new["nanoseconds"]
        require(len(a) == len(b) and a and all(type(x) is int and x > 0 for x in a+b),
                "Invalid or incompatible timings")
        change = (statistics.median(b) / statistics.median(a) - 1) * 100
        print(f"workers={old['workers']} median elapsed change {change:+.2f}%")
        failed |= limit is not None and change > limit
    return failed


def verify(bench, engine):
    with tempfile.TemporaryDirectory() as temp:
        for name in ("office", "sensors", "directory", "services", "workday"):
            capture = Path(temp) / (name + ".pcap")
            truth = capture.with_suffix(".json")
            result = json.loads(subprocess.check_output([
                bench, "--enterprise", "--profile", ROOT / "Examples" / (name + ".json"),
                "--seed", "42", "120", "--truth", truth, capture, "--json"]))
            report = json.loads(subprocess.check_output([engine, capture, truth, "2", "0,2,4"]))
            for field in ("captureSHA256", "packets", "flows"):
                require(result[field] == report[field], f"{name} mismatch in {field}")
            require(report["transactions"]["http.ok"] * 2 == result["httpMessages"], "HTTP count")
            require([s["workers"] for s in report["series"]] == [0, 2, 4], "Engine matrix")
            print(name, report["transactions"])
        for field, reason in (("clientBytes", "Flow mismatch"), ("closeMicrosecond", "Flow mismatch"),
                              ("transactions", "Transaction mismatch"), ("captureSHA256", "digest mismatch")):
            manifest = json.loads(truth.read_text())
            row = next(f for f in manifest["flows"] if f["service"] == "http")
            if field == "captureSHA256":
                manifest[field] = "0" * 64
            else:
                row[field] += 10
            bad = Path(temp) / "bad.json"
            bad.write_text(json.dumps(manifest))
            check = subprocess.run([engine, capture, bad, "1", "0"], capture_output=True, text=True)
            require(check.returncode == 1 and reason in check.stderr, f"Wrong failure for {field}")
        print("Verified rejection of four corrupted manifests")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="mode", required=True)
    check = commands.add_parser("verify")
    check.add_argument("bench", type=Path)
    check.add_argument("engine", type=Path)
    diff = commands.add_parser("compare")
    diff.add_argument("before", type=Path)
    diff.add_argument("after", type=Path)
    diff.add_argument("--max-slowdown", type=float)
    args = parser.parse_args()
    if args.mode == "verify":
        verify(args.bench.resolve(), args.engine.resolve())
    else:
        if args.max_slowdown is not None and not 0 <= args.max_slowdown < float("inf"):
            parser.error("Expected a nonnegative finite percent")
        if compare(json.loads(args.before.read_text()), json.loads(args.after.read_text()), args.max_slowdown):
            raise SystemExit(3)
