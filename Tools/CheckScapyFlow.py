"""Exercise Scapy-authored flow expectations against the real replay binaries."""
import argparse
import json
import subprocess
import tempfile
from decimal import Decimal
from pathlib import Path

from scapy.all import DNS, Ether, IP, UDP

from PacketLab import namespace
from ScapyReplay import office
from ScapyFlow import export_flows, http_session


def reject(items, expectations=None):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        try:
            export_flows(root / "a.pcap", root / "truth.json", items, expectations=expectations)
        except ValueError:
            if not list(root.iterdir()):
                return
        raise AssertionError("Bad fixture accepted or artifacts left behind")


def check(binary, engine, scale):
    packets, expectations = [], {}
    for index in range(4):
        key, items = http_session(index, index % 2, index < 2)
        expectations[key] = ("http", 2)
        packets.extend(items)
    packets.sort(key=lambda packet: packet.time)
    lab = namespace(binary, packets)
    flow = lab["flows"](engine, expectations=expectations, repeats=2)["swiftFlow"]
    if flow["transactions"] != {"http.ok": 8} or flow["flows"] != 4:
        raise AssertionError(flow)
    with tempfile.TemporaryDirectory() as tmp:
        capture, truth = Path(tmp) / "http.pcap", Path(tmp) / "truth.json"
        export_flows(capture, truth, packets, expectations=expectations)
        for field, value, reason in (("fromServer", True, "Flow mismatch"),
                                     ("frameBytes", 1, "Invalid TCP tail"),
                                     ("frameBytes", 54, "Flow mismatch")):
            manifest = json.loads(truth.read_text())
            manifest["flows"][0]["tcpTail"][field] = value
            bad = Path(tmp) / "bad.json"
            bad.write_text(json.dumps(manifest))
            result = subprocess.run([engine, capture, bad, "1", "0"], capture_output=True, text=True)
            if result.returncode != 1 or reason not in result.stderr:
                raise AssertionError(f"Wrong rejection for {field}={value}")
    reject(packets[1:])
    reject(packets[:-1])
    reject(packets + [packets[-1]])
    dns, reply, request, answer = office(1)
    reject([dns])
    reject([answer, request])
    reject([request], expectations)
    reply[DNS].id += 1
    reject([dns, reply])
    fragment = request.copy()
    fragment[IP].flags = "MF"
    reject([fragment])
    truncated = Ether(bytes(request))
    truncated.wirelen = len(truncated) + 1
    reject([truncated])
    with tempfile.TemporaryDirectory() as tmp:
        capture, truth = Path(tmp) / "new.pcap", Path(tmp) / "truth.json"
        truth.write_text("existing")
        try:
            lab["export_flows"](capture, truth, [request])
        except FileExistsError:
            if capture.exists() or truth.read_text() != "existing":
                raise AssertionError("Overwrote existing output")
        else:
            raise AssertionError("Reused output")
    burst = [request.copy() for _ in range(10)]
    for i, pkt in enumerate(burst):
        pkt.time = Decimal("1700000000.000000999") + Decimal(i) / 1000
        pkt[UDP].dport = 30001
    one = lab["flows"](engine, burst, repeats=1)["swiftFlow"]
    if one["flows"] != 1 or one["packets"] != 10 or one["transactions"]:
        raise AssertionError(one)
    mixed, planned = lab["web_office"](32, requests=3)
    web = lab["flows"](engine, mixed, expectations=planned, repeats=2)["swiftFlow"]
    if web["flows"] != 96 or web["transactions"] != {"http.ok": 96, "dns.ok": 32}:
        raise AssertionError(web)
    n = 16000 if scale else 32
    report = lab["flows"](engine, office(n), repeats=2)["swiftFlow"]
    if (report["flows"] != 2*n or report["transactions"] != {"dns.ok": n}
            or [s["workers"] for s in report["series"]] != [0, 2, 4]):
        raise AssertionError(report)
    print(json.dumps(dict(office=report, http=flow, oneWay=one, web=web)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("engine")
    parser.add_argument("--scale", action="store_true")
    args = parser.parse_args()
    check(args.binary, args.engine, args.scale)
