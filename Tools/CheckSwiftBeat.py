#!/usr/bin/env python3
"""Compare SwiftBeat's logs with the expected records of generated flows.

Usage: CheckSwiftBeat.py swift-packet-bench swiftbeat [--count N] [--seed N]

Runs `swiftbeat logs` on three example captures and checks conn.log, http.log, dns.log, ssl.log and
ssh.log field by field. Names follow Zeek, whose log format SwiftBeat
uses. Differences are grouped by kind, and any difference gives exit status 1.
"""

import argparse
import collections
import concurrent.futures
import json
import pathlib
import subprocess
import sys
import tempfile

EPOCH = 1_700_000_000
STATES = {
    "closed": "SF", "closedByServer": "SF", "reset": "RSTO", "resetByServer": "RSTR",
    "refused": "REJ", "unanswered": "S0", "abandoned": "S1",
}
SERVICES = {"http": "http", "dns": "dns", "tls": "ssl", "ssh": "ssh"}


class Differences:
    def __init__(self):
        self.kinds = collections.OrderedDict()

    def add(self, kind, flow, expected, found):
        entry = self.kinds.setdefault(kind, [0, None])
        entry[0] += 1
        entry[1] = entry[1] or f"{flow['name']} flow {flow['id']}: expected {expected}, found {found}"


def read(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def key(row):
    return (
        row["proto"], row["id.orig_h"], row["id.orig_p"], row["id.resp_h"], row["id.resp_p"])


def link_layer(flow, side, late):
    """IP bytes of one side. Zeek takes them from the IP header, without the Ethernet header."""
    total, after = flow[side], flow[late]
    packets = total["packets"] - after["packets"]
    return total["frameBytes"] - after["frameBytes"] - 14 * packets - 20 * joined(total)


def missing(flow):
    """Payload bytes that the capture lacks."""
    path = flow.get("path")
    return path["fromClient"]["missingBytes"] + path["fromServer"]["missingBytes"] if path else 0


def joined(total):
    """Packets that disappear when a monitor joins fragments, each with an IPv4 header."""
    return total.get("laterFragments", 0)


def check_connection(flow, row, differences):
    udp = flow["transport"] == "udp"
    state = ("SF" if flow["fromServer"]["packets"] else "S0") if udp else STATES[flow["ending"]]
    end = flow.get("closeMicrosecond", flow["lastMicrosecond"])
    expected = {"conn_state": state}
    path = flow.get("path")
    if path:
        expected["missed_bytes"] = missing(flow)
    for name, side, late in (("orig", "fromClient", "clientAfterClose"),
                             ("resp", "fromServer", "serverAfterClose")):
        for field, total in (("bytes", "payloadBytes"), ("pkts", "packets")):
            expected[f"{name}_{field}"] = flow[side][total] - flow[late][total]
        if path:
            # Zeek takes the size from the sequence numbers, so repeated bytes count once.
            expected[f"{name}_bytes"] = path[side]["streamBytes"] + path[side]["missingBytes"]
        expected[f"{name}_pkts"] -= joined(flow[side])
        expected[f"{name}_ip_bytes"] = link_layer(flow, side, late)
    for field, value in expected.items():
        if row.get(field) != value:
            differences.add(f"conn.log {field}", flow, value, row.get(field))
    start = (row["ts"] - EPOCH) * 1e6
    if abs(start - flow["firstMicrosecond"]) > 2:
        differences.add("conn.log ts", flow, flow["firstMicrosecond"], start)
    if abs(row.get("duration", 0) * 1e6 - (end - flow["firstMicrosecond"])) > 2:
        differences.add("conn.log duration", flow, end - flow["firstMicrosecond"], row.get("duration"))
    kinds = {item["kind"] for item in flow["transactions"]}
    if len(kinds) == 1 and (service := SERVICES.get(*kinds)) and row.get("service") != service:
        differences.add("conn.log service", flow, service, row.get("service"))


def check_rows(log, flow, expected, found, differences):
    """Compare without order, and name the first field that differs."""
    found = list(found)
    left = []
    for item in expected:
        if item in found:
            found.remove(item)
        else:
            left.append(item)
    for item in left:
        # Pair what remains by the largest number of equal fields.
        if not found:
            differences.add(f"{log} missing record", flow, item, None)
            continue
        other = max(found, key=lambda row: sum(row[name] == item[name] for name in item))
        found.remove(other)
        for name in item:
            if other[name] != item[name]:
                differences.add(f"{log} {name}", flow, item[name], other[name])
    for item in found:
        differences.add(f"{log} extra record", flow, None, item)


def http_rows(flow):
    for item in flow["transactions"]:
        if item["kind"] == "http":
            method, _, uri = item["request"].partition(" ")
            yield {"method": method, "uri": uri, "status_code": int(item["response"].split()[0])}


def dns_rows(flow):
    for item in flow["transactions"]:
        if item["kind"] == "dns":
            kind, _, name = item["request"].partition(" ")
            code, _, rest = item.get("response", "").partition(", ")
            yield {"qtype": kind, "query": name, "rcode": code or None,
                   "answers": int(rest.split()[0]) if rest else 0}


LOGGED = {
    "tls": ("version", "cipher", "server_name", "next_protocol", "ja3", "ja3s", "subject", "issuer"),
    "ssh": ("client", "server", "hassh", "hasshServer"),
}


def field_rows(flow, kind):
    for item in flow["transactions"]:
        if item["kind"] == kind:
            values = item.get("fields")
            # Samples of other protocols have no values to compare.
            yield {name: values.get(name) for name in LOGGED[kind]} if values else {}


def compare(truth, folder):
    flows = read(truth)
    differences = Differences()
    logs = {name: read(folder / f"{name}.log") for name in ("conn", "http", "dns", "ssl", "ssh")}
    connections = collections.defaultdict(list)
    for row in sorted(logs["conn"], key=lambda row: row["ts"]):
        connections[key(row)].append(row)
    records = collections.defaultdict(list)
    for name in ("http", "dns", "ssl", "ssh"):
        for row in logs[name]:
            records[name, row["uid"]].append(row)
    edited = {}
    for flow in flows:
        name = (flow["transport"], flow["client"], flow["clientPort"], flow["server"],
                flow["serverPort"])
        if not connections[name]:
            differences.add("conn.log missing record", flow, name, None)
            continue
        row = connections[name].pop(0)
        mine = {log: records.pop((log, row["uid"]), []) for log in ("http", "dns", "ssl", "ssh")}
        # Only the author of an edit can say what a monitor should report, so show it.
        if flow["edited"]:
            edited[flow["name"]] = {
                field: row.get(field)
                for field in ("conn_state", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts")}
            continue
        check_connection(flow, row, differences)
        # Bytes that the capture lacks may hide or cut any message.
        if missing(flow):
            continue
        found = [{"method": item.get("method"), "uri": item.get("uri"),
                  "status_code": item.get("status_code")} for item in mine["http"]]
        check_rows("http.log", flow, http_rows(flow), found, differences)
        found = [{"qtype": item.get("qtype"), "query": item.get("query"), "rcode": item.get("rcode"),
                  "answers": len(item.get("answers") or [])} for item in mine["dns"]]
        check_rows("dns.log", flow, dns_rows(flow), found, differences)
        for log, kind in (("ssl", "tls"), ("ssh", "ssh")):
            found = [{name: item.get(name) for name in LOGGED[kind]} for item in mine[log]]
            check_rows(f"{log}.log", flow, field_rows(flow, kind), found, differences)
    unmatched = {"name": "none", "id": "-"}
    for row in (row for rows in connections.values() for row in rows):
        differences.add("conn.log extra record", unmatched, None, row)
    for (log, _), rows in records.items():
        differences.add(f"{log}.log without a connection", unmatched, None, rows[0])
    return flows, logs, edited, differences


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bench")
    parser.add_argument("swiftbeat")
    parser.add_argument("--count", default="5000")
    parser.add_argument("--seed", default="1")
    options = parser.parse_args()
    root = pathlib.Path(__file__).resolve().parents[1] / "Examples"
    failed = False
    runs = {
        "browsing": ["--profile", root / "flows-browsing.json"],
        "roles": ["--profile", root / "flows-roles.json"],
        "coverage": ["--profile", root / "flows-coverage.json"],
        "loss": ["--profile", root / "flows-loss.json", "--script", root / "flows-loss-script.json"],
        "office": ["--profile", root / "flows-office.json", "--script", root / "flows-script.json"],
    }
    counts = {"browsing": 1000, "roles": 1500}
    for run, inputs in runs.items():
        inputs += ["--count", str(counts.get(run, options.count))]
    # Attack patterns, without a profile.
    runs["incidents"] = ["--incidents", root / "incidents-all.json"]

    def produce(item):
        run, inputs = item
        folder = pathlib.Path(name) / run
        folder.mkdir()
        capture, truth = folder / "flows.pcap", folder / "flows.jsonl"
        subprocess.run(
            [options.bench, "flows", *inputs, "--seed", options.seed, "--truth", truth, capture],
            check=True, stdout=subprocess.DEVNULL)
        subprocess.run(
            [options.swiftbeat, "logs", "-r", capture, "--log-dir", folder, "--json"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        capture.unlink()
        return run, folder, truth

    with tempfile.TemporaryDirectory() as name, concurrent.futures.ThreadPoolExecutor(3) as pool:
        for run, folder, truth in pool.map(produce, runs.items()):
            flows, logs, edited, differences = compare(truth, folder)
            totals = ", ".join(f"{len(rows)} {log}" for log, rows in logs.items())
            print(f"{run}: {len(flows)} flows against {totals} records")
            for flow, row in edited.items():
                print(f"  edited {flow}: {row}")
            for kind, (count, example) in differences.kinds.items():
                failed = True
                print(f"  DIFFERENT {kind}: {count}, such as {example[:300]}")
            if not differences.kinds:
                print("  every record matches")
    sys.exit(failed)


if __name__ == "__main__":
    main()
