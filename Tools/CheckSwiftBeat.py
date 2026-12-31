#!/usr/bin/env python3
"""Compare SwiftBeat's logs with the expected records of generated flows.

Usage: CheckSwiftBeat.py swift-packet-bench swiftbeat [--count N] [--seed N]

Runs `swiftbeat logs` on example captures and checks conn.log, http.log, dns.log, ssl.log, x509.log,
ssh.log, quic.log and the logs of mail, FTP, SMB, Kerberos, LDAP and databases field by field. In
weird.log, a gap must belong to a connection that lost bytes, and valid traffic must have no other
entry. The EVE file must have the same records as these logs.
Records that SwiftBeat is known to leave out are counted by reason. Other differences are grouped
by kind, and give exit status 1.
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
COMMANDS = {
    "smtp": "smtp", "imap": "imap", "pop3": "pop3", "ftp": "ftp", "smb": "smb", "krb5": "kerberos", "ldap": "ldap",
    "mysql": "mysql", "pgsql": "postgresql", "redis": "redis"}
LOGS = ("http", "dns", "ssl", "x509", "ssh", "quic", *COMMANDS.values())
# SwiftPacket 0.7 has no names for these, so either form is right.
NUMBERS = {
    "TLS_PSK_WITH_AES_128_GCM_SHA256": "0x00A8", "TLS_RSA_WITH_3DES_EDE_CBC_SHA": "0x000A",
    "TLS_RSA_WITH_RC4_128_SHA": "0x0005"}
SILENT = ("tacacs", "ntp", "syslog", "sip", "dhcp", "bgp", "modbus", "coap")


class Differences:
    def __init__(self):
        self.kinds = collections.OrderedDict()
        self.gaps = collections.Counter()
        self.fields = 0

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
    if missing(flow):
        return
    # The last protocol names the service, such as TLS after STARTTLS.
    kinds = [item["kind"] for item in flow["transactions"] if not gap(flow, item)]
    service = "ssl" if "tls" in kinds else kinds[-1] if kinds else None
    if service == "quic" and state == "S0" and row.get("service") is None:
        differences.gaps["service of a QUIC handshake without an answer: fixed after SwiftFlow 0.15.0"] += 1
    elif service and row.get("service") != service:
        differences.add("conn.log service", flow, service, row.get("service"))


def gap(flow, item):
    """Why SwiftBeat is known to leave a transaction out, or None."""
    if item["kind"] in SILENT:
        return f"{item['kind']}: SwiftFlow has no analyzer"
    if item["kind"] == "krb5" and flow["transport"] == "udp":
        return "krb5: nothing is reported over UDP before SwiftFlow 0.16"
    if item["kind"] == "mysql" and "session.compressed" in flow["behaviours"]:
        return "mysql: nothing is reported from a compressed session"
    return None


def check_rows(log, flow, expected, found, differences):
    """Compare the named fields without order, and name the first field that differs."""
    left = []
    found = list(found)
    for item in expected:
        differences.fields += len(item)
        twin = next((row for row in found if all(row.get(name) == item[name] for name in item)), None)
        if twin is None:
            left.append(item)
        else:
            found.remove(twin)
    for item in left:
        # Pair what remains by the largest number of equal fields.
        if not found:
            differences.add(f"{log}.log missing record", flow, item, None)
            continue
        other = max(found, key=lambda row: sum(row.get(name) == item[name] for name in item))
        found.remove(other)
        for name in item:
            if other.get(name) != item[name]:
                differences.add(f"{log}.log {name}", flow, item[name], other.get(name))
    for row in found:
        differences.add(f"{log}.log extra record", flow, None, row)


def expected_rows(flow, left_out):
    """The rows of every log that a flow must give, by log."""
    rows = collections.defaultdict(list)
    for item in flow["transactions"]:
        if item in left_out:
            continue
        kind, values = item["kind"], item.get("fields") or {}
        request, response = item.get("request") or "", item.get("response") or ""
        if kind in ("http", "http2"):
            method, _, uri = request.partition(" ")
            row = {"method": method, "uri": uri or None, "status_code": int(response.split()[0]) if response else None}
            rows["http"].append(row | {name: values[name] for name in ("host", "user_agent") if name in values})
        elif kind == "dns":
            qtype, _, name = request.partition(" ")
            code, _, rest = response.partition(", ")
            rows["dns"].append({"qtype": qtype, "query": name, "rcode": code or None,
                                "answers": int(rest.split()[0]) if rest else 0})
        elif kind == "tls":
            # Samples of other protocols have no values to compare.
            row = {name: values.get(name) for name in LOGGED[kind]} if values else {}
            if row.get("cipher") in NUMBERS:
                row["cipher"] = NUMBERS[row["cipher"]]
            rows["ssl"].append(row)
            if "certificate" in values:
                rows["x509"].append({f"certificate.{name}": values[name] for name in ("subject", "issuer")})
        elif kind in ("ssh", "quic"):
            rows[kind].append({name: values.get(name) for name in LOGGED[kind]} if values else {})
        elif kind in COMMANDS:
            row = {name: item.get(name) for name in ("request", "response", "outcome")}
            rows[COMMANDS[kind]].append(row | {name: values[name] for name in values if name != "preliminary"})
    return rows


LOGGED = {
    "tls": ("version", "cipher", "server_name", "next_protocol", "ja3", "ja3s", "subject", "issuer"),
    "ssh": ("client", "server", "hassh", "hasshServer"),
    "quic": ("version", "server_name", "next_protocol"),
}


def check_weird(flow, rows, differences):
    names = collections.Counter(row["name"] for row in rows)
    lost = bool(missing(flow))
    reported = bool(names.pop("content_gap", 0))
    if reported and not lost:
        differences.add("weird.log content_gap", flow, lost, reported)
    elif lost and not reported:
        # SwiftFlow 0.15 reports a gap only if data follows it.
        differences.gaps["weird.log has no content_gap for lost bytes"] += 1
    if flow.get("protocol", "").startswith("opaque"):
        return  # Random bytes on the port of a protocol are not valid messages of it.
    for row in rows:
        if row["name"] == "content_gap":
            continue
        # SwiftPacket 0.7 reads each NTP message as one about time, and takes a SIP keep-alive for a request.
        known = {"ntp": "NTP: ", "sip": "SIP: malformed: invalid SIP start line"}.get(flow.get("protocol"))
        about_time = not {"mode.control", "mode.private"} & set(flow["behaviours"])
        if known and row.get("addl", "").startswith(known) and not (known[0] == "N" and about_time):
            differences.gaps[f"weird.log calls valid {known[:3]} messages broken"] += 1
        else:
            differences.add(f"weird.log {row['name']}", flow, None, row)


# The fields of EVE and those of the logs with the same content.
EVE = {
    "http": ("http", {"hostname": "host", "http_method": "method", "http_user_agent": "user_agent",
                      "status": "status_code", "url": "uri"}),
    "dns": ("dns", {"answers": "answers", "rcode": "rcode", "rrname": "query", "rrtype": "qtype"}),
    "tls": ("ssl", {"cipher": "cipher", "sni": "server_name", "version": "version", "ja3.hash": "ja3",
                    "ja3s.hash": "ja3s", "subject": "subject", "issuer": "issuer"}),
    "ssh": ("ssh", {"client.software_version": "client", "server.software_version": "server",
                    "client.hassh": "hassh", "server.hassh": "hasshServer"}),
    "quic": ("quic", {"version": "version", "sni": "server_name", "alpn": "next_protocol", "ja4": "ja4"}),
    "flow": ("conn", {"state": "conn_state", "history": "history", "pkts_toserver": "orig_pkts",
                      "pkts_toclient": "resp_pkts"}),
    "fileinfo": ("files", {"fileid": "fuid", "magic": "mime_type", "md5": "md5", "sha256": "sha256",
                           "size": "total_bytes"}),
}


def check_eve(events, logs, differences):
    """The logs are compared with the truth, so EVE only has to agree with them."""
    def value(row, path):
        for name in path.split("."):
            row = (row or {}).get(name)
        return None if row in ([], "") else row

    kinds = collections.defaultdict(collections.Counter)
    for event in events:
        kind = event["event_type"]
        ports = () if kind == "fileinfo" else (event.get("src_ip"), event.get("src_port", 0))
        kinds[kind][json.dumps([*ports, *(value(event[kind], name) for name in EVE[kind][1])])] += 1
    whole = {"name": "eve.json", "id": "-"}
    for kind, (log, names) in EVE.items():
        rows = collections.Counter()
        for row in logs[log]:
            ports = () if kind == "fileinfo" else (row["id.orig_h"], row["id.orig_p"])
            rows[json.dumps([*ports, *(value({"x": row.get(name)}, "x") for name in names.values())])] += 1
        for text in (rows - kinds[kind]).elements():
            differences.add(f"eve.json {kind} lacks a record", whole, text, None)
        for text in (kinds[kind] - rows).elements():
            differences.add(f"eve.json {kind} has another record", whole, None, text)


def compare(truth, folder):
    flows = read(truth)
    differences = Differences()
    logs = {name: read(folder / f"{name}.log") for name in ("conn", *LOGS, "files", "weird")}
    check_eve(read(folder / "eve.json"), logs, differences)
    connections = collections.defaultdict(list)
    for row in sorted(logs["conn"], key=lambda row: row["ts"]):
        connections[key(row)].append(row)
    records = collections.defaultdict(list)
    for name in LOGS:
        for row in logs[name]:
            if row.get("cipher") in NUMBERS:
                row["cipher"] = NUMBERS[row["cipher"]]
            records[name, row["uid"]].append(row)
    weird = collections.defaultdict(list)
    for row in logs["weird"]:
        weird[row.get("uid")].append(row)
    edited = {}
    for flow in flows:
        name = (flow["transport"], flow["client"], flow["clientPort"], flow["server"],
                flow["serverPort"])
        if not connections[name]:
            differences.add("conn.log missing record", flow, name, None)
            continue
        row = connections[name].pop(0)
        mine = {log: records.pop((log, row["uid"]), []) for log in LOGS}
        # Only the author of an edit can say what a monitor should report, so show it.
        if flow["edited"]:
            edited[flow["name"]] = {
                field: row.get(field)
                for field in ("conn_state", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts")}
            continue
        check_connection(flow, row, differences)
        # Scans and flows without a protocol have filler where a monitor expects a message.
        if flow.get("protocol") and not flow.get("incident"):
            check_weird(flow, weird.pop(row["uid"], []), differences)
        # Bytes that the capture lacks may hide or cut any message.
        if missing(flow):
            continue
        left_out = []
        for item in flow["transactions"]:
            if (reason := gap(flow, item)) and not mine.get(COMMANDS.get(item["kind"])):
                differences.gaps[reason] += 1
                left_out.append(item)
        wanted = expected_rows(flow, left_out)
        for row in mine["dns"]:
            row["answers"] = len(row.get("answers") or [])
        # The truth has the first certificate of a chain, but not the others.
        leaves = {row["certificate.subject"] for row in wanted["x509"]}
        mine["x509"] = [row for row in mine["x509"] if row["certificate.subject"] in leaves]
        for log in LOGS:
            check_rows(log, flow, wanted[log], mine[log], differences)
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
            [options.swiftbeat, "logs", "-r", capture, "--log-dir", folder, "--json", "--eve", folder / "eve.json"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        capture.unlink()
        return run, folder, truth

    with tempfile.TemporaryDirectory() as name, concurrent.futures.ThreadPoolExecutor(3) as pool:
        for run, folder, truth in pool.map(produce, runs.items()):
            flows, logs, edited, differences = compare(truth, folder)
            totals = ", ".join(f"{len(rows)} {log}" for log, rows in logs.items() if rows)
            print(f"{run}: {len(flows)} flows against {totals} records, and {differences.fields} fields of transactions")
            for reason, count in sorted(differences.gaps.items()):
                print(f"  not logged {reason} ({count})")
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
