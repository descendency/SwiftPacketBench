#!/usr/bin/env python3
"""Compare SwiftBeat's logs with the expected records of generated flows.

Usage: CheckSwiftBeat.py swift-packet-bench swiftbeat [--count N] [--seed N]

Runs `swiftbeat logs` on example captures, with and without the keys of their encrypted connections,
and checks conn.log, http.log, dns.log, ssl.log, x509.log, ssh.log, quic.log and the logs with a line
for each command field by field. ocsp.log and pe.log are compared in the same way.
files.log must have every file of mail, FTP, SMB and SSH. In weird.log, a gap must belong to a connection that lost bytes, and valid traffic must have no other
entry. The EVE file must have the same records as these logs.
Zeek's logs of industrial networks, `dnp3`, `known_modbus` and `modbus_register_change`, are compared with
what ZeekIndustrial.py reads in a capture.
Differences are grouped by kind, and give exit status 1.
"""

import argparse
import collections
import concurrent.futures
import json
import pathlib
import subprocess
import sys
import tempfile

import ZeekIndustrial

EPOCH = 1_700_000_000
STATES = {
    "closed": "SF", "closedByServer": "SF", "reset": "RSTO", "resetByServer": "RSTR",
    "refused": "REJ", "unanswered": "S0", "abandoned": "S1",
}
COMMANDS = {
    "smtp": "smtp", "imap": "imap", "pop3": "pop3", "ftp": "ftp", "smb": "smb", "krb5": "kerberos", "ldap": "ldap",
    "mysql": "mysql", "pgsql": "postgresql", "redis": "redis"} | {
    name: name for name in ("sip", "dhcp", "ntp", "syslog", "coap", "modbus", "bgp", "tacacs", "websocket", "sftp",
                            "telnet", "rlogin", "rsh", "portmapper", "mount", "nfs", "rpc",
                            "netbios", "ident", "finger", "bittorrent", "gnutella", "ncp")} | {
    name: name for name in ("radius", "snmp", "ntlm", "mqtt", "rfb", "irc", "xmpp", "rdp", "rdpeudp")} | {"irc-dcc-data": "irc_dcc_data"} | {
    f"{first}-{second}": f"{first}_{second}"
    for first, second in (("ftp", "data"), ("bittorrent", "tracker"), ("ssh", "auth"), ("ssh", "channel"), ("ssh", "forward"))}
# The columns of files.log differ by protocol only in `source`. HTTP has no expected files.
FILE_SOURCES = ("SMTP", "IMAP", "POP3", "SMB", "FTP-DATA", "SSH", "SFTP", "IRC_DATA")
LOGS = ("http", "dns", "ssl", "x509", "ssh", "quic", "ocsp", *COMMANDS.values())
OCSP_COLUMNS = ("method", "status", "hash_algorithm", "issuer_name_hash", "issuer_key_hash", "serial", "cert_status",
                "revoke_time", "revoke_reason", "this_update", "next_update", "produced_at", "responder")
PROGRAM_TRAITS = {"exe": "is_exe", "dll": "is_dll", "64bit": "is_64bit", "aslr": "uses_aslr", "dep": "uses_dep",
                  "integrity": "uses_code_integrity", "seh": "uses_seh"}
PROGRAM_TABLES = {"exports": "has_export_table", "imports": "has_import_table", "certificates": "has_cert_table",
                  "debug": "has_debug_data", "dotnet": "is_dotnet"}
TACACS_SECRET = "bench-secret"


class Differences:
    def __init__(self):
        self.kinds = collections.OrderedDict()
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


def link_layer(flow, side, late, after=None):
    """IP bytes of one side. Zeek takes them from the IP header, without the Ethernet header."""
    total, after = flow[side], after or flow[late]
    packets = total["packets"] - after["packets"]
    return total["frameBytes"] - after["frameBytes"] - 14 * packets - 20 * joined(total)


def missing(flow):
    """Payload bytes that the capture lacks."""
    path = flow.get("path")
    return path["fromClient"]["missingBytes"] + path["fromServer"]["missingBytes"] if path else 0


def joined(total):
    """Packets that disappear when a monitor joins fragments, each with an IPv4 header."""
    return total.get("laterFragments", 0)


def counted(after, late, name, flow, row):
    """What `conn.log` may leave out of one side after the second FIN: nothing if one packet follows it."""
    nothing = {field: 0 for field in after[late]}
    if sum(side["packets"] for side in after.values()) < 2:
        return nothing
    side = flow["fromClient" if name == "orig" else "fromServer"]
    left = side["packets"] - joined(side) - row.get(f"{name}_pkts", 0)
    if not 0 < left <= after[late]["packets"]:
        return nothing
    if left == after[late]["packets"]:
        return after[late]
    # Which ones does not show, so the size is only known roughly.
    size = link_layer(flow, "fromClient" if name == "orig" else "fromServer", late, nothing) - row[f"{name}_ip_bytes"]
    sizes = range(40 * left, after[late]["frameBytes"])
    return nothing | {"packets": left, "frameBytes": size + 14 * left if size in sizes else 0}


def check_connection(flow, records, has_keys, row, differences):
    udp = flow["transport"] == "udp"
    state = ("SF" if flow["fromServer"]["packets"] else "S0") if udp else STATES[flow["ending"]]
    end = flow.get("closeMicrosecond", flow["lastMicrosecond"])
    expected = {"conn_state": state}
    path = flow.get("path")
    if path:
        expected["missed_bytes"] = missing(flow)
    # A connection ends with the acknowledgment of the last FIN. What follows that is not counted.
    after = {"clientAfterClose": flow["clientAfterClose"], "serverAfterClose": flow["serverAfterClose"]}
    if flow["ending"].startswith("closed") and not udp:
        for name, late in (("orig", "clientAfterClose"), ("resp", "serverAfterClose")):
            flow[late] = counted(after, late, name, flow, row)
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
    # Every protocol names a service, such as SMTP and then TLS after STARTTLS.
    names = ["ssl" if item["kind"] == "tls" else "ssh" if item["kind"].startswith("ssh-") else item["kind"]
             for item in records if item["kind"] not in ("rdp", "rdpeudp") or item["outcome"] != "unanswered"]
    # RDP needs an answer to be a service. TLS comes first, unless the protocol began without it.
    if "ssl" in names and names[0] in ("http2", "http"):
        names.insert(0, "ssl")
    # A database that switches to TLS at once has no record of its own without keys.
    if names and names[0] == "ssl":
        outer = {"mysql": "mysql", "postgres": "pgsql"}.get(flow["name"])
        names[:0] = [outer] if outer else []
    # What a data connection of FTP is for is known before its first byte.
    names.sort(key=lambda name: name != "ftp-data")
    services = ",".join(dict.fromkeys(names))
    if services and row.get("service") != services:
        differences.add("conn.log service", flow, services, row.get("service"))


def check_move(flow, moved, row, first, differences):
    """The second flow of a QUIC connection whose client took another port."""
    expected = {"conn_state": "SF"}
    # Without the keys, a client that takes another connection ID as well is a stranger.
    expected |= {"service": "quic", "details": {"quic.connection": [first]}} if first else {"details": None}
    for name, side in (("orig", "fromClient"), ("resp", "fromServer")):
        expected[f"{name}_bytes"] = moved[side]["payloadBytes"]
        expected[f"{name}_pkts"] = moved[side]["packets"]
    for field, value in expected.items():
        if row.get(field) != value:
            differences.add(f"conn.log {field} after a move", flow, value, row.get(field))
    start, end = moved["firstMicrosecond"], moved["lastMicrosecond"]
    if abs((row["ts"] - EPOCH) * 1e6 - start) > 2 or abs(row.get("duration", 0) * 1e6 - (end - start)) > 2:
        differences.add("conn.log times after a move", flow, (start, end), (row["ts"], row.get("duration")))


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


def ocsp_row(text):
    """A row of ocsp.log from the truth."""
    row = dict(zip(OCSP_COLUMNS, text.split(" ", len(OCSP_COLUMNS) - 1)))
    return {name: None if value == "-" else int(value) if name.endswith(("_time", "_update", "_at")) else value
            for name, value in row.items()}


def program_row(text):
    """A row of pe.log from the truth."""
    machine, compiled, system, subsystem, traits, tables, sections = text.split(" ", 6)
    is_whole = system != "-"
    row = {"machine": machine, "compile_ts": int(compiled), "os": system if is_whole else None,
           "subsystem": subsystem if is_whole else None, "section_names": [] if sections == "-" else sections.split(",")}
    for names, values in ((PROGRAM_TRAITS, traits), (PROGRAM_TABLES, tables)):
        row |= {column: name in values.split(",") if is_whole or name in ("exe", "dll") else None
                for name, column in names.items()}
    return row


def expected_rows(flow, records):
    """The rows of every log that a flow must give, by log."""
    rows = collections.defaultdict(list)
    for item in records:
        kind, values = item["kind"], dict(item.get("fields") or {})
        for name in ("sent_file", "received_file", "message_file", "attachments"):
            for text in filter(None, values.pop(name, "").split(", ")):
                sha256, size, *rest = text.split(" ", 2)
                # The bytes that were moved come first if they are not the whole file.
                seen, _, total = size.rpartition("/")
                row = {"sha256": None if sha256 == "-" else sha256, "total_bytes": int(total),
                       "missing_bytes": int(total) - int(seen) if seen else None, "filename": rest[0] if rest else None}
                if name in ("sent_file", "received_file"):
                    row["is_orig"] = name == "sent_file"
                rows["files"].append(row)
        rows["ocsp"] += [ocsp_row(text) for text in filter(None, values.pop("ocsp", "").split("; "))]
        rows["pe"] += [program_row(text) for text in filter(None, values.pop("executable", "").split("; "))]
        values.pop("orig_bytes", None)
        values.pop("resp_bytes", None)
        request, response = item.get("request") or "", item.get("response") or ""
        if kind in ("http", "http2", "http3"):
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
            rows["ssl"].append(row)
            if "certificate" in values:
                rows["x509"].append({f"certificate.{name}": values[name] for name in ("subject", "issuer")})
        elif kind in ("ssh", "quic"):
            if "certificate" in values:
                rows["x509"].append({f"certificate.{name}": values[name] for name in ("subject", "issuer")})
            rows[kind].append({name: values.get(name) for name in LOGGED[kind]} if values else {})
        elif kind in COMMANDS:
            if kind == "rdp" and values.pop("certificate", None):
                rows["x509"].append({f"certificate.{name}": values.pop(name) for name in ("subject", "issuer")})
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
    if reported != lost:
        differences.add("weird.log content_gap", flow, lost, reported)
    if flow.get("protocol", "").startswith("opaque"):
        return  # Random bytes on the port of a protocol are not valid messages of it.
    for row in rows:
        if row["name"] == "content_gap":
            continue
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
            if kind == "fileinfo":
                # EVE counts the bytes that were moved, and not the whole file.
                row = row | {"total_bytes": row["total_bytes"] - (row.get("missing_bytes") or 0)}
            ports = () if kind == "fileinfo" else (row["id.orig_h"], row["id.orig_p"])
            rows[json.dumps([*ports, *(value({"x": row.get(name)}, "x") for name in names.values())])] += 1
        for text in (rows - kinds[kind]).elements():
            differences.add(f"eve.json {kind} lacks a record", whole, text, None)
        for text in (kinds[kind] - rows).elements():
            differences.add(f"eve.json {kind} has another record", whole, None, text)


def compare(truth, folder, has_keys):
    flows = read(truth)
    differences = Differences()
    logs = {name: read(folder / f"{name}.log") for name in ("conn", *LOGS, "files", "pe", "weird")}
    check_eve(read(folder / "eve.json"), logs, differences)
    connections = collections.defaultdict(list)
    for row in sorted(logs["conn"], key=lambda row: row["ts"]):
        connections[key(row)].append(row)
    records = collections.defaultdict(list)
    for name in LOGS:
        for row in logs[name]:
            records[name, row["uid"]].append(row)
    files = collections.defaultdict(list)
    for row in logs["files"]:
        if row["source"] in FILE_SOURCES:
            files[row["conn_uid"]].append(row)
    programs = collections.defaultdict(list)
    for row in logs["pe"]:
        programs[row["conn_uid"]].append(row)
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
        uid = row["uid"]
        if moved := flow.get("moved"):
            later = connections[name[:2] + (moved["clientPort"],) + name[3:]]
            if later:
                check_move(flow, moved, later.pop(0), uid if has_keys or "path.migration" not in flow["behaviours"] else None, differences)
            else:
                differences.add("conn.log missing record", flow, moved, None)
        mine = {log: records.pop((log, uid), []) for log in LOGS}
        # Only the author of an edit can say what a monitor should report, so show it.
        if flow["edited"]:
            edited[flow["name"]] = {
                field: row.get(field)
                for field in ("conn_state", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts")}
            continue
        wanted = flow.get("decrypted") or flow["transactions"] if has_keys else flow["transactions"]
        check_connection(flow, wanted, has_keys, row, differences)
        # Scans and flows without a protocol have filler where a monitor expects a message.
        if flow.get("protocol") and not flow.get("incident"):
            check_weird(flow, weird.pop(row["uid"], []), differences)
        # Bytes that the capture lacks may hide or cut any message.
        if missing(flow):
            continue
        wanted = expected_rows(flow, wanted)
        for row in mine["ssh_auth"]:
            for name in ("user", "key"):
                row[name] = row.get("details", {}).get(name, [None])[0]
        for row in mine["dns"]:
            row["answers"] = len(row.get("answers") or [])
        # The truth has the first certificate of a chain, but not the others.
        leaves = {row["certificate.subject"] for row in wanted["x509"]}
        mine["x509"] = [row for row in mine["x509"] if row["certificate.subject"] in leaves]
        for log in LOGS:
            check_rows(log, flow, wanted[log], mine[log], differences)
        check_rows("files", flow, wanted["files"], files.pop(uid, []), differences)
        check_rows("pe", flow, wanted["pe"], programs.pop(uid, []), differences)
    unmatched = {"name": "none", "id": "-"}
    for row in (row for rows in connections.values() for row in rows):
        differences.add("conn.log extra record", unmatched, None, row)
    for (log, _), rows in records.items():
        differences.add(f"{log}.log without a connection", unmatched, None, rows[0])
    return flows, logs, edited, differences


def check_samples(wanted, packets, counters):
    """Compare sflow.log and sflow_counters.log with what a switch sent, and return the number of records."""
    # The columns of both logs by the names of the truth. Everything else is in the details.
    columns = {
        "packet": {"source": "id.orig_h", "sourcePort": "id.orig_p", "destination": "id.resp_h", "destinationPort": "id.resp_p",
                   "tos": "tos", "octets": "orig_ip_bytes", "sampling": "sampling"},
        "counters": {"sourceIndex": "source_index", "interface": "interface", "name": "name", "speed": "speed",
                     "inOctets": "in_bytes", "outOctets": "out_bytes", "inUnicast": "in_unicast",
                     "inMulticast": "in_multicast", "inBroadcast": "in_broadcast", "outUnicast": "out_unicast"}}
    protocols = {"1": "icmp", "6": "tcp", "17": "udp", "58": "icmp"}
    for kind, rows in (("packet", packets), ("counters", counters)):
        items = [item["fields"] for item in wanted if item["kind"] == kind]
        if len(items) != len(rows):
            return f"{len(rows)} {kind} instead of {len(items)}"
        for fields, row in zip(items, rows):
            fields, details = dict(fields), {name: ",".join(values) for name, values in row.get("details", {}).items()}
            expected = {column: fields.pop(name, None) for name, column in columns[kind].items()}
            if kind == "packet":
                expected["proto"] = protocols[fields.pop("protocol")]
                expected["orig_pkts"] = "1"
                flags = int(fields.pop("tcpFlags", "0"))
                expected["orig_flags"] = "".join(letter for bit, letter in enumerate("FSRPAUEC") if flags >> bit & 1) or None
                for name in ("input", "output"):
                    number, seen = fields.pop(name, None), row.get(name)
                    # The name of an interface comes with its first counters.
                    if seen not in (number, number and f"eth{int(number) - 1}"):
                        return f"{name} is {seen}, expected {number}"
            else:
                expected["source_type"] = ("interface", "vlan", "entity")[int(fields.pop("sourceType"))]
            for name, value in expected.items():
                seen = row.get(name)
                if (None if seen in (None, "") else str(seen)) != value:
                    return f"{name} is {seen}, expected {value}"
            for name, value in fields.items():
                if details.get(name) != value:
                    return f"{name} is {details.get(name)}, expected {value}"
    return len(packets) + len(counters)


def check_exports(options, path, folder):
    """Compare netflow.log or the logs of sFlow with what a device sent, and return the number of records."""
    settings = json.loads(path.read_text())
    capture, truth = folder / f"{path.stem}.pcap", folder / f"{path.stem}.jsonl"
    subprocess.run(
        [options.bench, "flows", "--profile", path.parent / "flows-office.json", "--count", "1500",
         "--exporter", path, "--export", capture, "--export-truth", truth, folder / f"{path.stem}-in.pcap"],
        check=True, stdout=subprocess.DEVNULL)
    logs = folder / path.stem
    subprocess.run([options.swiftbeat, "logs", "-r", capture, "--log-dir", logs, "--json"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def flags(value, proto):
        return "".join(letter for bit, letter in enumerate("FSRPAUEC") if value >> bit & 1) if proto == 6 else None

    reasons = (None, "idle", "active", "end", "forced", "resources")
    wanted = [item for item in read(truth) if not item.get("lost") and not item.get("unread")]
    if settings["format"] == "sflow":
        return check_samples(wanted, read(logs / "sflow.log"), read(logs / "sflow_counters.log"))
    found = read(logs / "netflow.log")
    if len(wanted) != len(found):
        return f"{len(found)} records instead of {len(wanted)}"
    for item, row in zip(wanted, found):
        proto, reverse = item["protocol"], item.get("reverse") or {}
        expected = {
            "id.orig_h": item["source"], "id.orig_p": item["sourcePort"], "id.resp_h": item["destination"],
            "id.resp_p": item["destinationPort"], "proto": {1: "icmp", 6: "tcp", 17: "udp", 58: "icmp"}.get(proto),
            "orig_pkts": item["packets"], "orig_ip_bytes": item["octets"], "orig_flags": flags(item["tcpFlags"], proto),
            "resp_pkts": reverse.get("packets"), "resp_ip_bytes": reverse.get("octets"),
            "resp_flags": flags(reverse["tcpFlags"], proto) if reverse else None, "tos": item["tos"],
            "end_reason": reasons[item["endReason"]], "application": item.get("application")}
        if settings["format"] == "netflow9":
            for name in ("orig_ip_bytes", "orig_pkts"):
                expected[name] %= 1 << 32
        for name, value in expected.items():
            if row.get(name) != value:
                return f"{name} is {row.get(name)}, expected {value} in {item}"
        # NetFlow 9 gives the time of its clock in whole seconds.
        limit = 1 if settings["format"] == "netflow9" else 0.002
        for name, field in (("start", "firstMillisecond"), ("end", "lastMillisecond")):
            if abs(row[name] - item[field] / 1000) > limit:
                return f"{name} is {row[name]}, expected {item[field]}"
    return len(found)


def check_industrial(options, root, folder):
    """Compare Zeek's logs of DNP3 and Modbus with the messages in a capture, and return the number of rows."""
    profile = json.loads((root / "flows-coverage.json").read_text())
    profile["services"] = [service for service in profile["services"] if service["name"] in ("modbus", "dnp3", "dnp3-udp")]
    path, capture, logs = folder / "industrial.json", folder / "industrial.pcap", folder / "industrial"
    path.write_text(json.dumps(profile))
    subprocess.run([options.bench, "flows", "--profile", path, "--count", "1200", "--seed", options.seed, capture],
                   check=True, stdout=subprocess.DEVNULL)
    subprocess.run([options.swiftbeat, "logs", "-r", capture, "--layout", "zeek", "--log-dir", logs, "--json"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    known, changes = ZeekIndustrial.modbus_rows(capture)
    messages = ZeekIndustrial.dnp3_rows(capture)
    capture.unlink()
    names = lambda row: (row["host"], row["device_type"])
    found = sorted(map(names, read(logs / "known_modbus.log")))
    if not known or found != sorted(map(names, known)):
        return f"known_modbus.log has {len(found)} rows instead of {len(known)}, or others"
    order = lambda row: (row[0], row[1], row[2].get("register", 0))
    for log, wanted in (("dnp3", messages), ("modbus_register_change", changes)):
        rows = [(((row["id.orig_h"], row["id.orig_p"]), (row["id.resp_h"], row["id.resp_p"])), row["ts"], row)
                for row in read(logs / f"{log}.log")]
        if not wanted or len(rows) != len(wanted):
            return f"{log}.log has {len(rows)} rows instead of {len(wanted)}"
        for (ends, time, row), (others, moment, expected) in zip(sorted(rows, key=order), sorted(wanted, key=order)):
            for name, value in expected.items():
                seen = row.get(name)
                if seen != value and not (name == "delta" and seen is not None and abs(seen - value) < 5e-6):
                    return f"{log}.log {name} is {seen}, expected {value} in {ends}"
            if ends != others or abs(time - moment) > 2e-6:
                return f"{log}.log has a row at {time} for {ends}, expected {moment} for {others}"
    return len(known) + len(messages) + len(changes)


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
        keys = folder / "keys.txt"
        with keys.open("w") as file:
            for flow in read(truth):
                file.writelines(line + "\n" for line in flow.get("keyLog") or [])
            file.write(f"TACACS_SECRET {TACACS_SECRET}\n")
        for part, secrets in (("plain", ["--tacacs-secret-file", pathlib.Path(name) / "secret"]),
                              ("keys", ["--key-log", keys])):
            logs = folder / part
            subprocess.run(
                [options.swiftbeat, "logs", "-r", capture, *secrets, "--log-dir", logs, "--json",
                 "--eve", logs / "eve.json"],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        capture.unlink()
        return run, folder, truth

    with tempfile.TemporaryDirectory() as name, concurrent.futures.ThreadPoolExecutor(3) as pool:
        (pathlib.Path(name) / "secret").write_text(TACACS_SECRET)
        for run, folder, truth in pool.map(produce, runs.items()):
            for part in ("plain", "keys"):
                flows, logs, edited, differences = compare(truth, folder / part, part == "keys")
                totals = ", ".join(f"{len(rows)} {log}" for log, rows in logs.items() if rows)
                print(f"{run}{' with keys' if part == 'keys' else ''}: {len(flows)} flows against {totals} records, "
                      f"and {differences.fields} fields of transactions")
                for flow, row in edited.items():
                    print(f"  edited {flow}: {row}")
                for kind, (count, example) in differences.kinds.items():
                    failed = True
                    print(f"  DIFFERENT {kind}: {count}, such as {example[:300]}")
                if not differences.kinds:
                    print("  every record matches")
        for path in sorted(root.glob("export-*.json")):
            if json.loads(path.read_text()).get("container") == "messages":
                continue  # A file of messages is no capture.
            result = check_exports(options, path, pathlib.Path(name))
            failed |= isinstance(result, str)
            print(f"{path.stem}: {result if isinstance(result, str) else f'all {result} records match'}")
        result = check_industrial(options, root, pathlib.Path(name))
        failed |= isinstance(result, str)
        print(f"industrial logs of Zeek: {result if isinstance(result, str) else f'all {result} rows match'}")
    sys.exit(failed)


if __name__ == "__main__":
    main()
