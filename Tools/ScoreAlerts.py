#!/usr/bin/env python3
"""Compare the alerts of a detector with labelled incidents.

Usage: ScoreAlerts.py labels.jsonl flows.jsonl alerts... [--json]
       ScoreAlerts.py --swiftbeat swift-packet-bench swiftbeat SwiftBeat-folder [--json]
       ScoreAlerts.py --test

Alerts can be a notice.log of SwiftBeat or Zeek, as text or JSON lines, JSON lines of SwiftBeat's
ids command, or an eve.json of Suricata. An alert belongs to the flow between its hosts, in either
direction, that is open at its time or started last before it. The table shows which incidents
raised an alert, and by which rules. Then each rule is shown with the alerts that it raised for
attacks, for harmless incidents and for the background, which has no label.

One alert for an attack counts as noticed, whatever the rule says. Read the names before you trust
the number. The second form runs SwiftBeat over the examples, once with its sample policy and rules
and once with those made for detection. For the sample it works out from the expected flows how
often each counting rule must raise a notice. For detection it knows which rules must find each
kind of incident. It fails if SwiftBeat gives another number, misses one, or alerts on anything else.
"""

import argparse
import bisect
import collections
import concurrent.futures
import datetime
import json
import pathlib
import subprocess
import sys
import tempfile

EPOCH = 1_700_000_000
# An alert can wait until a detector has given up on an answer.
GRACE = 60_000_000
# The rules of SwiftBeat's detection policy that must find each kind. Every other alert is an error.
DETECTED = {
    "scan.syn": ["Scan::Port_Scan"], "scan.connect": ["Scan::Port_Scan"], "scan.fin": ["Scan::Port_Scan"],
    "scan.null": ["Scan::Port_Scan"], "scan.xmas": ["Scan::Port_Scan"], "scan.udp": ["Scan::Port_Scan"],
    "sweep.hosts": ["Scan::Address_Scan"],
    # Every tenth name exists, which is a wrong password for another account.
    "accounts.kerberos": ["Kerberos::User_Enumeration", "Login::Password_Spraying"],
    "accounts.ldap": ["LDAP search for all service accounts", "LDAP search for administrators"],
    "shares.list": ["SMB::Share_Enumeration"], "dns.zone-transfer": ["DNS::Zone_Transfer"],
    "mail.addresses": ["SMTP::Address_Harvesting"], "password.guessing": ["Login::Password_Guessing"],
    "password.spraying": ["Login::Password_Spraying"], "tickets.service": ["Kerberos::Weak_Service_Tickets"],
    "tickets.login": ["Kerberos::Tickets_For_Many_Users"], "beacon.http": ["HTTP::Beacon"],
    "beacon.tls": ["SSL::Beacon"], "beacon.dns": ["DNS::Beacon"], "tunnel.dns": ["DNS::Tunnel"],
    "names.generated": ["DNS::Generated_Names"], "port.unusual": ["Protocol::Unusual_Port"],
    # Three packets to closed ports before a login do not stand out.
    "port.knocking": [],
    "download.program": ["Files::Executable_Transfer"], "mining": ["Mining pool protocol"],
    "upload.http": ["Exfiltration::Large_Upload"], "upload.tls": ["Exfiltration::Large_Upload"],
    "upload.ftp": ["Exfiltration::Large_Upload"],
    "upload.slices": ["Exfiltration::Large_Upload", "HTTP::Beacon"],
    "flood.syn": ["DoS::Flood"], "flood.udp": ["DoS::Flood"], "flood.http": ["DoS::Failing_Server"],
    "requests.slow": ["DoS::Slow_Requests"], "amplification.dns": ["DoS::Amplification"],
    "amplification.ntp": ["DoS::Amplification"],
    "web.attack": [
        "SQL injection in a URI", "SQL injection in a request body", "Directory traversal in a URI",
        "Script in a URI", "Shell command in a CGI request", "PHP code in a request body",
        "JNDI lookup in a request header"],
    "web.scan": ["Scanner sqlmap"], "web.wordlist": ["HTTP::Path_Guessing"],
    "shares.program": ["Files::Executable_Transfer", "SMB::Program_On_Admin_Share"],
    # Its times are those of a beacon. Only a list of known programs can tell.
    "harmless.update-check": ["HTTP::Beacon"],
}
# Refused logins that SwiftFlow does not report, or cannot see.
BY_SESSIONS = {"ssh": "SSH::Password_Guessing", "mysql": "Database::Password_Guessing",
               "postgres": "Database::Password_Guessing"}
Alert = collections.namedtuple("Alert", "time hosts rule")


def seconds(value):
    try:
        return float(value)
    except ValueError:
        # Suricata writes offsets without a colon.
        return datetime.datetime.strptime(value.replace("Z", "+0000"), "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()


def alerts_in(path):
    """Yield the alerts of one file, whatever its format is."""
    columns = None
    for line in pathlib.Path(path).read_text().splitlines():
        if line.startswith("{"):
            row = json.loads(line)
            if row.get("event_type", "alert") != "alert":
                continue
        elif line.startswith("#fields\t"):
            columns = line.split("\t")[1:]
            continue
        elif line.startswith("#") or not line:
            continue
        elif columns is None:
            columns = line.split("\t")
            continue
        else:
            row = dict(zip(columns, line.split("\t")))

        def first(*names):
            return next((row[name] for name in names if row.get(name) not in (None, "", "-")), None)

        rule = first("note", "message", "msg") or (row.get("alert") or {}).get("signature")
        time = first("ts", "timestampSeconds", "timestamp")
        if rule is None or time is None:
            sys.exit(f"{path} has a line without a rule or a time: {line[:200]}")
        hosts = first("id.orig_h", "src", "sourceAddress", "src_ip"), first(
            "id.resp_h", "dst", "destinationAddress", "dest_ip")
        yield Alert((seconds(time) - EPOCH) * 1e6, hosts, rule)


class Truth:
    def __init__(self, flows):
        self.flows = collections.defaultdict(list)
        for flow in flows:
            entry = flow["firstMicrosecond"], flow["lastMicrosecond"], flow.get("incident", 0)
            for hosts in ((flow["client"], flow["server"]), (flow["client"], None), (flow["server"], None)):
                self.flows[frozenset(hosts)].append(entry)
        for items in self.flows.values():
            items.sort()

    def incident(self, alert):
        """The incident of an alert, 0 for the background, or None if no flow fits."""
        items = self.flows.get(frozenset(alert.hosts), [])
        # A clock with microseconds can round down.
        place = bisect.bisect_right(items, (alert.time + 2, float("inf"), 0))
        for first, last, incident in reversed(items[max(0, place - 1000) : place]):
            if last + 2 >= alert.time:
                return incident
        if place and items[place - 1][1] + GRACE >= alert.time:
            return items[place - 1][2]
        return None


def score(labels, flows, alerts):
    truth = Truth(flows)
    incidents = {label["incident"]: collections.Counter() for label in labels}
    kinds = {label["incident"]: label["isAttack"] for label in labels}
    rules = collections.defaultdict(collections.Counter)
    for alert in alerts:
        incident = truth.incident(alert)
        if incident:
            incidents[incident][alert.rule] += 1
            rules[alert.rule]["attack" if kinds[incident] else "harmless"] += 1
        else:
            rules[alert.rule]["background" if incident == 0 else "unmatched"] += 1
    attacks = [number for number, isAttack in kinds.items() if isAttack]
    harmless = [number for number, isAttack in kinds.items() if not isAttack]
    return {
        "attacks": len(attacks), "attacksNoticed": sum(bool(incidents[number]) for number in attacks),
        "harmless": len(harmless), "harmlessAlerted": sum(bool(incidents[number]) for number in harmless),
        "backgroundFlows": sum("incident" not in flow for flow in flows),
        "backgroundAlerts": sum(rule["background"] for rule in rules.values()),
        "unmatchedAlerts": sum(rule["unmatched"] for rule in rules.values()),
        "incidents": [
            {"incident": label["incident"], "kind": label["kind"], "isAttack": label["isAttack"],
             "techniques": label["techniques"], "rules": dict(incidents[label["incident"]].most_common())}
            for label in labels],
        "rules": {name: dict(rules[name]) for name in sorted(rules)},
    }


def show(result):
    lines = []
    for item in result["incidents"]:
        rules = ", ".join(f"{name} ({count})" for name, count in item["rules"].items())
        lines.append(f"  {item['incident']:3} {item['kind']:24} {rules or '-'}")
    lines.append("Rules, with their alerts for attacks, harmless incidents and the background:")
    for name, counts in result["rules"].items():
        numbers = [counts.get(part, 0) for part in ("attack", "harmless", "background")]
        lines.append(f"  {name:45} " + " ".join(f"{number:7}" for number in numbers))
    lines.append(
        f"{result['attacksNoticed']} of {result['attacks']} attacks raised an alert, and "
        f"{result['harmlessAlerted']} of {result['harmless']} harmless incidents. "
        f"{result['backgroundAlerts']} alerts belong to the {result['backgroundFlows']} other flows"
        + (f", and {result['unmatchedAlerts']} to none" if result["unmatchedAlerts"] else ""))
    return "\n".join(lines)


def load(path):
    return [json.loads(line) for line in pathlib.Path(path).read_text().splitlines()]


def predict(flows):
    """The notices of SwiftBeat's sample policy that follow from the flows alone."""
    counts = collections.Counter()
    silent, missing = collections.Counter(), collections.Counter()
    for flow in flows:
        client = flow["client"]
        # A probe without SYN is no attempt to connect, and is marked as edited.
        silence = flow["ending"] == "unanswered" and not flow["edited"]
        if silence or flow["transport"] == "udp" and not flow["fromServer"]["packets"]:
            counts["Conn::Half_Open"] += 1
            silent[client] += 1
            counts["Scan::Address_Scan"] += silent[client] >= 5
        for item in flow["transactions"]:
            answer = item.get("response") or ""
            if item["kind"] == "dns" and answer.startswith("NXDOMAIN"):
                missing[client] += 1
                counts["DNS::Excessive_NXDOMAIN"] += missing[client] >= 10
            if item["kind"] == "http" and answer.startswith("5"):
                counts["HTTP::Server_Error"] += 1
            if item["kind"] == "tls" and "certificate.self-signed" in flow["behaviours"]:
                counts["SSL::Self_Signed_Cert"] += 1
    return counts


def undetected(labels, flows, result):
    """Where the alerts of the detection policy are not those of DETECTED."""
    differences = {}
    protocols = {flow["incident"]: flow.get("protocol") for flow in flows if "incident" in flow}
    for item in result["incidents"]:
        kind, number = item["kind"], item["incident"]
        wanted = DETECTED.get(kind, [])
        if kind == "password.guessing":
            wanted = [BY_SESSIONS.get(protocols[number], *wanted)]
        if sorted(item["rules"]) != sorted(wanted):
            differences[f"{number} {kind}"] = f"{sorted(item['rules'])} in place of {sorted(wanted)}"
    for part in ("backgroundAlerts", "unmatchedAlerts"):
        if result[part]:
            differences[part] = result[part]
    return differences


def save(program, path, arguments):
    with open(path, "w") as file:
        subprocess.run([program, *arguments], check=True, stdout=file, stderr=subprocess.DEVNULL)


def swiftbeat(bench, program, source):
    root = pathlib.Path(__file__).resolve().parents[1] / "Examples"
    source = pathlib.Path(source)
    results = {}
    with tempfile.TemporaryDirectory() as temporary:
        folder = pathlib.Path(temporary)
        for run, options in {
            "all": ["--incidents", root / "incidents-all.json"],
            "office": ["--incidents", root / "incidents-office.json", "--profile", root / "flows-roles.json",
                       "--count", "3000"],
        }.items():
            capture, truth, labels, notices, alerts = (
                folder / f"{run}.{end}" for end in ("pcap", "jsonl", "labels", "notices", "alerts"))
            subprocess.run([bench, "flows", *options, "--truth", truth, "--labels", labels, capture],
                           check=True, stdout=subprocess.DEVNULL)
            commands = {}
            for name in ("sample", "detect"):
                commands[f"{notices}-{name}"] = [
                    "notice", "-r", capture, "--policy", source / f"policy/{name}.policy"]
                commands[f"{alerts}-{name}"] = ["ids", "-r", capture, "-S", source / f"rules/{name}.rules", "--json"]
            with concurrent.futures.ThreadPoolExecutor() as pool:
                list(pool.map(lambda item: save(program, *item), commands.items()))
            capture.unlink()
            flows, incidents = load(truth), load(labels)
            for name in ("sample", "detect"):
                result = score(incidents, flows, [
                    alert for path in (notices, alerts) for alert in alerts_in(f"{path}-{name}")])
                results[f"{run} with {name}.policy and {name}.rules"] = result
                if name == "detect":
                    result["differences"] = undetected(incidents, flows, result)
                    continue
                result["differences"] = {}
                for rule, count in predict(flows).items():
                    raised = sum(result["rules"].get(rule, {}).values())
                    if raised != count:
                        result["differences"][rule] = f"{raised} notices in place of {count}"
    return results


def test():
    """Known alerts in every format must give known numbers."""
    def flow(client, server, first, last, incident=None):
        row = {"client": client, "server": server, "firstMicrosecond": first, "lastMicrosecond": last}
        return {**row, "incident": incident} if incident else row
    flows = [flow("a", "b", 0, 10, 1), flow("a", "b", 1000, 2000), flow("c", "b", 500, 900, 2),
             flow("d", "b", 0, 99, 3)]
    labels = [{"incident": 1, "kind": "x", "isAttack": True, "techniques": ["T1"]},
              {"incident": 2, "kind": "y", "isAttack": False, "techniques": []},
              {"incident": 3, "kind": "z", "isAttack": True, "techniques": []}]
    files = {
        "zeek.log": "#separator \\x09\n#fields\tts\tid.orig_h\tid.resp_h\tnote\tsrc\n"
                    f"{EPOCH}.000005\ta\tb\tR1\ta\n{EPOCH}.001500\t-\t-\tR1\ta\n",
        "swiftbeat.log": f"ts\tnote\tmsg\tuid\tsrc\tdst\n{EPOCH}.000700\tR2\ttext\tC1\tc\tb\n",
        "ids.jsonl": json.dumps({"message": "R3", "timestampSeconds": EPOCH + 0.0015, "sourceAddress": "b",
                                 "destinationAddress": "a"}) + "\n",
        "eve.json": json.dumps({"event_type": "flow", "timestamp": "x"}) + "\n" + json.dumps(
            {"event_type": "alert", "timestamp": "2023-11-14T22:13:20.000100+0000", "src_ip": "q", "dest_ip": "b",
             "alert": {"signature": "R4"}}) + "\n",
    }
    with tempfile.TemporaryDirectory() as name:
        found = []
        for path, text in files.items():
            (pathlib.Path(name) / path).write_text(text)
            found += alerts_in(pathlib.Path(name) / path)
    result = score(labels, flows, found)
    assert result["rules"] == {
        "R1": {"attack": 1, "background": 1}, "R2": {"harmless": 1}, "R3": {"background": 1}, "R4": {"unmatched": 1},
    }, result["rules"]
    assert (result["attacksNoticed"], result["attacks"], result["harmlessAlerted"]) == (1, 2, 1), result
    print("The scores of known alerts are right")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("files", nargs="*")
    parser.add_argument("--swiftbeat", nargs=3)
    parser.add_argument("--test", action="store_true")
    parser.add_argument("--json", action="store_true")
    options = parser.parse_args()
    if options.test:
        return test()
    if options.swiftbeat:
        results = swiftbeat(*options.swiftbeat)
    elif len(options.files) >= 3:
        labels, flows, *paths = options.files
        results = {"alerts": score(load(labels), load(flows), [alert for path in paths for alert in alerts_in(path)])}
    else:
        parser.error("give labels, flows and alerts")
    if options.json:
        print(json.dumps(results, indent=2))
    else:
        for run, result in results.items():
            print(f"{run}:\n{show(result)}")
            if options.swiftbeat:
                print("The notices are as expected" if not result["differences"]
                      else f"DIFFERENT: {result['differences']}")
    sys.exit(any(result.get("differences") for result in results.values()))


if __name__ == "__main__":
    main()
