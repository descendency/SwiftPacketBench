#!/usr/bin/env python3
"""Check flows that belong together, and the activity of host groups.

Usage: FlowLinks.py profile.json flows.pcap flows.jsonl
       FlowLinks.py swift-packet-bench

CheckFlows.py reads single flows. This program reads what lies between them. Every connection after
a lookup must go to an address from the answer, start after it, and give the same name in its
request or handshake. The numbers of lookups, further connections, roles and hours must agree with
the profile within the range of chance. The second form checks the examples, one of them over a
whole day, and then damages records to prove that this program notices.
"""

import collections
import json
import math
import pathlib
import struct
import subprocess
import sys
import tempfile

import dns.message
import dns.rdatatype

import CheckFlows
from CheckFlows import Mismatch, check

START = 22 * 3600 + 13 * 60 + 20


def server_name(data):
    """The host in a TLS ClientHello, or in the first HTTP request."""
    if data[:1] == b"\x16":
        # Handshake messages can continue in further records.
        hello = b""
        place = 0
        while place + 5 <= len(data) and data[place] == 0x16:
            size = struct.unpack("!H", data[place + 3 : place + 5])[0]
            hello += data[place + 5 : place + 5 + size]
            place += 5 + size
        place = 38
        place += 1 + hello[place]
        place += 2 + struct.unpack("!H", hello[place : place + 2])[0]
        place += 1 + hello[place]
        end = place + 2 + struct.unpack("!H", hello[place : place + 2])[0]
        place += 2
        while place < end:
            kind, size = struct.unpack("!HH", hello[place : place + 4])
            if kind == 0:
                return hello[place + 9 : place + 4 + size].decode()
            place += 4 + size
        return None
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    lines = head.split("\r\n")
    # The target of a tunnel is another host.
    if not lines[0].endswith(("HTTP/1.1", "HTTP/1.0")) or lines[0].startswith("CONNECT"):
        return None
    return next((line[6:] for line in lines[1:] if line.lower().startswith("host: ")), None)


def answers(flow):
    """The question and the addresses of a lookup, with the time of the answer."""
    truth = flow.truth
    data = {False: b"", True: b""}
    for packet in flow.packets:
        data[packet.server] += packet.payload
    skip = 2 if truth["transport"] == "tcp" else 0
    query, reply = (dns.message.from_wire(data[side][skip:]) for side in (False, True))
    check(query.id == reply.id, "the answer has another number")
    kind = dns.rdatatype.A if "." in truth["client"] else dns.rdatatype.AAAA
    question = reply.question[0]
    check(question.rdtype == kind and query.question == reply.question, "another question")
    found = {
        record.address for rrset in reply.answer
        if rrset.rdtype == kind and rrset.name == question.name for record in rrset}
    time = max(packet.time for packet in flow.packets if packet.server and packet.payload)
    return question.name.to_text(omit_final_dot=True), found, time


def within(count, total, percent, name):
    """Five standard deviations allow for chance but not for a wrong rate."""
    share = percent / 100
    spread = 5 * math.sqrt(max(share * (1 - share), 0.001) * total) + 1
    check(abs(count - total * share) <= spread,
          f"{name}: {count} of {total} are far from {percent}%")


def check_visits(flows, services):
    """Return the number of proven links."""
    visits = collections.defaultdict(list)
    for flow in flows:
        if "visit" in flow.truth:
            visits[flow.truth["visit"]].append(flow)
    asked, used = collections.Counter(), collections.Counter()
    further = collections.Counter()
    proven = collections.Counter()
    for number, members in visits.items():
        try:
            check(len({flow.truth["client"] for flow in members}) == 1, "several clients")
            parts = collections.defaultdict(list)
            for flow in members:
                parts[flow.truth.get("part")].append(flow)
            check(len(parts["first"]) == 1, "not one first connection")
            first = parts["first"][0]
            name = first.truth["name"]
            links = {link["service"]: link for link in services[name].get("before", [])}
            lookups = [(flow, *answers(flow)) for flow in parts["lookup"]]
            for flow in parts["before"]:
                check(flow.truth["name"] in links, "an unknown flow comes first")
                check(flow.truth["lastMicrosecond"] < first.truth["firstMicrosecond"],
                      "a connection starts before its preparation ends")
                proven["prepared"] += 1
            for link in links.values():
                if link["service"] in {flow.truth["name"] for flow in parts["before"]}:
                    used[name, link["service"]] += 1
                asked[name, link["service"]] += 1
            taken = set()
            for flow in parts["first"] + parts["further"]:
                truth = flow.truth
                check(truth["name"] == name, "a visit mixes services")
                if truth["part"] == "further":
                    further[name] += 1
                    check(truth["firstMicrosecond"] >= first.truth["firstMicrosecond"],
                          "a further connection starts first")
                found = [
                    item for item in lookups
                    if truth["server"] in item[2] and item[3] < truth["firstMicrosecond"]]
                if not found:
                    continue
                taken.update(id(item[0]) for item in found)
                proven["looked up"] += 1
                if truth["transport"] != "tcp":
                    continue
                sent = b"".join(packet.payload for packet in flow.packets if not packet.server)
                host = server_name(sent) if truth.get("protocol") in ("http", "tls", "h2") else None
                if host:
                    check(host == found[0][1], f"asks {host} after a lookup of {found[0][1]}")
                    proven["same name"] += 1
            check(len(taken) == len(lookups), "a lookup without its connection")
            for flow, *_ in lookups:
                used[name, flow.truth["name"], "dns"] += 1
        except Mismatch as error:
            raise Mismatch(f"visit {number}: {error}") from error
    for name, service in services.items():
        for link in service.get("before", []):
            total = asked[name, link["service"]]
            count = used[name, link["service"]]
            if (name, link["service"], "dns") in used:
                # Further connections that choose a server again need a lookup of their own, even
                # if they find the same one.
                again = 100 - service.get("visit", {}).get("sameServerPercent", 100)
                total += round(further[name] * again / 100)
                count = used[name, link["service"], "dns"]
            if total >= 30:
                within(count, total, link["percent"], f"{name} after {link['service']}")
    return proven


def check_roles(flows, profile):
    """Compare the flows of each role and hour with the weights."""
    roles = profile.get("roles")
    if not roles:
        return 0
    leaders = [flow.truth for flow in flows if flow.truth.get("part") in (None, "first")]
    first = 0
    ranges = {}
    for role in roles:
        ranges[role["name"]] = range(first, first + role["clients"])
        first += role["clients"]
    clients = {}
    for truth in leaders:
        parts = truth["client"].split(".")
        if len(parts) == 4:
            place = int(parts[2]) * 250 + int(parts[3]) - 1
            check(place in ranges[truth["role"]], f"{truth['client']} is not in {truth['role']}")
            clients.setdefault(truth["role"], collections.Counter())[place] += 1
    weights = {service["name"]: service["weight"] for service in profile["services"]}
    even = [1] * 24
    for role in roles:
        mine = [truth for truth in leaders if truth["role"] == role["name"]]
        within(len(mine), len(leaders), 100 * role["weight"] / sum(r["weight"] for r in roles), role["name"])
        own = {name: role.get("services", {}).get(name, weight) for name, weight in weights.items()}
        counts = collections.Counter(truth["name"] for truth in mine)
        for name, weight in own.items():
            within(counts[name], len(mine), 100 * weight / sum(own.values()), f"{role['name']} {name}")
        hours = role.get("hours", profile.get("hours", even))
        offset = START + 60 * profile.get("utcOffsetMinutes", 0)
        times = [int(truth["firstMicrosecond"] / 1e6 + offset) % 86400 // 3600 for truth in mine]
        # Only whole days have every hour equally often.
        if max(truth["firstMicrosecond"] for truth in leaders) > 0.9 * 86400e6:
            seen = collections.Counter(times)
            busiest = max(range(24), key=lambda hour: hours[hour])
            check(max(hours) == min(hours) or seen[busiest] > 2 * seen[hours.index(min(hours))],
                  f"{role['name']}: the busy hour is not busy")
    return len(roles)


def verify(profile_path, capture, truth_path):
    with open(profile_path) as file:
        profile = json.load(file)
    with open(truth_path) as file:
        truths = [json.loads(line) for line in file]
    flows, _ = CheckFlows.assign(capture, truths)
    services = {service["name"]: service for service in profile["services"]}
    proven = check_visits(flows, services)
    roles = check_roles(flows, profile)
    text = ", ".join(f"{count} {name}" for name, count in sorted(proven.items()))
    return f"Links match: {text}. {roles} roles match"


def damage(profile, capture, truth):
    """Each wrong record must fail."""
    rows = [json.loads(line) for line in truth.read_text().splitlines()]
    lookups = [row for row in rows if row.get("part") == "lookup"]

    def other_server(row):
        row["visit"], other["visit"] = other["visit"], row["visit"]

    def late(row):
        row["part"] = "further"

    def lost(row):
        row["visit"] = 1 << 40

    for number, change in enumerate((other_server, late, lost) * 3):
        row, other = lookups[number], lookups[-1 - number]
        before = json.dumps(row), json.dumps(other)
        change(row)
        bad = truth.with_name("bad.jsonl")
        bad.write_text("".join(json.dumps(item) + "\n" for item in rows))
        try:
            verify(profile, capture, bad)
        except (Mismatch, LookupError):
            row.update(json.loads(before[0]))
            other.update(json.loads(before[1]))
            continue
        raise Mismatch(f"damage {number} was not noticed")
    return "All 9 damaged copies were rejected"


def examples(bench):
    root = pathlib.Path(__file__).resolve().parents[1] / "Examples"
    with tempfile.TemporaryDirectory() as name:
        folder = pathlib.Path(name)
        for run, count in (("browsing", 400), ("roles", 1000)):
            profile = root / f"flows-{run}.json"
            capture, truth = folder / f"{run}.pcap", folder / f"{run}.jsonl"
            subprocess.run([bench, "flows", "--profile", profile, "--count", str(count), "--truth",
                            truth, capture], check=True, stdout=subprocess.DEVNULL)
            print(f"{run}: {verify(profile, capture, truth)}")
            if run == "browsing":
                print(damage(profile, capture, truth))
        # A day has too many bytes for a file, and its hours need none.
        profile, truth = root / "flows-roles.json", folder / "day.jsonl"
        subprocess.run([bench, "flows", "--profile", profile, "--count", "20000", "--truth", truth],
                       check=True, stdout=subprocess.DEVNULL)
        with open(truth) as file:
            flows = [CheckFlows.Flow(json.loads(line)) for line in file]
        with open(profile) as file:
            print(f"day: {check_roles(flows, json.load(file))} roles match over {len(flows)} flows")


def main():
    if len(sys.argv) not in (2, 4):
        sys.exit(__doc__)
    try:
        if len(sys.argv) == 2:
            examples(sys.argv[1])
        else:
            print(verify(*sys.argv[1:]))
    except Mismatch as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
