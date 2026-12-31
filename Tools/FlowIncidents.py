#!/usr/bin/env python3
"""Prove labelled incidents from the bytes of their packets.

Usage: FlowIncidents.py flows.pcap flows.jsonl labels.jsonl
       FlowIncidents.py swift-packet-bench [attack.json]

CheckFlows.py reads single flows. This program reads what they form together: which ports, names or
users an incident tries, how regular it is, and who takes part. It recomputes every measure of a
label from the packets. The second form generates one incident of each kind. It then holds the
flows of each against the rules of every other kind, since a label that fits two kinds would say
little, and damages labels to prove that this program notices. attack.json is the ATT&CK data of
MITRE from https://github.com/mitre/cti. With it, technique numbers are looked up and counted.
"""

import base64
import collections
import json
import pathlib
import re
import statistics
import subprocess
import sys
import tempfile

import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype

import CheckFlows
import FlowDirectory
import FlowSecrets
from CheckFlows import ACK, FIN, PSH, RST, SYN, Mismatch, check

URG = 32
INSIDE = "10."


class View:
    """One flow without the claims of the generator, except the secrets that decrypt it."""

    def __init__(self, flow):
        truth = flow.truth
        self.flow, self.packets = flow, flow.packets
        self.udp = truth["transport"] == "udp"
        self.client, self.server = truth["client"], truth["server"]
        self.port = truth["serverPort"]
        self.keys = truth.get("keyLog", [])
        self.start, self.end = flow.packets[0].time, flow.packets[-1].time
        self.up = b"".join(packet.payload for packet in flow.packets if not packet.server)
        self.down = b"".join(packet.payload for packet in flow.packets if packet.server)
        self.flags = [(packet.server, packet.flags) for packet in flow.packets]
        self.known = {}

    def once(self, name, make):
        """Keep what is slow to read. A failure repeats itself."""
        if name not in self.known:
            try:
                self.known[name] = make(), None
            except (Mismatch, FlowSecrets.Bad, LookupError, ValueError, dns.exception.DNSException) as error:
                self.known[name] = None, Mismatch(f"no {name}: {error}")
        value, error = self.known[name]
        if error:
            raise error
        return value

    def web(self):
        """Method, path, fields and body of the request, and the status and body of the answer."""
        def make():
            head, _, body = self.up.partition(b"\r\n\r\n")
            first, *lines = head.decode().split("\r\n")
            method, path, version = first.split(" ")
            check(version == "HTTP/1.1", "another protocol")
            fields = {name.lower(): value for name, value in (line.split(": ", 1) for line in lines)}
            check(int(fields.get("content-length", 0)) == len(body), "the body has another length")
            answer, _, content = self.down.partition(b"\r\n\r\n")
            return method, path, fields, body, int(answer.split()[1]), content
        return self.once("HTTP", make)

    def names(self):
        """Name, type, code and answers of a lookup."""
        def make():
            check(self.udp, "not a datagram")
            query, reply = dns.message.from_wire(self.up), dns.message.from_wire(self.down)
            check(query.id == reply.id and reply.flags & dns.flags.QR, "no answer")
            question = query.question[0]
            return (question.name.to_text(omit_final_dot=True), dns.rdatatype.to_text(question.rdtype),
                    dns.rcode.to_text(reply.rcode()), [record for rrset in reply.answer for record in rrset])
        return self.once("DNS", make)

    def secrets(self, kind):
        def make():
            opening = b"SSH-2.0-" if kind == "ssh" else b"\x16\x03"
            check(self.up.startswith(opening), "another opening")
            read = FlowSecrets.check_ssh if kind == "ssh" else FlowSecrets.check_tls
            return read(*CheckFlows.streams(self.flow), self.keys)
        return self.once(kind, make)

    def tls_name(self):
        return self.secrets("tls")[1][0]["request"]

    def kerberos(self):
        """The kinds of the messages with their bytes."""
        def make():
            result = []
            for data in (self.up, self.down):
                check(len(data) > 4 and int.from_bytes(data[:4], "big") == len(data) - 4, "not one message")
                result.append((data[4], data[4:]))
            check(result[0][0] in (0x6A, 0x6C) and result[1][0] in (0x6B, 0x6D, 0x7E), "another message")
            return result
        return self.once("Kerberos", make)


def ports_tried(views, udp=False):
    check(len({view.client for view in views}) == 1, "a scan comes from one host")
    check(all(view.udp == udp for view in views), "another transport")
    per_host = collections.Counter(view.server for view in views)
    ports = {view.port for view in views}
    check(max(per_host.values()) >= 10 and len(ports) >= 10, "few ports")
    check(len({(view.server, view.port) for view in views}) == len(views), "a port is tried twice")
    return len(ports)


def only(counts, **more):
    """The measures that are above zero."""
    return {name: count for name, count in {**counts, **more}.items() if count}


def tcp_state(view):
    """What a probe found out."""
    server = [flags for side, flags in view.flags if side]
    if not server:
        return "silent"
    if server[0] & RST:
        check(len(server) == 1 and len(view.packets) == 2, "traffic follows a refusal")
        return "refused"
    check(server[0] == SYN | ACK, "an unusual answer")
    return "open"


def scan(first, half_open=False):
    def prove(views):
        ports = ports_tried(views)
        counts = collections.Counter()
        for view in views:
            state = tcp_state(view)
            counts[state] += 1
            check(view.flags[0][1] == first and not view.up and not view.down, "not a probe")
            client = [flags for side, flags in view.flags if not side]
            if state == "open":
                check(client[1:] == ([RST] if half_open else [ACK, RST | ACK]), "another end")
            elif first != SYN:
                check(len(client) == 1, "a repeated probe")
        if first == SYN:
            check(half_open or counts["open"], "nothing shows that connections are completed")
            check(not half_open or counts["open"], "nothing shows half-open connections")
        else:
            check(counts["refused"] and not counts["open"], "no closed port answers")
        return only(counts, ports=ports)
    return prove


def scan_udp(views):
    ports = ports_tried(views, udp=True)
    counts = collections.Counter("open" if view.down else "silent" for view in views)
    check(counts["silent"] > counts["open"], "most ports answer")
    return only(counts, ports=ports)


def sweep(views):
    check(len({view.client for view in views}) == 1 and len({view.port for view in views}) == 1, "not one port")
    hosts = {view.server for view in views}
    check(len(hosts) >= 10 and len(hosts) == len(views), "few hosts")
    check(not any(view.up or view.udp for view in views), "data flows")
    return only(collections.Counter(map(tcp_state, views)))


def one_pair(views):
    check(len({(view.client, view.server) for view in views}) == 1, "several hosts")


def refusal(view):
    """Whether a login fails, in any protocol."""
    if view.up.startswith(b"SSH-"):
        seen, _ = view.secrets("ssh")
        return "auth.failure" in seen and "auth.success" not in seen
    if view.port == 88:
        return view.kerberos()[1][0] == 0x7E and b"\xa6\x03\x02\x01\x18" in view.kerberos()[1][1]
    if view.up[:4] in (b"GET ", b"POST"):
        return view.web()[4] == 401 and "authorization" in view.web()[2]
    signs = {
        21: rb"^530 |\n530 ", 25: rb"\n535 ", 110: rb"\n-ERR", 143: rb"\n\w+ NO ", 389: rb"\x61.\x0a\x01\x31",
        445: rb"\xfeSMB.{4}\x6d\x00\x00\xc0\x01\x00", 3306: rb"\xff\x15\x04#28000", 5432: rb"C28P01\0",
        6379: rb"-WRONGPASS ",
    }
    return view.port in signs and re.search(signs[view.port], view.down, re.S) is not None


def basic(view):
    """User and password of a web login."""
    kind, _, secret = view.web()[2]["authorization"].partition(" ")
    check(kind == "Basic", "another login")
    return base64.b64decode(secret).decode().split(":")


def user(view):
    """The client name, which has type 1."""
    return re.search(rb"\xa0\x03\x02\x01\x01\xa1.\x30.\x1b.([a-z]+\d*)", view.kerberos()[0][1], re.S)[1]


def guessing(views):
    one_pair(views)
    check(len(views) >= 5 and all(map(refusal, views)), "a login succeeds")
    if views[0].port == 80:
        check(len({basic(view)[0] for view in views}) == 1, "several users")
        check(len({basic(view)[1] for view in views}) == len(views), "a password twice")
    if views[0].port == 88:
        check(len({user(view) for view in views}) == 1, "several users")
    return {"failures": len(views)}


def spraying(views):
    one_pair(views)
    check(len(views) >= 10 and all(map(refusal, views)), "a login succeeds")
    if views[0].port == 88:
        users = {user(view) for view in views}
    else:
        users = {basic(view)[0] for view in views}
        check(len({basic(view)[1] for view in views}) == 1, "several passwords")
    check(len(users) == len(views), "a user twice")
    return {"failures": len(views), "users": len(users)}


def accounts(views):
    one_pair(views)
    codes = collections.Counter()
    for view in views:
        (asked, _), (answered, reply) = view.kerberos()
        check(asked == 0x6A and answered == 0x7E, "not a refused login")
        codes["unknown" if b"\xa6\x03\x02\x01\x06" in reply else "found"] += 1
    check(codes["unknown"] > codes["found"], "most users exist")
    users = {user(view) for view in views}
    check(len(users) == len(views) >= 10, "few users")
    return only(codes, users=len(users))


def survey(views):
    one_pair(views)
    searches = 0
    for view in views:
        check(view.port == 389, "another service")
        flow = CheckFlows.Flow({"transport": "tcp"})
        flow.packets = view.packets
        found = view.once("LDAP", lambda: FlowDirectory.check_directory("ldap", flow, []))[1]
        mine = [item for item in found if item["request"].startswith("SEARCH")]
        searches += len(mine)
        for word in (b"person", b"group", b"computer", b"servicePrincipalName", b"adminCount"):
            check(word in view.up, f"no search for {word}")
        check(len(view.down) > 20 * len(view.up), "small answers")
    return {"searches": searches}


def wide(text):
    return text.encode("utf-16-le")


def shares(views):
    check(len({view.client for view in views}) == 1, "several sources")
    hosts = {view.server for view in views}
    check(len(hosts) >= 5, "few hosts")
    for view in views:
        check(wide("IPC$") in view.up and wide("srvsvc") in view.up and b"MZ" not in view.up, "no server service")
    return {}


def deploy(views):
    check(len({view.client for view in views}) == 1, "several sources")
    for view in views:
        places = [view.up.find(part) for part in (wide("ADMIN$"), wide("update.exe"), b"MZ\0\0", wide("svcctl"))]
        check(-1 not in places and places == sorted(places), "no program and service manager")
    return {}


def zone(views):
    check(len({view.client for view in views}) == 1, "several sources")
    counts = collections.Counter()
    for view in views:
        check(view.port == 53 and not view.udp, "not DNS over TCP")
        query, reply = (dns.message.from_wire(data[2 : 2 + int.from_bytes(data[:2], "big")])
                        for data in (view.up, view.down))
        if reply.rcode() == dns.rcode.REFUSED:
            counts["refused"] += 1
        else:
            check(query.question[0].rdtype == dns.rdatatype.AXFR and len(view.down) > 1000, "no transfer")
            counts["transfers"] += 1
    check(counts["transfers"], "no transfer")
    return only(counts)


def addresses(views):
    one_pair(views)
    for view in views:
        check(view.port == 25 and view.up.count(b"VRFY ") >= 3 and b"EXPN " in view.up
              and b"MAIL FROM" not in view.up, "no search for addresses")
    return {}


def weak_tickets(kinds, pattern, name, least):
    def prove(views):
        one_pair(views)
        found = set()
        for view in views:
            (asked, query), (answered, reply) = view.kerberos()
            check((asked, answered) == kinds, "another message")
            # The client's part or the ticket has cipher 23, which is RC4.
            check(b"\xa0\x03\x02\x01\x17" in reply, "a strong cipher")
            found.add(re.search(pattern, query)[0])
            # Padata type 2 would prove that the client knows the password.
            check(asked == 0x6C or b"\xa1\x03\x02\x01\x02\xa2" not in query, "a proof of the password")
        check(len(found) == len(views) >= least, f"few {name}")
        return {name: len(found)}
    return prove


def regular(views, least=10):
    """Equal waits, with some chance."""
    one_pair(views)
    check(len(views) >= least, "few connections")
    starts = [view.start for view in views]
    gaps = [b - a for a, b in zip(starts, starts[1:])]
    mean = statistics.mean(gaps)
    check(mean >= 1_000_000 and statistics.pstdev(gaps) < 0.15 * mean, "irregular times")
    sizes = [len(view.up) for view in views]
    check(max(sizes) - min(sizes) <= 0.1 * max(sizes), "different sizes")


def beacon_http(views):
    regular(views)
    check(len({view.web()[1] for view in views}) == 1, "several pages")
    for view in views:
        check(view.web()[0] == "GET" and "MSIE" in view.web()[2]["user-agent"], "no old browser")
    return {}


def signs_itself(view):
    return "certificate.self-signed" in view.secrets("tls")[0]


def beacon_tls(views):
    regular(views)
    check(all(map(signs_itself, views)) and len({view.tls_name() for view in views}) == 1, "an ordinary certificate")
    return {}


def beacon_dns(views):
    regular(views)
    found = [view.names() for view in views]
    check(all(kind == "TXT" and answers for _, kind, _, answers in found), "no text")
    check(len({name.split(".", 1)[1] for name, *_ in found}) == 1, "several domains")
    return {}


def tunnel(views):
    one_pair(views)
    found = [view.names() for view in views]
    names = {name for name, *_ in found}
    check(len(names) == len(views) >= 10 and min(map(len, names)) >= 120, "short or repeated names")
    check(all(kind == "TXT" for _, kind, *_ in found), "no text")
    check(len({name.split(".", 3)[3] for name in names}) == 1, "several domains")
    return {"names": len(names)}


def missing_share(found):
    counts = collections.Counter("missing" if code == "NXDOMAIN" else "found" for _, _, code, _ in found)
    check(counts["missing"] > 4 * counts["found"], "most names exist")
    return counts


def generated(views):
    one_pair(views)
    found = [view.names() for view in views]
    names = {name for name, *_ in found}
    check(len(names) == len(views) >= 10, "few names")
    check(all(re.fullmatch(r"[a-z]{12,20}\.test", name) for name in names), "no random names")
    return only(missing_share(found), names=len(names))


def block_list(views):
    one_pair(views)
    found = [view.names() for view in views]
    names = {name for name, *_ in found}
    check(all(re.fullmatch(r"(\d{1,3}\.){4}list\.example\.test", name) for name in names), "no addresses")
    return only(missing_share(found), names=len(names))


def long_names(views):
    one_pair(views)
    found = [view.names() for view in views]
    names = {name for name, *_ in found}
    check(all(".storage." in name and kind == "A" and answers for name, kind, _, answers in found), "no storage")
    check(max(map(len, names)) < 120 and min(map(len, names)) > 60, "names of another size")
    return {"names": len(names)}


def unusual_port(views):
    usual = {"ssh": 22, "http": 80}
    for view in views:
        kind = "ssh" if view.up.startswith(b"SSH-") else "http" if view.web() else None
        check(view.port != usual[kind] and view.port not in (8000, 8080), "a usual port")
    return {}


def knocking(views):
    one_pair(views)
    check(len(views) % 4 == 0, "an incomplete sequence")
    for place in range(0, len(views), 4):
        *knocks, last = views[place : place + 4]
        check([view.port for view in knocks] == [7000, 8000, 9000], "another order")
        check(all(tcp_state(view) == "silent" for view in knocks), "a knock is answered")
        check("auth.success" in last.secrets("ssh")[0], "no login follows")
    return {"knocks": len(views) // 4 * 3}


def program(views):
    for view in views:
        content = view.web()[5]
        check(content[:2] == b"MZ", "no program")
        place = int.from_bytes(content[60:64], "little")
        check(content[place : place + 4] == b"PE\0\0" and view.web()[1].endswith(".exe"), "no Windows program")
    return {}


def mining(views):
    results = 0
    for view in views:
        check(b"mining." in view.up, "another protocol")
        lines = [json.loads(line) for line in view.up.splitlines()]
        check([line["method"] for line in lines[:2]] == ["mining.subscribe", "mining.authorize"], "no login")
        jobs = {json.loads(line)["params"][0] for line in view.down.splitlines() if b"mining.notify\",\"params" in line}
        done = [line["params"][1] for line in lines if line["method"] == "mining.submit"]
        check(set(done) <= jobs, "a result without a job")
        results += len(done)
    check(results, "no result")
    return {"results": results}


def outward(views):
    for view in views:
        check(view.client.startswith(INSIDE) and not view.server.startswith(INSIDE), "stays inside")
        check(len(view.up) > 20 * len(view.down), "no upload")


def upload_http(views):
    outward(views)
    check(sum(len(view.up) for view in views) > 1_000_000, "a small upload")
    check(all(view.web()[0] == "POST" for view in views), "no upload")
    check(len(views) < 10, "many parts")
    return {}


def upload_tls(views):
    outward(views)
    check(sum(len(view.up) for view in views) > 1_000_000, "a small upload")
    check(all(view.secrets("tls") for view in views), "not encrypted")
    return {}


def upload_ftp(views):
    control = [view for view in views if view.port == 21]
    data = [view for view in views if view.port != 21]
    check(control and len(data) == sum(view.up.count(b"STOR ") for view in control), "a file without its connection")
    outward(data)
    check(sum(len(view.up) for view in data) > 1_000_000, "a small upload")
    return {}


def slices(views):
    regular(views)
    outward(views)
    check(len({len(view.web()[3]) for view in views}) == 1, "different parts")
    check(len(views[0].up) > 10_000, "small parts")
    return {}


def flood_syn(views):
    check(len({(view.server, view.port) for view in views}) == 1 and len(views) >= 100, "several targets")
    check(len({view.client for view in views}) >= 10, "few sources")
    states = collections.Counter()
    for view in views:
        check([flags for side, flags in view.flags if not side] == [SYN], "a connection continues")
        states["silent" if tcp_state(view) == "silent" else "answered"] += 1
    return only(states)


def flood_udp(views):
    check(len({(view.server, view.port) for view in views}) == 1 and len(views) >= 100, "several targets")
    check(all(view.udp and not view.down and len(view.up) >= 1000 for view in views), "no large datagrams")
    return {}


def flood_http(views):
    check(len({view.server for view in views}) == 1 and len({view.client for view in views}) >= 10, "few sources")
    span = (views[-1].start - views[0].start) / 1e6
    check(len(views) / span > 50, "slow")
    check(all(view.web()[1].startswith("/search?") for view in views), "cheap pages")
    return {}


def slow(views):
    for view in views:
        check(view.port == 80 and b"\r\n\r\n" not in view.up and not view.down, "a request ends")
        check(view.up.startswith(b"GET / HTTP/1.1\r\n") and view.end - view.start > 30_000_000, "not slow")
    check(max(view.start for view in views) < min(view.end for view in views), "not open together")
    return {}


def amplification(kind):
    def prove(views):
        check(len({view.client for view in views}) == 1 and len(views) >= 50, "several victims")
        up, down = (sum(map(len, data)) for data in zip(*((view.up, view.down) for view in views)))
        check(down > 10 * up, "small answers")
        for view in views:
            if kind == "dns":
                check(view.names()[1] == "ANY", "an ordinary question")
            else:
                check(view.port == 123 and view.up[0] & 7 == 7 and view.up[3] == 42, "no list of clients")
        return {}
    return prove


PATTERNS = [
    rb"%27%20OR%20", rb"UNION SELECT", rb"%2e%2e%2f%2e%2e%2f", rb"%3Cscript%3E", rb";id ", rb"<\?php", rb"\$\{jndi:",
]


def web_attack(views):
    one_pair(views)
    found = set()
    for view in views:
        view.web()
        mine = [number for number, pattern in enumerate(PATTERNS) if re.search(pattern, view.up)]
        check(len(mine) == 1, "no hostile input")
        found.add(mine[0])
    return {"patterns": len(found)}


def web_scan(views):
    one_pair(views)
    check(all(view.web()[2]["user-agent"].startswith("sqlmap/") for view in views) and len(views) >= 10, "no scanner")
    return {}


def paths(views, share):
    one_pair(views)
    counts = collections.Counter("missing" if view.web()[4] == 404 else "found" for view in views)
    names = {view.web()[1] for view in views}
    check(len(names) == len(views) >= 20 and share(counts["missing"] / len(views)), "another share is missing")
    return only(counts, paths=len(names))


def wordlist(views):
    return paths(views, lambda share: share > 0.9)


def crawler(views):
    check(views[0].web()[1] == "/robots.txt", "asks for no rules")
    check(all("Bot" in view.web()[2]["user-agent"] for view in views), "no name")
    return paths(views, lambda share: share < 0.1)


def backup(views):
    for view in views:
        check(view.client.startswith(INSIDE) and view.server.startswith(INSIDE), "leaves the network")
        check(view.web()[0] == "PUT" and "/backup/" in view.web()[1] and view.web()[4] == 200, "no backup")
    return {}


def monitoring(views):
    check(len({view.client for view in views}) == 1, "several sources")
    check(all(view.web()[1] == "/health" and view.web()[4] == 200 for view in views), "no health")
    return {}


def update_check(views):
    regular(views)
    check(all("Updater" in view.web()[2]["user-agent"] and json.loads(view.web()[5]) for view in views), "no version")
    return {}


def mistyped(views):
    one_pair(views)
    check(len({basic(view)[0] for view in views}) == 1, "several users")
    codes = [view.web()[4] for view in views]
    check(codes[-1] == 200 and set(codes[:-1]) == {401} and len(codes) <= 5, "no login after some errors")
    return {"failures": len(codes) - 1, "logins": 1}


def printer(views):
    for view in views:
        check(signs_itself(view) and view.server.startswith(INSIDE) and len(views) < 10, "no inside page")
    return {}


# Techniques come from https://attack.mitre.org.
KINDS = {
    "scan.syn": ("T1046", scan(SYN, half_open=True)),
    "scan.connect": ("T1046", scan(SYN)),
    "scan.fin": ("T1046", scan(FIN)),
    "scan.null": ("T1046", scan(0)),
    "scan.xmas": ("T1046", scan(FIN | PSH | URG)),
    "scan.udp": ("T1046", scan_udp),
    "sweep.hosts": ("T1018", sweep),
    "accounts.kerberos": ("T1087.002", accounts),
    "accounts.ldap": ("T1087.002 T1069.002", survey),
    "shares.list": ("T1135", shares),
    "dns.zone-transfer": ("T1590.002", zone),
    "mail.addresses": ("T1589.002", addresses),
    "password.guessing": ("T1110.001", guessing),
    "password.spraying": ("T1110.003", spraying),
    "tickets.service": ("T1558.003", weak_tickets((0x6C, 0x6D), rb"sql\d+\.example\.test:1433", "services", 5)),
    "tickets.login": ("T1558.004", weak_tickets((0x6A, 0x6B), rb"user\d+", "users", 3)),
    "beacon.http": ("T1071.001", beacon_http),
    "beacon.tls": ("T1071.001 T1573.002", beacon_tls),
    "beacon.dns": ("T1071.004", beacon_dns),
    "tunnel.dns": ("T1071.004 T1572 T1048.003", tunnel),
    "names.generated": ("T1568.002", generated),
    "port.unusual": ("T1571", unusual_port),
    "port.knocking": ("T1205.001", knocking),
    "download.program": ("T1105", program),
    "mining": ("T1496.001", mining),
    "upload.http": ("T1048.003", upload_http),
    "upload.tls": ("T1048.002", upload_tls),
    "upload.ftp": ("T1048.003", upload_ftp),
    "upload.slices": ("T1030 T1048.003", slices),
    "flood.syn": ("T1499.001", flood_syn),
    "flood.udp": ("T1498.001", flood_udp),
    "flood.http": ("T1499.002", flood_http),
    "requests.slow": ("T1499.002", slow),
    "amplification.dns": ("T1498.002", amplification("dns")),
    "amplification.ntp": ("T1498.002", amplification("ntp")),
    "web.attack": ("T1190", web_attack),
    "web.scan": ("T1595.002", web_scan),
    "web.wordlist": ("T1595.003", wordlist),
    "shares.program": ("T1021.002", deploy),
    "harmless.backup": ("", backup),
    "harmless.monitoring": ("", monitoring),
    "harmless.update-check": ("", update_check),
    "harmless.block-list": ("", block_list),
    "harmless.long-names": ("", long_names),
    "harmless.wrong-password": ("", mistyped),
    "harmless.crawler": ("", crawler),
    "harmless.self-signed": ("", printer),
}
WRONG = (Mismatch, FlowSecrets.Bad, LookupError, ValueError, TypeError, AttributeError, dns.exception.DNSException)


def check_label(label, views):
    kind = label["kind"]
    techniques, prove = KINDS[kind]
    check(label["techniques"] == techniques.split() and label["isAttack"] == bool(techniques), "other techniques")
    check(views, "no flows")
    views = sorted(views, key=lambda view: view.start)
    found = {
        "flows": len(views), "firstMicrosecond": views[0].start, "lastMicrosecond": max(view.end for view in views),
        "sources": sorted({view.client for view in views}), "targets": sorted({view.server for view in views}),
        "measures": {
            **prove(views), "uploadBytes": sum(len(view.up) for view in views),
            "downloadBytes": sum(len(view.down) for view in views)},
    }
    for name, value in found.items():
        check(label[name] == value, f"{name} is {str(value)[:200]}, expected {str(label[name])[:200]}")


def group(flows):
    incidents = collections.defaultdict(list)
    for flow in flows:
        if "incident" in flow.truth:
            incidents[flow.truth["incident"]].append(View(flow))
    return incidents


def load(path):
    return [json.loads(line) for line in pathlib.Path(path).read_text().splitlines()]


def verify(labels, incidents, names):
    check([label["incident"] for label in labels] == list(range(1, len(labels) + 1)), "wrong numbers")
    check(set(incidents) == {label["incident"] for label in labels}, "flows without a label")
    for label in labels:
        number = label["incident"]
        try:
            check(names[number] == {label["kind"]}, "flows have other names")
            check_label(label, incidents[number])
        except WRONG as error:
            raise Mismatch(f"Incident {number} ({label['kind']}): {type(error).__name__}: {error}") from error
    attacks = sum(label["isAttack"] for label in labels)
    flows = sum(map(len, incidents.values()))
    return f"{attacks} attacks and {len(labels) - attacks} harmless incidents match, with {flows} flows"


def read(capture, truth):
    flows, _ = CheckFlows.assign(capture, load(truth))
    names = collections.defaultdict(set)
    for flow in flows:
        if "incident" in flow.truth:
            names[flow.truth["incident"]].add(flow.truth["name"])
    return group(flows), names, len(flows)


def confusions(labels, incidents):
    """No incident may follow the rules of another kind."""
    count = 0
    for label in labels:
        views = sorted(incidents[label["incident"]], key=lambda view: view.start)
        for kind, (_, prove) in KINDS.items():
            if kind == label["kind"]:
                continue
            count += 1
            try:
                prove(views)
            except WRONG:
                continue
            raise Mismatch(f"Incident {label['incident']} ({label['kind']}) also fits {kind}")
    return f"None fits another kind, in {count} trials"


def damage(labels, incidents, names):
    """Every wrong field must fail."""
    count = 0
    for place, label in enumerate(labels):
        changes = [
            ("isAttack", not label["isAttack"]), ("techniques", label["techniques"] + ["T1001"]),
            ("firstMicrosecond", label["firstMicrosecond"] + 1), ("lastMicrosecond", label["lastMicrosecond"] - 1),
            ("sources", label["sources"][1:]), ("targets", label["targets"] + ["10.0.0.1"]),
            ("flows", label["flows"] + 1),
        ] + [("measures", {**label["measures"], name: value + 1}) for name, value in label["measures"].items()]
        for name, value in changes:
            copy = labels[:place] + [{**label, name: value}] + labels[place + 1 :]
            count += 1
            try:
                check_label(copy[place], incidents[label["incident"]])
            except Mismatch:
                continue
            raise Mismatch(f"A wrong {name} of incident {label['incident']} was not noticed")
    short = {**incidents, 1: incidents[1][1:]}
    try:
        verify(labels, short, names)
    except Mismatch:
        return f"All {count + 1} damaged labels were rejected"
    raise Mismatch("A lost flow was not noticed")


def coverage(path):
    """Compare with the techniques that network traffic can reveal, according to MITRE."""
    objects = json.loads(pathlib.Path(path).read_text())["objects"]
    alive = [item for item in objects if not item.get("revoked") and not item.get("x_mitre_deprecated")]
    number = {
        item["id"]: next(ref["external_id"] for ref in item["external_references"]
                         if ref["source_name"] == "mitre-attack")
        for item in alive if item["type"] == "attack-pattern"}
    traffic = {item["id"] for item in alive if item["type"] == "x-mitre-data-component" and item["name"] in (
        "Network Traffic Content", "Network Traffic Flow", "Network Connection Creation")}
    by_name = {item["id"]: item for item in alive}
    visible = set()
    for item in alive:
        if item["type"] == "relationship" and item["relationship_type"] == "detects":
            source = by_name.get(item["source_ref"], {})
            parts = [reference["x_mitre_data_component_ref"] for analytic in source.get("x_mitre_analytic_refs", [])
                     for reference in by_name.get(analytic, {}).get("x_mitre_log_source_references", [])]
            if traffic & {item["source_ref"], *parts} and item["target_ref"] in number:
                visible.add(number[item["target_ref"]])
    mine = {name for techniques, _ in KINDS.values() for name in techniques.split()}
    unknown = mine - set(number.values())
    check(not unknown, f"ATT&CK has no {sorted(unknown)}")
    return (f"{len(mine)} techniques exist in ATT&CK. {len(mine & visible)} of the {len(visible)} that MITRE "
            f"detects in network traffic are covered ({100 * len(mine & visible) / len(visible):.1f}%)")


def examples(bench, attack=None):
    root = pathlib.Path(__file__).resolve().parents[1] / "Examples"
    listed = subprocess.run([bench, "flows", "--incident-kinds"], check=True, capture_output=True, text=True).stdout
    check({line.split(" (")[0] for line in listed.splitlines() if not line.startswith(" ")} == set(KINDS),
          "the generator has other kinds")
    with tempfile.TemporaryDirectory() as name:
        folder = pathlib.Path(name)
        runs = {
            "all": ["--incidents", root / "incidents-all.json"],
            "all, seed 2": ["--incidents", root / "incidents-all.json", "--seed", "2"],
            "office": ["--incidents", root / "incidents-office.json", "--profile", root / "flows-roles.json",
                       "--count", "3000"],
        }
        for run, options in runs.items():
            capture, truth, label = (folder / f"{len(run)}.{end}" for end in ("pcap", "jsonl", "labels"))
            subprocess.run([bench, "flows", *options, "--truth", truth, "--labels", label, capture], check=True,
                           stdout=subprocess.DEVNULL)
            labels = load(label)
            incidents, names, total = read(capture, truth)
            print(f"{run}: {verify(labels, incidents, names)} of {total}")
            if run == "all":
                check({label["kind"] for label in labels} == set(KINDS), "a kind is missing")
                print(confusions(labels, incidents))
                print(damage(labels, incidents, names))
            capture.unlink()
    if attack:
        print(coverage(attack))


def main():
    try:
        if len(sys.argv) == 4:
            incidents, names, total = read(*sys.argv[1:3])
            print(f"{verify(load(sys.argv[3]), incidents, names)} of {total}")
        elif len(sys.argv) in (2, 3):
            examples(*sys.argv[1:])
        else:
            sys.exit(__doc__)
    except Mismatch as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
