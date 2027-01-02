#!/usr/bin/env python3
"""Check a generated flow capture against its expected flows with independent parsers.

Usage: CheckFlows.py flows.pcap flows.jsonl
       CheckFlows.py swift-packet-bench

The second form generates the example flows, checks them twice for identical bytes, and then damages
them to prove that this checker notices. Requires the Python packages h11, dnspython,
cryptography, scapy, h2, pylsqpack, hiredis,
PyMySQL and aiocoap.

Checksums, TCP numbering and totals are recomputed here. h11 parses HTTP and dnspython parses DNS.
FlowLines.py reads mail and FTP. FlowDirectory.py reads SMB, LDAP, Kerberos and TACACS+.
FlowContents.py reads Windows programs and OCSP messages.
FlowWeb.py reads HTTP/2, and FlowQUIC.py reads QUIC with HTTP/3.
FlowDatabase.py reads Redis, MySQL and PostgreSQL.
FlowDevices.py reads NTP, syslog, SIP, DHCP, BGP, Modbus and CoAP. FlowIndustrial.py reads DNP3.
FlowAccess.py reads RADIUS, SNMP and NTLM logins.
FlowMessaging.py reads MQTT, RFB, IRC with its files, and XMPP.
FlowRDP.py reads RDP over TCP and UDP.
FlowRemote.py reads Telnet, rlogin, rsh, the port mapper, MOUNT and NFS.
FlowPeers.py reads NetBIOS, Ident, Finger, BitTorrent, Gnutella and NCP.
FlowTCP.py follows lost, repeated and late segments.
FlowSecrets.py decrypts TLS and SSH with the logged secrets, and checks each Finished message.
Every behaviour that a flow claims must be visible in its bytes.
"""

import base64
import collections
import concurrent.futures
import filecmp
import gzip
import hashlib
import ipaddress
import json
import pathlib
import random
import re
import struct
import subprocess
import sys
import tempfile
import zlib

import dns.flags
import dns.message
import dns.rdatatype
import h11

import FlowAccess
import FlowDatabase
import FlowDevices
import FlowDirectory
import FlowIndustrial
import FlowLines
import FlowMessaging
import FlowQUIC
import FlowRDP
import FlowPeers
import FlowRemote
import FlowSecrets
import FlowTCP
import FlowContents
import FlowWeb

FlowDevices.READERS.update(FlowAccess.READERS)

FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16


class Mismatch(Exception):
    pass


def check(ok, reason):
    if not ok:
        raise Mismatch(reason)


def ones(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


Packet = collections.namedtuple(
    "Packet", "time server seq ack flags payload size bad fragment window options mark",
    defaults=(0, b"", 0))


class Flow:
    def __init__(self, truth):
        self.truth = truth
        self.packets = []
        # The packets after the client took another port. They are also in `packets`.
        self.moved = []


def read(path):
    """Yield the time, original length and bytes of every packet."""
    with open(path, "rb") as file:
        magic, *_, link = struct.unpack("<IHHiIII", file.read(24))
        check(magic == 0xA1B2C3D4 and link == 1, "unexpected PCAP header")
        previous = 0
        while header := file.read(16):
            seconds, micros, kept, size = struct.unpack("<IIII", header)
            time = (seconds - 1_700_000_000) * 1_000_000 + micros
            check(time >= previous, "packets are out of time order")
            previous = time
            yield time, size, file.read(kept)


def decode(frame):
    """Return addresses, ports and TCP fields. Later fragments have no ports."""
    kind = struct.unpack("!H", frame[12:14])[0]
    bad = False
    fragment = False
    if kind == 0x0800:
        header = (frame[14] & 15) * 4
        length, _, part = struct.unpack("!HHH", frame[16:22])
        bad |= ones(frame[14 : 14 + header]) != 0xFFFF
        protocol, source, target = frame[23], frame[26:30], frame[30:34]
        body = frame[14 + header : 14 + length]
        fragment = part & 0x3FFF != 0
        offset = (part & 0x1FFF) * 8
    else:
        check(kind == 0x86DD, "unknown EtherType")
        length, protocol = struct.unpack("!HB", frame[18:21])
        source, target = frame[22:38], frame[38:54]
        body = frame[54 : 54 + length]
        offset = 0
    addresses = str(ipaddress.ip_address(source)), str(ipaddress.ip_address(target))
    if fragment:
        ports = struct.unpack("!HH", body[:4]) if offset == 0 else None
        payload = body[8:] if offset == 0 else body
        return protocol, addresses, ports, (0, 0, 0), payload, bad, True, (0, b"", 0)
    pseudo = source + target + struct.pack("!II", len(body), protocol)
    bad |= ones(pseudo + body) != 0xFFFF
    ports = struct.unpack("!HH", body[:4])
    if protocol == 6:
        seq, ack, data, flags, window = struct.unpack("!IIBBH", body[4:16])
        data = (data >> 4) * 4
        mark = (frame[15] if kind == 0x0800 else frame[15] >> 4) & 3
        extra = window, body[20:data], mark
        return protocol, addresses, ports, (seq, ack, flags), body[data:], bad, False, extra
    check(protocol == 17 and struct.unpack("!H", body[4:6])[0] == len(body), "bad UDP length")
    return protocol, addresses, ports, (0, 0, 0), body[8:], bad, False, (0, b"", 0)


def assign(capture, truths):
    """Give every packet to the one flow with its addresses, ports and time."""
    flows = [Flow(truth) for truth in truths]
    index = collections.defaultdict(list)
    for flow in flows:
        truth = flow.truth
        index[
            truth["transport"], truth["client"], truth["clientPort"], truth["server"],
            truth["serverPort"],
        ].append((flow, truth, flow.packets))
        if later := truth.get("moved"):
            check(later["clientPort"] != truth["clientPort"], "a move to the same port")
            index[
                truth["transport"], truth["client"], later["clientPort"], truth["server"],
                truth["serverPort"],
            ].append((flow, later, flow.moved))
    parts = {}
    count = 0
    for time, size, frame in read(capture):
        count += 1
        # A deliberately shortened frame cannot be decoded in full.
        truncated = size != len(frame)
        if truncated:
            frame = frame + bytes(size - len(frame))
        protocol, addresses, ports, (seq, ack, flags), payload, bad, fragment, extra = (
            decode(frame))
        name = "tcp" if protocol == 6 else "udp"
        if ports is None:
            ports = parts[addresses]
            fragment = 2
        elif fragment:
            parts[addresses] = ports
        for server in (False, True):
            order = (1, 0) if server else (0, 1)
            key = (
                name, addresses[order[0]], ports[order[0]], addresses[order[1]], ports[order[1]],
            )
            found = [
                item for item in index.get(key, [])
                if item[1]["firstMicrosecond"] <= time <= item[1]["lastMicrosecond"]
            ]
            if found:
                break
        check(len(found) == 1, f"packet {count} belongs to {len(found)} flows")
        packet = Packet(time, server, seq, ack, flags, payload, size, bad or truncated, fragment, *extra)
        flow, _, packets = found[0]
        flow.packets.append(packet)
        if packets is not flow.packets:
            packets.append(packet)
    return flows, count


def check_totals(flow):
    if moved := flow.truth.get("moved"):
        whole, later = flow.packets, flow.moved
        check(later and whole[-len(later):] == later, "a client goes back to its first port")
        check((later[0].time, later[-1].time) == (moved["firstMicrosecond"], moved["lastMicrosecond"]), "wrong times of a move")
        check_sides(later, moved)
        check_sides(whole[:-len(later)], flow.truth)
    else:
        check_sides(flow.packets, flow.truth)


def check_sides(packets, truth):
    for side, server in (("fromClient", False), ("fromServer", True)):
        mine = [packet for packet in packets if packet.server == server]
        found = {
            "packets": len(mine),
            "frameBytes": sum(packet.size for packet in mine),
            "payloadBytes": sum(len(packet.payload) for packet in mine),
        }
        # The first fragment of a packet has the marker 1, and the others 2.
        later = sum(packet.fragment == 2 for packet in mine)
        if later:
            found["laterFragments"] = later
        check(found == truth[side], f"{side} is {found}, expected {truth[side]}")


def streams(flow):
    """Check TCP numbering without edits, and return the bytes of both sides."""
    start = [None, None]
    data = [bytearray(), bytearray()]
    marks = [[], []]
    closed = [False, False]
    acknowledged = [0, 0]
    previous = 0
    for packet in flow.packets:
        side = int(packet.server)
        other = 1 - side
        if packet.flags & SYN:
            if start[side] is None:
                start[side] = packet.seq
            check(packet.seq == start[side], "a repeated SYN changed its number")
        elif start[side] is not None:
            expected = (start[side] + 1 + len(data[side]) + closed[side]) & 0xFFFFFFFF
            # A keep-alive probe repeats the last number after a long quiet time.
            probe = (packet.seq == (expected - 1) & 0xFFFFFFFF and packet.flags == ACK
                     and not packet.payload and packet.time - previous > 10_000_000)
            check(packet.seq == expected or probe, "a sequence number leaves a gap")
        previous = packet.time
        check(not (closed[side] and packet.payload), "data after FIN")
        if packet.payload:
            marks[side].append((len(data[side]), packet.time))
            data[side] += packet.payload
        if packet.flags & FIN:
            closed[side] = True
        if packet.flags & ACK and start[other] is not None:
            value = (packet.ack - start[other]) & 0xFFFFFFFF
            limit = 1 + len(data[other]) + closed[other]
            check(value <= limit, "an acknowledgment covers bytes that were not sent")
            check(value >= acknowledged[other], "an acknowledgment moved back")
            acknowledged[other] = value
    flags = [
        {bit for packet in flow.packets if packet.server == bool(side) for bit in (FIN, SYN, RST)
         if packet.flags & bit}
        for side in (0, 1)
    ]
    last = flow.packets[-1]
    ending = flow.truth["ending"]
    if ending in ("closed", "closedByServer"):
        check(flags == [{SYN, FIN}, {SYN, FIN}], "the close is incomplete")
        first = next(packet for packet in flow.packets if packet.flags & FIN)
        check(first.server == (ending == "closedByServer"), "the wrong side closed first")
        check(
            acknowledged == [len(data[0]) + 2, len(data[1]) + 2], "the final acknowledgment is short")
    elif ending in ("reset", "resetByServer"):
        check(last.flags & RST and last.server == (ending == "resetByServer"), "no final reset")
    elif ending == "refused":
        check(len(flow.packets) == 2 and flags == [{SYN}, {RST}], "not a refusal")
    elif ending == "unanswered":
        check(flags == [{SYN}, set()] and not data[0], "not an unanswered connection")
    else:
        check(not flags[0] & {FIN, RST} and not flags[1] & {FIN, RST}, "an abandoned flow closed")
    return bytes(data[0]), bytes(data[1]), marks


def when(marks, offset):
    return [time for start, time in marks if start <= offset][-1]


# HTTP


def events(connection):
    while True:
        event = connection.next_event()
        if event in (h11.NEED_DATA, h11.PAUSED) or isinstance(event, h11.ConnectionClosed):
            return
        yield event
        if isinstance(event, h11.EndOfMessage):
            return


def fields(headers):
    return {name.decode(): value.decode() for name, value in headers}


def check_http(flow, client, server, marks):
    seen = set()
    transactions = []
    requests = []
    rest = client
    while rest:
        connection = h11.Connection(h11.SERVER, max_incomplete_event_size=1 << 16)
        connection.receive_data(rest)
        found = list(events(connection))
        check(found and isinstance(found[0], h11.Request), "no request where one should start")
        complete = isinstance(found[-1], h11.EndOfMessage)
        body = b"".join(bytes(event.data) for event in found if isinstance(event, h11.Data))
        start = len(client) - len(rest)
        requests.append((found[0], body, complete, start))
        rest = connection.trailing_data[0] if complete else b""
        raw = client[start : len(client) - len(rest)]
        check(raw.count(b"\r\n\r\n") >= 1, "no header end")
        if found[0].method == b"CONNECT" or b"\r\nUpgrade: websocket\r\n" in raw:
            tunnel = rest
            rest = b""
        else:
            tunnel = None
    place = 0
    starts = []
    logins = FlowAccess.WebLogins(flow.truth.get("keyLog", []))
    for number, (request, body, complete, _) in enumerate(requests):
        method, target = request.method.decode(), request.target.decode()
        headers = fields(request.headers)
        connection = h11.Connection(h11.CLIENT, max_incomplete_event_size=1 << 16)
        connection.send(h11.Request(method=method, target=target, headers=request.headers))
        if body:
            connection.send(h11.Data(data=body))
        if complete:
            connection.send(h11.EndOfMessage())
        connection.receive_data(server[place:])
        if number == len(requests) - 1:
            connection.receive_data(b"")
        found = list(events(connection))
        replies = [e for e in found if isinstance(e, (h11.InformationalResponse, h11.Response))]
        check(replies, "a request has no answer")
        final = replies[-1]
        payload = b"".join(bytes(event.data) for event in found if isinstance(event, h11.Data))
        switched = final.status_code == 101 or (method == "CONNECT" and final.status_code == 200)
        check(switched or isinstance(found[-1], h11.EndOfMessage), "an answer is incomplete")
        rest = connection.trailing_data[0]
        raw = server[place : len(server) - len(rest)]
        starts.append(place)
        place = len(server) - len(rest)
        answer = fields(final.headers)
        note_http(seen, request, headers, body, complete, replies, answer, payload, raw, found)
        reason = final.reason.decode()
        transactions.append({
            "kind": "http", "request": f"{method} {target}",
            "response": f"{final.status_code} {reason}",
            "outcome": "error" if final.status_code >= 400 else "ok",
            "fields": {column: headers[name] for name, column in (("host", "host"), ("user-agent", "user_agent"))
                       if name in headers}})
        transactions[-1]["fields"] |= FlowContents.exchange(
            seen, number, method, target, headers, body, final.status_code, answer, payload)
        if login := logins.note(seen, headers, answer, final.status_code):
            transactions.append(login)
        if final.status_code == 101:
            check_websocket(headers, answer, tunnel, rest)
            transactions.append(FlowWeb.socket_record(target))
            seen.add("websocket")
        if switched:
            place = len(server)
    check(place == len(server), "bytes follow the last answer")
    if len(requests) > 1:
        seen.add("connection.reuse")
        for number in range(len(requests) - 1):
            if when(marks[0], requests[number + 1][3]) < when(marks[1], starts[number]):
                seen.add("connection.pipelining")
    return seen, transactions


def note_http(seen, request, headers, body, complete, replies, answer, payload, raw, found):
    method, target = request.method.decode(), request.target.decode()
    status = replies[-1].status_code
    text = target.partition(":")[0]
    seen.add(f"method.{method}")
    seen.update(f"status.{reply.status_code}" for reply in replies)
    form = (
        "authority" if method == "CONNECT" else "asterisk" if target == "*"
        else "absolute" if text == "http" else "origin")
    seen.add(f"target.{form}")
    check(headers.get("host"), "no Host field")
    if "content-length" in headers:
        seen.add("body.request.length")
        size = int(headers["content-length"])
        check(len(body) == size if complete else status in (408, 417), "a short request body")
    if headers.get("transfer-encoding") == "chunked":
        seen.add("body.request.chunked")
    if method == "HEAD" or status in (204, 304) or status < 200:
        check(not payload, "a body where none may exist")
    elif answer.get("transfer-encoding") == "chunked":
        seen.add("body.response.chunked")
        if re.search(rb"\r\n[0-9a-f]+;[^\r\n]+\r\n", raw):
            seen.add("chunk.extension")
        if fields(found[-1].headers):
            seen.add("chunk.trailer")
    elif "content-length" in answer:
        if payload:
            seen.add("body.response.length")
    elif method != "CONNECT":
        seen.add("body.response.close")
    if request.http_version == b"1.0" and replies[-1].http_version == b"1.0":
        seen.add("version.1.0")
    if "close" in (headers.get("connection"), answer.get("connection")):
        seen.add("connection.close")
    if headers.get("expect") == "100-continue":
        check(replies[0].status_code in (100, 417), "Expect was ignored")
        seen.add("expect.continue")
    if status == 206:
        ranges = headers["range"].removeprefix("bytes=").split(",")
        size = sum(int(b) - int(a) + 1 for a, b in (part.split("-") for part in ranges))
        if len(ranges) == 1:
            check(len(payload) == size, "a range has the wrong size")
            check(answer["content-range"].startswith(f"bytes {ranges[0]}/"), "a different range")
            seen.add("range.single")
        else:
            mark = b"--" + answer["content-type"].partition("boundary=")[2].encode()
            parts = payload.split(mark)
            check(parts[-1] == b"--\r\n" and len(parts) == len(ranges) + 2, "bad range parts")
            bodies = [part.partition(b"\r\n\r\n")[2][:-2] for part in parts[1:-1]]
            check(sum(map(len, bodies)) == size, "range parts have the wrong size")
            seen.add("range.multiple")
    if "if-none-match" in headers or "if-match" in headers:
        seen.add("conditional.etag")
    if "if-modified-since" in headers:
        seen.add("conditional.date")
    if answer.get("content-encoding") == "gzip":
        check(gzip.decompress(payload), "empty gzip content")
        seen.add("coding.gzip")
    if answer.get("content-encoding") == "deflate":
        check(zlib.decompress(payload), "empty deflate content")
        seen.add("coding.deflate")
    if "accept-language" in headers and "accept" in answer.get("vary", "").lower():
        seen.add("negotiation")
    if "cookie" in headers and "set-cookie" in answer:
        seen.add("cookies")
    scheme, _, secret = headers.get("authorization", "").partition(" ")
    if scheme in ("Basic", "Bearer"):
        base64.b64decode(secret, validate=True)
        seen.add(f"auth.{scheme.lower()}")
    kind = headers.get("content-type", "")
    if kind == "application/x-www-form-urlencoded" and b"=" in body:
        seen.add("form.urlencoded")
    if kind.startswith("multipart/form-data"):
        mark = b"--" + kind.partition("boundary=")[2].encode()
        check(body.startswith(mark) and body.endswith(mark + b"--\r\n"), "bad form parts")
        seen.add("form.multipart")
    if "access-control-request-method" in headers and "access-control-allow-methods" in answer:
        seen.add("cors.preflight")
    if answer.get("content-type") == "text/event-stream" and payload.count(b"\n\n") > 1:
        seen.add("events.stream")


def check_websocket(headers, answer, client, server):
    text = headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    accept = base64.b64encode(hashlib.sha1(text.encode()).digest()).decode()
    check(answer["sec-websocket-accept"] == accept, "wrong WebSocket accept value")
    for data, masked in ((client, True), (server, False)):
        codes = []
        while data:
            size = data[1] & 127
            check(size < 126 and bool(data[1] & 128) == masked, "wrong WebSocket masking")
            codes.append(data[0])
            data = data[2 + size + 4 * masked :]
        check(codes[-1] == 0x88, "no WebSocket close frame")


# DNS

CODES = {
    0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED",
    6: "YXDOMAIN", 7: "YXRRSET", 8: "NXRRSET", 9: "NOTAUTH", 10: "NOTZONE", 16: "BADVERS",
    23: "BADCOOKIE",
}
OPTIONS = {
    3: "nsid", 8: "subnet", 10: "cookie", 11: "keepalive", 12: "padding", 15: "error",
}


def dns_messages(flow, client, server, marks):
    """Return the time, side and bytes of every DNS message."""
    if flow.truth["transport"] == "udp":
        joined = []
        for packet in flow.packets:
            # The parts of a large answer leave together.
            if joined and packet.fragment and joined[-1][:2] == (packet.time, packet.server):
                joined[-1] = (*joined[-1][:2], joined[-1][2] + packet.payload)
            else:
                joined.append((packet.time, packet.server, packet.payload))
        return joined
    result = []
    for side, data in enumerate((client, server)):
        place = 0
        while place < len(data):
            size = struct.unpack("!H", data[place : place + 2])[0]
            check(place + 2 + size <= len(data), "a DNS message is cut")
            result.append((when(marks[side], place), bool(side), data[place + 2 : place + 2 + size]))
            place += 2 + size
    return sorted(result, key=lambda item: item[0])


def type_name(number):
    return dns.rdatatype.to_text(number)


def check_dns(flow, messages, segments):
    seen = set()
    pending = []
    waiting = collections.OrderedDict()
    transactions = []
    names = []
    for _, answer, data in messages:
        message = dns.message.from_wire(data)
        # Updates give the counts another meaning, so compare the raw header.
        identifier, flags, questions, count, _, _ = struct.unpack("!6H", data[:12])
        check(bool(flags & 0x8000) == answer, "the answer flag has the wrong side")
        check(questions == 1, "not one question")
        question = message.question[0] if message.question else message.zone[0]
        name = question.name.to_text(omit_final_dot=True)
        kind = type_name(question.rdtype)
        key = identifier, name, kind
        opcode = flags >> 11 & 15
        seen.add("opcode." + {0: "QUERY", 4: "NOTIFY", 5: "UPDATE"}[opcode])
        for bit, flag in ((0x400, "AA"), (0x200, "TC"), (0x100, "RD"), (0x80, "RA"),
                          (0x20, "AD"), (0x10, "CD")):
            if flags & bit:
                seen.add(f"flag.{flag}")
        if question.rdclass == 3:
            seen.add("class.CH")
        if message.edns >= 0:
            seen.add("edns.size")
            if message.ednsflags & dns.flags.DO:
                seen.add("edns.do")
            seen.update(f"edns.{OPTIONS[int(option.otype)]}" for option in message.options)
        if name == ".":
            seen.add("name.root")
        if name.endswith(".in-addr.arpa"):
            seen.add("name.reverse4")
        if name.endswith(".ip6.arpa") and len(name) == 72:
            seen.add("name.reverse6")
        if name.startswith("xn--"):
            seen.add("name.international")
        if name != name.lower() and name != name.upper():
            seen.add("name.mixedcase")
        if not answer:
            seen.add(f"type.{kind}")
            names.append((name, kind))
            if key in waiting:
                seen.add("query.retry")
            elif waiting:
                seen.add("stream.pipelining")
                if len({other[1] for other in waiting} | {name}) == 1:
                    seen.add("query.pair")
            waiting[key] = True
            pending.append(key)
            continue
        if key not in waiting:
            # Zone transfers continue in further messages.
            check(kind in ("AXFR", "IXFR"), "an answer without a question")
            continue
        if next(iter(waiting)) != key:
            seen.add("stream.reordered")
        del waiting[key]
        code = int(message.rcode())
        seen.add(f"code.{CODES[code]}")
        transactions.append({
            "kind": "dns", "request": f"{kind} {name}",
            "response": f"{CODES[code]}, {count} answer(s)", "outcome": "error" if code else "ok"})
        if count and data[12 + len(question.name.to_wire()) + 4] & 0xC0 == 0xC0:
            seen.add("name.compression")
        if opcode:
            continue
        records = [(rrset, record) for rrset in message.answer for record in rrset]
        for rrset, record in records:
            # Unknown types keep their bytes. Every other type must have parsed fields.
            if rrset.rdtype != 65280:
                check(not isinstance(record, dns.rdata.GenericRdata), f"no parser for {kind}")
            if rrset.rdtype == dns.rdatatype.RRSIG:
                seen.update(("signed.answer", "type.RRSIG"))
        if len(records) > 1:
            seen.add("answer.several")
        if any(rrset.rdtype == dns.rdatatype.CNAME for rrset in message.answer) and kind != "CNAME":
            seen.add("answer.alias")
        authority = {type_name(rrset.rdtype) for rrset in message.authority}
        if not count and authority == {"SOA"}:
            seen.add("answer.negative" if code == 3 else "answer.nodata")
        if not count and authority == {"NS"} and not flags & 0x400:
            seen.add("answer.referral")
        if len(records) == 30 and flow.truth["transport"] == "tcp":
            seen.add("truncated.retry")
    for _, name, kind in waiting:
        seen.add("query.unanswered")
        transactions.append({"kind": "dns", "request": f"{kind} {name}", "outcome": "unanswered"})
    if len(set(pending)) > 1:
        seen.add("stream.reuse")
    if any(size == 2 for size in segments):
        seen.add("stream.split")
    return seen, transactions


def order(items):
    return sorted(json.dumps(item, sort_keys=True) for item in items)


def verify(capture, truth_path):
    """Return a summary, or raise Mismatch."""
    with open(truth_path) as file:
        truths = [json.loads(line) for line in file]
    flows, count = assign(capture, truths)
    checked = collections.Counter()
    proven = collections.defaultdict(set)
    for flow in flows:
        try:
            checked[check_flow(flow, proven)] += 1
        except (Mismatch, h11.ProtocolError, dns.exception.DNSException, FlowSecrets.Bad) as error:
            truth = flow.truth
            raise Mismatch(
                f"Flow {truth['id']} ({truth['name']}): {type(error).__name__}: {error}") from error
    try:
        FlowLines.check_transfers(flows)
        FlowMessaging.check_offers(flows)
    except FlowSecrets.Bad as error:
        raise Mismatch(str(error)) from error
    lines = [f"{len(flows)} flows and {count} packets match: "
             + ", ".join(f"{number} {name}" for name, number in sorted(checked.items()))]
    for name, behaviours in sorted(proven.items()):
        lines.append(f"  {name}: {len(behaviours)} behaviours seen in the bytes")
    return lines


def check_flow(flow, proven):
    truth = flow.truth
    check(flow.packets, "no packets")
    check_totals(flow)
    last = flow.packets[-len(flow.moved) - 1]
    check(last.time == truth["lastMicrosecond"], "wrong last time")
    if truth["edited"]:
        return "edited"
    check(not any(packet.bad for packet in flow.packets), "a checksum is wrong")
    client = server = b""
    marks = None
    if truth["transport"] == "tcp":
        if "path" in truth:
            proven["tcp/tcp"] |= FlowTCP.check_path(flow)
            if FlowTCP.is_partial(truth):
                return "partial"
            flow = FlowTCP.without_faults(flow)
            client, server, marks = FlowTCP.contents(flow)
        else:
            client, server, marks = streams(flow)
    kinds = {item["kind"] for item in truth["transactions"]}
    if truth.get("protocol") in ("tls", "ssh") and (client or server):
        kind = truth["protocol"]
        read_stream = FlowSecrets.check_tls if kind == "tls" else FlowSecrets.check_ssh
        seen, found = read_stream(client, server, marks, truth.get("keyLog", []))
    elif truth.get("protocol") in ("smtp", "pop3", "imap", "ftp") and server:
        kind = truth["protocol"]
        seen, found = FlowLines.check_lines(kind, flow, truth.get("keyLog", []))
    elif truth.get("protocol") in ("smb", "ldap", "kerberos", "kerberos-udp", "tacacs") and (
            client or server or truth["transport"] == "udp"):
        kind = truth["protocol"]
        seen, found = FlowDirectory.check_directory(kind, flow, truth.get("keyLog", []))
    elif truth.get("protocol") in ("http2", "h2") and (client or server):
        kind = truth["protocol"]
        seen, found = FlowWeb.check_http2(flow, truth.get("keyLog", []), kind == "h2")
    elif truth.get("protocol") == "quic" and (client or server or flow.packets):
        kind = "quic"
        seen, found = FlowQUIC.check_quic(flow, truth.get("keyLog", []))
    elif truth.get("protocol") in ("redis", "mysql", "postgres") and (client or server):
        kind = truth["protocol"]
        seen, found = FlowDatabase.check_database(kind, flow, truth.get("keyLog", []))
    elif truth.get("protocol") in ("rdp", "rdpeudp") and (client or server or truth["transport"] == "udp"):
        kind = truth["protocol"]
        seen, found = FlowRDP.check_desktop(kind, flow, truth.get("keyLog", []))
    elif truth.get("protocol") in FlowDevices.READERS and (
            client or server or truth["transport"] == "udp"):
        kind = truth["protocol"]
        seen, found = FlowDevices.check_device(kind, flow, truth.get("keyLog", []))
    elif truth.get("protocol") in FlowIndustrial.READERS and (
            client or server or truth["transport"] == "udp"):
        kind = truth["protocol"]
        seen, found = FlowIndustrial.check_industrial(kind, flow, truth.get("keyLog", []))
    elif truth.get("protocol") in FlowMessaging.READERS and (client or server):
        kind = truth["protocol"]
        seen, found = FlowMessaging.check_messaging(kind, flow, truth.get("keyLog", []))
    elif truth.get("protocol") in FlowRemote.CHECKS and (client or server or truth["transport"] == "udp"):
        kind = truth["protocol"]
        seen, found = FlowRemote.check_remote(kind, flow, truth.get("keyLog", []))
    elif truth.get("protocol") in FlowPeers.CHECKS and (client or server or truth["transport"] == "udp"):
        kind = truth["protocol"]
        seen, found = FlowPeers.check_peers(kind, flow, truth.get("keyLog", []))
    elif truth.get("protocol") == "ftp-data":
        kind = "ftp-data"
        seen, found = set(), FlowLines.check_data(flow, truth.get("keyLog", []))
    elif truth.get("protocol") in ("ocsp", "pe") and client:
        kind = truth["protocol"]
        seen, found = check_http(flow, client, server, marks)
    elif "http" in kinds:
        kind = "http"
        seen, found = check_http(flow, client, server, marks)
    elif kinds == {"dns"}:
        kind = "dns"
        segments = [len(packet.payload) for packet in flow.packets if packet.server]
        seen, found = check_dns(flow, dns_messages(flow, client, server, marks), segments)
    else:
        check(not truth["behaviours"], "behaviours without a transaction")
        return "transport only"
    found, opened = FlowSecrets.views(found)
    if not truth.get("protocol") and not any("fields" in item for item in truth["transactions"]):
        # The author of a script may leave out the fields.
        found, opened = ([{name: item[name] for name in item if name != "fields"} for item in items] for items in (found, opened))
    for items, wanted in ((found, truth["transactions"]), (opened, truth.get("decrypted"))):
        if wanted is None:
            check(opened == found or "keyLog" not in truth, f"no expectations for the secrets, which show {opened}")
        else:
            if truth.get("scripted") and not any("fields" in item for item in wanted):
                # A script need not name the fields.
                items = [{name: item[name] for name in item if name != "fields"} for item in items]
            check(order(items) == order(wanted),
                  f"transactions are {[item for item in items if item not in wanted]}, "
                  f"expected {[item for item in wanted if item not in items]}")
    claimed = set(truth["behaviours"])
    check(claimed <= seen, f"claims without evidence: {sorted(claimed - seen)}")
    proven[f"{kind}/{truth['transport']}"] |= claimed
    return kind


def damage(capture, truth, folder):
    """Every small change to a packet, claim or transaction must fail."""
    data = capture.read_bytes()
    rows = [json.loads(line) for line in truth.read_text().splitlines()]
    packets = []
    place = 24
    while place < len(data):
        size = struct.unpack("<I", data[place + 8 : place + 12])[0]
        packets.append((place + 16, size))
        place += 16 + size
    generator = random.Random(1)
    bad_capture, bad_truth = folder / "bad.pcap", folder / "bad.jsonl"
    for number in range(24):
        changed = bytearray(data)
        copies = json.loads(json.dumps(rows))
        row = generator.choice([row for row in copies if row["transactions"]])
        if number % 4 == 3:
            # One wrong digit in a secret must break the decryption.
            row = generator.choice([row for row in copies if row.get("keyLog")])
            place = generator.randrange(len(row["keyLog"]))
            line = row["keyLog"][place]
            row["keyLog"][place] = line[:-1] + ("0" if line[-1] != "0" else "1")
        elif number % 4 == 0:
            start, size = generator.choice(packets)
            changed[start + generator.randrange(14, size)] ^= 1 << generator.randrange(8)
        elif number % 4 == 1:
            row["behaviours"].append(
                {"http": "range.multiple", "dns": "class.CH", "tls": "extension.heartbeat",
                 "ssh": "auth.gssapi"}.get(row["transactions"][0]["kind"], "auth.GSSAPI"))
            if len(set(row["behaviours"])) != len(row["behaviours"]):
                row["behaviours"].append("nothing")
        else:
            generator.choice(row["transactions"])["request"] += "x"
        bad_capture.write_bytes(changed)
        bad_truth.write_text("".join(json.dumps(row) + "\n" for row in copies))
        try:
            verify(bad_capture, bad_truth)
        except (Mismatch, LookupError, ValueError, AttributeError, struct.error):
            continue
        raise Mismatch(f"damage {number} was not noticed")
    return "All 24 damaged copies were rejected"


def examples(bench):
    root = pathlib.Path(__file__).resolve().parents[1] / "Examples"
    with tempfile.TemporaryDirectory() as name:
        folder = pathlib.Path(name)
        runs = {
            "coverage": ["--profile", root / "flows-coverage.json", "--count", "7600"],
            "office": ["--profile", root / "flows-office.json", "--count", "5000",
                       "--script", root / "flows-script.json"],
            "loss": ["--profile", root / "flows-loss.json", "--count", "4000",
                     "--script", root / "flows-loss-script.json"],
            "small": ["--profile", root / "flows-coverage.json", "--count", "150", "--seed", "3"],
        }
        with concurrent.futures.ProcessPoolExecutor(len(runs)) as pool:
            for text in pool.map(example, *zip(*[(bench, folder, run, options) for run, options in runs.items()])):
                print(text)


def example(bench, folder, run, options):
    """Generate one example twice and check it. Examples run at the same time."""
    pairs = []
    for copy in "ab":
        capture, truth = folder / f"{run}{copy}.pcap", folder / f"{run}{copy}.jsonl"
        subprocess.run([bench, "flows", *options, "--truth", truth, capture], check=True,
                       stdout=subprocess.DEVNULL)
        pairs.append((capture, truth))
    check(all(filecmp.cmp(a, b, shallow=False) for a, b in zip(*pairs)),
          "the same seed gave different files")
    text = f"{run}: " + "\n".join(verify(*pairs[0]))
    return text + "\n" + damage(*pairs[0], folder) if run == "small" else text


def main():
    try:
        if len(sys.argv) == 2:
            examples(sys.argv[1])
        elif len(sys.argv) == 3:
            print("\n".join(verify(*sys.argv[1:])))
        else:
            sys.exit(__doc__)
    except Mismatch as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
