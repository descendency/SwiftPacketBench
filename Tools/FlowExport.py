#!/usr/bin/env python3
"""Check exported NetFlow, IPFIX and sFlow messages against the packets that they describe.

Usage: FlowExport.py flows.pcap export.pcap export.jsonl settings.json
       FlowExport.py swift-packet-bench

This file meters the capture again, reads every message with its own decoder, and compares both with
the expected records. The Python package netflow reads the same messages as a second opinion. The
second form generates and checks every example, and then damages the messages.
"""

import collections
import concurrent.futures
import ipaddress
import json
import pathlib
import random
import struct
import subprocess
import sys
import tempfile
import warnings

warnings.simplefilter("ignore")
import netflow

import FlowSamples

EPOCH = 1_700_000_000
UPTIME = 3_600_000
NAMES = {
    1: "octets", 2: "packets", 4: "protocol", 5: "tos", 6: "tcpFlags", 7: "sourcePort", 8: "source",
    10: "input", 11: "destinationPort", 12: "destination", 14: "output", 21: "last", 22: "first",
    27: "source", 28: "destination", 96: "application", 136: "endReason", 152: "firstMillisecond",
    153: "lastMillisecond",
}


class Bad(Exception):
    pass


def check(ok, reason):
    if not ok:
        raise Bad(reason)


def captured(path):
    """Every packet with its time, its bytes and its length on the wire."""
    data = pathlib.Path(path).read_bytes()
    check(struct.unpack("<I", data[:4])[0] == 0xA1B2C3D4, "not a PCAP file")
    place = 24
    while place < len(data):
        seconds, micros, size, length = struct.unpack("<4I", data[place : place + 16])
        yield (seconds - EPOCH) * 1_000_000 + micros, data[place + 16 : place + 16 + size], length
        place += 16 + size


def packets(path):
    for time, frame, _ in captured(path):
        yield time, frame


# Metering


def meter(path, settings):
    """Return the records that the rules in FlowGeneration.md ask for."""
    cache = collections.OrderedDict()
    done = []
    active = settings.get("activeSeconds", 60) * 1_000_000
    idle = settings.get("idleSeconds", 15) * 1_000_000
    closing = settings.get("closeSeconds", 1) * 1_000_000
    both = settings.get("bidirectional", False)
    second = 0

    def expire(key, reason):
        done.append(dict(cache.pop(key)["record"], endReason=reason))

    skipped = 0
    for number, (time, frame) in enumerate(packets(path), 1):
        while second < time // 1_000_000:
            second += 1
            now = second * 1_000_000
            for key, entry in list(cache.items()):
                if entry["closing"] and now - entry["last"] >= closing:
                    expire(key, 3)
                elif now - entry["last"] >= idle:
                    expire(key, 1)
                elif now - entry["first"] >= active:
                    expire(key, 2)
        if number % settings.get("sampling", 1):
            continue
        v6 = frame[12:14] == b"\x86\xdd"
        if v6 and settings["format"] == "netflow5":
            skipped += 1
            continue
        if v6:
            source, target, protocol = frame[22:38], frame[38:54], frame[20]
            tos = struct.unpack("!H", frame[14:16])[0] >> 4 & 0xFC
            octets, body, later = 40 + struct.unpack("!H", frame[18:20])[0], frame[54:], False
        else:
            source, target, protocol, tos = frame[26:30], frame[30:34], frame[23], frame[15] & 0xFC
            octets, body = struct.unpack("!H", frame[16:18])[0], frame[34:]
            later = struct.unpack("!H", frame[20:22])[0] & 0x1FFF != 0
        ports = (0, 0) if later else struct.unpack("!HH", body[:4])
        flags = body[13] if protocol == 6 and not later and len(body) > 13 else 0
        key = source, target, *ports, protocol, tos
        reverse = target, source, *ports[::-1], protocol, tos
        backward = both and key not in cache and reverse in cache
        if backward:
            key, reverse = reverse, key
        if key in cache and time - cache[key]["first"] >= active:
            expire(key, 2)
            if backward:
                key, backward = reverse, False
        if key not in cache:
            if len(cache) >= settings.get("cacheFlows", 65536):
                expire(min(cache, key=lambda item: (cache[item]["last"], cache[item]["order"])), 5)
            sides = [frame[7], frame[1]]
            cards = [frame[11] if sides[0] == 3 else sides[0], frame[5] if sides[1] == 3 else sides[1]]
            cache[key] = {"first": time, "closing": False, "order": number, "record": {
                "source": str(ipaddress.ip_address(source)),
                "destination": str(ipaddress.ip_address(target)), "sourcePort": ports[0],
                "destinationPort": ports[1], "protocol": protocol, "tos": tos, "tcpFlags": 0,
                "packets": 0, "octets": 0, "firstMillisecond": EPOCH * 1000 + time // 1000,
                "input": cards[0], "output": cards[1]}}
            if both:
                cache[key]["record"]["reverse"] = {"packets": 0, "octets": 0, "tcpFlags": 0}
        entry = cache[key]
        entry["last"] = time
        entry["record"]["lastMillisecond"] = EPOCH * 1000 + time // 1000
        side = entry["record"]["reverse"] if backward else entry["record"]
        side["packets"] += 1
        side["octets"] += octets
        side["tcpFlags"] |= flags
        ends = entry["record"]["tcpFlags"] & (entry["record"]["reverse"]["tcpFlags"] if both else 255) & 1
        entry["closing"] |= bool(flags & 4 or ends)
    for key in list(cache):
        expire(key, 4)
    return done, skipped


# Messages


class Collector:
    def __init__(self, seen):
        self.templates = {}
        self.records = []
        self.options = []
        self.unread = []
        self.seen = seen
        self.expected = None
        self.gaps = 0
        self.messages = 0

    def read(self, data):
        self.messages += 1
        version = struct.unpack("!H", data[:2])[0]
        getattr(self, f"read_{version}")(data)

    def note(self, sequence, step):
        if self.expected is not None and sequence != self.expected:
            check(0 < (sequence - self.expected) & 0xFFFFFFFF < 1 << 20, "a sequence number moved back")
            self.gaps += 1
            self.seen.add("sequence.gap")
        self.expected = (sequence + step) & 0xFFFFFFFF

    def read_5(self, data):
        self.seen.add("format.netflow5")
        count, uptime, seconds, nanos, sequence, _, engine, sampling = struct.unpack("!HIIIIBBH", data[2:24])
        check(1 <= count <= 30 and len(data) == 24 + 48 * count, "wrong size of a NetFlow 5 message")
        check((seconds - EPOCH) * 1000 + nanos // 1_000_000 == uptime - UPTIME, "two different clocks")
        self.note(sequence, count)
        if sampling & 0x3FFF:
            check(sampling >> 14 == 1, "wrong sampling mode")
            self.sampling = sampling & 0x3FFF
            self.seen.add("sampling.count")
        for number in range(count):
            fields = struct.unpack("!4s4s4sHHIIIIHHBBBBHHBBH", data[24 + 48 * number : 72 + 48 * number])
            check(fields[11] == 0 and fields[19] == 0, "padding is not zero")
            self.seen.add("family.ipv4")
            self.records.append({
                "source": str(ipaddress.ip_address(fields[0])),
                "destination": str(ipaddress.ip_address(fields[1])), "input": fields[3],
                "output": fields[4], "packets": fields[5], "octets": fields[6],
                "firstMillisecond": fields[7] - UPTIME + EPOCH * 1000,
                "lastMillisecond": fields[8] - UPTIME + EPOCH * 1000, "sourcePort": fields[9],
                "destinationPort": fields[10], "tcpFlags": fields[12], "protocol": fields[13],
                "tos": fields[14]})

    def read_9(self, data):
        self.seen.add("format.netflow9")
        count, _, _, sequence, _ = struct.unpack("!HIIII", data[2:20])
        self.note(sequence, 1)
        check(self.sets(data[20:], 0, 1, False) in (count, None), "wrong number of records")

    def read_10(self, data):
        self.seen.add("format.ipfix")
        size, _, sequence, _ = struct.unpack("!HIII", data[2:16])
        check(size == len(data), "wrong message length")
        records = self.sets(data[16:], 2, 3, True)
        self.note(sequence, records)

    def sets(self, data, plain, optional, ipfix):
        """Read all sets and count their records. Without a template the number is unknown."""
        count = 0
        unknown = False
        while data:
            kind, size = struct.unpack("!HH", data[:4])
            check(4 <= size <= len(data) and size % 4 == 0, "wrong set length")
            body, data = data[4:size], data[size:]
            if kind in (plain, optional):
                number = self.read_templates(body, kind == optional, ipfix)
                count += 0 if ipfix else number
            elif kind not in self.templates:
                self.unread.append((kind, body))
                unknown = True
            else:
                count += self.read_records(kind, body)
        return None if unknown else count

    def read_templates(self, body, optional, ipfix):
        number = 0
        while len(body) > 4 or body[2:4] == b"\0\0" and len(body) == 4 and body[:2] != b"\0\0":
            kind, count = struct.unpack("!HH", body[:4])
            if ipfix and count == 0:
                check(kind in (2, 3), "a single withdrawal")
                self.seen.add("template.withdrawn")
                self.templates = {
                    key: value for key, value in self.templates.items() if value[1] != (kind == 3)}
                body = body[4:]
                continue
            place = 4
            scope = 0
            if optional and ipfix:
                scope, place = struct.unpack("!H", body[4:6])[0], 6
            elif optional:
                scope, count = count // 4, (count + struct.unpack("!H", body[4:6])[0]) // 4
                place = 6
            fields = []
            for index in range(count):
                item, size = struct.unpack("!HH", body[place : place + 4])
                place += 4
                enterprise = None
                if item & 0x8000 and ipfix:
                    enterprise = struct.unpack("!I", body[place : place + 4])[0]
                    place += 4
                    self.seen.add("field.enterprise")
                fields.append((item & 0x7FFF, size, enterprise, index < scope))
            check(kind >= 256, "a template with a reserved number")
            check(not optional or scope, "options without a scope")
            known = self.templates.get(kind)
            check(known is None or known == (fields, optional), "a template changed")
            if known:
                self.seen.add("template.repeated")
            self.templates[kind] = fields, optional
            self.seen.add("template.options" if optional else "template.data")
            if 1 in [f[0] for f in fields if f[1] == 4 and not optional]:
                self.seen.add("field.short")
            body = body[place:]
            number += 1
            # Records without a template may wait for it.
            waiting, self.unread = self.unread, []
            for other, data in waiting:
                if other == kind:
                    self.seen.add("template.late")
                    self.read_records(kind, data)
                else:
                    self.unread.append((other, data))
        check(not any(body), "padding is not zero")
        return number

    def read_records(self, kind, body):
        fields, optional = self.templates[kind]
        shortest = sum(1 if size == 65535 else size for _, size, _, _ in fields)
        count = 0
        while len(body) >= shortest and len(body) > 3:
            record = {}
            for item, size, enterprise, scope in fields:
                if size == 65535:
                    size, body = body[0], body[1:]
                    self.seen.add("field.variable")
                    if size == 255:
                        size, body = struct.unpack("!H", body[:2])[0], body[2:]
                        self.seen.add("field.variable-long")
                value, body = body[:size], body[size:]
                check(len(value) == size, "a record is cut")
                self.put(record, item, value, enterprise, scope, optional)
            (self.options if optional else self.records).append((kind, record) if optional else record)
            count += 1
        if body:
            self.seen.add("set.padded")
        check(len(body) < 4 and not any(body), "wrong padding")
        return count

    def put(self, record, item, value, enterprise, scope, optional):
        if optional:
            record["scope" if scope else item] = value
            return
        name = NAMES[item]
        if item in (8, 12, 27, 28):
            self.seen.add("family.ipv4" if len(value) == 4 else "family.ipv6")
            record[name] = str(ipaddress.ip_address(value))
        elif item == 96:
            record[name] = value.decode()
        elif item in (21, 22):
            record[name + "Millisecond"] = int.from_bytes(value, "big") - UPTIME + EPOCH * 1000
        elif enterprise:
            check(enterprise == 29305, "an unknown enterprise")
            self.seen.add("record.bidirectional")
            record.setdefault("reverse", {})[name] = int.from_bytes(value, "big")
        else:
            record[name] = int.from_bytes(value, "big")
            if item == 136:
                self.seen.add("end." + {1: "idle", 2: "active", 3: "detected", 4: "forced",
                                        5: "resources"}[record[name]])


def messages(path, settings, seen):
    """The messages of the capture, or of the file."""
    if settings.get("container") == "messages":
        seen.add("container.file")
        data = pathlib.Path(path).read_bytes()
    elif settings.get("transport") == "tcp":
        seen.add("transport.tcp")
        data = b""
        last = 0
        for _, frame in packets(path):
            place = 54 if frame[12:14] == b"\x86\xdd" else 34
            seq = struct.unpack("!I", frame[place + 4 : place + 8])[0]
            payload = frame[place + (frame[place + 12] >> 4) * 4 :]
            if payload:
                check(not last or seq == last, "a gap in the TCP stream")
                last = (seq + len(payload)) & 0xFFFFFFFF
                data += payload
    else:
        seen.add("transport.udp")
        for _, frame in packets(path):
            place = 54 if frame[12:14] == b"\x86\xdd" else 34
            check(struct.unpack("!H", frame[place + 4 : place + 6])[0] == len(frame) - place, "bad UDP length")
            check(len(frame) <= 1514, "a message needs fragments")
            yield frame[place + 8 :]
        return
    while data:
        size = struct.unpack("!H", data[2:4])[0]
        check(16 <= size <= len(data), "a message is cut")
        yield data[:size]
        data = data[size:]


def order(records):
    return collections.Counter(json.dumps(item, sort_keys=True) for item in records)


def second_opinion(found, collector, reverse):
    """The package netflow must read the same counters and ports.

    It gives reverse counters the names of the forward ones, so only the ports count then.
    """
    templates = {"netflow": {}, "ipfix": {}}
    theirs = collections.Counter()
    waiting = []
    for data in found:
        try:
            packet = netflow.parse_packet(data, templates)
        except (netflow.v9.V9TemplateNotRecognized, netflow.ipfix.IPFIXTemplateNotRecognized):
            waiting.append(data)
            continue
        except RuntimeError:
            # netflow 0.12 cannot withdraw templates. Such a message has no records.
            check("template.withdrawn" in collector.seen and data == found[-1], "netflow failed")
            continue
        ready = [packet] + [netflow.parse_packet(item, templates) for item in waiting]
        waiting = []
        for item in ready:
            for flow in getattr(item, "flows", []):
                values = flow.data if hasattr(flow, "data") else flow
                if not isinstance(values, dict):
                    values = dict(values)
                name = lambda *names: next((values[key] for key in names if key in values), None)
                packets_ = name("IN_PKTS", "IN_PACKETS", "packetDeltaCount")
                if packets_ is None:
                    continue
                counters = (0, 0) if reverse else (packets_, name("IN_BYTES", "IN_OCTETS", "octetDeltaCount"))
                theirs[(*counters,
                       name("L4_SRC_PORT", "SRC_PORT", "sourceTransportPort"),
                       name("L4_DST_PORT", "DST_PORT", "destinationTransportPort"))] += 1
    mine = collections.Counter(
        (*((0, 0) if reverse else (item["packets"], item["octets"])), item["sourcePort"], item["destinationPort"])
        for item in collector.records)
    check(theirs == mine, f"the package netflow reads {len(theirs - mine)} other records")
    return sum(theirs.values())


def verify(capture, export, truth, settings):
    with open(truth) as file:
        expected = [json.loads(line) for line in file]
    if settings["format"] == "sflow":
        datagrams = []
        for time, frame in packets(export):
            place = 54 if frame[12:14] == b"\x86\xdd" else 34
            check(struct.unpack("!H", frame[place + 4 : place + 6])[0] == len(frame) - place, "bad UDP length")
            check(len(frame) <= 1514 and frame[place + 2 : place + 4] == struct.pack("!H", settings.get("port", 6343)),
                  "a wrong datagram")
            datagrams.append((time, frame[place + 8 :]))
        return FlowSamples.verify(captured(capture), datagrams, export, expected, settings)
    metered, skipped = meter(capture, settings)
    bare = [{key: value for key, value in item.items() if key not in ("exportMicrosecond", "lost", "unread", "application")}
            for item in expected]
    if settings["format"] != "ipfix":
        for item in metered:
            item["endReason"] = 0
    difference = order(metered) - order(bare), order(bare) - order(metered)
    check(not difference[0] and not difference[1],
          f"metering gives {list(difference[0])[:2]}, expected {list(difference[1])[:2]}")
    seen = set()
    collector = Collector(seen)
    found = list(messages(export, settings, seen))
    for data in found:
        collector.read(data)
    check(not collector.unread, "records without any template")
    arrived = [{key: value for key, value in item.items() if key not in ("exportMicrosecond", "lost", "unread")}
               for item in expected if not item.get("lost")]
    if settings["format"] != "ipfix":
        for item in arrived:
            del item["endReason"]
    difference = order(collector.records) - order(arrived), order(arrived) - order(collector.records)
    check(not difference[0] and not difference[1],
          f"messages hold {list(difference[0])[:2]}, expected {list(difference[1])[:2]}")
    check(bool(collector.gaps) == any(item.get("lost") for item in expected) or "lossPercent" in settings,
          "a gap without a loss")
    check_options(collector, settings, seen)
    if any(item["packets"] and item["sourcePort"] == 0 for item in expected):
        seen.add("packet.fragment")
    # netflow 0.12 cannot read fields of variable length.
    count = 0 if settings.get("applicationNames") else second_opinion(
        found, collector, settings.get("bidirectional"))
    line = (f"{len(expected)} records in {collector.messages} messages match, "
            f"{collector.gaps} gaps, {skipped} IPv6 packets skipped, {count} records read twice")
    return line, seen


def check_options(collector, settings, seen):
    whole = lambda value: int.from_bytes(value, "big")
    totals = []
    for kind, record in collector.options:
        if kind == 258:
            distance = settings.get("sampling", 1)
            if 305 in record:
                check((whole(record[304]), whole(record[305]), whole(record[306])) == (1, 1, distance - 1),
                      "wrong sampling")
            else:
                check((whole(record[34]), whole(record[35])) == (distance, 1), "wrong sampling")
            seen.add("record.sampling")
        elif kind == 259:
            check(record[82].rstrip(b"\0") == b"eth%d" % (whole(record["scope"]) - 1), "wrong interface")
            seen.add("record.interfaces")
        else:
            totals.append((whole(record[41]), whole(record[42])))
            seen.add("record.statistics")
    check(totals == sorted(totals), "a total went down")
    if settings.get("sampling", 1) > 1:
        seen.add("sampling.count")


def check_example(path):
    with tempfile.TemporaryDirectory() as name:
        folder = pathlib.Path(name)
        files = [folder / f"{path.stem}{end}" for end in ("-in.pcap", ".out", ".jsonl")]
        examples = path.parent
        summary = json.loads(subprocess.run(
            [sys.argv[1], "flows", "--profile", examples / "flows-office.json", "--count", "1500",
             "--script", examples / "flows-script.json", "--exporter", path, "--export", files[1],
             "--export-truth", files[2], "--json", files[0]],
            check=True, stdout=subprocess.PIPE).stdout)
        settings = json.loads(path.read_text())
        line, seen = verify(*files, settings)
        row = summary["export"]["coverage"][0]
        unclaimed = seen & set(row["missing"])
        check(not unclaimed, f"{path.stem} shows unclaimed {sorted(unclaimed)}")
        check(row["covered"] == len(seen), f"{path.stem} claims more than its messages show")
        # One wrong bit in a message must not pass.
        data = files[1].read_bytes()
        generator = random.Random(1)
        missed = 0
        for _ in range(12):
            changed = bytearray(data)
            changed[generator.randrange(82, len(data))] ^= 1 << generator.randrange(8)
            damaged = folder / "damaged"
            damaged.write_bytes(changed)
            try:
                verify(files[0], damaged, files[2], settings)
                missed += 1
            except Exception:
                pass
        # Export times, AS numbers and the headers of the packets do not affect a record.
        check(missed <= 4, f"{missed} damaged copies passed")
        return f"{path.stem}: {line}", seen


def main():
    if len(sys.argv) == 5:
        with open(sys.argv[4]) as file:
            print(verify(*sys.argv[1:4], json.load(file))[0])
        return
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    root = pathlib.Path(__file__).resolve().parents[1] / "Examples"
    proven = set()
    with concurrent.futures.ProcessPoolExecutor(6) as pool:
        for line, seen in pool.map(check_example, sorted(root.glob("export-*.json"))):
            print(line)
            proven |= seen
    print(f"{len(proven)} export behaviours seen in the messages")


if __name__ == "__main__":
    try:
        main()
    except (Bad, FlowSamples.Bad) as error:
        sys.exit(str(error))
