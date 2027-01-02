"""Check the samples and counters of sFlow 5 against the packets that they come from.

FlowExport.py uses this module. It shares no code with the generator. The pool of a sample tells which
packet of its interface was picked, so every sample is compared with that packet in the capture, and
every counter with a count of all packets before it. If the tool sflowtool of InMon is installed, it
reads the same datagrams as a second opinion.
"""

import collections
import ipaddress
import json
import shutil
import struct
import subprocess

EPOCH_UPTIME = 3_600_000
ETHERNET = ["dot3Stats" + name for name in (
    "AlignmentErrors", "FCSErrors", "SingleCollisionFrames", "MultipleCollisionFrames", "SQETestErrors",
    "DeferredTransmissions", "LateCollisions", "ExcessiveCollisions", "InternalMacTransmitErrors",
    "CarrierSenseErrors", "FrameTooLongs", "InternalMacReceiveErrors", "SymbolErrors")]


class Bad(Exception):
    pass


def need(ok, reason):
    if not ok:
        raise Bad(reason)


def card(data):
    return ":".join(f"{byte:02x}" for byte in data)


def number_of(mac):
    """Generated hosts have the number of their side in the MAC address."""
    return mac[5] if mac[1] == 3 else mac[1]


class Traffic:
    """The packets by the interface where they came in, and the counters at any time."""

    def __init__(self, packets):
        self.inside = collections.defaultdict(list)
        self.events = []
        for time, frame, size in packets:
            if len(frame) < 34 or frame[12:14] == b"\x86\xdd" and len(frame) < 54:
                continue
            kind = "Broadcast" if frame[:6] == b"\xff" * 6 else "Multicast" if frame[0] & 1 else "Unicast"
            source, target = number_of(frame[6:12]), number_of(frame[:6])
            self.inside[source].append((time, frame, size))
            self.events.append((time, source, target if kind == "Unicast" else None, kind, size + 4))
        self.place = 0
        self.totals = collections.defaultdict(collections.Counter)

    def count(self, until):
        """Count the packets before this time. Calls must come in order."""
        while self.place < len(self.events) and self.events[self.place][0] < until:
            _, source, target, kind, size = self.events[self.place]
            self.totals[source].update({"inOctets": size, "in" + kind: 1})
            if target is not None:
                self.totals[target].update({"outOctets": size, "outUnicast": 1})
            self.place += 1
        return self.totals


def facts(frame, size):
    """What a switch can read in one packet."""
    v6 = frame[12:14] == b"\x86\xdd"
    if v6:
        source, target, protocol, later = frame[22:38], frame[38:54], frame[20], False
        tos, octets, body = struct.unpack("!H", frame[14:16])[0] >> 4 & 255, 40 + struct.unpack("!H", frame[18:20])[0], frame[54:]
    else:
        source, target, protocol, tos = frame[26:30], frame[30:34], frame[23], frame[15]
        octets, body = struct.unpack("!H", frame[16:18])[0], frame[34:]
        later = struct.unpack("!H", frame[20:22])[0] & 0x1FFF != 0
    ports = struct.unpack("!HH", body[:4]) if protocol in (6, 17) and not later and len(body) > 3 else (0, 0)
    result = {
        "source": str(ipaddress.ip_address(source)), "destination": str(ipaddress.ip_address(target)),
        "sourcePort": ports[0], "destinationPort": ports[1], "protocol": protocol, "tos": tos, "octets": octets,
        "frameLength": size + 4, "sourceMacAddress": card(frame[6:12]), "destinationMacAddress": card(frame[:6]),
    }
    if protocol == 6:
        result["tcpFlags"] = body[13] if not later and len(body) > 13 else 0
    return result


class Words:
    """XDR: everything fills words of four bytes."""

    def __init__(self, data):
        self.data = data

    def take(self, size):
        need(size <= len(self.data), "a record is cut")
        part, self.data = self.data[:size], self.data[size:]
        return part

    def word(self):
        return struct.unpack("!I", self.take(4))[0]

    def words(self, count):
        return struct.unpack(f"!{count}I", self.take(4 * count))

    def long(self):
        return struct.unpack("!Q", self.take(8))[0]

    def opaque(self):
        size = self.word()
        part = self.take(size)
        need(not any(self.take(-size % 4)), "padding is not zero")
        return part

    def address(self):
        kind = self.word()
        need(kind in (1, 2), "an unknown address")
        return str(ipaddress.ip_address(self.take(4 if kind == 1 else 16)))

    def records(self):
        for _ in range(self.word()):
            form = self.word()
            body = Words(self.opaque())
            yield form, body
            need(not body.data, f"record {form} is too long")


class Agent:
    def __init__(self, traffic, settings, seen):
        self.traffic, self.settings, self.seen = traffic, settings, seen
        self.expected = self.gaps = self.datagrams = 0
        self.last = {}
        self.found = []

    def read(self, time, data):
        self.datagrams += 1
        reader = Words(data)
        need(reader.word() == 5, "not version 5")
        need(reader.address() == self.settings.get("exporter", "10.3.0.1"), "another agent")
        if ":" in self.settings.get("exporter", ""):
            self.seen.add("agent.ipv6")
        part, sequence, uptime = reader.words(3)
        need(part == self.settings.get("domain", 1) and uptime == EPOCH_UPTIME + time // 1000, "a wrong header")
        if sequence != self.expected + 1:
            need(sequence > self.expected, "a sequence number moved back")
            self.gaps += 1
            self.seen.add("sequence.gap")
        # A loss of datagrams is the only reason for a loss of samples.
        self.whole = sequence == self.expected + 1
        self.expected = sequence
        for form, body in reader.records():
            need(form in (1, 2, 3, 4), "an unknown sample")
            need((form > 2) == self.settings.get("expandedSamples", False), "forms are mixed")
            (self.packet if form % 2 else self.counters)(time, form > 2, body)
        need(not reader.data, "bytes after the last sample")

    def start(self, kind, expanded, body):
        sequence = body.word()
        source = body.words(2) if expanded else divmod(body.word(), 1 << 24)
        last = self.last.get((kind, source), 0)
        need(sequence == last + 1 if not self.gaps else sequence > last, "samples are not in order")
        self.last[kind, source] = sequence
        if expanded:
            self.seen.add("sample.expanded")
        return source

    def packet(self, time, expanded, body):
        self.seen.update({"sample.flow", "format.sflow"})
        kind, index = self.start("packet", expanded, body)
        rate, pool, drops = body.words(3)
        if expanded:
            (way, source), (form, target) = body.words(2), body.words(2)
        else:
            (way, source), (form, target) = (divmod(body.word(), 1 << 30) for _ in range(2))
        need((kind, way, source, drops) == (0, 0, index, 0), "a wrong source")
        when, frame, size = self.traffic.inside[index][pool - 1]
        need(0 <= time - when <= 1_000_000, "a sample waited for more than a second")
        fact = facts(frame, size) | {"input": index, "sampling": rate, "samplePool": pool}
        if rate > 1:
            self.seen.add("sampling.random")
        if form:
            need((form, target) == (2, 0) and frame[0] & 1, "a wrong output")
            fact["outputCount"] = 0
            self.seen.add("output.multiple")
        else:
            need(target == number_of(frame[:6]), "another output")
            fact["output"] = target
        v6 = frame[12:14] == b"\x86\xdd"
        self.seen.add("family.ipv6" if v6 else "family.ipv4")
        if not v6 and struct.unpack("!H", frame[20:22])[0] & 0x3FFF:
            self.seen.add("packet.fragment")
        forms = []
        for form, record in body.records():
            forms.append(form)
            self.about(form, record, frame, fact, v6)
        need(forms == sorted(set(forms)) and {1, 2} & set(forms), "no packet in a sample")
        self.found.append(("packet", fact))

    def about(self, form, record, frame, fact, v6):
        family = "IPv6" if v6 else "IPv4"
        if form == 1:
            need(record.words(3) == (1, fact["frameLength"], 4), "a wrong frame")
            need(record.opaque() == frame[:self.settings.get("headerBytes", 128)], "other bytes than in the packet")
            self.seen.add("packet.header")
        elif form == 2:
            need(record.word() == fact["frameLength"], "a wrong frame length")
            cards = record.take(8), record.take(8)
            need(cards == (frame[6:12] + b"\0\0", frame[:6] + b"\0\0"), "other MAC addresses")
            need(record.word() == struct.unpack("!H", frame[12:14])[0], "another type")
            self.seen.add("packet.ethernet")
        elif form in (3, 4):
            need((form == 4) == v6, "another family")
            size, protocol = record.words(2)
            ends = [str(ipaddress.ip_address(record.take(16 if v6 else 4))) for _ in range(2)]
            rest = record.words(4)
            need([size, protocol, *ends, *rest] == [
                fact["octets"], fact["protocol"], fact["source"], fact["destination"], fact["sourcePort"],
                fact["destinationPort"], fact.get("tcpFlags", 0), fact["tos"]], "other fields than in the packet")
            self.seen.add("packet.ipv6" if v6 else "packet.ipv4")
        elif form == 1001:
            fact["vlanId"], _, fact["postVlanId"], _ = record.words(4)
            self.seen.add("path.switch")
        elif form == 1002:
            fact[f"ipNextHop{family}Address"] = record.address()
            fact[f"source{family}PrefixLength"], fact[f"destination{family}PrefixLength"] = record.words(2)
            self.seen.add("path.router")
        elif form == 1003:
            fact[f"bgpNextHop{family}Address"] = record.address()
            own, fact["bgpSourceAsNumber"], _ = record.words(3)
            path = []
            for _ in range(record.word()):
                need(record.word() in (1, 2), "an unknown part of a path")
                path += record.words(record.word())
            fact["bgpDestinationAsNumber"] = path[-1]
            communities, _ = record.words(record.word()), record.word()
            need(own == 64512 and communities == (64512 << 16 | 100,), "other communities")
            self.seen.add("path.gateway")
        elif form == 1004:
            need(record.word() == 106, "another character set")
            fact["sourceUser"] = record.opaque().decode()
            need(record.word() == 106 and not record.opaque(), "another user")
            self.seen.add("path.user")
        elif form == 1005:
            way = record.word()
            need(fact["sourcePort" if way == 1 else "destinationPort"] == 80, "a wrong direction")
            fact["url"], fact["host"] = record.opaque().decode(), record.opaque().decode()
            self.seen.add("path.url")
        else:
            raise Bad(f"an unknown record {form}")

    def counters(self, time, expanded, body):
        self.seen.add("sample.counters")
        kind, index = self.start("counters", expanded, body)
        total = self.traffic.count(time)
        fact = {"sourceType": kind, "sourceIndex": index}
        for form, record in body.records():
            if form == 1:
                mine = total[index]
                need(record.words(2) == (index, 6) and record.long() == 10**9, "another interface")
                need(record.words(2) == (1, 3), "another state")
                inside = record.long(), *record.words(6)
                outside = record.long(), *record.words(5)
                need(inside == (mine["inOctets"], mine["inUnicast"], mine["inMulticast"], mine["inBroadcast"], 0, 0, 0),
                     f"the packets give {dict(mine)}, and the agent says {inside}")
                need(outside == (mine["outOctets"], mine["outUnicast"], 0, 0, 0, 0) and record.word() == 0,
                     f"the packets give {dict(mine)}, and the agent says {outside}")
                fact |= {"interface": index, "speed": 10**9} | {name: mine[name] for name in (
                    "inOctets", "outOctets", "inUnicast", "inMulticast", "inBroadcast", "outUnicast")}
                self.seen.add("counters.interface")
            elif form == 2:
                values = dict(zip(ETHERNET, record.words(13)))
                need(list(values.values()) == list(range(1, 14)), "other errors")
                fact |= {name: values[name] for name in (ETHERNET[1], ETHERNET[12])}
                self.seen.add("counters.ethernet")
            elif form == 5:
                names = ["vlan", "octets", "unicast", "multicast", "broadcast"]
                values = record.word(), record.long(), *record.words(3)
                all_ = [sum(port[name] for port in total.values())
                        for name in ("inOctets", "inUnicast", "inMulticast", "inBroadcast")]
                need(list(values) == [1, *all_] and record.word() == 0, "another count of the VLAN")
                fact |= dict(zip(names, values))
                self.seen.add("counters.vlan")
            elif form == 1001:
                loads = record.words(3)
                need(loads[2] == 2**32 - 1, "the third load is known")
                fact |= {"load5Seconds": loads[0] / 100, "load1Minute": loads[1] / 100,
                         "totalMemory": record.long(), "freeMemory": record.long()}
                self.seen.add("counters.processor")
            elif form == 1005:
                fact["name"] = record.opaque().decode()
                self.seen.add("counters.port-name")
            else:
                raise Bad(f"unknown counters {form}")
        self.found.append(("counters", fact))


def second_opinion(path, samples, headers):
    """What sflowtool says about the packets, in its format of one line for each."""
    tool = shutil.which("sflowtool")
    if not tool:
        return 0
    text = subprocess.run([tool, "-l", "-r", path], check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.decode()
    lines = [line.split(",") for line in text.splitlines() if line.startswith("FLOW,")]
    need(len(lines) == len(samples), f"sflowtool reads {len(lines)} packets")
    for line, fact in zip(lines, samples):
        # Without the start of the packet it gives the length of the IP packet instead.
        size = "frameLength" if headers else "octets"
        theirs = [line[2], *line[4:6], *map(ipaddress.ip_address, line[9:11]), line[11], int(line[12], 0), *line[14:16], line[17 if headers else 18], line[19]]
        mine = [fact["input"], fact["sourceMacAddress"].replace(":", ""), fact["destinationMacAddress"].replace(":", ""),
                *(fact[name] for name in ("source", "destination", "protocol", "tos", "sourcePort", "destinationPort",
                                          size, "sampling"))]
        need([str(item) for item in theirs] == [str(item) for item in mine], f"sflowtool reads {theirs}, expected {mine}")
    return len(lines)


def verify(packets, datagrams, path, expected, settings):
    """Return a line about the check, and the behaviours that the datagrams show."""
    traffic, seen = Traffic(packets), {"transport.udp"}
    agent = Agent(traffic, settings, seen)
    for time, data in datagrams:
        agent.read(time, data)
    arrived = [item for item in expected if not item.get("lost")]
    found = [(kind, {name: str(value) for name, value in fact.items()}) for kind, fact in agent.found]
    wanted = [(item["kind"], item["fields"]) for item in arrived]
    need(len(found) == len(wanted), f"{len(found)} samples, expected {len(wanted)}")
    for one, other in zip(found, wanted):
        need(one == other, f"the datagrams hold {one}, expected {other}")
    need(bool(agent.gaps) == (len(arrived) < len(expected)) or "lossPercent" in settings, "a gap without a loss")
    # With a random distance, the number of samples is near the share that was asked for.
    rate = settings.get("sampling", 1)
    every = sum(len(packets) for packets in traffic.inside.values())
    count = sum(item["kind"] == "packet" for item in expected)
    need(abs(count * rate - every) <= 5 * rate * (every / rate) ** 0.5 + rate * 4, f"{count} samples of {every} packets")
    twice = second_opinion(path, [fact for kind, fact in agent.found if kind == "packet"],
                           settings.get("headerBytes", 128) > 0)
    return (f"{len(expected)} samples in {agent.datagrams} datagrams match, {agent.gaps} gaps, "
            f"{twice} packets read twice"), seen
