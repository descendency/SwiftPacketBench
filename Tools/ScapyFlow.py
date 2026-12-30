"""Verify offline Scapy fixtures with SwiftPacketBench and SwiftFlow."""
import argparse
import heapq
import json
import subprocess
import tempfile
from decimal import Decimal
from pathlib import Path

from scapy.all import DNS, Ether, IP, IPv6, PcapReader, TCP, UDP

if __package__:
    from .ScapyReplay import export, office, office_hosts
else:
    from ScapyReplay import export, office, office_hosts


def http_session(index, first=0, tail=True, requests=2):
    """Return the flow key and a segmented HTTP keep-alive fixture."""
    if not 0 <= index < 16000 or first not in (0, 1) or not 1 <= requests <= 16:
        raise ValueError("Expected index 0...15999, first FIN side 0 or 1 and 1...16 requests")
    network = IP if index % 2 == 0 else IPv6
    hosts = office_hosts(index)
    ports = (40000 + index, 80)
    mac = ("02:00:00:00:00:01", "02:00:00:00:00:02")
    seq = [100, 200]
    timestamps = [0, 0]
    request = b"GET / HTTP/1.1\r\nHost: sensor.example.test\r\n\r\n"
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    steps = [(0, "S", b""), (1, "SA", b""), (0, "A", b"")]
    steps += [(0, "A", request[:12]), (0, "PA", request[12:]), (1, "PA", response)] * requests
    steps += [(first, "FA", b""), (1-first, "FA", b"")]
    if tail:
        steps.append((first, "A", b""))
    packets = []
    for i, (a, flags, payload) in enumerate(steps):
        b = 1-a
        timestamps[a] = 1 + 2*i
        packet = (Ether(src=mac[a], dst=mac[b]) / network(src=hosts[a], dst=hosts[b])
                  / TCP(sport=ports[a], dport=ports[b], flags=flags, seq=seq[a],
                        ack=seq[b] if i else 0, options=[("NOP", None), ("NOP", None),
                                                       ("Timestamp", (timestamps[a], timestamps[b]))]) / payload)
        seq[a] += len(payload) + int("S" in flags or "F" in flags)
        packet.time = Decimal(index * 10 + 4 + i * 2) / 1000
        packets.append(packet)
    return ("tcp", hosts[0], ports[0], hosts[1], 80), packets


def web_office(sessions, requests=2):
    """Interleave DNS, CoAP and concurrent HTTP sessions in capture order."""
    if not 1 <= sessions <= 16000 or not 1 <= requests <= 16:
        raise ValueError("Expected 1...16000 sessions and 1...16 requests")
    expected = {}

    def web():
        queue = []
        for i in range(sessions):
            _, packets = http_session(i, i % 2, requests=requests)
            while queue and queue[0][0] <= packets[0].time:
                yield heapq.heappop(queue)[2]
            for packet in packets:
                heapq.heappush(queue, (packet.time, i, packet))
        while queue:
            yield heapq.heappop(queue)[2]

    for i in range(sessions):
        client, server = office_hosts(i)
        expected["tcp", client, 40000+i, server, 80] = ("http", requests)
    return heapq.merge(office(sessions), web(), key=lambda packet: packet.time), expected


class Connection:
    def __init__(self, key, stamp, expectations):
        proto, client, sport, server, dport = key
        self.row = dict(transport=proto, client=client, clientPort=sport, server=server,
                        serverPort=dport, firstMicrosecond=stamp, clientPackets=0,
                        serverPackets=0, clientBytes=0, serverBytes=0, service=proto)
        self.pending = {}
        self.fins = set()
        self.stage = 0
        if proto == "udp" and dport == 53:
            self.row.update(service="dns", transactions=0)
        elif key in expectations:
            service, count = expectations.pop(key)
            if (proto != "tcp" or service not in ("http", "tls", "ssh", "redis")
                    or type(count) is not int or count < 1):
                raise ValueError("Expected a TCP analyzer and positive transaction count")
            self.row.update(service=service, transactions=count)

    def add(self, segment, server, size, stamp):
        side = "server" if server else "client"
        self.row[side + "Packets"] += 1
        self.row[side + "Bytes"] += size
        self.row["lastMicrosecond"] = stamp
        if isinstance(segment, TCP):
            self.tcp(segment, server, size, stamp)
        elif self.row["service"] == "dns":
            dns = segment.payload
            if (not isinstance(dns, DNS) or dns.qr != server or dns.qdcount != 1
                    or len(dns.qd) != 1 or dns.opcode or dns.rcode or dns.tc):
                raise ValueError("Expected a complete successful DNS exchange")
            q = dns.qd[0]
            question = (q.qname.lower(), q.qtype, q.qclass)
            if server:
                if self.pending.pop(dns.id, None) != question:
                    raise ValueError("Unmatched DNS response")
                self.row["transactions"] += 1
            elif dns.id in self.pending:
                raise ValueError("Duplicate outstanding DNS id")
            else:
                self.pending[dns.id] = question

    def tcp(self, tcp, server, size, stamp):
        if self.stage < 3:
            if server != (self.stage == 1) or int(tcp.flags) != (2, 18, 16)[self.stage]:
                raise ValueError("Expected SYN, SYN-ACK and ACK")
            self.stage += 1
            return
        if tcp.flags.S or tcp.flags.R:
            raise ValueError("Reused or reset TCP connection")
        if len(self.fins) == 2:
            tail = self.row["tcpTail"]
            if tail["frameBytes"] or tail["fromServer"] != server or int(tcp.flags) != 16 or tcp.payload:
                raise ValueError("Expected at most one final bare ACK")
            tail["frameBytes"] = size
        elif tcp.flags.F:
            if server in self.fins:
                raise ValueError("Repeated TCP FIN")
            self.fins.add(server)
            if len(self.fins) == 2:
                self.row.update(closeMicrosecond=stamp, tcpTail=dict(fromServer=not server, frameBytes=0))

    def finish(self):
        if self.pending or (self.row["transport"] == "tcp" and len(self.fins) != 2):
            raise ValueError("Unfinished DNS exchange or TCP connection")
        return self.row


def flow_rows(path, *, expectations=None):
    """Derive directional records from an ordered Ethernet fixture."""
    expectations = dict(expectations or {})
    connections = {}
    previous = Decimal(-1)
    with PcapReader(str(path)) as reader:
        for packet in reader:
            ip = packet.payload
            segment = ip.payload
            if (not isinstance(packet, Ether) or len(packet.original) != packet.wirelen
                    or not isinstance(ip, (IP, IPv6)) or not isinstance(segment, (TCP, UDP))
                    or (isinstance(ip, IP) and (ip.frag or ip.flags.MF))):
                raise ValueError("Expected full Ethernet / IP / TCP or UDP frames without fragments")
            length = ip.len if isinstance(ip, IP) else ip.plen + 40
            header = ip.ihl * 4 if isinstance(ip, IP) else 40
            if (length != len(packet.original) - 14 or header < (20 if isinstance(ip, IP) else 40)
                    or (isinstance(segment, UDP) and segment.len != length - header)
                    or (isinstance(segment, TCP) and not 20 <= segment.dataofs * 4 <= length - header)):
                raise ValueError("Inconsistent packet lengths or Ethernet padding")
            if packet.time < previous:
                raise ValueError("Capture times must be ordered")
            previous = packet.time
            stamp = round(packet.time * 1_000_000)
            proto = "tcp" if isinstance(segment, TCP) else "udp"
            key = (proto, ip.src, segment.sport, ip.dst, segment.dport)
            reverse = (proto, ip.dst, segment.dport, ip.src, segment.sport)
            if key == reverse:
                raise ValueError("Ambiguous flow direction")
            server = reverse in connections
            if server:
                key = reverse
            if key not in connections:
                connections[key] = Connection(key, stamp, expectations)
            connections[key].add(segment, server, len(packet.original), stamp)
    if expectations:
        raise ValueError(f"Unused transaction expectations {list(expectations)}")
    return [conn.finish() for conn in connections.values()]


def export_flows(capture, manifest, packets, *, expectations=None):
    """Create a fresh PCAP and matching SwiftFlow manifest from a single-pass iterable."""
    capture, manifest = Path(capture), Path(manifest)
    if capture.suffix.lower() != ".pcap":
        raise ValueError("Expected a .pcap destination")
    metadata = export(capture, packets)
    try:
        rows = flow_rows(capture, expectations=expectations)
        truth = dict(schemaVersion=1, captureSHA256=metadata["captureSHA256"], flows=rows)
        stream = manifest.open("x")
        try:
            with stream:
                json.dump(truth, stream)
        except BaseException:
            manifest.unlink()
            raise
        return dict(metadata, flows=len(rows))
    except BaseException:
        capture.unlink()
        raise


def benchmark_flows(binary, engine, packets, *, expectations=None, repeats=3, workers=(0, 2, 4)):
    """Replay identical bytes and verify capture accounting and per-flow events."""
    with tempfile.TemporaryDirectory() as root:
        capture, manifest = Path(root) / "input.pcap", Path(root) / "truth.json"
        expected = export_flows(capture, manifest, packets, expectations=expectations)
        packet = json.loads(subprocess.check_output([Path(binary).resolve(), "replay", capture]))
        flow = json.loads(subprocess.check_output([Path(engine).resolve(), capture, manifest,
                                                   str(repeats), ",".join(map(str, workers))]))
        if (packet["captureSHA256"] != expected["captureSHA256"]
                or any(packet["counts"][k] != expected[k] for k in ("packets", "frameBytes", "flows"))
                or any(flow[k] != expected[k] for k in ("captureSHA256", "packets", "flows"))):
            raise ValueError("Replay accounting differs from the exported capture")
        return dict(swiftPacket=packet, swiftFlow=flow)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("engine")
    parser.add_argument("sessions", type=int)
    parser.add_argument("--http-requests", type=int, choices=range(1, 17))
    args = parser.parse_args()
    if not 1 <= args.sessions <= 16000:
        parser.error("sessions must be 1...16000")
    packets, expected = (web_office(args.sessions, args.http_requests) if args.http_requests
                         else (office(args.sessions), {}))
    print(json.dumps(benchmark_flows(args.binary, args.engine, packets, expectations=expected), indent=2))
