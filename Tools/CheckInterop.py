"""Exercise both encoders and both readers without a live network interface."""
import argparse
import base64
import json
import subprocess
import tempfile
from pathlib import Path

from scapy.all import PcapReader, PcapNgWriter, TCP

from ScapyFlow import flow_rows
from ScapyReplay import benchmark, office
from VerifyEnterprise import require, verify


def check_follow(run, capture, manifest):
    # Enterprise flows have unique client ports and in-order delivery.
    targets = {}
    for flow in manifest["flows"]:
        if flow["transport"] == "tcp":
            targets.setdefault(flow["service"], flow["clientPort"])
    streams = {port: [None, bytearray(), bytearray()] for port in targets.values()}
    with PcapReader(str(capture)) as reader:
        for index, packet in enumerate(reader):
            if TCP not in packet:
                continue
            tcp = packet[TCP]
            port = max(tcp.sport, tcp.dport)
            if port not in streams:
                continue
            stream = streams[port]
            if stream[0] is None:
                stream[0] = index
            stream[1 if port == tcp.sport else 2].extend(tcp.original[4 * tcp.dataofs:])
    for service, port in targets.items():
        index, sent, received = streams[port]
        chunks = json.loads(run("inspect", capture, f"follow {index}"))
        if service in {"smtp", "imap", "pop3", "ftp", "ldap", "smb", "redis", "mysql",
                       "postgres", "http2", "modbus", "bgp"}:
            frames = json.loads(run("inspect", capture, f"messages {index} {service}"))
            lengths = [0, 0]
            for frame in frames:
                side = frame["reverse"]
                require(frame["offset"] == lengths[side] and frame["length"] > 0, "frame boundary")
                lengths[side] += frame["length"]
            require(lengths == [len(sent), len(received)], f"{service} stream lengths")
        actual = [bytearray(), bytearray()]
        ends = []
        for chunk in chunks:
            require(chunk["gap"] == 0, f"unexpected gap in {service}")
            actual[chunk["reverse"]].extend(base64.b64decode(chunk["data"], validate=True))
            if chunk["end"]:
                ends.append(chunk["reverse"])
        require(actual == [sent, received] and sorted(ends) == [False, True],
                f"TCP reassembly mismatch in {service}")


def check_edits(run, capture, folder):
    with PcapReader(str(capture)) as reader:
        index, packet = next((i, p) for i, p in enumerate(reader)
                             if TCP in p and p[TCP].dport == 6379 and bytes(p[TCP].payload))
    original = packet[TCP].original[packet[TCP].dataofs * 4:]
    payload = original + b"extra"
    edited = folder / "edited.pcapng"
    run("inspect", capture, f"session {index}", f"tcp-data {index} {base64.b64encode(payload).decode()}",
        f"write {edited}")
    seq = {}
    found = False
    with PcapReader(str(edited)) as reader:
        for packet in reader:
            tcp = packet[TCP]
            body = tcp.original[tcp.dataofs * 4:]
            found |= body == payload
            if tcp.flags.A:
                require(tcp.ack == seq[tcp.dport], "edited TCP acknowledgment")
            require(tcp.seq == seq.get(tcp.sport, tcp.seq), "edited TCP sequence")
            seq[tcp.sport] = (tcp.seq + len(body) + tcp.flags.S + tcp.flags.F) % (1 << 32)
            del tcp.chksum
            require(bytes(packet) == packet.original, "edited transport checksum")
    require(found and len(seq) == 2, "edited payload and both directions")


def check_flow_rows(capture, manifest):
    def key(row):
        return tuple(row[k] for k in ("transport", "client", "clientPort", "server", "serverPort"))

    expected = {key(row): row for row in manifest["flows"]}
    for row in flow_rows(capture):
        original = expected.pop(key(row))
        for field in ("clientBytes", "serverBytes", "clientPackets", "serverPackets",
                      "firstMicrosecond", "lastMicrosecond", "closeMicrosecond"):
            require(row.get(field) == original.get(field), f"{key(row)} mismatch in {field}")
        if row["transport"] == "tcp":
            size = 74 if ":" in row["client"] else 54
            require(row["tcpTail"] == dict(fromServer=False, frameBytes=size), "Unexpected ACK")
    require(not expected, "Missing Scapy flow records")


def check(binary):
    root = Path(__file__).resolve().parents[1]

    def run(*args):
        return subprocess.check_output([binary, *args], text=True)

    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory)
        for name in ("office", "sensors", "services", "workday"):
            capture = folder / f"{name}.pcap"
            truth = folder / f"{name}.json"
            result = json.loads(run("--enterprise", "120", "--seed", "42", "--profile",
                                    root / "Examples" / f"{name}.json", "--truth", truth,
                                    capture, "--json"))
            manifest = json.loads(truth.read_text())
            verify(capture, manifest)
            check_flow_rows(capture, manifest)
            check_follow(run, capture, manifest)
            require(len(run("inspect", capture, "sessions").splitlines()) == len(manifest["flows"]),
                    f"{name} native session count")
            if name == "services":
                check_edits(run, capture, folder)
            profile = json.loads((root / "Examples" / f"{name}.json").read_text())
            labels = {flow["service"] for flow in manifest["flows"]}
            require(set(profile["services"]) <= labels, f"{name} missing TCP service")
            require(result["captureSHA256"] == manifest["captureSHA256"], "report digest")
            converted = capture.with_suffix(".pcapng")
            with PcapReader(str(capture)) as reader, PcapNgWriter(str(converted)) as writer:
                for packet in reader:
                    writer.write(packet)
            for source in (capture, converted):
                audit = json.loads(run("inspect", source, "audit"))
                require(audit["exact"] == audit["packets"] == result["packets"],
                        f"{source.name} wire discrepancies {audit['failures']}")
            replay = json.loads(run("replay", converted, "--workers", "1,4", "--unfused"))
            for field in ("flows", "frameBytes", "packets"):
                require(replay["counts"][field] == result[field], f"PCAPNG {field}")
            require(replay["counts"]["validTransport"] == result["packets"], "PCAPNG checksums")
            pairs = run("inspect", capture, "pairs").splitlines()
            expected = sum(flow["serverPackets"] > 0 for flow in manifest["flows"])
            matches = json.loads(run("inspect", capture, "matches"))
            require(len(matches["answered"]) == expected and not matches["unanswered"]
                    and not matches["unmatchedReplies"], f"{name} exchange classification")
            require(len(pairs) == expected, f"{name} expected {expected} pairs, got {len(pairs)}")
            print(f"{name} passed PCAPNG replay and {len(pairs)} exchange checks")

        external = benchmark(binary, office(120), "--workers", "1,4", "--repeat", "2")
        counts = external["counts"]
        require(counts["packets"] == counts["validTransport"] == 480, "Scapy transport checksums")
        require(counts["flows"] == counts["validNetwork"] == 240, "Scapy flows or IPv4 checksums")
        print("Scapy-generated DNS and CoAP passed SwiftPacket replay")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    check(parser.parse_args().binary.resolve())
