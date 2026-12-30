"""Exercise both encoders and both readers without a live network interface."""
import argparse
import base64
import hashlib
import hmac
import json
import subprocess
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from scapy.all import PcapReader, PcapNgWriter, TCP

from ScapyFlow import flow_rows
from ScapyReplay import benchmark, office
from VerifyEnterprise import require, verify


def check_follow(run, capture, folder, manifest):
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
                       "postgres", "http2", "modbus", "bgp", "tacacs", "ldapSASL", "dfs"}:
            frames = json.loads(run("inspect", capture, f"messages {index} {service}"))
            lengths = [0, 0]
            for frame in frames:
                side = frame["reverse"]
                require(frame["offset"] == lengths[side] and frame["length"] > 0, "frame boundary")
                lengths[side] += frame["length"]
            require(lengths == [len(sent), len(received)], f"{service} stream lengths")
        if service in {"tacacs", "ldapSASL", "dfs", "https13"}:
            check_specifications(run, capture, folder, index, service, sent, received)
        actual = [bytearray(), bytearray()]
        ends = []
        for chunk in chunks:
            require(chunk["gap"] == 0, f"unexpected gap in {service}")
            actual[chunk["reverse"]].extend(base64.b64decode(chunk["data"], validate=True))
            if chunk["end"]:
                ends.append(chunk["reverse"])
        require(actual == [sent, received] and sorted(ends) == [False, True],
                f"TCP reassembly mismatch in {service}")


def traffic_secrets(sent, received):
    """Derive a key log from the documented fixture PSK and the handshake on the wire."""
    def mac(key, data):
        return hmac.digest(key, data, "sha256")

    def expand(secret, label, context):
        label = b"tls13 " + label
        return mac(secret, b"\0\x20" + bytes([len(label)]) + label + b"\x20" + context + b"\1")

    def digest(data):
        return hashlib.sha256(data).digest()

    def record(data):
        size = 5 + int.from_bytes(data[3:5], "big")
        return bytes(data[:size]), bytes(data[size:])

    empty, zeros = digest(b""), bytes(32)
    early = mac(zeros, digest(b"SwiftPacketBench external PSK"))
    handshake = mac(expand(early, b"derived", empty), zeros)
    hello, _ = record(sent)
    reply, rest = record(received)
    transcript = hello[5:] + reply[5:]
    keys = {name + "_HANDSHAKE_TRAFFIC_SECRET": expand(handshake, label, digest(transcript))
            for name, label in (("CLIENT", b"c hs traffic"), ("SERVER", b"s hs traffic"))}
    # The server's encrypted flight completes the transcript for the application secrets.
    flight, _ = record(rest)
    secret = keys["SERVER_HANDSHAKE_TRAFFIC_SECRET"]
    key = mac(secret, b"\0\x10\x09tls13 key\0\1")[:16]
    iv = mac(secret, b"\0\x0c\x08tls13 iv\0\1")[:12]
    transcript += AESGCM(key).decrypt(iv, flight[5:], flight[:5])[:-1]
    master = mac(expand(handshake, b"derived", empty), zeros)
    for name, label in (("CLIENT", b"c ap traffic"), ("SERVER", b"s ap traffic")):
        keys[name + "_TRAFFIC_SECRET_0"] = expand(master, label, digest(transcript))
    nonce = hello[11:43].hex()
    return "".join(f"{name} {nonce} {value.hex()}\n" for name, value in keys.items())


def check_specifications(run, capture, folder, index, service, sent, received):
    """Decode the content of protected or nested messages in a generated stream."""
    kind = {"tacacs": "tacacs", "ldapSASL": "sasl", "dfs": "dfs", "https13": "tls13"}[service]
    secret = folder / "secret"
    secret.write_text(traffic_secrets(sent, received) if kind == "tls13" else "swiftpacketbench")
    command = f"decode-stream {index} {kind}" + (f" {secret}" if kind in ("tacacs", "tls13") else "")
    text = run("inspect", capture, command)
    rows = json.loads(text)
    if kind == "tls13":
        plain = [b"".join(base64.b64decode(r["content"]) for r in rows
                          if r["contentType"] == 23 and r["reverse"] == side) for side in (False, True)]
        require(plain[0].startswith(b"GET ") and plain[1].startswith(b"HTTP/1.1 200"), "TLS 1.3 content")
        require([r["epoch"] for r in rows].count("application") == 4, "TLS 1.3 records")
    else:
        require(len(rows) == (1 if kind == "dfs" else 2), f"{service} decoded messages")
        require({"tacacs": "authorizationReply", "sasl": "plaintext", "dfs": "files2.example.test"}[kind] in text,
                f"{service} content")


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
        for name in ("office", "sensors", "services", "workday", "directory"):
            capture = folder / f"{name}.pcap"
            truth = folder / f"{name}.json"
            result = json.loads(run("--enterprise", "120", "--seed", "42", "--profile",
                                    root / "Examples" / f"{name}.json", "--truth", truth,
                                    capture, "--json"))
            manifest = json.loads(truth.read_text())
            verify(capture, manifest)
            check_flow_rows(capture, manifest)
            check_follow(run, capture, folder, manifest)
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
                writer.linktype = 1
                writer.write_header(None)
                for packet in reader:
                    # Scapy rebuilds TACACS+ bodies in clear text, so copy the bytes it read.
                    micros = int(packet.time * 1_000_000)
                    writer.write_packet(packet.original, *divmod(micros, 1_000_000))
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
