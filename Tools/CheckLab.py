"""End-to-end checks for the optional Scapy workbench."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from scapy.all import ARP, Ether, ICMPv6EchoRequest, ICMPv6EchoReply, IP, IPv6, UDP, fragment, fragment6, CookedLinux, CookedLinuxV2, Dot11, RadioTap

from PacketLab import ReplaySink, export, extension, inventory, loopback, namespace, office
from ScapyReplay import audit, benchmark, transform, native_fields, native_header
from VerifyEnterprise import require


def check_edits(binary, folder):
    from scapy.contrib.coap import CoAP
    packets = list(office(2))
    original = folder / "edit.pcap"
    export(original, packets)
    for index in (3, 7):
        fields = json.loads(subprocess.check_output([binary, "inspect", original, f"unit {index}"]))
        fields["payload"] = "MjUuMDAw"
        changed = transform(binary, packets, f"replace {index} {json.dumps(fields)}")
        require(bytes(changed[index][CoAP].payload) == b"25.000", "CoAP replacement")
        report = audit(binary, changed)
        require(report["exact"] == 8 and not report["invalidNetwork"]
                and not report["invalidTransport"], "edited wire validity")
    damaged = packets[0].copy()
    damaged[IP].chksum = 1
    damaged[UDP].chksum = 2
    report = audit(binary, [damaged])
    require(report["invalidNetwork"] == report["invalidTransport"] == [0], "checksum detection")
    repaired = transform(binary, [damaged], "repair")
    require(bytes(repaired[0]) == bytes(packets[0]), "checksum repair")
    mac1, mac2 = "02:00:00:00:00:01", "02:00:00:00:00:02"
    a, b = "192.0.2.1", "192.0.2.2"
    v6a, v6b = "2001:db8::1", "2001:db8::2"
    forward, reverse = Ether(src=mac1, dst=mac2), Ether(src=mac2, dst=mac1)
    pairs = [forward / ARP(op=1, hwsrc=mac1, psrc=a, pdst=b),
             reverse / ARP(op=2, hwsrc=mac2, hwdst=mac1, psrc=b, pdst=a),
             forward / IPv6(src=v6a, dst=v6b) / ICMPv6EchoRequest(id=42, seq=1),
             reverse / IPv6(src=v6b, dst=v6a) / ICMPv6EchoReply(id=42, seq=1),
             packets[0], packets[3]]
    for i, packet in enumerate(pairs):
        packet.time = i
    capture = folder / "matches.pcap"
    export(capture, pairs)
    matches = json.loads(subprocess.check_output([binary, "inspect", capture, "matches"]))
    require([m["kind"] for m in matches["answered"]] == ["ARP", "ICMPv6"], "matched replies")
    require(matches["unanswered"] == [4] and matches["unmatchedReplies"] == [5], "unpaired records")
    shifted = folder / "shifted.pcapng"
    merged = folder / "combined.pcapng"
    subprocess.check_output([binary, "inspect", capture, "retime 1 1 2", f"write {shifted}"])
    subprocess.check_output([binary, "merge", capture, shifted, merged])
    from scapy.all import PcapReader
    with PcapReader(str(merged)) as reader:
        actual = [(int(p.time * 1_000_000_000), p.original) for p in reader]
    expected = sorted([(i * 1_000_000_000, bytes(p)) for i, p in enumerate(pairs)]
                      + [(1 + i * 500_000_000, bytes(p)) for i, p in enumerate(pairs)])
    require(actual == expected, "nanosecond scheduling and mixed-input merge")
    print("Verified application edits, checksum repair, reply matching and capture merging")


def check_headers(binary):
    from scapy.layers.rip import RIP
    from scapy.layers.tftp import TFTP
    from scapy.layers.rtp import RTP
    from scapy.layers.dhcp6 import DHCP6_Solicit
    from scapy.contrib.ripng import RIPng
    from scapy.contrib.tzsp import TZSP
    from scapy.contrib.pnio import ProfinetIO
    from scapy.contrib.vqp import VQP
    from scapy.contrib.mpls import MPLS

    envelope = IP(src="192.0.2.1", dst="192.0.2.2") / UDP(sport=52000, dport=40000)
    for header in [RIP(cmd=2, version=2), RIPng(cmd=2), TFTP(op=4), TZSP(type=1),
                   ProfinetIO(frameID=0x1234), VQP(seq=0xabcdef01), DHCP6_Solicit(trid=0x123456),
                   MPLS(label=0x12345, cos=5, s=1, ttl=64),
                   RTP(sequence=513, marker=1, timestamp=0x12345678, sourcesync=0xfedcba98)]:
        cls = type(header)
        limit = 9 if cls == RTP else None
        actual = native_fields(binary, envelope / header, cls, prefix=limit)
        decoded = cls(bytes(header))
        expected = {f.name: int(decoded.getfieldval(f.name)) for f in header.fields_desc[:limit]}
        require(actual == expected, f"{cls.__name__} header mismatch")
        require(native_header(binary, envelope / header, cls, actual, prefix=limit) == bytes(header),
                f"{cls.__name__} header encoding")
    from scapy.fields import (LEShortField, LEIntField, LEThreeBytesField, LELongField,
                              LenField, FieldLenField, LEFieldLenField)
    from scapy.packet import Packet

    class LittleHeader(Packet):
        fields_desc = [LEShortField("a", 1), LEThreeBytesField("b", 2),
                       LEIntField("c", 3), LELongField("d", 4)]

    values = dict(a=0x1234, b=0x123456, c=0xfedcba98, d=0xffffffffffffffff)
    sample = envelope / LittleHeader(**values)
    shell = namespace(binary, [sample])
    require(shell["fields"](sample, LittleHeader) == values, "little endian decode")
    values["a"] = 5
    require(shell["encode_header"](sample, LittleHeader, values) == bytes(LittleHeader(**values)),
            "little endian encode")
    for invalid in [{}, dict(values, a=-1), dict(values, c=1 << 32), dict(values, extra=1)]:
        try:
            native_header(binary, sample, LittleHeader, invalid)
        except ValueError:
            continue
        raise ValueError("Invalid header accepted")
    from scapy.fields import FlagsField

    class ReverseFlags(Packet):
        fields_desc = [FlagsField("options", 0, -16, [])]

    flags = envelope / ReverseFlags(options=0xabcd)
    decoded = native_fields(binary, flags, ReverseFlags)
    require(decoded == {"options": 0xabcd} and
            native_header(binary, flags, ReverseFlags, decoded) == bytes([0xcd, 0xab]), "LE flags")

    class Counts(Packet):
        fields_desc = [LenField("a", 10, fmt="B"), FieldLenField("b", 0x1234),
                       LEFieldLenField("c", 0x12345678, fmt="<I")]

    counts = envelope / Counts()
    observed = native_fields(binary, counts, Counts)
    require(observed == dict(a=10, b=0x1234, c=0x12345678), "stored length fields")
    require(native_header(binary, counts, Counts, observed) == bytes(Counts()), "length encoding")
    from scapy.fields import StrLenField, StrFixedLenField, LESignedShortField

    class Record(Packet):
        fields_desc = [LESignedShortField("delta", -300),
                       FieldLenField("size", None, length_of="body", fmt="B"),
                       StrLenField("body", b"", length_from=lambda pkt: pkt.size),
                       StrFixedLenField("tag", b"AB", length=2)]

    record = envelope / Record(body=b"hello")
    fields = native_fields(binary, record, Record)
    require(fields == dict(delta=-300, size=5, body=b"hello", tag=b"AB"), "record fields")
    for body in (b"", b"x", bytes(range(255))):
        changed = dict(fields, body=body)
        del changed["size"]
        require(native_header(binary, record, Record, changed) == bytes(Record(body=body)),
                "variable length serialization")
    for bad in [dict(fields, body=b""), dict(fields, tag=b"A"), dict(fields, delta=-32769)]:
        try:
            native_header(binary, record, Record, bad)
        except ValueError:
            continue
        raise ValueError("Accepted invalid record")
    v6 = IPv6(src="2001:db8::1", dst="2001:db8::2") / UDP()
    values = native_fields(binary, v6, IPv6)
    require(values["src"] == bytes(v6)[8:24] and native_header(binary, v6, IPv6, values) == bytes(v6)[:40],
            "IPv6 header encoding")
    print("Verified IPv6, signed fields, binary tags and resized records")
    from scapy.layers.dhcp6 import DHCP6OptUnknown
    from scapy.fields import ConditionalField, ByteField, ShortField

    class OptionalRecord(Packet):
        fields_desc = [ByteField("kind", 0), ConditionalField(ShortField("code", 42),
                       lambda pkt: pkt.kind == 1), ByteField("end", 9)]

    for flag in (0, 1):
        header = OptionalRecord(kind=flag)
        data = native_fields(binary, envelope / header, OptionalRecord)
        require(("code" in data) == bool(flag), "conditional field presence")
        require(native_header(binary, envelope / header, OptionalRecord, data) == bytes(header),
                "conditional field serialization")
        try:
            native_header(binary, envelope / header, OptionalRecord, dict(data, kind=1-flag))
        except ValueError:
            pass
        else:
            raise ValueError("Conditional edit changed the original layout")
    for network in [IP(src="192.0.2.1", dst="192.0.2.2"), IPv6(src="2001:db8::1", dst="2001:db8::2")]:
        packet = network / UDP(sport=53000, dport=53001) / DHCP6OptUnknown(optcode=65000, data=b"abc")
        original = bytes(packet)
        edited = shell["edit_udp"](packet, DHCP6OptUnknown, data=b"longer value")
        expected = network / UDP(sport=53000, dport=53001) / DHCP6OptUnknown(optcode=65000, data=b"longer value")
        require(bytes(edited) == bytes(expected) and bytes(packet) == original, "UDP edit and checksums")
    print("Verified conditional fields and Swift-encoded UDP edits on both IP families")
    nested = envelope / MPLS(label=100, s=0) / MPLS(label=200, s=1)
    require(native_fields(binary, nested, MPLS, 2)["label"] == 200, "layer occurrence")
    for ids in ([], [1, 0x12345678], list(range(15))):
        example = envelope / RTP(sync=ids)
        values = native_fields(binary, example, RTP)
        require(values["numsync"] == len(ids) and values["sync"] == ids, "RTP CSRC decode")
        require(native_header(binary, example, RTP, values) == bytes(RTP(sync=ids)), "RTP CSRC build")
        changed = shell["edit_udp"](example, RTP, sync=[9, 10, 11])
        require(bytes(changed) == bytes(envelope / RTP(sync=[9, 10, 11])), "RTP CSRC resize")
    for invalid in (dict(values, sync=[]), dict(values, sync=list(range(16)), numsync=16)):
        try:
            native_header(binary, example, RTP, invalid)
        except ValueError:
            continue
        raise ValueError("Accepted invalid RTP count")
    from scapy.fields import PacketField, PacketListField, StrNullField, StrField

    class Reading(Packet):
        fields_desc = [LEShortField("sensor", 0), ByteField("level", 0)]

        def extract_padding(self, data):
            return b"", data

    class Batch(Packet):
        fields_desc = [StrNullField("site", b""), PacketField("anchor", None, Reading),
                       FieldLenField("count", None, count_of="samples", fmt="B"),
                       PacketListField("samples", [], Reading, count_from=lambda p: p.count),
                       StrField("comment", b"")]

    def batch(samples):
        return envelope / Batch(site=b"hq", anchor=Reading(sensor=512, level=1),
                                samples=[Reading(**row) for row in samples], comment=b"ok\0")

    rows = [dict(sensor=i, level=10+i) for i in range(4)]
    packet = batch(rows)
    values = native_fields(binary, packet, Batch)
    require(values == dict(site=b"hq", anchor=dict(sensor=512, level=1),
                           count=4, samples=rows, comment=b"ok\0"), "record list decode")
    for changed in [[], rows[:2], rows + rows]:
        edited = shell["edit_udp"](packet, Batch, samples=changed)
        require(bytes(edited) == bytes(batch(changed)), "record list resize")
    for invalid in [dict(values, count=2), dict(values, site=b"bad\0tag"),
                    dict(values, anchor={}), dict(values, samples=rows[:1] + [{}]*3)]:
        try:
            native_header(binary, packet, Batch, invalid)
        except ValueError:
            continue
        raise ValueError("Invalid packet list accepted")
    from scapy.layers.smb2 import SMB2_Close_Request, SMB2_FILEID
    close = SMB2_Close_Request(FileId=SMB2_FILEID(Persistent=1, Volatile=2))
    decoded = native_fields(binary, envelope / close, SMB2_Close_Request)
    require(decoded["FileId"] == {"Persistent": 1, "Volatile": 2}, "SMB2 identifier")
    require(native_header(binary, envelope / close, SMB2_Close_Request, decoded) == bytes(close),
            "SMB2 nested close request")
    from scapy.fields import ScalingField, UUIDField
    from scapy.contrib.postgres import ParameterStatus
    from scapy.contrib.pfcp import IE_SourceInterface
    from uuid import UUID

    class SensorReading(Packet):
        fields_desc = [UUIDField("id", None), UUIDField("mixed", None, uuid_fmt=UUIDField.FORMAT_LE),
                       UUIDField("reverse", None, uuid_fmt=UUIDField.FORMAT_REV),
                       ScalingField("temperature", 0, scaling=0.25, offset=-40, fmt="<h", unit="C")]

    identifier = UUID("00112233-4455-6677-8899-aabbccddeeff")
    for temperature in (-50.25, -40.0, 18.75):
        reading = SensorReading(id=identifier, mixed=identifier, reverse=identifier, temperature=temperature)
        sample = envelope / reading
        values = shell["fields"](sample, SensorReading)
        require(all(values[k] == identifier.bytes for k in ("id", "mixed", "reverse")), "UUID byte order")
        require(values["temperature"] == int((temperature+40)*4), "Raw temperature")
        require(shell["measurements"](sample, SensorReading) ==
                {"temperature": {"value": temperature, "unit": "C"}}, "Calibrated temperature")
        require(native_header(binary, sample, SensorReading, values) == bytes(reading), "Sensor round trip")
    pg = ParameterStatus(len=9, parameter=b"x", value=b"hi")
    pg_values = native_fields(binary, envelope / pg, ParameterStatus)
    require(pg_values["tag"] == ord("S") and
            native_header(binary, envelope / pg, ParameterStatus, pg_values) == bytes(pg), "PostgreSQL tag")
    element = IE_SourceInterface(interface=1, extra_data=b"abc")
    values = native_fields(binary, envelope / element, IE_SourceInterface)
    require(values["length"] == 4 and values["extra_data"] == b"abc", "PFCP length")
    values.pop("length")
    values["extra_data"] = b"abcdefgh"
    require(native_header(binary, envelope / element, IE_SourceInterface, values) ==
            bytes(IE_SourceInterface(interface=1, extra_data=b"abcdefgh")), "PFCP resize")
    print("Verified calibrated telemetry, three UUID orders, PostgreSQL tags and PFCP resizing")
    print("Verified nested telemetry records, resizing, null delimiters and trailing binary data")
    print("Verified counted integer lists, RTP resizing and rejection of inconsistent counts")
    print("Verified nine Scapy headers, mixed widths, encoding bounds and repeated layer selection")


def check_transport(binary, services, sessions, engine=None):
    from scapy.all import PcapReader, TCP
    profile = Path(__file__).resolve().parents[1] / "Examples" / "services.json"
    truth = services.with_suffix(".json")
    generated = json.loads(subprocess.check_output([
        binary, "--enterprise", str(sessions), "--seed", "42", "--profile", profile,
        "--truth", truth, services, "--json"]))
    tcp = dict(ipv4=0, ipv6=0, forwardBytes=0, reverseBytes=0)
    udp = dict(ipv4=0, ipv6=0, payloadBytes=0)
    count = 0
    with PcapReader(str(services)) as reader:
        for packet in reader:
            count += 1
            family = "ipv4" if IP in packet else "ipv6"
            segment = packet.payload.payload
            if isinstance(segment, TCP):
                if segment.flags.S and not segment.flags.A:
                    tcp[family] += 1
                key = "forwardBytes" if segment.sport >= 49152 else "reverseBytes"
                tcp[key] += len(segment.original) - 4 * segment.dataofs
            else:
                require(isinstance(segment, UDP), "Unexpected service transport")
                udp[family] += 1
                udp["payloadBytes"] += segment.len - 8
    require(count == generated["packets"] and tcp["ipv4"] + tcp["ipv6"] == sessions,
            "Unexpected service packet or session count")
    for protocol, expected in [("tcp", tcp), ("udp", udp)]:
        actual = subprocess.check_output([binary, "inspect", services, f"loopback {protocol}"])
        require(json.loads(actual) == expected, f"Swift {protocol} loopback totals")
    partial = subprocess.run([binary, "inspect", services, "filter tcp and src port 6379",
                              "loopback tcp"], capture_output=True)
    require(partial.returncode != 0, "Incomplete TCP sessions must fail")
    evidence = dict(captureSHA256=generated["captureSHA256"], packets=count, tcp=tcp, udp=udp)
    if engine:
        report = json.loads(subprocess.check_output([engine, services, truth, "2", "0,2,4"]))
        for key in ("captureSHA256", "packets", "flows"):
            require(generated[key] == report[key], f"Shared service capture mismatch in {key}")
        workers = [row["workers"] for row in report["series"]]
        require(workers == [0, 2, 4] and all(len(row["nanoseconds"]) == 2 for row in report["series"]),
                "Incomplete shared-capture replay")
        require(report["flows"] == 2 * sessions and
                2 * report["transactions"]["http.ok"] == generated["httpMessages"], "Flow totals")
        evidence.update(flows=report["flows"], workers=workers, transactions=report["transactions"])
    print(json.dumps(evidence))


def check(binary, local, scale=False, engine=None):
    check_headers(binary)
    modules = inventory()
    require("layers.dns" in modules["layers"] and "contrib.coap" in modules["contrib"],
            "missing Scapy modules")
    require(extension("contrib.coap").CoAP.__name__ == "CoAP", "CoAP import")
    require(extension("layers.dns").DNS.__name__ == "DNS", "DNS import")
    try:
        extension("unregistered")
    except ValueError:
        pass
    else:
        raise ValueError("unregistered module accepted")
    print(f"Scapy {modules['scapy']} on {modules['platform']} · "
          f"{len(modules['layers'])} standard and {len(modules['contrib'])} contributed modules")
    with tempfile.TemporaryDirectory() as directory:
        check_edits(binary, Path(directory))
        path = Path(directory) / "fixture.pcap"
        handoff = export(path, office(3))
        try:
            export(path, office(1))
        except FileExistsError:
            pass
        else:
            raise ValueError("overwrote existing file")
        result = json.loads(subprocess.check_output([binary, "replay", path]))
        require(result["captureSHA256"] == handoff["captureSHA256"], "handoff digest")
        raw = [p.payload for p in office(2)]
        for group in (raw, [CookedLinux(proto=0x0800) / raw[0]],
                      [CookedLinuxV2(proto=0x0800) / raw[0]]):
            result = benchmark(binary, group)
            require(result["counts"]["validTransport"] == len(group), "IP link types")
        for group in ([Dot11()], [RadioTap() / Dot11()]):
            require(benchmark(binary, group)["counts"]["packets"] == 1, "wireless record")
        mixed = [raw[0], next(office(1)), raw[4], CookedLinux(proto=0x0800) / raw[1]]
        mixed[0].sniffed_on = "raw-ip"
        mixed[2].sniffed_on = "raw-ip"
        mixed[1].comments = [b"test annotation"]
        mixed[1].direction = 1
        mixed_file = path.with_name("mixed.pcapng")
        metadata = export(mixed_file, iter(mixed))
        from scapy.all import rdpcap
        reread = rdpcap(str(mixed_file))
        require([p.original for p in reread] == [bytes(p) for p in mixed], "mixed PCAPNG bytes")
        require(reread[0].sniffed_on == "raw-ip", "interface name")
        copied = transform(binary, mixed)
        require(copied[1].comments == [b"test annotation"] and copied[1].direction == 1,
                "PCAPNG packet metadata")
        short = Ether(bytes(mixed[1])[:-4])
        short.wirelen = len(short.original) + 4
        require(audit(binary, [short])["failures"] == {"truncated": [0]}, "wire length metadata")
        result = benchmark(binary, iter(mixed), pcapng=True)
        require(result["captureSHA256"] == metadata["captureSHA256"], "mixed digest")
        require(result["counts"]["validTransport"] == 4 and audit(binary, mixed)["exact"] == 4,
                "mixed transport validation")
        invalid = path.with_name("mixed.pcap")
        try:
            export(invalid, [raw[0], next(office(1))])
        except ValueError:
            require(not invalid.exists(), "partial mixed-link export")
        else:
            raise ValueError("mixed links accepted")
        names = namespace(binary, list(office(3)))
        require(names["replay"]()["counts"]["packets"] == 12, "console replay")
        require(len(names["inspect_native"]("matches")["answered"]) == 6, "native matches")
        require(names["inspect_native"]("unit 2")["messageID"] == 0, "native fields")
        require(names["audit"]()["exact"] == 12, "console byte audit")
        require(len(names["native"](None, "has CoAP")) == 6, "CoAP selection")
        require(not names["native"](None, "has TCP"), "empty selection")
        for ip, split in [(IP(src="192.0.2.1", dst="192.0.2.2"), fragment),
                          (IPv6(src="2001:db8::1", dst="2001:db8::2"), fragment6)]:
            message = ip / UDP(sport=51000, dport=7001) / (b"abc" * 1200)
            pieces = split(message, 1280)
            require(len(pieces) > 1, "expected fragmented UDP")
            whole = transform(binary, reversed(pieces), "defrag")
            require(len(whole) == 1 and bytes(whole[0][UDP]) == bytes(message.__class__(bytes(message))[UDP]),
                    "reversed fragments")
            require(not transform(binary, pieces[:-1], "defrag"), "missing fragment")
        sink = ReplaySink(binary, batch=5)
        for packet in office(3):
            sink.push(packet)
        sink.stop()
        require([r["counts"]["packets"] for r in sink.reports] == [5, 5, 2], "sink flush")
        print("Verified portable handoff, interactive namespace and PipeTools batches")
        if local:
            check_transport(binary, path.with_name("services.pcap"), 16000 if scale else 120, engine)
            transport = path.with_name("loopback.pcap")
            export(transport, office(32))
            local_result = json.loads(subprocess.check_output([binary, "inspect", transport, "loopback"]))
            require(local_result["ipv4"] == local_result["ipv6"] == 64, "Swift UDP loopback")
            require(local_result["payloadBytes"] > 0, "Swift loopback byte count")
            report = benchmark(binary, loopback(office(32)), "--workers", "1,4")
            require(report["counts"]["validTransport"] == 128, "loopback replay")
            print("Verified 128 IPv4 and IPv6 loopback datagrams")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--loopback", action="store_true")
    parser.add_argument("--scale", action="store_true", help="Check 16,000 service sessions on loopback")
    parser.add_argument("--flow", type=Path, help="Replay the same loopback fixture with SwiftFlow")
    args = parser.parse_args()
    if (args.scale or args.flow) and not args.loopback:
        parser.error("--scale and --flow require --loopback")
    check(args.binary.resolve(), args.loopback, args.scale, args.flow.resolve() if args.flow else None)
