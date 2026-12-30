"""Benchmark offline Scapy iterables with the SwiftPacketBench replay command."""
import argparse
import base64
import hashlib
import json
import math
import struct
import subprocess
import tempfile
from decimal import Decimal
from pathlib import Path

from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, IPv6, UDP, conf, rdpcap
from scapy.contrib.coap import CoAP


def export(path, packets):
    """Stream packets to nanosecond PCAP or multi-interface PCAPNG by suffix."""
    path = Path(path)
    count = size = 0
    ng = path.suffix.lower() == ".pcapng"
    interfaces = {}
    link = None
    stream = path.open("xb")
    digest = hashlib.sha256()

    def append(data):
        stream.write(data)
        digest.update(data)

    def option(code, value):
        if isinstance(value, str):
            value = value.encode("utf-8")
        if len(value) > 65535:
            raise ValueError("PCAPNG option exceeds 65535 bytes")
        return struct.pack("<HH", code, len(value)) + value + bytes(-len(value) % 4)

    def block(tag, body):
        length = 12 + len(body)
        append(struct.pack("<II", tag, length))
        append(body)
        append(struct.pack("<I", length))

    try:
        with stream:
            if ng:
                block(0x0a0d0d0a, struct.pack("<IHHq", 0x1a2b3c4d, 1, 0, -1))
            for packet in packets:
                # Use the portable LINKTYPE_RAW for both IP versions.
                kind = 101 if isinstance(packet, (IP, IPv6)) else conf.l2types.get(type(packet))
                if kind not in (0, 1, 101, 105, 108, 113, 117, 127, 276):
                    raise ValueError(f"Unsupported capture type {type(packet).__name__}")
                interface = getattr(packet, "sniffed_on", None)
                if ng:
                    key = (kind, interface)
                    if key not in interfaces:
                        interfaces[key] = len(interfaces)
                        # if_tsresol = 9, followed by an optional interface name.
                        opts = struct.pack("<HHB3x", 9, 1, 9)
                        if isinstance(interface, str) and interface:
                            opts += option(2, interface)
                        block(1, struct.pack("<HHI", kind, 0, 262144) + opts + bytes(4))
                elif link is None:
                    link = kind
                    append(struct.pack("<IHHIIII", 0xa1b23c4d, 2, 4, 0, 0, 262144, link))
                elif kind != link:
                    raise ValueError("Use one link type per PCAP")
                frame = bytes(packet)
                if len(frame) > 262144:
                    raise ValueError("Frame exceeds snapshot length")
                wirelen = len(frame)
                if packet.original == frame and packet.wirelen is not None:
                    wirelen = max(wirelen, packet.wirelen)
                if wirelen > 0xffffffff:
                    raise ValueError("Original length exceeds capture limits")
                stamp = Decimal(str(packet.time))
                if not stamp.is_finite() or not 0 <= stamp < 2**32:
                    raise ValueError("Timestamp outside PCAP range")
                ticks = int(stamp * 1000000000)
                if ng:
                    high, low = divmod(ticks, 1 << 32)
                    header = struct.pack("<IIIII", interfaces[key], high, low, len(frame), wirelen)
                    opts = b"".join(option(1, text) for text in (packet.comments or []))
                    if packet.direction in (1, 2):
                        opts += option(2, struct.pack("<I", packet.direction))
                    if opts:
                        opts += bytes(4)
                    block(6, header + frame + bytes(-len(frame) % 4) + opts)
                else:
                    sec, ns = divmod(ticks, 1000000000)
                    append(struct.pack("<IIII", sec, ns, len(frame), wirelen))
                    append(frame)
                count += 1
                size += len(frame)
            if not count:
                raise ValueError("No packets")
    except BaseException:
        path.unlink()
        raise
    return {"packets": count, "frameBytes": size, "captureSHA256": digest.hexdigest()}


def audit(binary, packets, bindings=()):
    """Return native layer counts and byte discrepancies for a Scapy iterable."""
    with tempfile.TemporaryDirectory() as root:
        path = Path(root) / "audit.pcapng"
        expected = export(path, packets)
        commands = [f"bind {route} {number} {layer}" for route, number, layer in bindings]
        output = subprocess.check_output(
            [str(Path(binary).resolve()), "inspect", path, *commands, "audit"])
        report = json.loads(output.splitlines()[-1])
        if report["packets"] != expected["packets"]:
            raise ValueError("Swift and Scapy packet counts differ")
        return report


def inspect_packets(binary, packets, command, bindings=()):
    """Run an offline JSON inspector command on a temporary capture."""
    if not command.split() or command.split()[0] not in {"audit", "matches", "messages", "follow", "unit", "fields"}:
        raise ValueError("Expected a JSON inspection command")
    with tempfile.TemporaryDirectory() as root:
        path = Path(root) / "inspect.pcapng"
        export(path, packets)
        commands = [f"bind {route} {number} {layer}" for route, number, layer in bindings]
        output = subprocess.check_output(
            [str(Path(binary).resolve()), "inspect", path, *commands, command], text=True)
        return json.loads(output.split("\n", len(commands))[-1])


BITS = {"BitField", "BitEnumField", "FlagsField", "XBitField", "BitFieldLenField"}
WIDTHS = {"ByteField": 8, "ShortField": 16, "3BytesField": 24, "IntField": 32,
          "LongField": 64, "ThreeBytesField": 24, "IPField": 32, "MACField": 48}
LITTLE = {"LEMACField": 48, "LEShortField": 16, "LEThreeBytesField": 24, "LEX3BytesField": 24,
          "LE3BytesField": 24, "LEIntField": 32, "LELongField": 64}


LENGTHS = {"UTCTimeField": (8, "I"), "FieldLenField": (3, "H"), "LEFieldLenField": (3, "<H"), "LenField": (2, "H")}


def length_field(name, fmt):
    """Read the stored count verbatim, without executing a length adjustment."""
    if not isinstance(fmt, str) or not fmt:
        return None
    code = fmt[1:] if fmt[0] in "!><" else fmt
    width = {"B": 8, "H": 16, "I": 32, "L": 32, "Q": 64}.get(code)
    if not width:
        return None
    item = {"name": name, "bits": width}
    if fmt.startswith("<"):
        item["littleEndian"] = True
    return item


FIXED = {"StrFixedLenField": 2, "XStrFixedLenField": 2, "StrFixedLenEnumField": 3}
IP6 = {"IP6Field", "SourceIP6Field", "DestIP6Field"}


def scaled_field(name, fmt, factor, offset, unit):
    if (not isinstance(fmt, str) or not fmt or type(factor) not in (int, float)
            or type(offset) not in (int, float) or not isinstance(unit, str)
            or not factor or not math.isfinite(factor) or not math.isfinite(offset)):
        return None
    field = length_field(name, fmt.upper())
    if field:
        if fmt[-1].islower():
            field["signed"] = True
        field["scale"] = dict(factor=factor, offset=offset, unit=unit)
    return field


def uuid_field(name, order):
    if type(order) is not int or order not in (0, 1, 2):
        return None
    return dict(name=name, bits=128, binary=True, uuidOrder=("network", "mixed", "reversed")[order])


def binary_field(name, length):
    if type(length) is int and 0 <= length <= 65535:
        return {"name": name, "bits": length * 8, "binary": True}
    return None


def scalar_field(name, kind):
    if kind in IP6:
        return binary_field(name, 16)
    if kind in ("SourceIPField", "DestIPField"):
        return {"name": name, "bits": 32}
    if "Signed" in kind:
        item = scalar_field(name, kind.replace("Signed", ""))
        if item:
            item["signed"] = True
        return item
    key = kind.lstrip("X").replace("EnumField", "Field")
    if key in LITTLE:
        return {"name": name, "bits": LITTLE[key], "littleEndian": True}
    if key in WIDTHS:
        return {"name": name, "bits": WIDTHS[key]}
    return None


def header_layout(packet, layer, occurrence=1, *, prefix=None):
    """Translate a supported header or an explicit field prefix."""
    from scapy.packet import NoPayload
    from scapy.fields import ConditionalField
    if not isinstance(occurrence, int) or occurrence < 1:
        raise ValueError("Expected a positive layer occurrence")
    current = packet
    offset = 0
    while not isinstance(current, NoPayload):
        if type(current) is layer:
            occurrence -= 1
            if not occurrence:
                break
        # Require an actual trailing payload. Post-build padding, transforms
        # and trailers can make a length difference an unreliable offset.
        outer = bytes(current)
        inner = bytes(current.payload)
        if not outer.endswith(inner):
            raise ValueError("Payload is not a contiguous suffix")
        offset += len(outer) - len(inner)
        current = current.payload
    else:
        raise ValueError("Layer occurrence is absent")
    fields = current.fields_desc
    if prefix is not None:
        if not isinstance(prefix, int) or not 1 <= prefix <= len(fields):
            raise ValueError("Invalid field count")
        fields = fields[:prefix]
    schema = []
    lengths = {}
    counts = {}
    lists = {}
    parsed = None
    total = 0
    for field in fields:
        if type(field) is ConditionalField:
            if parsed is None:
                parsed = layer(bytes(current))
            if not field.cond(parsed):
                continue
            field = field.fld
        kind = type(field).__name__
        module = type(field).__module__
        if module == "scapy.contrib.postgres" and kind == "ByteTagField":
            kind = "ByteField"
        elif module == "scapy.contrib.pfcp" and kind == "ExtraDataField":
            if (field is not current.fields_desc[-1] or total % 8 or total < 32
                    or [f["name"] for f in schema[:2]] != ["ietype", "length"]):
                raise ValueError("Missing PFCP element boundary")
            if parsed is None:
                parsed = layer(bytes(current))
            overhead = total // 8 - 4
            size = parsed.length - overhead
            if size < 0 or size != len(parsed.getfieldval(field.name)):
                raise ValueError("Invalid PFCP element length")
            schema.append(dict(name=field.name, bits=0, binary=True, lengthFrom="length",
                               lengthIncludes=overhead))
            total += size * 8
            continue
        elif module != "scapy.fields":
            raise ValueError(f"Unsupported custom field {kind}")
        if getattr(field, "count_of", None) and (kind in LENGTHS or kind in BITS):
            counts[field.count_of] = field.name
        if kind in ("FieldListField", "PacketListField", "PacketField"):
            if total % 8:
                raise ValueError("Unaligned record")
            if parsed is None:
                parsed = layer(bytes(current))
            if kind == "FieldListField":
                inner = field.field
                spec = scalar_field("value", type(inner).__name__)
                if type(inner).__module__ != "scapy.fields" or not spec or spec.get("binary"):
                    raise ValueError("Expected integer elements")
                members = [spec]
            else:
                if not isinstance(field.cls, type):
                    raise ValueError("Dynamic packet classes are unsupported")
                members = []
                for child in field.cls.fields_desc:
                    child_kind = type(child).__name__
                    if type(child).__module__ != "scapy.fields":
                        raise ValueError("Expected fixed child fields")
                    member = scalar_field(child.name, child_kind)
                    if child_kind in BITS and not child.rev:
                        member = {"name": child.name, "bits": child.size}
                    if not member:
                        raise ValueError("Expected fixed child fields")
                    members.append(member)
            width = sum(member["bits"] for member in members)
            if not width or width % 8 or width > 524280:
                raise ValueError("Expected a whole-byte record")
            item = dict(name=field.name, bits=width, members=members)
            records = parsed.getfieldval(field.name)
            if kind == "PacketField":
                records = [records]
            else:
                source = counts.get(field.name)
                if field.length_from or getattr(field, "next_cls_cb", None):
                    raise ValueError("Unsupported record boundary")
                if field.count_from:
                    if (not source or parsed.getfieldval(source) != len(records)
                            or field.count_from(parsed) != len(records)):
                        raise ValueError("Invalid list count")
                    item["countFrom"] = source
                elif field is current.fields_desc[-1] and isinstance(current.payload, NoPayload):
                    item["remaining"] = True
                else:
                    raise ValueError("Missing list boundary")
                cap = min(field.max_count or conf.max_list_count, 65535 // (width // 8))
                if len(records) > cap:
                    raise ValueError("Oversized record list")
                lists[field.name] = dict(source=source, limit=cap, scalar=kind == "FieldListField")
            if kind != "FieldListField" and any(type(r) is not field.cls for r in records):
                raise ValueError("Unexpected packet class")
            schema.append(item)
            total += len(records) * width
            continue
        if kind in ("StrNullField", "StrField", "XStrField"):
            if field.remain or total % 8:
                raise ValueError("Unsupported byte string boundary")
            item = dict(name=field.name, bits=0, binary=True)
            if kind == "StrNullField":
                item["nullTerminated"] = True
            elif field is current.fields_desc[-1] and isinstance(current.payload, NoPayload):
                item["remaining"] = True
            else:
                raise ValueError("An unbounded byte string must be last")
            schema.append(item)
            total += len(field.i2m(current, current.getfieldval(field.name))) * 8
            if kind == "StrNullField":
                total += 8
            continue
        if kind == "UUIDField":
            item = uuid_field(field.name, field.uuid_fmt)
        elif kind == "ScalingField":
            item = scaled_field(field.name, field.fmt, field.scaling, field.offset, field.unit)
        elif kind in BITS:
            item = {"name": field.name, "bits": field.size}
            if getattr(field, "rev", False):
                if (field.size % 8 or field.tot_size * 8 != field.size
                        or field.end_tot_size * 8 != field.size):
                    raise ValueError("Reversed multi-field groups are unsupported")
                item["littleEndian"] = True
        elif kind in LENGTHS:
            item = length_field(field.name, field.fmt)
            if item and getattr(field, "length_of", None):
                lengths[field.length_of] = field.name
        elif kind in FIXED or kind in ("StrLenField", "XStrLenField"):
            if parsed is None:
                parsed = layer(bytes(current))
            length = field.length_from(parsed)
            item = binary_field(field.name, length)
            source = lengths.get(field.name)
            if source and item and parsed.getfieldval(source) == length:
                item.update(bits=0, lengthFrom=source)
            elif kind not in FIXED:
                raise ValueError("Expected a direct length field")
        else:
            item = scalar_field(field.name, kind)
        if (not item or (not item.get("binary") and not 1 <= item["bits"] <= 64)
                or (total % 8 and (item.get("littleEndian") or item.get("binary")))):
            raise ValueError(f"Unsupported field {field.name} ({kind})")
        schema.append(item)
        total += length * 8 if item.get("lengthFrom") else item["bits"]
    if not schema or total % 8 or total // 8 > len(bytes(current)) - len(bytes(current.payload)):
        raise ValueError("Expected a whole-byte header within the selected layer")
    if len(schema) > 1024 or len({f["name"] for f in schema}) != len(schema):
        raise ValueError("Ambiguous or oversized header")
    return {"offset": offset, "fields": schema, "lists": lists, "complete": prefix is None}


def native_fields(binary, packet, layer, occurrence=1, *, prefix=None):
    """Decode one resolved Scapy field layout in Swift."""
    layout = header_layout(packet, layer, occurrence, prefix=prefix)
    values = inspect_packets(binary, [packet], "fields 0 " + json.dumps(layout))
    def unpack(value):
        if isinstance(value, str):
            return base64.b64decode(value, validate=True)
        if isinstance(value, dict):
            return {k: unpack(v) for k, v in value.items()}
        if isinstance(value, list):
            return [unpack(v) for v in value]
        return value

    decoded = unpack(values)
    for name, info in layout["lists"].items():
        if info["scalar"]:
            decoded[name] = [entry["value"] for entry in decoded[name]]
    return decoded


def pack_record(schema, values):
    if not isinstance(values, dict):
        raise ValueError("Expected a record dictionary")
    values = values.copy()
    if set(values) != {f["name"] for f in schema}:
        raise ValueError("Supply exactly the fields in the selected header")
    for field in schema:
        value = values[field["name"]]
        if field.get("members"):
            if field.get("countFrom") or field.get("remaining"):
                values[field["name"]] = [pack_record(field["members"], row) for row in value]
            else:
                values[field["name"]] = pack_record(field["members"], value)
            continue
        if field.get("binary"):
            if (not isinstance(value, bytes) or len(value) > 65535 or
                    (field.get("nullTerminated") and b"\0" in value) or
                    (not any(field.get(k) for k in ("lengthFrom","remaining","nullTerminated"))
                     and len(value) * 8 != field["bits"])):
                raise ValueError("Invalid byte string width")
            values[field["name"]] = base64.b64encode(value).decode()
            continue
        signed = bool(field.get("signed"))
        bound = 1 << (field["bits"] - signed)
        if type(value) is not int or not (-bound if signed else 0) <= value < bound:
            raise ValueError(f"Invalid value for {field['name']}")
    return values


def layout_command(binary, packet, layout, command):
    """Use a temporary catalog for commands operating on a resolved Scapy template."""
    definition = {"fields": layout["fields"], "complete": layout.get("complete", False)}
    document = {"version": 6, "source": "PacketLab", "headers": {"selected": definition}}
    with tempfile.TemporaryDirectory() as root:
        path = Path(root) / "header.pcapng"
        export(path, [packet])
        catalog = Path(root) / "header.json"
        catalog.write_text(json.dumps(document))
        output = subprocess.check_output([str(Path(binary).resolve()), "inspect", path,
                                          f"catalog {catalog}", command], text=True)
        return output.split("\n", 1)[1]


def native_measurements(binary, packet, layer, occurrence=1, *, prefix=None):
    """Return unrounded engineering values and units, retaining raw counts in native_fields."""
    layout = header_layout(packet, layer, occurrence, prefix=prefix)
    command = f"measurements 0 {layout['offset']} selected"
    return json.loads(layout_command(binary, packet, layout, command))


def native_header(binary, packet, layer, values, occurrence=1, *, prefix=None):
    """Encode integer and bytes fields, optionally deriving lengths from byte strings."""
    layout = header_layout(packet, layer, occurrence, prefix=prefix)
    values = dict(values)
    for name, info in layout["lists"].items():
        items = values.get(name)
        source = info["source"]
        if (not isinstance(items, (list, tuple)) or len(items) > info["limit"]
                or (source and values.setdefault(source, len(items)) != len(items))):
            raise ValueError("Missing or inconsistent list count")
        if info["scalar"]:
            values[name] = [{"value": item} for item in items]
    for field in layout["fields"]:
        source = field.get("lengthFrom")
        if source:
            body = values.get(field["name"])
            if not isinstance(body, bytes):
                raise ValueError("Expected a byte string")
            stored = len(body) + field.get("lengthIncludes", 0)
            if values.setdefault(source, stored) != stored:
                raise ValueError("Length does not match body")
    values = pack_record(layout["fields"], values)
    command = "encode-header selected " + json.dumps(values)
    raw = bytes.fromhex(layout_command(binary, packet, layout, command))
    from scapy.fields import ConditionalField
    if layout["lists"] or any(type(f) is ConditionalField for f in layer.fields_desc[:prefix]):
        try:
            result = header_layout(layer(raw), layer, prefix=prefix)
        except (ValueError, IndexError, struct.error) as error:
            raise ValueError("Invalid conditional header") from error
        if result["fields"] != layout["fields"]:
            raise ValueError("Use a template with the desired conditional fields")
    return raw


def edit_datagram(binary, packet, layer, changes):
    """Return a rebuilt offline IP/UDP fixture with a Swift-encoded application header."""
    from scapy.packet import NoPayload
    network = packet.payload if type(packet) is Ether else packet
    if type(network) not in (IP, IPv6) or type(network.payload) is not UDP:
        raise ValueError("Expected an IPv4 or IPv6 UDP datagram")
    if type(network) is IP and (network.frag or network.flags.MF):
        raise ValueError("Reassemble fragments before editing")
    message = network.payload.payload
    if type(message) is not layer or not isinstance(message.payload, NoPayload):
        raise ValueError("Expected exactly one complete application header")
    if packet.wirelen is not None and packet.wirelen != len(bytes(packet)):
        raise ValueError("Incomplete datagram")
    layout = header_layout(packet, layer)
    values = native_fields(binary, packet, layer)
    if native_header(binary, packet, layer, values) != bytes(message):
        raise ValueError("Layout does not cover the entire message")
    values.update(changes)
    for info in layout["lists"].values():
        if info["source"] and info["source"] not in changes:
            values.pop(info["source"], None)
    for field in layout["fields"]:
        source = field.get("lengthFrom")
        if source and source not in changes:
            values.pop(source, None)
    raw = native_header(binary, packet, layer, values)
    decoded = layer(raw)
    if bytes(decoded) != raw or not isinstance(decoded.payload, NoPayload):
        raise ValueError("Changed bytes do not decode as a single application message")
    result = packet.copy()
    result.wirelen = None
    ip = result.payload if type(result) is Ether else result
    udp = ip.payload
    ports = udp.sport, udp.dport
    udp.remove_payload()
    udp.add_payload(decoded)
    udp.sport, udp.dport = ports
    udp.len = udp.chksum = None
    if type(ip) is IP:
        ip.len = ip.chksum = None
    else:
        ip.plen = None
    result.clear_cache()
    header = ip.copy()
    header.remove_payload()
    if (bytes(udp.payload) != raw or len(raw) + 8 > 65535
            or (type(ip) is IP and len(raw) + 8 + len(bytes(header)) > 65535)):
        raise ValueError("Invalid application or datagram size")
    report = audit(binary, [result])
    if (report["exact"] != 1 or report["checkedTransport"] != 1 or report["invalidNetwork"]
            or report["invalidTransport"]):
        raise ValueError("Rebuilt datagram failed Swift wire checks")
    return result


def transform(binary, packets, *commands):
    """Return a Scapy PacketList after offline SwiftPacket transformations."""
    allowed = {"filter", "where", "session", "has", "bind", "bindings-reset", "fragment",
               "defrag", "retime", "repair", "replace", "tcp-data", "reset"}
    for command in commands:
        if not command.split() or command.split()[0] not in allowed:
            raise ValueError("Expected an offline selection or transformation")
    with tempfile.TemporaryDirectory() as root:
        source = Path(root) / "input.pcapng"
        destination = Path(root) / "output.pcapng"
        export(source, packets)
        subprocess.check_output([str(Path(binary).resolve()), "inspect", source, *commands,
                                 f"write-if-any {destination}"])
        if not destination.exists():
            from scapy.plist import PacketList
            return PacketList([])
        return rdpcap(str(destination))


def benchmark(binary, packets, *options, pcapng=False):
    """Write a private temporary PCAP and check Swift's input accounting."""
    with tempfile.TemporaryDirectory() as root:
        path = Path(root) / ("scapy.pcapng" if pcapng else "scapy.pcap")
        expected = export(path, packets)
        report = json.loads(subprocess.check_output(
            [str(Path(binary).resolve()), "replay", str(path), *options]))
        if (report["counts"]["packets"] != expected["packets"]
                or report["counts"]["frameBytes"] != expected["frameBytes"]
                or report["captureSHA256"] != expected["captureSHA256"]):
            raise ValueError("Swift and Scapy input accounting differs")
        return report


def office_hosts(index):
    host = index % 254 + 1
    if index % 2:
        return f"2001:db8:1::{host:x}", "2001:db8:2::1"
    return f"192.0.2.{host}", "198.51.100.2"


def office(sessions):
    """Alternate IPv4 and IPv6 DNS lookups followed by CoAP sensor reads."""
    for index in range(sessions):
        v6 = index % 2
        client, server = office_hosts(index)
        network = IPv6 if v6 else IP
        qtype = "AAAA" if v6 else "A"
        name = "sensor.example.test."
        question = DNSQR(qname=name, qtype=qtype)
        token = index.to_bytes(2, "big")
        messages = [
            (53, DNS(id=index, qd=question)),
            (53, DNS(id=index, qr=1, ra=1, qd=question,
                     an=DNSRR(rrname=name, type=qtype, ttl=60, rdata=server))),
            (5683, CoAP(type=0, code=1, msg_id=index, token=token, tkl=2,
                        options=[("Uri-Path", b"temperature")])),
            (5683, CoAP(type=2, code=69, msg_id=index, token=token, tkl=2,
                        options=[("Content-Format", b"")], paymark=b"\xff") / b"21.5"),
        ]
        for step, (port, message) in enumerate(messages):
            macs = ("02:00:00:00:00:01", "02:00:00:00:00:02")
            addresses = (client, server)
            ports = (30000 + index, port)
            side = step % 2
            packet = (Ether(src=macs[side], dst=macs[1-side])
                      / network(src=addresses[side], dst=addresses[1-side])
                      / UDP(sport=ports[side], dport=ports[1-side]) / message)
            packet.time = Decimal(index * 10000 + step * 1200) / 1000000
            yield packet


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("sessions", type=int)
    parser.add_argument("options", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if not 1 <= args.sessions <= 16000:
        parser.error("sessions must be 1...16000")
    print(json.dumps(benchmark(args.binary, office(args.sessions), *args.options), indent=2))
