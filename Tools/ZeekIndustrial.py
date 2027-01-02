"""The rows that Zeek's logs of industrial networks must have for a capture.

CheckSwiftBeat.py compares them with SwiftBeat's `dnp3.log`, `known_modbus.log` and
`modbus_register_change.log`. FlowIndustrial.py uses the same frames of DNP3. This module needs only
the standard library, and knows only captures without lost packets.
"""

import collections
import ipaddress
import struct

MASTER, SLAVE = "Known::MODBUS_MASTER", "Known::MODBUS_SLAVE"
FUNCTIONS = (
    "CONFIRM READ WRITE SELECT OPERATE DIRECT_OPERATE DIRECT_OPERATE_NR IMMED_FREEZE IMMED_FREEZE_NR FREEZE_CLEAR "
    "FREEZE_CLEAR_NR FREEZE_AT_TIME FREEZE_AT_TIME_NR COLD_RESTART WARM_RESTART INITIALIZE_DATA INITIALIZE_APPL "
    "START_APPL STOP_APPL SAVE_CONFIG ENABLE_UNSOLICITED DISABLE_UNSOLICITED ASSIGN_CLASS DELAY_MEASURE "
    "RECORD_CURRENT_TIME OPEN_FILE CLOSE_FILE DELETE_FILE GET_FILE_INFO AUTHENTICATE_FILE ABORT_FILE ACTIVATE_CONFIG "
    "AUTHENTICATE_REQ AUTHENTICATE_REQ_NR").split()
ANSWERS = {129: "RESPONSE", 130: "UNSOLICITED_RESPONSE", 131: "AUTHENTICATE_RESP"}


def checksum(data):
    """CRC-16/DNP: the polynomial 0x3D65, bits in reverse, and the result inverted."""
    value = 0
    for byte in data:
        for bit in range(8):
            mix = (value ^ byte >> bit) & 1
            value = value >> 1 ^ (0xA6BC if mix else 0)
    return struct.pack("<H", value ^ 0xFFFF)


def frame_size(data):
    """The bytes of the frame at the start of `data`, or None if its header is not complete."""
    if len(data) < 10:
        return None
    if data[:2] != b"\x05\x64" or data[2] < 5 or checksum(data[:8]) != data[8:10]:
        raise ValueError("no frame of DNP3")
    user = data[2] - 5
    return 10 + user + (user + 15) // 16 * 2


Frame = collections.namedtuple("Frame", "control target source user")


def read_frame(data):
    """A whole frame, with every block checked."""
    if frame_size(data) != len(data):
        raise ValueError("a frame with the wrong size")
    user = b""
    for place in range(10, len(data), 18):
        block = data[place : place + 18]
        if checksum(block[:-2]) != block[-2:]:
            raise ValueError("a wrong checksum")
        user += block[:-2]
    return Frame(data[3], *struct.unpack("<HH", data[4:8]), user)


class Segments:
    """Joins the segments of the transport layer, for each pair of stations."""

    def __init__(self):
        self.parts = {}

    def add(self, frame):
        """The whole message and its number of frames after its last segment."""
        key = frame.source, frame.target
        mark, data = frame.user[0], frame.user[1:]
        if mark & 0x40:
            if key in self.parts:
                raise ValueError("a message without its end")
            self.parts[key] = [mark & 63, b"", 0]
        elif key not in self.parts:
            raise ValueError("a message without its start")
        entry = self.parts[key]
        if entry[0] != mark & 63:
            raise ValueError("segments out of order")
        entry[0] = entry[0] + 1 & 63
        entry[1] += data
        entry[2] += 1
        if mark & 0x80:
            del self.parts[key]
            return entry[1], entry[2]
        return None


def packets(path):
    """The time, protocol, both ends, flags, number and bytes of every TCP segment and UDP datagram."""
    with open(path, "rb") as file:
        file.read(24)
        while header := file.read(16):
            seconds, micros, kept, _ = struct.unpack("<IIII", header)
            frame = file.read(kept)
            if frame[12:14] == b"\x08\0":
                start, length = 14 + (frame[14] & 15) * 4, struct.unpack("!H", frame[16:18])[0]
                protocol, source, target = frame[23], frame[26:30], frame[30:34]
                body = frame[start : 14 + length]
                if struct.unpack("!H", frame[20:22])[0] & 0x3FFF:
                    continue
            else:
                protocol, source, target = frame[20], frame[22:38], frame[38:54]
                body = frame[54:]
            if protocol not in (6, 17):
                continue
            ports = struct.unpack("!HH", body[:4])
            ends = [(str(ipaddress.ip_address(address)), port) for address, port in zip((source, target), ports)]
            flags, number, data = (body[13], struct.unpack("!I", body[4:8])[0], body[(body[12] >> 4) * 4 :]) \
                if protocol == 6 else (0, 0, body[8:])
            yield seconds + micros / 1e6, protocol, *ends, flags, number, data


def connections(path, port):
    """The client, the server and the messages in order of every connection to a port."""
    found, latest = [], {}
    for time, protocol, source, target, flags, number, data in packets(path):
        if port not in (source[1], target[1]):
            continue
        forward = target[1] == port
        key = (protocol, source, target) if forward else (protocol, target, source)
        if flags & 2 and forward or key not in latest:
            latest[key] = {"ends": key[1:], "udp": protocol == 17, "items": [], "next": [None, None]}
            found.append(latest[key])
        entry, side = latest[key], int(not forward)
        if flags & 2:
            entry["next"][side] = number + 1
        if not data:
            continue
        if protocol == 6:
            # Repeated bytes say nothing new.
            if (number - entry["next"][side]) % 2**32:
                continue
            entry["next"][side] = (number + len(data)) % 2**32
        entry["items"].append((side, time, data))
    return found


def split(items, size):
    """The messages in the streams of both sides, each with the time of its last byte."""
    left = [b"", b""]
    for side, time, data in items:
        left[side] += data
        while (count := size(left[side])) is not None and len(left[side]) >= count:
            yield side, time, left[side][:count]
            left[side] = left[side][count:]


def dnp3_rows(path):
    """One row for each message of a device, with the last one of the master before it."""
    rows = []
    for entry in connections(path, 20000):
        segments, asked = [Segments(), Segments()], None
        for side, time, data in split(entry["items"], frame_size):
            frame = read_frame(data)
            message = segments[side].add(frame) if frame.user else None
            if not message:
                continue
            code = message[0][1]
            if code < 128:
                name = FUNCTIONS[code] if code < len(FUNCTIONS) else f"unknown-{code}"
                asked = time, name
                continue
            rows.append((entry["ends"], time, {
                "fc_request": asked and asked[1], "fc_reply": ANSWERS[code],
                "iin": message[0][2] << 8 | message[0][3]}))
            asked = None
        if asked:
            rows.append((entry["ends"], asked[0], {"fc_request": asked[1], "fc_reply": None, "iin": None}))
    return rows


def modbus_size(data):
    return 6 + int.from_bytes(data[4:6], "big") if len(data) >= 6 else None


def modbus_rows(path):
    """The rows of `known_modbus` and of `modbus_register_change`."""
    messages = []
    for number, entry in enumerate(connections(path, 502)):
        for side, time, data in split(entry["items"], modbus_size):
            messages.append((time, number, entry["ends"], side, data))
    messages.sort(key=lambda message: message[0])
    hosts, known, asked, values, changes = set(), [], {}, {}, []
    for time, number, (client, server), side, data in messages:
        for host in ((client[0], MASTER), (server[0], SLAVE)):
            if host not in hosts:
                hosts.add(host)
                known.append({"host": host[0], "device_type": host[1]})
        key = number, data[:2], data[6]
        if side == 0:
            asked[key] = data[7:]
            continue
        request, answer = asked.pop(key, b""), data[7:]
        if request[:1] != b"\x03" or answer[0] != 3:
            continue
        # Zeek counts registers from 1, and only looks at reads of holding registers.
        first = int.from_bytes(request[1:3], "big") + 1
        for place, value in enumerate(struct.unpack(f"!{answer[1] // 2}H", answer[2:]), first):
            old, since = values.get((server[0], place), (value, time))
            if old != value:
                changes.append(((client, server), time, {
                    "register": place, "old_val": old, "new_val": value, "delta": time - since}))
            if old != value or (server[0], place) not in values:
                values[server[0], place] = value, time
    return known, changes
