"""Read NTP, syslog, SIP, DHCP, BGP, Modbus and CoAP, and report what their bytes prove.

CheckFlows.py uses this module. It shares no code with the generator. aiocoap decodes each CoAP
message, and Scapy each DHCP and NTP message, a second time.
"""

import hashlib
import ipaddress
import json
import re
import struct
import xml.etree.ElementTree

import aiocoap
import scapy.layers.dhcp
import scapy.layers.ntp
from cryptography.hazmat.primitives.ciphers.aead import AESSIV
from cryptography.hazmat.primitives.ciphers.algorithms import AES
from cryptography.hazmat.primitives.cmac import CMAC

from FlowSecrets import Reader, need


def item(kind, request, response, outcome, **fields):
    """A transaction, with those of its fields that have a value."""
    found = {"kind": kind, "outcome": outcome}
    if fields := {name: str(value) for name, value in fields.items() if value not in (None, "")}:
        found["fields"] = fields
    if request is not None:
        found["request"] = request
    if response is not None:
        found["response"] = response
    return found


def datagrams(flow):
    """Side, time and bytes of each datagram, with its fragments joined."""
    result = []
    last = None
    for packet in flow.packets:
        if packet.fragment and last == (packet.server, packet.time):
            result[-1][2] += packet.payload
        else:
            result.append([int(packet.server), packet.time, packet.payload])
        last = (packet.server, packet.time) if packet.fragment else None
    return [(side, time, bytes(data)) for side, time, data in result]


def frames(flow, size):
    """Side, bytes and packet positions of each message in a stream.

    `size` returns the length of the first message in a buffer, or None if bytes are missing."""
    buffers, starts = [b"", b""], [0, 0]
    result = []
    for number, packet in enumerate(flow.packets):
        if not packet.payload:
            continue
        side = int(packet.server)
        if not buffers[side]:
            starts[side] = number
        buffers[side] += packet.payload
        while buffers[side] and (count := size(buffers[side])) is not None and len(buffers[side]) >= count:
            result.append((side, buffers[side][:count], starts[side], number))
            buffers[side] = buffers[side][count:]
            starts[side] = number
    need(not any(buffers), "a message ends early")
    return result


# Modbus

FUNCTIONS = {
    1: "READ_COILS", 2: "READ_DISCRETE_INPUTS", 3: "READ_HOLDING_REGISTERS", 4: "READ_INPUT_REGISTERS",
    5: "WRITE_SINGLE_COIL", 6: "WRITE_SINGLE_REGISTER", 7: "READ_EXCEPTION_STATUS", 8: "DIAGNOSTICS",
    11: "GET_COMM_EVENT_COUNTER", 12: "GET_COMM_EVENT_LOG", 15: "WRITE_MULTIPLE_COILS",
    16: "WRITE_MULTIPLE_REGISTERS", 17: "REPORT_SERVER_ID", 20: "READ_FILE_RECORD",
    21: "WRITE_FILE_RECORD", 22: "MASK_WRITE_REGISTER", 23: "READ_WRITE_MULTIPLE_REGISTERS",
    24: "READ_FIFO_QUEUE", 43: "ENCAPSULATED_INTERFACE",
}
EXCEPTIONS = {
    1: "ILLEGAL_FUNCTION", 2: "ILLEGAL_DATA_ADDRESS", 3: "ILLEGAL_DATA_VALUE", 4: "SERVER_DEVICE_FAILURE",
    5: "ACKNOWLEDGE", 6: "SERVER_DEVICE_BUSY", 8: "MEMORY_PARITY_ERROR", 10: "GATEWAY_PATH_UNAVAILABLE",
    11: "GATEWAY_TARGET_FAILED",
}
DIAGNOSTICS = {
    0: "echo", 2: "register", 3: "delimiter", 4: "listen-only", 10: "clear", 11: "bus-messages",
    12: "bus-errors", 13: "bus-exceptions", 14: "server-messages", 15: "server-silences",
    16: "server-naks", 17: "server-busy", 18: "bus-overruns", 20: "clear-overrun",
}


def modbus_answer(ask, reply, seen):
    """Check an answer against its request."""
    function = ask[0]
    word = lambda data, place: struct.unpack_from("!H", data, place)[0]
    if function in (1, 2, 3, 4):
        need(len(ask) == 5, "a bad read")
        count = word(ask, 3)
        size = (count + 7) // 8 if function < 3 else 2 * count
        need(len(reply) == size + 2 and reply[1] == size, "a read with the wrong size")
        if function < 3 and count % 8:
            need(reply[-1] >> count % 8 == 0, "unused bits are set")
    elif function in (5, 6, 21, 22):
        need(reply == ask, "a write without its echo")
        need(function != 5 or ask[3:] in (b"\xff\0", b"\0\0"), "a bad coil")
    elif function in (15, 16):
        count = word(ask, 3)
        size = (count + 7) // 8 if function == 15 else 2 * count
        need(ask[5] == size == len(ask) - 6 and reply == ask[:5], "a bad write")
    elif function == 23:
        need(ask[9] == 2 * word(ask, 7) == len(ask) - 10, "a bad write")
        need(reply[1] == 2 * word(ask, 3) == len(reply) - 2, "a bad read")
    elif function == 24:
        need(word(reply, 1) == len(reply) - 3 and word(reply, 3) * 2 == len(reply) - 5, "a bad queue")
    elif function == 20:
        need(ask[1] == len(ask) - 2 and ask[1] % 7 == 0, "bad groups")
        parts = Reader(reply[2:])
        need(reply[1] == len(reply) - 2, "a bad size")
        for place in range(2, len(ask), 7):
            part = parts.vector(1)
            need(ask[place] == part[0] == 6 and len(part) == 1 + 2 * word(ask, place + 5), "a bad group")
        parts.end("a file")
        if len(ask) > 9:
            seen.add("file.several-groups")
    elif function == 8:
        need(ask[:3] == reply[:3] and len(reply) == len(ask), "another diagnostic")
        code = word(ask, 1)
        need(code not in (0, 1, 3, 10, 20) or ask == reply, "no echo")
    elif function == 12:
        need(reply[1] == len(reply) - 2, "a bad log")
    elif function == 17:
        need(reply[1] == len(reply) - 2, "a bad name")
    elif function == 43 and ask[1] == 14:
        need(reply[1:3] == ask[1:3], "another level")
        body = Reader(reply[4:])
        more, after, count = body.number(1), body.number(1), body.number(1)
        ids = []
        for _ in range(count):
            ids.append(body.number(1))
            body.vector(1).decode()
        body.end("an identification")
        need(ids[0] == ask[3], "another object")
        need(more in (0, 255) and (more == 0) == (after == 0), "a bad mark for more")
        seen.add("identification." + {1: "basic", 2: "regular", 3: "extended", 4: "single"}[ask[2]])
        if more:
            seen.add("identification.more-follows")
    elif function == 43:
        need(ask[1] == reply[1] == 13, "another interface")
        seen.add("interface.canopen")


def modbus_registers(asked):
    """What the reads of holding registers show about their values."""
    seen, known, written = set(), {}, {}
    for body, unit, reply in asked:
        if reply is None or reply[0] not in (3, 6, 16):
            continue
        start = int.from_bytes(body[1:3], "big")
        data = {3: reply[2:], 6: body[3:], 16: body[6:]}[reply[0]]
        for place, (value,) in enumerate(struct.iter_unpack("!H", data), start):
            key = unit, place
            if reply[0] != 3:
                written[key] = value
                continue
            if known.get(key, value) != value:
                seen.add("registers.changed")
                if written.get(key) == value:
                    seen.add("registers.written")
            known[key] = value
    return seen


def check_modbus(flow, _):
    def size(data):
        if len(data) < 6:
            return None
        need(data[2:4] == b"\0\0", "not Modbus")
        return 6 + int.from_bytes(data[4:6], "big")

    seen, asked, open_requests = set(), [], {}
    ends = {}
    for side, data, first, last in frames(flow, size):
        number, unit, body = data[:2], data[6], data[7:]
        if first != last:
            seen.add("session.split")
        if ends.get(side) == last and first == last:
            seen.add("session.combined")
        ends[side] = last
        if side == 0:
            need((number, unit) not in open_requests, "a repeated number")
            entry = [body, unit, None]
            asked.append(entry)
            open_requests[number, unit] = entry
            function = FUNCTIONS.get(body[0])
            seen.add("function." + (function or "user-defined"))
            if unit not in (0, 255):
                seen.add("session.gateway")
            if body[0] == 8:
                code = int.from_bytes(body[1:3], "big")
                seen.add("diagnostic." + (
                    ("restart-clear-log" if body[3:] == b"\xff\0" else "restart") if code == 1 else DIAGNOSTICS[code]))
            if len(open_requests) > 1:
                seen.add("session.outstanding")
        else:
            entry = open_requests.pop((number, unit))
            if any(asked.index(other) < asked.index(entry) for other in open_requests.values()):
                seen.add("session.out-of-order")
            need(body[0] & 0x7F == entry[0][0], "another function")
            entry[2] = body
            if body[0] & 0x80:
                need(len(body) == 2, "a bad exception")
                seen.add("exception." + EXCEPTIONS[body[1]])
            else:
                modbus_answer(entry[0], body, seen)
    seen |= modbus_registers(asked)
    found = []
    for body, unit, reply in asked:
        fields = {"function": FUNCTIONS.get(body[0], f"FUNCTION_{body[0]}"), "unit": unit}
        text = f"{fields['function']} unit {unit}"
        if reply is None:
            seen.add("session.unanswered")
            found.append(item("modbus", text, None, "unanswered", **fields))
        elif reply[0] & 0x80:
            found.append(item("modbus", text, EXCEPTIONS[reply[1]], "error", **fields))
        else:
            found.append(item("modbus", text, "OK", "ok", **fields))
    return seen, found


# syslog

FACILITIES = (
    "kern user mail daemon auth syslog lpr news uucp cron authpriv ftp ntp audit alert clock "
    "local0 local1 local2 local3 local4 local5 local6 local7").split()
SEVERITIES = "emerg alert crit err warning notice info debug".split()
NAME = r'[^\s="\]]{1,32}'
ELEMENT = re.compile(rf'\[({NAME})((?: {NAME}="(?:[^"\\\]]|\\["\\\]])*")*)\]')
IETF = re.compile(
    r"1 (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?(Z|[+-]\d\d:\d\d)) (\S{1,255}) (\S{1,48}) (\S{1,128}) (\S{1,32}) ")
BSD = re.compile(r"[A-Z][a-z]{2} [ \d]\d (\d{4} )?\d\d:\d\d:\d\d (\S+) ([^\s\[:]+)(\[\d+\])?:(.*)", re.S)


def read_syslog(data, seen, found):
    if len(data) > 1024:
        seen.add("message.long")
    text = data.decode()
    match = re.match(r"<(0|[1-9]\d{0,2})>", text)
    need(match and int(match[1]) < 192, "no priority")
    facility, severity = FACILITIES[int(match[1]) // 8], SEVERITIES[int(match[1]) % 8]
    seen |= {f"facility.{facility}", f"severity.{severity}"}
    text = text[match.end():]
    content = text
    if match := IETF.match(text):
        seen.add("format.ietf")
        _, fraction, zone, host, app, process, name = match.groups()
        seen.add("time.utc" if zone == "Z" else "time.offset")
        if fraction:
            seen.add("time.fraction")
        if "-" in (host, app, process, name):
            seen.add("header.nil")
        source = f"{host} {app}"
        program = app
        text = text[match.end():]
        if text[0] == "-":
            seen.add("data.none")
            text = text[1:]
        else:
            count = 0
            while match := ELEMENT.match(text):
                count += 1
                seen.add("data." + ("private" if "@" in match[1] else match[1]))
                if "\\" in match[2]:
                    seen.add("data.escaped")
                text = text[match.end():]
            need(count, "bad structured data")
            if count > 1:
                seen.add("data.several")
        if text:
            need(text[0] == " ", "no space before the text")
            content = text[1:]
            if content.startswith("\ufeff"):
                seen.add("text.utf-8")
        else:
            seen.add("text.none")
            content = ""
    elif match := BSD.match(text):
        seen.add("format.bsd")
        year, host, tag, process, content = match.groups()
        if year:
            seen.add("time.year")
        seen.add("tag.pid" if process else "tag.plain")
        source = f"{host} {tag}"
        program = tag
        if re.fullmatch(r"%[A-Z]+-[0-7]-\d+", tag):
            seen.add("content.cisco")
        if tag == "CEF":
            need(len(content.split("|")) == 8, "bad CEF")
            seen.add("content.cef")
        if tag == "LEEF":
            need(len(content.split("|")) == 6 and "\t" in content, "bad LEEF")
            seen.add("content.leef")
        if len(re.findall(r'\b\w+=("[^"]*"|\S+)', content)) > 3 and tag == "fortigate":
            seen.add("content.key-value")
    else:
        source, host, program = "-", None, None
        seen.add("format.no-header")
    if content.startswith("{"):
        json.loads(content)
        seen.add("content.json")
    found.append(item("syslog", f"{facility}.{severity} {source}", None, "ok", facility=facility, severity=severity,
                      host=host, program=program, message=content.removeprefix("\ufeff").removeprefix(" ")))


def check_syslog(flow, _):
    seen, found = set(), []
    if flow.truth["transport"] == "udp":
        if any(packet.fragment for packet in flow.packets):
            seen.add("message.fragmented")
        for side, _, data in datagrams(flow):
            need(side == 0, "an answer")
            read_syslog(data, seen, found)
        return seen, found
    data = b"".join(packet.payload for packet in flow.packets)
    need(not any(packet.payload and packet.server for packet in flow.packets), "an answer")
    counted = data[:1].isdigit()
    while data:
        if counted:
            size, data = data.split(b" ", 1)
            need(len(data) >= int(size), "a message ends early")
            message, data = data[: int(size)], data[int(size):]
        else:
            message, data = data.split(b"\n", 1)
        read_syslog(message, seen, found)
    seen.add("framing.octet-counting" if counted else "framing.newline")
    if len(found) > 1:
        seen.add("framing.several")
    return seen, found


# NTP

MODES = {1: "symmetric-active", 2: "symmetric-passive", 3: "client", 4: "server"}
CONTROL = {
    1: "READSTAT", 2: "READVAR", 3: "WRITEVAR", 4: "READCLOCK", 5: "WRITECLOCK", 6: "SETTRAP",
    8: "CONFIGURE", 9: "SAVECONFIG", 10: "READMRU", 11: "READORDLIST", 12: "REQNONCE", 31: "UNSETTRAP",
}
FAILURES = {
    1: "authentication", 2: "format", 3: "opcode", 4: "association", 5: "variable", 6: "value", 7: "prohibited",
}


def ntp_code(kind, key, message):
    if kind == "aes-cmac":
        code = CMAC(AES(key))
        code.update(message)
        return code.finalize()
    return hashlib.new(kind, key + message).digest()


class Time:
    """The time messages of one flow."""

    def __init__(self, log):
        self.seen, self.found = set(), []
        self.keys, self.secured = {}, {}
        for line in log:
            words = line.split()
            if words[0] == "NTP_KEY":
                self.keys[int(words[1])] = (words[2], bytes.fromhex(words[3]))
            else:
                need(words[0] == "NTS_KEYS", "an unknown secret")
                self.secured[bytes.fromhex(words[1])] = [bytes.fromhex(word) for word in words[2:]]
        self.used = set()
        self.polls = {}
        self.times = []

    def tail(self, side, data):
        """Extension fields and a code after the first 48 bytes."""
        rest = data[48:]
        identifier = None
        kinds = []
        while len(rest) > 24:
            place = len(data) - len(rest)
            kind, size = struct.unpack("!HH", rest[:4])
            need(size % 4 == 0 and 16 <= size <= len(rest), "a bad extension")
            value, rest = rest[4:size], rest[size:]
            kinds.append(kind)
            if kind == 0x104:
                identifier = value
                self.seen.add("nts.unique-identifier")
            elif kind == 0x204:
                self.seen.add("nts.cookie")
            elif kind == 0x304:
                need(not any(value), "a placeholder with content")
                self.seen.add("nts.placeholder")
            elif kind == 0x404:
                nonce, size = struct.unpack("!HH", value[:4])
                keys = self.secured[identifier]
                self.used.add(identifier)
                hidden = value[4 + nonce : 4 + nonce + size]
                inner = AESSIV(keys[side]).decrypt(hidden, [data[:place], value[4 : 4 + nonce]])
                self.seen.add("nts.authenticator")
                if inner:
                    body = Reader(inner)
                    while body:
                        need(body.number(2) == 0x204, "no cookie")
                        body.take(body.number(2) - 4)
                    self.seen.add("nts.encrypted-cookies")
            else:
                self.seen.add("extension.unknown")
        if rest:
            number = int.from_bytes(rest[:4], "big")
            if number == 0 and len(rest) == 4:
                self.seen.add("auth.crypto-nak")
            else:
                self.code(data[: -len(rest)], number, rest[4:])
        return identifier

    def code(self, message, number, code):
        kind, key = self.keys[number]
        need(ntp_code(kind, key, message) == code, "a wrong code")
        self.used.add(number)
        self.seen.add("auth." + kind)

    def time(self, side, time, data):
        mode, version = data[0] & 7, data[0] >> 3 & 7
        again = scapy.layers.ntp.NTPHeader(data[:48])
        need((again.mode, again.version, again.stratum) == (mode, version, data[1]), "Scapy differs")
        self.seen |= {f"mode.{MODES[mode]}", f"version.{version}"}
        origin, received, sent = data[24:32], data[32:40], data[40:48]
        identifier = self.tail(side, data)
        if side == 0:
            need(mode in (1, 3), "a wrong mode")
            if data[1:40] == bytes(39) and mode == 3:
                self.seen.add("client.minimal")
            need(sent not in self.polls, "a repeated poll")
            self.polls[sent] = [f"{MODES[mode]} v{version}", None, identifier, mode]
            self.times.append(time)
            return
        poll = self.polls[origin]
        need(poll[1] is None and mode == poll[3] + 1 and identifier == poll[2], "a wrong answer")
        need(origin <= received <= sent, "times run backward")
        leap = data[0] >> 6
        self.seen.add("leap." + ("none", "insert", "delete", "unsynchronized")[leap])
        source = data[12:16]
        if data[1] == 0:
            kiss = source.decode()
            self.seen.add("kiss." + kiss)
            poll[1] = ("kiss " + kiss, "error", {"stratum": 0})
            return
        if data[1] == 1:
            name = source.rstrip(b"\0").decode()
            self.seen |= {"stratum.primary", "source." + name}
        else:
            name = str(ipaddress.IPv4Address(source))
            self.seen.add("stratum.unsynchronized" if data[1] == 16 else "stratum.secondary")
        poll[1] = (f"stratum {data[1]} {name}", "ok", {"stratum": data[1], "ref_id": name})

    def control(self, side, data):
        self.seen.add("mode.control")
        operation = data[1] & 31
        sequence, status, _, offset, count = struct.unpack("!5H", data[2:12])
        end = 12 + (count + 3) // 4 * 4
        rest = data[end:]
        if side == 0:
            need(data[1] < 32, "a request with an answer's marks")
            if rest:
                end = (end + 7) // 8 * 8
                self.code(data[:end], int.from_bytes(data[end : end + 4], "big"), data[end + 4 :])
                self.seen.add("control.authenticated")
            name = CONTROL.get(operation, f"OPCODE_{operation}")
            if operation in CONTROL:
                self.seen.add("control." + name)
            self.pending = [sequence, operation, "control " + name, 0]
            return
        need(not rest and data[1] & 128 and self.pending[:2] == [sequence, operation], "a wrong answer")
        if data[1] & 64:
            failure = FAILURES[status >> 8]
            self.seen.add("control-error." + failure)
            self.found.append(item("ntp", self.pending[2], "error " + failure, "error"))
        else:
            need(offset == self.pending[3], "a gap")
            self.pending[3] += count
            if data[1] & 32:
                self.seen.add("control.fragments")
                return
            self.found.append(item("ntp", self.pending[2], f"{self.pending[3]} bytes", "ok"))
        self.pending = None

    def private(self, side, data):
        self.seen.add("mode.private")
        if side == 0:
            need(data[0] == 0x17 and len(data) == 48, "a bad request")
            self.pending = [data[3], 0, 0]
            return
        code, sequence, items = self.pending
        need(data[0] & 128 and data[3] == code and data[1] & 127 == sequence, "a wrong answer")
        error, count = data[4] >> 4, int.from_bytes(data[4:6], "big") & 0xFFF
        size = int.from_bytes(data[6:8], "big") & 0xFFF
        need(len(data) == 8 + count * size, "a bad list")
        self.pending = [code, sequence + 1, items + count]
        if data[0] & 64:
            return
        if error:
            self.seen.add("private.error")
            self.found.append(item("ntp", f"private {code}", f"error {error}", "error"))
        else:
            self.seen.add("private." + {42: "MON_GETLIST_1", 0: "PEER_LIST"}[code])
            self.found.append(item("ntp", f"private {code}", f"{items + count} items", "ok"))

    def run(self, flow):
        for side, time, data in datagrams(flow):
            mode = data[0] & 7
            if mode == 6:
                self.control(side, data)
            elif mode == 7:
                self.private(side, data)
            else:
                self.time(side, time, data)
        for text, answer, *_ in self.polls.values():
            if answer:
                self.found.append(item("ntp", text, *answer[:2], **answer[2]))
            else:
                self.seen.add("poll.unanswered")
                self.found.append(item("ntp", text, None, "unanswered"))
        gaps = [b - a for a, b in zip(self.times, self.times[1:])]
        if sum(2_000_000 <= gap < 5_000_000 for gap in gaps) >= 7:
            self.seen.add("poll.burst")
        if sum(gap >= 16_000_000 for gap in gaps) >= 2:
            self.seen.add("poll.repeated")
        need(self.used >= set(self.keys), "a key without use")
        need(self.used >= set(self.secured), "keys without use")
        return self.seen, self.found


# DHCP

MESSAGES = {
    1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM",
    10: "LEASEQUERY", 11: "LEASEUNASSIGNED", 12: "LEASEUNKNOWN", 13: "LEASEACTIVE",
}
# Name and size: a number for a fixed size, 0 for any, and -4 or -8 for a list of such parts.
OPTIONS = {
    1: ("subnet-mask", 4), 2: ("time-offset", 4), 3: ("router", -4), 4: ("time-server", -4),
    6: ("dns-server", -4), 7: ("log-server", -4), 9: ("lpr-server", -4), 12: ("host-name", 0),
    13: ("boot-size", 2), 15: ("domain-name", 0), 17: ("root-path", 0), 19: ("ip-forwarding", 1),
    23: ("ttl", 1), 26: ("mtu", 2), 28: ("broadcast", 4), 33: ("static-route", -8), 35: ("arp-timeout", 4),
    40: ("nis-domain", 0), 41: ("nis-server", -4), 42: ("ntp-server", -4), 43: ("vendor-data", 0),
    44: ("netbios-server", -4), 46: ("netbios-node", 1), 47: ("netbios-scope", 0),
    50: ("requested-address", 4), 51: ("lease-time", 4), 52: ("overload", 1), 53: ("message-type", 1),
    54: ("server-identifier", 4), 55: ("parameter-list", 0), 56: ("message", 0), 57: ("max-size", 2),
    58: ("renewal-time", 4), 59: ("rebinding-time", 4), 60: ("vendor-class", 0),
    61: ("client-identifier", 0), 66: ("tftp-server", 0), 67: ("boot-file", 0), 77: ("user-class", 0),
    80: ("rapid-commit", None), 81: ("client-fqdn", 0), 82: ("relay-agent", 0), 91: ("last-transaction", 4),
    92: ("associated-address", -4), 93: ("architecture", 2), 94: ("network-interface", 3),
    97: ("machine-identifier", 17), 100: ("posix-timezone", 0), 101: ("tz-timezone", 0),
    108: ("ipv6-only", 4), 114: ("captive-portal", 0), 116: ("auto-configure", 1),
    118: ("subnet-selection", 4), 119: ("domain-search", 0), 120: ("sip-server", 0),
    121: ("classless-route", 0), 124: ("vendor-identifying-class", 0),
    125: ("vendor-identifying-data", 0), 138: ("capwap-controller", -4), 150: ("tftp-address", -4),
    252: ("wpad", 0),
}
RELAYS = {
    1: "circuit", 2: "remote", 5: "link-selection", 6: "subscriber", 7: "radius", 10: "flags",
    11: "server-override", 151: "virtual-subnet",
}


def dhcp_options(data, seen):
    options, last = {}, None
    place = 0
    while True:
        need(place < len(data), "no end of the options")
        code = data[place]
        if code == 255:
            need(not any(data[place + 1 :]), "options after their end")
            return options
        if code == 0:
            place += 1
            continue
        value = data[place + 2 : place + 2 + data[place + 1]]
        need(len(value) == data[place + 1], "an option ends early")
        if code in options:
            need(code == last, "a repeated option")
            seen.add("option.split")
        options[code] = options.get(code, b"") + value
        last = code
        place += 2 + len(value)


def dhcp_details(options, seen):
    for code, value in options.items():
        name, size = OPTIONS[code]
        seen.add("option." + name)
        if size is None:
            need(not value, f"{name} has content")
        elif size > 0:
            need(len(value) == size, f"{name} has the wrong size")
        elif size < 0:
            need(value and len(value) % -size == 0, f"{name} has the wrong size")
    if 82 in options:
        body = Reader(options[82])
        while body:
            seen.add("relay." + RELAYS[body.number(1)])
            body.vector(1)
    if 121 in options:
        body = Reader(options[121])
        while body:
            body.take((body.number(1) + 7) // 8 + 4)
    if 119 in options:
        data, place = options[119], 0
        while place < len(data):
            while data[place] and data[place] < 64:
                place += 1 + data[place]
            if data[place]:
                need(int.from_bytes(data[place : place + 2], "big") & 0x3FFF < place, "a bad pointer")
                place += 1
            place += 1
        need(place == len(data), "a name ends early")
    for code in (124, 125):
        if code in options:
            body = Reader(options[code])
            while body:
                body.take(4)
                body.vector(1)
    if 81 in options:
        need(options[81][0] & 0xF0 == 0 and len(options[81]) > 3, "a bad name")


def check_dhcp(flow, _):
    seen, found = set(), []
    client, server = (ipaddress.IPv4Address(flow.truth[name]) for name in ("client", "server"))
    pending = None
    sent = {}
    for side, _, data in datagrams(flow):
        need(len(data) >= 300 and data[236:240] == b"\x63\x82\x53\x63", "not DHCP")
        again = scapy.layers.dhcp.BOOTP(data)
        head = struct.unpack("!4B4sHH4s4s4s4s16s64s128s", data[:236])
        operation, kind, size, hops, number, seconds, flags, own, given, following, relay, hardware, name, file = head
        need((operation, kind, size) == (side + 1, 1, 6) and flags in (0, 0x8000), "a bad header")
        options = dhcp_options(data[240:], seen)
        details = [entry for entry in again[scapy.layers.dhcp.DHCP].options if isinstance(entry, tuple)]
        need(len(details) >= len(options), "Scapy finds fewer options")
        if 52 in options:
            need(options[52] == b"\1", "a bad overload")
            options |= dhcp_options(file, seen)
        dhcp_details(options, seen)
        relayed = relay != bytes(4)
        need(flow.truth["clientPort"] == (67 if relayed else 68), "a wrong port")
        need(not relayed or ipaddress.IPv4Address(relay) == client, "another relay agent")
        need(relayed or own == client.packed or side, "another client")
        seen.add("path.relayed" if relayed else "path.unicast")
        if flags:
            seen.add("flag.broadcast")
        if hops > 1:
            seen.add("relay.several-hops")
        message = MESSAGES[options[53][0]] if 53 in options else "BOOTP"
        seen.add("message." + message)
        address = ".".join(map(str, own if message.startswith("LEASE") else given))
        if side:
            need(pending and pending[0] == number and pending[2] == relay, "an answer without a request")
            allowed = {
                "DISCOVER": ("OFFER", "ACK"), "REQUEST": ("ACK", "NAK"), "INFORM": ("ACK",), "BOOTP": ("BOOTP",),
                "LEASEQUERY": ("LEASEACTIVE", "LEASEUNKNOWN", "LEASEUNASSIGNED"),
            }
            need(message in allowed[pending[1]], "a wrong answer")
            need(message == "BOOTP" or options[54] == server.packed, "another server")
            if message == "ACK" and pending[1] == "DISCOVER":
                need(80 in options, "no rapid commit")
            text = message + ("" if address == "0.0.0.0" else " " + address)
            pending[3]["response"] = text
            words = pending[3]["fields"]
            words.pop("server", None)
            if address != "0.0.0.0":
                words["assigned_addr"] = address
            if 54 in options:
                words["server"] = str(ipaddress.IPv4Address(options[54]))
            if 51 in options:
                words["lease_time"] = str(int.from_bytes(options[51], "big"))
            pending[3]["outcome"] = "error" if message in ("NAK", "LEASEUNKNOWN") else "ok"
            pending = None
            continue
        if options.get(60, b"").startswith(b"PXEClient"):
            seen.add("boot.pxe")
        if options.get(60, b"").startswith(b"HTTPClient"):
            seen.add("boot.http")
        if message == "REQUEST":
            if 54 in options:
                need(50 in options and own == bytes(4), "a bad choice")
                seen.add("state.selecting")
                if options[54] != server.packed:
                    seen.add("exchange.several-servers")
            elif own == bytes(4):
                need(50 in options, "no address")
                seen.add("state.init-reboot")
            else:
                need(50 not in options, "two addresses")
                seen.add("state.rebinding" if relayed else "state.renewing")
        if message == "LEASEQUERY":
            seen.add("query.address" if any(own) else "query.hardware" if any(hardware) else "query.client-identifier")
        if pending and pending[:2] == [number, message]:
            need(seconds > pending[4], "no more seconds")
            seen.add("exchange.retransmission")
            pending[4] = seconds
            continue
        text = f"{message} {hardware[:6].hex(':')}"
        entry = item("dhcp", text, None, "ok" if message in ("DECLINE", "RELEASE") else "unanswered",
                     mac=hardware[:6].hex(":"), host_name=options.get(12, b"").decode(),
                     vendor_class=options.get(60, b"").decode(),
                     server=ipaddress.IPv4Address(options[54]) if 54 in options else None)
        found.append(entry)
        pending = [number, message, relay, entry, seconds]
    if any(entry["outcome"] == "unanswered" for entry in found):
        seen.add("exchange.unanswered")
    return seen, found


# CoAP

COAP_OPTIONS = {
    1: "If-Match", 3: "Uri-Host", 4: "ETag", 5: "If-None-Match", 6: "Observe", 7: "Uri-Port",
    8: "Location-Path", 11: "Uri-Path", 12: "Content-Format", 14: "Max-Age", 15: "Uri-Query",
    16: "Hop-Limit", 17: "Accept", 20: "Location-Query", 23: "Block2", 27: "Block1", 28: "Size2",
    35: "Proxy-Uri", 39: "Proxy-Scheme", 60: "Size1", 252: "Echo", 258: "No-Response", 292: "Request-Tag",
}
METHODS = {1: "GET", 2: "POST", 3: "PUT", 4: "DELETE", 5: "FETCH", 6: "PATCH", 7: "iPATCH"}
COAP_CODES = {
    "2.01": "Created", "2.02": "Deleted", "2.03": "Valid", "2.04": "Changed", "2.05": "Content",
    "2.31": "Continue", "4.00": "Bad Request", "4.01": "Unauthorized", "4.02": "Bad Option",
    "4.03": "Forbidden", "4.04": "Not Found", "4.05": "Method Not Allowed", "4.06": "Not Acceptable",
    "4.08": "Request Entity Incomplete", "4.09": "Conflict", "4.12": "Precondition Failed",
    "4.13": "Request Entity Too Large", "4.15": "Unsupported Content-Format", "4.22": "Unprocessable Entity",
    "4.29": "Too Many Requests", "5.00": "Internal Server Error", "5.01": "Not Implemented",
    "5.02": "Bad Gateway", "5.03": "Service Unavailable", "5.04": "Gateway Timeout",
    "5.05": "Proxying Not Supported", "5.08": "Hop Limit Reached",
}
FORMATS = {
    0: "text", 40: "link-format", 41: "xml", 42: "octet-stream", 47: "exi", 50: "json", 51: "json-patch",
    52: "merge-patch", 60: "cbor", 110: "senml+json", 112: "senml+cbor",
}


def read_coap(data):
    body = Reader(data)
    first = body.number(1)
    need(first >> 6 == 1 and first & 15 <= 8, "not CoAP")
    kind = ("CON", "NON", "ACK", "RST")[first >> 4 & 3]
    code, number = body.number(1), body.number(2)
    token = body.take(first & 15)
    options, last = [], 0

    def extended(value):
        need(value != 15, "a reserved size")
        return value if value < 13 else body.number(1) + 13 if value == 13 else body.number(2) + 269

    payload = b""
    while body:
        head = body.number(1)
        if head == 255:
            payload = body.rest()
            need(payload, "a mark without content")
            break
        last += extended(head >> 4)
        options.append((last, body.take(extended(head & 15))))
    need(code or len(data) == 4, "an empty message with content")
    again = aiocoap.Message.decode(data)
    need((again.mid, again.token, again.payload, int(again.code)) == (number, token, payload, code), "aiocoap differs")
    return kind, code, number, token, options, payload


# The names in the IANA registry.
MEDIA_TYPES = {
    0: "text/plain; charset=utf-8", 40: "application/link-format", 41: "application/xml",
    42: "application/octet-stream", 47: "application/exi", 50: "application/json",
    51: "application/json-patch+json", 52: "application/merge-patch+json", 60: "application/cbor",
    110: "application/senml+json", 112: "application/senml+cbor",
}


def check_coap(flow, _):
    seen, found = set(), []
    asked, waiting, watched, notices = {}, {}, {}, set()
    answered, separate = {}, set()
    ping = None
    for side, _, data in datagrams(flow):
        kind, code, number, token, options, payload = read_coap(data)
        seen.add("type." + kind)
        values = {}
        for option, value in options:
            seen.add("option." + COAP_OPTIONS[option])
            values.setdefault(option, []).append(value)
        whole = lambda option: int.from_bytes(values[option][0], "big")
        if 12 in values:
            seen.add("format." + FORMATS[whole(12)])
        if code == 0:
            if kind == "CON":
                ping = number
            elif kind == "RST" and side:
                need(ping == number, "a reset without a cause")
                seen.add("message.ping")
                found.append(item("coap", "PING", "RST", "ok"))
            elif kind == "RST":
                need(number in notices, "a reset without a cause")
                seen.add("observe.reset")
            elif side:
                need(number in asked, "an acknowledgment without a request")
                separate.add(asked[number][1])
            else:
                need(number in notices or number in answered, "an acknowledgment without a message")
            continue
        if code < 32:
            need(side == 0 and kind in ("CON", "NON"), "a wrong request")
            seen.add("method." + METHODS[code])
            if not token:
                seen.add("token.empty")
            if len(token) == 8:
                seen.add("token.long")
            if number in asked:
                need(asked[number][0] == data, "a changed copy")
                seen.add("message.retransmission")
                continue
            path = "/" + "/".join(value.decode() for value in values.get(11, []))
            if 15 in values:
                path += "?" + "&".join(value.decode() for value in values[15])
            if 35 in values:
                path = values[35][0].decode()
            if path.startswith("/.well-known/core"):
                seen.add("discovery.core")
            if 23 in values and whole(23) >> 4 == 0:
                seen.add("block.early-size")
            named = values[3][0].decode() if 3 in values else None
            entry = item("coap", f"{METHODS[code]} {path}", None, "unanswered", host=named)
            found.append(entry)
            asked[number] = (data, token)
            need(token not in waiting or not waiting[token], "a token in use")
            waiting[token] = [entry, number, kind, values, payload]
            if 6 in values:
                if whole(6) == 0:
                    watched[token] = [path, None]
                    seen.add("observe.register")
                else:
                    need(token in watched, "nothing to cancel")
                    seen.add("observe.cancel")
            continue
        need(side == 1, "a wrong answer")
        text = f"{code >> 5}.{code & 31:02}"
        seen.add("code." + text)
        shown = f"{text} {COAP_CODES[text]}"
        details = {"content_format": MEDIA_TYPES[whole(12)]} if 12 in values else {}
        outcome = "ok" if code < 128 else "error"
        if number in answered and answered[number] == data:
            seen.add("message.duplicate")
            continue
        answered[number] = data
        request = waiting.get(token)
        if not request:
            path, last = watched[token]
            need(6 in values and whole(6) > last, "an old notice")
            watched[token][1] = whole(6)
            notices.add(number)
            seen.add("observe.notify")
            if kind == "NON":
                seen.add("response.non-confirmable")
            found.append(item("coap", "NOTIFY " + path, shown, outcome, **details))
            continue
        entry, sent, asked_as, wanted, content = request
        waiting[token] = None
        if kind == "ACK":
            need(asked_as == "CON" and number == sent, "a wrong acknowledgment")
            seen.add("response.piggybacked")
        elif kind == "CON":
            need(token in separate, "no acknowledgment before")
            seen.add("response.separate")
        else:
            seen.add("response.non-confirmable")
        if 6 in values and token in watched:
            watched[token][1] = whole(6)
        if 23 in values:
            block = whole(23)
            size = 16 << (block & 7)
            need(len(payload) == size if block & 8 else 0 < len(payload) <= size, "a bad block")
            if 23 in wanted:
                need(int.from_bytes(wanted[23][0], "big") >> 4 == block >> 4, "another block")
        if 27 in values:
            need(values[27] == wanted[27], "another block")
            block = whole(27)
            need(len(content) == 16 << (block & 7) if block & 8 else content, "a bad block")
            need((text == "2.31") == bool(block & 8), "a wrong end")
        entry["response"], entry["outcome"] = shown, outcome
        if details:
            entry.setdefault("fields", {}).update(details)
    if any(entry["outcome"] == "unanswered" for entry in found):
        seen.add("message.unanswered")
    return seen, found


# BGP

ERRORS = {
    1: ("Message Header Error", {1: "Connection Not Synchronized", 2: "Bad Message Length", 3: "Bad Message Type"}),
    2: ("OPEN Message Error", {
        1: "Unsupported Version Number", 2: "Bad Peer AS", 3: "Bad BGP Identifier",
        4: "Unsupported Optional Parameter", 6: "Unacceptable Hold Time", 7: "Unsupported Capability",
        11: "Role Mismatch"}),
    3: ("UPDATE Message Error", {
        1: "Malformed Attribute List", 2: "Unrecognized Well-known Attribute",
        3: "Missing Well-known Attribute", 4: "Attribute Flags Error", 5: "Attribute Length Error",
        6: "Invalid ORIGIN Attribute", 8: "Invalid NEXT_HOP Attribute", 9: "Optional Attribute Error",
        10: "Invalid Network Field", 11: "Malformed AS_PATH"}),
    4: ("Hold Timer Expired", {}),
    5: ("Finite State Machine Error", {
        1: "Unexpected Message in OpenSent", 2: "Unexpected Message in OpenConfirm",
        3: "Unexpected Message in Established"}),
    6: ("Cease", {
        1: "Maximum Number of Prefixes Reached", 2: "Administrative Shutdown", 3: "Peer De-configured",
        4: "Administrative Reset", 5: "Connection Rejected", 6: "Other Configuration Change",
        7: "Connection Collision Resolution", 8: "Out of Resources", 9: "Hard Reset", 10: "BFD Down"}),
    7: ("ROUTE-REFRESH Message Error", {1: "Invalid Message Length"}),
}
ATTRIBUTES = {
    1: "ORIGIN", 2: "AS_PATH", 3: "NEXT_HOP", 4: "MULTI_EXIT_DISC", 5: "LOCAL_PREF", 6: "ATOMIC_AGGREGATE",
    7: "AGGREGATOR", 8: "COMMUNITIES", 9: "ORIGINATOR_ID", 10: "CLUSTER_LIST", 14: "MP_REACH_NLRI",
    15: "MP_UNREACH_NLRI", 16: "EXTENDED_COMMUNITIES", 17: "AS4_PATH", 18: "AS4_AGGREGATOR",
    22: "PMSI_TUNNEL", 23: "TUNNEL_ENCAPSULATION", 26: "AIGP", 29: "BGP-LS", 32: "LARGE_COMMUNITY",
    35: "ONLY_TO_CUSTOMER", 40: "PREFIX_SID",
}
WELL_KNOWN = {1, 2, 3, 5, 6}
FIXED = {1: 1, 3: 4, 4: 4, 5: 4, 6: 0, 9: 4, 18: 8, 35: 4}
CAPABILITIES = {
    1: "multiprotocol", 2: "route-refresh", 3: "outbound-filter", 5: "extended-next-hop",
    6: "extended-message", 9: "role", 64: "graceful-restart", 65: "four-octet-as", 69: "add-path",
    70: "enhanced-refresh", 71: "long-lived-restart", 73: "fqdn",
}
FAMILIES = {
    (1, 1): "ipv4-unicast", (1, 2): "ipv4-multicast", (1, 4): "ipv4-labeled", (1, 128): "ipv4-vpn",
    (2, 1): "ipv6-unicast", (2, 4): "ipv6-labeled", (2, 128): "ipv6-vpn", (25, 70): "l2vpn-evpn",
    (1, 133): "ipv4-flowspec", (1, 132): "route-target", (16388, 71): "link-state",
}
# The expected records use the words of the IANA registries.
FAMILY_TITLES = {
    "ipv4-labeled": "ipv4-labeled-unicast", "ipv6-labeled": "ipv6-labeled-unicast",
    "ipv4-flowspec": "ipv4-flow-specification", "route-target": "ipv4-route-target",
    "link-state": "bgp-ls-link-state",
}
COMMUNITIES = {
    0xFFFFFF01: "NO_EXPORT", 0xFFFFFF02: "NO_ADVERTISE", 0xFFFF029A: "BLACKHOLE", 0xFFFF0000: "GRACEFUL_SHUTDOWN",
}


class Mistake(Exception):
    """A fault that a router must report, with its code."""


class Routes:
    """The messages of one BGP session."""

    def __init__(self):
        self.seen, self.found = set(), []
        self.opens = [None, None]
        self.tables = [{}, {}]
        self.keepalives = [0, 0]

    def open(self, side, data):
        body = Reader(data)
        version, number, hold = body.number(1), body.number(2), body.number(2)
        identifier = str(ipaddress.IPv4Address(body.take(4)))
        parameters = Reader(body.vector(1))
        body.end("an OPEN")
        capabilities = []
        bad = version != 4 and 1 or identifier == "0.0.0.0" and 3 or hold in (1, 2) and 6 or 0
        while parameters:
            kind, value = parameters.number(1), Reader(parameters.vector(1))
            if kind != 2:
                bad = bad or 4
                continue
            while value:
                capabilities.append((value.number(1), value.vector(1)))
        for code, value in capabilities:
            self.seen.add("capability." + CAPABILITIES[code])
            if code == 65:
                wide = int.from_bytes(value, "big")
                need(number == (wide if wide < 65536 else 23456), "two AS numbers")
                number = wide
            if code == 1:
                need(len(value) == 4 and (value[0] * 256 + value[1], value[3]) in FAMILIES, "a bad family")
            if code == 64:
                if value[0] & 0x80:
                    self.seen.add("restart.restarting")
                if any(value[place] & 0x80 for place in range(5, len(value), 4)):
                    self.seen.add("restart.forwarding")
        if not capabilities:
            self.seen.add("capability.none")
        if hold == 0:
            self.seen.add("session.hold-time-zero")
        return {
            "text": f"OPEN AS{number} {identifier}", "as": number, "bad": bad, "hold": hold,
            "codes": dict(capabilities), "answer": None,
        }

    def path(self, value, wide):
        body = Reader(value)
        if not body:
            self.seen.add("path.empty")
        numbers = []
        while body:
            kind = body.number(1)
            if kind not in (1, 2, 3, 4):
                raise Mistake(11)
            count = body.number(1)
            part = [body.number(4 if wide else 2) for _ in range(count)]
            need(part, "an empty segment")
            self.seen.add("path." + {1: "AS_SET", 2: "AS_SEQUENCE", 3: "AS_CONFED_SEQUENCE", 4: "AS_CONFED_SET"}[kind])
            if any(a == b for a, b in zip(part, part[1:])):
                self.seen.add("path.prepended")
            numbers += part
        return numbers

    def prefixes(self, body, limit, paths=False):
        result = []
        while body:
            number = body.take(4) if paths else b""
            if paths:
                self.seen.add("update.path-identifier")
            size = body.number(1)
            if size > limit:
                raise Mistake(10)
            result.append((number, size, body.take((size + 7) // 8)))
        return result

    def reachable(self, family, body):
        """The routes of any family, each as bytes."""
        name = FAMILIES[family]
        self.seen.add("family." + name)
        result = []
        while body:
            if name == "l2vpn-evpn":
                kind = body.number(1)
                self.seen.add("evpn." + {1: "auto-discovery", 2: "mac-ip", 3: "multicast", 4: "segment", 5: "prefix"}[kind])
                value = body.vector(1)
                need(len(value) in {1: (25,), 2: (33, 37), 3: (17,), 4: (23,), 5: (34,)}[kind], "a bad route")
                result.append(bytes([kind]) + value)
            elif name == "ipv4-flowspec":
                result.append(body.vector(1))
            elif name == "link-state":
                kind = body.take(2)
                result.append(kind + body.vector(2))
            else:
                size = body.number(1)
                value = body.take((size + 7) // 8)
                if family[1] in (4, 128):
                    need(value[2] & 1, "no end of the labels")
                    size -= 24
                if family[1] == 128:
                    size -= 64
                need(family[1] == 132 or size <= (32 if family[0] == 1 else 128), "a long prefix")
                result.append(bytes([size]) + value)
        return result

    def attribute(self, code, value, flags, wide):
        if code not in ATTRIBUTES:
            if not flags & 0x80:
                raise Mistake(2)
            self.seen.add("attribute.unknown")
            return None
        if (code in WELL_KNOWN) != (flags & 0xC0 == 0x40):
            raise Mistake(4)
        if code in FIXED and len(value) != FIXED[code]:
            raise Mistake(5 if code in WELL_KNOWN else 9)
        self.seen.add("attribute." + ATTRIBUTES[code])
        if code == 1:
            if value[0] > 2:
                raise Mistake(6)
            self.seen.add("origin." + ("IGP", "EGP", "INCOMPLETE")[value[0]])
        elif code == 2:
            return self.path(value, wide)
        elif code == 17:
            return self.path(value, True)
        elif code == 3 and value[0] >= 224:
            raise Mistake(8)
        elif code == 7:
            need(len(value) == (8 if wide else 6), "a bad aggregator")
        elif code == 8:
            for (number,) in struct.iter_unpack("!I", value):
                self.seen.add("community." + COMMUNITIES.get(number, "private"))
                need(number in COMMUNITIES or 64512 <= number >> 16 < 65535, "an unknown community")
        elif code in (10, 16, 32):
            need(value and len(value) % {10: 4, 16: 8, 32: 12}[code] == 0, "a bad list")
        elif code in (14, 15):
            body = Reader(value)
            family = body.number(2), body.number(1)
            if code == 14:
                hop = body.vector(1)
                need(body.number(1) == 0, "a reserved byte")
                if family == (1, 1) and len(hop) == 16:
                    self.seen.add("update.ipv6-next-hop")
            return family, self.reachable(family, body)
        return None

    def update(self, side, data):
        wide = all(65 in one["codes"] for one in self.opens)
        paths = all(69 in one["codes"] for one in self.opens)
        body = Reader(data)
        withdrawn = self.prefixes(Reader(body.vector(2)), 32, paths)
        try:
            part = Reader(body.vector(2))
        except Exception as error:
            raise Mistake(1) from error
        values = {}
        whole = bytes(part.data)
        while part:
            flags, code = part.number(1), part.number(1)
            size = part.number(2 if flags & 16 else 1)
            if part.place + size > len(part.data):
                raise Mistake(1)
            need(code not in values, "a repeated attribute")
            values[code] = self.attribute(code, part.take(size), flags, wide)
        routes = self.prefixes(body, 32, paths)
        if routes and (3 not in values or 1 not in values or 2 not in values):
            raise Mistake(3)
        if not data[4:] or (list(values) == [15] and not values[15][1]):
            self.seen.add("restart.end-of-rib")
            name = FAMILIES[values[15][0]] if values else "ipv4-unicast"
            self.found.append(item("bgp", "End-of-RIB " + FAMILY_TITLES.get(name, name), None, "ok"))
            return
        if 5 in values:
            inside = self.opens[0]["as"] == self.opens[1]["as"] or "path.AS_CONFED_SEQUENCE" in self.seen
            need(inside, "a preference outside of the own network")
        if 2 in values and self.opens[0]["as"] != self.opens[1]["as"]:
            number = self.opens[side]["as"]
            need(values[2][0] == (number if wide or number < 65536 else 23456), "a path that starts elsewhere")
        plus = routes + [(values[14][0], route) for route in (values[14][1] if 14 in values else [])]
        minus = withdrawn + [(values[15][0], route) for route in (values[15][1] if 15 in values else [])]
        if routes or withdrawn:
            self.seen.add("family.ipv4-unicast")
        table = self.tables[side]
        for route in minus:
            need(route in table, "nothing to withdraw")
            del table[route]
        for route in plus:
            if table.get(route, whole) != whole:
                self.seen.add("update.replace")
            table[route] = whole
        if minus:
            self.seen.add("update.withdraw")
        if len(plus) > 1:
            self.seen.add("update.several-prefixes")
        self.found.append(item("bgp", f"UPDATE +{len(plus)} -{len(minus)}", None, "ok"))

    def notice(self, side, data, before):
        code, detail = data[0], data[1]
        name, details = ERRORS[code]
        need((detail in details) or (not details and detail == 0), "an unknown error")
        text = "NOTIFICATION " + name + (f"/{details[detail]}" if details else "")
        self.seen.add(f"error.{code}.{detail}" if details else f"error.{code}")
        request = text
        fields = {}
        other = self.opens[1 - side]
        if code == 1:
            marker, size, kind = before[1][:16], int.from_bytes(before[1][16:18], "big"), before[1][18]
            need({1: marker != b"\xff" * 16, 2: size < 19, 3: kind not in range(1, 6)}[detail], "no mistake")
        elif code == 2:
            need(other["bad"] == (detail if detail in (1, 3, 4, 6) else 0), "no mistake")
            need(detail != 11 or 9 in other["codes"], "no role")
            request = other["text"]
            other["answer"] = (text, "error", {})
            return
        elif code == 3:
            need(before[0] == 1 - side and before[2] == detail, f"another mistake: {before[2]}")
            request = "UPDATE"
        elif code == 7:
            need(before[2] == "bad refresh", "no mistake")
            request = "ROUTE-REFRESH"
        elif code == 4:
            need(self.gap >= other["hold"] * 1_000_000, "the timer has not expired")
        elif code == 6 and detail in (2, 4) and len(data) > 2:
            need(data[2] == len(data) - 3, "a bad text")
            fields["reason"] = data[3:].decode()
            self.seen.add("shutdown.reason")
        elif code == 5:
            need(before[2] == "unexpected", "no mistake")
        self.found.append(item("bgp", request, None if request == text else text, "error", **fields))

    def run(self, flow):
        def size(data):
            if len(data) < 19:
                return None
            return max(19, int.from_bytes(data[16:18], "big"))

        messages = frames(flow, size)
        before = None
        last = [0, 0]
        for place, (side, data, first, _) in enumerate(messages):
            time = flow.packets[first].time
            kind, body = data[18], data[19:]
            following = messages[place + 1] if place + 1 < len(messages) else None
            stopped = following and following[0] != side and following[1][18] == 3 and following[1][19]
            fine = data[:16] == b"\xff" * 16 and int.from_bytes(data[16:18], "big") == len(data)
            need(fine or stopped == 1, "a bad header")
            self.gap = time - last[1 - side]
            last[side] = time
            result = None
            if not fine or kind not in range(1, 6):
                need(stopped == 1, "a bad message")
            else:
                self.seen.add("message." + ("OPEN", "UPDATE", "NOTIFICATION", "KEEPALIVE", "ROUTE-REFRESH")[kind - 1])
            if len(data) > 4096:
                need(all(6 in one["codes"] for one in self.opens), "a long message")
                self.seen.add("message.extended")
            if not fine:
                pass
            elif kind == 1:
                opened = self.open(side, body)
                if self.opens[side]:
                    result = "unexpected"
                    self.found.append(item("bgp", opened["text"], None, "unanswered", **{"as": opened["as"]}))
                else:
                    self.opens[side] = opened
                    if side and self.opens[0]:
                        self.opens[0]["answer"] = (opened["text"], "ok", {"peer_as": opened["as"]})
            elif kind == 2:
                early = sum(self.keepalives) == 0
                try:
                    self.update(side, body)
                    need(stopped != 3, "a report without a mistake")
                except Mistake as error:
                    need(stopped == 3, f"mistake {error} without a report")
                    result = error.args[0]
                result = "unexpected" if early else result
            elif kind == 3:
                self.notice(side, body, before)
            elif kind == 4:
                need(not body, "a long KEEPALIVE")
                self.keepalives[side] += 1
                result = "unexpected" if not self.opens[side] else None
            elif kind == 5:
                family, mark, rest = (body[0] * 256 + body[1], body[3]), body[2], body[4:]
                if rest and stopped == 7:
                    result = "bad refresh"
                else:
                    if rest:
                        need(all(3 in one["codes"] for one in self.opens), "a filter without agreement")
                        need(int.from_bytes(rest[2:4], "big") == len(rest) - 4, "a bad filter")
                        self.seen.add("refresh.filter")
                    if mark:
                        self.seen.add({1: "refresh.begin", 2: "refresh.end"}[mark])
                    text = "ROUTE-REFRESH " + FAMILY_TITLES.get(FAMILIES[family], FAMILIES[family]) + ("", " begin", " end")[mark]
                    self.found.append(item("bgp", text, None, "ok"))
            before = (side, data, result)
        first = self.opens[0]
        response, outcome, fields = first["answer"] or (None, "unanswered", {})
        self.found.append(item("bgp", first["text"], response, outcome, **fields, **{"as": first["as"]}))
        if self.opens[1]:
            self.seen.add("peer.internal" if first["as"] == self.opens[1]["as"] else "peer.external")
        if min(self.keepalives) > 1:
            self.seen.add("session.keepalives")
        if flow.packets[-1].flags & 4 and "message.NOTIFICATION" not in self.seen:
            self.seen.add("session.closed-silently")
        return self.seen, self.found


# SIP

SHORT = {
    "v": "Via", "f": "From", "t": "To", "i": "Call-ID", "m": "Contact", "l": "Content-Length", "c": "Content-Type",
    "s": "Subject", "k": "Supported", "o": "Event", "r": "Refer-To", "x": "Session-Expires",
}
CORE = {"Via", "From", "To", "Call-ID", "CSeq", "Max-Forwards", "Contact", "Content-Length", "Content-Type"}
CONTENTS = {
    "application/sdp": "sdp", "text/plain": "text", "application/pidf+xml": "pidf", "message/sipfrag": "sipfrag",
    "application/dtmf-relay": "dtmf-relay", "multipart/mixed": "multipart", "application/isup": "isup",
}


class Signal:
    def __init__(self, side, first, headers, body, raw, time):
        self.side, self.first, self.headers, self.body, self.raw, self.time = side, first, headers, body, raw, time
        self.status = int(first.split()[1]) if first.startswith("SIP/2.0 ") else None
        number, self.method = self.one("CSeq").split()
        self.number = int(number)
        self.branch = re.search(r"branch=(z9hG4bK[^;,]+)", self.one("Via"))[1]
        self.uri = None if self.status else first.split()[1]

    def one(self, name, default=None):
        values = self.headers.get(name)
        need(values or default is not None, f"no {name}")
        return values[0] if values else default


def read_signals(data, side, time, seen):
    """Every message in some bytes."""
    result = []
    while data:
        if data.startswith(b"\r\n"):
            if data.startswith(b"\r\n\r\n") and not side:
                seen.add("keepalive.crlf")
            data = data[4 if data.startswith(b"\r\n\r\n") else 2 :]
            continue
        end = data.index(b"\r\n\r\n")
        head = data[:end].decode()
        if re.search(r"\r\n[ \t]", head):
            seen.add("form.folded")
            head = re.sub(r"\r\n[ \t]+", " ", head)
        first, *lines = head.split("\r\n")
        need(re.fullmatch(r"SIP/2\.0 [1-6]\d\d .+|[A-Z]+ \S+ SIP/2\.0", first), "a bad first line")
        headers = {}
        for line in lines:
            name, value = line.split(": ", 1)
            if name in SHORT:
                seen.add("form.compact")
                name = SHORT[name]
            headers.setdefault(name, []).append(value)
            if name not in CORE:
                seen.add("header." + name)
        size = int(headers["Content-Length"][0])
        body = data[end + 4 : end + 4 + size]
        need(len(body) == size, "a body ends early")
        result.append(Signal(side, first, headers, body.decode(), data[: end + 4 + size], time))
        data = data[end + 4 + size :]
    return result


def read_media(text, seen):
    lines = text.split("\r\n")
    need(lines.pop() == "" and [line[0] for line in lines[:5]] == list("vosct"), "a bad description")
    need(all(re.match(r"[a-z]=", line) for line in lines), "a bad line")
    for line in lines:
        if line.startswith("m=video"):
            seen.add("sdp.video")
            if line.split()[1] == "0":
                seen.add("sdp.rejected-stream")
        for mark, name in (("a=sendonly", "hold"), ("a=crypto:", "srtp"), ("a=candidate:", "ice"), ("a=fingerprint:", "dtls")):
            if line.startswith(mark):
                seen.add("sdp." + name)
        if "telephone-event/8000" in line:
            seen.add("sdp.dtmf")


def read_body(kind, body, seen):
    name = kind.split(";")[0].strip().lower()
    if name in CONTENTS:
        seen.add("content." + CONTENTS[name])
    if name == "application/sdp":
        read_media(body, seen)
    if name.endswith("+xml"):
        xml.etree.ElementTree.fromstring(body.encode())
    if name == "message/sipfrag":
        need(body.startswith("SIP/2.0 "), "no status")
    if name == "multipart/mixed":
        mark = re.search(r"boundary=(\w+)", kind)[1]
        parts = body.split(f"--{mark}")
        need(parts[-1].strip() == "--" and len(parts) == 4, "bad parts")
        for part in parts[1:-1]:
            head, inner = part.strip("\r\n").split("\r\n\r\n", 1)
            read_body(re.search(r"Content-Type: (.*)", head)[1], inner + "\r\n" * inner.startswith("v="), seen)


def check_sip(flow, log):
    seen = set()
    signals = []
    udp = flow.truth["transport"] == "udp"
    if udp:
        for side, time, data in datagrams(flow):
            signals += read_signals(data, side, time, seen)
    else:
        parts = [b"", b""]
        for packet in flow.packets:
            side = int(packet.server)
            if not packet.payload:
                continue
            parts[side] += packet.payload
            data = parts[side]
            end = data.find(b"\r\n\r\n")
            head = data[: max(end, 0)]
            size = re.search(rb"\r\n(?:Content-Length|l): (\d+)", head)
            if data.strip(b"\r\n") and (end < 0 or len(data) < end + 4 + int(size[1])):
                continue
            signals += read_signals(data, side, packet.time, seen)
            parts[side] = b""
        need(not any(parts), "a message ends early")
    passwords = dict(line.split()[1:] for line in log)
    nonces, transactions, invites = {}, {}, {}
    ringing, offered, transfers = {}, {}, set()
    for signal in signals:
        if signal.body:
            read_body(signal.one("Content-Type"), signal.body, seen)
        media = signal.headers.get("Content-Type", [""])[0].startswith(("application/sdp", "multipart/mixed"))
        call = signal.one("Call-ID")
        key = (signal.side, signal.branch, signal.method)
        if signal.status is None:
            need(signal.first.split()[0] == signal.method, "two methods")
            seen.add("method." + signal.method)
            if len(signal.headers["Via"]) > 1:
                seen.add("path.several-hops")
            if "Event" in signal.headers and signal.one("Event") in (
                    "presence", "message-summary", "refer", "dialog", "reg"):
                seen.add("event." + signal.one("Event"))
            if signal.one("Subscription-State", "").startswith("terminated"):
                seen.add("event.terminated")
            if signal.method == "ACK":
                invite = invites[call]
                need(invite[0].number == signal.number and invite[1], "nothing to acknowledge")
                need((invite[1] < 300) != (invite[0].branch == signal.branch), "a wrong branch")
                if invite[1] == 200:
                    seen.add("call.answered")
                    if media and not invite[0].body:
                        seen |= {"call.late-offer", "sdp.offer", "sdp.answer"}
                continue
            if key in transactions:
                need(udp and transactions[key][0].raw == signal.raw, "a changed copy")
                seen.add("transaction.retransmission")
                continue
            transactions[key] = [signal, None]
            if signal.method == "INVITE":
                invites[call] = [signal, None]
                if media:
                    seen.add("sdp.offer")
                    if ";tag=" in signal.one("To"):
                        seen.add("call.modified")
            if signal.method == "CANCEL":
                need(invites[call][0].branch == signal.branch and invites[call][0].number == signal.number,
                     "nothing to cancel")
            if signal.method == "BYE" and signal.side:
                seen.add("call.ended-by-callee")
            if signal.method == "REFER":
                transfers.add(call)
            if signal.method == "NOTIFY" and call in transfers and signal.body.startswith("SIP/2.0 200"):
                seen.add("call.transferred")
            if signal.method == "REGISTER":
                contact = signal.one("Contact", "")
                if contact == "*":
                    need(signal.one("Expires") == "0", "a removal with a time")
                seen.add("registration." + ("removal" if contact == "*" else "bindings" if contact else "query"))
                if contact and any(other[0].method == "REGISTER" and other[1] == 200 and other[0].one("Contact", "") == contact
                                   for other in transactions.values()):
                    seen.add("registration.refresh")
            for name in ("Authorization", "Proxy-Authorization"):
                if name in signal.headers:
                    signal.wrong = login(signal, name, passwords, nonces, seen)
            continue
        need(key[1:] and (1 - signal.side, signal.branch, signal.method) in transactions, "an answer without a request")
        entry = transactions[1 - signal.side, signal.branch, signal.method]
        asked = entry[0]
        for name in ("Via", "From", "Call-ID", "CSeq"):
            need(signal.headers[name] == asked.headers[name], f"another {name}")
        need(signal.one("To").startswith(asked.one("To")), "another To")
        need(signal.status == 100 or ";tag=" in signal.one("To"), "no tag")
        need(entry[1] is None, "a second final answer")
        seen.add(f"code.{signal.status}")
        if asked.method == "INVITE" and media:
            if asked.body:
                seen.add("sdp.answer")
            if signal.status == 183:
                seen.add("call.early-media")
        for name in ("WWW-Authenticate", "Proxy-Authenticate"):
            if name in signal.headers:
                values = dict(re.findall(r'(\w+)="?([^",]*)"?', signal.one(name)))
                nonces[values["nonce"]] = values
        if signal.status < 200:
            continue
        entry[1] = signal.status
        entry.append(signal.first.split(" ", 1)[1])
        entry.append(signal.one("Server", ""))
        if getattr(asked, "wrong", False):
            need(signal.status == 403, "a wrong password is accepted")
        if asked.method == "INVITE":
            invites[call][1] = signal.status
            if signal.status == 487:
                need("method.CANCEL" in seen, "no CANCEL")
                seen.add("call.cancelled")
            elif signal.status >= 400:
                seen.add("call.refused")
    found = []
    for (_, _, method), (signal, status, *reason) in transactions.items():
        text = f"{method} {signal.uri}"
        login_line = signal.one("Authorization", "") or signal.one("Proxy-Authorization", "")
        user = re.search(r'username="([^"]*)"', login_line)
        fields = {
            "call_id": signal.one("Call-ID"), "from": re.search("<([^>]*)>", signal.one("From"))[1],
            "to": re.search("<([^>]*)>", signal.one("To"))[1], "user_agent": signal.one("User-Agent", ""),
            "user": user and user[1], "server": reason[1] if reason else None}
        if status is None:
            seen.add("transaction.unanswered")
            found.append(item("sip", text, None, "unanswered", **fields))
        else:
            found.append(item("sip", text, reason[0], "ok" if status < 400 else "error", **fields))
    return seen, found


def login(signal, name, passwords, nonces, seen):
    """Check a digest. Return whether the password is wrong."""
    values = dict(re.findall(r'(\w+)="?([^",]*)"?', signal.one(name)))
    asked = nonces[values["nonce"]]
    need(values["realm"] == asked["realm"] and values["uri"] == signal.uri, "another login")
    kind = values["algorithm"]
    digest = lambda text: hashlib.new({"MD5": "md5", "SHA-256": "sha256"}[kind], text.encode()).hexdigest()
    first = digest(f"{values['username']}:{values['realm']}:{passwords[values['username']]}")
    second = digest(f"{signal.method}:{signal.uri}")
    proof = digest(":".join([first, values["nonce"], values["nc"], values["cnonce"], values["qop"], second]))
    if proof == values["response"]:
        seen.add("auth." + kind)
        return False
    seen.add("auth.wrong-password")
    return True


READERS = {
    "modbus": check_modbus, "syslog": check_syslog, "syslog-tcp": check_syslog, "dhcp": check_dhcp,
    "coap": check_coap, "sip": check_sip, "sip-tcp": check_sip, "ntp": lambda flow, log: Time(log).run(flow),
    "bgp": lambda flow, log: Routes().run(flow),
}


def check_device(kind, flow, log):
    return READERS[kind](flow, log)
