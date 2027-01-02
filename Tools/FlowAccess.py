"""Read RADIUS, SNMP and the NTLM logins inside other protocols, and report what their bytes prove.

CheckFlows.py and FlowDirectory.py use this module. It shares no code with the generator. The layouts
come from the RFCs and from MS-NLMP. Scapy reads each message of RADIUS and SNMP a second time.
"""

import base64
import hashlib
import hmac
import ipaddress
import struct

import scapy.layers.radius
import scapy.layers.snmp
from cryptography.hazmat.primitives.ciphers import Cipher
from cryptography.hazmat.primitives.ciphers.algorithms import AES

try:
    from cryptography.hazmat.decrepit.ciphers.modes import CFB
except ImportError:
    from cryptography.hazmat.primitives.ciphers.modes import CFB

from FlowDevices import datagrams, item
from FlowSecrets import need

# NTLM


def ntlm_field(message, place):
    size, _, start = struct.unpack("<HHI", message[place : place + 8])
    need(start + size <= len(message), "an NTLM value beyond its end")
    return message[start : start + size]


def ntlm_login(challenge, answer, accepted):
    """One login as a monitor should report it."""
    need(challenge[:12] == b"NTLMSSP\0\2\0\0\0" and answer[:12] == b"NTLMSSP\0\3\0\0\0", "a bad NTLM login")
    information, names = ntlm_field(challenge, 40), {}
    while information:
        kind, size = struct.unpack("<HH", information[:4])
        names[kind] = information[4 : 4 + size]
        information = information[4 + size :]
    domain, user, host = (ntlm_field(answer, place).decode("utf-16-le") for place in (28, 36, 44))
    return item(
        "ntlm", f"{domain}\\{user}" if user else "anonymous", "accepted" if accepted else "refused",
        "ok" if accepted else "error", user=user, domain=domain, host=host,
        target=ntlm_field(challenge, 12).decode("utf-16-le"), server=names[3].decode("utf-16-le"))


class WebLogins:
    """The logins in the headers of a connection with HTTP."""

    def __init__(self, log):
        self.key = [bytes.fromhex(line.split()[1]) for line in log if line.startswith("NTLM_HASH ")]
        self.challenge = None

    @staticmethod
    def token(header, scheme):
        """The message in a header, which Negotiate wraps (RFC 4559)."""
        name, _, text = header.partition(" ")
        if name != scheme or not text:
            return b""
        token = base64.b64decode(text, validate=True)
        if scheme == "NTLM":
            return token
        need(token[0] in (0x60, 0xA1), "no negotiation")
        place = token.find(b"NTLMSSP\0")
        # The wrapper ends with the octets of the message.
        return token[place:] if place >= 0 else b""

    def note(self, seen, headers, answer, status):
        """Follow one request. Returns the login if it ends here."""
        for asks, tells, refusal in (("authorization", "www-authenticate", 401),
                                     ("proxy-authorization", "proxy-authenticate", 407)):
            scheme = headers.get(asks, "").partition(" ")[0]
            if scheme not in ("NTLM", "Negotiate"):
                continue
            sent = self.token(headers[asks], scheme)
            got = self.token(answer.get(tells, ""), scheme)
            if sent[8:12] == b"\1\0\0\0":
                need(status == refusal and got[8:12] == b"\2\0\0\0", "no challenge")
                self.challenge = got
                return None
            need(sent[8:12] == b"\3\0\0\0" and self.challenge, "a proof without a challenge")
            user, domain = (ntlm_field(sent, place).decode("utf-16-le") for place in (36, 28))
            key = hmac.digest(self.key[0], (user.upper() + domain).encode("utf-16-le"), "md5")
            proof = ntlm_field(sent, 20)
            need(hmac.digest(key, self.challenge[24:32] + proof[16:], "md5") == proof[:16], "a wrong NTLM proof")
            seen.add("auth.proxy" if refusal == 407 else "auth." + scheme.lower())
            return ntlm_login(self.challenge, sent, status != refusal)
        return None


# RADIUS

CODES = {
    1: "Access-Request", 2: "Access-Accept", 3: "Access-Reject", 4: "Accounting-Request", 5: "Accounting-Response",
    11: "Access-Challenge", 12: "Status-Server",
}
STATUSES = {1: "Start", 2: "Stop", 3: "Interim-Update", 7: "Accounting-On", 8: "Accounting-Off", 15: "Failed"}
CAUSES = (
    "- User-Request Lost-Carrier Lost-Service Idle-Timeout Session-Timeout Admin-Reset Admin-Reboot Port-Error NAS-Error "
    "NAS-Request NAS-Reboot Port-Unneeded Port-Preempted Port-Suspended Service-Unavailable Callback User-Error "
    "Host-Request").split()


def attributes(data):
    found = []
    while data:
        need(len(data) >= 2 and 2 <= data[1] <= len(data), "a bad attribute")
        found.append((data[0], data[2 : data[1]]))
        data = data[data[1] :]
    return found


def check_radius(flow, log):
    secret = bytes.fromhex(next(line.split()[1] for line in log if line.startswith("RADIUS_SECRET ")))
    accounts = flow.truth["protocol"] == "radius-accounting"
    need(flow.truth["serverPort"] == (1813 if accounts else 1812), "another port")
    seen, found, waiting = set(), [], {}

    def shown(asked):
        table = {}
        for kind, value in asked:
            table.setdefault(kind, value)
        text = lambda kind: table[kind].decode() if kind in table else None
        station = text(31)
        if station:
            digits = "".join(letter for letter in station.lower() if letter not in ":-.")
            need(len(digits) == 12, "no hardware address")
            station = ":".join(digits[place : place + 2] for place in range(0, 12, 2))
        address = ".".join(map(str, table[8])) if 8 in table else None
        if 168 in table:
            address = str(ipaddress.IPv6Address(table[168]))
        nas = text(32) or (".".join(map(str, table[4])) if 4 in table else None)
        tunnel = table[66][1:].decode() if 66 in table else None
        return {"user": text(1), "station": station, "framed_addr": address, "tunnel_client": tunnel,
                "connect_info": text(77), "reply_msg": text(18), "nas": nas, "session": text(44)}

    def end(number):
        data, words, asked, _ = waiting.pop(number)
        seen.add("exchange.unanswered")
        found.append(item("radius", words, None, "unanswered", **shown(asked)))

    for side, _, data in datagrams(flow):
        code, number, size = struct.unpack("!BBH", data[:4])
        need(size == len(data) <= 4096 and code in CODES, "a bad header")
        again = scapy.layers.radius.Radius(data)
        need((again.code, again.id, again.len) == (code, number, size) and bytes(again) == data, "Scapy differs")
        values = attributes(data[20:])
        # Scapy joins the parts of an EAP packet, but not always.
        def joined(pairs):
            whole = b"".join(value for kind, value in pairs if kind == 79)
            return sorted([pair for pair in pairs if pair[0] != 79] + ([(79, whole)] if whole else []))
        need(joined([(part.type, bytes(part)[2:]) for part in again.attributes]) == joined(values), "Scapy differs")
        table = dict(values)
        seen.add("message." + CODES[code])
        if not side:
            need((code == 4) == accounts and code in (1, 4, 12), "no request")
            if number in waiting:
                if waiting[number][0] == data:
                    seen.add("exchange.retransmission")
                    continue
                end(number)
            first = data[4:20]
            if accounts:
                need(hashlib.md5(data[:4] + bytes(16) + data[20:] + secret).digest() == first, "a wrong authenticator")
            words = CODES[code]
            if accounts:
                status = STATUSES[int.from_bytes(table[40], "big")]
                seen.add("status." + status)
                words += " " + status
                if 49 in table:
                    seen.add("cause." + CAUSES[int.from_bytes(table[49], "big")])
                if 52 in table and 53 in table:
                    seen.add("counter.gigawords")
            if 1 in table:
                words += " " + table[1].decode()
            waiting[number] = (data, words, values, first)
            note_access(seen, table, values, first, secret)
        else:
            need(number in waiting, "an answer to nothing")
            _, words, asked, first = waiting.pop(number)
            need(hashlib.md5(data[:4] + first + data[20:] + secret).digest() == data[4:20], "a wrong authenticator")
            if 24 in table:
                need(code == 11, "a state without a question")
            if 18 in table:
                seen.add("attribute.message")
            if 64 in table and 81 in table:
                need(table[64][3] == 13 and table[65][3] == 6, "no virtual network")
                seen.add("attribute.vlan")
            if 168 in table:
                seen.add("attribute.ipv6-address")
            if 8 in table:
                seen.add("attribute.address")
            found.append(item("radius", words, CODES[code], "error" if code == 3 else "ok", **shown(values + asked)))
        if 26 in table:
            need(all(value[:4] == b"\0\0\1\x37" and attributes(value[4:]) for kind, value in values if kind == 26), "a bad vendor")
            seen.add("attribute.vendor")
        if 80 in table:
            place = data.index(b"\x50\x12" + table[80]) + 2
            blank = data[:4] + first + data[20:place] + bytes(16) + data[place + 16 :]
            need(hmac.digest(secret, blank, "md5") == table[80], "a wrong code")
            seen.add("message-authenticator")
        if 79 in table:
            packet = b"".join(value for kind, value in values if kind == 79)
            need(struct.unpack("!H", packet[2:4])[0] == len(packet) and packet[0] in (1, 2, 3, 4), "a bad EAP packet")
            seen.add("login.EAP")
    for number in list(waiting):
        end(number)
    return seen, found


def note_access(seen, table, values, first, secret):
    """What the attributes of a request prove."""
    if 2 in table:
        text, last, hidden = b"", first, table[2]
        need(len(hidden) % 16 == 0 and hidden, "a bad password")
        for place in range(0, len(hidden), 16):
            mask = hashlib.md5(secret + last).digest()
            last = hidden[place : place + 16]
            text += bytes(a ^ b for a, b in zip(last, mask))
        password = text.rstrip(b"\0")
        need(password.isascii() and password, "a wrong secret")
        seen.add("login.mac" if password == table[1] else "login.PAP")
    if 3 in table:
        need(hashlib.md5(table[3][:1] + b"secret" + table[60]).digest() == table[3][1:], "a wrong proof")
        seen.add("login.CHAP")
    vendors = {kind: value for outer, data in values if outer == 26 for kind, value in attributes(data[4:])}
    if 25 in vendors:
        need(len(vendors[25]) == 50 and len(vendors[11]) == 16, "a bad proof")
        seen.add("login.MS-CHAPv2")
    for kind, name in ((1, "user"), (31, "station"), (66, "tunnel"), (77, "connect-info"), (95, "ipv6-nas")):
        if kind in table:
            seen.add("attribute." + name)


# SNMP

OPERATIONS = {
    0xA0: "GetRequest", 0xA1: "GetNextRequest", 0xA2: "Response", 0xA3: "SetRequest", 0xA4: "Trap", 0xA5: "GetBulkRequest",
    0xA6: "InformRequest", 0xA7: "SNMPv2-Trap", 0xA8: "Report",
}
ERRORS = (
    "noError tooBig noSuchName badValue readOnly genErr noAccess wrongType wrongLength wrongEncoding wrongValue noCreation "
    "inconsistentValue resourceUnavailable commitFailed undoFailed authorizationError notWritable inconsistentName").split()
REPORTS = (
    "- usmStatsUnsupportedSecLevels usmStatsNotInTimeWindows usmStatsUnknownUserNames usmStatsUnknownEngineIDs "
    "usmStatsWrongDigests usmStatsDecryptionErrors").split()
TRAPS = "coldStart warmStart linkDown linkUp authenticationFailure egpNeighborLoss".split()
VALUES = {
    2: "value.integer", 4: "value.octets", 6: "value.object", 0x40: "value.address", 0x41: "value.counter",
    0x42: "value.gauge", 0x43: "value.ticks", 0x44: "value.opaque", 0x46: "value.counter64",
    0x80: "exception.noSuchObject", 0x81: "exception.noSuchInstance", 0x82: "exception.endOfMibView",
}


def ber(data, seen=None):
    """The values of a string as pairs of tag and content."""
    found = []
    while data:
        need(len(data) >= 2, "a short value")
        tag, size, start = data[0], data[1], 2
        if size & 0x80:
            start += size & 0x7F
            size = int.from_bytes(data[2:start], "big")
            if size < 128 and seen is not None:
                seen.add("encoding.long-lengths")
        need(start + size <= len(data), "a value beyond its end")
        found.append((tag, data[start : start + size]))
        data = data[start + size :]
    return found


def number(part):
    need(part[0] == 2 and part[1], "no number")
    return int.from_bytes(part[1], "big", signed=True)


def name(part):
    need(part[0] == 6, "no name")
    numbers, value = [], 0
    for byte in part[1]:
        value = value << 7 | byte & 0x7F
        if not byte & 0x80:
            numbers.append(value)
            value = 0
    first = min(numbers[0] // 40, 2)
    return ".".join(map(str, [first, numbers[0] - 40 * first] + numbers[1:]))


class Management:
    """The messages of SNMP of one flow."""

    def __init__(self, log):
        self.keys = [line.split()[1:] for line in log if line.startswith("SNMP_KEYS ")]
        self.seen, self.found, self.waiting = set(), [], {}

    def run(self, flow):
        trap = flow.truth["protocol"] == "snmp-trap"
        need(flow.truth["serverPort"] == (162 if trap else 161), "another port")
        for side, _, data in datagrams(flow):
            self.message(side, data)
        for identity in list(self.waiting):
            self.end(identity)
        return self.seen, self.found

    def end(self, identity):
        _, words, fields = self.waiting.pop(identity)
        self.seen.add("exchange.unanswered")
        self.found.append(item("snmp", words, None, "unanswered", **fields))

    def message(self, side, data):
        whole = ber(data, self.seen)
        need(len(whole) == 1 and whole[0][0] == 0x30, "no sequence")
        parts = ber(whole[0][1], self.seen)
        version = number(parts[0])
        fields, hidden, asks = {"version": {0: "1", 1: "2c", 3: "3"}[version]}, False, False
        self.seen.add("version." + fields["version"])
        if version < 3:
            community = parts[1][1].decode()
            fields["community"] = community if community in ("public", "private") else "<hidden>"
            pdu = parts[2]
            listed = [ber(part) for _, part in ber(ber(pdu[1])[-1][1])]
            # Scapy cannot read opaque values.
            if all(binding[1][0] != 0x44 for binding in listed):
                second = scapy.layers.snmp.SNMP(data)
                need(second.community.val.decode() == community and int(second.version.val) == version
                     and [binding.oid.val for binding in second.PDU.varbindlist] == [name(binding[0]) for binding in listed],
                     "Scapy differs")
        else:
            pdu, hidden, asks = self.secured(side, data, parts, fields)
        kind = OPERATIONS[pdu[0]]
        body = ber(pdu[1], self.seen)
        bindings = [ber(part, self.seen) for _, part in ber(body[-1][1], self.seen)]
        names = [name(binding[0]) for binding in bindings]
        if kind == "Trap":
            need(not side and len(body) == 6 and body[1][0] == 0x40 and body[4][0] == 0x43, "a bad trap")
            generic, specific = number(body[2]), number(body[3])
            self.seen.add("trap." + (TRAPS[generic] if generic < 6 else "enterprise"))
            subject = TRAPS[generic] if generic < 6 else f"{name(body[0])}.0.{specific}"
            self.tell(f"Trap {subject}", fields, kind, names)
            return
        identity, error, index = map(number, body[:3])
        if not hidden:
            if kind not in ("Response", "Report"):
                self.seen.add("operation." + kind)
            if kind in ("Response", "SetRequest"):
                self.seen.update(VALUES[binding[1][0]] for binding in bindings if binding[1][0] in VALUES)
            need(kind in ("Response", "SetRequest", "InformRequest", "SNMPv2-Trap", "Report")
                 or all(binding[1] == (5, b"") for binding in bindings), "a question with a value")
        if kind in ("InformRequest", "SNMPv2-Trap"):
            need(names[:2] == ["1.3.6.1.2.1.1.3.0", "1.3.6.1.6.3.1.1.4.1.0"], "a bad start")
            subject = name(bindings[1][1])
            if subject.startswith("1.3.6.1.6.3.1.1.5."):
                subject = TRAPS[int(subject.rpartition(".")[2]) - 1]
            if not hidden:
                self.seen.add("trap." + (subject if subject in TRAPS else "enterprise"))
            if kind == "SNMPv2-Trap":
                need(not side and not asks, "a trap that asks")
                self.tell("encrypted" if hidden else f"{kind} {subject}", fields, kind, names, hidden)
                return
        else:
            subject = names[0] + (f", {len(names) - 1} more" if len(names) > 1 else "") if names else ""
        if not side:
            if identity in self.waiting:
                need(self.waiting[identity][0] == data, "a number again")
                self.seen.add("exchange.retransmission")
                return
            if len(names) > 1 and kind != "InformRequest" and not hidden:
                self.seen.add("request.several-names")
            words = "encrypted" if hidden else f"{kind} {subject}".strip()
            fields.update(operation="encrypted" if hidden else kind, object=names[0] if names and not hidden else None)
            self.waiting[identity] = data, words, fields
            return
        need(identity in self.waiting and kind in ("Response", "Report"), "an answer to nothing")
        _, words, asked = self.waiting.pop(identity)
        outcome = "ok"
        if kind == "Report":
            counter = REPORTS[int(names[0].split(".")[-2])]
            need(names[0].startswith("1.3.6.1.6.3.15.1.1."), "an unknown report")
            self.seen.add("report." + counter)
            if counter == "usmStatsUnknownEngineIDs":
                self.seen.add("engine.discovery")
            elif counter != "usmStatsNotInTimeWindows":
                outcome = "error"
            response = f"Report {counter}"
        elif hidden:
            response = "encrypted"
            need(error == 0, "a hidden error")
        elif error:
            need(1 <= index <= len(names), "an error about nothing")
            self.seen.add("error." + ERRORS[error])
            response, outcome = f"{ERRORS[error]} at {index}", "error"
        else:
            response = f"noError, {len(names)} binding(s)"
        if kind == "Response" and not hidden and not error:
            for binding in bindings:
                if name(binding[0]) == "1.3.6.1.2.1.1.1.0" and binding[1][0] == 4:
                    asked = {**asked, "display_string": binding[1][1].decode()}
        self.found.append(item("snmp", words, response, outcome, **asked))

    def tell(self, words, fields, kind, names, hidden=False):
        if not hidden:
            self.seen.add("operation." + kind)
        self.found.append(item("snmp", words, None, "ok", operation="encrypted" if hidden else kind,
                               object=names[0] if names and not hidden else None, **fields))

    def secured(self, side, data, parts, fields):
        """Check and open a message of version 3 (RFC 3412, RFC 3414, RFC 7860 and RFC 3826)."""
        header = ber(parts[1][1])
        flags = header[2][1][0]
        need(number(header[3]) == 3 and number(header[1]) >= 484, "a bad header")
        user = ber(ber(parts[2][1])[0][1])
        boots, time = number(user[1]), number(user[2])
        fields["user"] = user[3][1].decode()
        level = {0: "noAuthNoPriv", 1: "authNoPriv", 3: "authPriv"}[flags & 3]
        self.seen.add("security." + level)
        keys = next(iter(self.keys[-1:]), None)
        if flags & 1:
            code = user[4][1]
            need(len(code) == 24, "a bad code")
            blank = data.replace(code, bytes(24), 1)
            keys = next((row for row in self.keys if hmac.digest(bytes.fromhex(row[0]), blank, "sha256")[:24] == code), None)
            need(keys, "a wrong code")
            self.seen.add("auth.sha256")
        else:
            need(not user[4][1], "a code without its flag")
        scoped = parts[3]
        if flags & 2:
            need(scoped[0] == 4 and len(user[5][1]) == 8, "nothing encrypted")
            start = struct.pack("!II", boots, time) + user[5][1]
            opener = Cipher(AES(bytes.fromhex(keys[1])), CFB(start)).decryptor()
            scoped = ber(opener.update(scoped[1]) + opener.finalize())[0]
            self.seen.add("privacy.aes128")
        need(scoped[0] == 0x30, "no scope")
        engine, _, pdu = ber(scoped[1])
        need(engine[1] == user[0][1], "another engine")
        need(not flags & 4 or pdu[0] in (0xA0, 0xA1, 0xA3, 0xA5, 0xA6), "an answer that asks")
        need(number(ber(pdu[1])[0]) == number(header[0]), "two numbers")
        return pdu, bool(flags & 2), bool(flags & 4)


READERS = {
    "radius": check_radius, "radius-accounting": check_radius,
    "snmp": lambda flow, log: Management(log).run(flow), "snmp-trap": lambda flow, log: Management(log).run(flow),
}
