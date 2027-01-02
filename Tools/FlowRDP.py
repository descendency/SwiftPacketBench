"""Read remote desktops over TCP, and how RDP opens UDP, and report what their bytes prove.

CheckFlows.py uses this module. It shares no code with the generator. cryptography reads each X.509
certificate, FlowSecrets.py decrypts TLS, and FlowKerberos.py opens what the NTLM login seals.
"""

import hashlib
import struct

from cryptography import x509

import FlowKerberos
import FlowSecrets
from FlowDatabase import segments
from FlowDevices import datagrams, item
from FlowSecrets import Reader, need

SECURITY = {0: "RDP", 1: "SSL", 2: "HYBRID", 4: "RDSTLS", 8: "HYBRID_EX", 16: "RDSAAD"}
FAILURES = {
    1: "SSL_REQUIRED_BY_SERVER", 2: "SSL_NOT_ALLOWED_BY_SERVER", 3: "SSL_CERT_NOT_ON_SERVER",
    4: "INCONSISTENT_FLAGS", 5: "HYBRID_REQUIRED_BY_SERVER", 6: "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER"}
METHODS = {1: "40bit", 2: "128bit", 8: "56bit", 16: "FIPS"}
LEVELS = {1: "low", 2: "client-compatible", 3: "high", 4: "FIPS"}
REFUSALS = {11: "too-many-channels"}
CONFERENCE = {1: "user-rejected", 2: "resources-not-available"}
TEXT = b"Cookie: mstshash="


def little(data):
    return int.from_bytes(data, "little")


def wide(data):
    return data.decode("utf-16-le")


def padded(data):
    """Text in a field of a fixed size, with zeros after it."""
    text = wide(data)
    need(set(text[len(text.split("\0")[0]):]) <= {"\0"}, "text after the end of a field")
    return text.split("\0")[0]


def ber(reader, tag):
    """The content of an element of basic encoding rules."""
    need(reader.take(len(tag)) == tag, f"no element {tag.hex()}")
    size = reader.number(1)
    if size & 0x80:
        need(size in (0x81, 0x82), "a long length")
        size = reader.number(size & 3)
    return Reader(reader.take(size))


def per(reader):
    """A length of packed encoding rules."""
    size = reader.number(1)
    return (size & 0x7F) << 8 | reader.number(1) if size & 0x80 else size


def blocks(reader):
    need(per(reader) == len(reader.data) - reader.place, "a wrong length of the settings")
    found = {}
    while reader:
        kind, size = little(reader.take(2)), little(reader.take(2))
        need(kind not in found, "settings that repeat")
        found[kind] = Reader(reader.take(size - 4))
    return found


def message_size(data):
    """The length of the first message, or None if bytes are missing."""
    if data[0] == 3:
        return struct.unpack("!H", data[2:4])[0] if len(data) >= 4 else None
    need(data[0] & 3 == 0, "an unknown message")
    if len(data) < 3:
        return None
    return (data[1] & 0x7F) << 8 | data[2] if data[1] & 0x80 else data[1]


def element_size(data):
    need(data[0] == 0x30, "no message of CredSSP")
    if len(data) < 4:
        return None
    return {0x81: 3 + data[2], 0x82: 4 + struct.unpack("!H", data[2:4])[0]}.get(data[1], 2 + data[1])


class Desktop:
    def __init__(self, log):
        self.log = log
        self.seen, self.items = set(), []
        # `hidden` is what only the secrets show.
        self.fields, self.hidden = {}, {}
        self.request = self.response = None
        self.failure = self.hidden_failure = None
        self.offer = self.chosen = None
        self.inside = self.upgraded = self.sealed = False
        # What CredSSP expects next, and its messages so far.
        self.step, self.tokens, self.protection = None, [], None
        self.stage, self.joined, self.channels = "start", set(), 0

    def run(self, turns):
        self.feed(turns)
        need(self.request, "no request")
        fields = dict(self.fields, **({} if self.inside else self.hidden))
        outcome = "error" if self.failure else "ok" if self.response else "unanswered"
        found = item("rdp", self.request, self.failure or self.response, outcome, **fields)
        if self.inside:
            found.setdefault("fields", {})
            found["hidden"] = self.hidden
            if self.hidden_failure:
                found["hidden_outcome"] = {"outcome": "error", "response": self.hidden_failure}
        if outcome == "unanswered":
            self.seen.add("session.unanswered")
        elif not self.failure and not self.hidden_failure:
            need(self.stage == "over", f"the connection ends at {self.stage}")
        return self.seen, [found] + self.items

    def feed(self, turns):
        buffers, parts = [b"", b""], [0, 0]
        for index, (side, _, data) in enumerate(turns):
            buffers[side] += data
            parts[side] += 1
            while buffers[side]:
                early = self.step == "authorization" and side == 1
                size = 4 if early else (element_size if self.step else message_size)(buffers[side])
                if size is None or len(buffers[side]) < size:
                    break
                data, buffers[side] = buffers[side][:size], buffers[side][size:]
                if parts[side] > 1 and self.stage == "settings":
                    self.seen.add("session.split")
                parts[side] = 0
                if early:
                    self.authorize(little(data))
                elif self.step:
                    self.credentials(side, data)
                elif data[0] == 3:
                    self.packet(side, Reader(data[4:]))
                else:
                    self.fast(side, data)
            if self.upgraded:
                need(buffers == [b"", b""], "bytes before the TLS handshake")
                self.upgraded = False
                _, found, turns = FlowSecrets.open_tls(
                    turns[index + 1:], [line for line in self.log if not line.startswith("NTLM_")])
                self.items.append(found)
                self.inside = True
                self.seen.add("session.tls")
                self.step = "offer" if self.chosen in (2, 8) else None
                self.feed(turns)
                return
        need(buffers == [b"", b""], "an incomplete message")

    def packet(self, side, reader):
        size, kind = reader.number(1), reader.number(1)
        if kind == 0xF0:
            need(size == 2 and reader.take(1) == b"\x80", "a bad header")
            return self.domain(side, reader)
        need(size == len(reader.data) - 1 and kind == (0xD0 if side else 0xE0), "a bad X.224 message")
        reader.take(5)
        (self.confirm if side else self.ask)(reader)

    def ask(self, reader):
        need(self.stage == "start", "a second request")
        self.stage = "asked"
        self.request = "CONNECT"
        data = reader.rest()
        if data[:1] == b"C":
            line, data = data.split(b"\r\n", 1)
            if line.startswith(TEXT):
                self.fields["cookie"] = line[len(TEXT):].decode()
                self.request += " " + self.fields["cookie"]
                self.seen.add("request.cookie")
            else:
                need(line.startswith(b"Cookie: msts="), "an unknown token")
                self.seen.add("request.routing-token")
        if not data:
            return self.seen.add("request.old-client")
        kind, flags, size, self.offer = struct.unpack("<BBHI", data[:8])
        need((kind, size) == (1, 8), "a bad offer")
        self.seen.update(f"offer.{name}" for bit, name in SECURITY.items() if bit & self.offer)
        for bit, name in ((1, "restricted-admin"), (2, "redirected-authentication"), (8, "correlation")):
            if flags & bit:
                self.seen.add("request." + name)
        if flags & 8:
            need(data[8:12] == b"\6\0\x24\0" and len(data) == 44 and not any(data[28:]), "a bad correlation")
        else:
            need(len(data) == 8, "bytes after the offer")

    def confirm(self, reader):
        need(self.stage == "asked", "an answer to nothing")
        self.stage = "settings"
        self.response = "RDP"
        if not reader:
            return self.seen.add("answer.old-server")
        need(self.offer is not None, "an answer that an old client does not know")
        kind, _, size, value = struct.unpack("<BBHI", reader.rest())
        need(size == 8, "a bad answer")
        if kind == 3:
            self.failure = FAILURES[value]
            self.seen.add("failure." + self.failure)
            return
        need(kind == 2 and (value == 0 or self.offer & value), "a protection that the client did not offer")
        self.chosen = value
        self.response = self.fields["security"] = SECURITY[value]
        self.seen.add("security." + SECURITY[value])
        self.upgraded = value != 0

    # MCS

    def domain(self, side, reader):
        kind = reader.number(1)
        if kind == 0x7F:
            need(self.stage == ("answer" if side else "settings"), "settings at another time")
            reader.place -= 1
            (self.server_settings if side else self.client_settings)(reader)
            return reader.end("the settings")
        need(self.stage in ("join", "login", "work"), "a message before the settings")
        if kind in (4, 0x28, 0x2E):
            need(len(reader.rest()) == {4: 4, 0x28: 0, 0x2E: 3}[kind] and side == (kind == 0x2E), "a bad message of MCS")
        elif kind in (0x38, 0x3E):
            need(reader.number(1) == 0 if side else True, "a channel that the server refuses")
            numbers = struct.unpack("!HH" if kind == 0x38 else "!HHH", reader.rest())
            need(numbers[0] == self.channels + 3 and (kind == 0x38 or numbers[1] == numbers[2]), "a bad channel")
            if side:
                self.joined.add(numbers[1])
        elif kind in (0x64, 0x68):
            need(side == (kind == 0x68) and reader.number(2) == (1 if side else self.channels + 3), "data of somebody else")
            need(reader.number(2) == 1003 and reader.number(1) == 0x70, "data in another channel")
            need(self.joined == {1003} | {1004 + number for number in range(self.channels + 1)}, "channels that are not open")
            need(per(reader) == len(reader.data) - reader.place, "a wrong length")
            self.channel(side, Reader(reader.rest()))
        else:
            need(kind == 0x21 and reader.rest() == b"\x80" and self.stage == "work", "an unknown message of MCS")
            self.stage = "over"
            self.seen.add("session.disconnect")

    def client_settings(self, reader):
        self.stage = "answer"
        body = ber(reader, b"\x7f\x65")
        for tag in (b"\4", b"\4", b"\1", b"\x30", b"\x30", b"\x30"):
            ber(body, tag)
        content = ber(body, b"\4")
        body.end("the settings of the client")
        need(content.take(7) == b"\0\5\0\x14\x7c\0\1", "no T.124")
        need(per(content) == len(content.data) - content.place, "a wrong length of T.124")
        need(content.take(12) == b"\0\x08\0\x10\0\1\xc0\0Duca", "no settings of a client")
        found = blocks(content)
        core = found[0xC001]
        core.take(4)
        width, height = little(core.take(2)), little(core.take(2))
        need(width >= 640 and height >= 480, "a small screen")
        core.take(8)
        self.hidden["client_build"] = str(little(core.take(4)))
        self.hidden["client_name"] = padded(core.take(32))
        core.take(12 + 64)
        if core:
            core.take(8)
            depth, _, flags = (little(core.take(2)) for _ in range(3))
            self.seen.add(f"color-depth.{32 if flags & 2 else depth}")
            if padded(core.take(64)):
                self.seen.add("client.product-id")
            core.take(2)
            need(little(core.take(4)) == (self.chosen or 0), "another protection than the server's")
        else:
            self.seen.add("client.minimal")
        flags, session = little(found[0xC004].take(4)), found[0xC004].take(4)
        if flags & 2:
            self.seen.add("client.redirected-session")
        else:
            need(not any(session), "a session without its flag")
        self.methods = little(found[0xC002].take(4))
        if 0xC003 in found:
            channels = found[0xC003]
            self.channels = little(channels.take(4))
            for _ in range(self.channels):
                self.seen.add("channel." + channels.take(8).rstrip(b"\0").decode())
                channels.take(4)
            channels.end("the channels")
        if 0xC005 in found:
            monitors = found[0xC005]
            monitors.take(4)
            count = little(monitors.take(4))
            need(count > 1 and len(monitors.rest()) == 20 * count, "bad monitors")
            self.seen.add("client.monitors")

    def server_settings(self, reader):
        self.stage = "join"
        body = ber(reader, b"\x7f\x66")
        result = ber(body, b"\x0a").number(1)
        ber(body, b"\2"), ber(body, b"\x30")
        content = ber(body, b"\4")
        body.end("the settings of the server")
        need(content.take(8) == b"\0\5\0\x14\x7c\0\1\x2a" and content.take(5) == b"\x14\x76\x0a\1\1", "no T.124")
        conference = content.number(1)
        need(conference & 0x8F == 0 and content.take(7) == b"\1\xc0\0McDn", "no settings of a server")
        found = blocks(content)
        if result or conference:
            name = REFUSALS[result] if result else CONFERENCE[conference >> 4]
            need(not found and not self.inside, "settings in a refusal")
            self.failure = name
            return self.seen.add("result." + name)
        network = found[0x0C03]
        need((little(network.take(2)), little(network.take(2))) == (1003, self.channels), "other channels")
        for number in range(self.channels):
            need(little(network.take(2)) == 1004 + number, "a strange channel")
        security = found[0x0C02]
        method, level = little(security.take(4)), little(security.take(4))
        self.sealed = method != 0
        need(self.sealed != self.inside, "two encryptions, or none")
        if not self.sealed:
            return security.end("the security")
        need(method & self.methods, "a method that the client does not know")
        self.fields["security"] = "RDP"
        self.fields["encryption"] = f"{METHODS[method]} {LEVELS[level]}"
        self.seen.update((f"method.{METHODS[method]}", f"level.{LEVELS[level]}", "security.RDP"))
        random_size, size = little(security.take(4)), little(security.take(4))
        need(random_size == 32, "a bad random number")
        security.take(32)
        self.certificate(Reader(security.take(size)))
        security.end("the security")

    def certificate(self, reader):
        kind = little(reader.take(4))
        if kind >> 31:
            self.seen.add("certificate.temporary")
        if kind & 0x7FFFFFFF == 1:
            need(little(reader.take(4)) == little(reader.take(4)) == 1 and little(reader.take(2)) == 6, "a bad key")
            key = Reader(reader.take(little(reader.take(2))))
            need(key.take(4) == b"RSA1", "no RSA key")
            size, bits, most, exponent = (little(key.take(4)) for _ in range(4))
            modulus = key.take(size)
            need(little(modulus).bit_length() == bits and most == bits // 8 - 1 and exponent == 65537, "a bad key")
            need(little(reader.take(2)) == 8 and len(reader.take(little(reader.take(2)))) == size, "a bad signature")
            reader.end("the certificate")
            key.end("the key")
            return self.seen.add("certificate.proprietary")
        need(kind == 2, "an unknown certificate")
        chain = [reader.take(little(reader.take(4))) for _ in range(little(reader.take(4)))]
        need(reader.rest() == bytes(8 + 4 * len(chain)), "bad padding")
        authority, server = (x509.load_der_x509_certificate(der) for der in chain)
        need(server.issuer == authority.subject == authority.issuer, "certificates in another order")
        self.fields["subject"] = server.subject.rfc4514_string()
        self.fields["issuer"] = server.issuer.rfc4514_string()
        self.fields["certificate"] = hashlib.sha256(chain[1]).hexdigest()
        self.seen.add("certificate.x509")

    # The user

    def channel(self, side, reader):
        flags = little(reader.take(4))
        if side:
            need(self.stage == "login" and flags == 0x80 and len(reader.rest()) == 16, "no answer about the license")
            self.stage = "work"
        elif flags == 1:
            need(self.sealed and len(reader.take(little(reader.take(4)))) == 72, "a bad key exchange")
            reader.end("the key exchange")
            self.stage = "login"
        elif flags == 0x48:
            need(self.sealed and self.stage == "login" and len(reader.rest()) > 8, "a login without encryption")
        else:
            need(flags == 0x40 and not self.sealed and self.stage == "join", "a login at another time")
            self.stage = "login"
            reader.take(4)
            options = little(reader.take(4))
            need(options & 0x10, "a login without UTF-16")
            sizes = [little(reader.take(2)) for _ in range(5)]
            values = [wide(reader.take(size + 2)) for size in sizes]
            need(all(value[-1:] == "\0" and "\0" not in value[:-1] for value in values), "text without an end")
            domain, user, password, shell, _ = (value[:-1] for value in values)
            need(self.hidden.get("user") in (None, f"{domain}\\{user}"), "another user than that of CredSSP")
            self.hidden["user"] = f"{domain}\\{user}"
            if password:
                self.seen.add("login.password")
            if options & 8:
                self.seen.add("login.automatic")
            if shell:
                self.seen.add("login.shell")
            family = little(reader.take(2))
            address = wide(reader.take(little(reader.take(2))))
            need(family == (23 if ":" in address else 2), "another family of addresses")
            reader.take(little(reader.take(2)))
            need(len(reader.rest()) == 172 + 4 + 4 + 2, "a bad end of the login")

    def fast(self, side, data):
        need(self.stage == "work", "a screen before the login")
        need(bool(data[0] & 0x80) == self.sealed, "an encryption that was not agreed")
        if not side and not self.sealed:
            need(len(data) == 2 + 2 * (data[0] >> 2 & 15), "another number of events")
        self.seen.add("session.fast-path")

    # CredSSP

    def credentials(self, side, data):
        reader = Reader(data)
        body = ber(reader, b"\x30")
        reader.end("a message of CredSSP")
        parts = {}
        while body:
            tag = body.take(1)
            body.place -= 1
            parts[tag[0] - 0xA0] = ber(body, tag)
        need(ber(parts.pop(0), b"\2").rest() == b"\6", "another version")
        if 1 in parts:
            token = parts.pop(1)
            for tag in (b"\x30", b"\x30", b"\xa0", b"\4"):
                token = ber(token, tag)
            token = token.rest()
            # A message of SPNEGO has that of NTLM at its end.
            start = token.index(b"NTLMSSP\0")
            need(start == 0 or token[0] in (0x60, 0xA1), "an unknown login")
            self.tokens.append(token[start:])
        if self.step in ("offer", "challenge"):
            need(side == (self.step == "challenge") and not parts, "a login out of order")
            need(len(self.tokens) == (2 if side else 1), "a message without its token")
            self.step = "answer" if side else "challenge"
        elif self.step == "answer":
            need(side == 0 and set(parts) == {3, 5} and len(ber(parts[5], b"\4").rest()) == 32, "no proof")
            key = bytes.fromhex(next(line.split()[1] for line in self.log if line.startswith("NTLM_HASH ")))
            self.protection = FlowKerberos.NTLM(self.tokens[1], self.tokens[2], key)
            self.open(side, parts[3], 32)
            size, _, start = struct.unpack("<HHI", self.tokens[2][36:44])
            self.hidden["user"] = wide(self.tokens[2][start:][:size])
            size, _, start = struct.unpack("<HHI", self.tokens[2][28:36])
            self.hidden["user"] = f"{wide(self.tokens[2][start:][:size])}\\{self.hidden['user']}"
            self.seen.update(("auth.NTLM", "session.credssp"))
            self.step = "echo"
        elif self.step == "echo":
            need(side == 1 and len(parts) == 1, "no answer to the proof")
            if 4 in parts:
                need(ber(parts[4], b"\2").rest() == b"\xc0\0\0\x6d", "another error")
                self.hidden_failure = "STATUS_LOGON_FAILURE"
                self.seen.add("credssp.STATUS_LOGON_FAILURE")
                self.step = "refused"
            else:
                self.open(side, parts[3], 32)
                self.step = "password"
        else:
            need(self.step == "password" and side == 0 and set(parts) == {2}, "a message that nobody expects")
            secret = Reader(self.open(side, parts[2]))
            both = ber(secret, b"\x30")
            need(ber(ber(both, b"\xa0"), b"\2").rest() == b"\1", "no password")
            names = ber(ber(ber(both, b"\xa1"), b"\4"), b"\x30")
            values = [wide(ber(ber(names, bytes([0xA0 + number])), b"\4").rest()) for number in range(3)]
            need("\\".join(values[:2]) == self.hidden["user"] and values[2] == "secret", "another user")
            self.step = "authorization" if self.chosen == 8 else None

    def open(self, side, part, size=None):
        plain, sealed = self.protection.open(side, ber(part, b"\4").rest())
        need(sealed and size in (None, len(plain)), "a bad sealed message")
        return plain

    def authorize(self, code):
        self.step = None
        if code:
            need(code == 5, "another error")
            self.hidden_failure = "ACCESS_DENIED"
            self.seen.add("credssp.ACCESS_DENIED")
            self.step = "refused"


def check_datagrams(flow):
    """RDP over UDP. What follows the handshake is only counted."""
    seen = set()
    versions, modes, numbers = [None, None], set(), [None, None]
    first, count = None, 0
    for side, _, data in datagrams(flow):
        acknowledged, window, flags = struct.unpack("!IHH", data[:8].ljust(8, b"\0"))
        if count == 0 and flags & 1 and len(data) == 1232:
            number, up, down = struct.unpack("!IHH", data[8:16])
            need(window == 64 and up == down and (up == 1232 or side and up == 1132), "strange limits")
            if up < 1232:
                seen.add("handshake.smaller-datagrams")
            need(bool(flags & 4) == bool(side), "an answer from the client")
            rest = Reader(data[16:])
            if flags & 0x800:
                need(any(rest.take(16)) and not any(rest.take(16)), "a bad correlation")
                seen.add("request.correlation")
            version = 1
            if flags & 0x1000:
                need(rest.number(2) == 1, "no version")
                version = {1: 1, 2: 2, 0x101: 3}[rest.number(2)]
                if version == 3 and not side:
                    need(any(rest.take(32)), "no hash")
                    seen.add("handshake.cookie-hash")
            need(not any(rest.rest()), "bytes in the padding")
            if side:
                need(acknowledged == numbers[0] and versions[1] is None, "an answer to something else")
            else:
                need(acknowledged == 0xFFFFFFFF, "a bad request")
                if first is not None:
                    need(data == first and versions[1] is None, "another request")
                    seen.add("handshake.repeated")
                first = data
            versions[side], numbers[side] = version, number
            modes.add(flags & 0x200)
            continue
        need(None not in versions, "data before the handshake")
        count += 1
        if versions == [3, 3]:
            need(data[:2] == b"\x04\x01" and little(data[2:4]) == (numbers[side] + 1) & 0xFFFF, "a bad number")
        else:
            need(flags == 0x0C and acknowledged == numbers[1 - side], "a bad acknowledgement")
            need(struct.unpack("!II", data[12:20]) == ((numbers[side] + 1) & 0xFFFFFFFF,) * 2, "a bad number")
        numbers[side] = (numbers[side] + 1) & 0xFFFFFFFF
    need(len(modes) == 1, "two modes")
    seen.add("mode.lossy" if modes.pop() else "mode.reliable")
    seen.add(f"client-version.{versions[0]}")
    if versions[1] is None:
        return seen | {"handshake.unanswered"}, [item("rdpeudp", f"SYN v{versions[0]}", None, "unanswered")]
    seen.add(f"server-version.{versions[1]}")
    if versions[1] < versions[0]:
        seen.add("handshake.downgrade")
    if count:
        seen.add("data.version-2" if versions == [3, 3] else "data.version-1")
    return seen, [item("rdpeudp", f"SYN v{versions[0]}", f"SYN-ACK v{versions[1]}", "ok")]


def check_desktop(kind, flow, log):
    if kind == "rdpeudp":
        return check_datagrams(flow)
    # Packets of both sides can have the same time, so their number gives the order.
    return Desktop(log).run([(side, number, data) for number, (side, _, data) in enumerate(segments(flow))])
