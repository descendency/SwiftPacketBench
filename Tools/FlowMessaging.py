"""Read MQTT, RFB, IRC and XMPP connections, and report what their bytes prove.

CheckFlows.py uses this module. It shares no code with the generator. Python's expat reads XMPP,
`cryptography` checks the login of VNC, and FlowSecrets.py decrypts a session after STARTTLS.
"""

import base64
import hashlib
import re
import xml.parsers.expat

from cryptography.hazmat.primitives.ciphers import Cipher, modes
try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:
    from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES

import FlowSecrets
from FlowDevices import frames, item
from FlowLines import Talk, b64
from FlowSecrets import Reader, need


def slug(text):
    return text.lower().replace(" ", "-")


# MQTT

PACKETS = (None, "CONNECT", "CONNACK", "PUBLISH", "PUBACK", "PUBREC", "PUBREL", "PUBCOMP", "SUBSCRIBE", "SUBACK",
           "UNSUBSCRIBE", "UNSUBACK", "PINGREQ", "PINGRESP", "DISCONNECT", "AUTH")
OLD_ANSWERS = ("Connection Accepted", "Unacceptable protocol version", "Identifier rejected", "Server unavailable",
               "Bad user name or password", "Not authorized")
# The names of MQTT 5 by code, and the packets that can have each code (section 2.4).
REASONS = {
    0x04: ("Disconnect with Will Message", "DISCONNECT"), 0x10: ("No matching subscribers", "PUBACK PUBREC"),
    0x11: ("No subscription existed", "UNSUBACK"), 0x18: ("Continue authentication", "AUTH"),
    0x19: ("Re-authenticate", "AUTH"),
    0x80: ("Unspecified error", "CONNACK PUBACK PUBREC SUBACK UNSUBACK DISCONNECT"),
    0x81: ("Malformed Packet", "CONNACK DISCONNECT"), 0x82: ("Protocol Error", "CONNACK DISCONNECT"),
    0x83: ("Implementation specific error", "CONNACK PUBACK PUBREC SUBACK UNSUBACK DISCONNECT"),
    0x84: ("Unsupported Protocol Version", "CONNACK"), 0x85: ("Client Identifier not valid", "CONNACK"),
    0x86: ("Bad User Name or Password", "CONNACK"),
    0x87: ("Not authorized", "CONNACK PUBACK PUBREC SUBACK UNSUBACK DISCONNECT"),
    0x88: ("Server unavailable", "CONNACK"), 0x89: ("Server busy", "CONNACK DISCONNECT"), 0x8A: ("Banned", "CONNACK"),
    0x8B: ("Server shutting down", "DISCONNECT"), 0x8C: ("Bad authentication method", "CONNACK DISCONNECT"),
    0x8D: ("Keep Alive timeout", "DISCONNECT"), 0x8E: ("Session taken over", "DISCONNECT"),
    0x8F: ("Topic Filter invalid", "SUBACK UNSUBACK DISCONNECT"),
    0x90: ("Topic Name invalid", "CONNACK PUBACK PUBREC DISCONNECT"),
    0x91: ("Packet Identifier in use", "PUBACK PUBREC SUBACK UNSUBACK"),
    0x92: ("Packet Identifier not found", "PUBREL PUBCOMP"), 0x93: ("Receive Maximum exceeded", "DISCONNECT"),
    0x94: ("Topic Alias invalid", "DISCONNECT"), 0x95: ("Packet too large", "CONNACK DISCONNECT"),
    0x96: ("Message rate too high", "DISCONNECT"), 0x97: ("Quota exceeded", "CONNACK PUBACK PUBREC SUBACK DISCONNECT"),
    0x98: ("Administrative action", "DISCONNECT"), 0x99: ("Payload format invalid", "CONNACK PUBACK PUBREC DISCONNECT"),
    0x9A: ("Retain not supported", "CONNACK DISCONNECT"), 0x9B: ("QoS not supported", "CONNACK DISCONNECT"),
    0x9C: ("Use another server", "CONNACK DISCONNECT"), 0x9D: ("Server moved", "CONNACK DISCONNECT"),
    0x9E: ("Shared Subscriptions not supported", "SUBACK DISCONNECT"),
    0x9F: ("Connection rate exceeded", "CONNACK DISCONNECT"), 0xA0: ("Maximum connect time", "DISCONNECT"),
    0xA1: ("Subscription Identifiers not supported", "SUBACK DISCONNECT"),
    0xA2: ("Wildcard Subscriptions not supported", "SUBACK DISCONNECT"),
}
# The names of properties with the form of their value, and the packets that can have them (section 2.2.2.2).
PROPERTIES = {
    1: ("Payload Format Indicator", 1, "PUBLISH WILL"), 2: ("Message Expiry Interval", 4, "PUBLISH WILL"),
    3: ("Content Type", "text", "PUBLISH WILL"), 8: ("Response Topic", "text", "PUBLISH WILL"),
    9: ("Correlation Data", "data", "PUBLISH WILL"), 11: ("Subscription Identifier", "number", "PUBLISH SUBSCRIBE"),
    17: ("Session Expiry Interval", 4, "CONNECT CONNACK DISCONNECT"),
    18: ("Assigned Client Identifier", "text", "CONNACK"), 19: ("Server Keep Alive", 2, "CONNACK"),
    21: ("Authentication Method", "text", "CONNECT CONNACK AUTH"),
    22: ("Authentication Data", "data", "CONNECT CONNACK AUTH"), 23: ("Request Problem Information", 1, "CONNECT"),
    24: ("Will Delay Interval", 4, "WILL"), 25: ("Request Response Information", 1, "CONNECT"),
    26: ("Response Information", "text", "CONNACK"), 28: ("Server Reference", "text", "CONNACK DISCONNECT"),
    31: ("Reason String", "text", "CONNACK PUBACK PUBREC PUBREL PUBCOMP SUBACK UNSUBACK DISCONNECT AUTH"),
    33: ("Receive Maximum", 2, "CONNECT CONNACK"), 34: ("Topic Alias Maximum", 2, "CONNECT CONNACK"),
    35: ("Topic Alias", 2, "PUBLISH"), 36: ("Maximum QoS", 1, "CONNACK"), 37: ("Retain Available", 1, "CONNACK"),
    38: ("User Property", "pair", " ".join(filter(None, PACKETS)) + " WILL"),
    39: ("Maximum Packet Size", 4, "CONNECT CONNACK"), 40: ("Wildcard Subscription Available", 1, "CONNACK"),
    41: ("Subscription Identifier Available", 1, "CONNACK"), 42: ("Shared Subscription Available", 1, "CONNACK"),
}


def variable(data):
    """A number of up to four bytes with seven bits each, and its size. None if bytes are missing."""
    value = 0
    for place, byte in enumerate(data[:4]):
        value |= (byte & 127) << 7 * place
        if byte < 128:
            need(place == 0 or byte, "a number with needless bytes")
            return value, place + 1
    need(len(data) < 4, "a number without an end")
    return None


def packet_size(data):
    found = variable(data[1:5])
    return found and 1 + found[0] + found[1]


class MQTT:
    def __init__(self):
        self.seen, self.items = set(), []
        self.version = 4
        self.opening = None
        self.login = None
        self.pending, self.pings = {}, []
        self.aliases = [{}, {}]
        self.limits = {}

    def text(self, reader):
        return reader.vector(2).decode()

    def properties(self, reader, kind):
        if self.version < 5:
            return {}
        size, count = variable(reader.data[reader.place : reader.place + 4])
        reader.take(count)
        part, found = Reader(reader.take(size)), {}
        while part:
            number = part.number(1)
            name, form, places = PROPERTIES[number]
            need(kind in places.split(), f"{name} in a {kind}")
            need(name not in found or form == "pair", f"{name} twice")
            if form == "number":
                value, count = variable(part.data[part.place : part.place + 4])
                part.take(count)
            elif form == "pair":
                value = self.text(part), self.text(part)
            else:
                value = self.text(part) if form == "text" else part.vector(2) if form == "data" else part.number(form)
            found[name] = value
            self.seen.add(f"property.{slug(name)}")
        return found

    def reason(self, code, kind):
        if code < 3 and kind in ("SUBACK",):
            return f"QoS {code}"
        if code == 0:
            return "Success"
        if self.version < 5:
            need(kind == "SUBACK" and code == 0x80, "a code that MQTT 3 does not have")
            self.seen.add("reason.failure")
            return "Failure"
        name, places = REASONS[code]
        need(kind in places.split(), f"{name} in a {kind}")
        self.seen.add(f"reason.{slug(name)}")
        return name

    def note(self, request, response, outcome, **fields):
        self.items.append(item("mqtt", request, response, outcome, **fields))

    def read(self, side, data):
        kind, flags = PACKETS[data[0] >> 4], data[0] & 15
        reader = Reader(data[1 + variable(data[1:5])[1] :])
        need(kind == "PUBLISH" or flags == (2 if kind in ("PUBREL", "SUBSCRIBE", "UNSUBSCRIBE") else 0), "other flags")
        need(kind == "CONNECT" or self.opening is not None, "a packet before CONNECT")
        name = "acknowledge" if kind in ("PUBACK", "PUBREC", "PUBREL", "PUBCOMP") else kind.lower()
        getattr(self, f"read_{name}")(side, reader, flags, kind)
        reader.end(kind)

    def read_connect(self, side, reader, flags, kind):
        need(side == 0 and self.opening is None, "a second CONNECT")
        name, self.version, flags = self.text(reader), reader.number(1), reader.number(1)
        need({3: "MQIsdp", 4: "MQTT", 5: "MQTT"}[self.version] == name, "another protocol name")
        need(not flags & 1 and reader.number(2), "a bad CONNECT")
        found = self.properties(reader, kind)
        client = self.text(reader)
        version = {3: "3.1", 4: "3.1.1", 5: "5.0"}[self.version]
        self.seen |= {"packet.CONNECT", f"version.{version}"}
        if not client:
            need(flags & 2, "no name for a session that stays")
            self.seen.add("connect.no-id")
        if flags & 2:
            self.seen.add("connect.clean")
        if flags & 4:
            self.seen.add("will.message")
            self.properties(reader, "WILL")
            need(self.text(reader), "a will without a topic")
            reader.vector(2)
            if flags & 32:
                self.seen.add("will.retain")
        need(flags & 4 or not flags & 0x38, "settings of a will that is missing")
        user = self.text(reader) if flags & 0x80 else None
        if flags & 0x80:
            self.seen.add("login.user")
        if flags & 0x40:
            reader.vector(2)
            self.seen.add("login.password")
        if "Authentication Method" in found:
            self.seen.add("login.enhanced")
        self.opening = {
            "request": f"CONNECT {client}" if client else "CONNECT", "open": True, "clean": flags & 2,
            "fields": {"client_id": client, "user": user, "version": version}}

    def read_connack(self, side, reader, flags, kind):
        need(side == 1 and self.opening["open"], "an answer without a CONNECT")
        has_session, code = reader.number(1), reader.number(1)
        self.limits = self.properties(reader, kind)
        text = self.reason(code, kind) if self.version == 5 else OLD_ANSWERS[code]
        if code:
            self.seen.add(f"reason.{slug(text)}")
        if has_session:
            need(not self.opening["clean"] and not code, "a session that should be gone")
            self.seen.add("connect.resumed")
        self.opening["open"] = False
        self.note(self.opening["request"], text, "error" if code else "ok", **self.opening["fields"])

    def read_publish(self, side, reader, flags, kind):
        qos, topic = flags >> 1 & 3, self.text(reader)
        need(qos < 3 and not ("+" in topic or "#" in topic), "a bad PUBLISH")
        number = reader.number(2) if qos else None
        found = self.properties(reader, kind)
        payload = reader.rest()
        alias = found.get("Topic Alias")
        if not topic:
            topic = self.aliases[side][alias]
            self.seen.add("topic.alias")
        elif alias:
            self.aliases[side][alias] = topic
        if found.get("Content Type") == "application/json":
            need(payload[:1] == b"{" and payload[-1:] == b"}", "no JSON")
        self.seen |= {"packet.PUBLISH", f"qos.{qos}"}
        for name, shown in (("retain", flags & 1), ("duplicate", flags & 8), ("empty", not payload),
                            ("large", len(payload) > 65536), ("from-server", side)):
            if shown:
                self.seen.add(f"message.{name}")
        if not qos:
            self.note(f"PUBLISH {topic}", None, "ok", topic=topic)
        else:
            need((side, number) not in self.pending, "a number that is in use")
            self.pending[side, number] = {"request": f"PUBLISH {topic}", "topic": topic, "step": ["", "PUBACK", "PUBREC"][qos]}

    def read_acknowledge(self, side, reader, flags, kind):
        number = reader.number(2)
        code = reader.number(1) if reader else 0
        if reader:
            self.properties(reader, kind)
        need(self.version == 5 or not code, "a code that MQTT 3 does not have")
        key = (side if kind == "PUBREL" else 1 - side, number)
        open_ = self.pending.get(key)
        need(open_ and open_["step"] == kind, f"{kind} out of order")
        text = self.reason(code, kind)
        following = {"PUBREC": "PUBREL", "PUBREL": "PUBCOMP"}.get(kind)
        if following and code < 128:
            open_["step"] = following
            return
        del self.pending[key]
        self.note(open_["request"], text, "error" if code >= 128 else "ok", topic=open_["topic"])

    def read_subscribe(self, side, reader, flags, kind):
        need(side == 0, f"{kind} from the server")
        number = reader.number(2)
        self.properties(reader, kind)
        filters, limits = [], []
        while reader:
            filters.append(self.text(reader))
            if kind == "SUBSCRIBE":
                options = reader.number(1)
                limits.append(options & 3)
                need(options & 3 < 3 and (options < 3 or self.version == 5 and options < 0x30), "bad options")
        need(filters, "no topic")
        self.seen.add(f"packet.{kind}")
        if kind == "SUBSCRIBE":
            for name, shown in (("several", len(filters) > 1), ("wildcard", any(re.search(r"[+#]", x) for x in filters)),
                                ("shared", any(re.match(r"\$share/[^/+#]+/.", x) for x in filters))):
                if shown:
                    self.seen.add(f"topic.{name}")
        need((0, "s", number) not in self.pending, "a number that is in use")
        self.pending[0, "s", number] = {"request": f"{kind} {', '.join(filters)}", "topic": ",".join(filters),
                                        "kind": kind, "count": len(filters), "limits": limits}

    read_unsubscribe = read_subscribe

    def read_suback(self, side, reader, flags, kind):
        open_ = self.pending.pop((0, "s", reader.number(2)), None)
        need(side == 1 and open_ and open_["kind"] == {"SUBACK": "SUBSCRIBE", "UNSUBACK": "UNSUBSCRIBE"}[kind],
             f"{kind} without a request")
        self.properties(reader, kind)
        codes = list(reader.rest())
        need(len(codes) == (0 if kind == "UNSUBACK" and self.version < 5 else open_["count"]), "another number of codes")
        need(all(code >= 128 or code <= limit for code, limit in zip(codes, open_["limits"])), "more than was asked for")
        text = ", ".join(self.reason(code, kind) for code in codes) or "Success"
        self.note(open_["request"], text, "error" if any(code >= 128 for code in codes) else "ok", topic=open_["topic"])

    read_unsuback = read_suback

    def read_pingreq(self, side, reader, flags, kind):
        self.seen.add("packet.PINGREQ")
        self.pings.append("PINGREQ")

    def read_pingresp(self, side, reader, flags, kind):
        self.note(self.pings.pop(0), "PINGRESP", "ok")

    def read_disconnect(self, side, reader, flags, kind):
        need(side == 0 or self.version == 5, "a server that says why")
        code = reader.number(1) if reader else 0
        if reader:
            self.properties(reader, kind)
        self.seen.add("packet.DISCONNECT")
        name = self.reason(code, kind)
        if code == 0x94:
            need(self.aliases[0] and "Topic Alias Maximum" not in self.limits, "an alias that was allowed")
        # A monitor leaves out that a client just ends its connection.
        if code or side:
            self.note(f"DISCONNECT {name}" if code else "DISCONNECT", None, "error" if code >= 128 else "ok")

    def read_auth(self, side, reader, flags, kind):
        code = reader.number(1)
        found = self.properties(reader, kind)
        need("Authentication Method" in found, "a login without a method")
        name = REASONS[code][0] if code else "Success"
        if self.opening["open"]:
            need(code == 0x18, "another step of a login")
            return
        if code == 0x19:
            need(side == 0 and self.login is None, "another step of a login")
            self.login = "AUTH"
            self.seen.add("login.again")
        elif code == 0:
            need(side == 1 and self.login, "another step of a login")
            self.note(self.login, name, "ok")
            self.login = None

    def finish(self):
        left = [(value["request"], {"topic": value["topic"]}) for value in self.pending.values()]
        left += [(text, {}) for text in self.pings]
        if self.opening and self.opening["open"]:
            left.append((self.opening["request"], self.opening["fields"]))
        for request, fields in left:
            self.seen.add("session.unanswered")
            self.note(request, None, "unanswered", **fields)


def read_mqtt(flow, log):
    talk = MQTT()
    ends = {}
    for side, data, first, last in frames(flow, packet_size):
        if first != last:
            talk.seen.add("session.split")
        if ends.get(side) == last:
            talk.seen.add("session.combined")
        ends[side] = last
        talk.read(side, data)
    talk.finish()
    return talk.seen, talk.items


# RFB

SECURITY = {0: ("Invalid", "invalid"), 1: ("None", "none"), 2: ("VNC Authentication", "vnc"), 16: ("Tight", "tight"),
            19: ("VeNCrypt", "vencrypt"), 30: ("Apple Remote Desktop", "apple")}
PASSWORDS = ("secret", "old", "guess")


def read_rfb(flow, log):
    sides = [b"".join(packet.payload for packet in flow.packets if int(packet.server) == side) for side in (0, 1)]
    client, server = Reader(sides[0]), Reader(sides[1])
    seen, fields = set(), {}

    def done(response, outcome):
        return seen, [item("rfb", title, response, outcome, **fields)]

    def text():
        return server.vector(4).decode()

    numbers = []
    for name, reader in (("server_version", server), ("client_version", client)):
        found = re.fullmatch(rb"RFB (\d{3}\.(\d{3}))\n", reader.take(12))
        need(found, "a bad version")
        fields[name] = found[1].decode()
        numbers.append(int(found[2]))
        seen.add(f"version.3.{int(found[2])}")
    need(numbers[1] <= numbers[0] and numbers[1] in (3, 7, 8, 889), "a version that the server does not have")
    version = numbers[1]
    title = f"RFB 3.{version}"
    if version == 3:
        kind = server.number(4)
    else:
        offer = server.vector(1)
        if len(offer) > 1:
            seen.add("offer.several")
        kind = client.number(1) if offer else 0
        need(not offer or kind in offer, "a type that the server did not offer")
    name, mark = SECURITY[kind]
    title += f" {name}"
    fields["security"] = name
    seen.add(f"security.{mark}")
    if kind == 0:
        seen |= {"result.refused", "result.reason"}
        reason = text()
        server.end("a refusal")
        return done(f"refused: {reason}", "error")
    if kind == 19:
        need(server.take(2) == client.take(2) == b"\0\2" and server.take(1) == b"\0", "a bad VeNCrypt")
        count = server.number(1)
        types = [server.number(4) for _ in range(count)]
        need(client.number(4) in types and server.number(1) == 0, "a bad choice")
        server.end("VeNCrypt")
        return done("hidden", "ok")
    if kind == 2:
        challenge = server.take(16)
        if not client:
            seen.add("session.dropped")
            return done(None, "unanswered")
        answer = client.take(16)
        keys = [bytes(int(f"{byte:08b}"[::-1], 2) for byte in word.encode().ljust(8, b"\0")[:8]) for word in PASSWORDS]
        good = [word for word, key in zip(PASSWORDS, keys)
                if Cipher(TripleDES(key * 3), modes.ECB()).encryptor().update(challenge) == answer]
        need(good, "a login with no known password")
    if kind == 30:
        need(server.number(2) == 2, "another generator")
        size = server.number(2)
        prime = server.take(size)
        need(prime[0] & 128 and prime[-1] & 1, "no prime")
        server.take(size)
        client.take(128 + size)
    if kind == 16:
        need(server.take(8) == bytes(8), "tunnels or logins")
    if kind != 1 or version >= 8:
        result = server.number(4)
        if result:
            response = {1: "authentication failed", 2: "too many attempts"}[result]
            seen.add("result.too-many" if result == 2 else "result.failed")
            need(kind != 2 or good == ["guess"], "a good password that failed")
            if version >= 8:
                seen.add("result.reason")
                response += f": {text()}"
            server.end("a failure")
            return done(response, "error")
        need(kind != 2 or good != ["guess"], "a wrong password that was accepted")
    shared = client.number(1)
    width, height = server.number(2), server.number(2)
    bits, depth, big, true = server.take(4)
    need(bits in (8, 16, 32) and bits >= depth and not big, "a bad format")
    limits = [server.number(2) for _ in range(3)]
    need(not true or sum(limit.bit_length() for limit in limits) == depth, "another depth")
    server.take(6)
    desktop = text()
    if kind == 16:
        need(server.take(8) == bytes(8), "further messages")
    else:
        seen |= {f"access.{'shared' if shared else 'exclusive'}", f"desktop.{'named' if desktop else 'unnamed'}",
                 f"depth.{depth}"}
        fields["desktop"] = desktop
    read_desktop(client, server, seen)
    size = f"{width}x{height}"
    return done("hidden" if kind == 16 else f"{size} {desktop}" if desktop else size, "ok")


def read_desktop(client, server, seen, pixel=4):
    """The messages of both sides once the desktop is open (RFC 6143 sections 7.5 and 7.6).

    Every pixel has four bytes, by the format of the server or that of the client."""
    while client:
        kind = client.number(1)
        if kind == 0:
            client.take(3)
            bits, depth, big, true = client.take(4)
            need((bits, depth, big, true) == (32, 24, 0, 1), "another format")
            client.take(12)
            seen.add("message.SetPixelFormat")
        elif kind == 2:
            client.take(1)
            need(client.take(4 * client.number(2)), "no encodings")
            seen.add("message.SetEncodings")
        elif kind == 3:
            need(client.number(1) < 2, "a bad request")
            client.take(8)
            seen.add("message.FramebufferUpdateRequest")
        elif kind == 4:
            need(client.number(1) < 2 and client.take(2) == b"\0\0" and client.number(4), "a bad key")
            seen.add("message.KeyEvent")
        elif kind == 5:
            client.take(5)
            seen.add("message.PointerEvent")
        elif kind == 6:
            client.take(3)
            client.vector(4)
            seen.add("message.ClientCutText")
        else:
            need(False, f"message {kind} of the client")
    while server:
        kind = server.number(1)
        if kind == 0:
            server.take(1)
            for _ in range(server.number(2)):
                x, y, width, height = (server.number(2) for _ in range(4))
                encoding = int.from_bytes(server.take(4), "big", signed=True)
                name = {0: "raw", 1: "copyrect", 2: "rre", -239: "cursor", -223: "desktop-size"}[encoding]
                if name == "raw":
                    server.take(width * height * pixel)
                elif name == "copyrect":
                    server.take(4)
                elif name == "rre":
                    count = server.number(4)
                    server.take(pixel + count * (pixel + 8))
                elif name == "cursor":
                    server.take(width * height * pixel + (width + 7) // 8 * height)
                seen.add(f"encoding.{name}")
            seen.add("message.FramebufferUpdate")
        elif kind == 1:
            server.take(3)
            server.take(6 * server.number(2))
            seen.add("message.SetColourMapEntries")
        elif kind == 2:
            seen.add("message.Bell")
        elif kind == 3:
            server.take(3)
            server.vector(4)
            seen.add("message.ServerCutText")
        else:
            need(False, f"message {kind} of the server")


# IRC

# The codes that end the answer of each command (RFC 2812 section 5).
ENDS = {
    "JOIN": "366", "TOPIC": "331 332", "NAMES": "366", "LIST": "323", "MODE": "221 324 368", "INVITE": "341", "WHO": "315",
    "WHOIS": "318", "WHOWAS": "369", "MOTD": "376 422", "LUSERS": "255", "VERSION": "351", "STATS": "219", "LINKS": "365",
    "TIME": "391", "ADMIN": "259", "INFO": "374", "AWAY": "305 306", "ISON": "303", "USERHOST": "302", "OPER": "381",
    "AUTHENTICATE": "903", "STARTTLS": "670",
}
ECHOES = ("PART", "TOPIC", "MODE", "KICK", "NICK")
OPENING = ("PASS", "NICK", "USER")


class IRC(Talk):
    """The commands wait in `waiting`, and each answer belongs to one of them."""

    kind = "irc"

    def __init__(self, *arguments):
        super().__init__(*arguments)
        self.offers = []
        self.user = self.nick = None
        self.named = False

    def parse(self, text):
        tags = source = None
        if text.startswith("@"):
            tags, _, text = text.partition(" ")
        if text.startswith(":"):
            source, _, text = text[1:].partition(" ")
        head, mark, last = text.partition(" :")
        words = head.split(" ")
        return tags, source, words[0], words[1:] + ([last] if mark else [])

    def step(self, side):
        text = self.line(side)
        if text is None:
            return False
        need(len(text.encode()) < 8703, "a line that is too long")
        tags, source, command, words = self.parse(text)
        if tags:
            need(re.fullmatch(r"@time=\S+;msgid=\w+", tags), "bad tags")
            self.seen.add("line.tags")
        if side == 0:
            need(source is None, "a client with a source")
            self.ask(command, words)
        else:
            self.answer(source, command, words)
        return True

    def ask(self, command, words):
        if command != "FROB":
            self.seen.add(f"command.{command}")
        if command == "PONG" or (command, words) == ("CAP", ["END"]):
            return
        if command == "AUTHENTICATE":
            mine = next((entry for entry in self.waiting if entry["command"] == command), None)
            if mine:
                if words == ["*"]:
                    self.seen.add("auth.cancelled")
                elif words != ["+"]:
                    b64(words[0])
                return
            self.seen.add(f"auth.{words[0]}")
        shown = [command, *words]
        fields = {"command": command}
        if command in ("PASS", "NICKSERV", "FROB"):
            shown[1:] = ["***"] * len(words)
        elif command == "OPER":
            shown[2] = "***"
        elif command == "MODE" and len(words) > 2:
            shown[3] = "***"
        elif command == "NICK":
            fields["nick"] = words[0]
        elif command == "USER":
            shown, fields["user"] = shown[:2], words[0]
        elif command == "JOIN":
            keys = len(words) > 1
            if keys:
                self.seen.add("channel.key")
            for channel in words[0].split(","):
                self.wait(command, [channel], f"JOIN {channel}" + (" ***" if keys else ""), dict(fields, target=channel))
            return
        if command in ("PRIVMSG", "NOTICE"):
            self.message(0, None, command, words)
        elif command in ("NICKSERV", "FROB"):
            self.report(" ".join(shown), None, "ok", fields)
        else:
            self.wait(command, words, " ".join(shown), fields)

    def wait(self, command, words, shown, fields):
        self.waiting.append({"command": command, "words": words, "shown": shown, "fields": fields})

    def shown(self, entry):
        return entry["shown"]

    def facts(self, entry):
        return entry["fields"]

    def close(self, entry, response, outcome="ok"):
        self.waiting.remove(entry)
        if response[:3].isdigit():
            self.seen.add(f"code.{response[:3]}")
        self.report(entry["shown"], response, outcome, entry["fields"])

    def first(self, *commands):
        return next((entry for entry in self.waiting if entry["command"] in commands), None)

    def message(self, side, source, command, words):
        target, text = words
        fields = {"command": command, "target": target}
        request = f"{command} {target}"
        if side:
            fields["nick"] = source.partition("!")[0]
            self.seen.add("message.incoming")
        elif not target.startswith("#"):
            self.seen.add("message.private")
        if text.startswith("\1"):
            need(text.endswith("\1") and len(text) > 2, "an open CTCP message")
            inner = text[1:-1]
            self.seen.add(f"ctcp.{inner.split()[0]}")
            found = re.fullmatch(r'DCC (SEND|CHAT|RESUME|ACCEPT) ("[^"]+"|\S+) (.*)', inner)
            if found:
                request += self.offer(side, found[1], found[2], found[3].split(), fields)
        self.report(request, None, "ok", fields)

    def offer(self, side, kind, name, rest, fields):
        if name.startswith('"'):
            name = name[1:-1]
            self.seen.add("file.quoted-name")
        fields["arg"] = name
        self.seen.add(f"dcc.{kind}")
        if kind in ("SEND", "CHAT"):
            host, port = rest[0], int(rest[1])
            if host.isdigit():
                host = ".".join(str(byte) for byte in int(host).to_bytes(4, "big"))
            fields["data_channel"] = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        if kind == "SEND":
            self.seen.add("file.incoming" if side else "file.outgoing")
            token = rest[3] if len(rest) > 3 else None
            if port == 0:
                need(token, "no port and no number")
                self.seen.add("file.reverse")
                self.reverse = name, rest[2], token
            else:
                if token:
                    need(side == 0 and self.reverse == (name, rest[2], token), "another file than was offered")
                self.offers.append({
                    "name": name, "host": host, "port": port, "size": int(rest[2]), "time": self.now, "side": side,
                    "reverse": bool(token), "start": 0})
        if kind in ("RESUME", "ACCEPT"):
            last = self.offers[-1]
            need((last["name"], last["port"]) == (name, int(rest[0])) and side == (kind == "ACCEPT"), "another file")
            last["start"] = int(rest[1])
        return f" DCC {kind} {name}"

    def answer(self, source, command, words):
        if command == "PING":
            return
        if command == "ERROR":
            text = f"ERROR {words[0]}"
            entry = self.first("QUIT")
            if entry:
                return self.close(entry, text)
            self.seen.add("session.ended-by-server")
            return self.close(self.waiting[0], text, "error")
        if command in ("PRIVMSG", "NOTICE"):
            return self.message(1, source, command, words)
        if command == "PONG":
            return self.close(self.first("PING"), "PONG")
        if command == "AUTHENTICATE":
            need(self.first("AUTHENTICATE"), "a challenge without a login")
            return None if words == ["+"] else b64(words[0])
        if command == "CAP":
            return self.capabilities(words)
        if not command.isdigit():
            need(source.partition("!")[0] == self.nick, "an answer for somebody else")
            entry = next(entry for entry in self.waiting if entry["command"] == command)
            need(entry["words"][0].lower() == words[0].lower(), "another target")
            if command == "NICK":
                self.nick = words[0]
            return None if command == "JOIN" else self.close(entry, command)
        return self.code(command, words)

    def capabilities(self, words):
        kind, names = words[1], words[2].split()
        entry = self.first("CAP")
        asked = {"LS": "LS", "ACK": "REQ", "NAK": "REQ"}[kind]
        need(entry["words"][0] == asked and (asked == "LS" or entry["words"][1] == words[2]), "another list")
        self.seen |= {f"capability.{name.partition('=')[0]}" for name in names}
        if kind == "NAK":
            self.seen.add("capability.refused")
        self.close(entry, f"CAP {kind}", "error" if kind == "NAK" else "ok")

    def code(self, code, words):
        number, text = int(code), f"{code} {words[-1]}"
        if code == "001":
            self.nick, self.named = words[0], True
            need(self.first("NICK") and self.first("USER"), "a welcome for nobody")
            for entry in [entry for entry in self.waiting if entry["command"] in OPENING]:
                self.close(entry, text)
            return
        if code == "900":
            self.first("AUTHENTICATE")["fields"]["user"] = words[2]
            return
        failed = 400 <= number < 600 and number != 422 or number in (691, 904, 906)
        if not failed:
            entry = next((entry for entry in self.waiting if code in ENDS.get(entry["command"], "").split()
                          and (entry["command"] not in ("JOIN", "TOPIC", "NAMES", "WHOIS") or entry["words"][0] in words)), None)
            if entry:
                self.close(entry, "JOIN" if entry["command"] == "JOIN" else text)
                if code == "670":
                    self.upgraded = True
            return
        if number in (431, 432, 433):
            entry = self.first("NICK")
        elif number == 464:
            entry = self.first("OPER") or self.first("PASS")
        elif number in (691, 904, 906):
            entry = self.first("STARTTLS", "AUTHENTICATE")
        elif number in (462, 465, 481, 491):
            entry = self.waiting[0]
        else:
            entry = next((entry for entry in self.waiting if set(entry["words"][:1] + [entry["command"]]) & set(words)), None)
        if entry:
            return self.close(entry, text, "error")
        # It is about a message, which has no other answer.
        self.seen.add(f"code.{code}")
        return self.report(f"{code} {words[1]} {words[-1]}", None, "error", {"target": words[1]})


def read_irc(flow, log):
    segments = [(int(packet.server), packet.time, packet.payload) for packet in flow.packets if packet.payload]
    talk = IRC(segments, log)
    seen, items = talk.run()
    if any(not data.endswith(b"\n") for side, _, data in segments if side == 0 and data[0] not in (20, 21, 22, 23)):
        seen.add("session.split")
    flow.offers = talk.offers
    return seen, items


def read_transfer(flow, log):
    """A file between two clients. The side that gets it counts its bytes."""
    sides = [b"".join(packet.payload for packet in flow.packets if int(packet.server) == side) for side in (0, 1)]
    record = flow.truth["transactions"][0]
    name = record["request"]
    first = next(int(packet.server) for packet in flow.packets if packet.payload)
    content, count = sides[first], sides[1 - first]
    need(len(count) == 4, "no count of the bytes")
    total = int.from_bytes(count, "big")
    need(len(content) <= total, "more than the whole file")
    flow.sender, flow.file = first, (name, total, len(content))
    whole = len(content) == total
    size = f"{len(content)}" if whole else f"{len(content)}/{total}"
    text = f"{hashlib.sha256(content).hexdigest() if whole else '-'} {size} {name}"
    return set(), [item("irc-dcc-data", name, f"{len(content)} bytes", "ok",
                        **{"arg": name, "received_file" if first else "sent_file": text})]


def check_offers(flows):
    """Every file that was offered must come over its own connection, and no other."""
    data = [flow for flow in flows if flow.truth.get("protocol") == "irc-dcc-data" and not flow.truth["edited"]]
    for flow in flows:
        for offer in getattr(flow, "offers", []):
            client, server = flow.truth["client"], flow.truth["server"]
            # The one who offers a file waits for the connection, unless the other had to.
            ends = (client, server) if offer["side"] else (server, client)
            need(offer["host"] == ends[1], "an address of another host")
            found = [other for other in data if (other.truth["client"], other.truth["server"]) == ends
                     and other.truth["serverPort"] == offer["port"]
                     and offer["time"] < other.truth["firstMicrosecond"] < offer["time"] + 10_000_000]
            need(len(found) == 1, f"{len(found)} connections for {offer}")
            data.remove(found[0])
            name, total, count = found[0].file
            need((name, total) == (offer["name"], offer["size"]) and count == total - offer["start"], "another file")
            # The sender is the one that waits, and with a reversed offer the one that connects.
            need(found[0].sender == (0 if offer["reverse"] else 1), "a file in the wrong direction")
    need(not data, "a file that nobody offered")


# XMPP

SPACES = {"tls": "urn:ietf:params:xml:ns:xmpp-tls", "sasl": "urn:ietf:params:xml:ns:xmpp-sasl",
          "streams": "http://etherx.jabber.org/streams", "stanzas": "urn:ietf:params:xml:ns:xmpp-stanzas",
          "errors": "urn:ietf:params:xml:ns:xmpp-streams", "dialback": "jabber:server:dialback"}


class Element:
    def __init__(self, name, attributes):
        self.space, _, self.name = name.rpartition(" ")
        self.attributes = attributes
        self.children, self.text = [], ""

    def find(self, name):
        return next((child for child in self.children if child.name == name), None)


class Stream:
    """One side as elements. expat reads it, and begins again with each stream."""

    def __init__(self, handle):
        self.handle = handle
        self.restart()

    def restart(self):
        self.parser = xml.parsers.expat.ParserCreate(namespace_separator=" ")
        self.parser.StartElementHandler = self.start
        self.parser.EndElementHandler = self.end
        self.parser.CharacterDataHandler = self.characters
        self.path = []
        self.spaces = False

    def start(self, name, attributes):
        element = Element(name, attributes)
        if len(self.path) == 0:
            need((element.space, element.name) == (SPACES["streams"], "stream"), "no stream")
            self.handle(element, True)
        elif len(self.path) > 1:
            self.path[-1].children.append(element)
        self.path.append(element)

    def end(self, name):
        element = self.path.pop()
        if len(self.path) == 1:
            self.handle(element, False)

    def characters(self, text):
        self.path[-1].text += text
        if len(self.path) == 1:
            need(not text.strip(), "text between stanzas")
            self.spaces = True


class XMPP(Talk):
    kind = "xmpp"

    def __init__(self, *arguments):
        super().__init__(*arguments)
        self.sides = [Stream(lambda element, opens, side=side: self.element(side, element, opens)) for side in (0, 1)]
        self.open = {}
        self.broken = False
        self.again = False

    def feed(self, side, data):
        stream = self.sides[side]
        found = re.search(rb"<stream:stream [^>]*xmlns='jabber:(client|server)'", data)
        if found and side == 0:
            self.seen.add(f"stream.{found[1].decode()}")
        if b"&lt;" in data or b"&amp;" in data:
            self.seen.add("xml.entities")
        try:
            stream.parser.Parse(data, False)
        except xml.parsers.expat.ExpatError as error:
            need(side == 0 and "mismatched tag" in str(error), f"bad XML: {error}")
            self.broken = True
        if stream.spaces:
            self.seen.add("xml.whitespace")
        if data.strip() and (len(stream.path) > 1 or not data.endswith(b">")):
            self.seen.add("xml.split")
        if self.upgraded and not self.inner or self.again:
            self.again = False
            for stream in self.sides:
                stream.restart()

    def finish(self):
        for request, fields in self.open.values():
            self.report(request, None, "unanswered", fields)
            self.seen.add("session.dropped")

    def report(self, request, response, outcome, fields=None):
        fields = {name: value for name, value in (fields or {}).items() if value}
        super().report(request, response, outcome, fields)

    def wait(self, key, request, fields=None):
        need(key not in self.open, f"{request} twice")
        self.open[key] = request, fields or {}

    def close(self, key, response, outcome="ok", **more):
        need(key in self.open, f"{response} without a request")
        request, fields = self.open.pop(key)
        self.report(request, response, outcome, {**fields, **more})

    def element(self, side, element, opens):
        name, attributes = element.name, element.attributes
        ends = {key: attributes.get(key) for key in ("from", "to")}
        first = element.children[0].name if element.children else None
        if opens:
            need(attributes["version"] == "1.0", "another version")
            if side == 0:
                self.wait("stream", f"STREAM {attributes['to']}", {"to": attributes["to"]})
                return
            need(attributes["id"], "a stream without a name")
            self.server = attributes["from"]
            self.open["stream"][1]["from"] = self.server
            return
        if name == "features":
            need(element.space == SPACES["streams"] and side == 1, "other features")
            self.seen |= {"stream.answered"} | {f"feature.{child.name}" for child in element.children}
            found = element.find("mechanisms")
            self.mechanisms = [child.text for child in found.children] if found else []
            self.close("stream", "stream")
        elif name == "starttls":
            need(element.space == SPACES["tls"], "another namespace")
            self.wait("starttls", "STARTTLS")
        elif name == "proceed":
            self.upgraded = True
            self.close("starttls", "proceed")
        elif name == "auth":
            need(attributes["mechanism"] in self.mechanisms, "a mechanism that was not offered")
            self.seen.add(f"auth.{attributes['mechanism']}")
            if element.text and element.text != "=":
                b64(element.text)
            self.wait("auth", f"AUTH {attributes['mechanism']}")
        elif name in ("challenge", "response"):
            need(element.space == SPACES["sasl"] and side == (name == "challenge"), "a login the wrong way round")
            b64(element.text)
            self.seen.add("auth.challenge")
        elif name == "success":
            self.close("auth", "success")
            self.again = True
        elif name == "failure":
            if element.space == SPACES["tls"]:
                self.seen.add("starttls.refused")
                self.close("starttls", "failure", "error")
            else:
                self.condition(first)
                self.close("auth", first, "error")
        elif name == "error" and element.space == SPACES["streams"]:
            need(element.children[0].space == SPACES["errors"], "another namespace")
            need(first != "not-well-formed" or self.broken, "an error about good XML")
            self.condition(first)
            if "stream" in self.open:
                self.close("stream", first, "error")
            else:
                self.report(f"STREAM-ERROR {first}", None, "error")
        elif element.space == SPACES["dialback"]:
            self.dialback(side, element, ends)
        else:
            need(element.space in ("jabber:client", "jabber:server"), "another namespace")
            self.stanza(side, element, ends, first)

    def condition(self, name):
        self.seen.add(f"condition.{name}")

    def stanza(self, side, element, ends, first):
        kind, failure = element.attributes.get("type"), element.find("error")
        condition = None
        if failure:
            need(failure.children[0].space == SPACES["stanzas"] and kind == "error", "a bad error")
            condition = failure.children[0].name
            self.condition(condition)
        if element.name == "iq":
            key = side, element.attributes["id"]
            if kind in ("get", "set"):
                need(len(element.children) == 1, "a request for more than one thing")
                self.seen.add(f"iq.{kind}")
                self.wait(key, f"IQ {kind} {first}", ends)
                return
            bound = element.find("bind")
            more = {"to": bound.find("jid").text} if bound else {}
            self.close((1 - side, key[1]), condition or "result", "error" if condition else "ok", **more)
        elif element.name == "message":
            need(ends["to"], "a message to nobody")
            self.seen.add(f"message.{kind}")
            self.seen |= {f"content.{child.name}" for child in element.children if child is not failure}
            self.report(f"MESSAGE {ends['to']}", None, "error" if condition else "ok", ends)
        else:
            need(element.name == "presence", f"a stanza {element.name}")
            self.seen.add(f"presence.{kind or 'available'}")
            self.report(f"PRESENCE {kind or 'available'}", None, "error" if condition else "ok", ends)

    def dialback(self, side, element, ends):
        kind = element.attributes.get("type")
        if kind is None:
            need(re.fullmatch(r"[0-9a-f]{64}", element.text), "no key")
            self.seen.add(f"dialback.{element.name}")
            self.wait((element.name, ends["from"], ends["to"]), f"DIALBACK {element.name} {ends['from']}", ends)
        else:
            self.seen.add(f"dialback.{kind}")
            self.close((element.name, ends["to"], ends["from"]), kind, "ok" if kind == "valid" else "error")


def read_xmpp(flow, log):
    segments = [(int(packet.server), packet.time, packet.payload) for packet in flow.packets if packet.payload]
    return XMPP(segments, log).run()


READERS = {"mqtt": read_mqtt, "rfb": read_rfb, "irc": read_irc, "irc-dcc-data": read_transfer, "xmpp": read_xmpp,
           "xmpp-server": read_xmpp}


def check_messaging(kind, flow, log):
    """Return the behaviours and transactions of one connection."""
    try:
        return READERS[kind](flow, log)
    except xml.parsers.expat.ExpatError as error:
        raise FlowSecrets.Bad(f"bad XML: {error}") from error
