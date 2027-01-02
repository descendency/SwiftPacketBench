"""Read SMB, LDAP, Kerberos and TACACS+ connections, and report what their bytes prove.

CheckFlows.py uses this module. It shares no code with the generator. The layouts come from
MS-SMB2, MS-NLMP and the RFCs. Scapy parses the same messages as a second opinion, and
`cryptography` checks the signatures and opens encrypted sessions.
"""

import base64
import hashlib
import hmac
import logging
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM
from cryptography.hazmat.primitives.cmac import CMAC

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
from scapy.contrib import tacacs  # noqa: E402
from scapy.layers.kerberos import Kerberos  # noqa: E402
from scapy.layers.ldap import LDAP  # noqa: E402
from scapy.layers.smb2 import SMB2_Error_Response, SMB2_Header  # noqa: E402
from scapy.layers.spnego import SPNEGO_negToken  # noqa: E402, F401 (reads the tokens in SMB and LDAP)
from scapy.config import conf  # noqa: E402

import FlowAccess  # noqa: E402
import FlowContents  # noqa: E402
import FlowKerberos  # noqa: E402
import FlowSecrets  # noqa: E402
from FlowSecrets import need  # noqa: E402


def secrets(log, name):
    """The values of one kind of key log line."""
    rows = [line.split() for line in log]
    return [row[1:] for row in rows if row[0] == name]


def item(kind, request, response, outcome, fields=None):
    result = {"kind": kind, "request": request, "outcome": outcome}
    if response is not None:
        result["response"] = response
    if fields:
        result["fields"] = fields
    return result


# DER


def split(data, one=False):
    """The values of a DER string as pairs of tag and content, with the shortest lengths."""
    result = []
    place = 0
    while place < len(data):
        need(place + 2 <= len(data), "a short DER value")
        tag, size = data[place], data[place + 1]
        place += 2
        if size & 0x80:
            count = size & 0x7F
            need(1 <= count <= 4 and data[place], "a bad DER length")
            size = int.from_bytes(data[place : place + count], "big")
            need(size > (0x7F if count == 1 else (1 << 8 * (count - 1)) - 1), "a long DER length")
            place += count
        need(place + size <= len(data), "a DER value beyond its end")
        result.append((tag, data[place : place + size]))
        place += size
    if one:
        need(len(result) == 1, "not one DER value")
        return result[0]
    return result


def inner(data, *tags):
    """Follow a path of single values."""
    for tag in tags:
        found, data = split(data, one=True)
        need(found == tag, f"tag {found:#x} in place of {tag:#x}")
    return data


def number(data, tag=2):
    return int.from_bytes(inner(data, tag), "big", signed=True)


def table(data):
    """The numbered fields of a sequence, in rising order."""
    pairs = split(data)
    tags = [tag & 0x1F for tag, _ in pairs]
    need(tags == sorted(set(tags)) and all(tag >> 5 == 5 for tag, _ in pairs), "unordered fields")
    return {tag & 0x1F: value for tag, value in pairs}


def frame_size(data):
    """The size of the first DER value, or None when bytes are missing."""
    if len(data) < 2:
        return None
    if data[1] < 0x80:
        return 2 + data[1]
    count = data[1] & 0x7F
    return 2 + count + int.from_bytes(data[2 : 2 + count], "big") if len(data) >= 2 + count else None


# Kerberos

MESSAGES = {10: "AS-REQ", 11: "AS-REP", 12: "TGS-REQ", 13: "TGS-REP", 30: "KRB-ERROR"}
OPTIONS = {
    1: "forwardable", 2: "forwarded", 3: "proxiable", 8: "renewable", 14: "cname-in-addl-tkt",
    15: "canonicalize", 28: "enc-tkt-in-skey", 30: "renew", 31: "validate",
}
PADATA = {
    1: "pa-tgs-req", 2: "enc-timestamp", 3: "pw-salt", 11: "etype-info", 16: "pk-as-req",
    17: "pk-as-rep", 19: "etype-info2", 128: "pac-request", 129: "for-user", 133: "fx-cookie",
    136: "fx-fast", 137: "fx-error", 165: "supported-enctypes", 167: "pac-options",
}
NAMES = {1: "principal", 2: "service-instance", 3: "service-host", 10: "enterprise"}


def principal(data, seen):
    fields = table(inner(data, 0x30))
    seen.add("name." + NAMES[number(fields[0])])
    return "/".join(value.decode() for _, value in split(inner(fields[1], 0x30)))


def encrypted(data):
    fields = table(inner(data, 0x30))
    need(len(inner(fields[2], 4)) > 16, "an empty encrypted part")
    return number(fields[0])


def read_ticket(data, seen):
    fields = table(inner(data, 0x61, 0x30))
    need(number(fields[0]) == 5, "a ticket of another version")
    return principal(fields[2], seen), encrypted(fields[3])


def read_request(data):
    """An AP-REQ. Returns the service of its ticket."""
    fields = table(inner(data, 0x6E, 0x30))
    need(number(fields[1]) == 14, "not an AP-REQ")
    encrypted(fields[4])
    return read_ticket(fields[3], set())[0]


def read_padata(data, seen):
    for tag, one in split(data):
        need(tag == 0x30, "a bad preauthentication item")
        fields = table(one)
        kind, value = number(fields[1]), inner(fields[2], 4)
        seen.add("padata." + PADATA[kind])
        if kind == 1:
            need(read_request(value).startswith("krbtgt/"), "a request without a ticket to grant")
        elif kind == 2 and value:
            encrypted(value)
        elif kind == 19:
            for _, entry in split(inner(value, 0x30)):
                need(inner(table(entry)[1], 0x1B).startswith(b"EXAMPLE.TEST"), "a bad salt")
        elif kind == 129:
            fields = table(inner(value, 0x30))
            need(principal(fields[0], set()) and inner(fields[3], 0x1B) == b"Kerberos", "a bad user")
        elif kind == 136:
            split(value, one=True)


def read_kerberos(data, seen):
    """One message as a dictionary."""
    tag, _ = split(data, one=True)
    fields = table(inner(data, tag, 0x30))
    kind = tag & 0x1F
    # Scapy wants a real signature in the smart card messages.
    second = None if b"\x80\x82\x07\x08" in data or b"\x80\x82\x04\xb0" in data else Kerberos(data).root
    need(not second or int(second.msgType.val) == kind, "Scapy reads another message")
    seen.add("message." + MESSAGES[kind])
    result = {"kind": kind, "bytes": data}
    if kind in (10, 12):
        need(number(fields[1]) == 5 and number(fields[2]) == kind, "a bad request")
        if 3 in fields:
            read_padata(inner(fields[3], 0x30), seen)
        body = table(inner(fields[4], 0x30))
        bits = int.from_bytes(inner(body[0], 3)[1:], "big")
        seen.update(f"option.{name}" for bit, name in OPTIONS.items() if bits >> (31 - bit) & 1)
        result["client"] = principal(body[1], seen) if 1 in body else None
        result["realm"] = inner(body[2], 0x1B).decode()
        result["service"] = principal(body[3], seen)
        result["nonce"] = number(body[7])
        result["types"] = [int.from_bytes(value, "big") for _, value in split(inner(body[8], 0x30))]
        need(not second or second.reqBody.nonce.val == result["nonce"], "Scapy reads another nonce")
        if 9 in body:
            address = table(inner(body[9], 0x30, 0x30))
            need(len(inner(address[1], 4)) == {2: 4, 24: 16}[number(address[0])], "a bad address")
            seen.add("address.client")
        need((11 in body) == bool(bits & (1 << 17 | 1 << 3)), "a missing second ticket")
        if 11 in body:
            read_ticket(inner(body[11], 0x30), seen)
    elif kind in (11, 13):
        need(number(fields[0]) == 5 and number(fields[1]) == kind, "a bad answer")
        if 2 in fields:
            read_padata(inner(fields[2], 0x30), seen)
        result["client"] = principal(fields[4], seen)
        result["service"], result["cipher"] = read_ticket(fields[5], seen)
        seen.update({f"etype.{result['cipher']}", f"etype.{encrypted(fields[6])}"})
    else:
        need(number(fields[0]) == 5 and number(fields[1]) == 30, "a bad error")
        result["code"] = number(fields[6])
        result["service"] = principal(fields[10], seen)
        result["text"] = inner(fields[11], 0x1B).decode() if 11 in fields else None
        seen.add(f"error.{result['code']}")
        if 12 in fields:
            read_padata(inner(fields[12], 4, 0x30), seen)
    return result


def check_kerberos(turns, stream):
    seen, items, waiting = set(), [], []
    buffers = [b"", b""]
    answered = 0
    for side, _, data in turns:
        messages = [data]
        if stream:
            buffers[side] += data
            messages = []
            while len(buffers[side]) >= 4:
                size = struct.unpack("!I", buffers[side][:4])[0]
                if len(buffers[side]) < 4 + size:
                    break
                messages.append(buffers[side][4 : 4 + size])
                buffers[side] = buffers[side][4 + size :]
        for data in messages:
            message = read_kerberos(data, seen)
            need((message["kind"] in (11, 13, 30)) == bool(side), "a message from the wrong side")
            if not side:
                if waiting and waiting[-1]["bytes"] == data:
                    seen.add("datagram.retransmitted")
                else:
                    waiting.append(message)
                continue
            asked = waiting.pop(0)
            answered += 1
            name = message.get("client") or asked["client"]
            who = "@".join(filter(None, (name, asked["realm"])))
            request = f"{MESSAGES[asked['kind']]} {who}"
            if message["kind"] == 30:
                need(message["service"] == asked["service"], "an error for another service")
                code, text = message["code"], message["text"]
                items.append(item("krb5", request, f"KRB-ERROR({code}{': ' + text if text else ''})", "error",
                                  {"service": message["service"], "error_code": str(code)}))
            else:
                need(message["kind"] == asked["kind"] + 1, "an answer of another type")
                need(message["cipher"] in asked["types"] + [18], "a cipher without an offer")
                if message["service"].startswith("krbtgt/") and not asked["service"].startswith("krbtgt/"):
                    seen.add("ticket.referral")
                items.append(item("krb5", request, MESSAGES[message["kind"]], "ok",
                                  {"service": message["service"], "cipher": str(message["cipher"])}))
    need(buffers == [b"", b""], "an incomplete message")
    if answered > 1 and stream:
        seen.add("stream.reuse")
    for asked in waiting:
        seen.add("stream.dropped" if stream else "datagram.unanswered")
        who = "@".join(filter(None, (asked["client"], asked["realm"])))
        items.append(item("krb5", f"{MESSAGES[asked['kind']]} {who}", None, "unanswered",
                          {"service": asked["service"]}))
    return seen, items


# LDAP

CONTROLS = {
    "1.2.840.113556.1.4.319": "paged-results", "1.2.840.113556.1.4.473": "server-sort",
    "2.16.840.1.113730.3.4.2": "manage-dsa-it", "1.3.6.1.1.13.1": "pre-read",
    "1.3.6.1.1.13.2": "post-read", "1.3.6.1.1.12": "assertion",
    "2.16.840.1.113730.3.4.18": "proxied-authorization", "1.3.6.1.4.1.4203.1.9.1.1": "sync-request",
    "1.3.6.1.4.1.4203.1.9.1.2": "sync-state", "1.3.6.1.4.1.42.2.27.8.5.1": "password-policy",
    "1.2.840.113556.1.4.801": "sd-flags", "1.2.840.113556.1.4.417": "show-deleted",
    "1.2.840.113556.1.4.805": "tree-delete", "1.2.840.113556.1.4.528": "notification",
    "1.2.840.113556.1.4.841": "dirsync", "1.2.840.113556.1.4.1413": "permissive-modify",
    "1.2.840.113556.1.4.529": "extended-dn",
}
OPERATIONS = {
    0x60: ("BIND", "bind", 0x61), 0x63: ("SEARCH", "search", 0x65), 0x66: ("MODIFY", "modify", 0x67),
    0x68: ("ADD", "add", 0x69), 0x4A: ("DELETE", "delete", 0x6B), 0x6C: ("MODIFY_DN", "modify-dn", 0x6D),
    0x6E: ("COMPARE", "compare", 0x6F), 0x77: ("EXTENDED", "extended", 0x78),
}
EXTENDED = {
    "1.3.6.1.4.1.1466.20037": "session.starttls", "1.3.6.1.4.1.4203.1.11.3": "extended.who-am-i",
    "1.3.6.1.4.1.4203.1.11.1": "extended.password-modify",
}
FILTERS = {
    0xA0: "and", 0xA1: "or", 0xA2: "not", 0xA3: "equality", 0xA4: "substrings", 0xA5: "greater",
    0xA6: "less", 0x87: "present", 0xA8: "approximate", 0xA9: "extensible",
}


def read_filter(tag, data, seen):
    seen.add("filter." + FILTERS[tag])
    if tag in (0xA0, 0xA1, 0xA2):
        parts = split(data)
        need(parts and (tag != 0xA2 or len(parts) == 1), "a filter without parts")
        for part in parts:
            read_filter(*part, seen)
    elif tag == 0x87:
        need(data.isalnum(), "a bad attribute")
    elif tag == 0xA4:
        (_, name), (kind, pieces) = split(data)
        need(name and kind == 0x30 and [tag for tag, _ in split(pieces)] == [0x80, 0x82], "bad pieces")
    elif tag == 0xA9:
        need([tag for tag, _ in split(data)] == [0x81, 0x82, 0x83], "a bad rule")
    else:
        need([tag for tag, _ in split(data)] == [4, 4], "a bad comparison")


class Directory:
    def __init__(self, log):
        self.log = log
        self.seen, self.items = set(), []
        self.waiting = {}
        self.user = None
        # What a login agreed on for later messages, and the login so far.
        self.protection = self.login = None
        self.layer = None
        self.inside = self.upgraded = False
        self.last = 0
        self.scram = []

    def run(self, turns):
        self.feed(turns)
        for asked in self.waiting.values():
            if not asked.get("abandoned"):
                self.seen.add("session.dropped")
            self.report(asked, None, "unanswered", {"operation": asked["name"]})
        return self.seen, self.items

    def feed(self, turns):
        buffers = [b"", b""]
        for index, (side, _, data) in enumerate(turns):
            buffers[side] += data
            while True:
                data = buffers[side]
                if self.protection:
                    size = 4 + struct.unpack("!I", data[:4])[0] if len(data) >= 4 else None
                else:
                    size = frame_size(data)
                if size is None or len(data) < size:
                    break
                buffers[side] = data[size:]
                if self.protection:
                    plain, sealed = self.protection.open(side, data[4:size])
                    need(frame_size(plain) == len(plain), "a bad protected message")
                    self.seen.add("session.sealed" if sealed else "session.signed")
                    self.seen.add("cipher." + self.protection.name)
                    self.inside = sealed
                    self.message(side, plain)
                else:
                    self.message(side, data[:size])
            if self.upgraded:
                need(buffers == [b"", b""], "bytes before the TLS handshake")
                self.upgraded = False
                seen, found, turns = FlowSecrets.open_tls(turns[index + 1 :], self.log)
                self.items.append(found)
                self.inside = True
                self.feed(turns)
                return
        need(buffers == [b"", b""], "an incomplete message")

    def report(self, asked, response, outcome, fields):
        name = asked["name"] if asked["detail"] is None else f"{asked['name']} {asked['detail']}"
        self.items.append(dict(item("ldap", name, response, outcome, fields), inside=self.inside))

    def message(self, side, data):
        parts = split(inner(data, 0x30))
        identity = int.from_bytes(parts[0][1], "big")
        tag, body = parts[1]
        need(parts[0][0] == 2 and len(parts) <= 3, "a bad envelope")
        if self.scapy_reads(tag, parts):
            second = LDAP(data)
            need(int(second.messageID.val) == identity and second.protocolOp is not None,
                 "Scapy reads another message")
        if len(parts) == 3:
            need(parts[2][0] == 0xA0, "bad controls")
            for kind, control in split(parts[2][1]):
                values = split(control)
                need(kind == 0x30 and values[0][0] == 4 and [t for t, _ in values[1:]] in ([], [4]), "bad controls")
                name = CONTROLS[values[0][1].decode()]
                self.seen.add("control." + name)
                if name == "paged-results":
                    need([t for t, _ in split(inner(values[1][1], 0x30))] == [2, 4], "a bad page")
        (self.answer if side else self.request)(identity, tag, body)

    @staticmethod
    def scapy_reads(tag, parts):
        """Whether Scapy 2.8 has a layer for the message. It has none for the rest, or a wrong one."""
        if len(parts) == 3 and any(len(split(value)) < 2 for _, value in split(parts[2][1])):
            return False
        if tag == 0x60 and (b"\6GSSAPI\x04" in parts[1][1] and b"\5\4" in parts[1][1][12:24] or b"NTLMSSP\0\3" in parts[1][1]):
            return False
        if tag == 0x63:
            return b"\x82\x08memberOf\x83" not in parts[1][1]
        return tag in (0x60, 0x61, 0x42, 0x65, 0x66, 0x67, 0x68, 0x69, 0x4A, 0x6B, 0x6D, 0x78)

    def request(self, identity, tag, body):
        need(identity > self.last, "a message number again")
        self.last = identity
        if tag == 0x42:
            need(not body, "a bad goodbye")
            self.seen.add("operation.unbind")
            return
        if tag == 0x50:
            self.seen.add("operation.abandon")
            self.waiting[int.from_bytes(body, "big")]["abandoned"] = True
            return
        name, behaviour, _ = OPERATIONS[tag]
        self.seen.add("operation." + behaviour)
        parts = [] if tag == 0x4A else split(body)
        asked = {"name": name, "detail": None, "tag": tag, "entries": 0}
        if tag == 0x60:
            need(parts[0] == (2, b"\3"), "not version 3")
            asked["user"] = parts[1][1].decode()
            if parts[2][0] == 0x80:
                asked["detail"] = asked["user"] or "anonymous"
                asked["behaviour"] = "bind." + ("anonymous" if not asked["user"] else
                                                "simple" if parts[2][1] else "unauthenticated")
            else:
                (_, mechanism), (_, token) = split(parts[2][1])
                asked["detail"] = "SASL"
                asked["behaviour"] = "bind." + mechanism.decode()
                self.token(mechanism, token)
        elif tag == 0x63:
            asked["detail"] = parts[0][1].decode()
            need([t for t, _ in parts[:6]] == [4, 10, 10, 2, 2, 1] and parts[7][0] == 0x30, "a bad search")
            self.seen.add("scope." + ("base", "one", "subtree")[parts[1][1][0]])
            for place, behaviour in ((3, "size-limit"), (4, "time-limit"), (5, "types-only"), (7, "attributes")):
                if any(parts[place][1]):
                    self.seen.add("search." + behaviour)
            asked["types only"] = any(parts[5][1])
            asked["limit"] = parts[3][1][0]
            read_filter(*parts[6], self.seen)
        elif tag == 0x77:
            asked["detail"] = parts[0][1].decode()
            if asked["detail"] in EXTENDED:
                self.seen.add(EXTENDED[asked["detail"]])
            if EXTENDED.get(asked["detail"]) == "session.starttls":
                asked["name"] = "STARTTLS"
        else:
            asked["detail"] = (body if tag == 0x4A else parts[0][1]).decode()
            if tag == 0x66:
                for _, change in split(parts[1][1]):
                    (kind, action), (_, values) = split(change)
                    need(kind == 10 and [t for t, _ in split(values)] == [4, 0x31], "a bad change")
                    self.seen.add("modify." + ("add", "delete", "replace", "increment")[action[0]])
        if self.waiting:
            self.seen.add("session.interleaved")
        self.waiting[identity] = asked

    def token(self, mechanism, token):
        if mechanism == b"SCRAM-SHA-1":
            self.scram.append(token)
        if mechanism == b"GSS-SPNEGO":
            if token[:1] == b"\xa1":
                value = inner(table(inner(inner(token, 0xA1), 0x30))[2], 4)
                self.items.append(dict(FlowAccess.ntlm_login(self.login, value, True), inside=self.inside))
                self.login = FlowKerberos.NTLM(self.login, value, bytes.fromhex(secrets(self.log, "NTLM_HASH")[0][0]))
                return
            kind, ticket = read_offer(token)
            if kind == "ntlm":
                need(ticket[:12] == b"NTLMSSP\0\1\0\0\0", "no NTLM login")
                return
            self.kerberos(ticket)
        elif mechanism == b"GSSAPI" and token[:1] == b"\x60":
            self.kerberos(open_token(token))
        elif mechanism == b"GSSAPI" and token:
            choice, sealed = self.login.open(0, token)
            need(not sealed and choice in (b"\1\0\0\0", b"\2\0\xff\xff", b"\4\0\xff\xff"), "a bad choice of layers")
            self.layer = choice[0]
            need(self.layer & self.offer, "a layer that was not offered")
        elif mechanism == b"PLAIN":
            need(token.count(b"\0") == 2, "a bad plain login")

    def kerberos(self, ticket):
        need(read_request(ticket).startswith("ldap/"), "no ticket")
        keys = {int(kind): bytes.fromhex(key) for kind, key in secrets(self.log, "KERBEROS_KEY")}
        self.login = FlowKerberos.Kerberos(ticket, keys, split, table)

    def reply(self, mechanism, token, code):
        """What the server adds to a login."""
        if mechanism == "GSSAPI":
            if token[:1] == b"\x60":
                self.login.reply(token)
            elif token:
                offer, sealed = self.login.open(1, token)
                need(not sealed and len(offer) == 4, "a bad offer of layers")
                self.offer = offer[0]
            if code == 0 and self.layer > 1:
                self.protection = self.login
        elif mechanism == "GSS-SPNEGO":
            fields = table(inner(inner(token, 0xA1), 0x30))
            if code == 14:
                need(fields[0] == b"\x0a\1\1", "no more steps")
                self.login = inner(fields[2], 4)
                return
            need(fields[0] == b"\x0a\1\0", "an unfinished login")
            if isinstance(self.login, FlowKerberos.Kerberos):
                self.login.reply(inner(fields[2], 4))
            else:
                self.seen.add("bind.ntlm")
            self.protection = self.login

    def answer(self, identity, tag, body):
        if identity == 0:
            parts = split(body)
            need(tag == 0x78 and parts[3] == (0x8A, b"1.3.6.1.4.1.1466.20036"), "an unknown notice")
            self.seen.update({"session.disconnection-notice", f"code.{parts[0][1][0]}"})
            return
        asked = self.waiting[identity]
        if tag == 0x64:
            (_, name), (_, attributes) = split(body)
            need(name.startswith(b"CN=User "), "a bad entry")
            for _, one in split(attributes):
                need(bool(split(one)[1][1]) != asked["types only"], "values that were not asked for")
            asked["entries"] += 1
            return
        if tag == 0x73:
            need(all(value.startswith(b"ldap://") for _, value in split(body)), "a bad reference")
            self.seen.add("result.reference")
            return
        if tag == 0x79:
            need(split(body)[0][0] == 0x80, "a bad intermediate message")
            self.seen.add("operation.intermediate")
            return
        need(tag == OPERATIONS[asked["tag"]][2], "an answer of another type")
        del self.waiting[identity]
        parts = split(body)
        need([t for t, _ in parts[:3]] == [10, 4, 4], "a bad result")
        code, text = parts[0][1][0], parts[2][1].decode()
        self.seen.add(f"code.{code}")
        fine = {5: "compareFalse", 6: "compareTrue", 14: "saslBindInProgress"}
        fields = {"operation": asked["name"], "result": str(code)}
        user = self.user
        if asked["name"] == "BIND":
            user = asked["user"]
            if code == 0:
                self.user = user
            if code in (0, 14) or asked["detail"] != "SASL":
                self.seen.add(asked["behaviour"])
            if asked["behaviour"] == "bind.SCRAM-SHA-1" and code in (0, 14):
                self.scram.append(parts[3][1])
                if code == 0:
                    check_scram(*self.scram)
            if code in (0, 14) and asked["detail"] == "SASL":
                self.reply(asked["behaviour"][5:], parts[3][1] if len(parts) > 3 else b"", code)
        if user:
            fields["user"] = user
        if code == 0:
            response = f"success ({asked['entries']} entries)" if asked["name"] == "SEARCH" else "success"
        else:
            response = fine.get(code) or (f"error({code}: {text})" if text else f"error({code})")
        if code == 4:
            need(asked["entries"] == asked["limit"], "a limit that was not reached")
        self.report(asked, response, "ok" if code == 0 or code in fine else "error", fields)
        if asked["name"] == "STARTTLS" and code == 0:
            self.upgraded = True


def check_scram(first, challenge, last, answer):
    """The proofs of RFC 5802 for the password `secret`."""
    bare, proof = last.split(b",p=")
    values = dict(part.split(b"=", 1) for part in challenge.split(b","))
    salted = hashlib.pbkdf2_hmac("sha1", b"secret", base64.b64decode(values[b"s"]), int(values[b"i"]))
    message = b",".join((first[3:], challenge, bare))
    key = hmac.digest(salted, b"Client Key", "sha1")
    mask = hmac.digest(hashlib.sha1(key).digest(), message, "sha1")
    need(base64.b64decode(proof) == bytes(a ^ b for a, b in zip(key, mask)), "a wrong SCRAM proof")
    right = hmac.digest(hmac.digest(salted, b"Server Key", "sha1"), message, "sha1")
    need(base64.b64decode(answer[2:]) == right, "a wrong SCRAM answer")


# Negotiation tokens (RFC 4178)

KERBEROS = bytes.fromhex("2a864886f712010202")
NTLM = bytes.fromhex("2b06010401823702020a")


def open_token(token):
    kind, body = split(token, one=True)
    need(kind == 0x60 and body.startswith(b"\6\x09" + KERBEROS + b"\1\0"), "not a Kerberos token")
    return body[13:]


def read_offer(token):
    body = inner(token, 0x60)
    parts = split(body)
    need(parts[0] == (6, bytes.fromhex("2b0601050502")), "not a negotiation")
    fields = table(inner(parts[1][1], 0x30))
    mechanism = inner(fields[0], 0x30, 6)
    value = inner(fields[2], 4) if 2 in fields else None
    if mechanism == KERBEROS:
        return "kerberos", open_token(value)
    need(mechanism == NTLM, "an unknown mechanism")
    return "ntlm", value


# SMB

COMMANDS = (
    "NEGOTIATE SESSION_SETUP LOGOFF TREE_CONNECT TREE_DISCONNECT CREATE CLOSE FLUSH READ WRITE LOCK "
    "IOCTL CANCEL ECHO QUERY_DIRECTORY CHANGE_NOTIFY QUERY_INFO SET_INFO OPLOCK_BREAK").split()
SIZES = {  # The size field of each request and reply
    0: (36, 65), 1: (25, 9), 2: (4, 4), 3: (9, 16), 4: (4, 4), 5: (57, 89), 6: (24, 60), 7: (24, 4),
    8: (49, 17), 9: (49, 17), 10: (48, 4), 11: (57, 49), 12: (4, None), 13: (4, 4), 14: (33, 9),
    15: (32, 9), 16: (41, 9), 17: (33, 2), 18: (24, 24),
}
DIALECTS = {0x202: "2.0.2", 0x210: "2.1", 0x300: "3.0", 0x302: "3.0.2", 0x311: "3.1.1"}
CONTEXTS = {1: "preauth", 2: "encryption", 3: "compression", 5: "netname", 6: "transport", 7: "rdma", 8: "signing"}
# Interfaces behind pipes: srvsvc 3.0 (MS-SRVS) and svcctl 2.0 (MS-SCMR).
PIPES = {
    bytes.fromhex("c84f324b7016d30112785a47bf6ee18803000000"),
    bytes.fromhex("81bb7a364498f135ad3298f03800100302000000"),
}
IOCTLS = {
    0x60194: "dfs-referral", 0x11C017: "pipe-transceive", 0x140204: "validate-negotiate",
    0x1440F2: "copy-chunk", 0x140078: "resume-key", 0x1401FC: "network-interfaces",
    0x900A4: "reparse-point",
}
INFO = {
    (1, 18): "file-all", (1, 5): "standard", (1, 10): "rename", (1, 13): "disposition",
    (1, 20): "end-of-file", (1, 4): "basic", (2, 1): "volume", (2, 7): "size", (2, 5): "attributes",
}
PENDING, MORE = 0x103, 0xC0000016
ANY = b"\xff" * 16


def wide(data):
    return data.decode("utf-16-le")


class Share:
    def __init__(self, log):
        self.keys = {bytes.fromhex(name): bytes.fromhex(key) for name, key in secrets(log, "SMB_SESSION")}
        self.answers = {bytes.fromhex(name): bytes.fromhex(key) for name, key in secrets(log, "NTLM_KEY")}
        self.seen, self.items = set(), []
        self.dialect = None
        self.signing, self.cipher = None, None
        self.start = self.digest = bytes(64)
        self.digests = {}
        self.waiting = {}
        self.next = 0
        self.users = {}
        self.trees = {}
        self.files = set()
        self.moved = {}
        self.opened = None
        self.challenge = None
        self.old = False
        self.logins = []
        self.ended = set()
        self.resume = None
        self.used = set()

    def run(self, turns):
        buffers = [b"", b""]
        for side, _, data in turns:
            buffers[side] += data
            while len(buffers[side]) >= 4:
                size = struct.unpack("!I", buffers[side][:4])[0]
                need(size < 1 << 24, "a bad frame")
                if len(buffers[side]) < 4 + size:
                    break
                data, buffers[side] = buffers[side][4 : 4 + size], buffers[side][4 + size :]
                self.frame(side, data)
        need(buffers == [b"", b""], "an incomplete message")
        for asked in self.waiting.values():
            self.seen.update({"session.dropped", "command." + asked["name"]})
            fields = dict(self.users.get(asked["session"], {}), command=asked["name"],
                          dialect=f"0x{self.dialect:04x}")
            self.items.append(item("smb", asked["text"], None, "unanswered", fields))
        need(self.used == set(self.keys) | set(self.answers), "a key without a use")
        return self.seen, self.items

    def derive(self, session, use, size=16):
        old = self.dialect < 0x311
        label = {"sign": b"SMB2AESCMAC" if old else b"SMBSigningKey",
                 0: b"SMB2AESCCM" if old else b"SMBC2SCipherKey",
                 1: b"SMB2AESCCM" if old else b"SMBS2CCipherKey"}[use]
        context = {"sign": b"SmbSign\0", 0: b"ServerIn \0", 1: b"ServerOut\0"}[use]
        if not old:
            context = self.digests[session]
        data = b"\0\0\0\1" + label + b"\0\0" + context + struct.pack("!I", size * 8)
        return hmac.digest(self.keys[session], data, "sha256")[:size]

    def frame(self, side, data):
        magic = data[:4]
        if magic == b"\xffSMB":
            count = struct.unpack("<H", data[33:35])[0]
            names = [name for name in data[35:].split(b"\0") if name]
            need(data[4] == 0x72 and not side and count == len(data) - 35, "a bad SMB 1 message")
            need(b"\2SMB 2.???" in names, "no offer of SMB 2")
            self.seen.add("negotiate.smb1")
            self.old, self.next = True, 1
            return
        sealed = magic == b"\xfdSMB"
        if sealed:
            tag, nonce, rest = data[4:20], data[20:36], data[20:52]
            size, _, flags, session = struct.unpack("<IHHQ", data[36:52])
            session = data[44:52]
            need(flags == 1 and size == len(data) - 52, "a bad transform")
            key = self.derive(session, side, 32 if self.cipher == 4 else 16)
            method, count, name = {
                1: (AESCCM, 11, "ccm"), 2: (AESGCM, 12, "gcm"), 4: (AESGCM, 12, "gcm")}[self.cipher]
            try:
                data = method(key).decrypt(nonce[:count], data[52:] + tag, rest)
            except InvalidTag:
                raise FlowSecrets.Bad("a sealed message does not open") from None
            self.used.add(session)
            self.seen.update({f"encryption.aes-{len(key) * 8}-{name}", "encryption.session"})
        chain = []
        while data:
            need(data[:4] == b"\xfeSMB" and len(data) >= 66, "a bad header")
            offset = struct.unpack("<I", data[20:24])[0]
            need(offset % 8 == 0 and offset < len(data), "a bad chain")
            chain.append(data[:offset] if offset else data)
            data = data[offset:] if offset else b""
        for place, message in enumerate(chain):
            self.message(side, message, sealed, place)
        related = [struct.unpack("<I", one[16:20])[0] & 4 for one in chain]
        need(not related[0], "a relation without a first call")
        if len(chain) > 1:
            need(len(set(related[1:])) == 1, "a mixed chain")
            self.seen.add("compound." + ("related" if related[1] else "unrelated"))

    def check_signature(self, side, data, identity, command, session):
        tag, blank = data[48:64], data[:48] + bytes(16) + data[64:]
        need(session in self.keys, "a signature without a key")
        self.used.add(session)
        if self.dialect < 0x300:
            name, right = "hmac-sha256", hmac.digest(self.keys[session], blank, "sha256")[:16]
        else:
            method = 1 if self.dialect < 0x311 else self.signing
            key = self.derive(session, "sign")
            if method == 0:
                name, right = "hmac-sha256", hmac.digest(key, blank, "sha256")[:16]
            elif method == 1:
                code = CMAC(algorithms.AES(key))
                code.update(blank)
                name, right = "aes-cmac", code.finalize()
            else:
                nonce = struct.pack("<QI", identity, side | (2 if command == 12 else 0))
                name, right = "aes-gmac", AESGCM(key).encrypt(nonce, b"", blank)
        need(right == tag, "a wrong signature")
        self.seen.add("signing." + name)

    def message(self, side, data, sealed, place):
        size, charge, status, command, credit, flags, _, identity = struct.unpack("<HHIHHIIQ", data[4:32])
        session, body = data[40:48], data[64:]
        name = COMMANDS[command]
        need(size == 64 and flags & 1 == side and credit, "a bad header")
        failed = side and status >> 30 == 3 and status != MORE
        short = side and (status in (PENDING, 0x80000006) or failed)
        wanted = 9 if short else SIZES[command][side]
        need(struct.unpack("<H", body[:2])[0] == wanted, f"a bad size field in {name}")
        second = SMB2_Header(data).payload
        # Scapy has no layers for FLUSH, LOCK and OPLOCK_BREAK.
        need(command in (7, 10, 18) and not short or type(second) is not conf.raw_layer and isinstance(second, SMB2_Error_Response) == bool(short),
             f"Scapy cannot read {name}")
        if flags & 8:
            if command == 1:
                self.digests[session] = self.digest
            self.check_signature(side, data, identity, command, session)
        else:
            need(not any(data[48:64]), "a signature without its flag")
        tree = None if flags & 2 else struct.unpack("<I", data[36:40])[0]
        if side:
            self.answer(data, body, command, name, status, identity, session, tree, flags, sealed, failed)
        else:
            self.request(data, body, command, name, charge, identity, session, tree, flags, sealed, place)

    # Requests

    def request(self, data, body, command, name, charge, identity, session, tree, flags, sealed, place):
        if command == 12:
            need(identity in self.waiting and flags & 2, "a cancellation of nothing")
            self.waiting[identity]["cancelled"] = True
            self.seen.add("command.CANCEL")
            return
        need(identity == self.next, "a message number out of order")
        multiple = self.dialect and self.dialect >= 0x210 and command != 0
        need(charge >= 1 if multiple else charge == 0, "a bad credit charge")
        self.next += charge or 1
        asked = {"name": name, "command": command, "body": body, "session": session, "tree": tree, "detail": None,
                 "fields": {}, "sealed": sealed}
        part = getattr(self, "ask_" + name.lower(), None)
        if part:
            part(asked, body)
        if command in (6, 7, 10, 11, 14, 15, 16, 17):
            place = {6: 8, 7: 8, 10: 8, 11: 8, 14: 8, 15: 8, 16: 24, 17: 16}[command]
            asked["file"] = body[place : place + 16]
        elif command in (8, 9):
            asked["file"] = body[16:32]
        if command in (8, 9, 16, 11, 14):
            large = max(asked.get("size", 0), 1)
            need(not multiple or charge == (large - 1) // 65536 + 1, "a wrong credit charge")
        if command == 0:
            self.remember(data)
        if command == 1:
            if session == bytes(8):
                self.digest = self.start
            self.remember(data)
        asked["text"] = " ".join(filter(None, (name, asked["detail"])))
        self.waiting[identity] = asked

    def remember(self, data):
        self.digest = hashlib.sha512(self.digest + data).digest()

    def ask_negotiate(self, asked, body):
        count, mode, _, _ = struct.unpack("<4H", body[2:10])
        dialects = struct.unpack(f"<{count}H", body[36 : 36 + 2 * count])
        need(list(dialects) == sorted(set(dialects)), "bad dialects")
        asked["dialects"] = dialects
        self.offer = body[8:12] + body[12:28] + body[4:6] + body[2:4] + body[36 : 36 + 2 * count]
        if 0x311 in dialects:
            offset, many = struct.unpack("<IH", body[28:34])
            asked["contexts"] = self.contexts(body, offset, many)
            self.seen.update("context." + CONTEXTS[kind] for kind in asked["contexts"])
            need(wide(asked["contexts"][5]) == "files.example.test", "a bad host")

    def contexts(self, body, offset, many):
        result, place = {}, offset - 64
        need(offset % 8 == 0, "a context that is not aligned")
        for index in range(many):
            kind, size = struct.unpack("<HH", body[place : place + 4])
            result[kind] = body[place + 8 : place + 8 + size]
            place += 8 + size
            if index < many - 1:
                place = (place + 7) // 8 * 8
        need(place == len(body), "bytes after the contexts")
        need(struct.unpack("<HHH", result[1][:6]) == (1, 32, 1) and len(result[1]) == 38, "a bad hash")
        return result

    def ask_session_setup(self, asked, body):
        offset, size = struct.unpack("<HH", body[12:16])
        token = body[offset - 64 :]
        need(offset == 88 and len(token) == size, "a bad token")
        if token[0] == 0x60:
            kind, value = read_offer(token)
            asked["login"] = kind
            if kind == "kerberos":
                need(read_request(value) == "cifs/files.example.test", "a ticket for another service")
            else:
                need(value[:12] == b"NTLMSSP\0\1\0\0\0", "a bad NTLM offer")
            return
        value = inner(table(inner(token, 0xA1, 0x30))[2], 4)
        need(value[:12] == b"NTLMSSP\0\3\0\0\0", "a bad NTLM answer")
        asked["proof"] = value

        def part(place):
            length, _, start = struct.unpack("<HHI", value[place : place + 8])
            need(start + length <= len(value), "an NTLM value beyond its end")
            return value[start : start + length]

        answer, domain, user, host = part(20), wide(part(28)), wide(part(36)), wide(part(44))
        asked["login"] = "answer"
        asked["who"] = {}
        if not user:
            need(not answer and part(12) == b"\0", "an answer without a user")
            asked["login"] = "anonymous"
            return
        asked["who"] = {"domain": domain, "user": user, "host": host}
        asked["detail"] = f"{domain}\\{user}"
        # The proof binds the challenge to the key (MS-NLMP section 3.3.2).
        key = self.answers[self.challenge]
        proof = answer[:16]
        need(hmac.digest(key, self.challenge + answer[16:], "md5") == proof, "a wrong NTLM proof")
        self.used.add(self.challenge)
        asked["key"] = hmac.digest(key, proof, "md5")

    def ask_tree_connect(self, asked, body):
        offset, size = struct.unpack("<HH", body[4:8])
        need(offset == 72 and size == len(body) - 8, "a bad path")
        asked["detail"] = wide(body[8:])

    def ask_create(self, asked, body):
        access, attributes, _, disposition, options = struct.unpack("<5I", body[24:44])
        offset, size, start, length = struct.unpack("<HHII", body[44:56])
        need(offset == 120, "a bad name")
        name = wide(body[56 : 56 + size])
        asked["detail"] = name or None
        if name:
            asked["fields"]["filename"] = name
        asked["oplock"] = body[3]
        found = {1: ["create.open"], 2: ["create.new"], 5: ["create.overwrite"]}.get(disposition, [])
        if options & 1:
            found.append("create.directory")
        if options & 0x1000:
            need(access & 0x10000, "a deletion without the right to it")
            found.append("create.delete-on-close")
        if body[3] == 8:
            found.append("oplock.exclusive")
        if length:
            need(start % 8 == 0 and start - 64 + length == len(body), "bad create contexts")
            place = start - 64
            while True:
                after, at, count, _, data, amount = struct.unpack("<IHHHHI", body[place : place + 16])
                label = body[place + at : place + at + count]
                value = body[place + data : place + data + amount]
                kind, sizes = {
                    b"RqLs": ("lease", 32), b"DHnQ": ("durable", 16), b"MxAc": ("maximal-access", 0),
                    b"TWrp": ("previous-version", 8)}[label]
                need(len(value) == sizes, f"a bad {kind} context")
                found.append("create." + kind)
                if not after:
                    break
                place += after
            need((body[3] == 0xFF) == ("create.lease" in found), "a lease without its level")
        asked["behaviours"] = found

    def ask_read(self, asked, body):
        asked["size"], asked["offset"] = struct.unpack("<IQ", body[4:16])
        asked["behaviours"] = (["read.several"] if asked["offset"] else []) + (
            ["read.large"] if asked["size"] > 65536 else [])

    def ask_write(self, asked, body):
        start, asked["size"], asked["offset"] = struct.unpack("<HIQ", body[2:16])
        need(start == 112 and len(body) == 48 + asked["size"], "bad data")
        asked["behaviours"] = ["write.several"] if asked["offset"] else []

    def ask_lock(self, asked, body):
        need(struct.unpack("<H", body[2:4])[0] == 1 and len(body) == 48, "bad locks")
        kind = struct.unpack("<I", body[40:44])[0] & 7
        self.seen.add("lock." + {1: "shared", 2: "exclusive", 4: "unlock"}[kind])

    def ask_ioctl(self, asked, body):
        code, start, size = struct.unpack("<I16xII", body[4:32])
        need(start == 120 and len(body) == 56 + size, "bad input")
        need(struct.unpack("<I", body[48:52])[0] == 1, "not a file system control")
        data = body[56:]
        kind = IOCTLS[code]
        asked["control"], asked["input"] = kind, data
        self.seen.add("ioctl." + kind)
        if kind == "dfs-referral":
            need(data[:2] == b"\4\0" and wide(data[2:]).endswith("\0"), "a bad referral")
        elif kind == "pipe-transceive":
            self.pipe(data, 11)
            need(data[32:52] in PIPES, "neither the server service nor the service manager")
        elif kind == "validate-negotiate":
            need(data == self.offer, "another offer than in the negotiation")
        elif kind == "copy-chunk":
            need(data[:24] == self.resume and len(data) == 32 + 24 * data[24], "a bad copy")

    def pipe(self, data, kind):
        version, minor, found, _, order, size = struct.unpack("<BBBBIH", data[:10])
        need((version, minor, found, order, size) == (5, 0, kind, 0x10, len(data)), "a bad RPC message")

    def ask_query_directory(self, asked, body):
        need(wide(body[32:]) == "*" and body[2] == 37, "a bad pattern")

    def ask_query_info(self, asked, body):
        self.seen.add("info.security" if body[2] == 3 else "info." + INFO[body[2], body[3]])

    def ask_set_info(self, asked, body):
        size, start = struct.unpack("<IH", body[4:10])
        value = body[32:]
        need(start == 96 and len(value) == size, "a bad value")
        name = "security-set" if body[2] == 3 else INFO[body[2], body[3]]
        self.seen.add("info." + name)
        need(len(value) == {"end-of-file": 8, "disposition": 1, "basic": 40}.get(name, size), "a bad value")
        if name == "rename":
            need(struct.unpack("<I", value[16:20])[0] == len(value) - 20, "a bad new name")

    # Answers

    def answer(self, data, body, command, name, status, identity, session, tree, flags, sealed, failed):
        if identity == (1 << 64) - 1:
            need(command == 18 and body[8:24] in self.files, "a break of an unknown file")
            self.seen.add("oplock.break")
            return
        if self.old:
            dialect = struct.unpack("<H", body[4:6])[0]
            need(identity == 0 and dialect == 0x2FF, "a bad answer to SMB 1")
            self.old = False
            return
        asked = self.waiting[identity]
        self.seen.add(f"status.0x{status:08x}")
        need(asked["command"] == command, "an answer to another command")
        if status == PENDING:
            need(flags & 2, "a wait without its number")
            self.seen.add("async.pending")
            return
        del self.waiting[identity]
        self.seen.add("command." + name)
        need((status == 0xC0000120) == bool(asked.get("cancelled")), "a lost cancellation")
        if asked.get("cancelled"):
            self.seen.add("async.cancelled")
        if command == 0:
            self.dialect = struct.unpack("<H", body[4:6])[0]
            need(self.dialect == asked["dialects"][-1], "not the best dialect")
            self.negotiated(asked, body)
            self.remember(data)
            self.start = self.digest
        elif command == 1:
            self.login(asked, body, status, session, struct.unpack("<H", body[2:4])[0] if not failed else 0)
            if status == MORE:
                self.remember(data)
        else:
            need(session == asked["session"], "another session")
        if command == 3:
            if not failed:
                self.trees[session, tree] = asked["detail"]
                self.seen.add("share." + {1: "disk", 2: "pipe", 3: "printer"}[body[2]])
            share = asked["detail"]
        else:
            share = self.trees.get((asked["session"], asked["tree"]))
            need(share or not asked["tree"], "an unknown share")
        if not failed:
            self.seen.update(asked.get("behaviours", []))
            part = getattr(self, "got_" + name.lower(), None)
            if part and status == 0:
                part(asked, body)
        if asked.get("file") not in (None, ANY) and status != 0xC0000128:
            need(asked["file"] in self.files, "an unknown file")
        if status == 0 and command == 6 and asked["file"] != ANY:
            self.files.remove(asked["file"])
        fields = dict(self.users.get(session, {}), **asked["fields"], command=name, status=f"0x{status:08x}",
                      dialect=f"0x{self.dialect:04x}")
        if share:
            fields["share"] = share
        if asked.get("file"):
            fields.update(self.move(name, asked, body, failed))
        elif command == 5 and not failed:
            self.opened = body[64:80]
            size = int.from_bytes(body[48:56], "little")
            if not (share or "").endswith("IPC$"):
                self.moved[self.opened] = [FlowSecrets.Moved(asked["detail"] or "", size) for _ in range(2)]
        text = f"{'ERR' if failed else 'OK'} (0x{status:08x})"
        self.items.append(dict(item("smb", asked["text"], text, "error" if failed else "ok", fields), inside=sealed))
        if command == 4:
            del self.trees[session, tree]
        if command == 2:
            self.seen.add("session.logoff")
            self.ended.add(session)
            self.users.pop(session, None)

    def move(self, name, asked, body, failed):
        """Collect the contents of a file. Return its hashes at its end."""
        key = self.opened if asked["file"] == ANY else asked["file"]
        if key not in self.moved:
            if name == "WRITE" and not failed:
                need(not asked["offset"], "a write inside a pipe")
                self.pipe(asked["body"][48:], 11)
                self.seen.update({"pipe.messages", "rpc.bind"})
            return {}
        read, written = self.moved[key]
        if name == "READ" and not failed:
            read.add(asked["offset"], body[16:])
        elif name == "WRITE" and not failed:
            written.add(asked["offset"], asked["body"][48:])
        elif name == "SET_INFO" and not failed and asked["body"][2:4] == b"\1\x14":
            written.resize(int.from_bytes(asked["body"][32:40], "little"))
        elif name == "CLOSE" and not failed:
            del self.moved[key]
            back, _, seen = read.marks()
            if seen and seen < read.size:
                self.seen.add("read.parts")
            if back:
                self.seen.add("read.unordered")
            back, twice, seen = written.marks()
            if back or twice:
                self.seen.add("write.rewritten" if twice else "write.unordered")
            if written.cut:
                self.seen.add("write.truncated")
            if seen and written.first_size:
                self.seen.add("write.append" if written.parts[0][0] == written.first_size else "write.patched")
            found = {label: file.text() for label, file in (("received_file", read), ("sent_file", written)) if file.text()}
            programs = [FlowContents.program(file.start())[0] for file in (read, written)]
            return found | ({"executable": "; ".join(filter(None, programs))} if any(programs) else {})
        return {}

    def negotiated(self, asked, body):
        offset, size = struct.unpack("<HH", body[56:60])
        need(offset == 128 and read_offer(body[64 : 64 + size])[0] == "ntlm", "a bad token")
        self.accepted = body[24:28] + body[8:24] + body[2:4] + body[4:6]
        self.seen.add("dialect." + DIALECTS[self.dialect])
        self.cipher = 1
        if self.dialect == 0x311:
            many, start = struct.unpack("<H", body[6:8])[0], struct.unpack("<I", body[60:64])[0]
            found = self.contexts(body, start, many)
            self.cipher, self.signing = (struct.unpack("<HH", found[kind])[1] for kind in (2, 8))
            for kind, value in ((2, self.cipher), (8, self.signing)):
                need(struct.pack("<H", value) in [asked["contexts"][kind][i : i + 2] for i in range(2, 12, 2)],
                     "a choice without an offer")

    def login(self, asked, body, status, session, flags):
        kind = asked["login"]
        if status == MORE:
            value = inner(table(inner(body[8:], 0xA1, 0x30))[2], 4)
            need(value[:12] == b"NTLMSSP\0\2\0\0\0", "a bad challenge")
            self.challenge, self.offered = value[24:32], value
            size, _, start = struct.unpack("<HHI", value[12:20])
            self.users[session] = {"target": wide(value[start : start + size])}
            return
        if "proof" in asked:
            self.items.append(dict(FlowAccess.ntlm_login(self.offered, asked["proof"], not status), inside=asked["sealed"]))
        who = self.users.setdefault(session, {})
        who.update(asked.get("who", {}))
        if status:
            self.seen.add("login.failed")
            if kind != "kerberos":
                self.seen.add("login.ntlm")
            return
        self.seen.add("login.kerberos" if kind == "kerberos" else "login.ntlm")
        self.digests[session] = self.digest
        if flags & 1:
            self.seen.add("login.guest")
        elif flags & 2:
            need(kind == "anonymous", "a named login without a name")
            self.seen.add("login.anonymous")
        elif kind != "kerberos":
            need(self.keys[session] == asked["key"], "a session key that does not follow from the login")
            self.used.add(session)
        if self.logins:
            same = self.logins[-1] == who.get("user")
            self.seen.add("session.reauthenticated" if same else "session.several-users")
        self.logins.append(who.get("user"))

    def got_create(self, asked, body):
        need(len(body) == 88, "a bad answer to CREATE")
        self.files.add(body[64:80])

    def got_read(self, asked, body):
        size = struct.unpack("<I", body[4:8])[0]
        need(body[2] == 80 and size == asked["size"] == len(body) - 16, "bad data")

    def got_write(self, asked, body):
        need(struct.unpack("<I", body[4:8])[0] == asked["size"], "a short write")

    def buffer(self, body):
        start, size = struct.unpack("<HI", body[2:8])
        # In a chain, zeros fill the message up to eight bytes.
        need(start == 72 and len(body) - 15 <= size <= len(body) - 8 and not any(body[8 + size :]), "a bad buffer")
        return body[8 : 8 + size]

    def got_query_directory(self, asked, body):
        data, names = self.buffer(body), []
        while True:
            after, size = struct.unpack("<I56xI", data[:64])
            names.append(wide(data[104 : 104 + size]))
            need(after % 8 == 0 and (after or len(data) == 104 + size), "a bad entry")
            if not after:
                break
            data = data[after:]
        need(names[:2] == [".", ".."], "a bad directory")

    def got_query_info(self, asked, body):
        data = self.buffer(body)
        kind = asked["body"][2], asked["body"][3]
        size = {(1, 5): 24, (2, 7): 32}.get(kind, len(data))
        need(len(data) == size, "a bad value")
        if kind == (1, 18):
            need(len(data) == 100 + struct.unpack("<I", data[96:100])[0], "a bad name")
        if kind == (2, 5):
            need(wide(data[12:]) == "NTFS", "a bad file system")

    def got_change_notify(self, asked, body):
        _, action, size = struct.unpack("<3I", self.buffer(body)[:12])
        need(action == 1 and size == len(body) - 20, "a bad change")

    def got_ioctl(self, asked, body):
        start, size = struct.unpack("<II", body[32:40])
        need(start == 112 and len(body) == 48 + size, "bad output")
        data, kind = body[48:], asked["control"]
        if kind == "resume-key":
            self.resume = data[:24]
        elif kind == "validate-negotiate":
            need(data == self.accepted, "another answer than in the negotiation")
        elif kind == "copy-chunk":
            need(struct.unpack("<3I", data) == (1, 0, 65536), "a bad result")
        elif kind == "network-interfaces":
            need(len(data) == 152, "bad interfaces")
        elif kind == "pipe-transceive":
            self.pipe(data, 12)
            self.seen.add("rpc.bind")
        elif kind == "dfs-referral":
            used, count, _ = struct.unpack("<HHI", data[:8])
            need(used == len(asked["input"]) - 4 and count == 1 and data[8] == 4, "a bad referral")
            path = struct.unpack("<H", data[20:22])[0]
            need(wide(data[8 + path : 8 + path + used]) == wide(asked["input"][2:-2]), "a referral elsewhere")


# TACACS+

STATUSES = {1: "pass", 2: "fail", 3: "getdata", 4: "getuser", 5: "getpass", 6: "restart", 7: "error", 33: "follow"}
RIGHTS = {1: "pass-add", 2: "pass-replace", 16: "fail", 17: "error", 33: "follow"}
METHODS = {1: "ascii", 2: "pap", 3: "chap", 5: "mschap", 6: "mschapv2"}


def check_tacacs(turns, log):
    seen, items, talks = set(), [], {}
    keys = secrets(log, "TACACS_SECRET")
    secret = bytes.fromhex(keys[0][0]) if keys else None
    buffers = [b"", b""]
    hidden = False
    for side, _, data in turns:
        buffers[side] += data
        while len(buffers[side]) >= 12:
            version, kind, count, flags, session, size = struct.unpack("!BBBBII", buffers[side][:12])
            if len(buffers[side]) < 12 + size:
                break
            packet, buffers[side] = buffers[side][: 12 + size], buffers[side][12 + size :]
            body = packet[12:]
            need(version >> 4 == 12 and count % 2 != side, "a bad header")
            seen.add(f"version.{version & 1}")
            if flags & 4:
                seen.add("connection.single")
            if flags & 1:
                seen.add("body.clear")
            else:
                hidden = True
                pad, last = b"", b""
                head = packet[4:8] + secret + packet[:1] + packet[2:3]
                while len(pad) < size:
                    last = hashlib.md5(head + last).digest()
                    pad += last
                body = bytes(a ^ b for a, b in zip(body, pad))
                seen.add("body.obfuscated")
                tacacs.SECRET = secret.decode()
                second = tacacs.TacacsHeader(packet).payload
                need(not isinstance(second, conf.raw_layer) and second.original == body, "Scapy reads another body")
            talk = talks.setdefault(session, {"count": 0, "texts": []})
            talk["count"] += 1
            need(talk["count"] == count, "a packet out of order")
            [authentication, authorization, accounting][kind - 1](talk, side, version & 1, body, seen, items)
    need(buffers == [b"", b""], "an incomplete packet")
    need(hidden == bool(keys), "a secret without a use")
    if len(talks) > 1:
        seen.add("connection.reuse")
    return seen, items


def cut(body, start, sizes):
    parts = []
    for size in sizes:
        parts.append(body[start : start + size])
        start += size
    need(start == len(body), "lengths that do not add up")
    return parts


def origin(talk, user, port, address):
    talk["fields"] = {"user": user.decode(), "port": port.decode(), "remote_addr": address.decode()}


def tacacs_item(talk, request, response, outcome, message=b""):
    fields = talk["fields"] | {"user": talk["user"], "command": talk.get("command"), "message": message.decode()}
    return item("tacacs", request, response, outcome, {name: value for name, value in fields.items() if value})


def authentication(talk, side, version, body, seen, items):
    if side:
        status, _, message, data = struct.unpack("!BBHH", body[:6])
        words, _ = cut(body, 6, (message, data))
        name = STATUSES[status]
        seen.add("authentication.status." + name)
        if name.startswith("get"):
            talk["asked"] = name
        else:
            items.append(tacacs_item(talk, f"authentication {talk['user']}", name, "ok" if status == 1 else "error", words))
    elif talk["count"] == 1:
        action, _, kind, service = body[:4]
        user, port, address, data = cut(body, 8, body[4:8])
        origin(talk, user, port, address)
        talk["user"] = user.decode()
        method = METHODS[kind]
        need(version == (method != "ascii"), "a wrong version")
        seen.add("authentication." + (
            "change-password" if action == 2 else "enable" if service == 2 else method))
        if method == "chap" and data[1:2] == b"\t":
            need(hashlib.md5(data[:1] + b"secret" + data[1:-16]).digest() == data[-16:], "a wrong CHAP answer")
        need(len(data) == {"chap": 33, "mschap": 58, "mschapv2": 66}.get(method, len(data)), "a bad answer")
    else:
        user, data = struct.unpack("!HH", body[:4])
        text, reason = cut(body, 5, (user, data))
        if body[4] & 1:
            need(reason, "no reason")
            seen.add("authentication.abort")
            items.append(tacacs_item(talk, f"authentication {talk['user']}", None, "unanswered"))
        elif talk["asked"] == "getuser":
            talk["user"] = text.decode()


def authorization(talk, side, version, body, seen, items):
    if side:
        status, count, message, data = struct.unpack("!BBHH", body[:6])
        words = cut(body, 6 + count, (message, data, *body[6 : 6 + count]))[0]
        name = RIGHTS[status]
        seen.add("authorization.status." + name)
        text = " ".join(filter(None, ("authorization", talk["user"], talk["command"].split(" ")[0])))
        items.append(tacacs_item(talk, text, name, "ok" if status < 3 else "error", words))
    else:
        count = body[7]
        parts = cut(body, 8 + count, (*body[4:7], *body[8 : 8 + count]))
        values = dict(part.decode().split("=", 1) for part in parts[3:])
        need(values["service"] == "shell", "an unknown service")
        origin(talk, *parts[:3])
        talk["user"] = parts[0].decode()
        talk["command"] = command(parts[3:])
        seen.add("authorization." + ("command" if values["cmd"] else "shell"))


def command(parts):
    words = [part.decode().partition("=") for part in parts]
    return " ".join(value for name, _, value in words if name in ("cmd", "cmd-arg"))


def accounting(talk, side, version, body, seen, items):
    if side:
        message, data, status = struct.unpack("!HHB", body[:5])
        words, _ = cut(body, 5, (message, data))
        name = {1: "success", 2: "error", 33: "follow"}[status]
        seen.add("accounting.status." + name)
        items.append(tacacs_item(talk, f"accounting {talk['kind']} {talk['user']}", name, "ok" if status == 1 else "error", words))
    else:
        count = body[8]
        parts = cut(body, 9 + count, (*body[5:8], *body[9 : 9 + count]))
        need(any(part.startswith(b"task_id=") for part in parts), "no task")
        origin(talk, *parts[:3])
        talk["command"] = command(parts[3:])
        talk["user"], talk["kind"] = parts[0].decode(), {2: "start", 4: "stop", 8: "watchdog"}[body[0]]
        seen.add("accounting." + talk["kind"])


def check_directory(kind, flow, log):
    """Return the behaviours and transactions of one connection."""
    turns = [(int(packet.server), packet.time, packet.payload) for packet in flow.packets if packet.payload]
    if kind.startswith("kerberos"):
        return check_kerberos(turns, kind == "kerberos")
    if kind == "tacacs":
        return check_tacacs(turns, log)
    return (Directory if kind == "ldap" else Share)(log).run(turns)
