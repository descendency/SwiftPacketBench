"""Read Redis, MySQL and PostgreSQL connections, and report what their bytes prove.

CheckFlows.py uses this module. It shares no code with the generator. hiredis parses each Redis
stream a second time, and PyMySQL parses column definitions and computes login proofs.
"""

import base64
import hashlib
import hmac
import re
import struct

import hiredis
import pymysql._auth
import pymysql.protocol
from cryptography.hazmat.primitives.serialization import load_pem_public_key

import FlowSecrets
from FlowSecrets import Reader, need


def segments(flow):
    return [(int(packet.server), packet.time, packet.payload) for packet in flow.packets if packet.payload]


# Redis

KINDS = {
    "+": "simple-string", "-": "error", ":": "integer", "$": "bulk-string", "*": "array", "_": "null",
    "#": "boolean", ",": "double", "(": "big-number", "!": "bulk-error", "=": "verbatim-string", "%": "map",
    "~": "set", ">": "push", "|": "attribute",
}


class Value:
    def __init__(self, mark, text=None, items=None):
        self.mark, self.text, self.items = mark, text, items


def read_value(data, place, seen):
    """Return a value and the place after it, or None when bytes are missing."""
    end = data.find(b"\r\n", place)
    if end < 0:
        return None
    mark, line = chr(data[place]), data[place + 1 : end].decode()
    need(mark in KINDS, f"an unknown type {mark!r}")
    place = end + 2
    if mark in "$!=":
        size = int(line)
        if size == -1:
            seen.add("type.null-bulk-string")
            return Value("_", "(nil)"), place
        if len(data) < place + size + 2:
            return None
        need(data[place + size : place + size + 2] == b"\r\n", "a bad end of text")
        text = data[place : place + size].decode()
        need(mark != "=" or text[3] == ":", "no format")
        seen.add("type." + KINDS[mark])
        if mark == "!":
            seen.add("error." + text.split()[0])
        return Value(mark, text), place + size + 2
    if mark in "*%~>|":
        size = int(line)
        if size == -1:
            seen.add("type.null-array")
            return Value("_", "(nil)"), place
        seen.add("type." + KINDS[mark])
        items = []
        for _ in range(size * (2 if mark in "%|" else 1)):
            found = read_value(data, place, seen)
            if not found:
                return None
            items.append(found[0])
            place = found[1]
        if mark == "|":
            return read_value(data, place, seen)
        return Value(mark, f"[{size} {'entries' if mark == '%' else 'items'}]", items), place
    seen.add("type." + KINDS[mark])
    if mark == "-":
        seen.add("error." + line.split()[0])
    if mark == ":":
        need(re.fullmatch(r"-?\d+", line), "a bad number")
    if mark == "#":
        line = {"t": "true", "f": "false"}[line]
    if mark == "_":
        need(not line, "a bad null")
        line = "(nil)"
    if mark == ",":
        float(line)
    return Value(mark, line), place


def short(text, limit):
    data = text.encode()
    return text if len(data) <= limit else data[:limit].decode() + "..."


def slot(key):
    inside = re.search(r"\{(.+?)\}", key)
    total = 0
    for byte in (inside[1] if inside else key).encode():
        total ^= byte << 8
        for _ in range(8):
            total = (total << 1 ^ 0x1021 if total & 0x8000 else total << 1) & 0xFFFF
    return total % 16384


def hide(words):
    """A monitor must not show passwords."""
    words = list(words)
    name = words[0]
    if name == "AUTH":
        words[-1] = "***"
    elif name == "HELLO" and "AUTH" in words:
        words[words.index("AUTH") + 2] = "***"
    elif name == "MIGRATE" and "AUTH" in words:
        words[words.index("AUTH") + 1] = "***"
    elif words[:3] == ["CONFIG", "SET", "requirepass"]:
        words[3] = "***"
    elif words[:2] == ["ACL", "SETUSER"]:
        words[3:] = [">***" if word[0] == ">" else word for word in words[3:]]
    text = " ".join(short(word, 8192) for word in words)
    return text + " ..." if max(map(len, words)) > 8192 and not text.endswith("...") else text


def check_redis(turns):
    seen, items, waiting = set(), [], []
    buffers = [b"", b""]
    version, commands, scripts = 2, None, set()
    subscribed = monitoring = False
    answers = 0
    for side, time, data in turns:
        buffers[side] += data
        place = 0
        while place < len(buffers[side]):
            stream = buffers[side]
            if not side:
                if stream[place : place + 1] != b"*":
                    end = stream.index(b"\r\n", place)
                    words = stream[place:end].decode().split()
                    place = end + 2
                    seen.add("request.inline")
                else:
                    found = read_value(stream, place, set())
                    if not found:
                        break
                    need(all(item.mark == "$" for item in found[0].items), "a command that is no list of strings")
                    words = [item.text for item in found[0].items]
                    place = found[1]
                if waiting:
                    seen.add("request.pipelined")
                waiting.append((words, time))
                continue
            kinds = set()
            found = read_value(stream, place, kinds)
            if not found:
                break
            value, place = found
            answers += 1
            modern = {"type." + KINDS[mark] for mark in "_#,(!=%~>|"} & kinds
            seen |= kinds
            if value.mark == ">":
                need(version == 3 and value.items[0].text == "invalidate", "an unknown push")
                seen.add("push.invalidate")
                continue
            if not waiting:
                if monitoring:
                    need(value.mark == "+" and re.match(r'\d+\.\d+ \[\d+ [^\]]+\] "', value.text), "a bad report")
                    continue
                need(subscribed and value.items[0].text in ("message", "pmessage"), "an answer to nothing")
                seen.add("pubsub.message" if len(value.items) == 3 else "pubsub.pattern-message")
                continue
            words, start = waiting.pop(0)
            name = words[0]
            text = value.text if value.mark not in "$!=" else short(value.text, 128)
            bad = value.mark in "-!"
            if name == "HELLO" and not bad:
                version = int(words[1])
            need(not modern or version == 3, f"{modern} in version 2")
            if name in ("SUBSCRIBE", "PSUBSCRIBE", "SSUBSCRIBE"):
                subscribed = True
                need([item.text for item in value.items[:2]] == [name.lower(), words[1]], "another channel")
            monitoring |= name == "MONITOR"
            if time - start > 500_000:
                seen.add("session.blocked")
            if bad and text.startswith(("MOVED", "ASK ")):
                need(int(text.split()[1]) == slot(words[1]), "a wrong slot")
            if name == "EVAL":
                scripts.add(hashlib.sha1(words[1].encode()).hexdigest())
            if name == "SCRIPT" and words[1] == "LOAD":
                need(value.text == hashlib.sha1(words[2].encode()).hexdigest(), "a wrong script name")
            if name == "EVALSHA":
                need((words[1] in scripts) != bad, "a script that is not known")
            seen.add("command." + name)
            items.append({"kind": "redis", "request": hide(words), "response": text, "outcome": "error" if bad else "ok"})
        buffers[side] = buffers[side][place:]
    need(buffers == [b"", b""], "an incomplete value")
    for words, _ in waiting:
        seen |= {"session.dropped", "command." + words[0]}
        items.append({"kind": "redis", "request": hide(words), "outcome": "unanswered"})
    if "type.attribute" not in seen:
        # A second opinion about all answers.
        reader = hiredis.Reader(notEnoughData=Ellipsis)
        reader.feed(b"".join(data for side, _, data in turns if side))
        count = 0
        while reader.gets() is not Ellipsis:
            count += 1
        need(count == answers and not reader.has_data(), "hiredis reads other answers")
    return seen, items


# MySQL

COMMANDS = {
    1: "QUIT", 2: "INIT_DB", 3: "QUERY", 4: "FIELD_LIST", 9: "STATISTICS", 12: "PROCESS_KILL", 13: "DEBUG", 14: "PING",
    17: "CHANGE_USER", 18: "BINLOG_DUMP", 21: "REGISTER_SLAVE", 22: "STMT_PREPARE", 23: "STMT_EXECUTE",
    24: "STMT_SEND_LONG_DATA", 25: "STMT_CLOSE", 26: "STMT_RESET", 27: "SET_OPTION", 28: "STMT_FETCH", 31: "RESET_CONNECTION",
}
TYPES = {
    1: "tiny", 2: "short", 3: "long", 4: "float", 5: "double", 7: "timestamp", 8: "longlong", 9: "int24", 10: "date",
    11: "time", 12: "datetime", 13: "year", 16: "bit", 245: "json", 246: "newdecimal", 252: "blob", 253: "var_string",
    254: "string", 255: "geometry",
}
EVENTS = {2: "query", 4: "rotate", 16: "xid", 27: "heartbeat"}
CAP = {
    "db": 8, "compress": 32, "local": 128, "modern": 512, "tls": 2048, "secure": 1 << 15, "plugin": 1 << 19,
    "attributes": 1 << 20, "track": 1 << 23, "no-eof": 1 << 24, "query-attributes": 1 << 27,
}


def little(reader, size):
    return int.from_bytes(reader.take(size), "little")


def length(reader):
    first = little(reader, 1)
    need(first not in (251, 255), "a bad length")
    return little(reader, {252: 2, 253: 3, 254: 8}[first]) if first > 251 else first


def zero(reader):
    end = reader.data.index(b"\0", reader.place)
    return reader.take(end + 1 - reader.place)[:-1].decode("latin-1")


class MySQL:
    def __init__(self, log):
        self.log, self.seen, self.items = log, set(), []
        self.buffers = [b"", b""]
        self.next = 0
        self.fields = {}
        self.capabilities = None
        self.state = "greeting"
        self.query = None
        self.compressed = self.secure = False
        self.statements = {}
        self.in_transaction = False
        self.rows = None

    def run(self, turns):
        turns = list(turns)
        for index, (side, _, data) in enumerate(turns):
            if self.compressed:
                self.unwrap(side, data)
            else:
                self.buffers[side] += data
                self.drain(side)
            if self.state == "tls":
                need(self.buffers == [b"", b""], "bytes before the TLS handshake")
                seen, item, inner = FlowSecrets.open_tls(turns[index + 1 :], self.log)
                self.secure, self.state = True, "answer"
                self.seen.add("session.tls")
                for side, _, data in inner:
                    self.buffers[side] += data
                    self.drain(side)
                self.items.insert(0, item)
                break
        need(self.buffers == [b"", b""], "an incomplete packet")
        if self.query is not None and self.state != "ready":
            need(self.state == "reply", "an unfinished reply")
            self.report(None, "unanswered")
            self.seen.add("session.dropped")
        return self.seen, self.items

    def unwrap(self, side, data):
        reader = Reader(data)
        while reader:
            size, number, before = little(reader, 3), little(reader, 1), little(reader, 3)
            need(before == 0 and size < 1 << 24, "an unknown compression")
            if not side:
                self.outer = -1
            need(number == self.outer + 1, "a compressed packet out of order")
            self.outer = number
            self.buffers[side] += reader.take(size)
            self.drain(side)
            self.seen.add("session.compressed")

    def drain(self, side):
        data, place = self.buffers[side], 0
        while len(data) - place >= 4:
            size = int.from_bytes(data[place : place + 3], "little")
            if len(data) - place < 4 + size:
                break
            if not side and self.state == "ready":
                self.next = 0
            need(data[place + 3] == self.next, "a packet out of order")
            self.next = (self.next + 1) % 256
            body = data[place + 4 : place + 4 + size]
            place += 4 + size
            getattr(self, "on_" + self.state.replace("-", "_"))(side, body)
        self.buffers[side] = data[place:]

    # Login

    def on_greeting(self, side, body):
        need(side == 1, "a client that speaks first")
        reader = Reader(body)
        if body[0] == 255:
            reader.take(1)
            code = little(reader, 2)
            self.seen |= {f"error.{code}", "reply.error", "login.refused"}
            text = reader.rest()
            need(not text.startswith(b"#"), "a state before the greeting")
            self.query = "LOGIN"
            self.report(f"ERR({code}): {text.decode()}", "error")
            self.state = "over"
            return
        need(little(reader, 1) == 10, "another protocol")
        self.fields["server_version"] = zero(reader)
        reader.take(4)
        nonce = reader.take(8)
        need(reader.take(1) == b"\0", "no filler")
        low = little(reader, 2)
        reader.take(3)
        self.offered = low | little(reader, 2) << 16
        need(little(reader, 1) == 21 and reader.take(10) == bytes(10), "a bad greeting")
        self.nonce = nonce + reader.take(13)[:-1]
        self.plugin = zero(reader)
        reader.end("a greeting")
        self.state = "answer"

    def on_answer(self, side, body):
        need(side == 0, "a server that does not wait")
        reader = Reader(body)
        flags = little(reader, 4)
        need(flags & ~self.offered == 0 and flags & CAP["modern"], "flags that nobody offered")
        reader.take(5)
        need(reader.take(23) == bytes(23), "a bad filler")
        if not reader:
            need(flags & CAP["tls"] and not self.secure, "an empty answer")
            self.state = "tls"
            return
        need(bool(flags & CAP["tls"]) == self.secure, "TLS that never starts")
        self.capabilities = flags
        self.fields["user"] = zero(reader)
        proof = reader.vector(1)
        if flags & CAP["db"]:
            self.fields["database"] = zero(reader)
        self.plugin_answer = zero(reader)
        if flags & CAP["attributes"]:
            inside = Reader(reader.take(length(reader)))
            while inside:
                inside.take(length(inside))
                inside.take(length(inside))
            self.seen.add("login.attributes")
        reader.end("a login")
        self.plugin = self.plugin_answer
        self.proof = proof
        self.query = "LOGIN"
        self.state = "login"

    def prove(self):
        """The proof belongs to the password `secret` and to the challenge."""
        if self.plugin == "mysql_native_password":
            need(self.proof == pymysql._auth.scramble_native_password(b"secret", self.nonce), "a wrong proof")
        elif self.plugin == "caching_sha2_password":
            need(self.proof == pymysql._auth.scramble_caching_sha2(b"secret", self.nonce), "a wrong proof")
        else:
            need(self.plugin == "mysql_clear_password" and self.proof == b"secret\0", "a wrong password")

    def on_login(self, side, body):
        if not side:
            if self.waits == "switch":
                self.proof = body
            elif self.waits == "key":
                if self.secure:
                    need(body == b"secret\0", "a wrong password")
                    self.seen.add("login.caching_sha2_password-full")
                    self.full = True
                else:
                    need(body == b"\2", "no request for the key")
            elif self.waits == "sealed":
                need(len(body) == 256, "a bad sealed password")
                self.seen.add("login.caching_sha2_password-rsa")
                self.full = True
            self.waits = None
            return
        if body[0] == 1:
            if body == b"\1\3":
                self.prove()
            elif body == b"\1\4":
                self.waits = "key"
            else:
                need(load_pem_public_key(body[1:]).key_size == 2048, "a bad key")
                self.waits = "sealed"
        elif body[0] == 254:
            reader = Reader(body[1:])
            self.plugin = zero(reader)
            self.nonce = reader.rest()[:-1]
            self.waits = "switch"
            self.seen.add("login.switch")
        elif body[0] == 255:
            self.report(self.error(body), "error")
            self.seen.add("login.refused")
            self.state = "over"
        else:
            if not self.full:
                self.prove()
                self.seen.add("login." + self.plugin)
            self.full = False
            self.okay(body)
            self.seen.add("session.no-eof" if self.capabilities & CAP["no-eof"] else "session.eof")
            self.compressed = bool(self.capabilities & CAP["compress"])
            self.report("OK", "ok")
            self.state = "ready"

    waits, full, outer = None, False, 0

    def on_over(self, side, body):
        raise FlowSecrets.Bad("a packet after the end")

    # Replies

    def okay(self, body):
        reader = Reader(body)
        need(little(reader, 1) in (0, 254), "no success")
        length(reader)
        if length(reader):
            self.seen.add("reply.last-id")
        status, warnings = little(reader, 2), little(reader, 2)
        if status & 0x4000:
            need(self.capabilities & CAP["track"], "a state that nobody tracks")
            reader.take(length(reader))
            inside = Reader(reader.take(length(reader)))
            need(little(inside, 1) == 0, "an unknown state")
            pair = Reader(inside.take(length(inside)))
            need(pair.take(length(pair)) == b"autocommit" and pair.take(length(pair)) == b"ON", "another state")
            self.seen.add("reply.session-state")
        reader.end("a reply")
        self.note(status, warnings)
        if body[0] == 0:
            self.seen.add("reply.ok")
        return status

    def note(self, status, warnings):
        if warnings:
            self.seen.add("reply.warnings")
        if status & 1:
            self.seen.add("reply.in-transaction")
        need(self.expected is None or bool(status & 1) == self.expected, "a wrong transaction state")
        self.expected = None

    expected = None

    def error(self, body):
        code = int.from_bytes(body[1:3], "little")
        need(body[3:4] == b"#", "no state")
        self.seen |= {"reply.error", f"error.{code}"}
        return f"ERR({code}): {body[9:].decode()}"

    def report(self, response, outcome):
        item = {"kind": "mysql", "request": self.query, "outcome": outcome, "inside": self.secure}
        if self.fields:
            item["fields"] = dict(self.fields)
        if response is not None:
            item["response"] = response
        self.items.append(item)
        self.query = None

    def finish(self, more=False):
        if more:
            self.state = "reply"
            self.seen.add("reply.several")
        else:
            if self.query is not None:
                self.report(self.result, "ok")
            self.state = "ready"

    def on_ready(self, side, body):
        if side:
            need(self.command == "BINLOG_DUMP", "an answer to nothing")
            if self.query:
                self.report("BINLOG", "ok")
            self.event(body)
            return
        name = self.command = COMMANDS[body[0]]
        self.seen.add("command." + name)
        reader = Reader(body[1:])
        self.state = "reply"
        self.result = None
        self.binary = False
        if name == "QUERY":
            if self.capabilities & CAP["query-attributes"]:
                self.attributes(reader)
            self.query = reader.rest().decode()
            self.seen.add("sql." + self.query.split()[0].rstrip(";"))
            if ";" in self.query:
                self.seen.add("query.several")
            if self.query in ("BEGIN", "COMMIT", "ROLLBACK"):
                self.expected = self.query == "BEGIN"
        elif name in ("STMT_EXECUTE", "STMT_FETCH", "STMT_CLOSE", "STMT_RESET", "STMT_SEND_LONG_DATA"):
            number = little(reader, 4)
            need(number in self.statements, "an unknown statement")
            if name not in ("STMT_CLOSE", "STMT_SEND_LONG_DATA"):
                self.query = self.statements[number] if name == "STMT_EXECUTE" else f"{name} {number}"
            if name == "STMT_EXECUTE":
                self.binary = True
                flags = little(reader, 1)
                need(little(reader, 4) == 1 and reader.take(6) == b"\0\1\x08\0\xfd\0", "bad parameters")
                reader.take(8)
                reader.take(length(reader))
                self.cursor = flags == 1
            elif name == "STMT_FETCH":
                need(self.cursor, "a fetch without a cursor")
                self.fetch = little(reader, 4)
                self.state, self.binary, self.count = "rows", True, 0
                self.result = "RESULTSET"
            if name in ("STMT_CLOSE", "STMT_SEND_LONG_DATA"):
                self.state = "ready"
        elif name == "BINLOG_DUMP":
            self.query = f"{name} {body[11:].decode()}"
            self.state = "ready"
        elif name == "QUIT":
            self.state = "over"
        elif name == "CHANGE_USER":
            need(zero(reader) == "app" and reader.vector(1) == b"" and zero(reader) == "shop", "another user")
            self.state = "login"
            self.query = "CHANGE_USER app"
        elif name == "FIELD_LIST":
            self.state, self.left, self.after = "columns", None, "ready"
            self.query, self.result = "FIELD_LIST " + zero(reader), "RESULTSET"
        elif name == "STMT_PREPARE":
            self.query = reader.rest().decode()
        elif name in ("INIT_DB", "PROCESS_KILL", "SET_OPTION", "REGISTER_SLAVE"):
            text = body[1:]
            self.query = f"{name} {text.decode() if name == 'INIT_DB' else int.from_bytes(text[:4], 'little')}"
        else:
            self.query = name

    command, cursor = None, False

    def attributes(self, reader):
        count, sets = length(reader), length(reader)
        need(sets == 1, "several sets")
        if count:
            need(reader.take((count + 7) // 8 + 1) == b"\0\1" and little(reader, 2) == 253, "bad attributes")
            reader.take(length(reader))
            reader.take(length(reader))
            self.seen.add("query.attributes")

    def on_reply(self, side, body):
        first = body[0] if body else None
        if not side:
            need(self.uploading, "a client that does not wait")
            if not body:
                self.uploading = False
            return
        if first == 255:
            text = self.error(body)
            self.report(text, "error")
            self.state = "ready"
        elif self.command == "STATISTICS":
            need(body.startswith(b"Uptime: "), "no statistics")
            self.report(body.decode(), "ok")
            self.state = "ready"
        elif first == 251:
            need(self.capabilities & CAP["local"], "a file that nobody allows")
            self.uploading = True
            self.seen.add("reply.local-file")
        elif self.command == "STMT_PREPARE":
            reader = Reader(body[1:])
            number, columns, parameters = little(reader, 4), little(reader, 2), little(reader, 2)
            self.statements[number] = self.query
            self.result = "OK"
            self.parts = [count for count in (parameters, columns) if count]
            self.next_part()
        elif first == 0:
            self.result = self.result or "OK"
            if self.command == "INIT_DB":
                self.fields["database"] = self.query.split()[1]
            self.finish(self.okay(body) & 8)
        elif first == 254:
            need(self.command in ("DEBUG", "SET_OPTION") and len(body) in (5, 7), "an end of nothing")
            self.report("OK", "ok")
            self.state = "ready"
        else:
            need(len(body) == 1, "a bad column count")
            self.result = self.result or "RESULTSET"
            self.state, self.left, self.after, self.count = "columns", first, "rows", 0
            self.width = first

    uploading = False

    def next_part(self):
        if self.parts:
            self.state, self.left, self.after = "columns", self.parts.pop(0), "part"
        else:
            self.finish()

    def on_columns(self, side, body):
        ends = not self.capabilities & CAP["no-eof"]
        if self.left == 0 or (self.left is None and body[0] == 254):
            need(body[0] == 254 and len(body) == 5 and ends or self.left is None, "no end of the columns")
            status = int.from_bytes(body[3:5], "little")
            if status & 0x40:
                need(self.cursor, "a cursor that nobody asked for")
                self.finish()
                return
            self.closed()
            return
        packet = pymysql.protocol.FieldDescriptorPacket(body, "utf8")
        self.seen.add("type." + TYPES[packet.type_code])
        if self.left is not None:
            self.left -= 1
            if self.left == 0 and not ends:
                self.closed()

    def closed(self):
        if self.after == "part":
            self.next_part()
        elif self.after == "ready":
            self.finish()
        else:
            self.state = self.after

    def on_rows(self, side, body):
        if body[0] == 254 and len(body) < 9:
            if self.capabilities & CAP["no-eof"]:
                status = self.okay(body)
            else:
                need(len(body) == 5, "a bad end")
                status = int.from_bytes(body[3:5], "little")
                self.note(status, 0)
            if self.command == "STMT_FETCH":
                need(status & 0xC0 and self.count == self.fetch, "a cursor that stops early")
                self.seen.add("reply.cursor")
            else:
                self.seen.add("reply.rows" if self.count and not self.binary else "reply.binary-rows" if self.count else "reply.empty")
            self.finish(status & 8)
            return
        self.count += 1
        reader = Reader(body)
        if self.binary:
            need(little(reader, 1) == 0, "a bad row")
            empty = little(reader, 1)
            reader.take(8)
            if empty & 8:
                self.seen.add("reply.null")
            else:
                reader.take(length(reader))
            self.seen.add("reply.binary-rows")
        else:
            for _ in range(self.width):
                if reader.data[reader.place] == 251:
                    reader.take(1)
                    self.seen.add("reply.null")
                else:
                    reader.take(length(reader))
        reader.end("a row")

    def event(self, body):
        reader = Reader(body)
        need(little(reader, 1) == 0, "no event")
        reader.take(4)
        kind = little(reader, 1)
        reader.take(4)
        need(little(reader, 4) == len(body) - 1, "a bad event size")
        reader.take(6)
        self.seen.add("binlog." + EVENTS[kind])


# PostgreSQL

CLIENT = {
    "Q": "Query", "P": "Parse", "B": "Bind", "D": "Describe", "E": "Execute", "S": "Sync", "H": "Flush", "C": "Close",
    "d": "CopyData", "c": "CopyDone", "f": "CopyFail", "F": "FunctionCall", "X": "Terminate",
}
SERVER = {
    "R": "Authentication", "S": "ParameterStatus", "K": "BackendKeyData", "Z": "ReadyForQuery", "T": "RowDescription",
    "D": "DataRow", "C": "CommandComplete", "I": "EmptyQueryResponse", "E": "ErrorResponse", "N": "NoticeResponse",
    "A": "NotificationResponse", "1": "ParseComplete", "2": "BindComplete", "3": "CloseComplete",
    "t": "ParameterDescription", "n": "NoData", "s": "PortalSuspended", "G": "CopyInResponse", "H": "CopyOutResponse",
    "W": "CopyBothResponse", "d": "CopyData", "c": "CopyDone", "V": "FunctionCallResponse", "v": "NegotiateProtocolVersion",
}
OBJECTS = {
    16: "bool", 17: "bytea", 20: "int8", 21: "int2", 23: "int4", 25: "text", 114: "json", 142: "xml", 600: "point",
    700: "float4", 701: "float8", 829: "macaddr", 869: "inet", 1007: "int4[]", 1009: "text[]", 1042: "bpchar", 1043: "varchar",
    1082: "date", 1083: "time", 1114: "timestamp", 1184: "timestamptz", 1186: "interval", 1560: "bit", 1700: "numeric",
    2950: "uuid", 3802: "jsonb", 3904: "int4range",
}


class Postgres:
    def __init__(self, log):
        self.log, self.seen, self.items = log, set(), []
        self.buffers = [b"", b""]
        self.fields = {}
        self.started = False
        self.asked = None
        self.waiting = []
        self.login = []
        self.open = False
        self.block = "I"
        self.statements, self.portals = {}, {}
        self.failed = False
        self.columns = None
        self.over = False
        self.copying = None
        self.simple = None

    inside = trying = welcomed = False

    def run(self, turns):
        for index, (side, _, data) in enumerate(turns):
            self.feed(side, data)
            if self.asked == "tls":
                need(self.buffers == [b"", b""], "bytes before the TLS handshake")
                _, item, inner = FlowSecrets.open_tls(turns[index + 1 :], self.log)
                self.asked, self.inside = None, True
                for side, _, data in inner:
                    self.feed(side, data)
                self.finish()
                return self.seen | {"session.tls"}, [item] + self.items
        self.finish()
        return self.seen, self.items

    def finish(self):
        need(self.buffers == [b"", b""], "an incomplete message")
        for kind, text in self.waiting:
            if kind in "QP":
                self.seen.add("session.dropped")
                self.report(text, None, "unanswered")

    def feed(self, side, data):
        self.buffers[side] += data
        data, place = self.buffers[side], 0
        while place < len(data) and self.asked != "tls":
            need(not self.over, "a message after the end")
            if side and self.asked:
                need(data[place:] in (b"N", b"S"), "a bad answer about encryption")
                if data[place:] == b"S":
                    self.asked = "tls"
                else:
                    self.seen.add(f"session.{'tls' if self.asked == 'SSLRequest' else 'gss'}-declined")
                    self.asked = None
                place += 1
                continue
            start = 0 if side or self.started else -1
            if len(data) - place < 5 + start:
                break
            size = int.from_bytes(data[place + 1 + start : place + 5 + start], "big")
            if len(data) - place < size + 1 + start:
                break
            body = data[place + 5 + start : place + 1 + start + size]
            if start:
                self.startup(Reader(body))
            else:
                mark = chr(data[place])
                name = (SERVER if side else CLIENT).get(mark)
                if not side and mark == "p":
                    self.password(body)
                else:
                    need(name, f"an unknown message {mark}")
                    self.seen.add("message." + name)
                    getattr(self, "server" if side else "client")(mark, Reader(body))
            place += size + 1 + start
        self.buffers[side] = data[place:]

    def startup(self, reader):
        code = reader.number(4)
        if code == 80877102:
            reader.take(8)
            self.seen |= {"message.CancelRequest", "session.cancelled"}
            self.over = True
        elif code in (80877103, 80877104):
            self.asked = "SSLRequest" if code == 80877103 else "GSSENCRequest"
            self.seen.add("message." + self.asked)
        else:
            need(code >> 16 == 3, "another version")
            self.minor = code & 0xFFFF
            self.trying = True
            values = {}
            while reader.data[reader.place]:
                name = zero(reader)
                values[name] = zero(reader)
            self.fields = {"user": values["user"], "database": values["database"]}
            self.replication = values.get("replication")
            self.started = True
            self.seen.add("message.StartupMessage")
        if code >> 16 != 3:
            reader.end("a request")

    def password(self, body):
        kind = self.login[0]
        self.login.append(body)
        if kind == 10:
            self.seen.add("message.SASLInitialResponse" if len(self.login) == 3 else "message.SASLResponse")
            return
        self.seen.add("message.Password")
        if kind == 3:
            need(body == b"secret\0", "a wrong password")
        else:
            inner = hashlib.md5(b"secret" + self.fields["user"].encode()).hexdigest().encode()
            need(body == b"md5" + hashlib.md5(inner + self.login[1]).hexdigest().encode() + b"\0", "a wrong digest")
            self.seen.add("login.md5")

    def authentication(self, reader):
        kind = reader.number(4)
        rest = reader.rest()
        if kind == 0:
            if not self.login:
                self.seen.add("login.trust")
            elif self.login[0] == 3:
                self.seen.add("login.password")
            elif self.login[0] == 10:
                self.check_scram()
            self.open, self.trying = True, False
            self.report("LOGIN", "OK", "ok")
        elif kind in (3, 5, 10):
            need(not self.login, "two logins")
            self.login = [kind, rest]
        else:
            self.login.append(rest)

    def check_scram(self):
        _, offer, first, challenge, last, answer = self.login
        need(offer == b"SCRAM-SHA-256\0\0", "another mechanism")
        inside = Reader(first)
        need(zero(inside) == "SCRAM-SHA-256", "another choice")
        start = inside.vector(4)[3:]
        values = dict(part.split(b"=", 1) for part in challenge.split(b","))
        need(values[b"r"].startswith(start.split(b"r=")[1]), "another nonce")
        salted = hashlib.pbkdf2_hmac("sha256", b"secret", base64.b64decode(values[b"s"]), int(values[b"i"]))
        bare, _, proof = last.rpartition(b",p=")
        message = b",".join((start, challenge, bare))
        key = hmac.digest(salted, b"Client Key", "sha256")
        signature = hmac.digest(hashlib.sha256(key).digest(), message, "sha256")
        need(base64.b64decode(proof) == bytes(a ^ b for a, b in zip(key, signature)), "a wrong proof")
        check = hmac.digest(hmac.digest(salted, b"Server Key", "sha256"), message, "sha256")
        need(answer == b"v=" + base64.b64encode(check), "a server without the password")
        self.seen.add("login.scram-sha-256")

    def report(self, text, response, outcome):
        if not text:
            return
        item = {"kind": "pgsql", "request": text, "outcome": outcome, "fields": self.fields, "inside": self.inside}
        if response is not None:
            item["response"] = response
        self.items.append(item)

    def client(self, mark, reader):
        need(self.open or mark == "X", "a command before the login")
        if mark == "Q":
            text = zero(reader)
            self.waiting.append(("Q", text))
            self.completions = 0
            if text and not text.startswith("START_"):
                self.seen.add("sql." + text.split()[0])
        elif mark == "P":
            name, text = zero(reader), zero(reader)
            reader.take(4 * reader.number(2))
            if any(kind == "P" for kind, _ in self.waiting):
                self.seen.add("query.pipelined")
            self.statements[name] = text
            self.seen.add("sql." + text.split()[0])
            self.waiting.append(("P", text))
        elif mark == "B":
            portal = zero(reader)
            name = zero(reader)
            self.portals[portal] = self.statements.get(name)
            formats = bytes(reader.take(2 * reader.number(2)))
            for _ in range(reader.number(2)):
                reader.vector(4)
            formats += bytes(reader.take(2 * reader.number(2)))
            if any(formats):
                self.seen.add("format.binary")
            self.waiting.append(("B", name))
        elif mark in "DC":
            need(reader.number(1) in b"SP", "an unknown object")
            zero(reader)
            self.waiting.append((mark, ""))
        elif mark == "E":
            portal = zero(reader)
            self.limit = reader.number(4)
            self.waiting.append(("E", self.portals.get(portal)))
        elif mark == "S":
            self.waiting.append(("S", ""))
        elif mark == "X":
            self.over = True
        elif mark in "dcf":
            need(self.copying in ("G", "W"), "data that nobody wants")
            data = reader.rest()
            if self.copying == "W" and mark == "d":
                need(data[:1] == b"r" and len(data) == 34, "a bad status")
                self.seen.add("replication.status")
            reader.take(0)
        elif mark == "F":
            self.waiting.append(("F", f"FUNCTION {reader.number(4)}"))
            reader.rest()
        reader.end("a message")

    def expect(self, *kinds):
        need(self.waiting and self.waiting[0][0] in kinds, f"an answer to nothing, before {self.waiting[:2]}")
        return self.waiting.pop(0)[1]

    def server(self, mark, reader):
        if mark == "R":
            self.authentication(reader)
        elif mark == "S":
            zero(reader), zero(reader)
        elif mark == "K":
            reader.take(8)
        elif mark == "v":
            need(self.minor > 0, "a needless negotiation")
            reader.take(4)
            for _ in range(reader.number(4)):
                zero(reader)
        elif mark == "Z":
            self.ready(chr(reader.number(1)))
        elif mark in "EN":
            values = {}
            while (kind := reader.number(1)) != 0:
                values[chr(kind)] = zero(reader)
            if mark == "E":
                self.error(values)
        elif mark == "A":
            reader.take(4)
            zero(reader), zero(reader)
        elif mark == "T":
            count = reader.number(2)
            self.columns = count
            for _ in range(count):
                zero(reader)
                reader.take(6)
                self.seen.add("type." + OBJECTS[reader.number(4)])
                reader.take(6)
                if reader.number(2):
                    self.seen.add("format.binary")
            if self.waiting[0][0] == "D":
                self.waiting.pop(0)
        elif mark == "D":
            count = reader.number(2)
            need(self.columns is None or count == self.columns, "another number of values")
            for _ in range(count):
                size = reader.number(4)
                if size == 0xFFFFFFFF:
                    self.seen.add("format.null")
                else:
                    reader.take(size)
        elif mark in "CI":
            tag = zero(reader) if mark == "C" else ""
            self.copying = None
            if self.waiting[0][0] == "Q":
                text = self.waiting[0][1]
                self.completions += 1
                if self.completions == 1:
                    self.report(text, tag, "ok")
                    self.done = True
                else:
                    need(text.count(";") >= self.completions - 1, "too many results")
                    self.seen.add("query.several")
                for word, state in (("BEGIN", "T"), ("COMMIT", "I")):
                    if tag == word:
                        self.block = state
                if tag == "ROLLBACK":
                    self.block = "T" if " TO " in text else "I"
            else:
                self.report(self.expect("E"), tag, "ok")
        elif mark == "s":
            need(self.limit > 0, "a portal without a limit")
            self.report(self.expect("E"), "PortalSuspended", "ok")
        elif mark == "1":
            self.report(self.expect("P"), "ParseComplete", "ok")
        elif mark == "2":
            need(self.expect("B") in self.statements, "an unknown statement")
        elif mark == "3":
            self.expect("C")
        elif mark == "t":
            reader.take(4 * reader.number(2))
        elif mark == "n":
            self.expect("D")
        elif mark == "V":
            reader.vector(4)
            self.report(self.expect("F"), "FunctionCallResponse", "ok")
            self.waiting.insert(0, ("S", ""))
        elif mark in "GHW":
            reader.take(1)
            reader.take(2 * reader.number(2))
            self.copying = mark
            if mark == "W":
                need(self.replication == "true", "replication for a normal client")
                self.seen.add("replication.start")
        elif mark in "dc":
            data = reader.rest()
            need(self.copying in ("H", "W"), "data that nobody wants")
            if self.copying == "W" and mark == "d":
                need(data[:1] in (b"w", b"k"), "unknown data")
                self.seen.add("replication.data" if data[:1] == b"w" else "replication.keepalive")
        reader.end("a message")

    done = False
    limit = completions = 0

    def error(self, values):
        self.seen.add("error." + values["C"])
        text = f"{values['S']}: {values['M']}"
        if values["S"] == "FATAL":
            self.over = True
            if not self.open:
                self.seen.add("login.refused")
                need(self.trying, "a refusal before the login")
                self.report("LOGIN", text, "error")
            return
        self.copying = None
        kind, request = self.waiting[0]
        if kind == "B":
            need(request not in self.statements and values["C"] == "26000", "a statement that exists")
            self.report(f"BIND {request}", text, "error")
        if kind in "QP":
            self.waiting.pop(0)
            self.report(request, text, "error")
        if kind == "Q":
            self.done = True
            self.waiting.insert(0, ("Q", request))
        else:
            # The server ignores everything before the next Sync.
            while self.waiting[0][0] != "S":
                kind, request = self.waiting.pop(0)
                if kind == "P":
                    self.report(request, None, "unanswered")
                    self.seen.add("query.skipped")
        if self.block == "T":
            self.block = "E"

    def ready(self, state):
        need(state == self.block, f"the state {state} and not {self.block}")
        self.seen.add({"I": "state.idle", "T": "state.transaction", "E": "state.failed"}[state])
        self.columns = None
        if not self.waiting:
            need(not self.welcomed and not self.done, "a needless message")
            self.welcomed = True
            return
        kind, _ = self.waiting[0]
        if kind == "F":
            raise FlowSecrets.Bad("a call without a result")
        if kind in "QS":
            need(kind == "S" or self.done, "an end before the answer")
            self.waiting.pop(0)
        self.done = False


def check_database(kind, flow, log):
    turns = segments(flow)
    if kind == "redis":
        return check_redis(turns)
    return (MySQL if kind == "mysql" else Postgres)(log).run(turns)
