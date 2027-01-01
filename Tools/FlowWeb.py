"""Read HTTP/2 connections, and report what their bytes prove.

CheckFlows.py uses this module. It shares no code with the generator. hyperframe parses the frames
and hpack decodes the header blocks. Settings, stream states and flow control are checked here.
"""

import re

import hpack
import hyperframe.exceptions
import hyperframe.frame as frames

import FlowSecrets
from FlowSecrets import need

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
SETTINGS = {
    1: "HEADER_TABLE_SIZE", 2: "ENABLE_PUSH", 3: "MAX_CONCURRENT_STREAMS", 4: "INITIAL_WINDOW_SIZE",
    5: "MAX_FRAME_SIZE", 6: "MAX_HEADER_LIST_SIZE", 8: "ENABLE_CONNECT_PROTOCOL", 9: "NO_RFC7540_PRIORITIES",
}
ERRORS = (
    "NO_ERROR PROTOCOL_ERROR INTERNAL_ERROR FLOW_CONTROL_ERROR SETTINGS_TIMEOUT STREAM_CLOSED "
    "FRAME_SIZE_ERROR REFUSED_STREAM CANCEL COMPRESSION_ERROR CONNECT_ERROR ENHANCE_YOUR_CALM "
    "INADEQUATE_SECURITY HTTP_1_1_REQUIRED").split()


class Block:
    """Read the representation of each field, which the decoder does not tell (RFC 7541 section 6)."""

    def __init__(self, data):
        self.data = data
        self.place = 0
        self.seen = set()
        self.kinds = []
        self.resized = False
        while self.place < len(data):
            first = data[self.place]
            if first >> 5 != 1:
                self.kinds.append("stored" if first >> 6 == 1 else "")
            if first & 0x80:
                index = self.number(7)
                self.seen.add("hpack.static" if index < 62 else "hpack.dynamic")
            elif first & 0x40:
                self.literal(6, "hpack.incremental")
            elif first & 0x20:
                need(not self.seen, "a table size after a field")
                self.number(5)
                self.resized = True
            else:
                self.literal(4, "hpack.never-indexed" if first & 0x10 else "hpack.without-indexing")
        need(self.place == len(data), "a header block that ends too early")
        if self.resized:
            self.seen.add("hpack.resize")

    def number(self, bits):
        limit = (1 << bits) - 1
        value = self.data[self.place] & limit
        self.place += 1
        if value == limit:
            shift = 0
            while True:
                byte = self.data[self.place]
                self.place += 1
                value += (byte & 127) << shift
                shift += 7
                if byte < 128:
                    break
        return value

    def literal(self, bits, name):
        self.seen.add(name)
        if not self.number(bits):
            self.string()
        self.string()

    def string(self):
        self.seen.add("hpack.huffman" if self.data[self.place] & 0x80 else "hpack.raw")
        size = self.number(7)
        self.place += size


class Stream:
    def __init__(self, window):
        self.request = self.answer = None
        self.sizes = [0, 0]
        self.ended = [False, False]
        self.window = list(window)
        self.trailers = None
        self.bodies = [b"", b""]
        self.turns = []
        self.interim = []


def check_fields(items, server, first):
    names = [name for name, _ in items]
    need(all(name == name.lower() and name.strip() for name in names), "a field name in capitals")
    special = [name.startswith(":") for name in names]
    need(special == sorted(special, reverse=True), "a pseudo field after others")
    need(not {"connection", "transfer-encoding", "upgrade", "keep-alive"} & set(names), "a field of HTTP/1.1")
    values = dict(items)
    if not first:
        need(not any(special), "pseudo fields in trailers")
    elif server:
        need([name for name in names if name.startswith(":")] == [":status"], "no status")
    elif values[":method"] == "CONNECT" and ":protocol" not in values:
        need(sum(special) == 2 and ":authority" in values, "a bad CONNECT")
    else:
        need({":method", ":scheme", ":path", ":authority"} <= set(names), "an incomplete request")
    return values


def web_facts(stream, seen):
    """What a finished exchange shows, whatever the version."""
    request, answer = stream.request, stream.answer
    seen.add("method." + request[":method"])
    if answer:
        seen.add("status." + answer[":status"])
        if "content-length" in answer and stream.ended[1] and request[":method"] != "HEAD":
            need(int(answer["content-length"]) == stream.sizes[1], "a wrong content-length in an answer")
        if answer[":status"] in ("204", "304") or request[":method"] == "HEAD":
            need(not stream.sizes[1], "a body where none may be")
    if "content-length" in request and stream.ended[0]:
        need(int(request["content-length"]) == stream.sizes[0], "a wrong content-length in a request")
    seen.update(f"status.{code}" for code in stream.interim)
    if stream.trailers:
        seen.add("stream.trailers")
    if request.get("content-type") == "application/grpc":
        need(stream.trailers["grpc-status"] == "0", "no gRPC status")
        counts = [grpc_messages(body) for body in stream.bodies]
        seen.add("grpc.unary" if counts == [1, 1] else "grpc.stream")
    if request.get(":protocol") == "websocket":
        need([body[:1] for body in stream.bodies] == [b"\x81", b"\x81"], "no WebSocket text")
        text, mask = stream.bodies[0][6:11], stream.bodies[0][2:6]
        need(bytes(a ^ mask[i % 4] for i, a in enumerate(text)) == stream.bodies[1][2:7] == b"hello", "no echo")
        seen.add("websocket")


def socket_record(path):
    """What a monitor should say of the WebSockets here, which all end well."""
    return {"kind": "websocket", "request": path, "response": "close 1000 normal closure", "outcome": "ok"}


def grpc_messages(data):
    count = 0
    while data:
        size = int.from_bytes(data[1:5], "big")
        need(data[0] == 0 and len(data) >= 5 + size, "a bad gRPC message")
        data = data[5 + size :]
        count += 1
    return count


class HTTP2:
    def __init__(self, secure):
        self.scheme = "https" if secure else "http"
        self.seen, self.items = set(), []
        self.decoders = [hpack.Decoder(), hpack.Decoder()]
        self.window = [65535, 65535]
        self.first = [65535, 65535]
        self.sizes = [16384, 16384]
        self.streams = {}
        self.buffers = [b"", b""]
        self.started = [False, False]
        self.open_settings = [0, 0]
        self.settings = [{}, {}]
        self.block = None
        self.pings = {}
        self.last = 0
        self.goodbye = []
        self.limit = [None, None]
        self.table = [4096, 4096]
        self.changed = 0

    def run(self, turns):
        for side, data in turns:
            self.buffers[side] += data
            if not side and not self.started[0]:
                need(self.buffers[0].startswith(PREFACE), "no preface")
                self.buffers[0] = self.buffers[0][len(PREFACE) :]
            while len(self.buffers[side]) >= 9:
                head = self.buffers[side][:9]
                try:
                    frame, size = frames.Frame.parse_frame_header(memoryview(head))
                except hyperframe.exceptions.HyperframeError as error:
                    raise FlowSecrets.Bad(f"a bad frame: {error}") from error
                if len(self.buffers[side]) < 9 + size:
                    break
                need(size <= self.sizes[side], "a frame above the limit")
                body, self.buffers[side] = self.buffers[side][9 : 9 + size], self.buffers[side][9 + size :]
                try:
                    frame.parse_body(memoryview(body))
                except hyperframe.exceptions.HyperframeError as error:
                    raise FlowSecrets.Bad(f"a bad frame: {error}") from error
                self.frame(side, frame, body, head)
            need(len(self.buffers[side]) == 0, "a frame across two messages")
        need(self.block is None, "an unfinished header block")
        for number, stream in self.streams.items():
            if stream.request and not getattr(stream, "told", False):
                need(self.goodbye or not stream.answer, "a stream without an end")
                self.tell(stream, "unanswered")
                self.seen.add("connection.error" if self.goodbye else "connection.dropped")
        need(not any(self.open_settings) or not self.started[1] or self.goodbye or "connection.dropped" in self.seen,
             "settings without an answer")
        return self.seen, self.items

    def tell(self, stream, outcome=None):
        request, answer = stream.request, stream.answer
        web_facts(stream, self.seen)
        name = request[":method"] + (f" {request[':path']}" if ":path" in request else "")
        fields = {"host": request[":authority"]}
        if "user-agent" in request:
            fields["user_agent"] = request["user-agent"]
        code = answer and answer[":status"]
        result = {"kind": "http2", "request": name, "fields": fields,
                  "outcome": outcome or ("error" if int(code) >= 400 else "ok")}
        if code:
            result["response"] = code
        self.items.append(result)
        if request.get(":protocol") == "websocket":
            self.items.append(socket_record(request[":path"]))
        stream.told = True

    def frame(self, side, frame, body, head):
        kind = type(frame).__name__
        number = frame.stream_id
        if not self.started[side]:
            need(kind == "SettingsFrame" and "ACK" not in frame.flags, "no settings at the start")
            self.started[side] = True
        need(self.block is None or kind == "ContinuationFrame", "a frame inside a header block")
        if "PADDED" in getattr(frame, "flags", ()):
            self.seen.add("flag.padded")
        getattr(self, "on_" + kind)(side, frame, number, body, head)

    def stream(self, number):
        need(number in self.streams, "a frame of an unknown stream")
        return self.streams[number]

    # Header blocks

    def on_HeadersFrame(self, side, frame, number, body, head):
        self.seen.add("frame.HEADERS")
        if "PRIORITY" in frame.flags:
            self.seen.add("flag.priority")
            need(frame.depends_on != number, "a stream that depends on itself")
        self.block = [side, number, frame.data, "END_STREAM" in frame.flags, None]
        if "END_HEADERS" in frame.flags:
            self.headers()

    def on_PushPromiseFrame(self, side, frame, number, body, head):
        need(side == 1 and self.settings[0].get(2, 1) == 1, "a push that is not allowed")
        self.seen.add("frame.PUSH_PROMISE")
        need(frame.promised_stream_id % 2 == 0 and frame.promised_stream_id not in self.streams, "a bad promise")
        self.block = [side, number, frame.data, False, frame.promised_stream_id]
        if "END_HEADERS" in frame.flags:
            self.headers()

    def on_ContinuationFrame(self, side, frame, number, body, head):
        need(self.block and self.block[:2] == [side, number], "a continuation of nothing")
        self.seen.add("frame.CONTINUATION")
        self.block[2] += frame.data
        if "END_HEADERS" in frame.flags:
            self.headers()

    def headers(self):
        side, number, data, ended, promised = self.block
        self.block = None
        block = Block(data)
        self.seen |= block.seen
        decoder = self.decoders[side]
        before = decoder.header_table._current_size
        items = [(str(name), str(value)) for name, value in decoder.decode(data)]
        need(decoder.header_table.maxsize <= self.table[side], "a table above the limit")
        need(len(items) == len(block.kinds), "another number of fields")
        added = sum(len(name) + len(value) + 32
                    for (name, value), kind in zip(items, block.kinds) if kind == "stored")
        if decoder.header_table._current_size < before + added:
            self.seen.add("hpack.eviction")
        if promised:
            values = check_fields(items, False, True)
            stream = self.streams[promised] = Stream(self.first)
            stream.request, stream.ended[0], stream.pushed = values, True, True
            return
        if [name for name, _ in items].count("cookie") > 1:
            self.seen.add("cookie.crumbs")
        if side == 0:
            if number not in self.streams:
                need(number % 2 == 1 and number > self.last, "a stream number again")
                active = sum(not all(one.ended) and not getattr(one, "told", False) for one in self.streams.values())
                need(active < self.settings[1].get(3, 1 << 31), "too many streams")
                if active:
                    self.seen.add("stream.concurrent")
                self.last = number
                stream = self.streams[number] = Stream(self.first)
                stream.request = check_fields(items, False, True)
                need(":scheme" not in stream.request or stream.request[":scheme"] == self.scheme, "another scheme")
                if ":protocol" in stream.request:
                    need(self.settings[1].get(8) == 1, "an extended CONNECT without permission")
            else:
                self.stream(number).trailers = check_fields(items, False, False)
        else:
            stream = self.stream(number)
            need(not stream.ended[1], "fields after the end")
            values = check_fields(items, True, stream.answer is None)
            if stream.answer is not None:
                need(ended, "trailers without the end")
                stream.trailers = values
            elif values[":status"].startswith("1"):
                stream.interim.append(values[":status"])
                if values[":status"] == "100":
                    need(stream.request["expect"] == "100-continue" and not stream.sizes[0], "an answer to nothing")
            else:
                stream.answer = values
        if ended:
            self.end(side, number)

    def end(self, side, number):
        stream = self.stream(number)
        need(not stream.ended[side], "a second end")
        stream.ended[side] = True
        if side == 1:
            if getattr(stream, "pushed", False):
                self.seen.add("stream.push")
            if not stream.ended[0]:
                stream.early = True
            else:
                self.tell(stream)
        elif stream.ended[1]:
            self.tell(stream)

    # Other frames

    def on_DataFrame(self, side, frame, number, body, head):
        self.seen.add("frame.DATA")
        stream = self.stream(number)
        need(not stream.ended[side], "data after the end")
        need(stream.answer is not None or side == 0, "data before the fields")
        self.window[side] -= len(body)
        stream.window[side] -= len(body)
        need(self.window[side] >= 0 and stream.window[side] >= 0, "data beyond the window")
        stream.sizes[side] += len(frame.data)
        if len(stream.bodies[side]) < 1000:
            stream.bodies[side] += frame.data
        if min(self.window[side], stream.window[side]) == 0:
            self.waits = side
        if len(body) > 16384:
            need(self.changed, "a large frame without permission")
            self.seen.add("settings.changed")
        if "END_STREAM" in frame.flags:
            self.end(side, number)

    waits = None

    def on_WindowUpdateFrame(self, side, frame, number, body, head):
        self.seen.add("frame.WINDOW_UPDATE")
        need(frame.window_increment > 0, "an empty update")
        if self.waits == 1 - side or (number and self.stream(number).window[1 - side] <= 38):
            self.seen.add("flow.blocked")
            self.waits = None
        if number:
            stream = self.stream(number)
            stream.window[1 - side] += frame.window_increment
            stream.overflow = stream.window[1 - side] > 0x7FFFFFFF
        else:
            self.window[1 - side] += frame.window_increment
            need(self.window[1 - side] <= 0x7FFFFFFF, "a window that is too large")

    def on_SettingsFrame(self, side, frame, number, body, head):
        self.seen.add("frame.SETTINGS")
        if "ACK" in frame.flags:
            need(self.open_settings[1 - side] > 0, "an answer to no settings")
            self.open_settings[1 - side] -= 1
            return
        self.open_settings[side] += 1
        if self.settings[side]:
            self.changed += 1
        for name, value in frame.settings.items():
            self.seen.add("setting." + SETTINGS[name])
            self.settings[side][name] = value
            if name == 1:
                self.table[1 - side] = value
                self.decoders[1 - side].max_allowed_table_size = max(value, 4096)
            if name == 4:
                for stream in self.streams.values():
                    stream.window[1 - side] += value - self.first[1 - side]
                self.first[1 - side] = value
            if name == 5:
                need(16384 <= value < 1 << 24, "a bad frame size")
                self.sizes[1 - side] = value

    def on_PingFrame(self, side, frame, number, body, head):
        if "ACK" in frame.flags:
            need(self.pings.pop(frame.opaque_data) == 1 - side, "an answer to no ping")
            self.seen.add("frame.PING")
        else:
            self.pings[frame.opaque_data] = side

    def on_RstStreamFrame(self, side, frame, number, body, head):
        self.seen.update({"frame.RST_STREAM", "error." + ERRORS[frame.error_code]})
        stream = self.stream(number)
        name = ERRORS[frame.error_code]
        if name == "FLOW_CONTROL_ERROR":
            need(stream.overflow, "a correct window that is refused")
        if name == "CANCEL" and not side:
            self.seen.add("stream.push-refused" if getattr(stream, "pushed", False) else "stream.cancelled")
        if name == "REFUSED_STREAM":
            need(not stream.answer, "a refusal after the answer")
            self.seen.add("stream.refused")
        if getattr(stream, "early", False):
            need(name == "NO_ERROR", "an error after a full answer")
            self.seen.add("stream.early-answer")
        self.tell(stream, "error")
        stream.ended = [True, True]

    def on_GoAwayFrame(self, side, frame, number, body, head):
        name = ERRORS[frame.error_code]
        self.seen.update({"frame.GOAWAY", "error." + name})
        need(not self.goodbye or frame.last_stream_id <= self.goodbye[-1], "a later last stream")
        self.goodbye.append(frame.last_stream_id)
        if name == "NO_ERROR" and len(self.goodbye) == 2:
            need(self.goodbye == [0x7FFFFFFF, self.last], "a bad farewell")
            self.seen.add("connection.shutdown")

    def on_PriorityFrame(self, side, frame, number, body, head):
        need(self.settings[1].get(9) is None, "an old priority after its end")
        self.seen.add("frame.PRIORITY")

    def on_AltSvcFrame(self, side, frame, number, body, head):
        need(side == 1 and re.match(rb'h3=":\d+"', frame.field), "a bad service")
        self.seen.add("frame.ALTSVC")

    def on_ExtensionFrame(self, side, frame, number, body, head):
        if frame.type == 0x0C:
            data = body
            while data:
                size = int.from_bytes(data[:2], "big")
                need(data[2 : 2 + size].startswith(b"https://"), "a bad origin")
                data = data[2 + size :]
            self.seen.add("frame.ORIGIN")
        elif frame.type == 0x10:
            need(not side and re.fullmatch(rb"u=[0-7](, i)?", body[4:]), "a bad priority")
            self.seen.add("frame.PRIORITY_UPDATE")
        else:
            self.seen.add("frame.unknown")


def check_http2(flow, log, secure):
    turns = [(int(packet.server), packet.time, packet.payload) for packet in flow.packets if packet.payload]
    if not secure:
        seen, items = HTTP2(False).run(join([(side, data) for side, _, data in turns]))
        return seen | {"start.prior-knowledge"}, items
    _, item, turns = FlowSecrets.open_tls(turns, log)
    need(item["fields"].get("server_name"), "no server name")
    seen, items = HTTP2(True).run(join([(side, data) for side, _, data in turns]))
    return seen | {"start.alpn"}, [item] + [dict(inner, inside=True) for inner in items]


def join(turns):
    """One item for each change of direction."""
    result = []
    for side, data in turns:
        if result and result[-1][0] == side:
            result[-1][1].append(data)
        else:
            result.append((side, [data]))
    return [(side, b"".join(parts)) for side, parts in result]
