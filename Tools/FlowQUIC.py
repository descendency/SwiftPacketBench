"""Read QUIC connections with HTTP/3 or DNS, and report what their bytes prove.

CheckFlows.py uses this module. It shares no code with the generator. The package cryptography opens
the packets, pylsqpack decodes the header fields and dnspython the questions. The rules for packets,
frames, streams, flow control and TLS messages are checked here. A broken rule must lead to the close
code or reset code that the RFC gives for it.
"""

import hashlib
import hmac
import struct

import dns.message
import pylsqpack
from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

import FlowContents
from FlowSecrets import Bad, Reader, expand, mac, need
from FlowWeb import check_fields, socket_record, web_facts

VERSIONS = {1: "QUIC v1", 0x6B3343CF: "QUIC v2"}
SALTS = {
    1: "38762cf7f55934b34d179ae6a4c80cadccbb7f0a", 0x6B3343CF: "0dede3def700a6db819381be6e269dcbf9bd2ed9",
}
RETRY = {
    1: ("be0c690b9f66575a1d766b54e368c84e", "461599d35d632bf2239825bb"),
    0x6B3343CF: ("8fb4b01b56ac48e260fbcbcead7ccc92", "d86969bc2d7c6d9990efb04a"),
}
SUITES = {
    0x1301: ("TLS_AES_128_GCM_SHA256", 16, "sha256", "aes-128-gcm"),
    0x1302: ("TLS_AES_256_GCM_SHA384", 32, "sha384", "aes-256-gcm"),
    0x1303: ("TLS_CHACHA20_POLY1305_SHA256", 32, "sha256", "chacha20"),
}
GROUPS = {
    23: ("secp256r1", 65, 65), 24: ("secp384r1", 97, 97), 29: ("x25519", 32, 32),
    0x11EC: ("x25519-mlkem768", 1216, 1120),
}
PARAMETERS = {
    0: "original_destination_connection_id", 1: "max_idle_timeout", 2: "stateless_reset_token",
    3: "max_udp_payload_size", 4: "initial_max_data", 5: "initial_max_stream_data_bidi_local",
    6: "initial_max_stream_data_bidi_remote", 7: "initial_max_stream_data_uni", 8: "initial_max_streams_bidi",
    9: "initial_max_streams_uni", 10: "ack_delay_exponent", 11: "max_ack_delay",
    12: "disable_active_migration", 13: "preferred_address", 14: "active_connection_id_limit",
    15: "initial_source_connection_id", 16: "retry_source_connection_id", 17: "version_information",
    32: "max_datagram_frame_size", 0x2AB2: "grease_quic_bit",
}
FRAMES = (
    "PADDING PING ACK ACK_ECN RESET_STREAM STOP_SENDING CRYPTO NEW_TOKEN STREAM STREAM STREAM STREAM STREAM "
    "STREAM STREAM STREAM MAX_DATA MAX_STREAM_DATA MAX_STREAMS MAX_STREAMS DATA_BLOCKED STREAM_DATA_BLOCKED "
    "STREAMS_BLOCKED STREAMS_BLOCKED NEW_CONNECTION_ID RETIRE_CONNECTION_ID PATH_CHALLENGE PATH_RESPONSE "
    "CONNECTION_CLOSE CONNECTION_CLOSE HANDSHAKE_DONE").split()
ERRORS = (
    "NO_ERROR INTERNAL_ERROR CONNECTION_REFUSED FLOW_CONTROL_ERROR STREAM_LIMIT_ERROR STREAM_STATE_ERROR "
    "FINAL_SIZE_ERROR FRAME_ENCODING_ERROR TRANSPORT_PARAMETER_ERROR CONNECTION_ID_LIMIT_ERROR "
    "PROTOCOL_VIOLATION INVALID_TOKEN APPLICATION_ERROR").split()
ALERTS = {40: "handshake_failure", 42: "bad_certificate", 120: "no_application_protocol"}
WEB_ERRORS = ["H3_" + name for name in (
    "NO_ERROR GENERAL_PROTOCOL_ERROR INTERNAL_ERROR STREAM_CREATION_ERROR CLOSED_CRITICAL_STREAM "
    "FRAME_UNEXPECTED FRAME_ERROR EXCESSIVE_LOAD ID_ERROR SETTINGS_ERROR MISSING_SETTINGS REQUEST_REJECTED "
    "REQUEST_CANCELLED REQUEST_INCOMPLETE MESSAGE_ERROR CONNECT_ERROR VERSION_FALLBACK").split()]
HEADER_ERRORS = ["QPACK_DECOMPRESSION_FAILED", "QPACK_ENCODER_STREAM_ERROR", "QPACK_DECODER_STREAM_ERROR"]
# Errors that a peer may report without a visible reason.
FREE = {
    "NO_ERROR", "INTERNAL_ERROR", "CONNECTION_REFUSED", "APPLICATION_ERROR", "INVALID_TOKEN", "H3_NO_ERROR",
    "H3_GENERAL_PROTOCOL_ERROR", "H3_INTERNAL_ERROR", "H3_EXCESSIVE_LOAD", "H3_REQUEST_REJECTED",
    "H3_REQUEST_CANCELLED", "H3_CONNECT_ERROR", "H3_VERSION_FALLBACK",
}
SETTINGS = {
    1: "QPACK_MAX_TABLE_CAPACITY", 6: "MAX_FIELD_SECTION_SIZE", 7: "QPACK_BLOCKED_STREAMS",
    8: "ENABLE_CONNECT_PROTOCOL", 0x33: "H3_DATAGRAM",
}
INITIAL, EARLY, HANDSHAKE, RETRY_TYPE, SHORT = range(5)
SPACE = {INITIAL: 0, EARLY: 2, HANDSHAKE: 1, SHORT: 2}


def web_error(code):
    return HEADER_ERRORS[code - 0x200] if code >= 0x200 else WEB_ERRORS[code - 0x100]


def varint(reader):
    first = reader.number(1)
    value = first & 63
    for _ in range((1 << (first >> 6)) - 1):
        value = value << 8 | reader.number(1)
    return value


def messages(data):
    """TLS handshake messages, whole ones only."""
    result = []
    while len(data) >= 4 and len(data) >= 4 + int.from_bytes(data[1:4], "big"):
        size = 4 + int.from_bytes(data[1:4], "big")
        result.append((data[0], data[4:size], data[:size]))
        data = data[size:]
    return result, data


def extensions(reader):
    result = {}
    inside = Reader(reader.vector(2))
    while inside:
        kind = inside.number(2)
        need(kind not in result, "an extension twice")
        result[kind] = inside.vector(2)
    return result


class Protection:
    def __init__(self, version, suite, secret, header=None):
        self.version, self.suite, self.secret = version, suite, secret
        _, size, name, _ = SUITES[suite]
        self.prefix = b"quicv2 " if version != 1 else b"quic "
        key = expand(name, secret, self.prefix + b"key", b"", size)
        self.iv = int.from_bytes(expand(name, secret, self.prefix + b"iv", b"", 12), "big")
        self.header = header or expand(name, secret, self.prefix + b"hp", b"", size)
        self.cipher = ChaCha20Poly1305(key) if suite == 0x1303 else AESGCM(key)

    def mask(self, sample):
        if self.suite == 0x1303:
            return Cipher(algorithms.ChaCha20(self.header, sample), None).encryptor().update(bytes(5))
        return Cipher(algorithms.AES(self.header), modes.ECB()).encryptor().update(sample)[:5]

    def update(self):
        name = SUITES[self.suite][2]
        secret = expand(name, self.secret, self.prefix + b"ku", b"", len(self.secret))
        return Protection(self.version, self.suite, secret, self.header)


class Fields:
    """The representation of each field line (RFC 9204 section 4.5)."""

    def __init__(self, data):
        self.data, self.place, self.seen = data, 0, set()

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

    def string(self, bits=7):
        self.seen.add("qpack.huffman" if self.data[self.place] >> bits & 1 else "qpack.raw")
        size = self.number(bits)
        self.place += size

    def section(self):
        required = self.number(8)
        self.number(7)
        while self.place < len(self.data):
            first = self.data[self.place]
            if first & 0x80:
                self.seen.add("qpack.static" if first & 0x40 else "qpack.dynamic")
                self.number(6)
            elif first & 0x40:
                self.seen.add("qpack.name-reference")
                if first & 0x20:
                    self.seen.add("qpack.never-indexed")
                self.number(4)
                self.string()
            elif first & 0x20:
                self.seen.add("qpack.literal")
                if first & 0x10:
                    self.seen.add("qpack.never-indexed")
                self.string(3)
                self.string()
            elif first & 0x10:
                self.seen.add("qpack.post-base")
                self.number(4)
            else:
                raise Bad("a post-base name reference")
        return required > 0

    def instructions(self):
        """Returns the number of new entries."""
        count = 0
        while self.place < len(self.data):
            first = self.data[self.place]
            if first & 0x80:
                self.seen.add("qpack.insert.name-reference")
                self.number(6)
                self.string()
            elif first & 0x40:
                self.seen.add("qpack.insert.literal")
                self.string(5)
                self.string()
            elif first & 0x20:
                self.seen.add("qpack.capacity")
                self.number(5)
                count -= 1
            else:
                self.seen.add("qpack.duplicate")
                self.number(5)
            count += 1
        return count


class Half:
    """What one side has sent on one stream."""

    def __init__(self):
        self.size, self.ended, self.reset = 0, False, False
        self.buffer = bytearray()
        self.kind = None


class Exchange:
    def __init__(self):
        self.request = self.answer = self.trailers = None
        self.sizes, self.ended = [0, 0], [False, False]
        self.bodies, self.interim = [b"", b""], []
        self.pushed = False


class QUIC:
    def __init__(self, log):
        self.seen, self.fields = set(), {}
        self.log = {}
        for line in log:
            label, random, secret = line.split()
            self.log[label, random] = bytes.fromhex(secret)
        self.version = None
        self.amount = [0, 0]
        self.first_hello = None
        self.outcome = None
        self.negotiated = self.retried = False
        self.restart()
        # Streams
        self.streams = {}
        self.limits = [{}, {}]
        self.total = [0, 0]
        self.stream_limits = [{}, {}]
        self.fault = None
        self.stream_faults = {}
        self.closed = None
        self.challenge = None
        self.phase = [0, 0]
        self.spin = [0, 0]
        self.last_side = 0
        self.expects_update = False
        self.new_ids = [{}, {}]
        self.retired = set()
        self.stops = set()
        # HTTP/3
        self.web, self.questions = {}, []
        self.pushes = {}
        self.settings = [None, None]
        self.decoders = [pylsqpack.Decoder(0, 0), pylsqpack.Decoder(0, 0)]
        self.sections = [{}, {}]
        self.inserted = [0, 0]
        self.max_push = -1
        self.goodbye = []
        self.cancelled = set()
        self.confirmed = False

    def restart(self):
        self.keys = {}
        self.received = [[set(), set()], [set(), set()], [set(), set()]]
        self.crypto = {}
        self.parsed = {}
        self.transcript = b""
        self.hello = self.answer = None
        self.retry_request = False
        self.original = self.server_id = self.client_id = None
        self.retry_id = None
        self.token = b""
        self.finished = [False, False]

    # Packets

    def initial_keys(self, identifier):
        secret = mac("sha256", bytes.fromhex(SALTS[self.version]), identifier)
        for side, label in enumerate((b"client in", b"server in")):
            self.keys[INITIAL, side] = Protection(self.version, 0x1301, expand("sha256", secret, label, b"", 32))

    def datagram(self, side, data):
        need(self.closed is None, "a packet after the end")
        self.amount[side] += len(data)
        if side and not self.finished[0]:
            need(self.amount[1] <= 3 * self.amount[0], "too many bytes before the address is known")
        self.changes = []
        kinds = []
        place = 0
        while place < len(data):
            kind, place = self.packet(side, data, place)
            kinds.append(kind)
        if len(kinds) > 1:
            self.seen.add("packet.coalesced")
        if INITIAL in kinds and (not side or self.asks):
            need(len(data) >= 1200, "a small datagram with an Initial packet")
        need(len(data) <= 1200 or kinds == ["negotiation"], "a large datagram")
        self.last_side = side

    asks = False

    def packet(self, side, data, start):
        reader = Reader(data[start:])
        first = reader.number(1)
        if not first & 0x80:
            return SHORT, self.short(side, data, start)
        version = reader.number(4)
        target, source = reader.vector(1), reader.vector(1)
        if version == 0:
            need(side == 1 and start == 0 and target == self.client_id and source == self.original, "a bad negotiation")
            offers = [reader.number(4) for _ in range(len(reader.data[reader.place :]) // 4)]
            need(1 in offers and self.version not in offers, "a needless negotiation")
            need(any(value & 0x0F0F0F0F == 0x0A0A0A0A for value in offers), "no reserved version")
            self.seen.add("packet.version-negotiation")
            self.restart()
            self.version, self.negotiated = None, True
            return "negotiation", len(data)
        need(first & 0x40 and version in VERSIONS, "a bad long header")
        kind = first >> 4 & 3
        if version != 1:
            kind = (kind - 1) % 4
            self.seen.add("version.2")
        if self.version is None:
            need(kind == INITIAL and not side and len(target) >= 8, "a bad first packet")
            self.version, self.original, self.client_id = version, target, source
            self.initial_keys(target)
        need(version == self.version, "another version")
        if kind == RETRY_TYPE:
            need(side == 1 and not self.retried and target == self.client_id and source != self.original, "a bad Retry")
            whole = data[start:]
            key, nonce = map(bytes.fromhex, RETRY[version])
            AESGCM(key).decrypt(nonce, whole[-16:], bytes([len(self.original)]) + self.original + whole[:-16])
            self.token = whole[reader.place : -16]
            self.retried = True
            self.retry_id = self.server_id = source
            self.initial_keys(source)
            self.received[0][0] = set()
            self.repeat = True
            self.seen.add("packet.retry")
            return kind, len(data)
        if side:
            need(target == self.client_id, "an unknown client")
            if self.answered is False:
                self.server_id, self.answered = source, True
            need(source == self.server_id, "another server ID")
        else:
            need(source == self.client_id, "another client ID")
            need(target == (self.original if kind == EARLY and not self.retried else self.server_id or self.original),
                 "an unknown server")
        if kind == INITIAL:
            token = reader.take(varint(reader))
            if token and token != self.token:
                need(not self.token and not self.retried and not side, "another token")
                self.token = token
                self.strange_token = True
            need(side or token == self.token, "no token")
            need(not (side and token), "a token from the server")
        size = varint(reader)
        end = start + reader.place + size
        need(end <= len(data), "a packet ends early")
        self.seen.add(["packet.initial", "packet.0-rtt", "packet.handshake"][kind])
        self.open(side, kind, data, start, start + reader.place, end)
        return kind, end

    answered = False
    strange_token = False
    repeat = False

    def short(self, side, data, start):
        client = side == 0
        if not client and self.keys.get((SHORT, 1)) and data[-16:] == self.parameters[1][2] and not self.valid(data, start):
            need(start == 0 and len(data) >= 21, "a small reset")
            self.seen.add("packet.stateless-reset")
            self.closed = "reset"
            return len(data)
        size = 8 if client else len(self.client_id)
        target = data[start + 1 : start + 1 + size]
        if client:
            if target != self.server_id:
                need(target in self.new_ids[1], "an unknown server ID")
                self.server_id = target
                self.seen.add("path.new-id")
        else:
            if target != self.client_id:
                need(target in self.new_ids[0], "an unknown client ID")
                self.client_id = target
        self.seen.add("packet.1-rtt")
        self.open(side, SHORT, data, start, start + 1 + size, len(data))
        return len(data)

    def valid(self, data, start):
        return len(self.client_id) and data[start + 1 : start + 1 + len(self.client_id)] == self.client_id

    def open(self, side, kind, data, start, place, end):
        if kind == EARLY and (EARLY, 0) not in self.keys:
            secret = self.log["CLIENT_EARLY_TRAFFIC_SECRET", self.hello["random"].hex()]
            # The suite of the earlier session is also the one of this session.
            for suite in SUITES:
                if SUITES[suite][2] == {32: "sha256", 48: "sha384"}[len(secret)]:
                    self.keys[EARLY, 0] = Protection(self.version, suite, secret)
                    if self.try_open(self.keys[EARLY, 0], data, start, place, end):
                        break
        need((kind, side) in self.keys, "a packet without keys")
        keys = self.keys[kind, side]
        mask = keys.mask(data[place + 4 : place + 20])
        first = data[start] ^ (mask[0] & (0x1F if kind == SHORT else 0x0F))
        need(not first & (0x18 if kind == SHORT else 0x0C), "reserved bits")
        phase = first >> 2 & 1
        if kind == SHORT and phase != self.phase[side]:
            need(self.confirmed and self.received[2][1 - side], "an early key update")
            need(side == 0 or self.phase[0] == phase, "an answer in new keys to nothing")
            keys = self.keys[kind, side] = keys.update()
            self.phase[side] = phase
            self.seen.add("key-update")
        opened = self.try_open(keys, data, start, place, end)
        need(opened, "a packet that cannot be opened")
        number, payload = opened
        known = self.received[SPACE[kind]][side]
        need(not known or number > max(known), "a packet number again")
        known.add(number)
        if kind == SHORT:
            spin = first >> 5 & 1
            if side:
                need(spin == self.spin[0], "a server that changes the spin bit")
            else:
                need(spin == self.spin[0] ^ (self.last_side == 1 and bool(self.received[2][1])), "a wrong spin bit")
                self.spin[0] = spin
            if spin:
                self.seen.add("header.spin")
        need(payload, "an empty packet")
        self.frames(side, kind, Reader(payload), number)

    def try_open(self, keys, data, start, place, end):
        mask = keys.mask(data[place + 4 : place + 20])
        first = data[start] ^ (mask[0] & (0x1F if data[start] < 128 else 0x0F))
        size = (first & 3) + 1
        number = bytes(a ^ b for a, b in zip(data[place : place + size], mask[1:]))
        header = bytes([first]) + data[start + 1 : place] + number
        number = int.from_bytes(number, "big")
        try:
            return number, keys.cipher.decrypt(
                (keys.iv ^ number).to_bytes(12, "big"), data[place + size : end], header)
        except InvalidTag:
            return None

    # Frames

    def frames(self, side, level, reader, number):
        self.asks = False
        while reader:
            kind = varint(reader)
            if kind in (0x30, 0x31):
                name = "DATAGRAM"
                need(self.parameters[1 - side].get(32), "a datagram without permission")
            elif kind >= len(FRAMES):
                self.fault = self.fault or "FRAME_ENCODING_ERROR"
                self.fault_frame = kind
                return
            else:
                name = FRAMES[kind]
            if level in (INITIAL, HANDSHAKE):
                need(name in ("PADDING", "PING", "ACK", "CRYPTO", "CONNECTION_CLOSE") and kind != 0x1D,
                     f"{name} during the handshake")
            if level == EARLY:
                need(name not in ("ACK", "CRYPTO", "NEW_TOKEN", "HANDSHAKE_DONE", "PATH_RESPONSE"), f"{name} too early")
            if name not in ("ACK", "PADDING", "CONNECTION_CLOSE"):
                self.asks = True
            self.seen.add("frame." + name)
            getattr(self, "on_" + name)(side, level, kind, reader)

    def on_PADDING(self, side, level, kind, reader):
        rest = reader.data[reader.place :]
        reader.take(len(rest) - len(rest.lstrip(b"\0")))

    def on_PING(self, *_):
        pass

    def on_ACK(self, side, level, kind, reader):
        largest, _, ranges, first = (varint(reader) for _ in range(4))
        need(ranges == 0, "a gap where nothing was lost")
        known = self.received[SPACE[level]][1 - side]
        need(largest in known and all(number in known for number in range(largest - first, largest + 1)),
             "an acknowledgment of a packet that never came")
        if level == SHORT and side and self.early_numbers and self.early_numbers <= known:
            need(largest - first <= min(self.early_numbers), "early data without an answer")

    early_numbers = frozenset()

    def on_CRYPTO(self, side, level, kind, reader):
        offset = varint(reader)
        data = reader.take(varint(reader))
        old = self.crypto.setdefault((level, side), bytearray())
        if offset < len(old):
            need(old[offset : offset + len(data)] == data, "other bytes in a repeated handshake")
            if not self.repeat:
                self.probes = True
            return
        need(offset == len(old), "a gap in the handshake")
        old += data
        parsed = self.parsed.get((level, side), 0)
        items, _ = messages(bytes(old[parsed:]))
        for message, body, whole in items:
            self.parsed[level, side] = self.parsed.get((level, side), 0) + len(whole)
            self.message(side, level, message, body, whole)

    probes = False

    def on_NEW_TOKEN(self, side, level, kind, reader):
        need(side == 1 and reader.take(varint(reader)), "a bad token")

    def on_HANDSHAKE_DONE(self, side, level, kind, reader):
        if not side:
            self.break_rule("PROTOCOL_VIOLATION", kind)
            return
        need(self.finished[0], "an end before the client has finished")
        self.confirmed = True

    def on_CONNECTION_CLOSE(self, side, level, kind, reader):
        code = varint(reader)
        frame = varint(reader) if kind == 0x1C else None
        need(not reader.take(varint(reader)), "a reason")
        if kind == 0x1D:
            name = "DOQ_NO_ERROR" if self.doq and code == 0 else web_error(code)
            if not self.doq:
                self.seen.add("error." + name)
        elif code >= 0x100:
            name = ALERTS[code - 0x100]
            self.seen |= {"close.CRYPTO_ERROR", "alert." + name}
        else:
            name = ERRORS[code]
            self.seen.add("close." + name)
        if self.fault:
            need(name == self.fault, f"{name} after {self.fault}")
            need(frame is None or frame == self.fault_frame, "another frame in the close")
        else:
            need(name in FREE or code >= 0x100 or name == "DOQ_NO_ERROR", f"{name} without a cause")
        if name == "INVALID_TOKEN":
            need(self.strange_token, "a good token refused")
        self.closed = name
        self.closed_level = level
        self.closed_side = side

    fault_frame = None

    def break_rule(self, name, frame=None):
        self.fault = self.fault or name
        self.fault_frame = frame

    def on_NEW_CONNECTION_ID(self, side, level, kind, reader):
        number, before = varint(reader), varint(reader)
        identifier, token = reader.vector(1), reader.take(16)
        first = 1 if side and 13 in self.parameters[1] else 0
        need(number == first + len(self.new_ids[side]) + 1 and before == 0 and len(identifier) == 8, "a bad new ID")
        need(self.client_id or side, "new IDs for a side without one")
        self.new_ids[side][identifier] = number
        if 1 + len(self.new_ids[side]) > self.parameters[1 - side].get(14, 2):
            self.break_rule("CONNECTION_ID_LIMIT_ERROR", kind)

    def on_RETIRE_CONNECTION_ID(self, side, level, kind, reader):
        number = varint(reader)
        current = self.client_id if side else self.server_id
        need((side, number) not in self.retired and number == 0 and current in self.new_ids[1 - side], "a bad retirement")
        self.retired.add((side, number))

    def on_PATH_CHALLENGE(self, side, level, kind, reader):
        self.challenge = (side, reader.take(8))

    def on_PATH_RESPONSE(self, side, level, kind, reader):
        need(self.challenge == (1 - side, reader.take(8)), "an answer to no challenge")

    def on_DATAGRAM(self, side, level, kind, reader):
        data = Reader(reader.take(varint(reader)) if kind == 0x31 else reader.rest())
        stream, context = 4 * varint(data), varint(data)
        need(self.web[stream].request.get(":protocol") == "connect-udp" and context == 0, "a datagram of nothing")
        need(self.settings[1].get(0x33) == self.settings[0].get(0x33) == 1, "datagrams without the setting")
        self.seen.add("tunnel.udp")

    # Limits and streams

    def limit(self, side, stream):
        """What `side` may send on a stream, by the parameters of the other side."""
        mine = (stream & 1) == side
        key = 7 if stream & 2 else 6 if mine else 5
        return self.stream_limits[side].get(stream, self.parameters[1 - side][key])

    def on_MAX_DATA(self, side, level, kind, reader):
        value = varint(reader)
        need(value > self.limits[1 - side]["data"], "a limit that does not grow")
        self.limits[1 - side]["data"] = value

    def on_MAX_STREAM_DATA(self, side, level, kind, reader):
        stream, value = varint(reader), varint(reader)
        need(value > self.limit(1 - side, stream), "a limit that does not grow")
        self.stream_limits[1 - side][stream] = value

    def on_MAX_STREAMS(self, side, level, kind, reader):
        value = varint(reader)
        need(kind == 0x12 and side == 1 and value > self.limits[0]["streams"], "a limit that does not grow")
        self.limits[0]["streams"] = value

    def on_DATA_BLOCKED(self, side, level, kind, reader):
        need(varint(reader) == self.limits[side]["data"] == self.total[side], "a side that is not blocked")

    def on_STREAM_DATA_BLOCKED(self, side, level, kind, reader):
        stream, value = varint(reader), varint(reader)
        need(value == self.limit(side, stream) == self.streams[stream][side].size, "a stream that is not blocked")

    def on_STREAMS_BLOCKED(self, side, level, kind, reader):
        opened = len([number for number in self.streams if number & 3 == 0])
        need(varint(reader) == self.limits[side]["streams"] == opened, "a side that is not blocked")

    def on_RESET_STREAM(self, side, level, kind, reader):
        stream, code, size = varint(reader), varint(reader), varint(reader)
        half = self.streams[stream][side]
        need(size == half.size and not half.reset and not half.ended, "a bad reset")
        half.reset = True
        name = web_error(code)
        self.seen.add("error." + name)
        fault = self.stream_faults.pop(stream, None)
        need(fault == name if fault else name in FREE, f"a reset with {name} after {fault}")
        if name == "H3_REQUEST_REJECTED":
            need(side == 1 and not self.web[stream].answer, "a refusal after the answer")
            self.seen.add("stream.refused")
        if name == "H3_REQUEST_CANCELLED":
            need((1 - side, stream) in self.stops, "a reset that nobody wanted")
            self.seen.add("stream.cancelled")
        if name == "H3_NO_ERROR" and side == 0 and self.web[stream].ended[1]:
            self.seen.add("stream.early-answer")
        if name == "H3_CONNECT_ERROR":
            need(self.web[stream].request[":method"] == "CONNECT", "a tunnel error without a tunnel")

    def on_STOP_SENDING(self, side, level, kind, reader):
        stream, code = varint(reader), varint(reader)
        need(stream in self.streams, "a stop for nothing")
        web_error(code)
        self.stops.add((side, stream))

    def on_STREAM(self, side, level, kind, reader):
        stream = varint(reader)
        offset = varint(reader) if kind & 4 else 0
        data = reader.take(varint(reader)) if kind & 2 else reader.rest()
        if stream & 3 == 3 - 2 * side:
            self.break_rule("STREAM_STATE_ERROR", kind)
            return
        if stream & 1 == side and stream >> 2 >= self.limits[side]["streams" if not stream & 2 else "uni"]:
            self.break_rule("STREAM_LIMIT_ERROR", kind)
            return
        if offset + len(data) > self.limit(side, stream):
            self.break_rule("FLOW_CONTROL_ERROR", kind)
            return
        if stream not in self.streams:
            need(stream & 1 == side, "an answer on a new stream")
            self.streams[stream] = [Half(), Half()]
        half = self.streams[stream][side]
        if half.ended and offset + len(data) > half.size:
            self.break_rule("FINAL_SIZE_ERROR", kind)
            return
        need(not half.ended and not half.reset and offset == half.size, "a gap in a stream")
        half.size += len(data)
        self.total[side] += len(data)
        need(self.total[side] <= self.limits[side]["data"], "data beyond the limit of the connection")
        half.ended = bool(kind & 1)
        if level == EARLY and self.answer is None:
            self.waiting.append((side, stream, data, half.ended))
        else:
            self.deliver(side, stream, data, half.ended)

    def deliver(self, side, stream, data, ended):
        half = self.streams[stream][side]
        half.buffer += data
        if self.doq:
            self.question(side, stream, half, ended)
        else:
            self.web_data(side, stream, half, ended)

    # TLS

    def message(self, side, level, kind, body, whole):
        reader = Reader(body)
        if kind == 1:
            need(level == INITIAL and side == 0, "a ClientHello at a wrong place")
            self.client_hello(reader, whole)
        elif kind == 2:
            need(level == INITIAL and side == 1, "a ServerHello at a wrong place")
            self.server_hello(reader, whole)
        elif kind == 4:
            need(level == SHORT and side and self.finished[0], "a ticket too early")
            lifetime, _ = reader.number(4), reader.number(4)
            need(lifetime <= 604800 and reader.vector(1) is not None and reader.vector(2), "a bad ticket")
            early = extensions(reader)
            need(early.get(42) == b"\xff" * 4, "a ticket with a size for early data")
            self.seen.add("ticket.new")
            return
        else:
            need(level == HANDSHAKE, "a message outside the handshake")
            if kind == 8:
                values = extensions(reader)
                need(Reader(values[16]).vector(2)[1:] == self.alpn, "another protocol")
                self.read_parameters(1, values[57])
                self.early_accepted = 42 in values
            elif kind == 11:
                need(reader.vector(1) == b"", "a context")
                chain = Reader(reader.vector(3))
                leaf = x509.load_der_x509_certificate(chain.vector(3))
                extra = extensions(Reader(struct.pack("!H", len(part := chain.vector(2))) + part))
                if side:
                    self.hidden = {"certificate": hashlib.sha256(leaf.public_bytes(Encoding.DER)).hexdigest(),
                                   "subject": leaf.subject.rfc4514_string(), "issuer": leaf.issuer.rfc4514_string()}
                    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                    need(self.fields["server_name"] in names.get_values_for_type(x509.DNSName), "another name")
                    parent = x509.load_der_x509_certificate(chain.vector(3))
                    if 5 in extra:
                        status = Reader(extra[5])
                        need(status.number(1) == 1, "an unknown status type")
                        self.hidden["ocsp"] = FlowContents.stapled(status.vector(3), [leaf, parent])
                        self.seen.add("certificate.ocsp-stapling")
                    self.seen.add("handshake.full")
                else:
                    need(self.asked, "a certificate that nobody wants")
                    self.seen.add("certificate.client")
            elif kind == 13:
                need(reader.vector(1) == b"" and 13 in extensions(reader), "a bad question")
                self.asked = True
            elif kind == 15:
                need(reader.number(2) in (0x0403, 0x0804) and reader.vector(2), "a bad signature")
            elif kind == 20:
                name = SUITES[self.suite][2]
                secret = self.keys[HANDSHAKE, side].secret
                key = expand(name, secret, b"finished", b"", len(secret))
                need(mac(name, key, hashlib.new(name, self.transcript).digest()) == body, "a wrong Finished")
                self.finished[side] = True
                if side:
                    self.certificate_known = True
                    self.application_keys()
            else:
                raise Bad(f"an unknown message {kind}")
        self.transcript += whole
        if kind != 20:
            reader.end("a message")

    asked = early_accepted = False

    def application_keys(self):
        for side, label in enumerate(("CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0")):
            secret = self.log.get((label, self.hello["random"].hex()))
            if secret:
                self.keys[SHORT, side] = Protection(self.version, self.suite, secret)

    def client_hello(self, reader, whole):
        second = self.hello is not None
        need(not second or self.retry_request, "a second ClientHello")
        need(reader.number(2) == 0x303, "a bad version")
        random = reader.take(32)
        need(reader.vector(1) == b"", "a session ID in QUIC")
        suites = Reader(reader.vector(2))
        suites = [suites.number(2) for _ in range(len(suites.data) // 2)]
        need(reader.vector(1) == b"\0", "compression")
        values = extensions(reader)
        groups = Reader(values[10][2:])
        groups = [groups.number(2) for _ in range(len(groups.data) // 2)]
        shares = {}
        inside = Reader(Reader(values[51]).vector(2))
        while inside:
            group = inside.number(2)
            shares[group] = inside.vector(2)
            need(len(shares[group]) == GROUPS[group][1], "a bad share")
        need(set(shares) <= set(groups) and values[43] == b"\2\3\4", "a bad offer")
        name = Reader(Reader(values[0]).vector(2))
        need(name.number(1) == 0, "no host name")
        self.alpn = Reader(Reader(values[16]).vector(2)).vector(1)
        self.doq = self.alpn == b"doq"
        if second:
            need(random == self.hello["random"] and values[44] == self.cookie and list(shares) == [self.wanted],
                 "a wrong second ClientHello")
            self.seen.add("handshake.hello-retry")
        self.hello = {"random": random, "suites": suites, "shares": shares}
        self.offers_early = 42 in values
        self.read_parameters(0, values[57])
        if self.first_hello is None or self.negotiated:
            numbers = ["771"] + ["-".join(map(str, item)) for item in (suites, values, groups)] + [""]
            self.fields.update(
                server_name=name.vector(2).decode(), next_protocol=self.alpn.decode(),
                ja3=hashlib.md5(",".join(numbers).encode()).hexdigest())
            self.first_hello = whole
        if 41 in values:
            need(list(values)[-1] == 41, "a key that is not last")
            keys = Reader(values[41])
            identity = Reader(keys.vector(2))
            need(identity.vector(2), "no ticket")
            identity.take(4)
            binder = Reader(keys.vector(2)).vector(1)
            need(len(binder) in (32, 48), "a bad binder")
            self.resumes = True

    resumes = offers_early = doq = False

    def server_hello(self, reader, whole):
        need(reader.number(2) == 0x303, "a bad version")
        random = reader.take(32)
        need(reader.vector(1) == b"", "a session ID in QUIC")
        self.suite = reader.number(2)
        need(self.suite in self.hello["suites"] and reader.number(1) == 0, "a suite that nobody offered")
        values = extensions(reader)
        need(values[43] == b"\3\4", "another version of TLS")
        name = SUITES[self.suite][2]
        if random == hashlib.sha256(b"HelloRetryRequest").digest():
            need(not self.retry_request, "two retries")
            self.retry_request = True
            self.cookie, self.wanted = values[44], int.from_bytes(values[51], "big")
            need(self.wanted not in self.hello["shares"], "a needless retry")
            digest = hashlib.new(name, self.transcript).digest()
            self.transcript = b"\xfe\0\0" + bytes([len(digest)]) + digest
            return
        share = Reader(values[51])
        group = share.number(2)
        need(group in self.hello["shares"] and len(share.vector(2)) == GROUPS[group][2], "a bad share")
        self.answer = random
        ids = "-".join(map(str, values))
        self.fields.update(
            cipher=SUITES[self.suite][0], ja3s=hashlib.md5(f"771,{self.suite},{ids}".encode()).hexdigest())
        self.seen |= {"keys." + SUITES[self.suite][3], "group." + GROUPS[group][0]}
        if 41 in values:
            need(self.resumes and values[41] == b"\0\0", "a key that nobody offered")
            self.seen.add("handshake.resumed")
        for side, label in enumerate(("CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET")):
            self.keys[HANDSHAKE, side] = Protection(
                self.version, self.suite, self.log[label, self.hello["random"].hex()])

    parameters = (None, None)

    def read_parameters(self, side, data):
        reader, values = Reader(data), {}
        while reader:
            key = varint(reader)
            value = Reader(reader.take(varint(reader)))
            need(key not in values, "a parameter twice")
            if key in (1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 14, 32):
                values[key] = varint(value)
                value.end("a parameter")
            else:
                values[key] = value.rest()
            need(key in PARAMETERS or key % 31 == 27, "an unknown parameter")
            self.seen.add("parameter." + PARAMETERS.get(key, "reserved"))
        if values.get(10, 3) > 20:
            self.break_rule("TRANSPORT_PARAMETER_ERROR", 6)
        need(values[3] >= 1200 and values.get(14, 2) >= 2, "a bad limit")
        source = self.server_id if side else self.client_id
        need(values[15] == source, "another source ID")
        versions = struct.unpack(f"!{len(values[17]) // 4}I", values[17])
        need(versions[0] == self.version and self.version in versions[1:], "another version")
        if side:
            need(values[0] == self.original and values.get(16) == self.retry_id and len(values[2]) == 16, "other IDs")
            if 13 in values:
                need(len(values[13]) == 4 + 2 + 16 + 2 + 1 + 8 + 16 and 12 not in values, "a bad address")
        else:
            need(not {0, 2, 13, 16} & set(values), "a parameter of a server")
        self.parameters = (values, self.parameters[1]) if not side else (self.parameters[0], values)
        self.limits[1 - side] = {"data": values[4], "streams": values[8], "uni": values[9]}
        if not side and self.offers_early:
            # Early data obeys the limits of the earlier connection, which nobody can see here.
            self.parameters = (values, {4: 1 << 20, 5: 1 << 18, 6: 1 << 18, 7: 1 << 18})
            self.limits[0] = {"data": 1 << 20, "streams": 100, "uni": 100}
            self.waiting = []

    # DNS

    def question(self, side, stream, half, ended):
        if not ended:
            return
        data = bytes(half.buffer)
        need(int.from_bytes(data[:2], "big") == len(data) - 2, "a bad length")
        message = dns.message.from_wire(data[2:])
        need(message.id == 0, "a number in DNS over QUIC")
        if side:
            need(message.question == self.web[stream].question and message.answer, "another answer")
            self.seen.add("application.doq")
            name = message.question[0].name.to_text(True)
            self.questions.append({"kind": "dns", "request": f"A {name}", "outcome": "ok", "inside": True,
                                   "response": f"NOERROR, {len(message.answer)} answer(s)"})
        else:
            self.web[stream] = message

    # HTTP/3

    def web_data(self, side, stream, half, ended):
        buffer = half.buffer
        if stream & 2:
            if half.kind is None:
                reader = Reader(buffer[:20])
                half.kind = varint(reader)
                if half.kind == 1:
                    half.push = varint(reader)
                    need(half.push in self.pushes and half.push <= self.max_push, "a push without a promise")
                del buffer[: reader.place]
                names = {0: "control", 1: "push", 2: "qpack-encoder", 3: "qpack-decoder"}
                if half.kind in (0, 2, 3) and any(
                        other is not half and other.kind == half.kind for number, halves in self.streams.items()
                        for other in [halves[side]] if number & 2 and number & 1 == side):
                    self.break_rule("H3_STREAM_CREATION_ERROR")
                    return
                need(half.kind in names or half.kind % 31 == 2, "an unknown stream")
                self.seen.add("stream." + names.get(half.kind, "unknown"))
            if half.kind == 2:
                self.encoder(side, bytes(buffer))
            elif half.kind == 3:
                self.decoder(side, bytes(buffer))
            elif half.kind == 1:
                self.frames_of(side, stream, half, self.pushes[half.push], ended)
                return
            elif half.kind == 0:
                self.frames_of(side, stream, half, None, ended)
                if ended:
                    self.break_rule("H3_CLOSED_CRITICAL_STREAM")
                return
            buffer.clear()
            return
        self.frames_of(side, stream, half, self.web.setdefault(stream, Exchange()), ended)

    def encoder(self, side, data):
        if not data:
            return
        fields = Fields(data)
        self.inserted[side] += fields.instructions()
        try:
            self.decoders[side].feed_encoder(data)
        except pylsqpack.EncoderStreamError:
            self.break_rule("QPACK_ENCODER_STREAM_ERROR")
            return
        self.seen |= fields.seen

    def decoder(self, side, data):
        fields = Fields(data)
        while fields.place < len(data):
            first = data[fields.place]
            if first & 0x80:
                stream = fields.number(7)
                need(self.sections[1 - side].get(stream, 0) > 0, "an answer to no section")
                self.sections[1 - side][stream] -= 1
                self.seen.add("qpack.section-ack")
            elif first & 0x40:
                stream = fields.number(6)
                need((side, stream) in self.stops, "a cancellation of nothing")
                self.sections[1 - side][stream] = 0
                self.seen.add("qpack.stream-cancellation")
            else:
                count = fields.number(6)
                if count == 0 or count > self.inserted[1 - side]:
                    self.break_rule("QPACK_DECODER_STREAM_ERROR")
                    return
                self.seen.add("qpack.insert-count")

    def frames_of(self, side, stream, half, item, ended):
        buffer = half.buffer
        while buffer:
            reader = Reader(buffer[:16])
            try:
                kind, size = varint(reader), varint(reader)
            except Bad:
                break
            if len(buffer) < reader.place + size:
                break
            body = bytes(buffer[reader.place : reader.place + size])
            del buffer[: reader.place + size]
            if item is None:
                self.control(side, kind, body)
            else:
                self.request(side, stream, item, kind, body)
        if ended and item is not None:
            item.ended[side] = not buffer
            if (buffer or not item.request) and not self.fault:
                self.stream_faults[stream] = "H3_REQUEST_INCOMPLETE"

    def control(self, side, kind, body):
        reader = Reader(body)
        if self.settings[side] is None:
            if kind != 4:
                self.settings[side] = {}
                self.break_rule("H3_MISSING_SETTINGS")
                return
            values = {}
            while reader:
                key, value = varint(reader), varint(reader)
                if key in (2, 3, 4, 5):
                    self.break_rule("H3_SETTINGS_ERROR")
                    self.settings[side] = {}
                    return
                need(key in SETTINGS or key % 31 == 2, "an unknown setting")
                need(key not in values, "a setting twice")
                values[key] = value
                self.seen.add("setting." + SETTINGS.get(key, "unknown"))
            self.settings[side] = values
            self.decoders[1 - side] = pylsqpack.Decoder(values.get(1, 0), values.get(7, 0))
            self.seen |= {"h3.SETTINGS", "application.h3"}
        elif kind == 7:
            value = varint(reader)
            need(side == 1 and value % 4 == 0 and (not self.goodbye or value <= self.goodbye[-1]), "a bad farewell")
            self.goodbye.append(value)
            self.seen.add("h3.GOAWAY")
            if len(self.goodbye) == 2:
                last = max(number for number in self.streams if number & 3 == 0)
                need(self.goodbye == [(1 << 62) - 4, last + 4], "a wrong last request")
                self.seen.add("connection.shutdown")
        elif kind == 13:
            value = varint(reader)
            need(side == 0, "a push limit from the server")
            if reader:
                self.break_rule("H3_FRAME_ERROR")
            elif value < self.max_push:
                self.break_rule("H3_ID_ERROR")
            else:
                self.max_push = value
                self.seen.add("h3.MAX_PUSH_ID")
        elif kind == 3:
            value = varint(reader)
            need(value in self.pushes and not self.pushes[value].answer, "a push that cannot stop")
            self.pushes[value].cancelled = True
            self.seen |= {"h3.CANCEL_PUSH", "stream.push-refused"}
        elif kind == 0xF0700:
            varint(reader)
            need(side == 0 and reader.rest() == b"u=1, i", "a bad priority")
            self.seen.add("h3.PRIORITY_UPDATE")
        elif kind in (0, 1, 4, 5):
            self.break_rule("H3_FRAME_UNEXPECTED")
        else:
            need(kind % 31 == 2, "an unknown frame")
            self.seen.add("h3.unknown")

    def section(self, side, stream, data):
        fields = Fields(data)
        try:
            _, items = self.decoders[side].feed_header(stream, data)
        except pylsqpack.DecompressionFailed:
            self.break_rule("QPACK_DECOMPRESSION_FAILED")
            return None
        if fields.section():
            self.sections[side][stream] = self.sections[side].get(stream, 0) + 1
        self.seen |= fields.seen
        return [(name.decode(), value.decode()) for name, value in items]

    def request(self, side, stream, item, kind, body):
        self.seen.add({0: "h3.DATA", 1: "h3.HEADERS", 5: "h3.PUSH_PROMISE"}[kind])
        if kind == 0:
            need((item.answer if side else item.request) is not None and not item.trailers, "data at a wrong place")
            item.sizes[side] += len(body)
            if len(item.bodies[side]) < 1000:
                item.bodies[side] += body
            return
        if kind == 5:
            reader = Reader(body)
            number = varint(reader)
            need(side == 1 and number <= self.max_push and number not in self.pushes, "a push that is not allowed")
            other = self.pushes[number] = Exchange()
            other.request = check_fields(self.section(side, stream, reader.rest()), False, True)
            other.ended[0] = other.pushed = True
            return
        items = self.section(side, stream, body)
        if items is None:
            item.request = item.request or {}
            return
        if any(name != name.lower() for name, _ in items):
            self.stream_faults[stream] = "H3_MESSAGE_ERROR"
            item.request = dict(items)
            return
        if side == 0:
            if item.request is None:
                active = [one for one in self.web.values() if one is not item and one.request and not all(one.ended)
                          and not getattr(one, "over", False)]
                if any(self.alive(one) for one in active):
                    self.seen.add("stream.concurrent")
                item.request = check_fields(items, False, True)
                need(item.request.get(":scheme", "https") == "https", "another scheme")
                if ":protocol" in item.request:
                    need(self.settings[1].get(8) == 1, "an extended CONNECT without permission")
            else:
                item.trailers = check_fields(items, False, False)
        elif item.answer is not None:
            item.trailers = check_fields(items, True, False)
        else:
            values = check_fields(items, True, True)
            if values[":status"].startswith("1"):
                item.interim.append(values[":status"])
                if values[":status"] == "100":
                    need(item.request["expect"] == "100-continue" and not item.sizes[0], "an answer to nothing")
            else:
                item.answer = values

    def alive(self, item):
        stream = next(number for number, one in self.web.items() if one is item)
        return not any(half.reset for half in self.streams[stream])

    # The end

    decided = False

    def after(self, side):
        """Early data waits for the decision of the server."""
        if self.offers_early and not self.decided and self.finished[1]:
            self.decided = True
            if self.early_accepted:
                self.early_numbers = frozenset(self.received[2][0])
                for item in self.waiting:
                    self.deliver(*item)
            else:
                # The client starts all of its streams again.
                self.received[2][0] = set()
                self.streams = {number: halves for number, halves in self.streams.items() if number & 1}
                self.total[0] = 0
            self.waiting = []

    def finish(self):
        if self.fault:
            need(self.closed == self.fault, f"no close after {self.fault}")
        need(not self.stream_faults, "a broken request without a reset")
        for number, item in list(self.web.items()) + list(self.pushes.items()):
            if self.doq:
                continue
            if item.pushed and item.answer:
                need(item.ended[1], "an unfinished push")
                self.seen.add("stream.push")
            elif item.pushed:
                need(getattr(item, "cancelled", False), "a push that never comes")
            elif not all(item.ended):
                need(self.closed or any(half.reset for half in self.streams[number]), "an unfinished request")
            if item.request and ":method" in item.request:
                web_facts(item, self.seen)
        for side in (0, 1):
            left = sum(self.sections[side].values())
            need(left == 0 or self.closed, "sections without an answer")
        fields = {"version": VERSIONS[self.version], **self.fields}
        item = {"kind": "quic", "request": fields["server_name"], "fields": fields, "outcome": "ok"}
        offer = f"{fields['version']}, {fields['next_protocol']}"
        if self.answer:
            item["response"] = f"{offer}, {fields['cipher']}"
            if self.finished[0]:
                need(self.confirmed, "a handshake without its end")
                if self.closed is None:
                    self.seen.add("close.idle")
            else:
                need(self.closed == "bad_certificate" and self.closed_side == 0, "an unfinished handshake")
                item["hidden_outcome"] = {"outcome": "error", "response": self.closed}
        elif self.closed:
            need(self.closed_level == INITIAL and self.closed_side == 1, "a refusal at a wrong place")
            item.update(outcome="error", response=self.closed)
        else:
            need(self.amount[1] == 0 and self.probes, "no answer and no second attempt")
            self.seen |= {"handshake.unanswered", "loss.probe"}
            item["outcome"] = "unanswered"
        if self.offers_early:
            self.seen.add("early-data.accepted" if self.early_accepted else "early-data.rejected")
        item["hidden"] = self.hidden
        return self.seen, [item] + (self.questions if self.doq else self.requests())

    hidden = {}

    def requests(self):
        """One record for each request that the client sent or the server promised."""
        items = []
        for number, exchange in list(self.web.items()) + list(self.pushes.items()):
            request, answer = exchange.request, exchange.answer
            if not request or ":method" not in request:
                continue
            item = {"kind": "http3", "inside": True, "fields": {"host": request[":authority"]}}
            item["request"] = request[":method"] + (f" {request[':path']}" if ":path" in request else "")
            if "user-agent" in request:
                item["fields"]["user_agent"] = request["user-agent"]
            stopped = (getattr(exchange, "cancelled", False) if exchange.pushed
                       else any(half.reset for half in self.streams[number]))
            if answer:
                item["response"] = answer[":status"]
            item["outcome"] = ("error" if stopped or answer and answer[":status"] >= "400" else
                               "ok" if answer else "unanswered")
            items.append(item)
            if request.get(":protocol") == "websocket":
                items.append({"inside": True, **socket_record(request[":path"])})
        return items


def check_quic(flow, log):
    quic = QUIC(log)
    for packet in flow.packets:
        before = quic.server_id
        quic.datagram(int(packet.server), packet.payload)
        if flow.moved and packet is flow.moved[0]:
            need(not packet.server and quic.confirmed, "only a client moves, and after the handshake")
            need(12 not in quic.parameters[1], "a move that the server forbids")
            quic.seen.add("path.rebinding" if before == quic.server_id else "path.migration")
        quic.after(int(packet.server))
    return quic.finish()
