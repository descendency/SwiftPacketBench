"""Independent readers for the TLS and SSH connections of generated flows.

They take the bytes of both directions and the key log of the truth file, decrypt every record that
the log covers, and return the behaviours that the bytes prove. Nothing here comes from the generator.
The package cryptography supplies the ciphers and reads the certificates.
"""

import base64
import hashlib
import hmac
import struct
import zlib

import dns.message
import hpack

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM, ChaCha20Poly1305

import FlowContents

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4, TripleDES
except ImportError:
    ARC4, TripleDES = algorithms.ARC4, algorithms.TripleDES


class Bad(Exception):
    pass


def need(ok, reason):
    if not ok:
        raise Bad(reason)


class Reader:
    def __init__(self, data):
        self.data = bytes(data)
        self.place = 0

    def __bool__(self):
        return self.place < len(self.data)

    def take(self, count):
        need(self.place + count <= len(self.data), "a message ends early")
        self.place += count
        return self.data[self.place - count : self.place]

    def number(self, size):
        return int.from_bytes(self.take(size), "big")

    def vector(self, size):
        return self.take(self.number(size))

    def rest(self):
        return self.take(len(self.data) - self.place)

    def end(self, what):
        need(not self, f"{what} has extra bytes")


# TLS

VERSIONS = {0x300: "SSL 3.0", 0x301: "TLS 1.0", 0x302: "TLS 1.1", 0x303: "TLS 1.2", 0x304: "TLS 1.3"}
# Name, key size, hash, behaviour and key exchange.
SUITES = {
    0x1301: ("TLS_AES_128_GCM_SHA256", 16, "sha256", "aes-gcm", ""),
    0x1302: ("TLS_AES_256_GCM_SHA384", 32, "sha384", "aes-gcm", ""),
    0x1303: ("TLS_CHACHA20_POLY1305_SHA256", 32, "sha256", "chacha20", ""),
    0x1304: ("TLS_AES_128_CCM_SHA256", 16, "sha256", "aes-ccm", ""),
    0xC02B: ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 16, "sha256", "aes-gcm", "ecdhe"),
    0xC02C: ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", 32, "sha384", "aes-gcm", "ecdhe"),
    0xC02F: ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 16, "sha256", "aes-gcm", "ecdhe"),
    0xC030: ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", 32, "sha384", "aes-gcm", "ecdhe"),
    0xCCA8: ("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 32, "sha256", "chacha20", "ecdhe"),
    0xC0AE: ("TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", 16, "sha256", "aes-ccm", "ecdhe"),
    0xC028: ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", 32, "sha384", "aes-cbc", "ecdhe"),
    0xC013: ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 16, "sha256", "aes-cbc", "ecdhe"),
    0x009E: ("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", 16, "sha256", "aes-gcm", "dhe"),
    0x009C: ("TLS_RSA_WITH_AES_128_GCM_SHA256", 16, "sha256", "aes-gcm", "rsa"),
    0x002F: ("TLS_RSA_WITH_AES_128_CBC_SHA", 16, "sha256", "aes-cbc", "rsa"),
    0x003C: ("TLS_RSA_WITH_AES_128_CBC_SHA256", 16, "sha256", "aes-cbc", "rsa"),
    0x000A: ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", 24, "sha256", "3des", "rsa"),
    0x0005: ("TLS_RSA_WITH_RC4_128_SHA", 16, "sha256", "rc4", "rsa"),
    0x0004: ("TLS_RSA_WITH_RC4_128_MD5", 16, "sha256", "rc4", "rsa"),
    0x00A8: ("TLS_PSK_WITH_AES_128_GCM_SHA256", 16, "sha256", "aes-gcm", "psk"),
}
GROUPS = {23: "secp256r1", 24: "secp384r1", 29: "x25519", 256: "ffdhe2048", 0x11EC: "x25519-mlkem768"}
SHARES = {23: (65, 65), 24: (97, 97), 29: (32, 32), 256: (256, 256), 0x11EC: (1216, 1120)}
EXTENSIONS = {
    0: "server_name", 5: "status_request", 10: "supported_groups", 11: "ec_point_formats",
    13: "signature_algorithms", 16: "alpn", 18: "signed_certificate_timestamp", 21: "padding",
    22: "encrypt_then_mac", 23: "extended_master_secret", 27: "compress_certificate",
    28: "record_size_limit", 35: "session_ticket", 41: "pre_shared_key", 42: "early_data",
    43: "supported_versions", 44: "cookie", 45: "psk_key_exchange_modes", 49: "post_handshake_auth",
    51: "key_share", 0xFE0D: "encrypted_client_hello", 0xFF01: "renegotiation_info",
}
ALERTS = {
    0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure",
    42: "bad_certificate", 43: "unsupported_certificate", 44: "certificate_revoked",
    45: "certificate_expired", 46: "certificate_unknown", 47: "illegal_parameter", 48: "unknown_ca",
    49: "access_denied", 50: "decode_error", 51: "decrypt_error", 70: "protocol_version",
    71: "insufficient_security", 80: "internal_error", 86: "inappropriate_fallback",
    90: "user_canceled", 109: "missing_extension", 110: "unsupported_extension",
    112: "unrecognized_name", 113: "bad_certificate_status_response", 115: "unknown_psk_identity",
    116: "certificate_required", 120: "no_application_protocol",
}
RETRY = hashlib.sha256(b"HelloRetryRequest").digest()


def mac(name, key, data):
    return hmac.new(key, data, name).digest()


def expand(name, secret, label, context, size):
    info = struct.pack("!HB", size, len(label) + 6) + b"tls13 " + label
    return mac(name, secret, info + bytes([len(context)]) + context + b"\1")[:size]


def prf(name, secret, label, seed, size):
    seed = label + seed
    chain, result = seed, b""
    while len(result) < size:
        chain = mac(name, secret, chain)
        result += mac(name, secret, chain + seed)
    return result[:size]


def old_prf(secret, label, seed, size):
    """The function of TLS 1.0 and 1.1, which mixes two hashes."""
    half = len(secret) // 2
    parts = prf("md5", secret[:half], label, seed, size), prf("sha1", secret[half:], label, seed, size)
    return bytes(a ^ b for a, b in zip(*parts))


def ssl3_keys(secret, seed, size):
    result = b""
    for index in range(1, 11):
        inner = hashlib.sha1(bytes([64 + index]) * index + secret + seed).digest()
        result += hashlib.md5(secret + inner).digest()
    return result[:size]


def ssl3_mac(name, key, data):
    size = 48 if name == "md5" else 40
    inner = hashlib.new(name, key + b"\x36" * size + data).digest()
    return hashlib.new(name, key + b"\x5c" * size + inner).digest()


class Keys:
    """The cipher of one direction."""

    def __init__(self, suite, key, iv, modern):
        self.tag = 8 if suite[0].endswith("CCM_8") else 16
        if suite[3] == "aes-ccm":
            self.cipher = AESCCM(key, tag_length=self.tag)
        else:
            self.cipher = (ChaCha20Poly1305 if suite[3] == "chacha20" else AESGCM)(key)
        self.iv, self.modern, self.count = iv, modern, 0
        self.explicit = not modern and suite[3] in ("aes-gcm", "aes-ccm")

    def open(self, kind, header, body):
        number = self.count.to_bytes(8, "big")
        self.count += 1
        if self.explicit:
            nonce, body = self.iv + body[:8], body[8:]
        else:
            nonce = bytes(a ^ b for a, b in zip(self.iv, b"\0" * 4 + number))
        extra = header if self.modern else number + header[:3] + struct.pack("!H", len(body) - self.tag)
        return self.cipher.decrypt(nonce, body, extra)


class OldKeys:
    """One direction of a suite whose records carry a code."""

    def __init__(self, suite, version, encrypts_first, secret, key, iv):
        self.name = code_hash(suite)
        self.version, self.encrypts_first, self.secret, self.iv, self.count = version, encrypts_first, secret, iv, 0
        self.stream = Cipher(ARC4(key), None).decryptor() if suite[3] == "rc4" else None
        self.block = None if self.stream else (TripleDES if suite[3] == "3des" else algorithms.AES)(key)

    def check(self, kind, text):
        size = hashlib.new(self.name).digest_size
        need(len(text) >= size, "a record without a code")
        text, code = text[:-size], text[-size:]
        head = self.count.to_bytes(8, "big") + bytes([kind])
        if self.version == 0x300:
            want = ssl3_mac(self.name, self.secret, head + struct.pack("!H", len(text)) + text)
        else:
            want = mac(self.name, self.secret, head + struct.pack("!HH", self.version, len(text)) + text)
        need(code == want, "a wrong code")
        return text

    def open(self, kind, header, body):
        need(int.from_bytes(header[1:3], "big") == self.version, "a record with another version")
        if self.encrypts_first:
            body = self.check(kind, body)
        if self.stream:
            text = self.stream.update(body)
        else:
            size = self.block.block_size // 8
            iv = self.iv
            if self.version >= 0x302:
                iv, body = body[:size], body[size:]
            need(body and len(body) % size == 0, "ciphertext does not fill its blocks")
            text = Cipher(self.block, modes.CBC(iv)).decryptor().update(body)
            self.iv = body[-size:]
            need(text[-1] < len(text) and text.endswith(bytes([text[-1]]) * (text[-1] + 1)), "bad padding")
            text = text[: -text[-1] - 1]
        text = text if self.encrypts_first else self.check(kind, text)
        self.count += 1
        return text


def code_hash(suite):
    """The hash of the code in each record, or None for ciphers that need none."""
    if suite[3] not in ("aes-cbc", "3des", "rc4"):
        return None
    return {"SHA": "sha1", "MD5": "md5", "SHA256": "sha256", "SHA384": "sha384"}[suite[0].rsplit("_", 1)[1]]


def grease(value):
    return value & 0x0F0F == 0x0A0A and value >> 8 == value & 255


def extensions(reader):
    result = []
    if reader:
        block = Reader(reader.vector(2))
        while block:
            result.append((block.number(2), block.vector(2)))
    reader.end("a hello")
    need(len({kind for kind, _ in result}) == len(result), "an extension is repeated")
    return result


class TLS:
    def __init__(self, client, server, marks, log):
        self.seen = set()
        self.fields = {}
        self.secrets = {}
        for line in log:
            label, random, secret = line.split()
            self.secrets.setdefault((label, bytes.fromhex(random)), bytes.fromhex(secret))
        self.records = sorted(
            self.split(client, marks[0], 0) + self.split(server, marks[1], 1), key=lambda item: item[0])
        self.keys = [None, None]
        # Secrets for the next key change of each side.
        self.later = [None, None]
        self.partial = [b"", b""]
        self.transcript = b""
        self.hello = self.answer = None
        self.suite = None
        self.version = None
        self.modern = False
        self.changed = [False, False]
        self.finished = [0, 0]
        self.certificates = []
        self.alerts = []
        self.data = [b"", b""]
        # The same bytes in order, for protocols that start in clear text.
        self.turns = []
        self.web = True
        self.hidden = {}
        self.requested = False
        self.early = None
        self.verify = [b"", b""]
        self.second = 0
        self.compat = set()

    @staticmethod
    def split(stream, marks, side):
        """Records with the time and order of the packet that completes them."""
        reader, result = Reader(stream), []
        while reader:
            header = reader.take(5)
            body = reader.take(struct.unpack("!H", header[3:])[0])
            need(20 <= header[0] <= 23 and len(body) <= 16384 + 256, "not a TLS record")
            time = [time for start, time in marks if start < reader.place][-1]
            result.append(((time, side, len(result)), side, header, body))
        return result

    def run(self):
        # Records of both sides are read in the order of their packets. A side that is ahead of the
        # keys waits, because its record can only be opened after a message of the other side.
        for (self.time, _, _), side, header, body in self.records:
            self.record(side, header, body)
        need(not self.partial[0] and not self.partial[1], "a handshake message is incomplete")
        self.conclude()
        return self.seen, self.fields

    def record(self, side, header, body):
        kind = header[0]
        if kind == 20 and (self.modern or self.version is None):
            need(body == b"\1", "a bad ChangeCipherSpec")
            self.compat.add(side)
            return
        keys = self.keys[side]
        if keys and not (self.modern and kind != 23):
            try:
                body = keys.open(kind, header, body)
            except Exception as error:
                raise Bad(f"a record does not decrypt ({type(error).__name__})") from error
            if self.modern:
                trimmed = body.rstrip(b"\0")
                need(trimmed, "a record without a type")
                if len(trimmed) < len(body):
                    self.seen.add("record.padding")
                kind, body = trimmed[-1], trimmed[:-1]
        if kind == 20:
            need(body == b"\1", "a bad ChangeCipherSpec")
            self.changed[side] = True
            if self.later[side]:
                self.keys[side] = self.later[side]
        elif kind == 21:
            need(len(body) == 2 and body[1] in ALERTS, "a bad alert")
            self.alerts.append((side, body[0], ALERTS[body[1]], self.finished[:]))
        elif kind == 22:
            if self.partial[side]:
                if self.hello is None:
                    self.seen.add("record.fragmented")
            self.partial[side] += body
            while len(self.partial[side]) >= 4:
                size = int.from_bytes(self.partial[side][1:4], "big")
                if len(self.partial[side]) < 4 + size:
                    break
                message, self.partial[side] = (
                    self.partial[side][: 4 + size], self.partial[side][4 + size :])
                self.message(side, message[0], message[4:], message)
        else:
            if side == 0 and self.early == "sent" and not self.finished[1]:
                self.seen.add("handshake.early-data")
            elif not self.modern and side == 0 and not self.finished[1]:
                self.seen.add("handshake.false-start")
            self.data[side] += body
            self.turns.append((side, self.time, body))

    def message(self, side, kind, body, whole):
        reader = Reader(body)
        name = self.suite[2] if self.suite else None
        digest = hashlib.new(name, self.transcript).digest() if name else None
        if kind == 0:
            need(side == 1 and not body, "a bad HelloRequest")
            self.seen.add("handshake.hello-request")
            return
        if kind == 1:
            self.client_hello(reader, whole)
        elif kind == 2:
            self.server_hello(reader, whole)
        elif kind == 4:
            reader.number(4)
            if self.modern:
                reader.number(4)
                reader.vector(1)
            need(len(reader.vector(2)) > 0, "an empty ticket")
            if self.modern:
                extensions(reader)
            reader.end("a ticket")
            self.seen.add("handshake.new-session-ticket")
            if self.modern:
                return
        elif kind == 5:
            need(self.modern and side == 0 and self.early == "accepted", "an early end of early data")
            self.keys[0] = self.traffic("CLIENT_HANDSHAKE_TRAFFIC_SECRET")
        elif kind == 8:
            for number, value in extensions(reader):
                if number == 16:
                    protocol = Reader(Reader(value).vector(2)).vector(1).decode()
                    self.hidden["next_protocol"] = protocol
                    self.seen.add(f"application.{protocol}")
                if number == 42:
                    self.early = "accepted"
        elif kind in (11, 25):
            if kind == 25:
                need(reader.number(2) == 1, "unknown compression")
                size = reader.number(3)
                body = zlib.decompress(reader.vector(3))
                need(len(body) == size, "a wrong uncompressed size")
                reader = Reader(body)
                self.seen.add("certificate.compressed")
            self.certificate(side, reader)
        elif kind == 13:
            self.requested = True
            if self.modern and self.finished[0]:
                self.transcript = self.main
                self.seen.add("handshake.post-handshake-auth")
        elif kind == 12:
            self.key_exchange(reader)
        elif kind == 15:
            if self.version >= 0x303:
                need(reader.number(2) in (0x403, 0x503, 0x401, 0x804, 0x807), "an unknown signature scheme")
            reader.vector(2)
            reader.end("a signature")
        elif kind == 16:
            exchange = self.suite[4]
            if exchange == "ecdhe":
                reader.vector(1)
            elif self.version > 0x300:
                reader.vector(2)
            else:
                reader.rest()
            reader.end("a client key")
        elif kind == 20:
            self.check_finished(side, body, digest)
        elif kind == 22:
            need(reader.number(1) == 1, "an unknown status type")
            self.staple(reader.vector(3))
            reader.end("a status")
        elif kind == 24:
            need(self.modern and body in (b"\0", b"\1"), "a bad KeyUpdate")
            name = self.suite[2]
            self.current[side] = expand(name, self.current[side], b"traffic upd", b"", len(self.current[side]))
            self.keys[side] = self.derive(self.current[side])
            self.seen.add("handshake.key-update")
            return
        elif kind != 14:
            raise Bad(f"unknown handshake message {kind}")
        self.transcript += whole
        if kind == 20:
            self.after_finished(side)

    def client_hello(self, reader, whole):
        first = self.hello is None
        version = reader.number(2)
        random = reader.take(32)
        session = reader.vector(1)
        suites = struct.unpack(f"!{len(suites) // 2}H", suites) if (suites := reader.vector(2)) else ()
        need(reader.vector(1) == b"\0", "compression")
        listed = extensions(reader)
        values = dict(listed)
        if not first and not self.modern:
            need(self.finished[0], "a second hello")
            verify = Reader(values[0xFF01]).vector(1)
            need(verify == self.verify[0], "renegotiation is not bound to the first handshake")
            self.seen.add("handshake.renegotiation")
            self.transcript = b""
            self.second = 1
            self.finished, self.changed = [0, 0], [False, False]
        elif not first:
            need(random == self.hello["random"] and 44 in values, "a second hello differs")
        self.hello = {
            "version": version, "random": random, "session": session, "suites": suites,
            "values": values, "ids": [kind for kind, _ in listed],
        }
        for kind, _ in listed:
            if grease(kind):
                self.seen.add("extension.grease")
            else:
                self.seen.add(f"extension.{EXTENSIONS[kind]}")
        name = None
        if 0 in values:
            names = Reader(Reader(values[0]).vector(2))
            need(names.number(1) == 0, "a bad name type")
            name = names.vector(2).decode()
        self.name = name
        groups = [int.from_bytes(values[10][i : i + 2], "big") for i in range(2, len(values.get(10, b"")), 2)]
        for kind, size in ((51, 2), (43, 1), (45, 1), (13, 2)):
            if kind in values:
                block = Reader(values[kind])
                block.vector(size)
                block.end("an extension")
        if 51 in values:
            entries = Reader(Reader(values[51]).vector(2))
            while entries:
                group, share = entries.number(2), entries.vector(2)
                if not grease(group):
                    need(group in groups and len(share) == SHARES[group][0], "a bad key share")
        if 41 in values:
            block = Reader(values[41])
            block.vector(2)
            self.binders = block.vector(2)
            block.end("a PSK offer")
            need(self.hello["ids"][-1] == 41, "the PSK offer is not last")
        if 42 in values:
            self.early = "sent"
        if not first:
            return
        numbers = ["-".join(str(item) for item in items if not grease(item)) for items in
                   (suites, self.hello["ids"], groups, Reader(values[11]).vector(1) if 11 in values else b"")]
        self.fields["ja3"] = hashlib.md5(",".join([str(version)] + numbers).encode()).hexdigest()
        if name:
            self.fields["server_name"] = name
        # The keys for early data come from the first hello alone.
        if self.early:
            self.modern = True
            code = next(suite for suite in suites if not grease(suite))
            self.suite = SUITES[code]
            self.keys[0] = self.traffic("CLIENT_EARLY_TRAFFIC_SECRET")

    def server_hello(self, reader, whole):
        version = reader.number(2)
        random = reader.take(32)
        session = reader.vector(1)
        code = reader.number(2)
        need(reader.number(1) == 0, "compression")
        need(code in self.hello["suites"], "a suite that the client did not offer")
        listed = extensions(reader)
        values = dict(listed)
        for kind in values:
            allowed = kind in self.hello["values"] or kind in (44, 0xFF01)
            need(allowed, f"extension {kind} was not offered")
        self.suite = SUITES[code]
        self.modern = 43 in values
        self.version = int.from_bytes(values[43], "big") if self.modern else version
        self.server_random = random
        if self.modern:
            need(session == self.hello["session"], "the session identifier is not repeated")
        if random == RETRY:
            offered = Reader(Reader(self.hello["values"][51]).vector(2))
            tried = set()
            while offered:
                tried.add(offered.number(2))
                offered.vector(2)
            need(int.from_bytes(values[51], "big") not in tried, "a needless retry")
            self.transcript = b"\xfe\0\0" + bytes([hashlib.new(self.suite[2]).digest_size]) + hashlib.new(
                self.suite[2], self.transcript).digest()
            self.seen.add("handshake.hello-retry")
            self.modern_retry = True
            return
        self.answer = values
        resumed = bool(session) and session == self.hello["session"] and not self.modern
        self.resumed = resumed or 41 in values
        if self.second:
            verify = Reader(values[0xFF01]).vector(1)
            need(verify == self.verify[0] + self.verify[1], "the server is not bound to the first handshake")
        else:
            self.seen |= {
                {0x300: "version.ssl3", 0x301: "version.tls1.0", 0x302: "version.tls1.1",
                 0x303: "version.tls1.2", 0x304: "version.tls1.3"}[self.version],
                f"cipher.{self.suite[3]}"}
            ids = "-".join(str(kind) for kind, _ in listed)
            self.fields["ja3s"] = hashlib.md5(f"{version},{code},{ids}".encode()).hexdigest()
            self.fields["version"] = VERSIONS[self.version]
            self.fields["cipher"] = self.suite[0]
        if self.modern:
            if 51 in values:
                block = Reader(values[51])
                group = block.number(2)
                need(len(block.vector(2)) == SHARES[group][1], "a bad key share")
                self.seen.add(f"group.{GROUPS[group]}")
                self.seen.add("exchange.psk-ecdhe" if 41 in values else "exchange.ecdhe")
            else:
                self.seen.add("exchange.psk")
            self.seen.add("handshake.resume.psk" if 41 in values else "handshake.full")
            self.keys[1] = self.traffic("SERVER_HANDSHAKE_TRAFFIC_SECRET")
            if self.early != "sent":
                self.keys[0] = self.traffic("CLIENT_HANDSHAKE_TRAFFIC_SECRET")
            return
        if 16 in values and not self.second:
            protocol = Reader(Reader(values[16]).vector(2)).vector(1).decode()
            self.fields["next_protocol"] = protocol
            self.seen.add(f"application.{protocol}")
        if 18 in values:
            self.stamps(values[18])
        if resumed:
            self.seen.add("handshake.resume.ticket" if self.hello["values"].get(35) else "handshake.resume.session-id")
        elif not self.second:
            self.seen.add("handshake.full")
        if self.suite[4] in ("rsa", "psk") and not resumed:
            self.seen.add(f"exchange.{self.suite[4]}")
        size = self.suite[1]
        name = code_hash(self.suite)
        code = hashlib.new(name).digest_size if name else 0
        fixed = {"chacha20": 12, "aes-cbc": 16, "3des": 8, "rc4": 0}.get(self.suite[3], 4)
        self.master = self.secrets["CLIENT_RANDOM", self.hello["random"]]
        seed, total = random + self.hello["random"], 2 * (code + size + fixed)
        if self.version == 0x300:
            block = ssl3_keys(self.master, seed, total)
        elif self.version < 0x303:
            block = old_prf(self.master, b"key expansion", seed, total)
        else:
            block = prf(self.suite[2], self.master, b"key expansion", seed, total)
        reader = Reader(block)
        parts = [[reader.take(length) for _ in (0, 1)] for length in (code, size, fixed)]
        for side in (0, 1):
            secret, key, iv = (pair[side] for pair in parts)
            self.later[side] = (
                OldKeys(self.suite, self.version, 22 in values, secret, key, iv) if name
                else Keys(self.suite, key, iv, False))

    def derive(self, secret):
        size = self.suite[1]
        return Keys(self.suite, expand(self.suite[2], secret, b"key", b"", size),
                    expand(self.suite[2], secret, b"iv", b"", 12), True)

    def traffic(self, label):
        return self.derive(self.secrets[label, self.hello["random"]])

    def key_exchange(self, reader):
        exchange = self.suite[4]
        if exchange == "ecdhe":
            need(reader.number(1) == 3, "not a named curve")
            group = reader.number(2)
            need(len(reader.vector(1)) == SHARES[group][1], "a bad public value")
            self.seen |= {"exchange.ecdhe", f"group.{GROUPS[group]}"}
        elif exchange == "dhe":
            need([len(reader.vector(2)) for _ in range(3)] == [256, 1, 256], "a bad DH group")
            self.seen.add("exchange.dhe")
        else:
            reader.vector(2)
            return reader.end("a PSK hint")
        if self.version >= 0x303:
            reader.number(2)
        reader.vector(2)
        reader.end("a server key")

    def certificate(self, side, reader):
        if self.modern:
            reader.vector(1)
        chain = []
        answer = None
        block = Reader(reader.vector(3))
        while block:
            chain.append(block.vector(3))
            if self.modern:
                for kind, value in extensions(Reader(struct.pack("!H", len(extra := block.vector(2))) + extra)):
                    if kind == 5:
                        status = Reader(value)
                        need(status.number(1) == 1, "an unknown status type")
                        need(len(chain) == 1 and side, "an answer in the wrong place")
                        answer = status.vector(3)
                    elif kind == 18:
                        self.stamps(value)
        reader.end("a certificate list")
        if side == 0:
            need(self.requested, "an unwanted client certificate")
            self.seen.add("certificate.client" if chain else "certificate.client.empty")
            for item in chain:
                x509.load_der_x509_certificate(item)
            return
        parsed = [x509.load_der_x509_certificate(item) for item in chain]
        leaf, self.chain = parsed[0], parsed
        if answer:
            self.staple(answer)
        for child, parent in zip(parsed, parsed[1:]):
            need(child.issuer == parent.subject, "the chain is out of order")
            need(parent.extensions.get_extension_for_class(x509.BasicConstraints).value.ca, "an issuer is no CA")
            self.seen.add("certificate.chain")
        key = leaf.public_key()
        if isinstance(key, rsa.RSAPublicKey):
            self.seen.add("certificate.rsa")
        elif isinstance(key, ed25519.Ed25519PublicKey):
            self.seen.add("certificate.ed25519")
        else:
            self.seen.add("certificate.ecdsa-p256" if isinstance(key.curve, ec.SECP256R1) else "certificate.ecdsa-p384")
        if leaf.issuer == leaf.subject:
            self.seen.add("certificate.self-signed")
        # The captures begin in November 2023.
        if leaf.not_valid_after_utc.year < 2023:
            self.seen.add("certificate.expired")
        names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if names.get_values_for_type(x509.IPAddress):
            self.seen.add("certificate.ip-address")
        hosts = names.get_values_for_type(x509.DNSName)
        if any(host.startswith("*.") for host in hosts):
            self.seen.add("certificate.wildcard")
        elif self.name:
            need(self.name in hosts, "the certificate is for another host")
        if not self.second:
            # TLS 1.3 encrypts its certificates.
            place = self.hidden if self.modern else self.fields
            place["certificate"] = hashlib.sha256(chain[0]).hexdigest()
            place["subject"] = leaf.subject.rfc4514_string()
            place["issuer"] = leaf.issuer.rfc4514_string()

    def staple(self, data):
        place = self.hidden if self.modern else self.fields
        place["ocsp"] = FlowContents.stapled(data, self.chain)
        self.seen.add("certificate.ocsp-stapling")

    def stamps(self, data):
        block = Reader(Reader(data).vector(2))
        entry = Reader(block.vector(2))
        need(entry.number(1) == 0 and len(entry.take(32)) == 32, "a bad timestamp")
        need(1.6e12 < entry.number(8) < 1.7e12, "a bad timestamp time")
        entry.vector(2)
        entry.number(2)
        entry.vector(2)
        entry.end("a timestamp")
        self.seen.add("certificate.transparency")

    def check_finished(self, side, body, digest):
        name = self.suite[2]
        if self.modern:
            if self.finished[0]:
                secret = self.current[0]
            else:
                label = ("CLIENT" if side == 0 else "SERVER") + "_HANDSHAKE_TRAFFIC_SECRET"
                secret = self.secrets[label, self.hello["random"]]
            key = expand(name, secret, b"finished", b"", len(digest))
            need(mac(name, key, digest) == body, "a wrong Finished")
        elif self.version == 0x303:
            label = b"server finished" if side else b"client finished"
            need(prf(name, self.master, label, digest, 12) == body, "a wrong Finished")
        elif self.version == 0x300:
            label = b"SRVR" if side else b"CLNT"
            want = b""
            for name, size in (("md5", 48), ("sha1", 40)):
                inner = hashlib.new(name, self.transcript + label + self.master + b"\x36" * size).digest()
                want += hashlib.new(name, self.master + b"\x5c" * size + inner).digest()
            need(want == body, "a wrong Finished")
        else:
            label = b"server finished" if side else b"client finished"
            both = hashlib.md5(self.transcript).digest() + hashlib.sha1(self.transcript).digest()
            need(old_prf(self.master, label, both, 12) == body, "a wrong Finished")
        self.verify[side] = body

    def after_finished(self, side):
        self.finished[side] = 1
        if not self.modern:
            return
        if side == 1:
            self.current = [self.secrets[label, self.hello["random"]]
                            for label in ("CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0")]
            self.keys[1] = self.derive(self.current[1])
            if self.early == "sent":
                # The server ignores rejected early data, and the client sends it again.
                self.data[0] = b""
                self.keys[0] = self.traffic("CLIENT_HANDSHAKE_TRAFFIC_SECRET")
        elif self.finished == [1, 1] and not hasattr(self, "main"):
            self.main = self.transcript
            self.keys[0] = self.derive(self.current[0])

    def conclude(self):
        closes = set()
        for side, level, name, finished in self.alerts:
            if name == "close_notify":
                closes.add(side)
            elif name == "unrecognized_name" and level == 1:
                self.seen.add("alert.unrecognized_name.warning")
            else:
                need(level == 2 or name == "user_canceled", "a warning that should be fatal")
                self.seen.add(f"alert.{name}")
        if self.early:
            self.seen.add("early-data.accepted" if self.early == "accepted" else "early-data.rejected")
        if self.answer is None and not self.alerts:
            self.seen.add("handshake.unanswered")
        if self.answer is not None and all(self.finished):
            self.seen.add(["close.without-alert", "close.one-sided", "close.both"][len(closes)])
        if any(self.data) and self.web:
            self.check_data()

    def check_data(self):
        client, server = self.data
        names = {name[12:] for name in self.seen if name.startswith("application.")}
        if "h2" in names:
            need(client.startswith(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), "no HTTP/2 preface")
            for stream in (client[24:], server):
                frames = Reader(stream)
                while frames:
                    size = frames.number(3)
                    frames.take(6)
                    frames.take(size)
        elif "dot" in names:
            for stream in self.data:
                messages = Reader(stream)
                while messages:
                    need(len(messages.vector(2)) > 12, "a short DNS message")
        else:
            need(client[:4] in (b"GET ", b"POST"), "no HTTP request")
            need(not server or server.startswith(b"HTTP/1.1 200 OK\r\n"), "no HTTP answer")


def tls_result(tls, fields):
    """The transaction that a monitor should report."""
    request = tls.name or VERSIONS[tls.hello["version"]]
    clear = [name for side, level, name, finished in tls.alerts if level == 2 or name == "user_canceled"]
    if tls.answer is None:
        outcome = "error" if clear else "unanswered"
        response = clear[0] if clear else None
    else:
        # Only an alert before the server's Finished, and outside encryption, ends the handshake.
        rejected = any(name != "close_notify" and level == 2 or name == "user_canceled"
                       for side, level, name, finished in tls.alerts
                       if side == 0 and not finished[1] and not tls.modern)
        outcome = "error" if rejected else "ok"
        response = f"{fields['version']}, {fields['cipher']}"
    item = {"kind": "tls", "request": request, "outcome": outcome, "fields": fields, "hidden": tls.hidden}
    if response:
        item["response"] = response
    if tls.modern and not tls.finished[0] and any(side == 0 and level == 2 for side, level, _, _ in tls.alerts):
        item["hidden_outcome"] = {"outcome": "error"}
    return item


def web_requests(client, server):
    """The requests inside a plain session of the TLS model, read as HTTP/1.1, HTTP/2 or DNS."""
    items = []
    if client.startswith(b"PRI * "):
        asked, answers = {}, {}
        for side, stream in enumerate((client[24:], server)):
            table, frames = hpack.Decoder(), Reader(stream)
            while frames:
                size, kind, _, number = frames.number(3), frames.number(1), frames.number(1), frames.number(4)
                body = frames.take(size)
                if kind == 1:
                    (answers if side else asked)[number] = dict(table.decode(body))
        for number, fields in asked.items():
            answer = answers.get(number)
            items.append(({"kind": "http2", "request": f"{fields[':method']} {fields[':path']}",
                           "fields": {"host": fields[":authority"]}}, answer and answer[":status"]))
    elif client[:4] in (b"GET ", b"POST"):
        def parts(stream):
            while stream:
                head, _, stream = stream.partition(b"\r\n\r\n")
                first, *lines = head.decode().split("\r\n")
                fields = dict(line.split(": ", 1) for line in lines)
                yield first, fields
                stream = stream[int(fields.get("Content-Length", 0)):]
        answers = [first.split(" ", 1)[1] for first, _ in parts(server)]
        for index, (first, fields) in enumerate(parts(client)):
            items.append(({"kind": "http", "request": first.removesuffix(" HTTP/1.1"), "fields": {"host": fields["Host"]}},
                          answers[index] if index < len(answers) else None))
    else:
        def messages(stream):
            reader = Reader(stream)
            while reader:
                yield dns.message.from_wire(reader.vector(2))
        questions, answers = list(messages(client)), list(messages(server))
        need(len(questions) == len(answers), "a question without an answer")
        for question, answer in zip(questions, answers):
            need(question.is_response(answer), "an answer to another question")
            name = question.question[0]
            items.append(({"kind": "dns", "request": f"A {name.name.to_text(True)}"},
                          f"NOERROR, {len(answer.answer)} answer(s)"))
    for item, answer in items:
        item.update({"response": answer, "outcome": "ok"} if answer else {"outcome": "unanswered"})
        item["inside"] = True
    return [item for item, _ in items]


def views(items):
    """The records of a monitor without the secrets, and of one that has them."""
    marks = ("inside", "hidden", "hidden_outcome")
    plain = [{name: value for name, value in item.items() if name not in marks} for item in items]
    opened = [dict(part, **item.get("hidden_outcome", {})) for part, item in zip(plain, items)]
    for part, item in zip(opened, items):
        if item.get("hidden"):
            part["fields"] = {**part["fields"], **item["hidden"]}
    return [part for part, item in zip(plain, items) if not item.get("inside")], opened


def check_tls(client, server, marks, log):
    tls = TLS(client, server, marks, log)
    seen, fields = tls.run()
    readable = tls.answer is not None and any(tls.data)
    return seen, [tls_result(tls, fields)] + (web_requests(*map(bytes, tls.data)) if readable else [])



def open_tls(segments, log):
    """Decrypt a session that another protocol started. Each segment is a side, a time and bytes."""
    streams, marks = [b"", b""], [[], []]
    for side, time, data in segments:
        marks[side].append((len(streams[side]), time))
        streams[side] += data
    tls = TLS(*streams, marks, log)
    tls.web = False
    seen, fields = tls.run()
    need(tls.answer is not None, "a session that cannot be read")
    return seen, tls_result(tls, fields), tls.turns


# SSH

MESSAGES = {
    1: "disconnect", 2: "ignore", 4: "debug", 5: "service", 6: "accept", 7: "ext-info", 20: "kexinit",
    21: "newkeys", 192: "ping", 193: "pong",
}
REASONS = {
    3: "key-exchange-failed", 9: "host-key-not-verifiable", 11: "by-application",
    12: "too-many-connections", 14: "no-more-auth-methods",
}
HASHES = {
    "ecdh-sha2-nistp384": "sha384", "diffie-hellman-group16-sha512": "sha512",
    "sntrup761x25519-sha512": "sha512",
}
BLOBS = {
    "curve25519-sha256": (32, 32), "ecdh-sha2-nistp256": (65, 65), "ecdh-sha2-nistp384": (97, 97),
    "sntrup761x25519-sha512": (1190, 1071), "mlkem768x25519-sha256": (1216, 1120),
}
CIPHERS = {"aes128-gcm@openssh.com": 16, "aes256-gcm@openssh.com": 32}


def text(data):
    return struct.pack("!I", len(data)) + data


class SSH:
    def __init__(self, client, server, marks, log):
        self.seen, self.fields = set(), {}
        self.streams = [client, server]
        self.marks = marks
        self.place = [0, 0]
        self.secrets = {}
        for line in log:
            cookie, label, secret = line.split()
            need(label == "SHARED_SECRET", "an unknown key type")
            self.secrets[bytes.fromhex(cookie)] = bytes.fromhex(secret)
        self.keys = [None, None]
        self.next = [None, None]
        self.opaque = [False, False]
        self.offers = [None, None]
        self.session = b""
        self.rounds = 0
        self.channels = {}
        self.keystrokes = 0
        self.sftp, self.sizes, self.waiting_calls = {}, {}, {}
        self.wrong_guess = False
        self.inside = []
        self.tried = None
        self.forwards = []
        self.authenticated = False

    def run(self):
        client, server = self.streams
        lines = []
        rest = server
        while rest and not rest.startswith(b"SSH-") and b"\r\n" in rest:
            line, rest = rest.split(b"\r\n", 1)
            lines.append(line)
        self.place[1] = len(server) - len(rest)
        versions = [b"", b""]
        for side in (0, 1):
            data = self.streams[side][self.place[side] :]
            if data.startswith(b"SSH-"):
                versions[side] = data.split(b"\r\n", 1)[0]
                self.place[side] += len(versions[side]) + 2
        self.versions = versions
        if lines == [b"Protocol mismatch."] and not rest:
            need(versions[0].startswith(b"SSH-1.5"), "a needless mismatch")
            return {"version.mismatch"}, []
        if lines:
            self.seen.add("version.greeting")
        need(versions[1], "no server version")
        if not client:
            return {"version.server-only"}, []
        self.seen.add("version.2.0")
        if versions[1].startswith(b"SSH-1.99"):
            self.seen.add("version.1.99")
        if b" " in versions[1]:
            self.seen.add("version.comment")
        self.fields["client"], self.fields["server"] = (item.decode() for item in versions)
        # Take packets in the order of their TCP segments.
        while True:
            ready = [side for side in (0, 1) if self.place[side] < len(self.streams[side])]
            if not ready:
                break
            side = min(ready, key=lambda side: (self.time(side), side))
            self.packet(side)
        open_channels = [item for item in self.channels.values() if item["closed"] != {0, 1}]
        need(not open_channels, "a channel stays open")
        if self.keystrokes >= 4:
            self.seen.add("shell.keystrokes")
        item = {"kind": "ssh", "request": self.fields["client"], "response": self.fields["server"],
                "outcome": "ok", "fields": self.fields}
        return self.seen, [item] + self.inside

    def record(self, kind, request, response, good, **fields):
        """A transaction that only the secrets show."""
        fields = {name: value for name, value in fields.items() if value is not None}
        self.inside.append({"kind": kind, "request": request, "response": response,
                            "outcome": "ok" if good else "error", "fields": fields, "inside": True})

    def answer_login(self, response):
        method, user, key = self.tried
        if key is not None:
            key = "SHA256:" + base64.b64encode(hashlib.sha256(key).digest()).decode().rstrip("=")
        self.record("ssh-auth", f"{method} {user}", response,
                    response in ("success", "accepted", "partial success"), user=user, key=key)

    def time(self, side):
        """When the next packet of one side is complete."""
        place, stream = self.place[side], self.streams[side]
        end = place + 4
        if not (self.opaque[side] and self.cipher != "aes256-ctr"):
            end += int.from_bytes(stream[place : place + 4], "big")
        return [time for start, time in self.marks[side] if start < end][-1]

    def packet(self, side):
        stream, place = self.streams[side], self.place[side]
        size = int.from_bytes(stream[place : place + 4], "big")
        if self.opaque[side]:
            if self.cipher == "aes256-ctr":
                need(size % 16 == 0 and place + 4 + size + 32 <= len(stream), "a bad encrypted length")
                self.place[side] += 4 + size + 32
            else:
                self.place[side] = len(stream)
            return
        need(12 <= size <= 40000, "a bad packet length")
        if self.keys[side]:
            cipher, fixed, counter = self.keys[side]
            need(size % 16 == 0, "a packet does not fill its blocks")
            self.keys[side][2] = (counter + 1) % 2**64
            body = stream[place + 4 : place + 20 + size]
            need(len(body) == size + 16, "a packet ends early")
            try:
                body = cipher.decrypt(fixed + counter.to_bytes(8, "big"), body, stream[place : place + 4])
            except Exception as error:
                raise Bad(f"a packet does not decrypt ({type(error).__name__})") from error
            self.place[side] += 20 + size
        else:
            need((size + 4) % 8 == 0, "a packet does not fill its blocks")
            body = stream[place + 4 : place + 4 + size]
            need(len(body) == size, "a packet ends early")
            self.place[side] += 4 + size
        need(4 <= body[0] < size, "bad padding")
        self.message(side, Reader(body[1 : size - body[0]]))

    def message(self, side, reader):
        kind = reader.number(1)
        payload = reader.data
        if kind == 20:
            self.proposal(side, reader, payload)
        elif kind == 21:
            reader.end("NEWKEYS")
            self.keys[side], self.opaque[side] = self.next[side], self.next[side] is None
        elif 30 <= kind <= 34:
            self.exchange(side, kind, reader, payload)
        elif kind == 1:
            self.seen.add(f"disconnect.{REASONS[reader.number(4)]}")
            reader.vector(4), reader.vector(4)
        elif kind in (2, 4):
            self.seen.add(f"transport.{MESSAGES[kind]}")
        elif kind == 5:
            need(reader.vector(4) == b"ssh-userauth", "an unknown service")
        elif kind == 6:
            self.seen.add("transport.service")
        elif kind == 7:
            for _ in range(reader.number(4)):
                reader.vector(4), reader.vector(4)
            reader.end("EXT_INFO")
            self.seen.add("transport.ext-info")
        elif kind == 192:
            self.pinged = reader.vector(4)
        elif kind == 193:
            need(reader.vector(4) == self.pinged, "a wrong pong")
            self.seen.add("transport.ping")
        elif 50 <= kind <= 61:
            self.login(side, kind, reader)
        elif 80 <= kind <= 82:
            self.ask_global(side, kind, reader)
        elif 90 <= kind <= 100:
            self.channel(side, kind, reader)
        else:
            raise Bad(f"unknown SSH message {kind}")

    def proposal(self, side, reader, payload):
        cookie = reader.take(16)
        lists = [reader.vector(4).decode().split(",") for _ in range(10)]
        guess = reader.number(1)
        need(reader.number(4) == 0, "reserved bits are set")
        reader.end("KEXINIT")
        self.offers[side] = (payload, lists, guess, cookie)
        if self.rounds == 0:
            chosen = [lists[index + side % 2 if index else 0] for index in (0, 2, 4, 6)]
            self.fields["hasshServer" if side else "hassh"] = hashlib.md5(
                ";".join(",".join(item) for item in chosen).encode()).hexdigest()
        if side == 0:
            self.values = []
        if side == 1:
            mine, theirs = self.offers[0][1], lists
            def agree(index):
                return next((name for name in mine[index] if name in theirs[index]), None)
            self.kex = agree(0)
            if self.kex is None:
                return
            self.host, self.cipher = agree(1), agree(2)
            self.seen |= {f"kex.{self.kex}", f"hostkey.{self.host}", f"cipher.{self.cipher}"}
            if self.offers[0][2]:
                right = mine[0][0] == theirs[0][0] and mine[1][0] == theirs[1][0]
                self.seen.add("kex.guess.right" if right else "kex.guess.wrong")
                if not right:
                    self.values = self.values[1:]
            if self.rounds == 0 and "kex-strict-c-v00@openssh.com" in mine[0] and "kex-strict-s-v00@openssh.com" in theirs[0]:
                self.seen.add("kex.strict")

    def exchange(self, side, kind, reader, payload):
        self.values.append((side, kind, payload))
        exchanged = getattr(self, "kex", None) if self.offers[1] else None
        if side == 0 or exchanged is None:
            return
        gex = "group-exchange" in exchanged
        if gex and kind == 31:
            return
        need(kind == (33 if gex else 31), "an unexpected key exchange message")
        blob, share = reader.vector(4), reader.vector(4)
        signature = Reader(reader.vector(4))
        reader.end("the server's key exchange")
        expected = self.host if not self.host.startswith("ssh-ed25519") else "ssh-ed25519"
        need(signature.vector(4).decode() == expected, "another signature algorithm")
        kind_of_key = Reader(blob).vector(4).decode()
        need(kind_of_key == ("ssh-rsa" if self.host.startswith("rsa") else self.host), "another host key")
        offers = [Reader(item) for _, code, item in self.values if code in ((32,) if gex else (30,))]
        mine = offers[-1]
        mine.number(1)
        value = mine.vector(4)
        mine.end("the client's key exchange")
        if exchanged in BLOBS:
            need((len(value), len(share)) == BLOBS[exchanged], "key shares have the wrong size")
        group = b""
        if gex:
            group = next(item for _, code, item in self.values if code == 34)[1:]
            group += next(item for _, code, item in self.values if code == 31)[1:]
        if self.rounds == 0:
            digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
            self.fields["host_key_alg"], self.fields["host_key"] = self.host, f"SHA256:{digest}"
        else:
            self.seen.add("kex.rekey")
        self.rounds += 1
        self.next = [None, None]
        cookie = self.offers[0][3]
        if self.cipher not in CIPHERS or cookie not in self.secrets:
            return
        secret = text(self.secrets[cookie])
        name = HASHES.get(exchanged, "sha256")
        digest = hashlib.new(name, b"".join(
            [text(self.versions[0]), text(self.versions[1]), text(self.offers[0][0]), text(self.offers[1][0]),
             text(blob), group, text(value), text(share), secret])).digest()
        self.session = self.session or digest

        def derive(letter, size):
            result = hashlib.new(name, secret + digest + letter + self.session).digest()
            while len(result) < size:
                result += hashlib.new(name, secret + digest + result).digest()
            return result[:size]

        for side, (iv, key) in enumerate(((b"A", b"C"), (b"B", b"D"))):
            start = derive(iv, 12)
            self.next[side] = [AESGCM(derive(key, CIPHERS[self.cipher])), start[:4], int.from_bytes(start[4:], "big")]

    def login(self, side, kind, reader):
        if kind == 50:
            user = reader.vector(4).decode()
            need(user and reader.vector(4) == b"ssh-connection", "a bad login")
            method = reader.vector(4).decode()
            self.method, self.query = method, False
            self.tried = (method, user, None)
            if method == "password":
                self.change = reader.number(1)
                reader.vector(4)
                if self.change:
                    reader.vector(4)
                    self.seen.add("auth.password-change")
                    self.tried = ("password-change", user, None)
            elif method == "publickey":
                signed = reader.number(1)
                name, blob = reader.vector(4), reader.vector(4)
                need(Reader(blob).vector(4) == name, "another key type")
                self.tried = ("publickey" if signed else "publickey-query", user, blob)
                if signed:
                    need(Reader(reader.vector(4)).vector(4) == name, "another signature")
                else:
                    self.query = (name, blob)
            elif method == "keyboard-interactive":
                reader.vector(4), reader.vector(4)
            elif method == "hostbased":
                values = [reader.vector(4) for _ in range(5)]
                self.tried = (method, user, values[1])
            else:
                need(method == "none", "an unknown login method")
            reader.end("a login")
            self.seen.add(f"auth.{method}")
        elif kind == 51:
            reader.vector(4)
            partial = reader.number(1)
            self.seen.add("auth.partial-success" if partial else "auth.failure")
            self.answer_login("partial success" if partial else "failure")
        elif kind == 52:
            self.authenticated = True
            self.answer_login("success")
            self.seen.add("auth.success")
        elif kind == 53:
            self.seen.add("auth.banner")
        elif kind == 60 and self.method == "publickey":
            need((reader.vector(4), reader.vector(4)) == self.query, "an answer for another key")
            self.seen.add("auth.publickey-query")
            self.answer_login("accepted")
        elif kind == 60 and self.method == "password":
            self.answer_login("password expired")

    def ask_global(self, side, kind, reader):
        need(self.authenticated, "a request before login")
        if kind == 80:
            name = reader.vector(4).decode()
            wants = reader.number(1)
            known = {"keepalive@openssh.com": "keepalive", "hostkeys-00@openssh.com": "hostkeys"}
            self.seen.add(f"global.{known.get(name, name)}")
            self.asked = side if wants else None
            self.forward = None
            if "tcpip-forward" in name:
                address, port = reader.vector(4).decode() or "*", reader.number(4)
                self.forward = f"{name} {address}:{port}"
        else:
            need(self.asked == 1 - side, "an answer without a question")
            self.seen.add("global.success" if kind == 81 else "global.failure")
            if self.forward:
                rest = len(reader.data) - reader.place
                text = f"port {reader.number(4)}" if rest == 4 else "OK"
                self.record("ssh-forward", self.forward, text if kind == 81 else "refused", kind == 81)

    def channel(self, side, kind, reader):
        need(self.authenticated, "a channel before login")
        if kind == 90:
            name = reader.vector(4).decode()
            number = reader.number(4)
            need(not any(item["numbers"].get(side) == number and item["closed"] != {0, 1}
                         for item in self.channels.values()), "a channel number is in use")
            self.channels[len(self.channels)] = {
                "name": name, "numbers": {side: number}, "opener": side, "closed": set(), "exec": None,
                "label": name, "count": [0, 0], "answer": None, "stream": [bytearray(), bytearray()]}
            if name in ("direct-tcpip", "forwarded-tcpip"):
                reader.take(8)
                self.channels[len(self.channels) - 1]["label"] += f" {reader.vector(4).decode() or '*'}:{reader.number(4)}"
            elif name.startswith("direct-streamlocal"):
                reader.take(8)
                self.channels[len(self.channels) - 1]["label"] += f" {reader.vector(4).decode()}"
            return
        number = reader.number(4)
        # The recipient's own number identifies the channel.
        found = [item for item in self.channels.values()
                 if item["numbers"].get(1 - side) == number and item["closed"] != {0, 1}]
        need(len(found) == 1, "an unknown channel")
        item = found[0]
        if kind == 91:
            item["numbers"][side] = reader.number(4)
            self.seen |= {"channel.open", f"channel.{item['name']}"}
            if sum(one["closed"] != {0, 1} for one in self.channels.values()) > 1:
                same = [one["name"] for one in self.channels.values() if one["closed"] != {0, 1}]
                if same.count("session") > 1:
                    self.seen.add("channel.multiplexed")
        elif kind == 92:
            item["closed"] = {0, 1}
            self.seen.add("channel.open-failure")
            reader.number(4)
            item["answer"] = f"open failed: {reader.vector(4).decode()}"
            self.end_channel(item)
        elif kind == 93:
            self.seen.add("channel.window-adjust")
        elif kind == 94:
            data = reader.vector(4)
            self.seen.add("channel.data")
            item["count"][side] += len(data)
            self.payload(item, side, data)
        elif kind == 95:
            need(reader.number(4) == 1, "an unknown stream")
            item["count"][side] += len(reader.vector(4))
            self.seen.add("channel.extended-data")
        elif kind == 96:
            self.seen.add("channel.eof")
        elif kind == 97:
            item["closed"].add(side)
            self.seen.add("channel.close")
            if item["closed"] == {0, 1}:
                self.end_channel(item)
        elif kind == 98:
            name = reader.vector(4).decode()
            reader.number(1)
            self.seen.add(f"request.{name}")
            item["request"] = name
            if name in ("exec", "subsystem"):
                item["exec"] = reader.vector(4).decode()
                item["label"] += f" {name} {item['exec']}"
            elif name == "shell":
                item["label"] += " shell"
            elif name == "exit-status":
                item["answer"] = f"exit {reader.number(4)}"
            elif name == "exit-signal":
                item["answer"] = f"signal {reader.vector(4).decode()}"
        elif kind == 100:
            self.seen.add("channel.request-failure")
            item["answer"] = "refused"

    def end_channel(self, item):
        answer = item["answer"] or "closed"
        sent = None
        if (item["exec"] or "").startswith("scp -t"):
            line, rest = bytes(item["stream"][0]).split(b"\n", 1)
            _, size, name = line.split(b" ", 2)
            need(len(rest) == int(size) + 1 and rest[-1] == 0, "a file of another size")
            sent = f"{hashlib.sha256(rest[:-1]).hexdigest()} {int(size)} {name.decode()}"
        self.record("ssh-channel", item["label"], answer, answer in ("closed", "exit 0"),
                    orig_bytes=str(item["count"][0]), resp_bytes=str(item["count"][1]), sent_file=sent)

    def payload(self, item, side, data):
        if item["exec"] == "sftp":
            stream = self.sftp.setdefault((id(item), side), bytearray())
            stream += data
            while len(stream) >= 4 and len(stream) >= 4 + int.from_bytes(stream[:4], "big"):
                size = int.from_bytes(stream[:4], "big")
                self.file(side, stream[4], bytes(stream[5 : 4 + size]))
                del stream[: 4 + size]
        elif (item["exec"] or "").startswith("scp"):
            item["stream"][side] += data
            if side == 0 and data.startswith(b"C0644 "):
                self.seen.add("transfer.scp")
        elif item["exec"] is None and item["name"] == "session" and side == 0 and len(data) == 1:
            self.keystrokes += 1

    def file(self, side, kind, body):
        if side == 0:
            self.call, self.asks = kind, Reader(body)
            self.asks.number(4)
            if kind == 6:
                self.asks.vector(4)
                place = self.asks.number(8)
                self.moved.add(place, self.asks.vector(4))
            self.waiting_calls[bytes(body[:4])] = self.call, self.asks
            return
        self.call, self.asks = self.waiting_calls.pop(bytes(body[:4]), (self.call, self.asks))
        names = {(5, 103): "read", (6, 101): "write", (12, 104): "list", (18, 101): "manage",
                 (13, 101): "manage", (14, 101): "manage"}
        if (self.call, kind) in names:
            self.seen.add(f"sftp.{names[self.call, kind]}")
        if kind == 101 and int.from_bytes(body[4:8], "big") > 1:
            self.seen.add("sftp.error")
        names = {16: "REALPATH", 17: "STAT", 18: "RENAME", 13: "REMOVE", 14: "MKDIR"}
        answer = Reader(body)
        answer.number(4)
        if self.call in names:
            text = [self.asks.vector(4).decode() for _ in range(2 if self.call == 18 else 1)]
            response = "OK"
            if kind == 104:
                answer.number(4)
                response = answer.vector(4).decode()
            elif kind == 105 and answer.number(4) & 1:
                self.sizes[text[0]] = answer.number(8)
            elif kind == 101 and answer.number(4):
                response = answer.vector(4).decode()
            self.record("sftp", " ".join([names[self.call], *text]), response, kind != 101 or not body[7])
        elif self.call in (3, 11):
            self.path, self.listed = self.asks.vector(4).decode(), self.call == 11
            self.moved = Moved(self.path, self.sizes.get(self.path, 0))
            self.reads = self.call == 3 and self.asks.number(4) == 1
        elif self.call == 5:
            self.asks.vector(4)
            self.moved.add(self.asks.number(8), answer.vector(4))
        elif self.call == 4:
            file = None
            if not self.listed:
                file = self.moved.text()
                back, twice, _ = self.moved.marks()
                if back or twice:
                    self.seen.add("sftp.rewritten" if twice else "sftp.unordered")
                elif self.moved.parts[0][0]:
                    self.seen.add("sftp.resumed")
            self.record("sftp", f"{'OPENDIR' if self.listed else 'OPEN'} {self.path}", "OK", True,
                        received_file=file if self.reads else None, sent_file=None if self.reads else file,
                        executable=None if self.listed else FlowContents.program(self.moved.start())[0])


class Moved:
    """The parts of one file as they came."""

    def __init__(self, name, size=0):
        self.name, self.size, self.first_size, self.parts = name, size, size, []
        self.cut = False

    def add(self, place, data):
        self.parts.append((place, data))

    def resize(self, size):
        self.cut = any(place + len(data) > size for place, data in self.parts)
        self.parts = [(place, data[: max(0, size - place)]) for place, data in self.parts]
        self.size = size

    def marks(self):
        """Whether a part lies before the end of the last one, and whether a byte came twice."""
        back = any(a[0] + len(a[1]) > b[0] for a, b in zip(self.parts, self.parts[1:]))
        seen, twice = bytearray(self.end()), False
        for place, data in self.parts:
            twice = twice or any(seen[place : place + len(data)])
            seen[place : place + len(data)] = b"\1" * len(data)
        return back, twice, sum(seen)

    def end(self):
        return max((place + len(data) for place, data in self.parts), default=0)

    def start(self):
        """The bytes before the first gap."""
        whole = bytearray(self.end())
        for place, data in self.parts:
            whole[place : place + len(data)] = data
        size = 0
        for place, data in sorted(self.parts):
            if place > size:
                break
            size = max(size, place + len(data))
        return bytes(whole[:size])

    def text(self):
        _, _, seen = self.marks()
        if not seen:
            return None
        total = max(self.size, self.end())
        if seen < total:
            return f"- {seen}/{total} {self.name}".strip()
        whole = bytearray(total)
        for place, data in self.parts:
            whole[place : place + len(data)] = data
        return f"{hashlib.sha256(whole).hexdigest()} {total} {self.name}".strip()


def check_ssh(client, server, marks, log):
    return SSH(client, server, marks, log).run()
