"""Open what Kerberos and NTLM logins protect, with the keys of a key log.

FlowDirectory.py uses this module. It shares no code with the generator. The formats come from
RFC 3961, 3962, 4121, 4757 and 8009 and from MS-NLMP. `cryptography` has the ciphers.
"""

import functools
import hashlib
import hmac
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from FlowSecrets import ARC4, need

SHA2 = {19: ("sha256", 16, 16), 20: ("sha384", 32, 24)}  # The hash, the key size and the checksum size
NAMES = {17: "aes128", 18: "aes256", 19: "aes128-sha256", 20: "aes256-sha384", 23: "rc4"}


def block(key, data, decrypts=False):
    """AES without a chain."""
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    return (cipher.decryptor() if decrypts else cipher.encryptor()).update(data)


def fold(text, size):
    """The n-fold of RFC 3961, computed with long numbers."""
    bits = len(text) * 8
    whole = int.from_bytes(text, "big")
    copies, turned = b"", 0
    while not copies or len(copies) % size:
        copies += (whole >> turned | whole << bits - turned & (1 << bits) - 1).to_bytes(len(text), "big")
        turned = (turned + 13) % bits
    total = sum(int.from_bytes(copies[place : place + size], "big") for place in range(0, len(copies), size))
    limit = (1 << size * 8) - 1
    while total > limit:
        total = (total & limit) + (total >> size * 8)
    return total.to_bytes(size, "big")


@functools.lru_cache(4096)
def derive(kind, key, usage, purpose):
    label = struct.pack("!IB", usage, purpose)
    if kind in SHA2:
        name, size, short = SHA2[kind]
        size = size if purpose == 0xAA else short
        return hmac.digest(key, b"\0\0\0\1" + label + b"\0" + struct.pack("!I", size * 8), name)[:size]
    result, state = b"", fold(label, 16)
    while len(result) < len(key):
        state = block(key, state)
        result += state
    return result[: len(key)]


def chain(key, data):
    """Decrypt AES in CBC mode with ciphertext stealing and no vector."""
    short = (len(data) - 1) % 16 + 1
    need(len(data) > 16, "a short sealed message")
    start, before, last = data[: -16 - short], data[-16 - short : -short], data[-short:]
    middle = block(key, before, True)
    whole = last + middle[short:]
    plain = Cipher(algorithms.AES(key), modes.CBC(bytes(16))).decryptor().update(start + whole)
    return plain + bytes(a ^ b for a, b in zip(middle, last))


def rc4(key, data):
    return Cipher(ARC4(key), None).encryptor().update(data)


def unseal(kind, key, usage, data):
    if kind == 23:
        first = hmac.digest(key, struct.pack("<I", usage), "md5")
        plain = rc4(hmac.digest(first, data[:16], "md5"), data[16:])
        need(hmac.digest(first, plain, "md5") == data[:16], "a wrong Kerberos checksum")
        return plain[8:]
    size = SHA2[kind][2] if kind in SHA2 else 12
    body, code = data[:-size], data[-size:]
    plain = chain(derive(kind, key, usage, 0xAA), body)
    right = hmac.digest(
        derive(kind, key, usage, 0x55), bytes(16) + body if kind in SHA2 else plain, SHA2.get(kind, ("sha1",))[0])
    need(right[:size] == code, "a wrong Kerberos checksum")
    return plain[16:]


class Kerberos:
    """One login. `split` and `table` read DER."""

    def __init__(self, request, service_keys, split, table):
        self.split, self.table = split, table
        fields = table(self.inner(request, 0x6E))
        ticket = table(self.inner(self.inner(fields[3], 0x61)))
        self.kind, sealed = self.sealed(ticket[3])
        opened = table(self.inner(self.inner(unseal(self.kind, service_keys[self.kind], 2, sealed), 0x63)))
        self.session = self.key(opened[1])
        kind, sealed = self.sealed(fields[4])
        need(kind == self.kind, "two ciphers")
        self.name = NAMES[kind]
        proof = table(self.inner(self.inner(unseal(kind, self.session, 11, sealed), 0x62)))
        need(proof[2] == opened[3] and proof[1] == opened[2], "a ticket of another user")
        checksum = table(self.inner(proof[3]))
        need(checksum[0] == b"\2\3\0\x80\3" and checksum[1][:6] == b"\4\x18\x10\0\0\0", "a bad GSS-API checksum")
        self.flags = struct.unpack("<I", checksum[1][-4:])[0]
        need(bool(self.flags & 2) == (fields[2] == b"\3\5\0\x20\0\0\0"), "a mutual login or not")
        self.keys = [self.key(proof[6]), None]
        self.numbers = [0, 0]

    def inner(self, data, tag=0x30):
        parts = self.split(data, one=True) if data else (None, b"")
        need(parts[0] == tag, "a bad Kerberos value")
        value = parts[1]
        if tag != 0x30 and tag != 4 and value[:1] == b"\x30" and tag in (0x6E, 0x6F):
            return self.inner(value)
        return value

    def sealed(self, data):
        fields = self.table(self.inner(data))
        return fields[0][-1], self.inner(fields[2], 4)

    def key(self, data):
        fields = self.table(self.inner(data))
        need(fields[0][-1] == self.kind, "two ciphers")
        return self.inner(fields[1], 4)

    def reply(self, token):
        """The answer of the service, a GSS-API token."""
        body = self.inner(token, 0x60)
        need(body[11:13] == b"\2\0", "no answer")
        fields = self.table(self.inner(body[13:], 0x6F))
        kind, sealed = self.sealed(fields[2])
        opened = self.table(self.inner(self.inner(unseal(kind, self.session, 12, sealed), 0x7B)))
        if 2 in opened:
            self.keys[1] = self.key(opened[2])

    def open(self, side, token):
        """A protected message, and whether it was encrypted."""
        number, self.numbers[side] = self.numbers[side], self.numbers[side] + 1
        if self.kind == 23:
            return self.open_rc4(side, token, number)
        need(token[:2] == b"\5\4" and token[3] == 0xFF, "a bad wrap token")
        flags, extra, turned, count = struct.unpack("!xxBxHHQ", token[:16])
        need(flags & 1 == side and bool(flags & 4) == bool(self.keys[1]) and count == number, "a wrong wrap token")
        key = self.keys[1] or self.keys[0]
        body = token[16:]
        turned %= len(body)
        body = body[turned:] + body[:turned]
        head = token[:4] + bytes(4) + token[8:16]
        if flags & 2:
            plain = unseal(self.kind, key, 22 if side else 24, body)
            need(extra == 0 and plain[-16:] == head, "another header inside")
            return plain[:-16], True
        size = SHA2[self.kind][2] if self.kind in SHA2 else 12
        need(extra == size, "a bad checksum size")
        name = SHA2.get(self.kind, ("sha1",))[0]
        code = hmac.digest(derive(self.kind, key, 23 if side else 25, 0x99), body[:-size] + head, name)
        need(code[:size] == body[-size:], "a wrong signature")
        return body[:-size], False

    def open_rc4(self, side, token, number):
        key = self.keys[1] or self.keys[0]
        body = self.inner(token, 0x60)[11:]
        seals = body[4:6] == b"\x10\0"
        need(body[:4] == b"\2\1\x11\0" and body[6:8] == b"\xff\xff", "a bad RC4 token")
        mark, code, content = body[8:16], body[16:24], body[24:]
        mark = rc4(hmac.digest(hmac.digest(key, bytes(4), "md5"), code, "md5"), mark)
        need(mark == struct.pack("!I", number) + (b"\xff" if side else b"\0") * 4, "a wrong number")
        if seals:
            other = bytes(byte ^ 0xF0 for byte in key)
            content = rc4(hmac.digest(hmac.digest(other, bytes(4), "md5"), mark[:4], "md5"), content)
        digest = hashlib.md5(b"\x0d\0\0\0" + body[:8] + content).digest()
        need(hmac.digest(hmac.digest(key, b"signaturekey\0", "md5"), digest, "md5")[:8] == code, "a wrong signature")
        need(content[-1] == 1, "bad padding")
        return content[8:-1], seals


class NTLM:
    name = "ntlm"

    def __init__(self, challenge, answer, password_hash):
        def field(place):
            size, _, start = struct.unpack("<HHI", answer[place : place + 8])
            return answer[start : start + size]

        need(challenge[:12] == b"NTLMSSP\0\2\0\0\0" and answer[:12] == b"NTLMSSP\0\3\0\0\0", "a bad NTLM login")
        proof, rest = field(20)[:16], field(20)[16:]
        user, domain = (field(place).decode("utf-16-le") for place in (36, 28))
        key = hmac.digest(password_hash, (user.upper() + domain).encode("utf-16-le"), "md5")
        need(hmac.digest(key, challenge[24:32] + rest, "md5") == proof, "a wrong NTLM proof")
        flags = struct.unpack("<I", answer[60:64])[0]
        need(flags & 0x60080000 == 0x60080000 and flags & 0x10, "a login that protects nothing")
        self.seals = bool(flags & 0x20)
        session = rc4(hmac.digest(key, proof, "md5"), field(52))
        need(len(session) == 16, "a bad session key")
        self.signing, self.streams, self.numbers = [], [], [0, 0]
        for way in (b"client-to-server", b"server-to-client"):
            text = b"session key to " + way + b" %s key magic constant\0"
            self.signing.append(hashlib.md5(session + text % b"signing").digest())
            self.streams.append(Cipher(ARC4(hashlib.md5(session + text % b"sealing").digest()), None).encryptor())

    def open(self, side, token):
        need(token[:4] == b"\1\0\0\0" and token[12:16] == struct.pack("<I", self.numbers[side]), "a bad signature")
        self.numbers[side] += 1
        plain = self.streams[side].update(token[16:]) if self.seals else token[16:]
        code = self.streams[side].update(token[4:12])
        need(hmac.digest(self.signing[side], token[12:16] + plain, "md5")[:8] == code, "a wrong signature")
        return plain, self.seals
