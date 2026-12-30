"""Check the layouts written from specifications against Scapy, OpenSSL and published examples.

Messages come from Scapy or from encoders in this file. None come from the Swift encoder."""
import argparse
import base64
import json
from pathlib import Path
import random
import struct
import subprocess
import tempfile

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from scapy.all import PcapWriter, IP, TCP, Ether, Raw
from scapy.contrib import tacacs
from scapy.layers.kerberos import KRB_GSS_Wrap, KRB_InnerToken
from scapy.layers.ldap import LDAP_SASL_Buffer
from scapy.layers.ntlm import NTLMSSP_MESSAGE_SIGNATURE
from scapy.layers import smb2

from VerifyEnterprise import require

ROOT = Path(__file__).resolve().parents[1]
SECRET = b"lab secret"


def b64(data):
    return base64.b64encode(data).decode()


def raw(text):
    return base64.b64decode(text)


def blob(rng, most):
    return rng.randbytes(rng.choice((0, 1, rng.randrange(most + 1))))


# TACACS+, built and dissected by Scapy

BODIES = {
    # Kind, Scapy class, packet type, sequence numbers, whether it carries arguments
    "authenticationStart": (tacacs.TacacsAuthenticationStart, 1, (1,), False),
    "authenticationReply": (tacacs.TacacsAuthenticationReply, 1, (2, 4, 254), False),
    "authenticationContinue": (tacacs.TacacsAuthenticationContinue, 1, (3, 5, 255), False),
    "authorizationRequest": (tacacs.TacacsAuthorizationRequest, 2, (1,), True),
    "authorizationReply": (tacacs.TacacsAuthorizationReply, 2, (2,), True),
    "accountingRequest": (tacacs.TacacsAccountingRequest, 3, (1,), True),
    "accountingReply": (tacacs.TacacsAccountingReply, 3, (2,), False),
}


def tacacs_sample(rng):
    tacacs.SECRET = SECRET.decode()
    kind = rng.choice(list(BODIES))
    cls, number, sequences, listed = BODIES[kind]
    names = [f.name for f in cls.fields_desc]
    texts = {n: blob(rng, 200) for n in names if n + "_len" in names}
    values = {n: rng.randrange(256) for n in names
              if n not in texts and n not in ("arg_cnt", "arg_len_list") and not n.endswith("_len")}
    arguments = [blob(rng, 255) for _ in range(rng.choice((0, 1, 2, 9)))] if listed else []
    body = cls(**texts, **values, **({"arg_len_list": [len(a) for a in arguments]} if listed else {}))
    for argument in arguments:
        body = body / tacacs.TacacsPacketArguments(data=argument)
    header = dict(version=rng.choice((192, 193)), type=number, seq=rng.choice(sequences),
                  flags=rng.choice((0, 1, 4, 5)), session_id=rng.getrandbits(32))
    wire = bytes(tacacs.TacacsHeader(**header) / body)
    # Scapy guesses START and CONTINUE from signed lengths, so only the other kinds are read back.
    if number != 1:
        seen = tacacs.TacacsHeader(wire)
        layer, found = seen.payload.payload, []
        while isinstance(layer, tacacs.TacacsPacketArguments):
            found.append(layer.data)
            layer = layer.payload
        # Scapy stops when no bytes remain, so it does not report trailing empty arguments.
        found += [b""] * (len(arguments) - len(found))
        require(type(seen.payload) is cls and found == arguments, "Scapy arguments")

    def compare(result):
        packet = result["tacacs"]
        require(packet["kind"] == kind and packet["type"] == number, "kind")
        require({k: packet[k] for k in ("version", "sequence", "flags", "session")} == dict(
            version=header["version"], sequence=header["seq"], flags=header["flags"],
            session=header["session_id"]), "header")
        require(packet["values"] == values, "values")
        require({k: raw(v) for k, v in packet["texts"].items()} == texts, "texts")
        require([raw(a) for a in packet["arguments"]] == arguments, "arguments")
    return dict(format="tacacs", secret=b64(SECRET)), wire, compare


# Protected LDAP

def sasl_sample(rng):
    kind = rng.choice(("sealed", "windows", "rotated", "ntlm", "other"))
    sequence = rng.getrandbits(64)
    if kind == "ntlm":
        checksum, number, message = rng.randbytes(8), rng.getrandbits(32), blob(rng, 90)
        token = struct.pack("<I8sI", 1, checksum, number) + message
        seen = NTLMSSP_MESSAGE_SIGNATURE(token)
        require(seen.Checksum == checksum
                and seen.SeqNum == number, "Scapy NTLM signature")
        want = dict(ntlm=dict(checksum=b64(checksum), sequence=number, message=b64(message)))
    elif kind == "other":
        token = b"\x60" + blob(rng, 90)
        want = dict(other=dict(_0=b64(token)))
    else:
        flags = rng.choice((0, 1, 4, 5)) | (2 if kind == "sealed" else 0)
        text, checksum = blob(rng, 300), rng.randbytes(rng.choice((12, 16, 24)))
        body = text + checksum
        extra = len(checksum)
        if kind == "sealed":
            extra, count = rng.choice((0, 16)), rng.choice((0, 28))
            fields = dict(ciphertext=b64(body))
        else:
            count = extra if kind == "windows" else rng.choice((0, 1, 7, len(body), len(body) + 5, 65535))
            # Rotate one byte at a time, as section 4.2.5 describes.
            for _ in range(count):
                body = body[-1:] + body[:-1]
            fields = dict(plaintext=b64(text), checksum=b64(checksum))
        token = b"\5\4" + struct.pack("!BBHHQ", flags, 255, extra, count, sequence) + body
        # Scapy's buffer class expects LDAP after an unsealed token, which random text is not.
        seen = (LDAP_SASL_Buffer(struct.pack("!I", len(token)) + token).Buffer if kind == "sealed"
                else KRB_InnerToken(token))
        require(isinstance(seen, KRB_InnerToken) and isinstance(seen.root, KRB_GSS_Wrap), "Scapy token")
        require((int(seen.root.Flags), seen.root.EC, seen.root.RRC, seen.root.SND_SEQ)
                == (flags, extra, count, sequence), "Scapy wrap header")
        if kind != "rotated":
            # Without undoing the rotation, Scapy finds the checksum only in the Windows order.
            require(seen.root.Data == (body if kind == "sealed" else checksum), "Scapy wrap body")
        want = dict(kerberos=dict(_0=dict(flags=flags, sequence=sequence, rotation=count, extraCount=extra,
                                          **fields)))
    return (dict(format="sasl"), struct.pack("!I", len(token)) + token,
            lambda result: require(result["sasl"]["token"] == want, f"{kind} token"))


# DFS referrals

def name(rng):
    return "\\" + "".join(rng.choice("abcxyz019-.\\é漢😀") for _ in range(rng.randrange(20)))


def referral_sample(rng):
    version, count = rng.choice((1, 2, 3, 4)), rng.randrange(1, 5)
    header = struct.pack("<HHI", rng.randrange(200), count, rng.randrange(8))
    rows, entries, texts = [], [], b""
    listing = version > 2 and rng.random() < 0.5
    padding = rng.choice((b"", bytes(16))) if listing else b""
    size = {1: 0, 2: 22}.get(version, 18 + len(padding) if listing else 34)

    def store(text):
        nonlocal texts
        place = len(texts)
        texts += text.encode("utf-16-le") + b"\0\0"
        return place

    for index in range(count):
        row = dict(version=version, serverType=rng.randrange(2),
                   flags=(2 if listing else 0) | (rng.choice((0, 4)) if version == 4 else 0),
                   timeToLive=0 if version == 1 else rng.getrandbits(32))
        # Strings are measured from the start of their own entry.
        base = size * (count - index)
        fixed = struct.pack("<HH", row["serverType"], row["flags"])
        if version == 1:
            row["shareName"] = name(rng)
            body = fixed + row["shareName"].encode("utf-16-le") + b"\0\0"
            entries.append(struct.pack("<HH", 1, len(body) + 4) + body)
        elif listing:
            row["specialName"], row["expandedNames"] = name(rng), [name(rng) for _ in range(rng.randrange(4))]
            special = base + store(row["specialName"])
            others = [store(n) for n in row["expandedNames"]]
            entries.append(struct.pack("<HH", version, size) + fixed + struct.pack(
                "<IHHH", row["timeToLive"], special, len(others), base + others[0] if others else 0) + padding)
        else:
            row.update(path=name(rng), alternatePath=name(rng), networkAddress=name(rng))
            offsets = [base + store(row[k]) for k in ("path", "alternatePath", "networkAddress")]
            entry = struct.pack("<HH", version, size) + fixed
            entry += struct.pack("<I", 0) if version == 2 else b""
            entry += struct.pack("<IHHH", row["timeToLive"], *offsets) + (bytes(16) if version > 2 else b"")
            entries.append(entry)
        rows.append(row)
    wire = header + b"".join(entries) + texts
    # Scapy reads version 2 as version 1, so it can only confirm the others.
    if version > 2:
        seen = smb2.SMB2_IOCTL_RESP_GET_DFS_Referral(wire)
        for row, entry, buffer in zip(rows, seen.ReferralEntries, seen.ReferralBuffer):
            require((entry.TimeToLive, int(entry.ReferralEntryFlags)) == (row["timeToLive"], row["flags"]),
                    "Scapy referral entry")
            field, key = ("SpecialName", "specialName") if listing else ("NetworkAddress", "networkAddress")
            text = buffer.getfieldval(field)
            text = text.decode("utf-16-le") if isinstance(text, bytes) else text
            require(text.rstrip("\0") == row[key], f"Scapy {field}")

    def compare(result):
        found = result["referral"]
        require(found["pathConsumed"] == struct.unpack("<H", wire[:2])[0], "path consumed")
        require(len(found["entries"]) == count, "entry count")
        for row, entry in zip(rows, found["entries"]):
            require({k: entry.get(k) for k in row} == row, f"version {version} entry")
            require(raw(entry["padding"]) == padding, "padding")
    return dict(format="dfs"), wire, compare


# TLS 1.3, sealed by OpenSSL

SUITES = {0x1301: (hashes.SHA256(), 32, 16, AESGCM), 0x1302: (hashes.SHA384(), 48, 32, AESGCM),
          0x1303: (hashes.SHA256(), 32, 32, ChaCha20Poly1305)}


class Sender:
    def __init__(self, suite):
        self.digest, self.secret_size, self.key_size, self.cipher = SUITES[suite]
        self.wire, self.rows, self.epoch = b"", [], "clear"

    def expand(self, label, size):
        label = b"tls13 " + label
        info = struct.pack("!HB", size, len(label)) + label + b"\0"
        return HKDFExpand(algorithm=self.digest, length=size, info=info).derive(self.secret)

    def use(self, secret, epoch):
        self.secret, self.epoch, self.number = secret, epoch, 0
        self.aead, self.iv = self.cipher(self.expand(b"key", self.key_size)), self.expand(b"iv", 12)

    def clear(self, kind, content):
        self.wire += struct.pack("!BHH", kind, 0x303, len(content)) + content
        self.rows.append(("clear", 0, kind, content, 0))

    def seal(self, kind, content, padding=0):
        inner = content + bytes([kind]) + bytes(padding)
        header = struct.pack("!BHH", 23, 0x303, len(inner) + 16)
        nonce = bytes(a ^ b for a, b in zip(self.iv, self.number.to_bytes(12, "big")))
        self.wire += header + self.aead.encrypt(nonce, inner, header)
        self.rows.append((self.epoch, self.number, kind, content, padding))
        self.number += 1


def message(kind, body):
    return bytes([kind]) + len(body).to_bytes(3, "big") + body


def tls_sample(rng):
    suite = rng.choice(list(SUITES))
    client, server = Sender(suite), Sender(suite)
    nonce = rng.randbytes(32)
    secrets = {k: rng.randbytes(client.secret_size) for k in (
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET",
        "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0")}
    client.clear(22, message(1, b"\3\3" + nonce + b"\0\0\2" + struct.pack("!H", suite) + b"\1\0\0\0"))
    if rng.random() < 0.3:
        secrets["CLIENT_EARLY_TRAFFIC_SECRET"] = rng.randbytes(client.secret_size)
        client.use(secrets["CLIENT_EARLY_TRAFFIC_SECRET"], "early")
        client.seal(23, blob(rng, 60), rng.choice((0, 5)))
        client.seal(22, message(5, b""))
    server.clear(22, message(2, b"\3\3" + rng.randbytes(32) + b"\0" + struct.pack("!H", suite) + b"\0\0\0"))
    for side, who in ((client, "CLIENT"), (server, "SERVER")):
        if rng.random() < 0.5:
            side.clear(20, b"\1")
        side.use(secrets[who + "_HANDSHAKE_TRAFFIC_SECRET"], "handshake")
        flight = message(8, b"\0\0") * (side is server) + message(20, rng.randbytes(32))
        # A handshake message may span records.
        cut = rng.randrange(1, len(flight))
        for part in (flight[:cut], flight[cut:]):
            side.seal(22, part, rng.choice((0, 0, 1, 300)))
        side.use(secrets[who + "_TRAFFIC_SECRET_0"], "application")
        for _ in range(rng.randrange(1, 4)):
            # Content that ends with zeros must not be mistaken for padding.
            side.seal(23, blob(rng, 400) + bytes(rng.choice((0, 3))), rng.choice((0, 0, 1, 40)))
            if rng.random() < 0.4:
                side.seal(22, message(24, b"\0"))
                side.use(side.expand(b"traffic upd", side.secret_size), "application")
        side.seal(21, b"\1\0")
    log = "\n".join(f"{k} {nonce.hex()} {v.hex()}" for k, v in secrets.items())

    def compare(result):
        for side, reverse in ((client, False), (server, True)):
            found = [(r["epoch"], r["sequence"], r["contentType"], raw(r["content"]), r["padding"])
                     for r in result["records"] if r["reverse"] == reverse]
            require(found == side.rows, "TLS records")
    return dict(format="tls13", server=b64(server.wire), keyLog=log), client.wire, compare


SAMPLES = dict(tacacs=tacacs_sample, sasl=sasl_sample, dfs=referral_sample, tls13=tls_sample)


def probe(binary, folder, rows):
    path = folder / "probes.json"
    path.write_text(json.dumps(rows))
    capture = folder / "one.pcap"
    if not capture.exists():
        with PcapWriter(str(capture)) as writer:
            link = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            writer.write(link / IP(src="192.0.2.1", dst="192.0.2.2") / TCP() / Raw(b"x"))
    output = subprocess.check_output([binary, "inspect", capture, f"probe-specifications {path}"], text=True)
    results = json.loads(output)
    require(len(results) == len(rows), "probe count")
    return results


def check_samples(binary, folder, count):
    rows, checks, damaged = [], [], []
    for kind, build in SAMPLES.items():
        for index in range(count):
            rng = random.Random(f"{kind}/{index}")
            row, wire, compare = build(rng)
            row["data"] = b64(wire)
            rows.append(row)
            checks.append((kind, index, wire, compare))
            changed = bytearray(wire)
            changed[rng.randrange(len(wire))] ^= 1 << rng.randrange(8)
            damaged += [(kind, "short", wire[:-1], dict(row, data=b64(wire[:-1]))),
                        (kind, "changed", bytes(changed), dict(row, data=b64(bytes(changed))))]
    for (kind, index, wire, compare), result in zip(checks, probe(binary, folder, rows)):
        try:
            compare(result)
            if kind != "tls13":
                require(result["bytes"] == len(wire) and raw(result["encoded"]) == wire, "encoding differs")
        except (KeyError, ValueError) as error:
            raise ValueError(f"{kind} sample {index}: {error!r}\n{wire.hex()}\n{result}") from error
    rejected = 0
    for (kind, how, wire, _), result in zip(damaged, probe(binary, folder, [d[-1] for d in damaged])):
        accepted = bool(result)
        rejected += not accepted
        if how == "short":
            require(not accepted, f"{kind} accepted a truncated message")
        elif kind == "tls13":
            # Only the unprotected hello can change unnoticed.
            if accepted:
                require(sum(r["epoch"] != "clear" for r in result["records"]) > 0, "changed TLS record")
        elif accepted:
            require(raw(result["encoded"]) == wire[:result["bytes"]], f"{kind} lost a changed byte")
    return len(rows), len(damaged), rejected


def check_scapy_limits():
    """Record why these layouts do not follow Scapy, and notice if a later version differs."""
    from scapy.layers.tls.record_tls13 import TLSInnerPlaintext
    padded = TLSInnerPlaintext(b"data" + bytes([23]) + bytes(3))
    require(padded.type != 23, "Scapy now removes TLS 1.3 padding")
    entry = struct.pack("<HHHHIIHHH", 2, 22, 0, 0, 0, 300, 22, 22, 22)
    require(type(smb2.DFS_REFERRAL(entry)) is type(smb2.DFS_REFERRAL(b"\1" + entry[1:])),
            "Scapy now reads version 2 referrals")
    tacacs.SECRET = SECRET.decode()
    wire = bytes(tacacs.TacacsHeader(type=2, seq=2) / tacacs.TacacsAuthorizationReply(server_msg=b"text"))
    require(b"text" not in wire and b"text" in bytes(tacacs.TacacsHeader(wire)),
            "Scapy now keeps TACACS+ obfuscation when it rebuilds a packet")
    token = KRB_InnerToken(b"\5\4\0\xff\0\4\0\0" + bytes(8) + b"textMACS")
    require(token.root.Data == b"text", "Scapy now undoes wrap token rotation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--samples", type=int, default=1500, help="Messages of each kind")
    args = parser.parse_args()
    binary = args.binary.resolve()
    with tempfile.TemporaryDirectory() as folder:
        count, damaged, rejected = check_samples(binary, Path(folder), args.samples)
    check_scapy_limits()
    print(f"Verified {count} TACACS+, LDAP SASL, DFS and TLS 1.3 samples built outside Swift")
    print(f"Rejected {rejected} of {damaged} damaged samples. "
          "The others re-encoded exactly or changed only an unprotected TLS hello")


if __name__ == "__main__":
    main()
