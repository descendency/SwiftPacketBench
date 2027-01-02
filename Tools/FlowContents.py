"""Read the contents of files in flows: the headers of Windows programs and the messages of OCSP.

Written from Microsoft's "PE Format" and RFC 6960. The module `cryptography` reads each OCSP message with one
certificate a second time.
"""

import base64
import calendar
import hashlib
import struct
import time
import urllib.parse

from cryptography import x509
from cryptography.x509 import ocsp

import FlowSecrets

MACHINES = {0x14C: "I386", 0x8664: "AMD64", 0xAA64: "ARM64"}
SUBSYSTEMS = {1: ("NATIVE", "native"), 2: ("WINDOWS_GUI", "gui"), 3: ("WINDOWS_CUI", "console"),
              10: ("EFI_APPLICATION", "efi")}
TABLES = {0: "exports", 1: "imports", 4: "certificates", 6: "debug", 14: "dotnet"}
STATUSES = {0: "successful", 1: "malformedRequest", 2: "internalError", 3: "tryLater", 5: "sigRequired",
            6: "unauthorized"}
REASONS = {0: "unspecified", 1: "keyCompromise", 2: "cACompromise", 3: "affiliationChanged", 4: "superseded",
           5: "cessationOfOperation", 6: "certificateHold", 8: "removeFromCRL", 9: "privilegeWithdrawn",
           10: "aACompromise"}
HASHES = {"2b0e03021a": ("sha1", 20), "608648016503040201": ("sha256", 32)}
NONCE = "2b0601050507300102"


def need(ok, reason):
    FlowSecrets.need(ok, reason)


# Windows programs


def program(data):
    """Return what the headers say, and the behaviours that they show. The text is None if there are none."""
    if data[:2] != b"MZ" or len(data) < 64:
        return None, set()
    place = struct.unpack_from("<I", data, 60)[0]
    if data[place : place + 4] != b"PE\0\0":
        return None, {"malformed.dos"}
    machine, count, compiled, _, _, size, traits = struct.unpack_from("<HHIIIHH", data, place + 4)
    place += 24
    seen = {f"machine.{MACHINES[machine].lower()}" if machine in MACHINES else "machine.unknown"}
    seen.add("kind.driver" if traits & 0x1000 else "kind.library" if traits & 0x2000 else "kind.program")
    names = [name for bit, name in ((size > 0, "exe"), (traits & 0x2000, "dll")) if bit]
    system = subsystem = tables = "-"
    magic = struct.unpack_from("<H", data, place)[0] if size else None
    if magic is None:
        seen.add("malformed.no-optional-header")
    elif magic not in (0x10B, 0x20B):
        seen.add("malformed.optional-header")
    else:
        wide = magic == 0x20B
        need(bool(traits & 0x100) != wide and size == (240 if wide else 224), "a header of the wrong kind")
        system = "{}.{}".format(*struct.unpack_from("<HH", data, place + 40))
        number, flags = struct.unpack_from("<HH", data, place + 68)
        subsystem, short = SUBSYSTEMS.get(number, (str(number), "unknown"))
        seen |= {"format.pe32+" if wide else "format.pe32", f"subsystem.{short}"}
        if int(system.partition(".")[0]) < 5:
            seen.add("system.old")
        names += ["64bit"] * wide
        marks = [name for bit, name in ((0x40, "aslr"), (0x100, "dep"), (0x80, "integrity")) if flags & bit]
        seen |= {f"protection.{name}" for name in marks + ["no-seh"] * bool(flags & 0x400)} or {"protection.none"}
        names += marks + ["seh"] * (not flags & 0x400)
        start = place + (108 if wide else 92)
        need(struct.unpack_from("<I", data, start)[0] == 16, "a short list of tables")
        found = [name for index, name in TABLES.items() if struct.unpack_from("<I", data, start + 8 + index * 8)[0]]
        seen |= {f"table.{name}" for name in found}
        tables = ",".join(found) or "-"
    place += size
    sections = "-"
    if count > 96:
        seen.add("malformed.sections")
    elif place + count * 40 > len(data):
        seen.add("malformed.cut")
    elif count:
        found = [data[place + index * 40 :][:8].rstrip(b"\0").decode() for index in range(count)]
        sections = ",".join(found)
        if found[0] == "UPX0":
            seen.add("sections.packed")
    return " ".join([MACHINES.get(machine, str(machine)), str(compiled), system, subsystem, ",".join(names) or "-",
                     tables, sections]), seen


# OCSP


def values(data):
    """The tag and content of each DER value."""
    found = []
    while data:
        need(len(data) > 1, "a cut DER value")
        tag, size, start = data[0], data[1], 2
        if size >= 0x80:
            start += size & 0x7F
            size = int.from_bytes(data[2:start], "big")
            need(size >= 0x80, "a long DER length")
        need(start + size <= len(data), "a cut DER value")
        found.append((tag, data[start : start + size]))
        data = data[start + size :]
    return found


def one(data, tag):
    found = values(data)
    need(len(found) == 1 and found[0][0] == tag, "another DER value")
    return found[0][1]


def moment(data):
    return str(calendar.timegm(time.strptime(data.decode(), "%Y%m%d%H%M%SZ")))


def identity(data):
    (_, algorithm), (_, name), (_, key), (tag, serial) = values(data)
    title, size = HASHES[values(algorithm)[0][1].hex()]
    need(tag == 2 and len(name) == len(key) == size, "a bad identity of a certificate")
    return f"{title} {name.hex()} {key.hex()} {serial.hex()}"


def nonces(data):
    return [one(items[-1][1], 4) for _, item in values(one(data, 0x30)) if (items := values(item))[0][1].hex() == NONCE]


def request(data, seen):
    """The certificates that a request names."""
    whole = values(one(data, 0x30))
    if len(whole) > 1:
        need(whole[1][0] == 0xA0, "no signature")
        seen.add("request.signed")
    asked = []
    for tag, value in values(whole[0][1]):
        if tag == 0xA1:
            seen.add("request.named")
        elif tag == 0x30:
            asked = [identity(values(item)[0][1]) for _, item in values(value)]
        elif tag == 0xA2:
            need(len(nonces(value)[0]) in range(1, 129), "a bad nonce")
            seen.add("nonce")
    seen |= {f"id.{item.split()[0]}" for item in asked}
    if len(asked) == 1:
        need(f"{ocsp.load_der_ocsp_request(data).serial_number:x}" == asked[0].split()[3].lstrip("0"), "another number")
    else:
        seen.add("request.several")
    return asked


def response(data, seen):
    """The status, the answers by certificate, and the end that all rows have."""
    whole = values(one(data, 0x30))
    need(whole[0][0] == 10, "no status")
    status = STATUSES[whole[0][1][0]]
    seen.add(f"status.{status}")
    need((status == "successful") == (len(whole) == 2), "an answer with a failure")
    if len(whole) == 1:
        return status, {}, "- -"
    (_, kind), (_, text) = values(one(whole[1][1], 0x30))
    need(kind.hex() == "2b0601050507300101", "not a basic answer")
    basic = values(one(text, 0x30))
    if len(basic) > 3:
        x509.load_der_x509_certificate(one(basic[3][1], 0x30) and values(basic[3][1])[0][1])
        seen.add("answer.certificate")
    (tag, who), (_, made), (_, items), *_ = values(basic[0][1])
    if tag == 0xA1:
        # One attribute of one part of the name.
        part = values(one(one(one(who, 0x30), 0x31), 0x30))
        need(part[0][1].hex() == "550403", "a name without CN")
        who = f"CN={part[1][1].decode()}"
        seen.add("responder.name")
    else:
        need(tag == 0xA2, "no responder")
        who = one(who, 4).hex()
        seen.add("responder.key")
    answers = {}
    for _, item in values(items):
        (_, name), (tag, state), (_, start), *rest = values(item)
        if tag == 0xA1:
            (_, date), *reason = values(state)
            text = REASONS[one(reason[0][1], 10)[0]] if reason else "-"
            if reason:
                seen.add(f"reason.{text}")
            text = f"revoked {moment(date)} {text}"
        else:
            need(not state, "a status with content")
            text = {0x80: "good - -", 0x82: "unknown - -"}[tag]
        seen.add(f"certificate.{text.split()[0]}")
        following = [moment(one(value, 0x18)) for tag, value in rest if tag == 0xA0]
        if not following:
            seen.add("answer.no-next-update")
        answers[identity(name)] = f"{text} {moment(start)} {following[0] if following else '-'}"
    if len(answers) > 1:
        seen.add("answer.several")
    else:
        again = ocsp.load_der_ocsp_response(data)
        need(again.certificate_status.name.lower() == text.split()[0], "another status")
        need(f"{again.serial_number:x}" == next(iter(answers)).split()[3].lstrip("0"), "another number")
    return status, answers, f"{moment(made)} {who}"


def rows(method, asked, status, answers, end):
    found = [f"{method} {status} {name} {text} {end}" for name, text in answers.items()]
    found += [f"{method} {status or '-'} {name} - - - - - {end}" for name in asked if name not in answers]
    return "; ".join(found or [f"{method} {status or '-'} - - - - - - - - - {end}"])


def stapled(data, chain):
    """An answer of a TLS server about the first certificate of its chain."""
    status, answers, end = response(data, set())
    need(status == "successful" and len(answers) == 1, "no stapled answer about one certificate")
    _, name, key, serial = next(iter(answers)).split()
    leaf = chain[0]
    need(int(serial, 16) == leaf.serial_number, "an answer about another certificate")
    need(name == hashlib.sha1(leaf.issuer.public_bytes()).hexdigest(), "an answer about another issuer")
    if len(chain) > 1:
        need(key == x509.SubjectKeyIdentifier.from_public_key(chain[1].public_key()).digest.hex(), "another key")
    return rows("stapled", [], status, answers, end)


# HTTP


def exchange(seen, number, method, target, headers, body, status, answer, payload):
    """The fields that the files of one HTTP exchange add to its record."""
    fields = {}
    kind = answer.get("content-type")
    asked = None
    if headers.get("content-type") == "application/ocsp-request":
        asked = body
    elif method == "GET" and target.startswith("/M"):
        try:
            asked = base64.b64decode(urllib.parse.unquote(target[1:]), validate=True)
        except ValueError:
            asked = None
        if asked:
            seen.add("path.escaped" if "%" in target else "path.plain")
    if asked or kind == "application/ocsp-response":
        names = request(asked, seen) if asked else []
        state, answers, end = None, {}, "- -"
        if kind == "application/ocsp-response":
            state, answers, end = response(payload, seen)
            need(set(answers) <= set(names) or not asked, "an answer that nobody wants")
            if answers and len(answers) < len(names):
                seen.add("answer.partial")
        elif status >= 500:
            seen.add("server.unavailable")
        fields["ocsp"] = rows(method, names, state, answers, end)
    found = []
    for name, data in (("upload", body), ("download", payload)):
        text, marks = program(data)
        if marks:
            seen |= marks | {f"transfer.{name}"} | ({"transfer.several"} if number else set())
        if text:
            found.append(text)
    if found:
        fields["executable"] = "; ".join(found)
    return fields
