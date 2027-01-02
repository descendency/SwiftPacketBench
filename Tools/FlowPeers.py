"""Read NetBIOS, Ident, Finger, BitTorrent, Gnutella and NCP, and report what their bytes prove.

CheckFlows.py uses this module. It shares no code with the generator. NetBIOS is read by RFC 1002, MS-MAIL
and MS-BRWS, BitTorrent by its BEPs, and every message must have no byte more or less.
"""

import re
import struct
import urllib.parse
import zlib

import FlowDirectory
from FlowDevices import datagrams, frames, item
from FlowSecrets import Reader, need

# NetBIOS names


def readable(name):
    """A name of 16 bytes, such as FILES<20>."""
    need(len(name) == 16, "a name that is not 16 bytes")
    return f"{name[:15].rstrip(b' ' + bytes(1)).decode()}<{name[15]:02x}>"


def encoded_name(data, place):
    """The name at a place, which can point to another one, and the place behind it."""
    if data[place] >= 0xC0:
        target = struct.unpack_from(">H", data, place)[0] & 0x3FFF
        need(target < place, "a pointer that does not go back")
        return encoded_name(data, target)[0], place + 2
    need(data[place] == 32 and data[place + 33] == 0, "a name without 32 letters or with a scope")
    letters = data[place + 1 : place + 33]
    need(all(0x41 <= letter <= 0x50 for letter in letters), "a letter of a name is not from A to P")
    return readable(bytes((a - 65) * 16 + b - 65 for a, b in zip(letters[::2], letters[1::2]))), place + 34


NODES = "BPMH"
CODES = {0: "NOERROR", 3: "NXDOMAIN", 5: "REFUSED", 6: "YXDOMAIN"}


def addresses(data, seen, name_is_group):
    need(data and len(data) % 6 == 0, "addresses of another size")
    for flags, in struct.iter_unpack(">H4x", data):
        need(flags & 0x1FFF == 0, "reserved flags of a name")
        seen.add(f"node.{NODES[flags >> 13 & 3]}")
        if flags >> 15:
            need(name_is_group, "a group that is no domain")
            seen.add("query.group")
    return len(data) // 6


def name_record(data, place):
    name, place = encoded_name(data, place)
    kind, network, seconds, size = struct.unpack_from(">HHIH", data, place)
    place += 10
    need(network == 1 and place + size <= len(data), "a record that is too long")
    return name, kind, seconds, data[place : place + size], place + size


def names(flow, _):
    seen, found, waiting = set(), [], {}
    for side, _, data in datagrams(flow):
        number, flags, *counts = struct.unpack_from(">6H", data)
        code, result = flags >> 11 & 15, flags & 15
        need(flags & 0x0070 == 0, "flags for a broadcast to one host")
        if not side:
            need(flags >> 15 == 0 and result == 0, "a client that answers")
            name, place = encoded_name(data, 12)
            kind, network = struct.unpack_from(">HH", data, place)
            place += 4
            need(network == 1 and counts == [1, 0, 0, int(code != 0)], "wrong counts of a question")
            if code:
                need(code in (5, 6, 8) and kind == 32, "an operation that no host asks for")
                owner, kind, seconds, value, place = name_record(data, place)
                need(owner == name and len(value) == 6 and value[2:] == bytes(map(int, flow.truth["client"].split("."))),
                     "a host registers another name or address")
                need((seconds == 0) == (code == 6), "a wrong time for a name")
                addresses(value, seen, False)
            need(place == len(data), "bytes behind a question")
            if number in waiting:
                need(waiting[number][:3] == (name, kind, code), "a number is used again")
                seen.add("query.repeated")
            waiting[number] = name, kind, code, flags
            continue
        need(flags >> 15 == 1 and number in waiting and counts == [0, 1, 0, 0], "an answer to nothing")
        name, kind, asked, earlier = waiting[number]
        owner, answered, seconds, value, place = name_record(data, 12)
        need(owner == name and place == len(data) and flags & 0x0400, "an answer for another name")
        if code == 7:
            need(struct.unpack(">H", value) == (earlier,) and seconds, "a delay of another request")
            seen.add("registration.delayed")
            continue
        del waiting[number]
        count = 0
        if kind == 33:
            need(answered == 33 and name == "*<00>", "the status of another kind")
            size = value[0]
            need(len(value) == 1 + 18 * size + 46, "a status of another size")
            count = size
            for place in range(1, 1 + 18 * size, 18):
                text = readable(value[place : place + 16])
                if struct.unpack_from(">H", value, place + 16)[0] >> 15:
                    need(text == "WORKGROUP<00>", "another group")
                    seen.add("status.groups")
            seen.update(("status.names", "status.hardware"))
        elif result == 3:
            need(answered == 10 and not value, "a negative answer with a value")
            seen.add("query.negative")
        else:
            need(answered == 32, "an answer of another type")
            count = addresses(value, seen, name.endswith("<1c>"))
            if asked == 0:
                seen.add("query.positive")
                if count > 1:
                    seen.add("query.several-addresses")
            else:
                need(code == (6 if asked == 6 else 5), "an answer to another operation")
                seen.add({5: "registration", 6: "release", 8: "refresh"}[asked] + {0: ".accepted", 5: ".refused", 6: ".active"}[result])
        found.append(item("dns", f"{'NBSTAT' if kind == 33 else 'NB'} {name}", f"{CODES[result]}, {count} answer(s)",
                          "error" if result else "ok"))
    for name, kind, _, _ in waiting.values():
        seen.add("query.unanswered")
        found.append(item("dns", f"{'NBSTAT' if kind == 33 else 'NB'} {name}", None, "unanswered"))
    return seen, found


# NetBIOS datagrams

BROWSER = {
    1: "host-announcement", 2: "announcement-request", 8: "election", 9: "backup-list-request", 10: "backup-list",
    11: "become-backup", 12: "domain-announcement", 13: "master-announcement", 15: "local-master-announcement"}


def texts(data, count):
    parts = data.split(b"\0")
    need(len(parts) == count + 1 and not parts[-1] and all(part.isascii() for part in parts), "texts that do not end")
    return [part.decode() for part in parts[:-1]]


def browser(data):
    """Checks the size and the texts of a message."""
    kind = data[0]
    if kind in (1, 12, 15):
        name = data[6:22]
        need(name.rstrip(b"\0").isalnum() or b"-" in name, "no name in an announcement")
        need(data[28:32] == b"\x0f\x01\x55\xaa", "no mark in an announcement")
        texts(data[32:], 1)
    elif kind in (2, 11, 13, 8):
        need(texts(data[{2: 2, 8: 14}.get(kind, 1) :], 1)[0], "no name")
    elif kind == 9:
        need(len(data) == 6, "a request of another size")
    else:
        texts(data[6:], data[1])
    return BROWSER[kind]


def announcements(flow, _):
    seen, found = set(), []
    for side, _, data in datagrams(flow):
        kind, flags, _, source, port, size, offset = struct.unpack_from(">BBH4sHHH", data)
        need(not side and source == bytes(map(int, flow.truth["client"].split("."))) and port == 138, "another source")
        need(size == len(data) - 14 and offset == 0 and flags & 3 == 2, "a datagram in parts")
        sender, place = encoded_name(data, 14)
        receiver, place = encoded_name(data, place)
        name, word = {16: ("unique", "DATAGRAM"), 17: ("group", "GROUP_DATAGRAM"), 18: ("broadcast", "BROADCAST")}[kind]
        seen.add(f"datagram.{name}")
        found.append(item("netbios", f"{word} {receiver}", None, "ok", source=sender, destination=receiver))
        content = data[place:]
        if content[:4] != b"\xffSMB":
            need(kind == 18 and content.isascii(), "a datagram without a text or a mailslot")
            continue
        need(content[4] == 0x25 and content[32] == 17, "no transaction")
        words = struct.unpack_from("<4HBBHIH4HBB3H", content, 33)
        count, start, setup = words[11], words[12], words[13]
        need(words[1] == count and words[0] == 0 and setup == 3 and words[15] == 1, "a wrong transaction")
        total = struct.unpack_from("<H", content, 67)[0]
        need(69 + total == len(content) == start + count, "a wrong size of a transaction")
        slot = texts(content[69:start], 1)[0]
        if slot == "\\MAILSLOT\\BROWSE":
            seen.update(("mailslot.browse", f"browser.{browser(content[start:])}"))
        else:
            need(slot == "\\MAILSLOT\\NET\\NETLOGON", "an unknown mailslot")
            seen.add("mailslot.other")
    return seen, found


# NetBIOS sessions

REASONS = {
    0x80: "not listening on called name", 0x81: "not listening for calling name", 0x82: "called name not present",
    0x83: "insufficient resources"}


def sessions(flow, log):
    seen, found, turns = set(), [], []
    called = calling = None
    for side, data, first, _ in frames(flow, lambda data: 4 + int.from_bytes(data[1:4], "big") if len(data) > 3 else None):
        kind, body = data[0], data[4:]
        if kind == 0:
            need("session.accepted" in seen, "data before the session")
            turns.append((side, flow.packets[first].time, data))
            continue
        need(data[1] == 0, "flags of a message")
        if kind == 0x85:
            need(not body, "a keep-alive with content")
            seen.add("session.keep-alive")
        elif kind == 0x81:
            need(not side and called is None, "a second request")
            called, place = encoded_name(body, 0)
            calling, place = encoded_name(body, place)
            need(place == len(body), "bytes behind the names")
        else:
            need(side and called and not found, "an answer without a request")
            outcome = "ok"
            if kind == 0x82:
                need(not body, "an answer with content")
                answer = "accepted"
                seen.add("session.accepted")
            elif kind == 0x83:
                need(len(body) == 1, "a refusal of another size")
                answer, outcome = f"refused: {REASONS.get(body[0], 'unspecified error')}", "error"
                seen.add(f"refused.0x{body[0]:x}")
            else:
                need(kind == 0x84 and len(body) == 6, "a wrong new address")
                answer = f"redirected to {'.'.join(map(str, body[:4]))}:{int.from_bytes(body[4:], 'big')}"
                seen.add("session.redirected")
            found.append(item("netbios", f"SESSION {called}", answer, outcome, source=calling, destination=called))
    if not found:
        seen.add("session.unanswered")
        found.append(item("netbios", f"SESSION {called}", None, "unanswered", source=calling, destination=called))
    if turns:
        _, files = FlowDirectory.Share(log).run(turns)
        seen.add("content.smb")
        found += files
    return seen, found


# Ident and Finger


def line_end(data):
    place = data.find(b"\r\n")
    return place + 2 if place >= 0 else None


def ident(flow, _):
    seen, found, waiting = set(), [], []
    for side, data, first, last in frames(flow, line_end):
        line = data[:-2].decode()
        if first != last:
            seen.add("reply.split")
        if not side:
            need(re.fullmatch(r"[1-9]\d*, [1-9]\d*", line) and all(int(port) < 65_536 for port in line.split(", ")), "wrong ports")
            waiting.append(line)
            if len(waiting) > 1:
                seen.add("request.pipelined")
            continue
        ports, kind, rest = line.split(" : ", 2)
        need(waiting and waiting.pop(0) == ports, "an answer about other ports")
        if kind == "ERROR":
            seen.add(f"error.{rest}")
            found.append(item("ident", f"USER {ports}", rest, "error"))
            continue
        need(kind == "USERID", "an unknown answer")
        system, _, user = rest.partition(" :")
        user = user.strip()
        seen.update(("reply.user", "system.charset" if "," in system else f"system.{system}"))
        found.append(item("ident", f"USER {ports}", f"{system} {user}", "ok", user=user, system=system))
    for ports in waiting:
        seen.add("reply.none")
        found.append(item("ident", f"USER {ports}", None, "unanswered"))
    seen.add("request.several" if len(found) > 1 else "request.single")
    return seen, found


def finger(flow, _):
    client, server = (b"".join(packet.payload for packet in flow.packets if packet.server == side).decode() for side in (False, True))
    need(client.endswith("\r\n") and client.count("\r\n") == 1, "no single line of a client")
    line = client[:-2]
    words = re.fullmatch(r"(/W)? ?([^@ ]*)((?:@[\w.]+)*)", line)
    need(words, "a request that no server knows")
    verbose, user, hosts = words.groups()
    seen = {"request.forwarded" if hosts else "request.user" if user else "request.list"}
    if verbose:
        seen.add("request.verbose")
    if hosts.count("@") > 1:
        seen.add("request.chain")
    fields = {"user": user, "host": hosts[1:]}
    request = f"FINGER {line}".strip()
    if not server:
        return seen | {"reply.none"}, [item("finger", request, None, "unanswered", **fields)]
    need(server.endswith("\r\n"), "an answer without an end")
    if "no such user" in server:
        return seen | {"reply.nobody"}, [item("finger", request, "no such user", "error", **fields)]
    count = server.count("\r\n")
    if "Login: " in server:
        seen.add("reply.user")
    if not user and not hosts:
        seen.add("reply.list")
    if count > 100:
        seen.add("reply.long")
    return seen, [item("finger", request, f"{count} lines", "ok", **fields)]


# BitTorrent


def bencoded(data, place=0):
    """One value and the place behind it. Keys must be in order."""
    first = data[place : place + 1]
    if first == b"i":
        end = data.index(b"e", place)
        text = data[place + 1 : end]
        need(re.fullmatch(rb"0|-?[1-9]\d*", text), "a wrong number")
        return int(text), end + 1
    if first in (b"l", b"d"):
        place += 1
        values = []
        while data[place : place + 1] != b"e":
            value, place = bencoded(data, place)
            values.append(value)
        if first == b"l":
            return values, place + 1
        keys = values[::2]
        need(len(values) % 2 == 0 and keys == sorted(set(keys)), "keys out of order")
        return dict(zip(keys, values[1::2])), place + 1
    end = data.index(b":", place)
    need(data[place:end].isdigit(), "a wrong length")
    size = int(data[place:end])
    need(end + 1 + size <= len(data), "a text that is too long")
    return data[end + 1 : end + 1 + size], end + 1 + size


def whole(data):
    value, end = bencoded(data)
    need(end == len(data), "bytes behind a value")
    return value


PROGRAMS = {b"TR": "Transmission", b"qB": "qBittorrent", b"DE": "Deluge", b"UT": "uTorrent"}


def program(peer):
    found = re.fullmatch(rb"-(\w\w)(\w{4})-\w{12}", peer)
    return f"{PROGRAMS[found[1]]} {found[2].decode()}" if found else None


# Names, and sizes with the byte for the type.
MESSAGES = {
    0: ("choke", 1), 1: ("unchoke", 1), 2: ("interested", 1), 3: ("not-interested", 1), 4: ("have", 5), 5: ("bitfield", None),
    6: ("request", 13), 7: ("piece", None), 8: ("cancel", 13), 9: ("port", 3), 13: ("suggest", 5), 14: ("have-all", 1),
    15: ("have-none", 1), 16: ("reject", 13), 17: ("allowed-fast", 5), 20: ("extended", None)}


def peers(flow, _):
    seen, hellos = set(), [None, None]
    asked = {}

    def size(data):
        if data[0] == 19 and data[1:20] == b"BitTorrent protocol"[: len(data) - 1]:
            return 68
        return 4 + int.from_bytes(data[:4], "big") if len(data) > 3 else None

    for side, data, _, _ in frames(flow, size):
        if hellos[side] is None:
            need(data[:20] == b"\x13BitTorrent protocol" and len(data) == 68, "no handshake")
            hellos[side] = data[28:48], data[48:]
            continue
        need(all(hellos), "messages before both handshakes")
        if len(data) == 4:
            seen.add("message.keep-alive")
            continue
        name, count = MESSAGES[data[4]]
        need(count in (None, len(data) - 4), f"{name} has another size")
        seen.add(f"message.{name}")
        if name == "request":
            asked[data[5:13]] = int.from_bytes(data[13:], "big")
        elif name in ("reject", "cancel"):
            need(asked.pop(data[5:13], None) == int.from_bytes(data[13:], "big"), f"{name} without a request")
        elif name == "piece":
            need(asked.pop(data[5:13], None) == len(data) - 13, "a part that nobody asked for")
        elif name == "extended":
            need(data[5] == 0, "another message of an extension")
            value = whole(data[6:])
            seen.update(f"extension.{key.decode()}" for key in value[b"m"])
            if value.get(b"v"):
                seen.add("extension.version")
    need(not asked or flow.truth["ending"] != "closed", "a request is open")
    torrent, peer = hellos[0]
    fields = {"info_hash": torrent.hex(), "peer": peer.decode(), "client": program(peer)}
    for hello in filter(None, hellos):
        seen.add("client.known" if program(hello[1]) else "client.unknown")
    request = f"HANDSHAKE {torrent.hex()}"
    if hellos[1] is None:
        return seen | {"handshake.unanswered"}, [item("bittorrent", request, None, "unanswered", **fields)]
    other, server = hellos[1]
    if other != torrent:
        return seen | {"handshake.other-torrent"}, [item("bittorrent", request, f"other torrent {other.hex()}", "error", **fields)]
    return seen | {"handshake.accepted"}, [item("bittorrent", request, program(server) or "accepted", "ok", **fields)]


def hash_table(flow, _):
    seen, found, waiting = set(), [], {}
    for side, _, data in datagrams(flow):
        value = whole(data)
        number, kind = value[b"t"], value[b"y"]
        if kind == b"q":
            need(not side and number not in waiting, "a query of the other node, or a number twice")
            name, arguments = value[b"q"].decode(), value[b"a"]
            target = arguments.get(b"info_hash", arguments.get(b"target"))
            need(len(arguments[b"id"]) == 20 and (target is None) == (name == "ping"), "wrong arguments")
            if waiting:
                seen.add("query.outstanding")
            seen.add(f"query.{name}")
            torrent = arguments.get(b"info_hash")
            waiting[number] = f"DHT {name}" + (f" {target.hex()}" if target else ""), {
                "peer": arguments[b"id"].hex(), "info_hash": torrent and torrent.hex()}
            continue
        need(side and number in waiting, "an answer to nothing")
        request, fields = waiting.pop(number)
        if kind == b"e":
            code, text = value[b"e"]
            seen.add("reply.error")
            found.append(item("bittorrent", request, f"{code} {text.decode()}", "error", **fields))
            continue
        need(kind == b"r" and len(value[b"r"][b"id"]) == 20, "an unknown answer")
        nodes, hosts = value[b"r"].get(b"nodes", b""), value[b"r"].get(b"values", [])
        need(len(nodes) % 26 == 0 and all(len(host) == 6 for host in hosts), "addresses of another size")
        if nodes:
            seen.add("reply.nodes")
        if hosts:
            seen.add("reply.peers")
        answer = f"{len(hosts)} peers" if hosts else f"{len(nodes) // 26} nodes" if nodes else "OK"
        found.append(item("bittorrent", request, answer, "ok", **fields))
    for request, fields in waiting.values():
        seen.add("query.unanswered")
        found.append(item("bittorrent", request, None, "unanswered", **fields))
    return seen, found


def tracker(flow, _):
    client, server = (b"".join(packet.payload for packet in flow.packets if packet.server == side) for side in (False, True))
    head, end, rest = client.partition(b"\r\n\r\n")
    need(end and not rest, "no single request")
    first, *lines = head.decode().split("\r\n")
    headers = dict(line.split(": ", 1) for line in lines)
    method, target, version = first.split(" ")
    need(method == "GET" and version == "HTTP/1.1", "an unknown request")
    path, _, query = target.partition("?")
    values = urllib.parse.parse_qs(query, encoding="latin-1", strict_parsing=True)
    torrents = [text.encode("latin-1") for text in values["info_hash"]]
    need(all(len(torrent) == 20 for torrent in torrents), "a hash of another size")
    seen, fields = set(), {"info_hash": torrents[0].hex()}
    if path == "/scrape":
        request = f"SCRAPE {torrents[0].hex()} and {len(torrents) - 1} more"
        seen.update(("request.scrape", "request.several"))
    else:
        need(path == "/announce" and len(torrents) == 1, "another path")
        peer = values["peer_id"][0].encode("latin-1")
        request = f"ANNOUNCE {torrents[0].hex()}"
        fields |= {"peer": peer.decode(), "client": program(peer)}
        seen.add(f"event.{values.get('event', ['none'])[0]}")
    web = {"host": headers["Host"], "user_agent": headers["User-Agent"]}
    if not server:
        return seen | {"reply.unanswered"}, [
            item("http", f"GET {target}", None, "unanswered", **web), item("bittorrent-tracker", request, None, "unanswered", **fields)]
    head, end, body = server.partition(b"\r\n\r\n")
    status, *lines = head.decode().split("\r\n")
    headers = dict(line.split(": ", 1) for line in lines)
    need(status == "HTTP/1.1 200 OK", "another status")
    if "Content-Length" in headers:
        need(int(headers["Content-Length"]) == len(body), "another length")
    else:
        need(flow.truth["ending"] == "closedByServer", "a body without an end")
        seen.add("reply.until-close")
    value = whole(body)
    answer, outcome = None, "ok"
    for key, name in ((b"interval", "interval"), (b"warning message", "warning")):
        if key in value:
            seen.add(f"reply.{name}")
    if b"failure reason" in value:
        need(len(value) == 1, "a failure with peers")
        answer, outcome = f"failure: {value[b'failure reason'].decode()}", "error"
        seen.add("reply.failure")
    elif b"files" in value:
        need(sorted(torrents) == list(value[b"files"]), "other torrents")
        answer = f"{len(value[b'files'])} torrents"
        seen.add("reply.scrape")
    else:
        found, more = value[b"peers"], value.get(b"peers6", b"")
        need(len(more) % 18 == 0, "addresses of another size")
        if isinstance(found, list):
            need(all(set(peer) == {b"ip", b"peer id", b"port"} for peer in found), "a peer without an address")
            seen.add("reply.list")
            count = len(found)
        else:
            need(len(found) % 6 == 0, "addresses of another size")
            count = len(found) // 6
            if count:
                seen.add("reply.compact")
        if more:
            seen.add("reply.ipv6")
        count += len(more) // 18
        if count:
            seen.add("reply.peers")
        answer = f"{count} peers"
    return seen, [item("http", f"GET {target}", "200 OK", "ok", **web), item("bittorrent-tracker", request, answer, outcome, **fields)]


# Gnutella

DESCRIPTORS = {0: "ping", 1: "pong", 2: "bye", 0x30: "route-table", 0x40: "push", 0x80: "query", 0x81: "query-hit"}


def hits(data):
    """The names of files in an answer, which ends with the ID of its program."""
    count, _, _, _ = struct.unpack_from("<BH4sI", data)
    place, found = 11, []
    for _ in range(count):
        name, more = data[place + 8 :].split(b"\0", 2)[:2]
        need(more.startswith(b"urn:sha1:"), "no hash of a file")
        found.append(name.decode())
        place += 8 + len(name) + 1 + len(more) + 1
    need(data[place : place + 4] == b"LIME" and len(data) == place + 5 + data[place + 4] + 16, "no end of the answer")
    return found


def gnutella(flow, _):
    seen, found, waiting = set(), [], {}
    steps, packed = [2, 1], [None, None]
    connect = None

    def size(data):
        if data.startswith(b"GNUTELLA"):
            mark = b"\n\n" if data.startswith((b"GNUTELLA CONNECT/0.4", b"GNUTELLA OK")) else b"\r\n\r\n"
            place = data.find(mark)
            return place + len(mark) if place >= 0 else None
        if data[:1] == b"\x78":
            return len(data)
        return 23 + int.from_bytes(data[19:23], "little") if len(data) > 22 else None

    for side, data, _, _ in frames(flow, size):
        if steps[side]:
            steps[side] -= 1
            first, *lines = data.decode().strip().split("\r\n")
            headers = dict(line.split(": ", 1) for line in lines)
            if not side and connect is None:
                need(first in ("GNUTELLA CONNECT/0.6", "GNUTELLA CONNECT/0.4"), "another greeting")
                connect = first[-3:], headers.get("User-Agent")
                seen.add(f"version.{connect[0]}")
                if "X-Ultrapeer" in headers:
                    seen.add("role.ultrapeer" if headers["X-Ultrapeer"] == "True" else "role.leaf")
                if connect[0] == "0.4":
                    steps[0] = 0
            elif side:
                status = "OK" if first == "GNUTELLA OK" else first[len("GNUTELLA/0.6 ") :]
                good = status in ("OK", "200 OK")
                seen.add("handshake.accepted" if good else "handshake.refused")
                found.append(item("gnutella", f"CONNECT {connect[0]}", status, "ok" if good else "error", user_agent=connect[1]))
                if headers.get("Content-Encoding") == "deflate":
                    packed[side] = True
            else:
                need(first == "GNUTELLA/0.6 200 OK" and found[0]["outcome"] == "ok", "another last step")
            continue
        if packed[side]:
            plain = zlib.decompress(data)
            need(len(plain) == 23 and plain[16] == 0, "no ping inside of the compression")
            seen.add("handshake.compressed")
            continue
        number, kind, payload = data[:16], DESCRIPTORS[data[16]], data[23:]
        seen.add(f"message.{kind}")
        if kind == "ping":
            need(not payload, "a ping with content")
        elif kind == "pong":
            need(len(payload) == 14, "a pong of another size")
        elif kind == "push":
            need(len(payload) == 26, "a push of another size")
        elif kind == "route-table":
            need(len(payload) == 6 if payload[0] == 0 else payload[0] == 1 and len(payload) >= 5, "a wrong table")
        elif kind == "bye":
            need(payload[-1:] == b"\0" and int.from_bytes(payload[:2], "little") == 200, "a wrong end")
        elif kind == "query":
            need(number not in waiting and payload[-1:] == b"\0", "a query twice or without an end")
            words, *more = payload[2:-1].split(b"\0")
            words = words.decode()
            if more:
                need(more[0].startswith(b"urn:sha1:"), "another extension")
                seen.add("search.by-hash")
            if side:
                seen.add("search.passed-on")
            waiting[number] = side, words, None
        else:
            asker, words, answer = waiting[number]
            need(asker != side, "an answer from the side that asked")
            waiting[number] = asker, words, answer or len(hits(payload))
    for _, words, count in waiting.values():
        seen.add("search.found" if count else "search.unanswered")
        found.append(item("gnutella", f"QUERY {words}".strip(), f"{count} files" if count else None, "ok" if count else "unanswered",
                          search=words))
    return seen, found


# NCP

FUNCTIONS = {
    20: "GET_DATE_AND_TIME", 24: "END_OF_JOB", 25: "LOGOUT", 33: "NEGOTIATE_BUFFER_SIZE", 66: "CLOSE_FILE", 68: "ERASE_FILE",
    71: "GET_FILE_SIZE", 72: "READ_FILE", 73: "WRITE_FILE", 76: "OPEN_FILE"}
PARTS = {
    23: ("BINDERY", {17: "GET_SERVER_INFORMATION", 23: "GET_LOGIN_KEY", 24: "KEYED_LOGIN", 53: "GET_OBJECT_ID"}),
    87: ("ENHANCED_FILE", {}), 104: ("DIRECTORY_SERVICES", {})}
RESULTS = {
    0x88: "INVALID_FILE_HANDLE", 0x93: "NO_READ_PRIVILEGES", 0x9C: "INVALID_PATH", 0xC5: "LOGIN_LOCKOUT", 0xDE: "BAD_PASSWORD",
    0xFF: "FAILURE"}


def ncp(flow, _):
    seen, found = set(), []
    connection = asked = None

    def size(data):
        need(data[:4] in (b"DmdT"[: len(data)], b"tNcP"[: len(data)]), "no frame")
        return int.from_bytes(data[4:8], "big") if len(data) > 7 else None

    for side, data, _, _ in frames(flow, size):
        reader = Reader(data[8:])
        need(data[:4] == (b"tNcP" if side else b"DmdT"), "a frame of the other side")
        if not side:
            need(reader.number(4) == 1, "another version")
            space = reader.number(4)
        kind, number, low, task, high = struct.unpack(">HBBBB", reader.take(6))
        if side:
            need(asked and asked[0] == number, "an answer to another request")
            code, status = reader.take(2)
            need(status == 0, "a connection that ends")
            connection = connection or high << 8 | low
            need(connection == high << 8 | low, "another connection")
            if kind == 0x9999:
                seen.add("connection.busy")
                continue
            need(kind == 0x3333, "another answer")
            _, name, function, user, wanted = asked
            rest = len(reader.data) - reader.place
            need(not wanted or wanted == rest + 16, "an answer that does not fit")
            result = RESULTS.get(code, f"code 0x{code:x}") if code else "OK"
            if code:
                seen.add(f"result.{RESULTS.get(code, 'other')}")
            elif function:
                seen.add(f"function.{name}")
            else:
                seen.add({"CREATE_CONNECTION": "connection.created", "DESTROY_CONNECTION": "connection.destroyed"}[name])
            if name == "READ_FILE" and not code:
                need(reader.number(2) == rest - 2, "a wrong size of what is read")
            found.append(item("ncp", name, result, "error" if code else "ok", function=function, user=user))
            asked = None
            continue
        need(asked is None and task == 1, "a second request")
        user = function = None
        if kind == 0x1111:
            need(connection is None and low == high == 255, "a connection that exists")
            name = "CREATE_CONNECTION"
        else:
            need(connection == high << 8 | low, "another connection")
            name = "DESTROY_CONNECTION"
            need(kind in (0x2222, 0x5555), "another request")
        if kind == 0x2222:
            function = reader.number(1)
            if function in PARTS:
                group, names = PARTS[function]
                if function == 23:
                    need(reader.number(2) == len(reader.data) - reader.place, "a wrong length of a part")
                part = reader.number(1)
                name = f"{group}.{names.get(part, part)}"
                if function == 23 and part in (24, 53):
                    reader.take(8 if part == 24 else 0)
                    need(reader.number(2) == 1, "no user")
                    login = reader.vector(1).decode()
                    need(not reader, "bytes behind a name")
                    user = login if part == 24 else None
                function = f"{function}.{part}"
            else:
                name = FUNCTIONS[function]
                if name == "WRITE_FILE":
                    reader.take(11)
                    need(reader.number(2) == len(reader.data) - reader.place, "a wrong size of what is written")
        asked = number, name, function, user, space
    if asked:
        seen.add("connection.unanswered")
        found.append(item("ncp", asked[1], None, "unanswered", function=asked[2], user=asked[3]))
    return seen, found


CHECKS = {
    "netbios-ns": names, "netbios-dgm": announcements, "netbios-ssn": sessions, "ident": ident, "finger": finger,
    "bittorrent": peers, "bittorrent-dht": hash_table, "bittorrent-tracker": tracker, "gnutella": gnutella, "ncp": ncp}


def check_peers(kind, flow, log):
    return CHECKS[kind](flow, log)
