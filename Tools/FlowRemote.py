"""Read Telnet, rlogin, rsh, and the port mapper, MOUNT and NFS of ONC RPC, and report what their bytes prove.

CheckFlows.py uses this module. It shares no code with the generator. Arguments and results are read
by the layouts of RFC 1094, 1813, 1833, 5661, 7530 and 7862, and must have no byte more or less.
"""

import re

from FlowDevices import datagrams, frames, item
from FlowSecrets import need

# Logins on a terminal


class Login:
    """What a person at the terminal would see: questions, answers and results."""

    REFUSED = re.compile(r"(?m)^[% ]*(login incorrect|authentication failed|bad passwords|login timed out)|denied", re.I)

    def __init__(self, name=None):
        self.name = name
        self.asked = self.done = None
        self.typed = self.screen = ""
        self.password = False
        self.attempts = []

    def finish(self, result, more=None):
        self.attempts.append((self.name, result, self.password))
        self.done = result
        self.asked, self.password, self.screen = None, False, ""

    def show(self, text, at_start=False):
        if self.done == "accepted":
            return
        self.screen += text
        line = self.screen.replace("\r", "").split("\n")
        ready = at_start or len(line) > 1
        if self.asked is None and self.name is not None or self.asked == "password":
            waits = self.asked == "password" and not self.typed.endswith("\r")
            if ready and self.REFUSED.search(self.screen):
                self.finish("refused")
            elif ready and self.password and line[-1] == "Password: ":
                self.finish("refused")
            elif ready and not waits and any(part.strip() for part in line[0 if at_start else 1:]) and line[-1] != "Password: ":
                self.finish("accepted")
                return
        if re.search(r"(login|Username): $", line[-1]):
            self.asked, self.typed, self.name, self.screen = "name", "", None, ""
        elif line[-1] == "Password: ":
            self.asked, self.typed, self.screen = "password", "", ""

    def type(self, text):
        if self.asked is None or self.done == "accepted":
            return
        for letter in text.replace("\r\n", "\r").replace("\r\0", "\r"):
            if letter == "\x7f":
                self.typed = self.typed[:-1]
            elif letter == "\r":
                self.screen = ""
                if self.asked == "name":
                    self.name, self.asked = self.typed, None
                else:
                    self.password, self.asked = True, "password"
                    self.typed += "\r"
            elif not self.typed.endswith("\r"):
                self.typed += letter

    def close(self):
        if self.done != "accepted" and (self.asked == "password" or self.name and self.screen == "" and not self.attempts):
            self.finish("unanswered")


def typing(texts):
    """How the client sends what a person types."""
    seen = set()
    for text in texts:
        if len(text) == 1 and text.isprintable():
            seen.add("typing.letters")
        elif len(text) > 1 and "\r" in text and text[0].isprintable():
            seen.add("typing.lines")
        if "\x7f" in text:
            seen.add("typing.corrected")
    return seen


def results(kind, attempts, fields):
    """The behaviours and transactions of some logins."""
    found, seen = [], set()
    for name, result, password in attempts:
        answer = None if result == "unanswered" else result
        found.append(item(
            kind, f"LOGIN {name}" if name else "LOGIN", answer,
            {"accepted": "ok", "refused": "error", "unanswered": "unanswered"}[result], **(fields | {"user": name})))
        seen.add(f"login.{result}")
        if not name:
            seen.add("login.no-name")
        if result == "accepted" and not password:
            seen.add("login.no-password")
    if len(attempts) > 1:
        seen.add("login.repeated")
    return seen, found


OPTIONS = {
    1: "echo", 3: "suppress-go-ahead", 24: "terminal-type", 31: "window-size", 32: "terminal-speed", 35: "display",
    37: "authentication", 38: "encryption", 39: "environment",
}


def telnet_parts(data, state):
    """Texts, commands, options and their values. `state` keeps what is incomplete."""
    data = state.pop("rest", b"") + data
    place, text = 0, b""
    while place < len(data):
        if data[place] != 255:
            text += data[place : place + 1]
            place += 1
            continue
        code = data[place + 1] if place + 1 < len(data) else None
        if code is None or 250 < code < 255 and place + 2 >= len(data):
            break
        if code == 255:
            text += b"\xff"
            place += 2
            continue
        if text:
            yield "text", text
            text = b""
        if code == 250:
            end = place + 3
            value = b""
            while data[end : end + 2] != b"\xff\xf0":
                if end + 1 >= len(data):
                    state["rest"] = data[place:]
                    return
                if data[end] == 255:
                    need(data[end + 1] == 255, "a command inside of values")
                    end += 1
                value += data[end : end + 1]
                end += 1
            yield "values", (data[place + 2], value)
            place = end + 2
        elif code > 250:
            yield {251: "will", 252: "wont", 253: "do", 254: "dont"}[code], data[place + 2]
            place += 3
        else:
            yield "command", code
            place += 2
    if text:
        yield "text", text
    if place < len(data):
        state["rest"] = data[place:]


def variables(value):
    """Names and values of RFC 1572."""
    parts = [part.partition(b"\1") for part in re.split(rb"[\0\3]", value)[1:]]
    return {name.decode(): text.decode() for name, _, text in parts}


def telnet(flow, log):
    login, seen, fields, texts = Login(), set(), {}, []
    states, sealed = [{}, {}], [False, False]
    offers = [set(), set()]
    user = None
    for packet in flow.packets:
        side = int(packet.server)
        if not packet.payload or sealed[side]:
            continue
        for kind, value in telnet_parts(packet.payload, states[side]):
            if kind == "text":
                text = value.decode()
                if side:
                    login.show(text)
                    if login.asked == "password" and login.name is None:
                        login.name = user
                else:
                    texts.append(text)
                    login.type(text)
            elif kind == "command":
                seen.add({244: "command.IP", 246: "command.AYT"}[value])
            elif kind == "will":
                seen.add(f"option.{OPTIONS[value]}")
                offers[side].add(value)
            elif kind == "wont":
                seen.add("option.refused")
            elif kind == "values":
                option, data = value
                name = OPTIONS[option]
                need(option in offers[0], f"values of {name}, which the client does not have")
                if option == 31:
                    need(len(data) == 4 and not side, "a window without a size")
                    seen.add("values.window-size")
                elif option in (24, 32, 35, 39) and side:
                    need(data == b"\1", "a question with values")
                elif option in (24, 32, 35):
                    need(data[0] == 0, "values that nobody asked for")
                    seen.add(f"values.{name}")
                    if option == 24:
                        fields["terminal"] = data[1:].decode()
                elif option == 39:
                    need(data[0] == 0, "values that nobody asked for")
                    seen.add("values.environment")
                    user = variables(data[1:]).get("USER", user)
                    if user:
                        seen.add("values.user")
                elif option == 37 and not side and data[0] == 3:
                    user = data[1:].decode()
                elif option == 37 and side and data[0] == 2:
                    need(data[1] == 2, "another method than Kerberos 5")
                    result = {2: "accepted", 1: "rejected"}[data[3]]
                    seen.add(f"authentication.{result}")
                    login.name = user
                    login.finish("accepted" if result == "accepted" else "refused")
                elif option == 38 and data[0] == 3:
                    seen.add("session.encrypted")
                    sealed[side] = True
    login.close()
    more, found = results("telnet", login.attempts, fields)
    if not found:
        found = [item("telnet", "SESSION", None, "ok", **fields)]
        more.add("session.no-login")
    everything = "".join(packet.payload.decode("latin-1") for packet in flow.packets if packet.server)
    if "timed out" in everything:
        more.add("login.timed-out")
    return seen | more | typing(texts), found


def rlogin(flow, log):
    seen, texts = set(), []
    login = opening = None
    first = True
    start = b""
    fields = {}
    for packet in flow.packets:
        data = packet.payload
        if not data:
            continue
        if packet.server:
            if first:
                first = False
                if data[0] == 1:
                    seen.add("start.denied")
                elif b"Password: " in data or len(data) == 1:
                    seen.add("start.password")
                elif data[:2] == b"\0\x80":
                    seen.update(("window.request", "start.trusted"))
                    continue
                data = data[1:]
            login.show(data.decode(), at_start=not login.attempts and not login.password)
        elif opening is None:
            start += data
            if start.count(b"\0") == 4:
                need(start[0] == 0, "no zero at the start")
                _, client, name, opening, rest = start.decode().split("\0")
                need(not rest and re.fullmatch(r"[a-z0-9]+/\d+", opening), "no terminal with a speed")
                fields = {"client_user": client, "terminal": opening.split("/")[0]}
                login = Login(name)
        elif data[:4] == b"\xff\xffss":
            need(len(data) == 12, "a window with another size")
            seen.add("window.size")
        else:
            texts.append(data.decode())
            login.type(data.decode())
    login.close()
    more, found = results("rlogin", login.attempts, fields)
    return seen | more | typing(texts), found


def rsh(flow, log):
    client, server = (b"".join(packet.payload for packet in flow.packets if packet.server == side) for side in (False, True))
    port, own, name, command, rest = client.split(b"\0", 4)
    need(re.fullmatch(rb"\d{1,5}", port), "no port at the start")
    seen = {"errors.connection" if int(port) else "errors.none"}
    if rest:
        seen.add("input.sent")
    if len(server) >= 10_000:
        seen.add("output.large")
    if not server:
        response, outcome = None, "unanswered"
    elif server[0] == 0:
        response, outcome = "OK", "ok"
    else:
        need(server[0] == 1 and server.endswith(b"\n"), "no message about the error")
        response, outcome = server[1:-1].decode(), "error"
    seen.add(f"reply.{ {'ok': 'ok', 'error': 'error', 'unanswered': 'none'}[outcome]}")
    return seen, [item(
        "rsh", command.decode(), response, outcome, user=name.decode(), client_user=own.decode(), command=command.decode())]


# XDR (RFC 4506)


class XDR:
    def __init__(self, data):
        self.data, self.place = data, 0

    def take(self, count):
        need(self.place + count <= len(self.data), "XDR ends early")
        self.place += count
        return self.data[self.place - count : self.place]

    def word(self):
        return int.from_bytes(self.take(4), "big")

    def words(self, count):
        return [self.word() for _ in range(count)]

    def long(self):
        return int.from_bytes(self.take(8), "big")

    def flag(self):
        value = self.word()
        need(value < 2, f"{value} is not true or false")
        return bool(value)

    def fixed(self, count):
        value = self.take(count)
        need(not any(self.take(-count % 4)), "bytes that fill up are not zero")
        return value

    def opaque(self):
        return self.fixed(self.word())

    def text(self):
        return self.opaque().decode()

    def many(self, read):
        """Values in front of each of which a word says that it follows."""
        result = []
        while self.flag():
            result.append(read())
        return result

    def array(self, read):
        return [read() for _ in range(self.word())]

    def rest(self):
        return self.take(len(self.data) - self.place)

    def end(self, what):
        need(self.place == len(self.data), f"{len(self.data) - self.place} bytes after {what}")


# Programs of ONC RPC

PROGRAMS = {
    100000: "portmapper", 100003: "nfs", 100004: "ypserv", 100005: "mountd", 100011: "rquotad", 100021: "nlockmgr",
    100024: "status", 100227: "nfs_acl", 100232: "sadmind",
}
KINDS = {100000: "portmapper", 100003: "nfs", 100005: "mount"}
ACCEPTED = {1: "PROG_UNAVAIL", 2: "PROG_MISMATCH", 3: "PROC_UNAVAIL", 4: "GARBAGE_ARGS", 5: "SYSTEM_ERR"}
DENIED = {
    1: "AUTH_BADCRED", 2: "AUTH_REJECTEDCRED", 3: "AUTH_BADVERF", 4: "AUTH_REJECTEDVERF", 5: "AUTH_TOOWEAK",
    13: "RPCSEC_GSS_CREDPROBLEM", 14: "RPCSEC_GSS_CTXPROBLEM",
}
FLAVORS = {1: "AUTH_SYS", 390003: "krb5", 390004: "krb5i", 390005: "krb5p"}


class Call:
    def __init__(self, program, version, procedure):
        self.program, self.version, self.procedure = program, version, procedure
        self.kind = KINDS.get(program, "rpc")
        self.fields = {"version": version}
        self.security = self.path = self.name = None
        self.gives = None  # the name for a handle in the reply
        self.text = ""


def count(number, unit):
    return f"{number} {unit}{'' if number == 1 else 's'}"


# The port mapper (RFC 1833)

LOOKUPS = {
    2: ["NULL", "SET", "UNSET", "GETPORT", "DUMP", "CALLIT"],
    3: ["NULL", "SET", "UNSET", "GETADDR", "DUMP", "CALLIT", "GETTIME", "UADDR2TADDR", "TADDR2UADDR"],
    4: ["NULL", "SET", "UNSET", "GETADDR", "DUMP", "BCAST", "GETTIME", "UADDR2TADDR", "TADDR2UADDR", "GETVERSADDR", "INDIRECT",
        "GETADDRLIST", "GETSTAT"],
}


def binding(data, version):
    """Program, version and network, the port or address, and the owner."""
    program, number = data.words(2)
    if version == 2:
        protocol, port = data.words(2)
        return program, f"{PROGRAMS[program]} v{number} {({6: 'tcp', 17: 'udp'})[protocol]}", str(port), None
    network, address, owner = data.text(), data.text(), data.text()
    return program, f"{PROGRAMS[program]} v{number} {network}", address, owner


def lookup_call(call, data, handles):
    name = call.name
    if name in ("SET", "UNSET", "GETPORT", "GETADDR", "GETVERSADDR", "GETADDRLIST"):
        program, text, place, _ = binding(data, call.version)
        call.fields["program"] = PROGRAMS[program]
        call.text = f"{text} {place}" if name == "SET" else text
    elif name in ("CALLIT", "BCAST", "INDIRECT"):
        program, version, procedure = data.words(3)
        data.opaque()
        call.fields["program"] = PROGRAMS[program]
        call.text = f"{PROGRAMS[program]} v{version} procedure {procedure}"
    elif name == "UADDR2TADDR":
        data.text()
    elif name == "TADDR2UADDR":
        data.word(), data.opaque()


def lookup_reply(call, data, handles, seen):
    name, version = call.name, call.version
    seen.add(f"v{version}.{name}")
    if name in ("SET", "UNSET"):
        if not data.flag():
            seen.add("registration.refused")
            return "refused", True
    elif name in ("GETPORT", "GETADDR", "GETVERSADDR"):
        place = str(data.word()) if version == 2 else data.text()
        if place in ("0", ""):
            seen.add("lookup.missing")
            return "not registered", True
        if version > 2:
            need(re.fullmatch(r".+(\.\d{1,3}){2}", place), "an address without a port")
        return place, False
    elif name == "DUMP":
        return count(len(data.many(lambda: binding(data, version))), "service"), False
    elif name in ("CALLIT", "BCAST", "INDIRECT"):
        place = f"port {data.word()}" if version == 2 else data.text()
        data.opaque()
        return place, False
    elif name == "GETTIME":
        return str(data.word()), False
    elif name == "UADDR2TADDR":
        data.word(), data.opaque()
    elif name == "TADDR2UADDR":
        data.text()
    elif name == "GETADDRLIST":
        need(data.many(lambda: (data.text(), data.text(), data.word(), data.text(), data.text())), "no address")
    elif name == "GETSTAT":
        # For each version: 13 counts of calls, two counts of registrations, and two lists.
        for _ in range(3):
            data.words(15)
            data.many(lambda: (data.words(4), data.text()))
            data.many(lambda: (data.words(6), data.text()))
    return "OK", False


# MOUNT (RFC 1094 appendix A, RFC 1813 appendix I)

MOUNTS = ["NULL", "MNT", "DUMP", "UMNT", "UMNTALL", "EXPORT"]
STATUS = {
    1: "PERM", 2: "NOENT", 5: "IO", 6: "NXIO", 13: "ACCES", 17: "EXIST", 18: "XDEV", 19: "NODEV", 20: "NOTDIR", 21: "ISDIR",
    22: "INVAL", 27: "FBIG", 28: "NOSPC", 30: "ROFS", 31: "MLINK", 63: "NAMETOOLONG", 66: "NOTEMPTY", 69: "DQUOT", 70: "STALE",
    71: "REMOTE", 10001: "BADHANDLE", 10002: "NOT_SYNC", 10003: "BAD_COOKIE", 10004: "NOTSUPP", 10005: "TOOSMALL",
    10006: "SERVERFAULT", 10007: "BADTYPE", 10008: "JUKEBOX",
}


def mount_call(call, data, handles):
    if call.name in ("MNT", "UMNT"):
        call.text = call.fields["path"] = call.gives = data.text()


def mount_reply(call, data, handles, seen):
    answer = "OK"
    if call.name == "MNT":
        if status := data.word():
            if call.version == 1:
                seen.add("v1.refused")
                return f"E{STATUS[status]}", True
            seen.add(f"status.{STATUS[status]}")
            return f"MNT3ERR_{STATUS[status]}", True
        handles[data.fixed(32) if call.version == 1 else data.opaque()] = call.gives
        if call.version == 3:
            seen.update(f"flavor.{FLAVORS[flavor]}" for flavor in data.array(data.word))
    elif call.name == "DUMP":
        answer = count(len(data.many(lambda: (data.text(), data.text()))), "mount")
    elif call.name == "EXPORT":
        answer = count(len(data.many(lambda: (data.text(), data.many(data.text)))), "export")
    seen.add(f"v{call.version}.{call.name}")
    return answer, False


# NFS version 3 (RFC 1813)

FILES = [
    "NULL", "GETATTR", "SETATTR", "LOOKUP", "ACCESS", "READLINK", "READ", "WRITE", "CREATE", "MKDIR", "SYMLINK", "MKNOD",
    "REMOVE", "RMDIR", "RENAME", "LINK", "READDIR", "READDIRPLUS", "FSSTAT", "FSINFO", "PATHCONF", "COMMIT",
]


def wanted(data):
    for read in (data.word, data.word, data.word, data.long):
        if data.flag():
            read()
    for _ in range(2):
        how = data.word()
        need(how < 3, "another way to set a time")
        if how == 2:
            data.words(2)


def attributes(data):
    need(1 <= data.word() <= 7, "no type of a file")
    data.words(4), data.long(), data.long(), data.words(2), data.long(), data.long(), data.words(6)


def known(data):
    if data.flag():
        attributes(data)


def changed(data):
    if data.flag():
        data.long(), data.words(4)
    known(data)


def file_call(call, data, handles):
    name, rest, path = call.name, "", None
    if name == "NULL":
        return
    handle = data.opaque()
    need(len(handle) <= 64, "a handle of more than 64 bytes")
    if name in ("LOOKUP", "CREATE", "MKDIR", "SYMLINK", "MKNOD", "REMOVE", "RMDIR", "RENAME"):
        path = call.gives = data.text()
    elif name != "LINK":
        path = handles.get(handle)
    if name == "SETATTR":
        wanted(data)
        if data.flag():
            data.words(2)
    elif name == "ACCESS":
        data.word()
    elif name in ("READ", "COMMIT"):
        offset, size = data.long(), data.word()
        rest = f"{size} at {offset}" if name == "READ" else ""
    elif name == "WRITE":
        offset, size, call.stable = data.long(), data.word(), data.word()
        need(len(data.opaque()) == size, "another number of bytes")
        rest = f"{size} at {offset}"
    elif name == "CREATE":
        call.how = data.word()
        data.fixed(8) if call.how == 2 else wanted(data)
    elif name == "MKDIR":
        wanted(data)
    elif name == "SYMLINK":
        wanted(data)
        rest = f"-> {data.text()}"
    elif name == "MKNOD":
        kind = data.word()
        need(kind in (3, 4, 6, 7), "a node of another type")
        wanted(data)
        if kind in (3, 4):
            data.words(2)
    elif name == "RENAME":
        data.opaque()
        rest = f"-> {data.text()}"
    elif name == "LINK":
        data.opaque()
        path = data.text()
    elif name in ("READDIR", "READDIRPLUS"):
        data.long(), data.fixed(8), data.words(1 if name == "READDIR" else 2)
    call.fields["path"] = path
    call.text = " ".join(filter(None, (path, rest)))


def file_reply(call, data, handles, seen):
    name, answer = call.name, "OK"
    if name == "NULL":
        seen.add("v3.NULL")
        return answer, False
    if name == "WRITE":
        seen.add(f"stability.{['UNSTABLE', 'DATA_SYNC', 'FILE_SYNC'][call.stable]}")
    if name == "CREATE":
        seen.add(f"creation.{['unchecked', 'guarded', 'exclusive'][call.how]}")
    changes = name in ("SETATTR", "WRITE", "CREATE", "MKDIR", "SYMLINK", "MKNOD", "REMOVE", "RMDIR", "COMMIT")
    if status := data.word():
        if name == "RENAME":
            changed(data), changed(data)
        elif name == "LINK":
            known(data), changed(data)
        elif changes:
            changed(data)
        elif name != "GETATTR":
            known(data)
        seen.add(f"status.{STATUS[status]}")
        return f"NFS3ERR_{STATUS[status]}", True
    seen.add(f"v3.{name}")
    if name == "GETATTR":
        attributes(data)
    elif name in ("SETATTR", "REMOVE", "RMDIR"):
        changed(data)
    elif name == "LOOKUP":
        handles[data.opaque()] = call.gives
        known(data), known(data)
    elif name == "ACCESS":
        known(data), data.word()
    elif name == "READLINK":
        known(data)
        answer = data.text()
    elif name == "READ":
        known(data)
        size, _ = data.word(), data.flag()
        need(len(data.opaque()) == size, "another number of bytes")
        answer = count(size, "byte")
    elif name == "WRITE":
        changed(data)
        answer = count(data.word(), "byte")
        need(data.word() == call.stable, "another way to keep the bytes")
        data.fixed(8)
    elif name in ("CREATE", "MKDIR", "SYMLINK", "MKNOD"):
        if data.flag():
            handles[data.opaque()] = call.gives
        known(data), changed(data)
    elif name == "RENAME":
        changed(data), changed(data)
    elif name == "LINK":
        known(data), changed(data)
    elif name in ("READDIR", "READDIRPLUS"):
        known(data), data.fixed(8)

        def entry():
            _, title, _ = data.long(), data.text(), data.long()
            if name == "READDIRPLUS":
                known(data)
                if data.flag():
                    handles[data.opaque()] = title

        answer = count(len(data.many(entry)), "name")
        data.flag()
    elif name == "FSSTAT":
        known(data), [data.long() for _ in range(6)], data.word()
    elif name == "FSINFO":
        known(data), data.words(7), data.long(), data.words(3)
    elif name == "PATHCONF":
        known(data), data.words(2), [data.flag() for _ in range(4)]
    elif name == "COMMIT":
        changed(data), data.fixed(8)
    return answer, False


# NFS version 2 (RFC 1094)

OLD_FILES = [
    "NULL", "GETATTR", "SETATTR", "ROOT", "LOOKUP", "READLINK", "READ", "WRITECACHE", "WRITE", "CREATE", "REMOVE", "RENAME", "LINK",
    "SYMLINK", "MKDIR", "RMDIR", "READDIR", "STATFS",
]


def old_call(call, data, handles):
    name, names = call.name, []
    if name != "NULL":
        data.fixed(32)
    if name in ("LOOKUP", "CREATE", "REMOVE", "RENAME"):
        names.append(data.text())
    if name == "RENAME":
        data.fixed(32)
        names.append(data.text())
    elif name == "CREATE":
        data.words(8)
    elif name == "READ":
        data.words(3)
    elif name == "WRITE":
        data.words(3), data.opaque()
    call.text = " -> ".join(names)
    call.fields["path"] = names[0] if names else None


def old_reply(call, data, handles, seen):
    name = call.name
    if name != "NULL" and (status := data.word()):
        seen.add("v2.refused")
        return f"NFSERR_{STATUS[status]}", True
    seen.add(f"v2.{name}")
    if name in ("LOOKUP", "CREATE"):
        data.fixed(32)
    if name in ("GETATTR", "LOOKUP", "CREATE", "READ", "WRITE"):
        data.words(17)
    if name == "READ":
        data.opaque()
    if name == "STATFS":
        data.words(5)
    return "OK", False


# NFS version 4 (RFC 7530, RFC 8881, RFC 7862)

NEW_STATUS = {2: "NOENT", 13: "ACCESS", 70: "STALE", 10008: "DELAY"}
FRAME = ("SEQUENCE", "PUTFH", "GETFH", "SAVEFH", "PUTROOTFH")


def values(data):
    data.array(data.word), data.opaque()


def channel(data):
    data.words(6), data.array(data.word)


def change(data):
    data.flag(), data.long(), data.long()


def state(data):
    data.fixed(16)


def owner(data):
    data.long(), data.opaque()


def session_call(data):
    data.long(), data.words(2), channel(data), channel(data), data.word()
    need(data.array(data.word) == [0], "another flavor for calls of the server")


def exchange_call(data):
    data.fixed(8), data.opaque(), data.word()
    need(data.word() == 0, "a state with protection")
    need(data.word() == 0, "a name of the program")


def exchange_reply(data):
    data.long(), data.words(2)
    need(data.word() == 0, "a state with protection")
    data.long(), data.opaque(), data.opaque()
    need(data.word() == 0, "a name of the program")


def open_call(data):
    data.words(3), owner(data)
    if data.word():
        need(data.word() < 2, "another way to create")
        values(data)
    need(data.word() == 0, "another claim than a name")
    return data.text()


def open_reply(data):
    state(data), change(data), data.word(), data.array(data.word)
    need(data.word() == 0, "a delegation")


def lock_call(data):
    data.words(2), data.long(), data.long()
    need(data.flag(), "an old owner of a lock")
    data.word(), state(data), data.word(), owner(data)


def read_call(data):
    state(data)
    offset = data.long()
    return f"{data.word()} at {offset}", None


def write_call(data):
    state(data)
    offset, _ = data.long(), data.word()
    return f"{len(data.opaque())} at {offset}", None


def page_call(data):
    data.long(), data.fixed(8), data.words(2), data.array(data.word)


def page_reply(data):
    data.fixed(8), data.many(lambda: (data.long(), data.text(), values(data))), data.flag()


def node_call(data):
    need(data.word() == 2, "another type than a directory")
    name = data.text()
    values(data)
    return name


def nothing(data):
    pass


# Name, arguments and results of each operation. The arguments return a name, or a range and no name.
OPERATIONS = {
    3: ("ACCESS", lambda data: data.word() and None, lambda data: data.words(2)),
    4: ("CLOSE", lambda data: (data.word(), state(data)) and None, state),
    5: ("COMMIT", lambda data: (data.long(), data.word()) and None, lambda data: data.fixed(8)),
    6: ("CREATE", node_call, lambda data: (change(data), data.array(data.word))),
    8: ("DELEGRETURN", state, nothing),
    9: ("GETATTR", lambda data: data.array(data.word) and None, values),
    10: ("GETFH", nothing, lambda data: data.opaque()),
    12: ("LOCK", lock_call, state),
    14: ("LOCKU", lambda data: (data.words(2), state(data), data.long(), data.long()) and None, state),
    15: ("LOOKUP", lambda data: data.text(), nothing),
    18: ("OPEN", open_call, open_reply),
    20: ("OPEN_CONFIRM", lambda data: (state(data), data.word()) and None, state),
    22: ("PUTFH", lambda data: data.opaque() and None, nothing),
    24: ("PUTROOTFH", nothing, nothing),
    25: ("READ", read_call, lambda data: (data.flag(), data.opaque())),
    26: ("READDIR", page_call, page_reply),
    28: ("REMOVE", lambda data: data.text(), change),
    29: ("RENAME", lambda data: f"{data.text()} -> {data.text()}", lambda data: (change(data), change(data))),
    30: ("RENEW", lambda data: data.long() and None, nothing),
    32: ("SAVEFH", nothing, nothing),
    34: ("SETATTR", lambda data: (state(data), values(data)) and None, lambda data: data.array(data.word)),
    35: ("SETCLIENTID",
         lambda data: (data.fixed(8), data.opaque(), data.word(), data.text(), data.text(), data.word()) and None,
         lambda data: (data.long(), data.fixed(8))),
    36: ("SETCLIENTID_CONFIRM", lambda data: (data.long(), data.fixed(8)) and None, nothing),
    38: ("WRITE", write_call, lambda data: (data.words(2), data.fixed(8))),
    42: ("EXCHANGE_ID", exchange_call, exchange_reply),
    43: ("CREATE_SESSION", session_call,
         lambda data: (data.fixed(16), data.words(2), channel(data), channel(data))),
    44: ("DESTROY_SESSION", lambda data: data.fixed(16) and None, nothing),
    53: ("SEQUENCE", lambda data: (data.fixed(16), data.words(3), data.flag()) and None,
         lambda data: (data.fixed(16), data.words(5))),
    57: ("DESTROY_CLIENTID", lambda data: data.long() and None, nothing),
    58: ("RECLAIM_COMPLETE", lambda data: data.flag() and None, nothing),
    69: ("SEEK", lambda data: (state(data), data.long(), data.word()) and None, lambda data: (data.flag(), data.long())),
}


def compound_call(call, data, handles):
    if call.name == "NULL":
        return
    if len(data.data) - data.place == 4:
        call.broken = True
        data.rest()
        return
    need(data.text() == "", "a tag")
    call.minor, call.steps = data.word(), []
    names, places, words = [], [], []
    for _ in range(data.word()):
        call.steps.append(data.word())
        name, arguments, _ = OPERATIONS[call.steps[-1]]
        value = arguments(data)
        if isinstance(value, tuple):
            places.append(value[0])
        elif value:
            names.append(value)
        if name not in FRAME:
            words.append(name)
    call.fields["path"] = "/".join(names)
    call.text = " ".join(words + ["/".join(names)] * bool(names) + places[:1])


def compound_reply(call, data, handles, seen):
    if call.name == "NULL":
        seen.add("v4.NULL")
        return "OK", False
    seen.update(f"operation.{OPERATIONS[code][0]}" for code in call.steps)
    seen.add(f"minor.{call.minor}")
    status = data.word()
    data.text()
    size = data.word()
    need(size == len(call.steps) or status, "operations without results")
    for number, code in enumerate(call.steps[:size]):
        need(data.word() == code, "results of another operation")
        own = data.word()
        need(own == (status if number == size - 1 else 0), "the last operation does not say how all ended")
        if not own:
            OPERATIONS[code][2](data)
    if status:
        seen.add("v4.refused")
        return f"NFS4ERR_{NEW_STATUS[status]}", True
    return "OK", False


# Calls and replies (RFC 5531), and their protection (RFC 2203)


def other_call(call, data, handles):
    call.fields["program"] = PROGRAMS[call.program]
    data.rest()


def other_reply(call, data, handles, seen):
    data.rest()
    return "OK", False


READERS = {
    (100000, 2): (LOOKUPS[2], lookup_call, lookup_reply), (100000, 3): (LOOKUPS[3], lookup_call, lookup_reply),
    (100000, 4): (LOOKUPS[4], lookup_call, lookup_reply),
    (100005, 1): (MOUNTS, mount_call, mount_reply), (100005, 3): (MOUNTS, mount_call, mount_reply),
    (100003, 2): (OLD_FILES, old_call, old_reply), (100003, 3): (FILES, file_call, file_reply),
    (100003, 4): (["NULL", "COMPOUND"], compound_call, compound_reply),
}


def procedures(call):
    """The readers of a version, or for a newer one that the server refuses, the last one."""
    versions = [version for program, version in READERS if program == call.program and version <= call.version]
    return READERS[call.program, max(versions)] if versions else (["NULL"], other_call, other_reply)


def unsigned(call, data):
    """The values in front of a checksum, which follow the number of the call."""
    content, checksum = data.opaque(), data.opaque()
    need(len(checksum) == 28, "no checksum")
    inner = XDR(content)
    need(inner.word() == call.security[1], "another number in front of the values")
    return inner


def read_call_message(data, handles, seen):
    number, kind, version = data.words(3)
    need(kind == 0 and version == 2, "no call of RPC 2")
    call = Call(*data.words(3))
    flavor, proof = data.word(), XDR(data.opaque())
    if flavor == 0:
        seen.add("credential.none")
    elif flavor == 1:
        seen.add("credential.sys")
        proof.word()
        call.fields["host"] = proof.text()
        call.fields["user"] = proof.word()
        proof.word()
        need(len(proof.array(proof.word)) <= 16, "too many groups")
    else:
        need(flavor == 6 and proof.word() == 1, "another credential")
        call.security = (proof.word(), proof.word(), proof.word())
        handle = proof.opaque()
        seen.update(("credential.gss", f"gss.{['', 'none', 'integrity', 'privacy'][call.security[2]]}"))
        need(bool(handle) == (call.security[0] != 1), "a context that is not there")
    proof.end("the credential")
    data.word(), data.opaque()
    names, read, _ = procedures(call)
    call.name = names[call.procedure] if call.procedure < len(names) else f"PROCEDURE_{call.procedure}"
    step = call.security[0] if call.security else 0
    if step:
        call.label = {1: "RPCSEC_GSS_INIT", 3: "RPCSEC_GSS_DESTROY"}[step]
        seen.add({1: "gss.init", 3: "gss.destroy"}[step])
        if step == 1:
            need(data.opaque()[:1] == b"\x60", "no token of GSS-API")
        data.end("the arguments")
        return number, call
    if call.security and call.security[2] == 3:
        data.opaque()
        data.end("the arguments")
        call.label = call.name
        return number, call
    content = unsigned(call, data) if call.security and call.security[2] == 2 else data
    if call.name.startswith("PROCEDURE_") and call.kind != "rpc":
        content.rest()
    else:
        read(call, content, handles)
    content.end("the arguments")
    data.end("the message")
    front = f"{PROGRAMS[call.program]} v{call.version} " if call.kind == "rpc" else ""
    call.label = front + call.name + (f" {call.text}" if call.text else "")
    return number, call


def read_reply(call, data, handles, seen):
    """What the server says, and whether it is an error."""
    if data.word():
        if data.word() == 0:
            low, high = data.words(2)
            name = f"RPC_MISMATCH {low}-{high}"
        else:
            name = DENIED[data.word()]
        seen.add(f"reply.{name.split()[0]}")
        return name, True
    data.word(), data.opaque()
    if code := data.word():
        name = ACCEPTED[code]
        seen.add(f"reply.{name}")
        if code == 2:
            low, high = data.words(2)
            name += f" {low}-{high}"
        return name, True
    need(not hasattr(call, "broken"), "results for arguments that nobody can read")
    if call.security and call.security[0]:
        if call.security[0] == 1:
            data.opaque(), data.words(3), data.opaque()
        return "OK", False
    if call.security and call.security[2] == 3:
        data.opaque()
        seen.add(f"v{call.version}.{call.name}")
        return "OK", False
    content = unsigned(call, data) if call.security and call.security[2] == 2 else data
    answer = procedures(call)[2](call, content, handles, seen)
    content.end("the results")
    return answer


def remote_calls(flow, log):
    seen, handles, calls, open_calls = set(), {}, {}, 0
    if flow.truth["transport"] == "udp":
        messages = [(side, data) for side, _, data in datagrams(flow)]
        if any(packet.fragment for packet in flow.packets):
            seen.add("message.fragments")
    else:
        messages, parts = [], [b"", b""]
        for side, record, _, _ in frames(
                flow, lambda data: 4 + (int.from_bytes(data[:4], "big") & 0x7FFFFFFF) if len(data) > 3 else None):
            parts[side] += record[4:]
            if record[0] & 0x80:
                messages.append((side, parts[side]))
                parts[side] = b""
            else:
                seen.add("record.parts")
        need(not any(parts), "a message without its last record")
    found = []
    for side, message in messages:
        data = XDR(message)
        if not side:
            number = int.from_bytes(message[:4], "big")
            if number in calls:
                need(message == calls[number][2], "another call with the same number")
                seen.add("call.repeated")
                continue
            number, call = read_call_message(data, handles, seen)
            calls[number] = [call, None, message]
            open_calls += 1
            if open_calls > 1:
                seen.add("call.outstanding")
        else:
            number, kind = data.words(2)
            need(kind == 1 and number in calls and calls[number][1] is None, "a reply without its call")
            calls[number][1] = read_reply(calls[number][0], data, handles, seen)
            data.end("the reply")
            open_calls -= 1
    for call, answer, _ in calls.values():
        if answer is None:
            seen.add("call.unanswered")
        text, is_error = answer or (None, False)
        found.append(item(
            call.kind, call.label, text, "unanswered" if answer is None else "error" if is_error else "ok", **call.fields))
        # The next connection of the client goes to this port.
        if call.name == "GETPORT" and text and text.isdigit() and int(text) >= 32768:
            seen.add("lookup.followed")
    return seen, found


CHECKS = {"telnet": telnet, "rlogin": rlogin, "rsh": rsh} | {
    name: remote_calls for name in ("portmapper", "portmapper-tcp", "mount", "nfs", "nfs-udp", "rpc")}


def check_remote(kind, flow, log):
    return CHECKS[kind](flow, log)
