"""Read SMTP, POP3, IMAP and FTP connections, and report what their bytes prove.

CheckFlows.py uses this module. It shares no code with the generator. Messages are parsed with
Python's email package, and FlowSecrets.py decrypts a session after STARTTLS.
"""

import base64
import email
import email.header
import email.policy
import hashlib
import re

import FlowContents
import FlowSecrets
from FlowSecrets import need


def message_files(data):
    """The files that a monitor should report for one message."""
    def digest(content, *name):
        return " ".join([hashlib.sha256(content).hexdigest(), str(len(content)), *name])
    fields = {"message_file": digest(data)}
    message = email.message_from_bytes(data, policy=email.policy.default)
    files = []
    for part in message.walk():
        if part.get_filename():
            content = part.get_payload(decode=True)
            if part.get_content_type() == "message/rfc822":
                content = part.get_payload(0).as_bytes(policy=email.policy.compat32.clone(linesep="\r\n"))
                need(content in data, "an enclosed message that reads differently")
            files.append(digest(content, part.get_filename()))
    if files:
        fields["attachments"] = ", ".join(files)
    return fields


def message_facts(data, stuffed=False, international=False):
    """Parse one message and name its form."""
    seen = set()
    message = email.message_from_bytes(data, policy=email.policy.default)
    need(not any(part.defects for part in message.walk()), "a malformed message")
    need(message["Date"].datetime.year == 2023 and message["From"] and message["To"], "missing fields")
    kinds = [part.get_content_type() for part in message.walk()]
    for part in message.walk():
        if part.get("Content-Transfer-Encoding") == "base64":
            need(len(part.get_payload(decode=True)) > 0, "an empty attachment")
    top = message.get_content_type()
    head = data.partition(b"\r\n\r\n")[0]
    if len(data) > 4 << 20:
        seen.add("content.large")
    if top == "text/plain":
        if message["Content-Transfer-Encoding"] == "quoted-printable":
            need("Grüße" in message.get_content() and "Grüße" in message["Subject"], "bad encoded words")
            seen.add("content.quoted-printable")
        elif "DKIM-Signature" in message:
            fields = dict(re.findall(r"(\w+)=([^;]+)", re.sub(r"\s", "", str(message["DKIM-Signature"]))))
            body = data.partition(b"\r\n\r\n")[2]
            digest = base64.b64encode(hashlib.sha256(body).digest()).decode()
            need(fields["bh"] == digest and fields["a"] == "rsa-sha256", "a wrong DKIM body hash")
            seen.add("content.dkim")
        else:
            seen.add("content.dot-stuffed" if stuffed else "content.text")
    elif top == "multipart/alternative":
        if "text/calendar" in kinds:
            need(b"BEGIN:VEVENT\r\n" in data and b"END:VCALENDAR\r\n" in data, "a bad calendar")
            seen.add("content.calendar")
        else:
            need(kinds[1:] == ["text/plain", "text/html"], "no alternatives")
            seen.add("content.alternative")
    elif top == "multipart/mixed":
        names = [part.get_filename() for part in message.walk() if part.get_filename()]
        if len(names) > 1:
            need(names == ["report.pdf", "prices.csv", "notes.txt", "original.eml", "photo.png"], "other files")
            need("Größe;1=1;ja\n" in message.get_payload(2).get_content().replace("\r", ""), "a wrong table")
            seen |= {"content.several-files", "content.attachment", "content.forwarded", "content.quoted-printable"}
        elif "message/rfc822" in kinds:
            seen.add("content.forwarded")
        else:
            need([part.get_filename() for part in message.iter_attachments()] == ["report.pdf"],
                 "no attachment")
            seen.add("content.attachment")
    elif top == "multipart/related":
        need(b"cid:logo@example.test" in data and b"Content-ID: <logo@example.test>" in data, "no image")
        seen.add("content.related")
    elif top == "multipart/report":
        kind = message.get_param("report-type")
        need(f"message/{kind}" in kinds, "no report part")
        seen.add({"delivery-status": "content.delivery-report",
                  "disposition-notification": "content.read-receipt"}[kind])
    elif top == "multipart/signed":
        kind = message.get_param("protocol")
        need(kinds[-1] == kind, "no signature part")
        seen.add({"application/pgp-signature": "content.pgp-signed",
                  "application/pkcs7-signature": "content.smime-signed"}[kind])
    # RFC 6532 allows UTF-8 in headers after SMTPUTF8.
    need(head.isascii() or international, "a header with raw bytes")
    return seen


class Talk:
    """One connection as lines in the order of its packets."""

    kind = None

    def __init__(self, segments, log):
        self.segments = segments
        self.log = log
        self.seen = set()
        self.items = []
        self.buffer = [b"", b""]
        self.inner = False
        self.upgraded = False
        self.waiting = []
        self.now = 0

    def run(self):
        for index, (side, time, data) in enumerate(self.segments):
            self.now = time
            self.feed(side, data)
            if self.upgraded:
                need(self.buffer == [b"", b""], "bytes before the TLS handshake")
                self.seen.add("session.starttls")
                seen, item, turns = FlowSecrets.open_tls(self.segments[index + 1 :], self.log)
                self.items.append(item)
                self.inner = True
                for side, time, data in turns:
                    self.now = time
                    self.feed(side, data)
                break
        need(self.buffer == [b"", b""], "an incomplete line")
        self.finish()
        return self.seen, self.items

    def feed(self, side, data):
        self.buffer[side] += data
        while self.buffer[side] and self.step(side):
            pass

    def line(self, side):
        head, mark, rest = self.buffer[side].partition(b"\r\n")
        if not mark:
            return None
        self.buffer[side] = rest
        need(b"\n" not in head and b"\r" not in head, "a bare line ending")
        return head.decode()

    def report(self, request, response, outcome, fields=None):
        item = {"kind": self.kind, "request": request, "outcome": outcome, "inside": self.inner}
        if response is not None:
            item["response"] = response
        if fields:
            item["fields"] = {name: value for name, value in fields.items() if value is not None}
        self.items.append(item)

    def finish(self):
        for command in self.waiting:
            self.report(self.shown(command), None, "unanswered", self.facts(command))
            self.seen.add("session.dropped")

    def facts(self, command):
        return None


def b64(line):
    base64.b64decode(line, validate=True)


EXTENSIONS = {
    "SIZE": "SIZE", "BODY=8BITMIME": "8BITMIME", "BODY=BINARYMIME": "BINARYMIME", "SMTPUTF8": "SMTPUTF8",
    "REQUIRETLS": "REQUIRETLS", "BY": "DELIVERBY", "HOLDFOR": "FUTURERELEASE",
    "MT-PRIORITY": "MT-PRIORITY", "RET": "DSN", "ENVID": "DSN", "NOTIFY": "DSN", "ORCPT": "DSN",
}


class SMTP(Talk):
    kind = "smtp"
    commands = set("HELO EHLO MAIL RCPT DATA RSET VRFY EXPN HELP NOOP QUIT ETRN".split())

    def __init__(self, *arguments):
        super().__init__(*arguments)
        self.mode = "greeting"
        self.envelope = {}
        self.offers = set()
        self.reply = []
        self.message = b""
        self.stuffed = False
        self.chunk = 0
        self.last = False
        self.messages = 0
        self.international = False

    def step(self, side):
        if side == 0 and self.mode == "bdat":
            data = self.buffer[0][: self.chunk]
            self.buffer[0] = self.buffer[0][len(data) :]
            self.message += data
            self.chunk -= len(data)
            if not self.chunk:
                self.mode = "command"
                if self.last:
                    self.waiting[-1]["envelope"].update(self.complete())
            return True
        text = self.line(side)
        if text is None:
            return False
        if side == 1:
            self.answer(text)
        elif self.mode == "data":
            if text == ".":
                self.mode = "command"
                files = self.complete()
                self.waiting.append({"line": "DATA_END", "envelope": {**self.envelope, **files}})
            else:
                if text.startswith("."):
                    self.stuffed = True
                    text = text[1:]
                self.message += text.encode() + b"\r\n"
        elif self.mode == "auth":
            self.waiting[0]["cancelled"] = text == "*"
            if text != "*":
                b64(text)
            self.mode = "command"
        else:
            self.command(text)
        return True

    def command(self, text):
        verb, _, rest = text.partition(" ")
        self.waiting.append({"line": text, "envelope": {}, "time": self.now})
        if len(self.waiting) > 1:
            need("PIPELINING" in self.offers, "pipelining without an offer")
            self.seen.add("extension.pipelining")
        if verb in self.commands:
            self.seen.add(f"command.{verb}")
        if verb in ("HELO", "EHLO"):
            self.envelope = {"helo": rest}
        if verb in ("MAIL", "RCPT"):
            found = re.match(r"(FROM|TO):<([^>]*)>(.*)$", rest)
            if not found:
                return
            self.options(found[3].split())
            if verb == "MAIL":
                self.size = next((int(x[5:]) for x in found[3].split() if x.startswith("SIZE=")), None)
                self.envelope.update(mailfrom=found[2], rcptto="")
                if not found[2]:
                    self.seen.add("sender.empty")
            else:
                many = [self.envelope.get("rcptto"), found[2]]
                self.envelope["rcptto"] = ",".join(filter(None, many))
        if verb == "BDAT":
            need("CHUNKING" in self.offers, "chunks without an offer")
            words = rest.split()
            self.chunk, self.last, self.mode = int(words[0]), words[1:] == ["LAST"], "bdat"
            self.waiting[-1]["envelope"] = dict(self.envelope)
            self.seen.add("extension.chunking")

    def options(self, words):
        for word in words:
            name = word if word in EXTENSIONS else word.partition("=")[0]
            if name == "SMTPUTF8":
                self.international = True
            if name in EXTENSIONS:
                need(EXTENSIONS[name] in self.offers, f"{name} without an offer")
                self.seen.add(f"extension.{EXTENSIONS[name].lower()}")

    def complete(self):
        if self.size is not None:
            need(self.size == len(self.message), "a wrong SIZE")
        self.seen |= message_facts(self.message, self.stuffed, self.international)
        files = message_files(self.message)
        self.message, self.stuffed = b"", False
        self.messages += 1
        if self.messages > 1:
            self.seen.add("session.several-messages")
        if "," in self.envelope["rcptto"]:
            self.seen.add("recipient.several")
        return files

    def shown(self, command):
        words = command["line"].split(" ", 2)
        return f"AUTH {words[1]} ***" if words[0] == "AUTH" and len(words) > 2 else command["line"]

    def facts(self, command):
        return command["envelope"]

    def answer(self, text):
        code, mark, rest = int(text[:3]), text[3:4], text[4:]
        need(mark in (" ", "-"), "a bad reply")
        if mark == "-":
            self.reply.append(rest)
            return
        lines, self.reply = self.reply + [rest], []
        self.seen.add(f"code.{code}")
        if re.match(r"[245]\.\d+\.\d+ ", rest):
            need(rest[0] == str(code)[0], "an enhanced code of another class")
            self.seen.add("reply.enhanced-code")
        if self.mode == "greeting" and not self.waiting:
            self.mode = "command"
            return
        need(self.waiting, "a reply without a command")
        command = self.waiting[0]
        verb, _, rest = command["line"].partition(" ")
        if code == 334:
            b64(text[4:])
            self.mode = "auth"
            self.seen.add("auth.challenge")
            return
        self.waiting.pop(0)
        outcome = "error" if code >= 400 else "ok"
        self.report(self.shown(command), text, outcome, self.facts(command))
        if verb == "EHLO":
            self.offers = {line.split()[0] for line in lines[1:]}
            if any(line.startswith("LIMITS RCPTMAX=") for line in lines):
                self.seen.add("extension.limits")
            self.mode = "command"
        if verb == "DATA" and code == 354:
            self.mode = "data"
        if verb == "AUTH":
            name, _, initial = rest.partition(" ")
            if initial:
                b64(initial)
            if code in (235, 534, 535) or command.get("cancelled"):
                self.seen.add(f"auth.{name}")
            if command.get("cancelled"):
                need(code == 501, "a cancelled login succeeded")
                self.seen.add("auth.cancelled")
        if verb == "RCPT" and code == 550:
            self.seen.add("recipient.partly-refused")
        if verb == "STARTTLS" and code == 220:
            self.upgraded = True


class POP3(Talk):
    kind = "pop3"
    commands = set("USER PASS APOP STAT LIST RETR DELE NOOP RSET QUIT TOP UIDL CAPA STLS AUTH UTF8 LANG".split())

    def __init__(self, *arguments):
        super().__init__(*arguments)
        self.greeted = False
        self.challenged = False
        self.many = None
        self.lines = []
        self.entered = False
        self.sizes = {}

    def step(self, side):
        text = self.line(side)
        if text is None:
            return False
        if side == 0:
            if self.challenged:
                b64(text)
                self.challenged = False
                return True
            verb = text.split()[0]
            self.waiting.append({"line": text})
            if len(self.waiting) > 1:
                self.seen.add("extension.pipelining")
            need(verb in self.commands, "an unknown command")
            self.seen.add(f"command.{verb}")
            if verb == "QUIT" and not self.entered:
                self.seen.add("quit.without-login")
        elif self.many:
            if text == ".":
                self.listing(self.many, self.lines)
                self.many, self.lines = None, []
            else:
                self.lines.append(text)
        else:
            self.answer(text)
        return True

    def shown(self, command):
        words = command["line"].split(" ", 2)
        if words[0] == "PASS":
            return "PASS ***"
        if words[0] in ("APOP", "AUTH") and len(words) > 2:
            return f"{words[0]} {words[1]} ***"
        return command["line"]

    def answer(self, text):
        if text.startswith("+ "):
            need(self.waiting[0]["line"].startswith("AUTH "), "a needless challenge")
            b64(text[2:])
            self.challenged = True
            self.seen.add("auth.challenge")
            return
        ok = text.startswith("+OK")
        need(ok or text.startswith("-ERR"), "a bad reply")
        if not self.greeted:
            self.greeted = True
            return
        command = self.waiting.pop(0)
        words = command["line"].split()
        verb = words[0]
        self.report(self.shown(command), text, "ok" if ok else "error")
        self.seen.add("result.ok" if ok else "result.error")
        if code := re.search(r"\[([A-Z/-]+)\]", text):
            self.seen.add(f"code.{code[1]}")
        if verb in ("LIST", "UIDL"):
            self.seen.add(f"{verb.lower()}.{'single' if len(words) > 1 else 'all'}")
        if verb == "AUTH" and len(words) > 1 and ok:
            self.seen.add(f"auth.{words[1]}")
        if verb in ("PASS", "APOP", "AUTH") and ok and len(words) > 1:
            self.entered = True
        if verb == "STAT" and text == "+OK 0 0":
            self.seen.add("mailbox.empty")
        if verb == "RETR" and not ok:
            self.seen.add("message.missing")
        if verb == "STLS" and ok:
            self.upgraded = True
        if ok and (verb in ("RETR", "TOP", "CAPA")
                   or verb in ("LIST", "UIDL", "LANG", "AUTH") and len(words) == 1):
            self.many = words

    def listing(self, words, lines):
        if words[0] == "RETR":
            stuffed = any(line.startswith(".") for line in lines)
            plain = [line[1:] if line.startswith(".") else line for line in lines]
            data = "".join(line + "\r\n" for line in plain).encode()
            need(self.sizes.get(words[1], len(data)) == len(data), "a wrong message size")
            self.seen |= message_facts(data, stuffed)
            self.items[-1]["fields"] = message_files(data)
        elif words[0] == "LIST":
            self.sizes = {number: int(size) for number, size in map(str.split, lines)}
        elif words[0] == "AUTH":
            self.seen.add("auth.list")
        elif words[0] == "CAPA":
            for name in ("EXPIRE", "IMPLEMENTATION"):
                if any(line.startswith(name + " ") for line in lines):
                    self.seen.add(f"extension.{name.lower()}")


class IMAP(Talk):
    kind = "imap"
    codes = set("ALERT UIDVALIDITY UIDNEXT PERMANENTFLAGS READ-ONLY READ-WRITE TRYCREATE APPENDUID COPYUID "
                "AUTHENTICATIONFAILED OVERQUOTA NONEXISTENT".split())
    untagged = set("BYE PREAUTH FLAGS EXISTS EXPUNGE FETCH SEARCH ESEARCH RECENT".split())

    def __init__(self, *arguments):
        super().__init__(*arguments)
        self.text = ["", ""]
        self.literal = [None, None]
        self.literals = [[], []]
        self.greeted = False
        self.challenged = False
        self.idle = False
        self.tags = set()

    def step(self, side):
        if self.literal[side] is not None:
            size = self.literal[side]
            if len(self.buffer[side]) < size:
                return False
            self.literals[side].append(self.buffer[side][:size])
            self.buffer[side] = self.buffer[side][size:]
            self.literal[side] = None
            # The line goes on after the literal, even with nothing more than its end.
            return True
        text = self.line(side)
        if text is None:
            return False
        if side == 0 and self.challenged and not self.text[0]:
            b64(text)
            self.challenged = False
            return True
        if found := re.search(r"(~?)\{(\d+)(\+?)\}$", text):
            self.literal[side] = int(found[2])
            self.text[side] += text
            if side == 0:
                self.seen.add("literal.nonsynchronizing" if found[3] else "literal.client")
            else:
                self.seen.add("literal.binary" if found[1] else "literal.server")
            return True
        text, self.text[side] = self.text[side] + text, ""
        literals, self.literals[side] = self.literals[side], []
        if side == 0:
            self.command(text, literals)
        else:
            self.answer(text, literals)
        return True

    def command(self, text, literals):
        if self.idle:
            need(text == "DONE", "a command during IDLE")
            self.idle = False
            return
        tag, _, line = text.partition(" ")
        need(tag not in self.tags, "a repeated tag")
        self.tags.add(tag)
        if self.waiting:
            self.seen.add("session.pipelining")
        self.waiting.append({"tag": tag, "line": line, "literals": literals, "time": self.now})
        words = line.split()
        known = words[1] if words[0] == "UID" else words[0]
        for name in {words[0], known}:
            if name != "FROB":
                self.seen.add(f"command.{name}")
        for name, pattern in (("fetch.partial", r"<\d+\.\d+>"), ("fetch.flags", r"FLAGS")):
            if known == "FETCH" and re.search(pattern, line):
                self.seen.add(name)

    def shown(self, command):
        words = command["line"].split(" ", 2)
        hidden = words[0] in ("LOGIN", "AUTHENTICATE") and len(words) > 2
        return f"{words[0]} {words[1]} ***" if hidden else command["line"]

    def answer(self, text, literals):
        tag, _, rest = text.partition(" ")
        if code := re.search(r"\[([A-Z-]+)", rest):
            if code[1] in self.codes and re.match(r"(OK|NO|BAD|BYE) \[", rest):
                self.seen.add(f"code.{code[1]}")
        if tag == "*":
            self.note(rest, literals)
            return
        if tag == "+":
            if self.waiting and self.waiting[-1]["line"] == "IDLE":
                self.idle = True
            elif self.waiting:
                need(self.waiting[-1]["line"].startswith("AUTHENTICATE "), "a needless challenge")
                b64(rest)
                self.challenged = True
            return
        command = next(item for item in self.waiting if item["tag"] == tag)
        self.waiting.remove(command)
        result = rest.split()[0]
        need(result in ("OK", "NO", "BAD"), "a bad result")
        self.seen.add(f"result.{result}")
        if command["line"].startswith("APPEND") and command["literals"]:
            command["files"] = message_files(command["literals"][0])
        self.report(self.shown(command), rest, "ok" if result == "OK" else "error", command.get("files"))
        words = command["line"].split()
        if words[0] == "AUTHENTICATE" and result == "OK":
            self.seen.add(f"auth.{words[1]}")
            if len(words) > 2:
                b64(words[2])
                self.seen.add("auth.initial-response")
        if words[0] == "APPEND":
            self.seen |= message_facts(command["literals"][0])
        if words[0] == "STARTTLS" and result == "OK":
            self.upgraded = True
        if words[0] == "ENABLE":
            need("QRESYNC" in command["line"], "nothing enabled")

    def note(self, rest, literals):
        words = rest.split()
        first = not self.greeted
        self.greeted = True
        self.seen.update(f"untagged.{word}" for word in words[:2] if word in self.untagged)
        asked = self.waiting[0]["line"].split()[0] if self.waiting else None
        if not first and asked in (None, "IDLE", "NOOP"):
            self.seen.add("session.unsolicited")
        if words[0] == "BYE" and not first and not self.waiting:
            self.seen.add("session.timeout")
        if words[0] == "ENABLED":
            self.seen.update({"extension.CONDSTORE", "extension.QRESYNC", "extension.UTF8"})
        if words[0] == "LIST" and "\\Sent" in rest:
            self.seen.add("extension.SPECIAL-USE")
        if words[1:2] == ["FETCH"]:
            for name, mark in (("fetch.envelope", "ENVELOPE ("), ("fetch.structure", "BODYSTRUCTURE ("),
                               ("fetch.headers", "BODY[HEADER.FIELDS"), ("fetch.body", "BODY[] {")):
                if mark in rest:
                    self.seen.add(name)
            if "BODY[] {" in rest:
                self.seen |= message_facts(literals[0])
                self.waiting[0]["files"] = message_files(literals[0])


class FTP(Talk):
    kind = "ftp"
    data_commands = ("RETR", "STOR", "STOU", "APPE", "LIST", "NLST", "MLSD")

    def __init__(self, segments, log, client, server):
        super().__init__(segments, log)
        self.hosts = client, server
        self.greeted = False
        self.reply = None
        self.user = None
        self.endpoint = None
        self.protected = False
        self.rest = False
        self.transfers = []

    def step(self, side):
        text = self.line(side)
        if text is None:
            return False
        if side == 0:
            verb, _, rest = text.partition(" ")
            if verb == "USER":
                self.user = rest
                if rest == "anonymous":
                    self.seen.add("login.anonymous")
            self.waiting.append({"line": text, "user": self.user, "facts": {}})
            if verb != "XYZZ":
                self.seen.add(f"command.{verb}")
            if not text.isascii():
                self.seen.add("name.utf8")
            return True
        if self.reply:
            if not text.startswith(self.reply + " "):
                return True
            self.seen.add("reply.multiline")
            self.reply = None
        elif text[3] == "-":
            self.reply = text[:3]
            return True
        self.answer(int(text[:3]), text)
        return True

    def shown(self, command):
        return "PASS ***" if command["line"].startswith("PASS ") else command["line"]

    def facts(self, command):
        return {"user": command["user"], **command["facts"]}

    def answer(self, code, text):
        self.seen.add(f"code.{code}")
        if not self.greeted:
            self.greeted = code != 120
            return
        need(self.waiting, "a reply without a command")
        command = self.waiting[0]
        verb, _, rest = command["line"].partition(" ")
        facts = command["facts"]
        if code < 200:
            need(verb in self.data_commands, "a needless preliminary reply")
            facts["preliminary"] = text
            self.move(command, verb, rest)
            return
        self.waiting.pop(0)
        if verb == "PASV" and code == 227:
            numbers = [int(value) for value in re.search(r"\(([\d,]+)\)", text)[1].split(",")]
            self.advertise(facts, ".".join(map(str, numbers[:4])), numbers[4] * 256 + numbers[5], "passive")
            need(self.endpoint[0] == self.hosts[1], "another passive address")
        elif verb == "EPSV" and code == 229:
            port = int(re.search(r"\(\|\|\|(\d+)\|\)", text)[1])
            self.advertise(facts, self.hosts[1], port, "extended-passive")
        elif verb == "PORT" and code == 200:
            numbers = [int(value) for value in rest.split(",")]
            self.advertise(facts, ".".join(map(str, numbers[:4])), numbers[4] * 256 + numbers[5], "active")
        elif verb == "EPRT" and code == 200:
            _, family, host, port, _ = rest.split("|")
            need(family == ("2" if ":" in host else "1"), "another address family")
            self.advertise(facts, host, int(port), "extended-active")
        elif verb in ("RETR", "STOR", "APPE"):
            facts["arg"] = rest
            if self.endpoint and code == 425:
                facts["data_channel"] = self.endpoint[3]
        elif verb == "TYPE" and code == 200:
            self.seen.add({"A": "type.ascii", "I": "type.image"}[rest])
        elif verb == "PROT" and code == 200:
            self.protected = rest == "P"
        elif verb == "REST" and code == 350:
            self.rest = True
        elif verb == "AUTH" and code == 234:
            self.upgraded = True
        if "transfer" in command:
            command["transfer"]["end"] = self.now
            command["transfer"]["code"] = code
        self.report(self.shown(command), text, "error" if code >= 400 else "ok", self.facts(command))

    def advertise(self, facts, host, port, mode):
        shown = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        facts["data_channel"] = shown
        self.endpoint = host, port, mode, shown

    def move(self, command, verb, name):
        host, port, mode, shown = self.endpoint
        command["facts"]["data_channel"] = shown
        if self.rest and verb == "RETR":
            self.seen.add("transfer.resumed")
        self.rest = False
        command["transfer"] = {
            "host": host, "port": port, "mode": mode, "verb": verb, "protected": self.protected,
            "name": name if verb in ("RETR", "STOR", "APPE") else self.shown(command), "start": self.now}
        self.transfers.append(command["transfer"])
        self.seen.add(f"data.{mode}")
        if self.protected:
            self.seen.add("data.protected")
        if len(self.transfers) > 1:
            self.seen.add("session.several-transfers")


def check_lines(kind, flow, log):
    """Return the behaviours and transactions of one connection."""
    segments = [(int(packet.server), packet.time, packet.payload)
                for packet in flow.packets if packet.payload]
    if kind == "ftp":
        talk = FTP(segments, log, flow.truth["client"], flow.truth["server"])
    else:
        talk = {"smtp": SMTP, "pop3": POP3, "imap": IMAP}[kind](segments, log)
    seen, items = talk.run()
    if kind == "ftp":
        flow.transfers = talk.transfers
    return seen, items


def check_data(flow, log):
    """An FTP data connection, perhaps inside TLS. Returns its transactions and content size."""
    segments = [(int(packet.server), packet.time, packet.payload)
                for packet in flow.packets if packet.payload]
    if segments and segments[0][2][0] == 0x16:
        _, item, turns = FlowSecrets.open_tls(segments, log)
        flow.content = [(side, data) for side, _, data in turns]
        file = transfer_record(flow)
        # The control connection is encrypted too, and only the secrets tell what this one is for.
        return [item, dict(file, inside=True)]
    flow.content = [(side, data) for side, _, data in segments]
    return [transfer_record(flow)]


def transfer_record(flow):
    """The file of a data connection. Its name is that of the truth, which check_transfers compares
    with the command."""
    records = flow.truth.get("decrypted") or flow.truth["transactions"]
    named = [item for item in records if item["kind"] == "ftp-data"]
    need(len(named) == 1, "no record of a data connection")
    text = b"".join(data for _, data in flow.content)
    fields = {"arg": named[0]["fields"]["arg"]} if "arg" in named[0].get("fields", {}) else {}
    flow.file_name = named[0]["request"]
    if text:
        side = "received_file" if flow.content[0][0] else "sent_file"
        fields[side] = " ".join([hashlib.sha256(text).hexdigest(), str(len(text)), *fields.values()])
        if program := FlowContents.program(text)[0]:
            fields["executable"] = program
    return {"kind": "ftp-data", "request": flow.file_name, "response": f"{len(text)} bytes", "outcome": "ok",
            **({"fields": fields} if fields else {})}


def check_transfers(flows):
    """Every announced data connection must exist at its address and time, and no other."""
    data = {}
    for flow in flows:
        if flow.truth.get("protocol") == "ftp-data" and not flow.truth["edited"]:
            truth = flow.truth
            data.setdefault((truth["client"], truth["server"], truth["serverPort"]), []).append(flow)
    for flow in flows:
        for transfer in getattr(flow, "transfers", []):
            client, server = flow.truth["client"], flow.truth["server"]
            passive = "passive" in transfer["mode"]
            key = (client, server) if passive else (server, client)
            need(transfer["host"] == key[1], "an address of another host")
            found = [item for item in data.get((*key, transfer["port"]), [])
                     if transfer["start"] - 61_000_000 < item.truth["firstMicrosecond"] <= transfer["end"]
                     and item.packets[-1].time <= transfer["end"]]
            need(len(found) == 1, f"{len(found)} data connections for {transfer}")
            item = found[0]
            data[(*key, transfer["port"])].remove(item)
            need(passive or item.truth["clientPort"] == 20, "an active connection from another port")
            sides = {side for side, _ in item.content}
            upload = transfer["verb"] in ("STOR", "STOU", "APPE")
            need(item.file_name == transfer["name"], "a file of another name")
            need(sides <= {int(passive != upload)}, "data in the wrong direction")
            text = b"".join(data for _, data in item.content)
            if transfer["verb"] == "LIST":
                need(all(re.match(rb"[-d][rwx-]{9} ", line) for line in text.splitlines()), "a bad listing")
            if transfer["verb"] == "MLSD":
                need(all(b"; " in line for line in text.splitlines()), "a bad listing")
            need((item.truth["ending"] in ("reset", "resetByServer")) == (transfer["code"] >= 400),
                 "a failed transfer that closed, or the reverse")
    need(not any(data.values()), "a data connection that no control connection announced")
