"""Read DNP3 over TCP and UDP, and report what its bytes prove.

CheckFlows.py uses this module. It shares no code with the generator. ZeekIndustrial.py has the layers
below the messages.
"""

import math
import struct

from FlowDevices import datagrams, frames, item
from FlowSecrets import Bad, Reader, need
from ZeekIndustrial import FUNCTIONS, Segments, frame_size, read_frame

SILENT = {"CONFIRM", "DIRECT_OPERATE_NR", "IMMED_FREEZE_NR", "FREEZE_CLEAR_NR", "FREEZE_AT_TIME_NR", "AUTHENTICATE_REQ_NR"}
INDICATIONS = (
    "BROADCAST CLASS_1_EVENTS CLASS_2_EVENTS CLASS_3_EVENTS NEED_TIME LOCAL_CONTROL DEVICE_TROUBLE DEVICE_RESTART "
    "NO_FUNC_CODE_SUPPORT OBJECT_UNKNOWN PARAMETER_ERROR EVENT_BUFFER_OVERFLOW ALREADY_EXECUTING CONFIG_CORRUPT").split()
REFUSALS = ("NO_FUNC_CODE_SUPPORT", "OBJECT_UNKNOWN", "PARAMETER_ERROR", "ALREADY_EXECUTING")
STATUS = (
    "SUCCESS TIMEOUT NO_SELECT FORMAT_ERROR NOT_SUPPORTED ALREADY_ACTIVE HARDWARE_ERROR LOCAL TOO_MANY_OBJS "
    "NOT_AUTHORIZED AUTOMATION_INHIBIT PROCESSING_LIMITED OUT_OF_RANGE").split()
FILE_STATUS = "SUCCESS PERMISSION_DENIED INVALID_MODE FILE_NOT_FOUND FILE_LOCKED".split()
LINK = {0: "RESET_LINK_STATES", 2: "TEST_LINK_STATES", 3: "CONFIRMED_USER_DATA", 9: "REQUEST_LINK_STATUS"}
LINK_ANSWERS = {0: "ACK", 1: "NACK", 11: "LINK_STATUS", 15: "NOT_SUPPORTED"}

# The values of the variations from 1 on, in the words of Python's `struct`. `t` is a time of six bytes.
ANALOG_EVENTS = ("Bi", "Bh", "Bit", "Bht", "Bf", "Bd", "Bft", "Bdt")
COUNTERS = ("BI", "BH", None, None, "BIt", "BHt", None, None, "I", "H")
RELAY = "BBIIB"
VALUES = {
    1: (None, "B"), 2: ("B", "Bt", "BH"), 3: (None, "B"), 4: ("B", "Bt", "BH"), 10: (None, "B"), 11: ("B", "Bt"),
    12: (RELAY, RELAY), 13: ("B", "Bt"), 20: ("BI", "BH", None, None, "I", "H"), 21: COUNTERS, 22: COUNTERS[:6],
    23: COUNTERS[:6], 30: ("Bi", "Bh", "i", "h", "Bf", "Bd"),
    31: ("Bi", "Bh", "Bit", "Bht", "i", "h", "Bf", "Bd"), 32: ANALOG_EVENTS, 33: ANALOG_EVENTS, 34: ("H", "I", "f"),
    40: ("Bi", "Bh", "Bf", "Bd"), 41: ("iB", "hB", "fB", "dB"), 42: ANALOG_EVENTS, 43: ANALOG_EVENTS,
    50: ("t", "tI", "t", "tIB"), 51: ("t", "t"), 52: ("H", "H"), 101: ("2s", "4s", "8s"), 102: ("B",),
    120: (None, None, "IH", "H"), 121: ("BHI",), 122: ("BHI", "BHIt"),
}
BITS = {(1, 1): 1, (3, 1): 2, (10, 1): 1, (12, 3): 1, (80, 1): 1}
TEXTS = (110, 111, 112, 113)
# Whether a request has values behind its object headers.
WRITES = {"WRITE", "SELECT", "OPERATE", "DIRECT_OPERATE", "DIRECT_OPERATE_NR"}


class Object:
    def __init__(self, reader, function):
        self.group, self.variation, self.qualifier = reader.number(1), reader.number(1), reader.number(1)
        little = lambda size: int.from_bytes(reader.take(size), "little")
        prefix, kind = self.qualifier >> 4, self.qualifier & 15
        self.first, count = None, 0
        if kind in (0, 1):
            self.first, last = little(kind + 1), little(kind + 1)
            need(last >= self.first, "a range backwards")
            need(kind == 0 or last > 255, "a range with more bytes than it needs")
            count = last - self.first + 1
        elif kind in (7, 8):
            count = little(kind - 6)
        elif kind == 11:
            need(prefix == 5, "a bad qualifier")
            count = little(1)
        else:
            need(self.qualifier == 6, "a bad qualifier")
        need(prefix in (0, 1, 2, 5), "a bad qualifier")
        self.name = f"{self.group}:{self.variation}"
        self.items = []
        has_values = function is None or function in WRITES or self.group == 50 and function.startswith("FREEZE_AT") \
            or self.group == 120
        if prefix != 5 and not has_values or kind == 6:
            return
        if bits := BITS.get((self.group, self.variation)):
            data = reader.take((count * bits + 7) // 8)
            need(not count * bits % 8 or data[-1] >> count * bits % 8 == 0, "unused bits are set")
            self.items = [(None, data)]
            return
        for place in range(count):
            index = little({1: 1, 2: 2}[prefix]) if prefix in (1, 2) else None if self.first is None else self.first + place
            if prefix == 5:
                self.items.append((None, reader.take(little(2))))
            elif self.group == 0:
                need(reader.number(1) == 1, "another type of attribute")
                self.items.append((index, reader.vector(1)))
            elif self.group in TEXTS:
                self.items.append((index, reader.take(self.variation)))
            else:
                self.items.append((index, self.value(reader)))

    def value(self, reader):
        layout = VALUES[self.group][self.variation - 1]
        size = struct.calcsize("<" + layout.replace("t", "6s"))
        value = list(struct.unpack("<" + layout.replace("t", "6s"), reader.take(size)))
        for place, kind in enumerate(layout if "s" not in layout else ""):
            if kind == "t":
                value[place] = int.from_bytes(value[place], "little") / 1000
                need(1_690_000_000 < value[place] < 1_710_000_000, "a time far away")
            elif kind in "fd":
                need(math.isfinite(value[place]), "no number")
        # Every group but these starts with flags, and the lowest says that the point is online.
        if layout[0] == "B" and self.group not in (12, 13, 43, 102, 121, 122):
            need(value[0] & 1, "a point that is offline")
        return value


def read_objects(data, function):
    reader, found = Reader(data), []
    while reader.place < len(data):
        found.append(Object(reader, function))
    return found


def parts(data, heads):
    """Texts at the places that the start of an object of group 70 tells."""
    return [data[place : place + size].decode() for place, size in heads]


def check_file(request, answers, files, seen):
    """One step of a transfer. `files` has the open files by their handles."""
    name = request["function"]
    asked = request["objects"][0]
    data = asked.items[0][1]
    # The answer follows the object without a length of its own, so its length must fit the text.
    if asked.variation == 3:
        place, size = struct.unpack_from("<HH", data)
        need(place == 26 and len(data) == 26 + size, "a bad name")
        need(parts(data, [(place, size)])[0].startswith("/"), "no path")
        mode = struct.unpack_from("<H", data, 20)[0]
        need((mode != 0) == (name == "OPEN_FILE"), "a bad mode")
    need(len(answers) == 1, "no answer about a file")
    answer = answers[0]
    reply = answer.items[0][1]
    if name in ("OPEN_FILE", "CLOSE_FILE", "DELETE_FILE", "ABORT_FILE"):
        need(answer.variation == 4 and len(reply) == 13, "a bad status")
        handle, size, _, number, status = struct.unpack("<IIHHB", reply)
        need(number == struct.unpack_from("<H", data, 24 if asked.variation == 3 else 10)[0], "another request")
        if name == "OPEN_FILE" and not status:
            files[handle] = [mode, size or struct.unpack_from("<I", data, 16)[0], 0, 0, False]
        elif name in ("CLOSE_FILE", "ABORT_FILE"):
            need(handle == struct.unpack_from("<I", data)[0], "another file")
            done = files.pop(handle)
            need(name == "ABORT_FILE" or done[4] and done[1] <= done[2], "a file that is not complete")
        return FILE_STATUS[status]
    if name in ("READ", "WRITE"):
        block, other = (reply, data) if name == "READ" else (data, reply)
        need((asked.variation, answer.variation) == ((5, 5) if name == "READ" else (5, 6)), "no block")
        handle, number = struct.unpack_from("<II", block)
        entry = files[handle]
        need(entry[0] == (1 if name == "READ" else 2) and not entry[4], "a file for something else")
        need(number & 0x7FFFFFFF == entry[3] and struct.unpack_from("<I", other)[0] == handle, "another block")
        need(struct.unpack_from("<I", other, 4)[0] & 0x7FFFFFFF == entry[3], "another block")
        entry[2] += len(block) - 8
        entry[3] += 1
        entry[4] = bool(number >> 31)
        return FILE_STATUS[reply[8]] if name == "WRITE" else "SUCCESS"
    if name == "GET_FILE_INFO":
        place, size, kind = struct.unpack_from("<HHH", reply)
        need(answer.variation == 7 and place == 20 and kind == 1 and reply[20:] == data[26:] and len(reply) == 20 + size,
             "another file")
    elif name == "AUTHENTICATE_FILE":
        heads = struct.unpack_from("<HHHH", data)
        user, password = parts(data, [heads[:2], heads[2:]])
        need(user and password and len(data) == 12 + len(user) + len(password), "no login")
        need(answer.variation == 2 and len(reply) == 12 and any(reply[8:]), "no key")
    return "SUCCESS"


def answer_problems(request, answer, files, seen):
    """Check the objects of an answer against its request, and return what went wrong."""
    name, asked = request["function"], request["objects"]
    problems = []
    if name in ("SELECT", "OPERATE", "DIRECT_OPERATE") and answer:
        asked = [entry for entry in asked if entry.group != 120]
        need([entry.name for entry in asked] == [entry.name for entry in answer], "a command without its echo")
        for mine, other in zip(asked, answer):
            need(len(mine.items) == len(other.items), "another number of commands")
            for (index, value), (place, echo) in zip(mine.items, other.items):
                need(index == place and value[:-1] == echo[:-1], "another command")
                if mine.variation != 3 or mine.group == 41:
                    need(value[-1] == 0, "a command with a status")
                    if echo[-1]:
                        problems.append(STATUS[echo[-1]])
    elif asked and asked[0].group == 70 and asked[0].variation != 8:
        status = check_file(request, answer, files, seen)
        if status != "SUCCESS":
            problems.append(status)
    elif name == "READ" and answer:
        wanted = {(entry.group, entry.variation) for entry in asked}
        for entry in answer:
            ok = wanted & {(entry.group, entry.variation), (entry.group, 0), (60, 1)} or entry.group == 51 \
                or {group for group, _ in wanted} == {60} or (0, 254) in wanted and entry.group == 0
            need(ok, "an answer with something else")
            for mine in asked:
                if mine.name == entry.name and mine.first is not None:
                    need((mine.first, mine.qualifier) == (entry.first, entry.qualifier), "other points")
    elif name in ("COLD_RESTART", "WARM_RESTART", "SAVE_CONFIG", "DELAY_MEASURE") and answer:
        need([entry.group for entry in answer] == [52], "no time")
    elif name == "AUTHENTICATE_REQ":
        need([entry.name for entry in answer] == ["120:5"], "no status of the keys")
    elif name == "ACTIVATE_CONFIG":
        need([entry.name for entry in answer] == ["91:1"], "no status")
    else:
        need(not answer, "an answer with objects")
    return problems


def check_dnp3(flow, _):
    seen = set()
    is_udp = flow.truth["transport"] == "udp"
    if is_udp:
        found = [(side, time, data, False) for side, time, data in datagrams(flow)]
    else:
        found = [(side, flow.packets[last].time, data, first != last) for side, data, first, last in frames(flow, frame_size)]
    segments = [Segments(), Segments()]
    transactions, waiting, confirms, files, selected = [], {}, {}, {}, {}
    numbers, reports, link, broadcast = {}, {}, None, False

    def finish(request, response, outcome):
        request["result"] = response, outcome

    def start(function, station):
        entry = {"function": function, "station": station, "result": (None, "ok"), "objects": []}
        transactions.append(entry)
        return entry

    for side, time, data, is_split in found:
        frame = read_frame(data)
        if is_split:
            seen.add("message.split")
        need(bool(frame.control & 0x80) == (side == 0), "a wrong direction")
        need((frame.source if side == 0 else frame.target) == 1, "another master")
        code = frame.control & 15
        if not frame.control & 0x40:
            need(link is not None and side == 1 and not frame.user, "an answer of the link layer without a question")
            need(LINK_ANSWERS[code] in {9: ("LINK_STATUS",), 0: ("ACK",), 3: ("ACK",), 2: ("ACK", "NOT_SUPPORTED")}[link],
                 "a wrong answer of the link layer")
            seen.add("link." + LINK_ANSWERS[code])
            link = None
            continue
        need(link is None, "no answer of the link layer")
        if code != 4:
            seen.add("link." + LINK[code])
            need(bool(frame.control & 0x10) == (code in (2, 3)), "a wrong mark for the count")
            link = code
        need(bool(frame.user) == (code in (3, 4)), "a frame without data")
        if not frame.user:
            continue
        message = segments[side].add(frame)
        if not message:
            continue
        message, count = message
        if count > 1:
            seen.add("message.several-frames")
        need(len(message) <= 2048, "a long fragment")
        mark, function = message[0], message[1]
        number, station = mark & 15, frame.target if side == 0 else frame.source
        name = FUNCTIONS[function] if function < len(FUNCTIONS) else f"FUNCTION_{function}"
        objects = read_objects(message[2:] if side == 0 else message[4:], name if side == 0 else None)
        seen |= {f"object.{entry.name}" for entry in objects} | {f"qualifier.{entry.qualifier:02X}" for entry in objects}
        for entry in objects:
            if entry.name == "12:1":
                for _, value in entry.items:
                    kind = ("NUL", "PULSE_ON", "PULSE_OFF", "LATCH_ON", "LATCH_OFF")[value[0] & 15]
                    seen.add("command." + ("", "CLOSE_", "TRIP_")[value[0] >> 6] + kind)
        if side == 0:
            need(function < 128, "an answer of the master")
            seen.add("function." + (name if function < len(FUNCTIONS) else "unknown"))
            need(mark & 0xC0 == 0xC0 and not mark & 0x20, "a request in parts")
            if name == "CONFIRM":
                need(confirms.pop((station, mark & 0x10), None) == number and not objects, "nothing to confirm")
                continue
            need(not mark & 0x10, "a request with the mark of a report")
            open_request = waiting.get(station)
            if open_request and open_request["message"] == message:
                need(time - open_request["time"] >= 1_000_000, "a hasty repetition")
                seen.add("session.repeated")
                continue
            if open_request and open_request.get("challenge") and name == "AUTHENTICATE_REQ":
                need(open_request["number"] == number and objects[0].name == "120:2", "no proof")
                need(objects[0].items[0][1][:6] == open_request["challenge"], "a proof for something else")
                open_request["proof"] = True
                continue
            need(numbers.get(station) != number, "the number of the request before")
            numbers[station] = number
            entry = start(name, station)
            entry |= {"message": message, "number": number, "next": number, "objects": objects, "time": time,
                      "select": selected.pop(station, None), "problems": []}
            if name in SILENT or station >= 0xFFFD:
                if station >= 0xFFFD:
                    seen.add("session.broadcast")
                    broadcast = True
                continue
            finish(entry, None, "unanswered")
            waiting[station] = entry
            if len(waiting) > 1:
                seen.add("session.several-stations")
            continue
        need(function in (129, 130, 131), "a request of a device")
        flags = {text for bit, text in enumerate(INDICATIONS) if int.from_bytes(message[2:4], "little") >> bit & 1}
        need(int.from_bytes(message[2:4], "little") < 1 << 14, "a reserved indication")
        seen |= {f"indication.{text}" for text in flags}
        need(("BROADCAST" in flags) == broadcast, "a wrong mark for a broadcast")
        broadcast = False
        if mark & 0x20:
            confirms[station, mark & 0x10] = number
        if function == 130:
            seen.add("function.UNSOLICITED_RESPONSE")
            need(mark & 0xF0 == 0xF0, "a report in parts")
            need(all(entry.group in (2, 4, 11, 22, 23, 32, 33, 42, 51, 111) for entry in objects), "a report without events")
            last = reports.get(station)
            if last and last[0] == message:
                need(time - last[1] >= 1_000_000, "a hasty repetition")
                seen.add("session.unsolicited-retry")
            else:
                need(not last or last[0][0] & 15 != number, "the number of the report before")
            reports[station] = message, time
            if station in waiting:
                seen.add("session.crossing")
            start("UNSOLICITED_RESPONSE", station)
            continue
        request = waiting[station]
        need(number == request["next"] and not mark & 0x10, "an answer to something else")
        need(bool(mark & 0x80) == (number == request["number"]), "a wrong mark for the first part")
        request["next"] = number + 1 & 15
        if not mark & 0x80:
            seen.add("message.several-fragments")
        need(mark & 0x40 or mark & 0x20, "a part that wants no confirmation")
        if function == 131:
            seen.add("function.AUTHENTICATE_RESP")
            if request["function"] != "AUTHENTICATE_REQ":
                need(len(objects) == 1, "no challenge")
                data = objects[0].items[0][1]
                if objects[0].name == "120:1":
                    need(len(data) >= 12, "a short challenge")
                    request["challenge"], request["next"] = data[:6], number
                    continue
                need(objects[0].name == "120:7" and request.get("proof") and data[:6] == request["challenge"], "no error")
                need(data[8] == 1 and len(data) == 15, "another error")
                seen.add("status.AUTHENTICATION_FAILED")
                del waiting[station]
                finish(request, "AUTHENTICATION_FAILED", "error")
                continue
        need("challenge" not in request or request.get("proof"), "an answer without the proof")
        problems = [text for text in REFUSALS if text in flags]
        if problems:
            need(not objects, "a refusal with values")
        else:
            problems = answer_problems(request, objects, files, seen)
            seen |= {f"status.{text}" for text in problems}
        request["problems"] += [text for text in problems if text not in request["problems"]]
        if not mark & 0x40:
            continue
        name = request["function"]
        if name == "SELECT" and not problems:
            selected[station] = request
        if name == "OPERATE":
            select = request["select"]
            fits = select and select["number"] + 1 & 15 == request["number"] and select["message"][2:] == request["message"][2:]
            if "TIMEOUT" in problems:
                need(fits and request["time"] - select["time"] > 10_000_000, "no reason for a timeout")
            else:
                need(bool(fits) != ("NO_SELECT" in problems), "a wrong answer about the selection")
        del waiting[station]
        finish(request, ", ".join(request["problems"]) or "OK", "error" if request["problems"] else "ok")
    if waiting:
        seen.add("session.unanswered")
    for entry in transactions:
        # Another request takes the place of one without an answer.
        if entry["result"][1] == "unanswered":
            seen.add("session.unanswered")
    return seen, [
        item("dnp3", f"{entry['function']} outstation {entry['station']}", *entry["result"], function=entry["function"],
             master=1, outstation=entry["station"])
        for entry in transactions]


READERS = {"dnp3": check_dnp3, "dnp3-udp": check_dnp3}


def check_industrial(kind, flow, log):
    try:
        return READERS[kind](flow, log)
    except (ValueError, LookupError, struct.error) as error:
        raise Bad(f"{type(error).__name__}: {error}") from error
