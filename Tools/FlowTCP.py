"""Check TCP connections that crossed a lossy path.

Every number here comes from the captured packets. A receiver may acknowledge only bytes that the
capture has seen, a repeated byte must have its old value, and each claimed behaviour needs evidence.
"""

import collections
import struct

from FlowSecrets import Bad

FIN, SYN, RST, ACK, ECE, CWR = 1, 2, 4, 16, 64, 128
# Twice the initial window of RFC 6928.
GROWTH = 2 * 10 * 1460


def check(ok, reason):
    if not ok:
        raise Bad(reason)


def options(data):
    """Return the options by kind, and check their layout."""
    found = {}
    while data:
        if data[0] == 1:
            data = data[1:]
            continue
        check(data[0] and len(data) >= 2 and 2 <= data[1] <= len(data), "bad TCP options")
        found[data[0]] = data[2 : data[1]]
        data = data[data[1] :]
    return found


class Side:
    def __init__(self):
        self.first = None
        self.end = 0
        self.fin = None
        self.acked = 0
        self.edge = 0
        self.stamps = set()
        self.counts = collections.Counter()
        self.last_time = None  # Of the latest segment that takes up sequence numbers.
        self.acks = collections.Counter()
        self.data = bytearray()
        self.known = bytearray()
        self.front = 1  # The first byte that is missing. Place 0 belongs to the SYN.
        self.timer = 0
        self.when = {0: 0}  # The first capture of the segment that ends at a place.

    def place(self, number, near):
        """The distance from the first number, near a known one."""
        delta = (number - self.first - near) & 0xFFFFFFFF
        return near + (delta - (1 << 32) if delta >> 31 else delta)

    def store(self, start, payload):
        """Return how many bytes are new. Old ones must be equal."""
        end = start + len(payload)
        if len(self.data) < end:
            self.known += bytes(end - len(self.data))
            self.data += bytes(end - len(self.data))
        old = self.known.count(1, start, end)
        if old:
            pairs = zip(self.known[start:end], self.data[start:end], payload)
            check(all(not seen or a == b for seen, a, b in pairs), "a repeated byte changed")
        self.data[start:end] = payload
        self.known[start:end] = b"\1" * len(payload)
        if start <= self.front < end:
            gap = self.known.find(0, end)
            self.front = len(self.known) if gap < 0 else gap
        return len(payload) - old


def is_partial(truth):
    """Whether the capture lacks bytes that an application parser needs."""
    path = truth["path"]
    return bool(path["fromClient"]["missingBytes"] or path["fromServer"]["missingBytes"]
                or not truth["fromServer"]["packets"] or "capture.missed" in path["behaviours"]
                or path.get("stoppedEarly"))


def check_path(flow):
    truth = flow.truth
    path = truth["path"]
    missed = "capture.missed" in path["behaviours"]
    sides = [Side(), Side()]
    seen = set()
    allowed = [set(), set()]
    ecn_offer = [False, False]
    fast_open = False
    closed = [False, False]
    echo_since = None
    # A capture without the first SYN cannot give places, and the generator never leaves it out.
    for packet in flow.packets:
        side = sides[packet.server]
        other = sides[not packet.server]
        found = options(packet.options)
        if side.first is None:
            check(packet.flags & (SYN | RST), "a side starts without SYN")
            side.first = packet.seq
        syn, fin = bool(packet.flags & SYN), bool(packet.flags & FIN)
        start = side.place(packet.seq, side.end)
        end = start + syn + len(packet.payload) + fin
        scale = 0 if syn or 3 not in allowed[0] & allowed[1] else 7
        quiet = None if side.last_time is None else packet.time - side.last_time
        if syn:
            allowed[packet.server] |= set(found)
            check(start == 0, "a repeated SYN changed its number")
            check(2 in found and struct.unpack("!H", found[2])[0] >= 88, "no segment size")
            for kind, name in ((3, "window-scale"), (4, "sack-permitted"), (8, "timestamps"),
                               (34, "fast-open")):
                if kind in found:
                    seen.add(f"option.{name}")
            fast_open |= 34 in found
            check(not packet.payload or 34 in found, "data in a SYN without Fast Open")
            ecn_offer[packet.server] = bool(packet.flags & ECE)
            if side.end:
                seen.add("handshake.syn-ack-retry" if packet.server else "handshake.syn-retry")
        elif 8 in allowed[0] & allowed[1] and not packet.flags & RST:
            check(8 in found, "a packet without its timestamp")
        if 8 in found:
            value, echo = struct.unpack("!II", found[8])
            side.stamps.add(value)
            check(not packet.flags & ACK or missed or echo in other.stamps, "an echo without its origin")
        if packet.flags & ACK and not packet.flags & RST:
            check(other.first is not None or missed, "an acknowledgment of nothing")
            value = other.place(packet.ack, other.acked)
            check(missed or value <= other.end, "an acknowledgment covers bytes that were not seen")
            check(missed or value - (other.fin is not None and value > other.fin) <= other.front,
                  "an acknowledgment covers a gap")
            other.acks[value] += 1
            if not packet.payload and not syn and not fin:
                if other.acks[value] > 1 and other.end > value:
                    seen.add("acknowledgment.duplicate")
                if packet.time - other.when.get(value, packet.time) >= 20_000:
                    seen.add("acknowledgment.delayed")
            other.acked = max(other.acked, value)
            other.edge = max(other.edge, value + (packet.window << scale))
            if not packet.window:
                seen.add("window.closed")
            elif "window.closed" in seen and not packet.payload:
                seen.add("window.reopened")
            blocks = found.get(5, b"")
            check(not blocks or 4 in allowed[0] & allowed[1], "SACK without permission")
            for number in range(0, len(blocks), 8):
                low, high = (other.place(item, value)
                             for item in struct.unpack("!II", blocks[number : number + 8]))
                check(low < high, "an empty SACK block")
                if high <= value or number == 0 and len(blocks) > 8 and any(
                        other.place(item[0], value) <= low and high <= other.place(item[1], value)
                        for item in struct.iter_unpack("!II", blocks[8:])):
                    check(number == 0, "a late D-SACK block")
                    seen.add("acknowledgment.duplicate-data")
                else:
                    check(low > value, "a SACK block next to the acknowledged bytes")
                    seen.add("acknowledgment.selective")
                check(missed or high <= other.end and (
                    other.known.find(0, low, min(high, len(other.known))) < 0), "a SACK block covers a gap")
        if packet.flags & ACK and not packet.payload and not syn and not fin and start == side.end - 1:
            seen.add("window.probe-empty" if side.edge == side.end else "keepalive.probe")
        if packet.payload:
            size = len(packet.payload)
            check(side.place(packet.seq, side.end) >= 0, "data before the SYN")
            old_end = side.end
            data = start + syn
            new = side.store(data, packet.payload)
            side.when.setdefault(data + size, packet.time)
            limit = side.edge + (size == 1)
            check(missed or syn or data + size <= limit, "data beyond the window")
            if not closed[0] or not closed[1]:
                side.counts["streamBytes"] += new
                side.counts["repeatedBytes"] += size - new
                side.counts["repeatedPackets"] += not new
                side.counts["latePackets"] += bool(new and data < old_end and not syn)
            if (side.first + data) >> 32 != (side.first + data + size) >> 32:
                seen.add("sequence.wrap")
            if size == 1 and data == old_end and old_end + 1 > side.edge:
                seen.add("window.probe-byte")
            if data < old_end:
                note_repeat(seen, side, data, new, quiet, packet)
                seen.add("network.reordered")
                if not new:
                    seen.update(("network.duplicated", "retransmit.needless"))
            elif side.acks[side.acked] > 1:
                seen.add("congestion.limited-transmit")
            if data + size - side.acked > GROWTH:
                seen.add("congestion.growth")
        elif start < side.end - 1 and not packet.flags & RST:
            seen.add("network.reordered")
        elif packet.flags & ACK:
            # Copies and late empty packets have nothing to compare.
            seen.update(("network.duplicated", "network.reordered"))
        if fin:
            if side.fin is not None or start < side.end:
                seen.update(("close.fin-retry", "retransmit.timeout", "retransmit.probe",
                             "retransmit.selective", "retransmit.fast", "retransmit.partial",
                             "retransmit.backoff", "retransmit.needless"))
            if side.fin is None:
                side.fin = end - 1
                side.fin_ack = other.place(packet.ack, other.acked) if other.first is not None else 0
                if other.fin is None:
                    seen.add("close.half")
                elif side.fin_ack <= other.fin and other.fin_ack <= side.fin:
                    seen.add("close.simultaneous")
        if packet.mark:
            check(all(ecn_offer), "a mark without ECN")
            if packet.mark == 3:
                seen.add("ecn.marked")
        if all(ecn_offer):
            seen.add("ecn.negotiated")
            if packet.flags & ECE and not syn:
                seen.add("ecn.echo")
            if packet.flags & CWR and not syn:
                check("ecn.echo" in seen or missed, "a reduced window without a reason")
                seen.add("ecn.reduced")
        else:
            check(syn or not packet.flags & (ECE | CWR), "ECN flags without ECN")
        if not packet.flags & RST:
            side.end = max(side.end, end)
        if packet.payload or syn or fin:
            side.last_time = packet.time
        closed[packet.server] |= fin
        if packet.flags & RST:
            closed = [True, True]
    check_end(flow, sides)
    for name, side in (("fromClient", sides[0]), ("fromServer", sides[1])):
        last = side.fin if side.fin is not None else max(side.end, side.acked)
        counts = {key: side.counts[key] for key in (
            "streamBytes", "repeatedBytes", "repeatedPackets", "latePackets")}
        counts["missingBytes"] = max(0, last - 1 - side.counts["streamBytes"])
        check(counts == path[name], f"{name} is {counts}, expected {path[name]}")
    claimed = set(path["behaviours"])
    if missed:
        check(claimed == {"capture.missed"}, "claims from an incomplete capture")
        return claimed
    check(claimed <= seen, f"path claims without evidence: {sorted(claimed - seen)}")
    return claimed


def note_repeat(seen, side, start, new, quiet, packet):
    """Name the reasons that could explain a segment from the past."""
    if side.acks[start] >= 3:
        seen.add("retransmit.fast")
    if side.acks[start] >= 1:
        seen.update(("retransmit.partial", "retransmit.selective"))
    if any(value <= start for value in side.acks):
        seen.add("retransmit.selective")
    # A timer needs a quiet time, and later segments of the same round follow it.
    if quiet is not None and quiet >= 9_000:
        side.timer += 1
    if side.timer:
        seen.update(("retransmit.timeout", "retransmit.probe"))
    # The second timer waits for at least 400 milliseconds.
    if side.timer > 1 or quiet is not None and quiet > 390_000:
        seen.add("retransmit.backoff")


def check_end(flow, sides):
    ending = flow.truth["ending"]
    bits = [0, 0]
    for packet in flow.packets:
        bits[packet.server] |= packet.flags & ~(ECE | CWR)
    if ending in ("closed", "closedByServer"):
        check(bits[0] & FIN and bits[1] & FIN and not (bits[0] | bits[1]) & RST, "the close is incomplete")
    elif ending in ("reset", "resetByServer"):
        check(bits[ending == "resetByServer"] & RST, "no reset")
    elif ending == "refused":
        check(bits[1] & RST and not bits[1] & SYN and not bits[0] & FIN, "not a refusal")
    elif ending == "unanswered":
        check(bits == [SYN, 0], "not an unanswered connection")
    else:
        check(not (bits[0] | bits[1]) & (FIN | RST), "an abandoned flow closed")


def without_faults(flow):
    """The same connection as if every segment had arrived once and in order."""
    result = type(flow)(flow.truth)
    first = [None, None]
    place = [0, 0]
    waiting = [{}, {}]
    for packet in flow.packets:
        side = int(packet.server)
        if first[side] is None:
            first[side] = packet.seq
            place[side] = 1 if packet.flags & SYN else 0
            result.packets.append(packet._replace(payload=b""))
        elif packet.flags & RST:
            result.packets.append(packet)
        start = (packet.seq - first[side] - place[side]) & 0xFFFFFFFF
        start = place[side] + (start - (1 << 32) if start >> 31 else start)
        start += bool(packet.flags & SYN)
        if packet.payload or packet.flags & FIN:
            old = waiting[side].get(start)
            if old is None or len(old.payload) < len(packet.payload):
                waiting[side][start] = packet
        progress = True
        while progress:
            progress = False
            for start in sorted(waiting[side]):
                if start > place[side]:
                    break
                item = waiting[side].pop(start)
                payload = item.payload[place[side] - start :]
                fin = item.flags & FIN and start + len(item.payload) == place[side] + len(payload)
                if payload or fin:
                    result.packets.append(packet._replace(
                        seq=(first[side] + place[side]) & 0xFFFFFFFF, payload=payload,
                        flags=ACK | (FIN if fin else 0)))
                    place[side] += len(payload) + bool(fin)
                progress = True
                break
    return result


def contents(flow):
    data = [bytearray(), bytearray()]
    marks = [[], []]
    for packet in flow.packets:
        if packet.payload:
            marks[packet.server].append((len(data[packet.server]), packet.time))
            data[packet.server] += packet.payload
    return bytes(data[0]), bytes(data[1]), marks
