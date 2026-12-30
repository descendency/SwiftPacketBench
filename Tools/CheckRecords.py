"""Compare Swift record decoding with real Scapy dissection for every complete layout.

Samples are built by an independent Python encoder. Scapy then reads the same bytes with the original class.
"""
import argparse
import base64
import collections
import contextlib
import importlib
import io
import ipaddress
import json
import logging
import multiprocessing
import os
from pathlib import Path
import random
import subprocess
import tempfile
import uuid

import scapy

import RecordLayouts
from PacketLab import inventory

SAMPLES = 4
ALONE = "Scapy cannot read this class alone"
OPERATORS = {
    "+": lambda a, b: a + b, "-": lambda a, b: a - b, "*": lambda a, b: a * b, "//": lambda a, b: a // b,
    "%": lambda a, b: a % b, "&": lambda a, b: a & b, "|": lambda a, b: a | b, "^": lambda a, b: a ^ b,
    "<<": lambda a, b: a << b, ">>": lambda a, b: a >> b, "==": lambda a, b: int(a == b),
    "!=": lambda a, b: int(a != b), "<": lambda a, b: int(a < b), "<=": lambda a, b: int(a <= b),
    ">": lambda a, b: int(a > b), ">=": lambda a, b: int(a >= b), "min": min, "max": max}


class Retry(Exception):
    pass


class Pin(Exception):
    def __init__(self, name, value):
        self.name, self.value = name, value


class Scope:
    def __init__(self, context, total, origin=0, options=None):
        self.origin, self.options = origin, options or {}
        # Where the enclosing named record starts.
        self.base = origin
        self.values, self.wire, self.context, self.total = Values(), {}, context, total
        self.position, self.data = 0, b""
        # The containing record, when data holds only the current child.
        self.record = None
        # Whether more fields follow the one being built.
        self.stopped = False
        # Set after a field has taken all remaining bytes.
        self.consumed = False


def evaluate(code, scope):
    if isinstance(code, int):
        return code
    if isinstance(code, str):
        value = scope.values.get(code)
        if type(value) is not int:
            raise Retry()
        return value
    op, args = code[0], code[1:]
    if op == "default":
        return scope.values.get(args[0], args[1])
    if op == "size":
        return len(scope.values[args[0]])
    if op == "wire":
        return scope.wire.get(args[0], 0)
    if op == "peek":
        if args[0] >= len(scope.data):
            raise Retry()
        return scope.data[args[0]]
    if op == "option":
        return scope.options.get(args[0], args[1])
    if op == "offset":
        return scope.origin + scope.position
    if op == "within":
        return scope.origin + scope.position - scope.base
    if op == "find":
        return (scope.record or b"").find(bytes(args[1:]), evaluate(args[0], scope))
    if op == "same":
        return int(scope.values.get(args[0]) == bytes(args[1:]))
    if op == "context":
        value = scope.context
        for name in args:
            value = value.get(name) if isinstance(value, dict) else None
        if args[-1] in ("parent", "underlayer"):
            return int(value is not None)
        if type(value) is not int:
            raise Retry()
        return value
    if op == "path":
        value = scope.values
        for name in args:
            value = value.get(name) if isinstance(value, dict) else None
        if type(value) is not int:
            raise Retry()
        return value
    if op == "has":
        return int(args[0] in scope.values)
    if op == "at":
        place = evaluate(args[0], scope)
        if not 0 <= place < len(scope.data):
            raise Retry()
        return scope.data[place]
    if op == "earlier":
        place = evaluate(args[0], scope)
        if not 0 <= place < len(scope.record or b""):
            raise Retry()
        return scope.record[place]
    if op == "name":
        place = 0
        while place < len(scope.data):
            size = scope.data[place]
            place += 2 if size & 0xc0 else size + 1
            if not size or size & 0xc0:
                return place
        raise Retry()
    if op == "is":
        value = scope.context
        for name in args[:-1]:
            value = value.get(name) if isinstance(value, dict) else None
        kind = value.get("$type") if isinstance(value, dict) else None
        return int(kind is not None and (kind == args[-1] or kind.endswith("." + args[-1])))
    if op == "in":
        return int(evaluate(args[0], scope) in args[1:])
    if op == "not":
        return int(not evaluate(args[0], scope))
    if op in ("and", "or"):
        value = evaluate(args[0], scope)
        return evaluate(args[1], scope) if bool(value) == (op == "and") else value
    if op == "if":
        return evaluate(args[1] if evaluate(args[0], scope) else args[2], scope)
    if op == "fail":
        raise Retry()
    if op == "position":
        return scope.position
    if op == "total":
        return scope.total
    if op == "available":
        return scope.total - scope.position
    try:
        return OPERATORS[op](evaluate(args[0], scope), evaluate(args[1], scope))
    except (ZeroDivisionError, ValueError):
        raise Retry()


def references(code):
    if isinstance(code, str):
        return {code}
    if isinstance(code, list) and code[0] == "find":
        return references(code[1])
    if not isinstance(code, list) or code[0] in (
            "same", "option", "context", "is", "peek", "size", "wire", "has", "path"):
        return set()
    if code[0] == "default":
        return {code[1]}
    return set().union(*map(references, code[1:]))


def constants(code):
    """Integers compared with a field are the values most likely to select another branch."""
    if type(code) is int:
        return {code}
    if not isinstance(code, list) or code[0] in ("option", "context", "is", "peek", "find", "same"):
        return set()
    return set().union(*map(constants, code[1:]))


def select(tree, scope):
    while True:
        if "type" in tree:
            return tree["type"]
        if "stop" in tree:
            return None
        if "fail" in tree:
            raise Retry()
        if "if" in tree:
            tree = tree["then" if evaluate(tree["if"], scope) else "else"]
        else:
            tree = tree["cases"].get(str(evaluate(tree["switch"], scope)), tree["default"])


def tests(tree):
    """Comparisons which select a record type, including one for every table entry."""
    if not isinstance(tree, dict):
        return []
    if "if" in tree:
        return [tree["if"]] + tests(tree["then"]) + tests(tree["else"])
    if "switch" in tree:
        rows = [["in", tree["switch"], *map(int, tree["cases"])]] + tests(tree["default"])
        return rows + [t for case in tree["cases"].values() for t in tests(case)]
    return []


def local(code):
    """Whether an expression can be answered before the child's bytes exist."""
    text = json.dumps(code)
    return not any(f'["{name}"' in text for name in ("peek", "at", "name", "available"))


def prune(tree, scope):
    """Follow the branches already decided by the containing record."""
    if "if" in tree:
        if local(tree["if"]):
            return prune(tree["then" if evaluate(tree["if"], scope) else "else"], scope)
        return dict(tree, then=prune(tree["then"], scope), **{"else": prune(tree["else"], scope)})
    if "switch" in tree:
        if local(tree["switch"]):
            return prune(tree["cases"].get(str(evaluate(tree["switch"], scope)), tree["default"]), scope)
        return dict(tree, cases={k: prune(v, scope) for k, v in tree["cases"].items()},
                    default=prune(tree["default"], scope))
    return tree


def dependent(tree):
    """Whether a table uses the containing record's values."""
    return any(local(test) and references(test) for test in tests(tree)) or any(
        local(node) for node in switches(tree))


def switches(tree):
    if "if" in tree:
        return switches(tree["then"]) + switches(tree["else"])
    if "switch" in tree:
        return [tree["switch"]] + switches(tree["default"]) + [s for c in tree["cases"].values() for s in switches(c)]
    return []


def element_bytes(code, size):
    """Leading bytes which make an element length expression equal its encoded size."""
    indexes = sorted(set(peeks(code)))
    scope = Scope({}, size)
    for combination in ([i] for i in reversed(indexes)):
        for value in range(256):
            scope.data = bytes(value if i in combination else 0 for i in range(max(indexes) + 1))
            try:
                if evaluate(code, scope) == size:
                    return {i: scope.data[i] for i in indexes}
            except Retry:
                pass
    return {}


def mentions(code, name):
    return isinstance(code, list) and (code[0] == name or any(mentions(item, name) for item in code[1:]))


def peeks(code):
    if not isinstance(code, list):
        return []
    return [code[1]] if code[0] == "peek" else [i for item in code[1:] for i in peeks(item)]


def required_bytes(code, value):
    """Leading bytes that make a simple comparison or table key match."""
    if code[0] == "peek":
        return {code[1]: value} if 0 <= value < 256 else {}
    if code[0] in ("and", "or"):
        return {**condition_bytes(code[1]), **condition_bytes(code[2])}
    indexes = []

    def walk(node):
        if isinstance(node, list):
            if node[0] == "peek":
                indexes.append(node[1])
            else:
                for item in node[1:]:
                    walk(item)
    walk(code)
    for order in (sorted(indexes), sorted(indexes, reverse=True)):
        if order and 0 <= value < 1 << 8 * len(order):
            raw = value.to_bytes(len(order), "big")
            result = dict(zip(order, raw))
            scope = Scope({}, 1 << 16)
            scope.data = bytes(result.get(i, 0) for i in range(max(order) + 1))
            if evaluate(code, scope) == value:
                return result
    return {}


def condition_bytes(code):
    if isinstance(code, list) and code[0] == "==" and isinstance(code[1], list) and type(code[2]) is int:
        return required_bytes(code[1], code[2])
    if isinstance(code, list) and code[0] == "in" and isinstance(code[1], list):
        return required_bytes(code[1], code[2])
    if isinstance(code, list) and code[0] == "and":
        return {**condition_bytes(code[1]), **condition_bytes(code[2])}
    return {}


def leaves(tree, known=None):
    known = known or {}
    if "type" in tree:
        return [(tree["type"], known)]
    if "if" in tree:
        return leaves(tree["then"], {**known, **condition_bytes(tree["if"])}) + leaves(tree["else"], known)
    if "switch" in tree:
        result = leaves(tree["default"], known)
        for key, value in tree["cases"].items():
            result += leaves(value, {**known, **required_bytes(tree["switch"], int(key))})
        return result
    return []


class Values(dict):
    """Decoded values with the field declaration selected for each name."""
    def __init__(self, *args, **keywords):
        super().__init__(*args, **keywords)
        self.chosen = dict(getattr(args[0], "chosen", {})) if args else {}


class Builder:
    def __init__(self, types):
        self.types = types
        self.budget = 0
        # Branches of each dispatch table, which are costly to rebuild for every child.
        self.branches = {}
        # Values supplied by the caller for a missing parent or underlayer.
        self.root = {}
        self.options = {}
        # Deferred values waiting for the end of their outermost structure.
        self.pending = []

    def sample(self, fields, seed, context):
        """Build a whole stream, including deferred values left at its end."""
        self.pending = []
        for trial in range(4):
            try:
                raw, values, _ = self.build(fields, f"{seed}/{trial}", context)
                tail = self.flush(len(raw))
                if tail and any(f.get("remaining") for f in fields):
                    raise Retry()
                return raw + tail, values
            except Retry:
                self.pending = []
        raise Retry()

    def flush(self, origin):
        """Append targets in the order their pointers were read, as Scapy's queue does."""
        out = bytearray()
        while self.pending:
            queue, self.pending = self.pending, []
            for fields, scope, seed, depth in queue:
                if depth > 9:
                    raise Retry()
                for index, f in enumerate(fields):
                    self.budget -= 1
                    if self.budget < 0:
                        raise Retry()
                    if f["name"] in scope.values and f.get("alternative"):
                        continue
                    scope.position = origin + len(out) - scope.origin
                    if "when" in f and not evaluate(f["when"], scope):
                        continue
                    rng = random.Random(f"{seed}/{index}/{f['name']}")
                    if not (f.get("binary") or "members" in f or "type" in f):
                        value = self.integer(f, rng, None, True, {}, 0, 0)
                        raw = (value & ((1 << f["bits"]) - 1)).to_bytes(
                            f["bits"] // 8, "little" if f.get("littleEndian") else "big")
                    else:
                        value, raw, whole = self.body(f, rng, scope, {}, depth, {})
                        if whole or "lengthExpr" in f and evaluate(f["lengthExpr"], scope) != len(raw):
                            raise Retry()
                        if "countExpr" in f and evaluate(f["countExpr"], scope) != len(value):
                            raise Retry()
                    out += raw
                    scope.values[f["name"]] = value
                    scope.values.chosen[f["name"]] = f
                    scope.wire[f["name"]] = len(raw)
                    if f.get("flush"):
                        out += self.flush(origin + len(out))
        return bytes(out)

    def build(self, fields, seed, context=None, depth=0, known=None, exact=False, origin=0, base=None):
        """Return wire bytes and values, restarting after a length source has been fixed."""
        if depth > 9:
            raise Retry()
        outstanding = list(self.pending)
        for trial in range(24):
            pins = {}
            for _ in range(24):
                self.budget -= 1
                if self.budget < 0:
                    raise Retry()
                try:
                    self.pending = list(outstanding)
                    return self.attempt(fields, f"{seed}.{trial}", context or {}, depth, known or {}, pins, exact,
                                        origin, base)
                except Pin as pin:
                    if pins.get(pin.name) == pin.value:
                        break
                    pins[pin.name] = pin.value
                except Retry:
                    break
        raise Retry()

    def attempt(self, fields, seed, context, depth, known, pins, exact, origin, base):
        head = random.Random(seed)
        if fields and fields[0].get("_whole") in WHOLE:
            values, raw = WHOLE[fields[0]["_whole"]](self, fields, head, context, depth)
            return raw, values, 1
        scope = Scope(context, pins.get("$total", head.choice((0, 8, 24, 61, 200))), origin, self.options)
        scope.base = origin if base is None else base
        # Bytes which must follow a value that ends at a known pattern.
        follow, searched = b"", []
        # Lists which end where the next bytes match no element.
        halted, limited = [], False
        deferred, small = {}, set()
        for f in fields:
            if "deferred" in f:
                deferred.setdefault(f["deferred"], []).append(f)
                small |= references(f.get("lengthExpr")) | references(f.get("countExpr"))
        measured = any(self.measured(f) for f in fields)
        interesting = collections.defaultdict(set)
        sources = set()
        for f in fields:
            for test in tests(f.get("choose")):
                for name in references(test):
                    interesting[name] |= constants(test)
            for key in ("when", "lengthExpr", "countExpr"):
                if key in f:
                    names = references(f[key])
                    sources |= names
                    if key == "when":
                        for name in names:
                            interesting[name] |= constants(f[key])
        out, bits, count, swaps = bytearray(), 0, 0, []
        # Bytes already chosen because a condition looks ahead.
        ahead = {}
        closing = b""
        if any("find" in json.dumps(f.get("when")) for f in fields) and fields[-3]["name"] == "NtVersion":
            # Earlier fields depend on the version held before the closing tokens.
            closing = head.choice((1, 11, 19, 27)).to_bytes(4, "little") + b"\xff" * 4
        for index, f in enumerate(fields):
            name = f["name"]
            if "deferred" in f:
                if f["deferred"] in deferred:
                    self.pending.append((deferred.pop(f["deferred"]), scope, f"{seed}/{name}", depth + 1))
                continue
            if name in scope.wire and f.get("alternative"):
                continue
            scope.position, scope.record = len(out), bytes(out) + closing
            if closing and name == "NtVersion":
                known = {**known, **{len(out) + i: byte for i, byte in enumerate(closing)}}
            scope.stopped = index + 1 < len(fields)
            rng = random.Random(f"{seed}/{index}/{name}")
            if "at" in f and rng.random() < 0.9 and evaluate(f["at"], scope) != len(out):
                self.fix(f["at"], len(out), fields, scope)
            if "when" in f:
                if peeks(f["when"]) and not ahead:
                    ahead = {len(out) + i: rng.randrange(256) for i in peeks(f["when"])}
                scope.data = bytes(ahead.get(len(out) + i, 0) for i in range(max(peeks(f["when"]), default=-1) + 1))
                if not evaluate(f["when"], scope):
                    continue
            if name in scope.values:
                raise Retry()
            start = len(out)
            consumed = False
            if not (f.get("binary") or "members" in f or "type" in f or "choose" in f):
                width = f["bits"]
                if f.get("swap"):
                    swaps.append((len(out), f["swap"]))
                value = pins.get(name)
                if value is None:
                    value = self.integer(f, rng, interesting.get(name), name in sources, {**ahead, **known}, len(out),
                                         count)
                    if name in small and value > 4:
                        # Deferred content follows its size, so it must fit without another attempt.
                        value %= 5
                    pins[name] = value
                if f.get("varint"):
                    value &= (1 << (32 if f["varint"] == "big" else 60)) - 1
                    value = min(value, f.get("maximum", value))
                    raw = variable(f["varint"], width, value)
                    if f["varint"] == "prefix":
                        if count != 8 - width:
                            raise Retry()
                        out[-1] |= raw[0]
                        out += raw[1:]
                        count = 0
                    else:
                        out += raw
                else:
                    if value >= 1 << width or value < 0 and not f.get("signed"):
                        raise Retry()
                    raw = value & ((1 << width) - 1)
                    if f.get("littleEndian"):
                        raw = int.from_bytes(raw.to_bytes(width // 8, "little"), "big")
                    for i in range(width):
                        if count == 0:
                            out.append(0)
                        bit = raw >> (i if f.get("lsbFirst") else width - 1 - i) & 1
                        out[-1] |= bit << (count if f.get("lsbFirst") else 7 - count)
                        count = (count + 1) % 8
                while swaps and not count and len(out) >= sum(swaps[0]):
                    first, size = swaps.pop(0)
                    out[first:first + size] = out[first:first + size][::-1]
            else:
                if count:
                    raise Retry()
                if "at" in f:
                    scope.position = evaluate(f["at"], scope)
                    if scope.position != len(out):
                        raise Retry()
                if "_stop" in f:
                    stop, size = f["_stop"]
                    raw = bytes(rng.randrange(97, 123) for _ in range(rng.randrange(0, 9))) + stop
                    follow = stop[size:]
                    raw = value = raw[:len(raw) - len(follow)]
                    out += raw
                    searched.append((f, start))
                    scope.values[name], scope.wire[name] = value, len(raw)
                    scope.values.chosen[name] = f
                    continue
                value, raw, whole = self.body(f, rng, scope, context, depth,
                                              dict(enumerate(follow)) if follow else known if not out else {})
                follow = b""
                if name == "$payload" and not raw and "choose" in f:
                    value = None
                if mentions(f.get("lengthExpr"), "available"):
                    scope.total += 600
                    if evaluate(f["lengthExpr"], scope) != len(raw):
                        limited = True
                        # The packet ends inside this field.
                        whole = whole or start + len(raw) == scope.total - 600
                    scope.total -= 600
                if "lengthExpr" in f and evaluate(f["lengthExpr"], scope) != len(raw):
                    self.fix(f["lengthExpr"], len(raw), fields, scope)
                if "countExpr" in f and evaluate(f["countExpr"], scope) != len(value):
                    self.fix(f["countExpr"], len(value), fields, scope)
                out += raw
                if value is None:
                    scope.wire[name] = 0
                    continue
                consumed = whole and ("lengthExpr" not in f or limited)
            if scope.consumed and len(out) > start:
                # Scapy cannot read a field after its predecessor has taken every byte.
                raise Retry()
            scope.consumed = scope.consumed or consumed
            scope.values[name] = value
            scope.values.chosen[name] = f
            scope.wire[name] = len(out) - start
            if f.get("remaining") and index + 1 < len(fields) and "choose" in f and '"stop"' in json.dumps(f["choose"]):
                halted.append((f, len(out)))
            else:
                scope.consumed = scope.consumed or bool(f.get("remaining")) and "_chained" not in f
            if f.get("flush"):
                out += self.flush(origin + len(out))
            if f.get("mayEnd") and rng.random() < 0.3 and not count:
                if measured and scope.total != len(out):
                    raise Pin("$total", len(out))
                return bytes(out), scope.values, 1
        if count or swaps or follow:
            raise Retry()
        scope.record = bytes(out)
        if closing and out.find(closing[4:]) != len(out) - 4:
            raise Retry()
        for f, start in halted:
            if "_chained" not in f:
                after = Scope(scope.context, len(out) - start, options=self.options)
                after.values, after.data = scope.values, bytes(out[start:])
                if select(f["choose"], after) is not None:
                    raise Retry()
        for f, start in searched:
            scope.position = start
            if evaluate(f["lengthExpr"], scope) != len(scope.values[f["name"]]):
                raise Retry()
        if any(i >= len(out) or out[i] != v for i, v in known.items()):
            raise Retry()
        greedy = any(f.get("remaining") for f in fields if not any(f is h for h, _ in halted))
        whole = exact or greedy or depth or scope.consumed
        if measured and (scope.total < len(out) or whole and scope.total != len(out)):
            raise Pin("$total", len(out))
        tail = scope.total - len(out) if measured else 0
        extent = 2 if scope.consumed or limited else int(greedy or measured)
        return bytes(out) + bytes(rng_byte(head) for _ in range(tail)), scope.values, extent

    @staticmethod
    def measured(f):
        text = json.dumps([f.get(k) for k in ("when", "lengthExpr", "countExpr")])
        return '["total"]' in text or '["available"]' in text

    @staticmethod
    def integer(f, rng, interesting, source, known, offset, count):
        width = f["bits"]
        if "require" in f:
            return f["require"]
        if not count and width % 8 == 0 and width and all(offset + i in known for i in range(width // 8)):
            raw = bytes(known[offset + i] for i in range(width // 8))
            return int.from_bytes(raw, "little" if f.get("littleEndian") else "big")
        if width < 8 and offset - bool(count) in known:
            byte = known[offset - bool(count)]
            return byte >> (8 - count - width) & ((1 << width) - 1) if count + width <= 8 else 0
        limit = min((1 << width) - 1, f.get("maximum", 1 << 64))
        if width % 8 == 0 and not count and any(offset + i in known for i in range(width // 8)):
            raw = bytes(known.get(offset + i, rng.randrange(4)) for i in range(width // 8))
            return int.from_bytes(raw, "little" if f.get("littleEndian") else "big")
        if interesting and rng.random() < 0.8:
            pool = [v for v in interesting if 0 <= v <= limit]
            if pool:
                value = rng.choice(pool)
                if rng.random() < 0.2:
                    value |= rng.choice(pool)
                return value & limit
        if source:
            return min(rng.randrange(0, 24), limit)
        value = rng.choice((0, 1, limit, rng.getrandbits(width), rng.getrandbits(width)))
        if f.get("signed") and value > limit >> 1:
            value -= limit + 1
        return value

    def body(self, f, rng, scope, context, depth, known):
        if f.get("binary"):
            if "_sample" in f or "_asn1" in f:
                raw = example(f.get("_asn1", f.get("_sample")), rng)
                if raw[:1]:
                    scope.data = raw
                return raw, raw, False
            if f.get("labels"):
                raw = b"".join(bytes([n]) + bytes(rng.randrange(97, 123) for _ in range(n))
                               for n in (rng.randrange(1, 9) for _ in range(rng.randrange(0, 4)))) + b"\0"
                return raw, raw, False
            if "lengthExpr" in f:
                size = evaluate(f["lengthExpr"], scope)
                if not 0 <= size <= 600:
                    size = rng.randrange(0, 9)
            elif f.get("nullTerminated"):
                unit = f.get("unit", 1)
                raw = bytes(rng.randrange(1, 256) for _ in range(unit * rng.randrange(0, 6)))
                return raw, raw + bytes(unit), False
            elif f.get("remaining"):
                size = 0 if scope.consumed else rng.randrange(0, 12)
            else:
                size = f["bits"] // 8
            raw = bytearray(rng_byte(rng) for _ in range(size))
            for i in range(size):
                raw[i] = known.get(i, raw[i])
            if scope.values.get(f.get("_huffman")) == 1:
                # Compressed text ends with padding bits, so random bytes are rejected.
                raw = rng.choice(HUFFMAN)
            if "_samples" in f and not known and rng.random() < 0.9:
                raw = rng.choice(f["_samples"])
            raw = bytes(raw)
            return (swap_uuid(raw, f["uuidOrder"]) if "uuidOrder" in f else raw), raw, False
        if f["name"] == "$payload" and (scope.consumed or depth > 3 or rng.random() < 0.4):
            return None, b"", "lengthExpr" not in f
        if not f.get("list"):
            if "lengthExpr" in f and not f.get("_filled") and rng.random() < 0.1:
                return None, b"", False
            if peeks(f.get("lengthExpr")) and not known:
                # The child's own bytes say how long it is.
                return self.element(f, rng, scope, context, depth, 0)
            value, raw, greedy = self.child(f, rng, scope, context, depth, known, "lengthExpr" in f)
            if "lengthExpr" in f and not raw:
                if f.get("_filled"):
                    raise Retry()
                return None, b"", False
            return value, raw, greedy == 2
        if "countExpr" in f:
            fixed = evaluate(f["countExpr"], scope) if not references(f["countExpr"]) else None
            size = fixed if fixed is not None else rng.choice((0, 1, 2, 3))
            if "deferred" in f:
                size = evaluate(f["countExpr"], scope)
                if not 0 <= size <= 12:
                    raise Retry()
            stored = evaluate(f["countExpr"], scope)
            if 0 <= stored <= 3 and rng.random() < 0.8:
                size = stored
        else:
            size = 0 if scope.consumed else rng.choice((0, 1, 2, 3))
        values, wire, whole = [], b"", False
        for i in range(size):
            if values:
                scope.values["$last"] = values[-1]
            value, raw, greedy = self.element(f, rng, scope, context, depth, len(wire))
            # A greedy child would consume its following siblings.
            if greedy and i + 1 < size and "elementExpr" not in f:
                continue
            if not raw:
                continue
            values.append(value)
            wire += raw
            whole = greedy == 2 or bool(greedy) and scope.stopped
            if greedy and "elementExpr" in f:
                break
        if f.get("_chained"):
            # The list must end where its last element says so, or with the packet.
            if values:
                scope.values["$last"] = values[-1]
            after = Scope(scope.context, 1000, options=self.options)
            after.values = scope.values
            ends = select(f["choose"], after) is None
            scope.values.pop("$last", None)
            if not ends and (scope.stopped or rng.random() < 0.5):
                raise Retry()
            return values, wire, not ends
        scope.values.pop("$last", None)
        if f.get("_filled") and not wire:
            raise Retry()
        return values, wire, whole

    def element(self, f, rng, scope, context, depth, before):
        """Build one list element whose stored size matches its own bounds."""
        measure = f.get("elementExpr", f.get("lengthExpr"))
        if "elementExpr" not in f and not peeks(measure):
            return self.child(f, rng, scope, context, depth, {}, False, before)
        seed, known = rng.getrandbits(48), {}
        for _ in range(4):
            value, raw, greedy = self.child(f, random.Random(seed), scope, context, depth, known, True, before)
            inner = Scope(scope.context, len(raw), options=self.options)
            inner.values, inner.data = scope.values, raw
            if raw and isinstance(measure, str) and not before and evaluate(measure, inner) != len(raw):
                raise Pin(measure, len(raw))
            if raw and evaluate(measure, inner) == len(raw):
                # An element cut short by the end of the list can only be the last one.
                longer = Scope(scope.context, len(raw) + 600, options=self.options)
                longer.values, longer.data = scope.values, raw + bytes(600)
                return value, raw, int(evaluate(measure, longer) != len(raw))
            required = element_bytes(measure, len(raw))
            # Bytes which select the element's layout keep their values.
            known = {i: v for i, v in required.items() if v or i == max(required, default=0)}
            if '"&"' in json.dumps(measure) and raw:
                known = {i: v for i, v in known.items() if i}
        raise Retry()

    def child(self, f, rng, scope, context, depth, known, exact, before=0):
        seed = rng.getrandbits(48)
        if "_samples" in f and rng.random() < 0.9:
            value, raw = rng.choice(f["_samples"])
            values = Values(value)
            values.chosen = {item["name"]: item for item in self.types[f["type"]]}
            return values, raw, False
        origin = scope.origin + scope.position + before
        if "members" in f:
            parent = dict(scope.values)
            parent.update({k: v for k, v in context.items() if k in ("parent", "underlayer")})
            raw, values, greedy = self.build(f["members"], seed, {"parent": parent}, depth + 1, known, exact, origin,
                                             scope.base)
            return values, raw, greedy
        parent = dict(scope.values)
        parent.update({k: v for k, v in context.items() if k in ("parent", "underlayer")})
        if "$self" in context:
            parent["$type"] = context["$self"]
        link = "underlayer" if f["name"] == "$payload" else "parent"
        name = f.get("type")
        if name is None:
            options = self.branches.get(id(f["choose"]))
            if options is None:
                options = self.branches[id(f["choose"])] = dependent(f["choose"]) or leaves(f["choose"])
            if options is True:
                options = leaves(prune(f["choose"], scope))
            if not options:
                raise Retry()
            name, required = rng.choice(options)
            known = {**required, **known}
        raw, values, greedy = self.build(self.types[name], seed, {link: parent, "$self": name}, depth + 1, known,
                                         exact, origin)
        if "choose" in f:
            inner = Scope(scope.context, len(raw), options=self.options)
            inner.values, inner.data, inner.record = scope.values, raw, scope.record
            if select(f["choose"], inner) != name:
                raise Retry()
            # Deferred values are added to this object later.
            values["$type"] = name
        return values, raw, greedy

    def fix(self, code, target, fields, scope):
        names = references(code)
        scalars = [f["name"] for f in fields if f["name"] in names and f["name"] in scope.values
                   and type(scope.values[f["name"]]) is int]
        for name in reversed(scalars):
            before = scope.values[name]
            width = next(f["bits"] for f in fields if f["name"] == name)
            for value in range(min(1 << width, 2048)):
                scope.values[name] = value
                try:
                    if evaluate(code, scope) == target:
                        raise Pin(name, value)
                except Retry:
                    pass
            scope.values[name] = before
        if scope.context is self.root:
            for node, name in supplied(code, self.root):
                before = node[name]
                for value in range(2048):
                    node[name] = value
                    try:
                        if evaluate(code, scope) == target:
                            raise Pin(f"$context.{name}", value)
                    except Retry:
                        pass
                node[name] = before
        if '["total"]' in json.dumps(code) or '["available"]' in json.dumps(code):
            raise Pin("$total", max(0, scope.total + target - evaluate(code, scope)))
        raise Retry()


def supplied(code, root):
    """Find caller values used by an expression."""
    if not isinstance(code, list):
        return []
    if code[0] == "context" and code[-1] not in ("parent", "underlayer"):
        node = root
        for name in code[1:-1]:
            node = node.get(name, {})
        return [(node, code[-1])] if code[-1] in node else []
    return [item for part in code[1:] for item in supplied(part, root)]


def rng_byte(rng):
    return rng.choice((0, 1, 2, 65, 255, rng.randrange(256)))


def swap_uuid(raw, order):
    if order == "mixed":
        return uuid.UUID(bytes_le=raw).bytes
    return raw[::-1] if order == "reversed" else raw


def variable(form, bits, value):
    if form == "quic":
        size = next(n for n in range(4) if value < 1 << (8 * (1 << n) - 2))
        return (value | size << (8 * (1 << size) - 2)).to_bytes(1 << size, "big")
    out = bytearray()
    if form == "big":
        out.append(value & 127)
        while value > 127:
            value >>= 7
            out.insert(0, value & 127 | 128)
        return bytes(out)
    if form == "prefix":
        if value < (1 << bits) - 1:
            return bytes([value])
        out.append((1 << bits) - 1)
        value -= (1 << bits) - 1
    while True:
        part, value = value & 127, value >> 7
        out.append(part << 1 | bool(value) if form == "lsb" else part | bool(value) << 7)
        if not value:
            return bytes(out)


EXAMPLES = {}
# Compressed strings from RFC 7541, appendix C.
HUFFMAN = [b""] + [bytes.fromhex(text) for text in (
    "f1e3c2e5f23a6ba0ab90f4ff", "a8eb10649cbf", "25a849e95ba97d7f", "25a849e95bb8e8b4bf", "6402", "aec3771a4b")]


def example(kind, rng):
    """Bytes which Scapy's ASN.1 readers accept."""
    if kind not in EXAMPLES:
        try:
            if kind == "certificate":
                EXAMPLES[kind] = certificate()
            else:
                module, name = kind.rsplit(".", 1)
                cls = getattr(importlib.import_module("scapy." + module), name)
                if name == "X509_Extensions":
                    from scapy.layers.x509 import X509_Extension
                    EXAMPLES[kind] = bytes(cls(extensions=[X509_Extension()]))
                else:
                    EXAMPLES[kind] = bytes(cls())
        except Exception:
            EXAMPLES[kind] = None
    if not EXAMPLES[kind]:
        raise Retry()
    return EXAMPLES[kind]


def certificate():
    """A small self-signed certificate."""
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "example.test")])
    start = datetime.datetime(2025, 1, 1)
    made = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(
        1).not_valid_before(start).not_valid_after(start + datetime.timedelta(days=3650)).sign(key, hashes.SHA256())
    return made.public_bytes(serialization.Encoding.DER)


def as_json(value):
    if isinstance(value, bytes):
        return base64.b64encode(value).decode()
    if isinstance(value, dict):
        return {k: as_json(v) for k, v in value.items()}
    if isinstance(value, list):
        return [as_json(v) for v in value]
    return value


def difference(expected, actual):
    keys = [k for k in {**expected, **actual} if expected.get(k) != actual.get(k)]
    return ", ".join(f"{k} {expected.get(k)!r:.80} vs {actual.get(k)!r:.80}" for k in keys[:2])


def direct(fields):
    """Fields whose stored length or count can be recovered from the content alone."""
    uses = collections.Counter()
    simple = set()
    for f in fields:
        for key in ("when", "lengthExpr", "countExpr"):
            if key in f:
                uses.update(references(f[key]))
        code = f.get("lengthExpr", f.get("countExpr"))
        if isinstance(code, str) and "when" not in f and not f.get("alternative") and not (
                f.get("list") is None and not f.get("binary")):
            simple.add(code)
    plain = {f["name"] for f in fields if "when" not in f and not f.get("alternative")}
    ends = any(f.get("mayEnd") for f in fields)
    return set() if ends else {n for n in simple if uses[n] == 1 and n in plain}


class Comparison:
    """Read a sample with Scapy and compare it with the values decoded by Swift."""
    def __init__(self, types):
        from scapy.packet import Packet
        self.types, self.packet = types, Packet
        self.values = self.boundaries = 0
        # Record types read as children of the current sample.
        self.children = set()

    @staticmethod
    def sizes(packet, fields, actual):
        """Supply the sizes which Scapy expects from the request or from fields it has not read yet."""
        held = {}
        for f in fields:
            count = len(actual[f["name"]]) if f["name"] in actual and ("_request" in f or "_late" in f) else None
            if count is not None and "_late" in f:
                packet.default_fields = dict(packet.default_fields, **{f["_late"]: count})
            elif count is not None:
                held[f["_request"]] = count
        if held:
            packet.request_packet = Request(held)

    def dissect(self, cls, raw, context, options, fields=(), actual=None):
        packet = cls.__new__(cls, cls.__name__, cls.__bases__, dict(cls.__dict__))
        packet.__init__()
        # Packet and list defaults are copied into fields before dissection starts.
        packet.fields = {}
        packet.underlayer = None
        for name, values in context.items():
            setattr(packet, name, Underlayer(values))
        packet.original = raw
        reader = self.packet
        self.sizes(packet, fields, actual or {})
        if hasattr(packet, "ndrendian"):
            from scapy.layers.dcerpc import _NDRPacket
            packet.ndr64 = bool(options.get("NDR.ndr64"))
            packet.ndrendian = "big" if options.get("NDR.big_endian") else "little"
            packet.deferred_pointers = []
            reader = _NDRPacket
        if type(packet).__name__ in ("RIPAuth", "NETLOGON_SAM_LOGON_RESPONSE_EX") or hasattr(type(packet), "s_len"):
            raw = packet.pre_dissect(raw)
        if options.get("TLS.version") and hasattr(packet, "tls_session"):
            packet.tls_session.tls_version = options["TLS.version"]
        scheme = options.get("GMLAN.GMLAN_ECU_AddressingScheme")
        if scheme is not None:
            from scapy.config import conf
            conf.contribs["GMLAN"]["GMLAN_ECU_AddressingScheme"] = scheme or None
        for name in ("offset", "length"):
            if "homeplugav." + name in options:
                setattr(packet, "_ModulePIB__" + name, options["homeplugav." + name])
        if "XCP.MAX_CTO" in options:
            from scapy.config import conf
            conf.contribs["XCP"].update({name[4:]: value for name, value in options.items()})
        own = any(f.get("_whole") in ("message", "own") for f in fields[:4]) and type(packet).__name__ != "TLS"
        if getattr(packet, "tls_session", None):
            # Messages do not change how later ones are read.
            packet.tls_session.frozen = True
        rest = packet.do_dissect(raw) if own else reader.do_dissect(packet, raw)
        if type(packet).__name__ == "ZigbeeSecurityHeader":
            # This method separates the integrity code from the data.
            packet.post_dissect(rest)
        return packet, rest

    def record(self, packet, actual, fields, path):
        """Compare presence and convertible values recursively."""
        if fields and fields[0]["name"] == "$undecoded":
            self.boundaries += 1
            return
        if fields and fields[0].get("_whole") == "message":
            self.message(packet, actual, path)
            return
        if fields and "_asn1" in fields[0]:
            if bytes(packet.self_build()) != actual["der"]:
                raise ValueError(f"{path} has different ASN.1 bytes in Scapy")
            self.values += 1
        else:
            held = dict(packet.fields)
            for name in {n.split(".")[0] for n in actual.chosen if "." in n and "at" in actual.chosen[n]}:
                held.update({f"{name}.{label}": value for label, value in held.pop(name, [])})
            for f in fields:
                name = f["name"]
                if f.get("_rest") and name in actual:
                    # Scapy adds the padding to the list as its last item.
                    rows = held[name[:-5]]
                    held[name[:-5]], held[name] = rows[:-1], rows[-1].fields.get("load", b"")
                if f.get("_wide") and f["_wide"] in held:
                    number = held.pop(f["_wide"])
                    held[name], held[f["_wide"] + ".low"] = number >> 64, number & (1 << 64) - 1
            self.names(packet, held, actual, fields, path)
        spec = actual.chosen.get("$payload")
        if spec and "choose" in spec:
            self.value(packet.payload, actual["$payload"], spec, f"{path}.payload")

    def message(self, packet, actual, path):
        """Match header lines with the attributes Scapy gives them."""
        expected = {k: v for k, v in actual.items() if not k.startswith("$")}
        label = lambda name: name.strip().decode().replace("-", "_").lower()
        attributes = {label(f.name.encode()): f.name for f in packet.fields_desc}
        unknown = {}
        for row in actual["$headers"]:
            if "name" in row:
                known = attributes.get(label(row["name"]))
                (expected if known else unknown)[known or row["name"]] = row["value"].strip()
        if unknown:
            expected["Unknown_Headers"] = unknown
        if packet.fields != expected:
            raise ValueError(f"{path} is {packet.fields} in Scapy and {expected} in Swift")
        self.values += len(expected)

    @staticmethod
    def flatten(name, value, result):
        """List the values held by Scapy's nested NDR objects."""
        kind = type(value).__name__ if type(value).__module__ == "scapy.layers.dcerpc" else None
        if kind == "NDRPointer" and type(value.fields.get("value")).__name__ == "NDRPointer":
            result[name + ".pointer.referent_id"] = value.fields["referent_id"]
            Comparison.flatten(name, value.fields["value"], result)
        elif kind == "NDRPointer":
            result[name + ".referent_id"] = value.fields["referent_id"]
            Comparison.flatten(name, value.fields.get("value"), result)
        elif kind == "NDRUnion":
            result[name + ".tag"] = value.fields["tag"]
            Comparison.flatten(name, value.fields.get("value"), result)
        elif kind in ("NDRConformantArray", "NDRConformantString"):
            result[name + ".max_count"] = value.fields["max_count"]
            content = value.fields.get("value")
            if isinstance(content, list) and content and type(content[0]).__name__ == "NDRVaryingArray":
                content = content[0]
            Comparison.flatten(name, content, result)
        elif kind == "NDRVaryingArray":
            result[name + ".offset"] = value.fields["offset"]
            result[name + ".actual_count"] = value.fields["actual_count"]
            Comparison.flatten(name, value.fields.get("value"), result)
        elif kind == "NDRNone":
            result[name + ".referent_id"] = 0
        elif isinstance(getattr(value, "fields", None), dict) and "max_count" in value.fields:
            result[name + ".max_count"] = value.fields["max_count"]
            result[name] = value
        elif isinstance(getattr(value, "fields", None), dict) and "max_counts" in value.fields:
            for index, count in enumerate(value.fields["max_counts"]):
                result[f"{name}.max_count{index}"] = count
            result[name] = value
        else:
            result[name] = value

    def names(self, packet, held, actual, fields, path):
        if hasattr(packet, "ndrendian"):
            flat = {}
            for name, value in held.items():
                self.flatten(name, value, flat)
            for name, value in actual.items():
                # Scapy represents a null pointer as None.
                if name.endswith(".pointer.referent_id") and name[0] != "$" and name not in flat:
                    inner = name[:-20] + ".referent_id"
                    flat[name], flat[inner] = flat.get(inner, 0), 0 if value else None
                if name.endswith(".referent_id") and value == 0 and flat.get(name[:-12], 0) is None:
                    flat[name] = 0
            held = flat
        seen = {k: f for k, f in actual.chosen.items() if not k.startswith("$")}
        present = {k for k, v in held.items() if v is not None}
        missing = {n for n in seen if n not in present}
        # Some readers store None for an empty value. A child without bytes stores no fields.
        missing = {n for n in missing if actual[n] not in (b"", [])}
        if missing:
            raise ValueError(f"{path} absent in Scapy: {sorted(missing)}")
        known = {f["name"] for f in fields if not f.get("_spare") or held.get(f["name"])}
        for name in present - set(seen):
            value = held[name]
            if name in known and value not in (b"", [], None):
                raise ValueError(f"{path}.{name} absent in Swift")
        for name, spec in seen.items():
            if name in present:
                self.value(held[name], actual[name], spec, f"{path}.{name}")

    def value(self, observed, actual, spec, path):
        if spec.get("_address"):
            text = observed[0] if isinstance(observed, tuple) else observed
            padded = actual + bytes(spec["_address"] - len(actual))
            if ipaddress.ip_address(text).packed != padded:
                raise ValueError(f"{path} is {text} in Scapy and {actual.hex()} in Swift")
            self.values += 1
            return
        if spec.get("_number"):
            number = actual["marker"] if actual["marker"] < 0xfb else actual.get("value", 0)
            if observed != actual.get("data", number):
                raise ValueError(f"{path} is {observed!r} in Scapy and {actual!r} in Swift")
            self.values += 1
            return
        if spec.get("_shortened"):
            whole = ipaddress.ip_address(observed or "::").packed
            if whole != bytes(16 - len(actual)) + actual:
                raise ValueError(f"{path} is {observed!r} in Scapy and {actual.hex()} in Swift")
            self.values += 1
            return
        if spec.get("_columns") or spec.get("_options"):
            rows, number = [], 0
            for row in actual:
                if spec.get("_columns"):
                    rows.append(row.get("data"))
                    continue
                extra = [int.from_bytes(row[name], "big") for name in ("delta_ext", "len_ext")]
                number += row["delta"] + (extra[0] + (0 if row["delta"] < 14 else 255) if row["delta_ext"] else 0)
                rows.append((number, row["opt_val"]))
            if observed != rows:
                raise ValueError(f"{path} is {observed!r} in Scapy and {rows!r} in Swift")
            self.values += 1
            return
        if spec.get("_packed"):
            if observed != [number for row in actual for number in row.values()]:
                raise ValueError(f"{path} is {observed!r} in Scapy and {actual!r} in Swift")
            self.values += 1
            return
        if spec.get("_packet"):
            self.record(observed, actual, spec["members"], path)
            return
        if spec.get("_element") and spec.get("list") and len(observed) != len(actual):
            raise ValueError(f"{path} has {len(observed)} items in Scapy and {len(actual)} in Swift")
        if spec.get("_opaque") or spec.get("_element"):
            self.boundaries += 1
            return
        if "type" in spec or "choose" in spec:
            rows = observed if isinstance(observed, list) else [observed]
            expected = actual if isinstance(actual, list) else [actual]
            if len(rows) != len(expected):
                raise ValueError(f"{path} has {len(rows)} records in Scapy and {len(expected)} in Swift")
            for index, (row, item) in enumerate(zip(rows, expected)):
                kind = item.get("$type", spec.get("type"))
                name = f"{type(row).__module__[6:]}.{type(row).__qualname__}"
                if name.startswith("base_classes.OFB"):
                    # Classes made by calling type() report the metaclass module.
                    name = "contrib.openflow3." + type(row).__name__
                if any(f["name"] == "$undecoded" for f in self.types.get(kind, [])):
                    # Scapy keeps the bytes as Raw when that class cannot read them.
                    if name not in (kind, "packet.Raw"):
                        raise ValueError(f"{path}[{index}] is {name} in Scapy and {kind} in Swift")
                    self.boundaries += 1
                    continue
                if name != kind:
                    raise ValueError(f"{path}[{index}] is {name} in Scapy and {kind} in Swift")
                if spec.get("_unset"):
                    chosen = item.chosen
                    item = Values({k: v for k, v in item.items() if k != spec["_unset"]})
                    item.chosen = {k: v for k, v in chosen.items() if k != spec["_unset"]}
                self.record(row, item, self.types[kind], f"{path}[{index}]")
                self.children.add(kind)
            return
        if "members" in spec:
            if len(observed) != len(actual):
                raise ValueError(f"{path} has {len(observed)} values in Scapy and {len(actual)} in Swift")
            for index, (row, item) in enumerate(zip(observed, actual)):
                if spec.get("_element"):
                    continue
                flat = {}
                self.flatten("value", row, flat)
                for name, choice in item.chosen.items():
                    if name.startswith("$"):
                        continue
                    if name.endswith(".referent_id") and item[name] == 0:
                        if flat.get(name, flat.get("value")) not in (None, 0):
                            raise ValueError(f"{path}[{index}] has a pointer target in Scapy")
                        continue
                    if name not in flat:
                        raise ValueError(f"{path}[{index}].{name} absent in Scapy")
                    self.value(flat[name], item[name], choice, f"{path}[{index}]")
            return
        try:
            observed = scalar(observed)
        except (TypeError, ValueError):
            self.boundaries += 1
            return
        if spec.get("scale"):
            self.boundaries += 1
            return
        if spec.get("_utf16"):
            # Scapy converts these strings to little-endian text in both byte orders and replaces invalid characters.
            actual = actual.decode("utf-16le", errors="replace").encode(errors="replace")
        actual = as_json(actual)
        if observed != actual:
            raise ValueError(f"{path} is {observed!r} in Scapy and {actual!r} in Swift")
        self.values += 1


def scalar(value):
    if isinstance(value, bytes):
        return base64.b64encode(value).decode()
    if isinstance(value, uuid.UUID):
        return base64.b64encode(value.bytes).decode()
    if isinstance(value, str):
        if value.count(":") == 5 and all(len(p) == 2 for p in value.split(":")):
            return int(value.replace(":", ""), 16)
        address = ipaddress.ip_address(value)
        return int(address) if address.version == 4 else base64.b64encode(address.packed).decode()
    if isinstance(value, float):
        raise TypeError("Rounded value")
    return int(value)


class Underlayer:
    """Stand in for the packet below a payload whose length is needed."""
    def __init__(self, values):
        self.__dict__.update({k: Underlayer(v) if isinstance(v, dict) else v for k, v in values.items()})
        if "pfc_flags" in values:
            from scapy.layers.dcerpc import DceRpc5
            self.pfc_flags = DceRpc5(pfc_flags=values["pfc_flags"]).pfc_flags
        if "Flags2" in values:
            from scapy.layers.smb import SMB_Header
            self.Flags2 = SMB_Header(Flags2=values["Flags2"]).Flags2
        self.getfieldval = self.__dict__.__getitem__
        self.__dict__.setdefault("underlayer", None)
        self.__dict__.setdefault("parent", None)


def word(rng, low=1):
    return bytes(rng.randrange(97, 123) for _ in range(rng.randrange(low, 10)))


def noted(fields, **values):
    """Values with the field which describes each of them."""
    result = Values(values)
    result.chosen = {f["name"]: f for f in fields if f["name"] in values}
    return result


ENDS = {"$pad_cr": b"\r", "$pad_lf": b"\n"}


def message(builder, fields, rng, context, depth):
    """An HTTP or RTSP start line with headers which Scapy knows and headers which it does not."""
    names = [f["name"] for f in fields[:5:2]]
    values, headers, wire = {}, [], b""
    if rng.random() < 0.8:
        parts = [word(rng) for _ in names]
        values.update(zip(names, parts), **{"$pad_space0": b" ", "$pad_space1": b" "})
        wire = b" ".join(parts)
    else:
        values["$line"] = wire = word(rng)
    wire += b"\r\n"
    known = [b"Host", b"content-length", b"Cache-Control", b"CSeq", b"Session", b"X-" + word(rng), b"Server"]
    inner = next(f["members"] for f in fields if f["name"] == "$headers")
    for name in rng.sample(known, rng.randrange(0, 6)):
        text = b" " * rng.randrange(0, 3) + word(rng, 0)
        headers.append(noted(inner, name=name, value=text, **{"$pad_colon": b":"}, **ENDS))
        wire += name + b":" + text + b"\r\n"
    if rng.random() < 0.2:
        text = word(rng)
        headers.append(noted(inner, value=text, **ENDS))
        wire += text + b"\r\n"
    values.update(ENDS, **{"$headers": headers, "$pad_end_cr": b"\r", "$pad_end_lf": b"\n"})
    return noted(fields, **values), wire + b"\r\n"


def banner(builder, fields, rng, context, depth):
    lines = [word(rng) for _ in range(rng.randrange(0, 3))] + [b"SSH-2.0-" + word(rng)] * (rng.random() < 0.8)
    # Scapy only finds line endings at even offsets, so it misreads other lines.
    lines = [line + b"x" * (len(line) % 2) for line in lines]
    if not lines:
        raise Retry()
    rows = [noted(fields[0]["members"], value=line, **ENDS) for line in lines]
    return noted(fields, lines=rows), b"".join(line + b"\r\n" for line in lines)


def remote(builder, fields, rng, context, depth):
    """A DCE/RPC fragment whose trailers are placed from its end."""
    parts = {f["name"]: f for f in fields}
    head = [{k: v for k, v in f.items() if k != "_whole"} for f in fields if "at" not in f]
    raw, values, _ = builder.build(head, rng.getrandbits(48), context, depth + 1)
    little = values["endian"] == 1
    body, tail = bytes(rng.randrange(1, 100) for _ in range(rng.randrange(0, 20))), b""
    chosen = dict(values.chosen)
    values["$payload"], chosen["$payload"] = body, parts["$payload"]
    if rng.random() < 0.4:
        scope = Scope(context, 0, 0, builder.options)
        scope.values = values
        value, extra, _ = builder.child(parts["vt_trailer"], rng, scope, context, depth, {}, True)
        value["rpc_sec_verification_trailer"] = magic = bytes.fromhex("8ae3137102f43671")
        extra = magic + extra[8:]
        values["vt_trailer"], chosen["vt_trailer"] = value, parts["vt_trailer"]
        tail += extra
    values["auth_len"] = 0
    if rng.random() < 0.6:
        padding = bytes(rng.randrange(0, 9))
        for _ in range(60):
            values["auth_len"] = rng.randrange(1, 60)
            scope = Scope(context, 0, 0, builder.options)
            scope.values = values
            try:
                value, extra, _ = builder.child(parts["auth_verifier"], rng, scope, context, depth, {2: len(padding)},
                                                True)
            except Retry:
                continue
            if len(extra) == values["auth_len"] + 8 and value["auth_pad_length"] == len(padding):
                break
        else:
            raise Retry()
        values["auth_verifier"], values["auth_padding"] = value, padding
        chosen.update(auth_verifier=parts["auth_verifier"], auth_padding=parts["auth_padding"])
        tail += padding + extra
    values["frag_len"] = len(raw) + len(body) + len(tail)
    order = "little" if little else "big"
    raw = raw[:8] + values["frag_len"].to_bytes(2, order) + values["auth_len"].to_bytes(2, order) + raw[12:]
    values.chosen = chosen
    return values, raw + body + tail


# The 1024-bit prime of RFC 2409, section 6.2.
OAKLEY = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
             "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
             "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", 16)


def exchange(builder, fields, rng, context, depth):
    """A TLS server key exchange, signed or without parameters Scapy recognizes."""
    parts = {f["name"]: f for f in fields}
    kind = rng.choice(("ServerDHParams", "ServerECDHNamedCurveParams", None))
    values = Values(msgtype=12)
    if kind:
        key = "layers.tls.keyexchange." + kind
        raw, params, _ = builder.build(builder.types[key], rng.getrandbits(48), context, depth + 1, None, True)
        if kind == "ServerDHParams":
            # Scapy only accepts real group parameters.
            share = rng.randrange(2, 1 << 1000)
            params.update(dh_plen=128, dh_p=OAKLEY.to_bytes(128, "big"), dh_glen=1, dh_g=b"\2", dh_Yslen=128,
                          dh_Ys=share.to_bytes(128, "big"))
            raw = b"".join(len(params[name]).to_bytes(2, "big") + params[name] for name in ("dh_p", "dh_g", "dh_Ys"))
        if kind == "ServerECDHNamedCurveParams":
            raw = b"\3" + raw[1:]
            params["curve_type"] = 3
        elif raw[0] == 3:
            raise Retry()
        sign, signature, _ = builder.build(builder.types["layers.tls.keyexchange._TLSSignature"], rng.getrandbits(48),
                                           context, depth + 1, {0: 4, 1: rng.choice((1, 3))}, True)
        if not raw or sign[:2] not in (b"\4\1", b"\4\3"):
            raise Retry()
        values.update(params=params, sig=signature)
        raw += sign
    else:
        raw = b"\3" + bytes(3) + b"\xff" * 6
        key, params = "packet.Raw", Values({"load": raw, "$payload": b""})
        params.chosen = {"load": builder.types["packet.Raw"][0]}
        values["params"] = params
    params["$type"] = key
    values["msglen"] = len(raw)
    values.chosen = {name: parts[name] for name in values}
    return values, b"\x0c" + len(raw).to_bytes(3, "big") + raw


WHOLE = dict(message=message, banner=banner, remote=remote, exchange=exchange)


class Request:
    """Stand in for the request which started a remote call."""
    def __init__(self, values):
        self.values = values

    def getfield_and_val(self, name):
        if name not in self.values:
            raise AttributeError(name)
        return None, self.values[name]


def requested(fields, seed):
    """Give half of the responses the sizes held by their request."""
    names = collections.Counter(f["_request"] for f in fields if "_request" in f)
    # Arrays sharing one size only agree when the request supplies it.
    return {"request." + name: seed // 4 % 3 + 1 for name, uses in names.items() if seed % 8 > 3 or uses > 1}


def module_of(key):
    return key.rsplit(".", 1)[0]


def repair():
    """Give Scapy field objects where these claims pass the class itself and fail on every item."""
    from scapy.contrib.automotive.bmw import definitions
    for field in definitions.SVK.fields_desc:
        # Before Python 3.10 a static method could not be called inside its own class body.
        if isinstance(getattr(field, "length_from", None), staticmethod):
            field.length_from = field.length_from.__func__
    from scapy.layers.msrpce import mspac
    for cls in (mspac.CLAIM_ENTRY_sub0, mspac.CLAIM_ENTRY_sub1, mspac.CLAIM_ENTRY_sub3):
        array = cls.fields_desc[1].fld
        if isinstance(array.field, type):
            array.field = array.field("", 0)


def contexts(fields, seed=0):
    """Create values for every parent or underlayer path used by a layout."""
    result, compared, kinds = {}, collections.defaultdict(set), set()

    def compare(code):
        if isinstance(code, list):
            if code[0] == "is":
                kinds.add(code[-1])
            if code[0] == "==" and isinstance(code[1], list) and code[1][0] == "context" and type(code[2]) is int:
                compared[tuple(code[1])].add(code[2])
            for item in code[1:]:
                compare(item)
    for f in fields:
        compare(f.get("when"))

    def walk(code):
        if isinstance(code, list):
            if code[0] == "context" and code[-1] not in ("parent", "underlayer"):
                node = result
                for name in code[1:-1]:
                    node = node.setdefault(name, {})
                choices = [21] + sorted(compared[tuple(code)])
                node[code[-1]] = choices[seed % len(choices)]
            for item in code[1:]:
                walk(item)
    for f in fields:
        for key in ("when", "lengthExpr", "countExpr"):
            walk(f.get(key))
    if any(name.startswith("layers.smb.") for name in kinds):
        # SMB strings look for the nearest header with these flags.
        flags = dict(Flags2=0x8000 * (seed >> 1 & 1), **{"$type": "layers.smb.SMB_Header"})
        return [{}, dict(underlayer=flags), dict(underlayer=dict(underlayer=flags))][seed % 3]
    return result


def load(modules):
    logging.disable(logging.CRITICAL)
    failed = {}
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        for name in modules:
            try:
                importlib.import_module("scapy." + name)
            except Exception as error:  # Optional dependencies and platform modules vary.
                failed[name] = f"{type(error).__name__}: {error}"
    return failed


def probe(binary, catalog, probes, folder):
    from ScapyReplay import export
    from scapy.all import IP, UDP
    capture, batch = Path(folder) / "probe.pcap", Path(folder) / "probes.json"
    export(capture, [IP(src="192.0.2.1", dst="192.0.2.2") / UDP()])
    batch.write_text(json.dumps(probes))
    output = subprocess.run([binary, "inspect", capture, f"record-catalog {catalog}", f"probe-records {batch}"],
                            text=True, capture_output=True, check=True).stdout
    return json.loads(output.split("\n", 1)[1])


def verify(binary, layouts, types, source, samples=SAMPLES, jobs=None):
    """Divide the layouts between forked workers after the Scapy modules have been imported once."""
    modules = inventory()
    missing = load(modules["layers"] + modules["contrib"])
    jobs = jobs or max(1, min(6, (os.cpu_count() or 2) - 2))
    names = sorted(layouts)
    parts = [(binary, {k: layouts[k] for k in names[i::jobs]}, types, source, samples, missing) for i in range(jobs)]
    if jobs == 1:
        results = [verify_part(*parts[0])]
    else:
        with multiprocessing.get_context("fork").Pool(jobs) as pool:
            results = pool.starmap(verify_part, parts)
    verified, reasons, counts, children = set(), {}, collections.Counter(), set()
    for part in results:
        verified |= part[0]
        reasons.update(part[1])
        counts.update(part[2])
        children |= part[3]
    # Some classes need their parent before Scapy can read them. Their evidence comes from verified parents.
    for key in [k for k, reason in reasons.items() if reason.startswith(ALONE) and k in children]:
        del reasons[key]
        verified.add(key)
        counts["parentsOnly"] += 1
    return verified, reasons, dict(counts, unavailableModules=missing)


def verify_part(binary, layouts, types, source, samples, missing):
    """Return the keys supported by evidence and a reason for every other complete layout."""
    builder = Builder(types)
    probes, origins, reasons = [], [], {}
    for key, layout in layouts.items():
        fields = layout["fields"]
        made, modes = set(), set()
        ndr = '"NDR.' in json.dumps(RecordLayouts.document({key: layout}, types, source))
        for seed in range(samples * 8):
            builder.budget = 4000
            context = builder.root = contexts(fields, seed)
            # Cover both transfer syntaxes and both byte orders for structures which depend on them.
            mode = [m for m in range(4) if m not in modes][0] if len(modes) < 4 else seed % 4
            options = {"NDR.ndr64": mode & 1, "NDR.big_endian": mode >> 1} if ndr else {}
            options.update(requested(fields, seed))
            if module_of(key) == "layers.tls.keyexchange":
                options["TLS.version"] = (0, 0x300, 0x301, 0x303, 0x304)[seed % 5]
            if '"XCP.' in json.dumps(fields, default=str):
                options["XCP.MAX_CTO"] = (8, 16, 64)[seed % 3]
                options["XCP.Address_Granularity_Byte"] = (1, 2, 4)[seed // 3 % 3]
                options["XCP.MAX_DTO"], options["XCP.timestamp_size"] = (8, 32)[seed % 2], (0, 1, 2, 4)[seed % 4]
                options["XCP.identification_field_type_0"] = seed % 2
                options["XCP.identification_field_type_1"] = seed // 2 % 2
            if key == "contrib.homeplugav.ModulePIB":
                options["homeplugav.offset"], options["homeplugav.length"] = (
                    (0, 64), (0, 0x400), (0x100, 0x100), (0x2000, 0x6f0))[seed % 4]
            if module_of(key) == "contrib.automotive.gm.gmlan":
                options["GMLAN.GMLAN_ECU_AddressingScheme"] = (0, 2, 3, 4)[seed % 4]
            builder.options = options
            if seed % 4 == 3:
                context.pop("parent", None)
            try:
                raw, values = builder.sample(fields, f"{key}{seed}", context)
            except Retry:
                continue
            if raw in made:
                continue
            made.add(raw)
            modes.add(mode)
            row = dict(name=key, data=base64.b64encode(raw).decode(), context=context, options=options)
            omitted = direct(fields)
            row["values"] = as_json({k: v for k, v in values.items() if k not in omitted})
            probes.append(row)
            origins.append((key, raw, values, context, options))
            if len(made) >= samples:
                break
        if not made and layout["complete"]:
            reasons[key] = "No sample"
        elif ndr and layout["complete"] and len(modes) < 4:
            reasons[key] = f"No sample for NDR modes {sorted(set(range(4)) - modes)}"
    # Truncated copies must fail or stop earlier without terminating the inspector.
    truncated = [dict(name=k, data=base64.b64encode(raw[:-1]).decode(), context=c, options=o)
                 for k, raw, _, c, o in origins if raw]
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "records.json"
        path.write_text(json.dumps(RecordLayouts.document(layouts, types, source)))
        results = probe(binary, path, probes + truncated, folder)
    repair()
    comparison = Comparison(types)
    passed, children = collections.Counter(), set()
    encodings = 0
    for (key, raw, values, context, options), result in zip(origins, results):
        if key in reasons:
            continue
        fields = layouts[key]["fields"]
        try:
            if result.get("fields") is None:
                raise ValueError("Rejected by Swift")
            if result["fields"] != as_json(values):
                raise ValueError("Swift differs from the independent encoder in "
                                 f"{difference(as_json(values), result['fields'])}")
            if len(raw) == result["bytes"]:
                if result.get("encoded") is None or base64.b64decode(result["encoded"]) != raw:
                    raise ValueError("Encoding differs")
                encodings += 1
            module, name = key.rsplit(".", 1)
            if module in missing:
                raise ValueError(f"Module unavailable: {missing[module]}")
            if not layouts[key]["complete"]:
                continue
            cls = getattr(importlib.import_module("scapy." + module), name)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                comparison.children = set()
                try:
                    packet, rest = comparison.dissect(cls, raw, context, options, fields, values)
                except (AttributeError, NotImplementedError, RecursionError) as error:
                    raise ValueError(f"{ALONE} ({type(error).__name__}: {error})")
            if any(f.get("_trailed") for f in fields) and "$payload" in result["fields"]:
                # Scapy keeps the bytes before a trailer for the payload.
                kept = base64.b64decode(result["fields"].get("$payload", b""))
                # A record read by its own method also returns the bytes after it.
                own = any(f.get("_whole") == "own" for f in fields)
                if (rest[:len(kept)] if own else rest) != kept:
                    raise ValueError("Different payload before the trailer")
                rest = rest[len(kept):]
            if rest == "":
                # Some readers return empty text after taking everything.
                rest = b""
            if not isinstance(rest, (bytes, bytearray)) or len(raw) - len(rest) != result["bytes"]:
                raise ValueError(f"Scapy read {len(raw) - len(rest)} of {len(raw)} bytes and Swift read "
                                 f"{result['bytes']}")
            comparison.record(packet, values, fields, name)
            children |= comparison.children
            passed[key] += 1
        except Exception as error:
            text = str(error)
            reasons[key] = (text if text.startswith(ALONE) else f"{type(error).__name__}: {text}")[:300]
    verified = {k for k in passed if k not in reasons}
    return verified, reasons, dict(samples=len(origins), truncated=len(truncated), encodings=encodings,
                                   values=comparison.values, boundaries=comparison.boundaries), children


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--report", type=Path, help="Write failures and counts as JSON")
    parser.add_argument("--jobs", type=int, help="Worker processes, limited to six by default")
    args = parser.parse_args()
    modules = inventory()
    layouts, types, _ = RecordLayouts.catalog(modules["layers"] + modules["contrib"])
    verified, reasons, counts = verify(args.binary.resolve(), layouts, types, f"Scapy {scapy.__version__}",
                                       jobs=args.jobs)
    if args.report:
        args.report.write_text(json.dumps(dict(counts=counts, reasons=reasons, verified=sorted(verified)), indent=1))
    complete = sum(layout["complete"] for layout in layouts.values())
    print(f"Verified {len(verified)} of {complete} complete record layouts in Swift and Scapy")
    print(json.dumps(counts))
    for reason, count in collections.Counter(r.split(":")[0] for r in reasons.values()).most_common():
        print(count, reason)


if __name__ == "__main__":
    main()
