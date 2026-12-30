"""Read Scapy source as data: resolve names and translate small callbacks into portable expressions.

Nothing here imports or runs the modules being described. Unsupported syntax raises Unsupported.
"""
import ast
import re
import operator
from pathlib import Path
import tokenize
import uuid

import scapy

BASE = Path(scapy.__file__).parent
BINARY = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.Div: "/", ast.FloorDiv: "//", ast.Mod: "%", ast.BitAnd: "&",
          ast.BitOr: "|", ast.BitXor: "^", ast.LShift: "<<", ast.RShift: ">>"}
COMPARE = {ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">="}
FOLD = {"+": operator.add, "-": operator.sub, "*": operator.mul, "/": operator.truediv, "//": operator.floordiv,
        "%": operator.mod,
        "&": operator.and_, "|": operator.or_, "^": operator.xor, "<<": operator.lshift, ">>": operator.rshift,
        "==": operator.eq, "!=": operator.ne, "<": operator.lt, "<=": operator.le, ">": operator.gt,
        ">=": operator.ge}


class Unsupported(Exception):
    pass


class Expr:
    """An integer known only while decoding."""
    def __init__(self, code):
        self.code = code


class ContextValue(Expr):
    """A number held by a parent or underlayer."""


class Hex(Expr):
    """Leading bytes used as a hexadecimal table key."""


class Fraction(Expr):
    """A division result. Only its rounded-up value is portable, which is how Scapy counts list elements."""
    def __init__(self, ceiling):
        super().__init__(None)
        self.ceiling = ceiling


class FieldValue(Expr):
    """An earlier field. Its attributes are flag names and its length is a byte count."""
    def __init__(self, item):
        integer = not (item.get("binary") or item.get("list") or "type" in item or "choose" in item
                       or "members" in item)
        optional = ("when" in item or item.get("alternative") or item.get("_afterEnd")) and not item.get("_always")
        code = item["name"]
        if optional and type(item.get("_default")) is int:
            code = ["default", code, item["_default"]]
        super().__init__(code if integer and not item.get("_opaque") and not item.get("scale") else None)
        self.item = item
        self.optional = optional


class Class:
    def __init__(self, module, node, outer=None):
        self.module, self.node, self.outer = module, node, outer

    @property
    def key(self):
        name = f"{self.outer}.{self.node.name}" if self.outer else self.node.name
        return f"{self.module.name}.{name}"

    def __eq__(self, other):
        return isinstance(other, Class) and self.key == other.key

    def __hash__(self):
        return hash(self.key)

    def bases(self):
        for base in self.node.bases:
            if isinstance(base, ast.Subscript):
                base = base.value
            try:
                value = self.module.evaluate(base)
            except Unsupported:
                continue
            if isinstance(value, Class):
                yield value

    def mro(self):
        """C3 linearization, matching Python's attribute lookup order."""
        if not hasattr(self, "_mro"):
            parents = list(self.bases())
            queues = [list(p.mro()) for p in parents] + [parents]
            result = [self]
            while any(queues):
                queues = [q for q in queues if q]
                head = next((q[0] for q in queues if not any(q[0] in other[1:] for other in queues)), None)
                if head is None:
                    raise Unsupported("Inconsistent bases")
                result.append(head)
                queues = [[c for c in q if c != head] for q in queues]
            self._mro = result
        return self._mro

    def attribute(self, name):
        """Return the defining class and statement for a class attribute."""
        for owner in self.mro():
            for stmt in reversed(owner.node.body):
                if isinstance(stmt, ast.FunctionDef) and stmt.name == name:
                    return owner, stmt
                if isinstance(stmt, ast.Assign) and any(
                        isinstance(t, ast.Name) and t.id == name for t in stmt.targets):
                    return owner, stmt
        return None, None


class Function:
    def __init__(self, module, node, env=None, bound=(), owner=None):
        self.module, self.node, self.env, self.bound = module, node, env or {}, tuple(bound)
        # The class defining a method, needed by super().
        self.owner = owner


class Buffer:
    """The undecoded bytes passed to a dispatcher or padding hook."""
    def __init__(self, start=0, stop=None):
        self.start, self.stop = start, stop


class Packet:
    """The object holding the fields decoded so far."""
    def __init__(self, fields=(), cls=None):
        self.fields = {}
        for f in fields:
            self.fields.setdefault(f["name"], f)
        self.cls = cls
        self.declared = set()
        # Fields stored after the current one. Only deferred values can use them.
        self.later = {}
        # Names of pointer fields. They hold None until they have been read.
        self.pointers = set()


class Context:
    """A parent or underlayer supplied by the caller while decoding."""
    def __init__(self, path):
        self.path = path


class TypeOf(Context):
    """The exact class of a parent or underlayer."""


class TypeName(Context):
    pass


class Defaults:
    """A packet built without arguments."""
    def __init__(self, cls):
        self.cls = cls


class Handle:
    """The field object returned beside a value."""
    def __init__(self, item):
        self.item = item


class Last:
    """The list element read before the one being selected."""
    def __init__(self, count=False):
        self.count = count


class Opaque:
    """A callback argument with no portable representation."""


class Globals:
    def __init__(self, module):
        self.module = module


class Failure(Exception):
    """The callback raises for this branch."""


class Instance:
    def __init__(self, cls):
        self.cls = cls


class Config:
    def __init__(self, path=()):
        self.path = path


class Super:
    """The remaining classes in method resolution order."""
    def __init__(self, owner, packet):
        self.owner, self.packet = owner, packet


class BoundPayload:
    """The class Scapy selects from bind_layers declarations."""


class Receiver:
    """The field object running a translated method."""
    def __init__(self, cls, arguments=None):
        self.cls, self.arguments = cls, arguments or {}


class Settings:
    """A ConfClass instance whose class attributes hold its defaults."""
    def __init__(self, cls):
        self.cls = cls


class Lookup:
    def __init__(self, table):
        self.table = table


class Fork(Exception):
    def __init__(self, kind, code, keys=()):
        self.kind, self.code, self.keys = kind, code, keys


class Return(Exception):
    def __init__(self, value):
        self.value = value


class Module:
    cache = {}

    @classmethod
    def load(cls, name):
        if name not in cls.cache:
            path = BASE.joinpath(*name.split("."))
            path = path / "__init__.py" if path.is_dir() else path.with_suffix(".py")
            cls.cache[name] = cls(name, path) if path.is_file() else None
        return cls.cache[name]

    def __init__(self, name, path):
        self.name = name
        with tokenize.open(path) as source:
            self.tree = ast.parse(source.read(), filename=str(path))
        self.package = path.name == "__init__.py"
        self.names, self.stars, self.busy, self.values = {}, [], set(), {}
        self.mutated = set()
        self.updates = {}
        self.settings = {}
        self.scan(self.tree.body)
        top = {id(node) for node in self.tree.body}
        for node in ast.walk(self.tree):
            target = None
            if isinstance(node, (ast.Assign, ast.AugAssign)):
                for t in node.targets if isinstance(node, ast.Assign) else [node.target]:
                    if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name):
                        target = t.value.id
                        if id(node) in top and isinstance(node, ast.Assign):
                            self.updates.setdefault(target, []).append((t.slice, node.value))
                            target = None
                    if isinstance(node, ast.AugAssign) and isinstance(t, ast.Name):
                        target = t.id
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.attr in {"update", "append", "extend", "insert", "pop", "setdefault", "clear"}):
                target = node.func.value.id
            if target:
                self.mutated.add(target)
        for node in self.tree.body:
            if (isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Subscript)
                    and ast.unparse(node.targets[0].value) == "conf.contribs"
                    and isinstance(node.targets[0].slice, ast.Constant) and isinstance(node.value, ast.Dict)):
                for key, value in zip(node.value.keys, node.value.values):
                    if isinstance(key, ast.Constant) and isinstance(value, ast.Constant):
                        self.settings[node.targets[0].slice.value, key.value] = value.value

    def scan(self, body):
        for node in body:
            if isinstance(node, (ast.ClassDef, ast.FunctionDef)):
                self.names[node.name] = node
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.names[target.id] = node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value:
                self.names[node.target.id] = node.value
            elif isinstance(node, ast.ImportFrom):
                parts = self.name.split(".") if self.name else []
                if node.level:
                    parts = parts[:len(parts) - node.level + int(self.package)]
                    source = ".".join(parts + ([node.module] if node.module else []))
                elif node.module == "scapy" or (node.module or "").startswith("scapy."):
                    source = node.module[6:]
                else:
                    continue
                for alias in node.names:
                    if alias.name == "*":
                        self.stars.append(source)
                    else:
                        self.names[alias.asname or alias.name] = (source, alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("scapy.") and alias.asname:
                        self.names[alias.asname] = (alias.name[6:], None)
            elif isinstance(node, ast.Try):
                self.scan(node.body)

    def classes(self):
        return [Class(self, node) for node in self.names.values() if isinstance(node, ast.ClassDef)]

    def lookup(self, name):
        if name in self.values:
            return self.values[name]
        if name in self.busy:
            raise Unsupported(f"Circular {name}")
        self.busy.add(name)
        try:
            value = self._lookup(name)
        finally:
            self.busy.discard(name)
        self.values[name] = value
        return value

    def _lookup(self, name):
        if name == "conf":
            return Config()
        if name in ("UUID", "uuid") and name not in self.names:
            return ("builtin", name)
        if name == "byteorder" and name not in self.names:
            # Fields in the host's own order are described for little-endian computers.
            return "little"
        node = self.names.get(name)
        if name == "SPECIFIC_CLASSES" and self.name == "layers.lltd":
            return {self.evaluate(number): Class(self, item) for item in self.tree.body
                    if isinstance(item, ast.ClassDef) and lltd_types(item) for number in lltd_types(item)}
        if isinstance(node, tuple):
            source, original = node
            if original is not None:
                nested = Module.load(f"{source}.{original}" if source else original)
                if nested:
                    return nested
            module = Module.load(source)
            if not module:
                raise Unsupported(f"Unknown module {source}")
            return module if original is None else module.lookup(original)
        if isinstance(node, ast.ClassDef):
            return Class(self, node)
        if isinstance(node, ast.FunctionDef):
            return Function(self, node)
        if node is not None:
            if name == "_cln_protocols":
                # Filled by calls to a registration function, in this module and in others.
                return {module.evaluate(call.args[0]): module.evaluate(call.args[1])
                        for module in filter(None, list(Module.cache.values())) for call in ast.walk(module.tree)
                        if isinstance(call, ast.Call) and getattr(call.func, "id", None) == "register_cln_protocol"}
            if name in self.mutated:
                raise Unsupported(f"{name} changes at runtime")
            value = self.evaluate(node)
            for key, item in self.updates.get(name, []):
                if not isinstance(value, dict):
                    raise Unsupported(f"{name} changes at runtime")
                value[self.evaluate(key)] = self.evaluate(item)
            return value
        for star in self.stars:
            module = Module.load(star)
            if module:
                try:
                    return module.lookup(name)
                except Unsupported:
                    continue
        raise Unsupported(f"Unknown name {name}")

    def evaluate(self, node, env=None):
        return Evaluator(self, env or {}).value(node)


# Sizes agreed when an XCP session starts. Scapy reads them from its configuration.
WORD = ["==", ["option", "XCP.identification_field_type_1", 0], 1]
ODD = ["==", ["option", "XCP.identification_field_type_0", 0], 1]
XCP = dict(get_ag=["option", "XCP.Address_Granularity_Byte", 1], get_max_cto=["option", "XCP.MAX_CTO", 8],
           get_max_dto=["option", "XCP.MAX_DTO", 8], get_timestamp_length=["option", "XCP.timestamp_size", 0],
           identification_field_needs_alignment=["and", WORD, ODD], get_daq_length=["if", WORD, 2, ODD])
XCP["get_daq_data_field_length"] = ["-", ["-", ["-", XCP["get_max_dto"], 1], ["and", WORD, ODD]],
                                    XCP["get_daq_length"]]


def lltd_types(node):
    """Numbers given to LLTD's registration decorator."""
    for item in node.decorator_list:
        if isinstance(item, ast.Call) and getattr(item.func, "id", None) == "_register_lltd_specific_class":
            return item.args
    return []


# IANA numbers which Python's socket module names the same way on every platform.
PROTOCOLS = dict(IPPROTO_ICMP=1, IPPROTO_TCP=6, IPPROTO_UDP=17, IPPROTO_ROUTING=43, IPPROTO_FRAGMENT=44,
                 IPPROTO_ESP=50, IPPROTO_AH=51, IPPROTO_ICMPV6=58, IPPROTO_DSTOPTS=60, IPPROTO_HOPOPTS=0,
                 IPPROTO_SCTP=132, IPPROTO_GRE=47, IPPROTO_IPV6=41, IPPROTO_IPIP=4)


class Identifier(bytes):
    """A known UUID in network order."""

    def wire(self, order):
        if order == "mixed":
            return uuid.UUID(bytes=bytes(self)).bytes_le
        return bytes(self)[::-1] if order == "reversed" else bytes(self)


def constant(value):
    return isinstance(value, (int, float, str, bytes, tuple, list, dict, set)) or value is None


def code_of(value):
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, Expr) and value.code is not None:
        return value.code
    raise Unsupported("Expected an integer")


class Evaluator:
    def __init__(self, module, env, decisions=None, depth=0):
        self.module, self.env, self.decisions, self.depth = module, env, decisions, depth
        if depth > 12:
            raise Unsupported("Nested calls")

    def fork(self, kind, code, keys=()):
        if self.decisions is None:
            raise Unsupported("Branch outside a callback")
        if not self.decisions:
            raise Fork(kind, code, keys)
        return self.decisions.pop(0)

    def truth(self, value):
        """Return a constant bool or a runtime expression."""
        if isinstance(value, Buffer):
            return Expr(self.length(value))
        if isinstance(value, Last):
            return Expr(["has", "$last"])
        if isinstance(value, FieldValue) and value.code is None:
            if value.item.get("binary") and not value.optional:
                return Expr(["size", value.item["name"]])
            if ("type" in value.item or "choose" in value.item) and not value.item.get("list"):
                return Expr(["has", value.item["name"]]) if value.optional else True
            raise Unsupported("Truth of a structured field")
        if isinstance(value, Expr):
            return value
        if constant(value):
            return bool(value)
        if isinstance(value, Context):
            return Expr(["context", *value.path])
        if isinstance(value, Opaque):
            raise Unsupported("Truth of an unknown value")
        return True

    def decide(self, value):
        value = self.truth(value)
        return self.fork("if", value.code) if isinstance(value, Expr) else value

    def length(self, value):
        if isinstance(value, FieldValue):
            if value.item.get("list") and "countExpr" in value.item and not value.optional:
                return value.item["countExpr"]
            if value.item.get("_measured"):
                return ["wire", value.item["name"]]
            if not value.item.get("binary") or value.optional or value.item.get("_opaque"):
                raise Unsupported("Length of a structured field")
            return ["size", value.item["name"]]
        if isinstance(value, Buffer):
            if value.stop is None:
                return self.arith("-", Expr(["available"]), value.start).code if value.start else ["available"]
            raise Unsupported("Length of a slice")
        if constant(value) and hasattr(value, "__len__"):
            return len(value)
        raise Unsupported("Unknown length")

    def arith(self, op, left, right):
        if op == "/" and not (constant(left) and constant(right)):
            if type(right) is not int or right < 1:
                raise Unsupported("Fractional arithmetic")
            return Fraction(["//", ["+", code_of(left), right - 1], right])
        if constant(left) and constant(right):
            try:
                result = FOLD[op](left, right)
                return int(result) if isinstance(result, float) and result.is_integer() else result
            except (TypeError, ZeroDivisionError, ValueError):
                raise Unsupported("Invalid constant arithmetic")
        return Expr([op, code_of(left), code_of(right)])

    def value(self, node):
        method = getattr(self, "on_" + type(node).__name__, None)
        if not method:
            raise Unsupported(type(node).__name__)
        return method(node)

    def on_Constant(self, node):
        return node.value

    def on_Name(self, node):
        if node.id in self.env:
            return self.env[node.id]
        if node.id in ("len", "ord", "min", "max", "int", "bool", "isinstance", "orb", "raw", "bytes", "abs",
                       "dict", "tuple", "list", "set", "hasattr", "getattr", "globals", "type"):
            if node.id not in self.module.names:
                return ("builtin", node.id)
        if node.id == "orb":
            return ("builtin", "ord")
        return self.module.lookup(node.id)

    def sequence(self, elements):
        result = []
        for element in elements:
            if isinstance(element, ast.Starred):
                value = self.value(element.value)
                if not isinstance(value, (list, tuple)):
                    raise Unsupported("Unknown star expression")
                result.extend(value)
            else:
                result.append(self.value(element))
        return result

    def on_List(self, node):
        return self.sequence(node.elts)

    def on_Tuple(self, node):
        return tuple(self.sequence(node.elts))

    def on_Set(self, node):
        return self.sequence(node.elts)

    def on_Dict(self, node):
        result = {}
        for key, value in zip(node.keys, node.values):
            if key is None:
                raise Unsupported("Unpacked dictionary")
            key = self.value(key)
            if isinstance(key, Expr):
                raise Unsupported("Runtime dictionary key")
            try:
                result[key] = self.value(value)
            except Unsupported as error:
                result[key] = error
        return result

    def on_Lambda(self, node):
        return Function(self.module, node, dict(self.env))

    def on_UnaryOp(self, node):
        value = self.value(node.operand)
        if isinstance(node.op, ast.Not):
            value = self.truth(value)
            return Expr(["not", value.code]) if isinstance(value, Expr) else not value
        if isinstance(node.op, ast.USub):
            return self.arith("-", 0, value)
        if isinstance(node.op, ast.Invert):
            return self.arith("-", -1, value)
        raise Unsupported("Unary operator")

    def on_BinOp(self, node):
        op = BINARY.get(type(node.op))
        left, right = self.value(node.left), self.value(node.right)
        if not op:
            raise Unsupported("Arithmetic operator")
        if isinstance(left, list) and isinstance(right, list) and op == "+":
            return left + right
        if isinstance(left, FieldValue) and isinstance(right, str) and op == "&":
            masks = [(left.item.get("_flags") or {}).get(name) for name in right.split("+")]
            if None in masks:
                raise Unsupported("Unknown flag")
            right = sum(masks)
        return self.arith(op, left, right)

    def operand(self, value):
        """The last operand of a condition, where Python also accepts empty values and objects."""
        if isinstance(value, (Buffer, Context)) or value in (None, b"", ""):
            value = self.truth(value)
        return code_of(value)

    def on_BoolOp(self, node):
        conjunction = isinstance(node.op, ast.And)
        value = self.value(node.values[0])
        for index, following in enumerate(node.values[1:]):
            test = self.truth(value)
            if not isinstance(test, Expr):
                if test != conjunction:
                    return value
                value = self.value(following)
                continue
            if self.decisions is not None and self.names_type(following):
                # The result is a record type, so both outcomes need their own branch.
                if self.fork("if", test.code) != conjunction:
                    return False if conjunction else value
                value = self.value(following)
                continue
            try:
                # Evaluate without consuming decisions so a mixed result can branch instead.
                other = type(self)(self.module, self.env, None, self.depth).value(following)
                value = Expr(["and" if conjunction else "or", code_of(test), self.operand(other)])
            except Unsupported:
                if self.fork("if", test.code) != conjunction:
                    return value
                value = self.value(following)
        return value

    def names_type(self, node):
        if not isinstance(node, (ast.Name, ast.Attribute)):
            return False
        try:
            return isinstance(self.value(node), Class)
        except (Unsupported, Fork):
            return False

    def on_IfExp(self, node):
        test = self.truth(self.value(node.test))
        if not isinstance(test, Expr):
            return self.value(node.body if test else node.orelse)
        return self.value(node.body if self.fork("if", test.code) else node.orelse)

    def on_Compare(self, node):
        left = self.value(node.left)
        result = None
        for op, following in zip(node.ops, node.comparators):
            right = self.value(following)
            value = self.compare(op, left, right)
            if result is None:
                result = value
            elif isinstance(result, Expr) or isinstance(value, Expr):
                result = Expr(["and", code_of(result), code_of(value)])
            else:
                result = result and value
            left = right
        return result

    def compare(self, op, left, right):
        for data, known in ((left, right), (right, left)):
            if isinstance(data, FieldValue) and data.code is None and data.item.get("binary") and isinstance(
                    known, bytes) and data.item.get("nullTerminated") and isinstance(op, (ast.Eq, ast.NotEq)):
                samples = data.item.setdefault("_samples", [])
                if known not in samples:
                    samples.append(known)
                code = ["same", data.item["name"], *known]
                return Expr(code if isinstance(op, ast.Eq) else ["not", code])
            if isinstance(known, Identifier) and isinstance(data, FieldValue) and data.item.get("uuidOrder"):
                samples, wire = data.item.setdefault("_samples", []), known.wire(data.item["uuidOrder"])
                if wire not in samples:
                    samples.append(wire)
                code = ["same", data.item["name"], *known]
                return Expr(code if isinstance(op, ast.Eq) else ["not", code])
            if isinstance(data, FieldValue) and data.code is None and data.item.get("binary") and isinstance(
                    known, bytes) and data.item["bits"] and isinstance(op, (ast.Eq, ast.NotEq)):
                code = self.leading(data, known).code
                return Expr(code if isinstance(op, ast.Eq) else ["not", code])
        for data, known in ((left, right), (right, left)):
            if isinstance(data, Buffer) and type(data.start) is int and isinstance(known, bytes) and known and (
                    data.stop is not None and type(data.stop) is not int) and isinstance(op, (ast.Eq, ast.NotEq)):
                # The slice ends at a length read from the packet.
                code = ["and", ["==", self.arith("-", Expr(code_of(data.stop)), data.start).code, len(known)],
                        [">=", ["available"], data.start + len(known)]]
                for index, byte in enumerate(known):
                    code = ["and", code, ["==", ["peek", data.start + index], byte]]
                return Expr(code if isinstance(op, ast.Eq) else ["not", code])
        if isinstance(left, TypeName) and isinstance(right, str) and isinstance(op, (ast.Eq, ast.NotEq)):
            code = ["is", *left.path, right]
            return Expr(code if isinstance(op, ast.Eq) else ["not", code])
        if isinstance(op, (ast.Is, ast.IsNot, ast.Eq, ast.NotEq)) and (
                left is None or right is None or isinstance(left, (Class, Packet))
                or isinstance(right, (Class, Packet))):
            for context, target in ((left, right), (right, left)):
                if isinstance(context, TypeOf) and isinstance(target, Class):
                    code = ["is", *context.path, target.key]
                    return Expr(code if isinstance(op, (ast.Is, ast.Eq)) else ["not", code])
            other = right if left is None else left
            if isinstance(other, Context) and (left is None or right is None):
                present = ["context", *other.path]
                return Expr(["not", present] if isinstance(op, (ast.Is, ast.Eq)) else present)
            if isinstance(other, FieldValue) and other.optional and (left is None or right is None):
                raise Unsupported("Presence of an optional field")
            if isinstance(left, Unsupported) or isinstance(right, Unsupported):
                raise Unsupported("Unknown identity")
            same = left is right or (isinstance(left, Class) and left == right)
            return same == isinstance(op, (ast.Is, ast.Eq))
        if isinstance(left, Buffer) and isinstance(right, bytes) and isinstance(op, (ast.Eq, ast.NotEq)):
            if type(left.start) is not int or left.stop != left.start + len(right) or not right:
                raise Unsupported("Comparison of bytes")
            code = None
            for index, byte in enumerate(right):
                test = ["==", ["peek", left.start + index], byte]
                code = test if code is None else ["and", code, test]
            code = ["and", [">=", ["available"], left.stop], code]
            return Expr(code if isinstance(op, ast.Eq) else ["not", code])
        if isinstance(op, (ast.In, ast.NotIn)):
            if isinstance(right, dict):
                right = list(right)
            if not isinstance(right, (list, tuple, set)):
                raise Unsupported("Unknown membership")
            if isinstance(left, Hex) and all(isinstance(item, str) for item in right):
                right = [int(item, 16) for item in right]
            if isinstance(left, FieldValue) and left.code is None and right and all(
                    isinstance(item, bytes) for item in right):
                code = 0
                for item in right:
                    code = ["or", code, self.leading(left, item).code]
                return Expr(code if isinstance(op, ast.In) else ["not", code])
            if not isinstance(left, Expr):
                return (left in right) == isinstance(op, ast.In)
            if len(right) > 4096 or not right or any(type(item) is not int for item in right):
                raise Unsupported("Membership")
            code = ["in", code_of(left), *right]
            return Expr(code if isinstance(op, ast.In) else ["not", code])
        if type(op) not in COMPARE:
            raise Unsupported("Comparison")
        return self.arith(COMPARE[type(op)], left, right)

    def on_Attribute(self, node):
        if isinstance(node.value, ast.Name) and node.value.id == "socket" and node.attr in PROTOCOLS:
            return PROTOCOLS[node.attr]
        return self.attribute(self.value(node.value), node.attr)

    def attribute(self, value, name):
        if value == ("builtin", "uuid") and name == "UUID":
            return ("builtin", name)
        if name == "name" and type(value).__name__ == "FieldCall" and value.args and isinstance(value.args[0], str):
            return value.args[0]
        if isinstance(value, Config):
            if value.path == () and name == "padding_layer":
                return Module.load("packet").lookup("Padding")
            if value.path == () and name == "raw_layer":
                return Module.load("packet").lookup("Raw")
            return Config(value.path + (name,))
        if isinstance(value, Module):
            return value.lookup(name)
        if isinstance(value, Super):
            order = value.packet.cls.mro()
            for owner in order[order.index(value.owner) + 1:]:
                stmt = next((s for s in owner.node.body if isinstance(s, ast.FunctionDef) and s.name == name), None)
                if stmt:
                    return Function(owner.module, stmt, bound=[value.packet], owner=owner)
            raise Unsupported(f"Unknown member {name}")
        if isinstance(value, Receiver):
            if name == "cls" and isinstance(value.cls, (Class, Function)):
                return value.cls
            if isinstance(value.arguments.get(name), Function):
                return value.arguments[name]
            raise Unsupported(f"Field attribute {name}")
        if isinstance(value, Packet):
            if name in ("underlayer", "parent"):
                return Context((name,))
            if name == "original":
                return Lookup("total")
            if name == "payload":
                # No payload exists while the fields are being read.
                return b""
            if name == "fields":
                return ("decoded", value)
            if name == "__class__" and value.cls:
                return value.cls
            if name == "VARIANT":
                return Expr(["option", "NTLM.variant", 2])
            if name in ("getfieldval", "get_field"):
                return ("getattr", value)
            if name == "getfield_and_val":
                return ("pair", value)
            if name == "s_len" and value.cls and value.cls.module.name == "contrib.http2":
                # Scapy measures padded frames before reading them.
                return Expr(["total"])
            if name in value.fields:
                return FieldValue(value.fields[name])
            if name in ("__offset", "__length") and value.cls and value.cls.node.name == "ModulePIB":
                # The slice of the parameter block which a request asked for.
                return Expr(["option", "homeplugav." + name[2:], 0 if name == "__offset" else 0x400])
            if name == "ndr64" and value.cls and any(c.node.name == "_NDRPacket" for c in value.cls.mro()):
                return Expr(["option", "NDR.ndr64", 0])
            if name == "NtVersion" and value.cls and value.cls.node.name == "NETLOGON_SAM_LOGON_RESPONSE_EX":
                # Scapy reads the version early, from its place before the four bytes which end the record.
                found = FieldValue(dict(name=name, bits=32, _flags=dict(V5EX_WITH_IP=8, V5EX_WITH_CLOSEST_SITE=16)))
                place = ["find", 0, 255, 255, 255, 255]
                found.code = ["if", [">=", place, 4], ["earlier", ["-", place, 4]], 0xB]
                return found
            if name in value.pointers:
                return None
            if value.cls:
                if name in value.declared and name not in value.later:
                    # A field which has not been read yet holds its default.
                    default = FIELD_DEFAULT(value.cls, name)
                    if default is None or type(default) in (int, str, bytes, Defaults):
                        return default
                return self.member(value.cls, name, value)
            raise Unsupported(f"Unknown field {name}")
        if isinstance(value, Defaults):
            return FIELD_DEFAULT(value.cls, name)
        if isinstance(value, Settings):
            default = self.member(value.cls, name, None)
            if type(default) not in (bool, int):
                raise Unsupported("Untyped option")
            return Expr(["option", f"{value.cls.module.name.split('.')[-1]}.{name}", int(default)])
        if isinstance(value, TypeOf):
            if name == "__name__":
                return TypeName(value.path)
            raise Unsupported("Class attribute")
        if isinstance(value, Context):
            if name == "getfieldval":
                return ("getattr", value)
            if name in ("underlayer", "parent"):
                return Context(value.path + (name,))
            return ContextValue(["context", *value.path, name])
        if isinstance(value, Handle) and name == "i2len":
            return ("measure", value)
        if isinstance(value, Last) and not value.count:
            return Expr(["path", "$last", name])
        if isinstance(value, Expr) and value.code == ["path", "$last", "present"] and name == "Ext":
            # The last bit of a RadioTap presence mask announces another mask.
            return Expr(["!=", ["&", value.code, 1 << 31], 0])
        if isinstance(value, ContextValue):
            return Expr(["!=", ["&", value.code, self.flag(value.code[-1], name)], 0])
        if isinstance(value, Class):
            return self.member(value, name, None)
        if isinstance(value, FieldValue):
            mask = (value.item.get("_flags") or {}).get(name)
            if mask and value.code is not None:
                return Expr(["!=", ["&", value.code, mask], 0])
            if any(f["name"] == name for f in value.item.get("members", [])) and not value.optional:
                return Expr(["path", value.item["name"], name])
            if "type" in value.item and not value.item.get("list"):
                return Expr(["path", value.item["name"], name])
            if name == "size" and value.code is not None:
                # The field object itself, returned by get_field.
                return value.item["bits"]
            raise Unsupported(f"Unknown attribute {name}")
        if isinstance(value, (dict, Globals)) and name in ("get", "keys"):
            return (name, value)
        if isinstance(value, tuple) and len(value) == 2 and value[0] == "decoded" and name == "get":
            return ("decoded", value[1])
        if isinstance(value, Hex) and name == "decode":
            return ("same", value)
        if isinstance(value, str) and name == "encode":
            return ("encode", value)
        if isinstance(value, Buffer) and name == "startswith":
            return ("startswith", value)
        raise Unsupported(f"Unknown attribute {name}")

    def flag(self, field, name):
        """Find the bit of a named flag from a field declared in the same module."""
        for call in ast.walk(self.module.tree):
            if isinstance(call, ast.Call) and getattr(call.func, "id", None) == "FlagsField" and len(
                    call.args) == 4 and getattr(call.args[0], "value", None) == field:
                names = self.module.evaluate(call.args[3])
                if isinstance(names, list):
                    names = {1 << i: n for i, n in enumerate(names)}
                for mask, label in names.items():
                    if label == name:
                        return mask
        raise Unsupported(f"Unknown attribute {name}")

    def member(self, cls, name, packet):
        owner, stmt = cls.attribute(name)
        if name == "_min_ieo_len":
            # The size of an ICMP extension object without its payload.
            return 4
        if cls.key == "layers.rip.RIPAuth" and name == "md5datalen":
            # Scapy measures this before reading the fields.
            return Expr(["-", ["total"], 4])
        if stmt is None:
            raise Unsupported(f"Unknown member {name}")
        if isinstance(stmt, ast.Assign):
            if name == "fields_desc":
                return FieldList(owner, stmt.value)
            registry = Registry.find(owner, name)
            return registry if registry is not None else owner.module.evaluate(stmt.value)
        kinds = {d.id for d in stmt.decorator_list if isinstance(d, ast.Name)}
        if len(kinds) != len(stmt.decorator_list):
            raise Unsupported("Decorated method")
        if "staticmethod" in kinds:
            return Function(owner.module, stmt, owner=owner)
        if "classmethod" in kinds:
            return Function(owner.module, stmt, bound=[cls], owner=owner)
        if kinds:
            raise Unsupported("Property")
        return Function(owner.module, stmt, bound=[packet] if packet else [], owner=owner)

    def on_Subscript(self, node):
        if isinstance(node.value, ast.Name) and node.value.id == "_capabilities_registry":
            # A metaclass stores every BGP capability under its own name.
            return self.module.lookup(self.value(node.slice))
        value = self.value(node.value)
        if isinstance(node.slice, ast.Slice):
            parts = [None if p is None else self.value(p)
                     for p in (node.slice.lower, node.slice.upper, node.slice.step)]
            if isinstance(value, Buffer) and parts[2] is None and value.stop is None and value.start == 0:
                return Buffer(parts[0] or 0, parts[1])
            if isinstance(value, FieldList):
                value = value.expand()
            if constant(value) and all(p is None or type(p) is int for p in parts):
                return value[slice(*parts)]
            raise Unsupported("Slice")
        index = self.value(node.slice)
        if isinstance(value, Config):
            return self.option(value.path + (index,), Config(value.path + (index,)))
        if isinstance(value, Globals):
            return self.pick(value, index, Unsupported("Missing global"))
        if isinstance(value, Buffer):
            if type(index) is not int or index < 0 or type(value.start) is not int:
                raise Unsupported("Computed byte offset")
            return Expr(["peek", value.start + index])
        if isinstance(value, dict):
            return self.pick(value, index, Failure())
        if isinstance(value, (list, tuple, bytes)) and type(index) is int:
            try:
                return value[index]
            except IndexError:
                raise Unsupported("Index")
        raise Unsupported("Subscript")

    def option(self, path, default):
        """Expose integer module settings as named options with their declared defaults."""
        if len(path) == 3 and path[0] == "contribs":
            for name, module in list(Module.cache.items()):
                if module and (path[1], path[2]) in module.settings:
                    value = module.settings[path[1], path[2]]
                    if type(value) in (bool, int):
                        return Expr(["option", f"{path[1]}.{path[2]}", int(value)])
                    raise Unsupported("Untyped option")
        return default

    def place(self, field):
        """Where an earlier field starts, counted from the start of its record."""
        bits, start = 0, 0
        for item in self.env.get("$record", {}).values():
            if item is field.item:
                if bits % 8:
                    raise Unsupported("Field position")
                return ["+", start, bits // 8]
            if "at" in item or item["bits"] % 8 and ("when" in item or item.get("alternative")):
                raise Unsupported("Field position")
            if item["bits"] and "when" not in item and not item.get("alternative") and not item.get("varint"):
                bits += item["bits"]
            else:
                start = ["+", start, ["wire", item["name"]]]
        raise Unsupported("Field position")

    def leading(self, field, known):
        """Compare known bytes with a fixed-size field which starts a fixed distance into the record."""
        start = 0
        for item in self.env.get("$record", {}).values():
            if item is field.item:
                break
            if "when" in item or item.get("alternative") or not item["bits"] or item.get("varint"):
                raise Unsupported("Field position")
            start += item["bits"]
        if start % 8 or field.optional or field.item["bits"] != len(known) * 8:
            raise Unsupported("Field position")
        # The checker writes these values so every branch is exercised.
        samples = field.item.setdefault("_samples", [])
        if known not in samples:
            samples.append(known)
        code = 1
        for index, byte in enumerate(known):
            test = ["==", ["earlier", start // 8 + index], byte]
            code = test if code == 1 else ["and", code, test]
        return Expr(code)

    def pick(self, table, key, default):
        if isinstance(key, FieldValue) and key.code is None and key.item.get("binary") and all(
                isinstance(k, bytes) for k in table):
            for known, value in table.items():
                if self.fork("if", self.leading(key, known).code):
                    return value
            return default
        if isinstance(table, Globals):
            if isinstance(key, Class):
                # Some tables use a class as the default for a missing name.
                return default
            if key is None and not isinstance(default, Unsupported):
                return default
            if not isinstance(key, str):
                raise Unsupported("Unknown global")
            if key not in table.module.names and isinstance(default, Unsupported):
                raise Failure()
            return table.module.lookup(key) if key in table.module.names else default
        if isinstance(key, Hex) and all(isinstance(k, str) for k in table):
            table = {int(k, 16): v for k, v in table.items()}
        if isinstance(key, Expr):
            # A number read from the packet never equals None.
            table = {k: v for k, v in table.items() if k is not None}
            keys = sorted(k for k in table if type(k) is int)
            if len(keys) != len(table) or len(keys) > 4096:
                raise Unsupported("Non-integer table")
            choice = self.fork("switch", code_of(key), keys)
            value = default if choice is None else table[choice]
            if isinstance(value, Failure):
                raise value
        elif constant(key):
            value = table.get(key, default)
        else:
            raise Unsupported("Table key")
        if isinstance(value, (Unsupported, Failure)):
            # A missing key raises inside Scapy's dispatcher.
            raise value
        return value

    def on_Call(self, node):
        text = node.func.value if isinstance(node.func, ast.Attribute) and node.func.attr == "find" else None
        if isinstance(text, ast.Call) and getattr(text.func, "id", None) == "str" and len(node.args) == 1:
            # The text of a flags value joins the names of the set bits. Only names seen first can be at 0.
            flags, wanted = self.value(text.args[0]), self.value(node.args[0])
            masks = sorted((getattr(flags, "item", {}).get("_flags") or {}).items(), key=lambda pair: pair[1])
            before = [mask for name, mask in masks if mask < dict(masks).get(wanted, 0)]
            if not before:
                raise Unsupported("Flag text")
            return Expr(["-", ["==", ["&", flags.code, sum(before) | dict(masks)[wanted]], dict(masks)[wanted]], 1])
        if isinstance(node.func, ast.Name) and node.func.id == "isinstance" and len(node.args) == 2:
            value = self.value(node.args[0])
            if value is None:
                return False
            if constant(value) and isinstance(node.args[1], ast.Name) and node.args[1].id in ("str", "bytes", "int"):
                return type(value).__name__ == node.args[1].id
            target = self.value(node.args[1])
            if isinstance(value, Context) and isinstance(target, Class):
                return Expr(["is", *value.path, target.key])
            if isinstance(value, Packet) and value.cls and isinstance(target, Class):
                return target in value.cls.mro()
            raise Unsupported("isinstance")
        if isinstance(node.func, ast.Attribute) and node.func.attr == "unpack":
            fmt, data = self.sequence(node.args)
            sizes = {"B": 1, "H": 2, "I": 4, "L": 4}
            if isinstance(fmt, str) and fmt.lstrip("!>") in sizes and isinstance(data, FieldValue):
                first = self.place(data)
                code = None
                for index in range(sizes[fmt.lstrip("!>")]):
                    byte = ["earlier", ["+", first, index]]
                    code = byte if code is None else ["|", ["<<", code, 8], byte]
                return (Expr(code),)
            if (not isinstance(fmt, str) or fmt[:1] not in "!><" or fmt[1:] not in sizes
                    or not isinstance(data, Buffer) or type(data.start) is not int
                    or data.stop != data.start + sizes[fmt[1:]]):
                raise Unsupported("unpack")
            order = range(data.start, data.stop)
            code = None
            for index in reversed(order) if fmt[0] == "<" else order:
                code = ["peek", index] if code is None else ["|", ["<<", code, 8], ["peek", index]]
            return (Expr(code),)
        if isinstance(node.func, ast.Name) and node.func.id == "super" and len(node.args) in (0, 2):
            packet = self.env.get("$self")
            owner = self.value(node.args[0]) if node.args else self.env.get("__class__")
            if isinstance(packet, Packet) and packet.cls and isinstance(owner, Class) and owner in packet.cls.mro():
                return Super(owner, packet)
            raise Unsupported("super")
        if isinstance(node.func, ast.Name) and node.func.id == "float" and [
                getattr(a, "value", None) for a in node.args] == ["inf"]:
            # Larger than any packet.
            return 1 << 40
        function = self.value(node.func)
        if function is None:
            raise Failure()
        if isinstance(function, tuple) and len(function) == 2 and isinstance(function[0], str):
            kind, target = function
            args = self.sequence(node.args)
            if kind == "get":
                return self.pick(target, args[0], args[1] if len(args) > 1 else None)
            if kind == "decoded" and len(args) in (1, 2) and isinstance(args[0], str):
                return FieldValue(target.fields[args[0]]) if args[0] in target.fields else (args + [None])[1]
            if kind == "getattr" and len(args) == 1 and isinstance(args[0], str):
                return self.attribute(target, args[0])
            if kind == "pair" and len(args) == 1 and args[0] in target.fields:
                return Handle(target.fields[args[0]]), FieldValue(target.fields[args[0]])
            if kind == "measure":
                return Expr(["wire", target.item["name"]])
            if kind == "same":
                return target
            if kind == "encode" and args in ([], ["ascii"], ["utf8"], ["utf-8"]):
                return target.encode()
            if kind == "keys" and not args:
                return list(target)
            if kind == "startswith" and len(args) == 1 and isinstance(args[0], bytes) and args[0]:
                code = None
                for index, byte in enumerate(args[0]):
                    test = ["==", ["peek", target.start + index], byte]
                    code = test if code is None else ["and", code, test]
                return Expr(["and", [">=", ["available"], target.start + len(args[0])], code])
            if kind == "builtin":
                return self.builtin(target, args, node)
            raise Unsupported("Call")
        if isinstance(function, Config):
            args = self.sequence(node.args)
            if function.path and function.path[-1] == "get" and len(function.path) >= 3 and args:
                default = args[1] if len(args) > 1 else None
                found = self.option(function.path[:-1] + (args[0],), None)
                if found is not None:
                    return found
                if default is None or type(default) not in (bool, int):
                    raise Unsupported("Untyped option")
                return Expr(["option", ".".join(map(str, function.path[1:-1] + (args[0],))), int(default)])
            raise Unsupported("Configuration call")
        if isinstance(function, Class):
            if not node.args and any(c.key == "config.ConfClass" for c in function.mro()):
                return Settings(function)
            if not node.args and [k.arg for k in node.keywords] == ["load"]:
                argument = self.value(node.keywords[0].value)
                if function.key == "packet.Raw" and isinstance(argument, Buffer) and (
                        argument.start, argument.stop) == (0, None):
                    return Instance(function)
            if len(node.args) >= 1:
                argument = self.value(node.args[0])
                if isinstance(argument, Buffer) and argument.start == 0 and argument.stop is None:
                    return Instance(function)
            if not node.args and not node.keywords and any(c.key == "packet.Packet" for c in function.mro()):
                return Defaults(function)
            raise Unsupported("Construction")
        if isinstance(function, Function) and getattr(function.node, "name", None) == "bytes_hex":
            source = self.value(node.args[0])
            if isinstance(source, Buffer) and source.start == 0 and source.stop == 2:
                return Hex(["|", ["<<", ["peek", 0], 8], ["peek", 1]])
            raise Unsupported("Hexadecimal text")
        if isinstance(function, Function) and getattr(function.node, "name", None) == "valid_net":
            source = self.value(node.args[0])
            if isinstance(source, FieldValue) and "when" in source.item and source.item["bits"] == 32:
                # Only the IPv4 form of this field is a network.
                return Expr(source.item["when"])
            raise Unsupported("Network text")
        if isinstance(function, Function) and getattr(function.node, "name", None) == "BER_id_dec":
            # Tags above 30 use more bytes. None of the dispatchers accept them.
            if self.fork("if", ["==", ["&", ["peek", 0], 31], 31]):
                raise Failure()
            return Expr(["peek", 0]), Opaque()
        if isinstance(function, Function):
            args = self.sequence([a for a in node.args if not isinstance(a, ast.Starred)
                                  or self.value(a.value) != ()])
            keywords = {}
            for k in node.keywords:
                if k.arg is None:
                    continue
                keywords[k.arg] = self.value(k.value)
            return self.call(function, args, keywords)
        raise Unsupported("Call")

    def builtin(self, name, args, node):
        if name == "type" and len(args) == 1 and isinstance(args[0], Context):
            return TypeOf(args[0].path)
        if name == "hasattr" and len(args) == 2 and isinstance(args[0], Context):
            return Expr(["context", *args[0].path])
        if name == "dict" and not args and not node.keywords:
            return {}
        if name == "globals" and not args:
            return Globals(self.module)
        if name == "hasattr" and len(args) == 2 and isinstance(args[0], Packet) and isinstance(args[1], str):
            return args[1] in args[0].fields or args[1] in args[0].declared
        if name == "getattr" and len(args) in (2, 3) and isinstance(args[1], str):
            if len(args) == 3 and isinstance(args[0], Packet) and args[1] not in args[0].fields and args[1] not in (
                    "underlayer", "parent"):
                raise Unsupported("Default attribute")
            return self.attribute(args[0], args[1])
        if name == "UUID" and len(args) == 1 and isinstance(args[0], str):
            return Identifier(uuid.UUID(args[0]).bytes)
        if name in ("raw", "bytes") and len(args) == 1 and isinstance(args[0], (Buffer, bytes)):
            return args[0]
        if name == "len" and len(args) == 1:
            if isinstance(args[0], Lookup):
                return Expr([args[0].table])
            if isinstance(args[0], Last) and args[0].count:
                # Only whether the list is empty matters.
                return Expr(["has", "$last"])
            code = self.length(args[0])
            return code if type(code) is int else Expr(code)
        if name == "ord" and len(args) == 1:
            value = args[0]
            if type(value) is int or isinstance(node.args[0], ast.Subscript) and isinstance(
                    self.value(node.args[0].value), Buffer) and not isinstance(node.args[0].slice, ast.Slice):
                # Indexing bytes already gives an integer, so Python 3 raises here.
                raise Failure()
            if isinstance(value, Buffer) and type(value.start) is int and value.stop == value.start + 1:
                return Expr(["peek", value.start])
            if isinstance(value, Expr):
                return value
            if isinstance(value, (bytes, str)) and len(value) == 1:
                return ord(value)
        if name in ("int", "bool") and len(args) == 1:
            value = args[0]
            if isinstance(value, Expr) and value.code is not None:
                return value if name == "int" else Expr(["!=", value.code, 0])
            if type(value) in (int, bool):
                return int(value)
        if name in ("min", "max") and len(args) == 2:
            if all(type(a) is int for a in args):
                return min(args) if name == "min" else max(args)
            return Expr([name, code_of(args[0]), code_of(args[1])])
        raise Unsupported(name)

    def call(self, function, args, keywords):
        node = function.node
        if function.module.name == "contrib.automotive.xcp.utils" and getattr(node, "name", None) in XCP:
            return Expr(XCP[node.name])
        if getattr(node, "name", None) == "determine_len" and function.module.name == "contrib.automotive.gm.gmlan":
            # Scapy leaves this setting unset, which selects the default size.
            return Expr(["==", ["option", "GMLAN.GMLAN_ECU_AddressingScheme", 0], args[-1]])
        args = list(function.bound) + list(args)
        env = dict(function.env)
        params = node.args
        if params.posonlyargs or params.kwonlyargs:
            raise Unsupported("Parameters")
        names = [a.arg for a in params.args]
        if len(args) > len(names) and not params.vararg:
            raise Unsupported("Too many arguments")
        defaults = dict(zip(names[len(names) - len(params.defaults):], params.defaults))
        for name, value in defaults.items():
            if name not in keywords and names.index(name) >= len(args):
                env[name] = function.module.evaluate(value)
        env.update(zip(names, args))
        env["__class__"] = function.owner
        if function.owner and function.owner.key == "packet.Packet" and node.name == "guess_payload_class":
            return BoundPayload()
        env["$self"] = args[0] if args else None
        env["$record"] = next((a.fields for a in args if isinstance(a, Packet)), self.env.get("$record", {}))
        env.update({k: v for k, v in keywords.items() if k in names})
        if any(n not in env for n in names):
            raise Unsupported("Missing argument")
        if params.kwarg:
            env[params.kwarg.arg] = {}
        if params.vararg:
            env[params.vararg.arg] = tuple(args[len(names):])
        inner = type(self)(function.module, env, self.decisions, self.depth + 1)
        if isinstance(node, ast.Lambda):
            return inner.value(node.body)
        try:
            inner.block(node.body)
        except Return as result:
            return result.value
        return None

    def block(self, body):
        for stmt in body:
            if isinstance(stmt, ast.Return):
                raise Return(None if stmt.value is None else self.value(stmt.value))
            if isinstance(stmt, ast.Assert):
                if not self.decide(self.value(stmt.test)):
                    raise Failure()
                continue
            if isinstance(stmt, ast.Pass) or (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)):
                continue
            if isinstance(stmt, ast.Raise):
                raise Failure()
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                called = ast.unparse(stmt.value.func).split(".")
                if called[0] == "warning" or called[0].startswith("log_"):
                    continue
            if isinstance(stmt, ast.Try) and not stmt.orelse and not stmt.finalbody:
                # A strict decoder rejects the inputs which reach the exception handlers.
                self.block(stmt.body)
                continue
            if isinstance(stmt, ast.If):
                self.block(stmt.body if self.decide(self.value(stmt.test)) else stmt.orelse)
            elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                self.env[stmt.targets[0].id] = self.value(stmt.value)
            elif (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Tuple)
                    and all(isinstance(t, ast.Name) for t in stmt.targets[0].elts)):
                value = self.value(stmt.value)
                if not isinstance(value, (tuple, list)) or len(value) != len(stmt.targets[0].elts):
                    raise Unsupported("Tuple assignment")
                self.env.update(zip((t.id for t in stmt.targets[0].elts), value))
            elif (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Attribute) and stmt.targets[0].attr == "name"
                    and isinstance(self.value(stmt.targets[0].value), Instance)):
                continue
            elif isinstance(stmt, ast.For) and not stmt.orelse and ast.unparse(stmt.iter).endswith(
                    "_ltp_payload_conditions.items()"):
                # Applications register payload types here. Scapy itself registers none.
                continue
            elif isinstance(stmt, ast.While) and "jumbo_len" in ast.unparse(stmt):
                # IPv6 jumbograms carried inside another record are rejected.
                raise Failure()
            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
                self.env[stmt.target.id] = self.value(ast.BinOp(stmt.target, stmt.op, stmt.value))
            elif isinstance(stmt, ast.FunctionDef):
                self.env[stmt.name] = Function(self.module, stmt, self.env)
            elif isinstance(stmt, ast.ImportFrom) and stmt.level == 0 and (stmt.module or "").startswith("scapy."):
                source = Module.load(stmt.module[6:])
                for alias in stmt.names:
                    if not source:
                        raise Unsupported("Local import")
                    self.env[alias.asname or alias.name] = source.lookup(alias.name)
            else:
                raise Unsupported(type(stmt).__name__)


class Registry:
    """A class dictionary filled by register_variant when each subclass is defined."""
    cache = {}

    @classmethod
    def find(cls, owner, name):
        key = owner.key, name
        if key not in cls.cache:
            hook = next((s for s in owner.node.body if isinstance(s, ast.FunctionDef)
                         and s.name == "register_variant"), None)
            uses = [n for n in ast.walk(owner.node) if isinstance(n, ast.Assign) and any(
                isinstance(t, ast.Subscript) and name in re.split(r"[.\[\]]", ast.unparse(t.value))
                for t in n.targets)]
            cls.cache[key] = cls.build(owner, name) if hook and uses else None
        if isinstance(cls.cache[key], Unsupported):
            raise cls.cache[key]
        return cls.cache[key]

    @classmethod
    def build(cls, owner, name):
        """Apply the hook in definition order, including later explicit calls with an identifier."""
        table = {}
        try:
            for module in sorted(filter(None, Module.cache.values()), key=lambda m: m is not owner.module):
                for node in module.tree.body:
                    if isinstance(node, ast.ClassDef):
                        target = Class(module, node)
                        if owner in target.mro():
                            cls.register(target, None, owner, name, table)
                    elif (isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
                            and isinstance(node.value.func, ast.Attribute)
                            and node.value.func.attr == "register_variant"):
                        target = module.evaluate(node.value.func.value)
                        if isinstance(target, Class) and owner in target.mro():
                            cls.register(target, module.evaluate(node.value.args[0]), owner, name, table)
        except Unsupported as error:
            return Unsupported(f"{name} changes at runtime ({error})")
        return table

    @classmethod
    def register(cls, target, given, owner, name, table):
        holder, hook = target.attribute("register_variant")
        variables = {"id": given, "ext_id": given}

        def value(node):
            """Read a class attribute, or the default of the field with that name."""
            if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
                return value(node.values[0]) or value(node.values[1])
            if isinstance(node, ast.Name) and node.id in variables:
                return variables[node.id]
            if isinstance(node, ast.Attribute):
                direct = node.attr != "default"
                attribute = node.attr if direct else getattr(node.value, "attr", None)
                place, stmt = target.attribute(attribute)
                if direct:
                    if isinstance(stmt, ast.Assign):
                        return place.module.evaluate(stmt.value)
                elif stmt is None or place.module.name == "packet":
                    return FIELD_DEFAULT(target, attribute)
                else:
                    # Packet_metaclass moves an attribute named after a field into that field's default.
                    return place.module.evaluate(stmt.value)
            raise Unsupported("Registration key")

        def run(body, holder):
            for stmt in body:
                if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
                    continue
                text = ast.unparse(stmt)
                if text == "super().register_variant()":
                    following = holder.mro()[1:]
                    parent = next((c for c in following if any(
                        isinstance(s, ast.FunctionDef) and s.name == "register_variant" for s in c.node.body)), None)
                    if parent is None:
                        raise Unsupported("Registration parent")
                    hook = next(s for s in parent.node.body if getattr(s, "name", None) == "register_variant")
                    run(hook.body, parent)
                elif isinstance(stmt, ast.Assign) and isinstance(stmt.targets[0], ast.Name):
                    variables[stmt.targets[0].id] = value(stmt.value)
                elif isinstance(stmt, ast.Assign) and isinstance(stmt.targets[0], ast.Subscript) and isinstance(
                        stmt.targets[0].value, ast.Attribute) and ast.unparse(stmt.value) == "cls":
                    if stmt.targets[0].value.attr == name:
                        key = value(stmt.targets[0].slice)
                        inner = stmt.targets[0].value
                        if isinstance(inner, ast.Subscript):
                            continue
                        if type(key) is int:
                            table[key] = target
                        elif key is not None:
                            raise Unsupported("Registration key type")
                elif (isinstance(stmt, ast.Assign) and isinstance(stmt.targets[0], ast.Subscript)
                        and isinstance(stmt.targets[0].value, ast.Subscript) and ast.unparse(stmt.value) == "cls"):
                    # RADIUS vendor values have a table of types for each vendor.
                    outer = stmt.targets[0].value
                    if outer.value.attr == name:
                        try:
                            keys = value(outer.slice), value(stmt.targets[0].slice)
                        except Unsupported:
                            # Shared base classes have no number.
                            continue
                        table.setdefault(keys[0], {})[keys[1]] = target
                elif isinstance(stmt, ast.If):
                    test = stmt.test
                    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
                        chosen = not value(test.operand)
                    elif isinstance(test, ast.Compare) and isinstance(test.ops[0], ast.NotIn):
                        known = table if test.comparators[0].attr == name else {}
                        chosen = value(test.left) not in known
                    elif isinstance(test, ast.Call) and ast.unparse(test.func) == "hasattr":
                        attribute = test.args[1].value
                        # A name listed only in __slots__ still exists as a class descriptor.
                        slots = any(attribute in ast.unparse(s.value) for c in target.mro() for s in c.node.body
                                    if isinstance(s, ast.Assign) and ast.unparse(s.targets[0]) == "__slots__")
                        chosen = target.attribute(attribute)[1] is not None or slots
                        if slots and target.attribute(attribute)[1] is None:
                            return
                    else:
                        raise Unsupported("Registration condition")
                    run(stmt.body if chosen else stmt.orelse, holder)
                else:
                    raise Unsupported("Registration statement")
        run(hook.body, holder)


def FIELD_DEFAULT(cls, name):
    raise Unsupported("Field defaults need the field reader")


class FieldList:
    """A lazily resolved fields_desc value from another class."""
    def __init__(self, owner, node):
        self.owner, self.node = owner, node


def explore(function, args, leaf, limit=20000):
    """Enumerate every branch of a callback, producing nested if and switch nodes."""
    budget = [limit]

    def visit(decisions):
        budget[0] -= 1
        if budget[0] < 0:
            raise Unsupported("Too many branches")
        try:
            pending = list(decisions)
            value = Evaluator(function.module, {}, pending).call(function, args, {})
        except Fork as fork:
            if len(decisions) >= 48:
                raise Unsupported("Deep branches")
            if fork.kind == "if":
                return ["if", fork.code, visit(decisions + [True]), visit(decisions + [False])]
            return ["switch", fork.code, {str(k): visit(decisions + [k]) for k in fork.keys},
                    visit(decisions + [None])]
        except Failure:
            return ["fail"]
        return leaf(value)

    return visit([])
