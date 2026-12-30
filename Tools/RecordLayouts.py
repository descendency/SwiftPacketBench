"""Translate variable, conditional and nested Scapy declarations into portable record layouts."""
import ast
import ipaddress
import json

if __package__:
    from .ScapyReplay import BITS, FIXED, LENGTHS, binary_field, length_field, scalar_field, scaled_field, uuid_field
    from . import SourceModel
    from .SourceModel import (Buffer, Class, Evaluator, Function, Instance, Last, Module, Opaque, Packet, Unsupported,
                              code_of, explore)
else:
    from ScapyReplay import BITS, FIXED, LENGTHS, binary_field, length_field, scalar_field, scaled_field, uuid_field
    import SourceModel
    from SourceModel import (Buffer, Class, Evaluator, Function, Instance, Last, Module, Opaque, Packet, Unsupported,
                             code_of, explore)

MAXIMUM = 1024
# Hooks which change bytes or decoded values before a record reaches its parent.
TRANSFORMS = ("pre_dissect", "post_dissect", "do_dissect", "dissect", "do_dissect_payload", "__new__")
TEXT = {"StrLenField", "XStrLenField", "StrLenFieldUtf16", "XLEStrLenField", "StrLenEnumField", "BoundStrLenField"}
WHOLE = {"StrField", "XStrField", "StrFieldUtf16", "StrEnumField"}
WRAPPERS = {"Emph", "ActionField"}


# Children which real Scapy always fails to read, so the decoder rejects them too.
UNREADABLE = {
    # Its length callback uses a field which does not exist.
    "contrib.pnio_rpc.PRAL_AlarmItem",
}
# Children whose layout comes from configuration. Their type is known and their bytes stay together.
UNDECODED = {"contrib.pnio.PNIORealTimeCyclicPDU"}
# Translated declarations without matching evidence from Scapy. They are exported as incomplete.
ABSTRACT = "Scapy cannot read this base class"
UNVERIFIED = {
    "contrib.pfcp.IE_Base": ABSTRACT, "contrib.pfcp.IE_Compound": ABSTRACT, "contrib.pnio_rpc.BlockHeader": ABSTRACT,
    "contrib.pnio_rpc.PNIORealTimeAcyclicPDUHeader": ABSTRACT, "layers.radius._RadiusAttrHexStringVal": ABSTRACT,
    "layers.radius._RadiusAttrIPv4AddrVal": ABSTRACT, "layers.radius._RadiusAttrIntEnumVal": ABSTRACT,
    "contrib.pnio_rpc.NDRData": ABSTRACT,
    "layers.radius._RadiusAttrIntValue": ABSTRACT,
    "layers.dcerpc.NDRSerialization1Header": "Scapy recurses without a payload",
    "contrib.stun.STUNXorMappedAddress": "Scapy requires a STUN parent",
    "contrib.opc_da.OBJREF_HANDLER": "Scapy reads past an unbounded child",
    "contrib.opc_da.OBJREF_STANDARD": "Scapy reads past an unbounded child",
    "layers.tls.keyexchange.ServerECDHExplicitPrimeParams": "Scapy reads past an unbounded child",
    "layers.dot11.Dot11EltEHTOperation": "Scapy reads a different extension header",
}


# Methods which only copy bytes elsewhere, or whose effect a special reader describes.
HANDLED = {("layers.tls.handshake_sslv2.SSLv2ClientMasterKey", "pre_dissect"),
           ("layers.smb.NETLOGON_SAM_LOGON_RESPONSE_EX", "pre_dissect"),
           ("contrib.gxrp.GARP_ATTRIBUTE", "do_dissect"), ("contrib.oam.OAM_TEST_TLV", "do_dissect"),
           ("layers.dot11.Dot11Elt", "pre_dissect")}


class FieldCall:
    """A field constructor whose arguments have been read but not run."""
    def __init__(self, cls, args, keywords):
        self.cls, self.args, self.keywords = cls, args, keywords


class FieldEvaluator(Evaluator):
    """Keep unsupported list elements as boundaries so earlier fields remain usable."""
    def soft(self, node):
        try:
            return self.value(node)
        except Unsupported as error:
            return error

    def on_List(self, node):
        result = []
        for element in node.elts:
            value = self.soft(element)
            if isinstance(element, ast.Starred):
                value = self.soft(element.value)
                if isinstance(value, (list, tuple)):
                    result.extend(value)
                    continue
                value = Unsupported("Unknown star expression")
            result.append(value)
        return result

    def on_Tuple(self, node):
        return tuple(self.on_List(node))

    def on_ListComp(self, node):
        """Repeat a field expression for each item of a known list."""
        loop = node.generators[0]
        items = self.value(loop.iter)
        if len(node.generators) != 1 or loop.ifs or not isinstance(loop.target, ast.Name) or not isinstance(
                items, (list, tuple)) or len(items) > 256:
            raise Unsupported("List comprehension")
        return [type(self)(self.module, {**self.env, loop.target.id: item}, self.decisions, self.depth).soft(node.elt)
                for item in items]

    def on_BinOp(self, node):
        if isinstance(node.op, ast.Add):
            left = self.value(node.left)
            if isinstance(left, list):
                right = self.soft(node.right)
                return left + (right if isinstance(right, list) else [Unsupported("Unknown list")])
        return super().on_BinOp(node)

    def member(self, cls, name, packet):
        if name == "fields_desc":
            return declared(cls)
        try:
            return super().member(cls, name, packet)
        except Unsupported:
            owner, stmt = cls.attribute(name)
            if not isinstance(stmt, ast.Assign):
                raise
            # The value can use names set earlier in the class body.
            return owner.module.evaluate(stmt.value, class_names(owner, stmt))

    def on_Call(self, node):
        function = self.soft(node.func)
        if isinstance(function, Function) and getattr(function.node, "name", None) == "NDRRecursiveClass":
            target = self.module.lookup(self.value(node.args[0]))
            target = Class(target.module, target.node)
            target.recursive = True
            return target
        if isinstance(function, Class) and is_field(function):
            if any(k.arg is None for k in node.keywords):
                raise Unsupported("Unpacked arguments")
            return FieldCall(function, self.on_List(ast.List(elts=node.args)),
                             {k.arg: self.soft(k.value) for k in node.keywords})
        return super().on_Call(node)


# Names, constants and helper functions all resolve through the same field-aware evaluator.
Module.evaluate = lambda self, node, env=None: FieldEvaluator(self, env or {}).value(node)


def field_default(cls, name):
    for call in declared(cls):
        while isinstance(call, FieldCall) and call.args and isinstance(call.args[0], FieldCall):
            call = call.args[0]
        if isinstance(call, FieldCall) and call.args and call.args[0] == name:
            value = call.args[1] if len(call.args) > 1 else call.keywords.get("default")
            if isinstance(value, Unsupported):
                raise value
            return value
    raise Unsupported(f"Unknown field {name}")


SourceModel.FIELD_DEFAULT = field_default


def is_field(cls):
    return any(c.key in ("fields.Field", "fields._FieldContainer") or c.key.endswith(".XCPEndiannessField")
               for c in cls.mro())


def struct_field(name, fmt):
    """Describe a single struct format exactly as Field reads it."""
    if not isinstance(fmt, str) or not fmt:
        return None
    order, code = (fmt[0], fmt[1:]) if fmt[0] in "@=<>!" else ("!", fmt)
    if order in "@=" and code not in ("H", "h", "I", "i"):
        return None
    # Native integers use the byte order of the little-endian machines which capture them.
    order = "<" if order in "@=" else order
    if code.endswith("s") and (code[:-1].isdigit() or code == "s"):
        return binary_field(name, int(code[:-1] or 1))
    if code in ("f", "d"):
        return dict(binary_field(name, 4 if code == "f" else 8), _opaque=True)
    item = length_field(name, order + code.upper())
    if item and code.islower():
        item["signed"] = True
    return item


def class_names(owner, stmt):
    """Nested classes and constants which the class body can use before its field list."""
    result = {}
    for node in owner.node.body[:owner.node.body.index(stmt)]:
        if isinstance(node, ast.ClassDef):
            outer = f"{owner.outer}.{owner.node.name}" if owner.outer else owner.node.name
            result[node.name] = Class(owner.module, node, outer)
        elif isinstance(node, ast.FunctionDef) and [
                getattr(d, "id", None) for d in node.decorator_list] in ([], ["staticmethod"]):
            result[node.name] = Function(owner.module, node, owner=owner)
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                result[node.targets[0].id] = owner.module.evaluate(node.value, dict(result))
            except Unsupported:
                continue
    return result


def declared(cls, active=None):
    """Expand fields_desc like Packet_metaclass, including packet classes used as elements."""
    active = active or []
    if cls in active:
        raise Unsupported("Recursive field list")
    owner, stmt = cls.attribute("fields_desc")
    if not isinstance(stmt, ast.Assign):
        raise Unsupported("Missing field list")
    registered = SourceModel.lltd_types(owner.node)
    if not registered and any(c.node.decorator_list for c in cls.mro()[:cls.mro().index(owner) + 1]):
        raise Unsupported("Decorated class")
    if not hasattr(owner, "_declared"):
        value = owner.module.evaluate(stmt.value, class_names(owner, stmt))
        if not isinstance(value, (list, tuple)):
            raise Unsupported("Dynamic field list")
        value = list(value)
        for other in owner.node.body[owner.node.body.index(stmt) + 1:]:
            if isinstance(other, ast.AugAssign) and getattr(other.target, "id", None) == "fields_desc":
                more = owner.module.evaluate(other.value)
                if not isinstance(other.op, ast.Add) or not isinstance(more, (list, tuple)):
                    raise Unsupported("Dynamic field list")
                value.extend(more)
            elif not isinstance(other, (ast.FunctionDef, ast.ClassDef)) and any(
                    isinstance(n, ast.Name) and n.id == "fields_desc" for n in ast.walk(other)):
                raise Unsupported("Field list changes in the class body")
        if registered:
            # The decorator puts the attribute type before the declared fields.
            value = declared(owner.module.lookup("LLTDAttribute"))[:1] + value
        result = []
        for item in value:
            if isinstance(item, Class):
                try:
                    result.extend(declared(item, active + [cls]))
                    continue
                except Unsupported as error:
                    item = error
            result.append(item)
        owner._declared = result
    replaced = {t.id for s in cls.node.body if isinstance(s, ast.Assign) for t in s.targets if isinstance(t, ast.Name)}
    # A class attribute named after a conditional field replaces it with the field inside.
    return [c.args[0] if isinstance(c, FieldCall) and c.cls.node.name == "ConditionalField" and c.args and isinstance(
        c.args[0], FieldCall) and c.args[0].args and isinstance(c.args[0].args[0], str)
        and c.args[0].args[0] in replaced else c for c in owner._declared]


def simplify(node):
    """Turn an explored callback into one expression."""
    if isinstance(node, list) and node and node[0] == "switch":
        code = simplify(node[3])
        if len(node[2]) > 64:
            raise Unsupported("Large table")
        for key, value in reversed(list(node[2].items())):
            code = ["if", ["==", node[1], int(key)], simplify(value), code]
        return code
    if isinstance(node, list) and node and node[0] == "if" and len(node) == 4:
        return ["if", node[1], simplify(node[2]), simplify(node[3])]
    return node


def condition(value):
    """A callback result used only for its truth."""
    return 0 if value in (None, b"", "") else code_of(value)


def expression(function, packet, leaf=code_of):
    if not isinstance(function, Function):
        raise Unsupported("Unknown callback")
    if getattr(function.node, "name", None) == "_isUTF16" and function.module.name == "layers.smb":
        return smb_unicode()
    return simplify(explore(function, [packet], leaf, 512))


def smb_unicode():
    """SMB strings follow the Unicode bit of the header below them."""
    code = 0
    for path in (["underlayer", "underlayer"], ["underlayer"]):
        test = ["!=", ["&", ["context", *path, "Flags2"], 0x8000], 0]
        code = ["if", ["is", *path, "layers.smb.SMB_Header"], test, code]
    return code


def rounded(value):
    return value.ceiling if isinstance(value, SourceModel.Fraction) else code_of(value)


def lift(code):
    """Rewrite an expression for use inside a list element."""
    if isinstance(code, str):
        return ["context", "parent", code]
    if not isinstance(code, list):
        return code
    if code[0] == "context":
        return ["context", "parent", *code[1:]]
    if code[0] == "is":
        return ["is", "parent", *code[1:]]
    if code[0] in ("option", "peek", "fail"):
        return code
    if code[0] in ("default", "size", "wire", "has", "path", "position", "available", "total", "offset", "within",
                   "find", "same", "earlier", "at"):
        raise Unsupported("List element length")
    return [code[0]] + [lift(item) for item in code[1:]]


def compact(tree):
    """Replace a chain of tests on one value with a table."""
    if "if" in tree:
        value = tree["if"][1] if isinstance(tree["if"], list) and tree["if"][0] == "==" else None
        cases, rest = {}, tree
        while value is not None and "if" in rest and rest["if"][:2] == ["==", value] and type(rest["if"][2]) is int:
            cases.setdefault(str(rest["if"][2]), compact(rest["then"]))
            rest = rest["else"]
        if len(cases) > 1:
            return dict(switch=value, cases=cases, default=compact(rest))
        return {"if": tree["if"], "then": compact(tree["then"]), "else": compact(tree["else"])}
    if "switch" in tree:
        return dict(tree, cases={k: compact(v) for k, v in tree["cases"].items()}, default=compact(tree["default"]))
    return tree


def unchanged(function):
    """Whether a hook only checks its input and returns the same bytes."""
    name = function.args.args[-1].arg
    for node in ast.walk(function):
        if isinstance(node, ast.Return) and getattr(node.value, "id", None) != name:
            return False
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node.id == name:
            return False
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store) and node.attr != "s_len":
            return False
    return True


def exported(field):
    result = {k: v for k, v in field.items() if not k.startswith("_")}
    if "members" in result:
        result["members"] = [exported(f) for f in result["members"]]
    return result


def packet_bindings(modules, guesses):
    """Find classes with bound payloads. Their trailing bytes may contain another record."""
    bound = {}
    for name in modules:
        module = Module.load(name)
        loops = {}
        for loop in ast.walk(module.tree):
            if isinstance(loop, ast.For):
                loops.update((node, loop) for node in ast.walk(loop))
        # Bindings inside a function count only when the module calls it while loading.
        called = {getattr(s.value.func, "id", None) for s in module.tree.body
                  if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call)}
        dormant = {node for f in ast.walk(module.tree) if isinstance(f, ast.FunctionDef)
                   and f.name not in called for node in ast.walk(f)}
        for node in ast.walk(module.tree):
            if not isinstance(node, ast.Call) or node in dormant:
                continue
            name = getattr(node.func, "id", getattr(node.func, "attr", None))
            if name in {"bind_layers", "bind_bottom_up"} and node.args:
                try:
                    value = module.evaluate(node.args[0])
                except Unsupported:
                    continue
                if not isinstance(value, Class):
                    continue
                try:
                    padding = module.evaluate(node.args[1]).key == "packet.Padding" and len(node.args) == 2
                except (Unsupported, AttributeError, IndexError):
                    padding = False
                rows = guesses.setdefault(value, [])
                if node in loops:
                    try:
                        rows.extend(binding(module, node, env) for env in rounds(module, loops[node]))
                    except Unsupported as error:
                        rows.append(error)
                else:
                    rows.append(binding(module, node))
                bound[value] = padding and not node.keywords and bound.get(value, True)
    return bound


def rounds(module, loop):
    """The names set by each round of a loop over known items."""
    source = loop.iter
    called = getattr(source, "func", None)
    if getattr(called, "id", None) == "range":
        items = list(range(*[module.evaluate(a) for a in source.args]))
    elif getattr(called, "attr", None) == "items" and not source.args:
        items = list(module.evaluate(called.value).items())
    else:
        items = module.evaluate(source)
    if not isinstance(items, (list, tuple)) or len(items) > 1024:
        raise Unsupported("Binding loop")
    result = []
    for item in items:
        names = [loop.target] if isinstance(loop.target, ast.Name) else loop.target.elts
        env = dict(zip((n.id for n in names), [item] if isinstance(loop.target, ast.Name) else item))
        for stmt in loop.body:
            if isinstance(stmt, ast.Assign) and isinstance(stmt.targets[0], ast.Name):
                env[stmt.targets[0].id] = module.evaluate(stmt.value, env)
        result.append(env)
    return result


def binding(module, node, env=None):
    """Read the field values and class of one bind_layers call."""
    try:
        upper = module.evaluate(node.args[1], env)
        fields = {}
        for extra in node.args[2:]:
            fields.update(module.evaluate(extra, env))
        for keyword in node.keywords:
            if keyword.arg is None:
                fields.update(module.evaluate(keyword.value, env))
            else:
                fields[keyword.arg] = module.evaluate(keyword.value, env)
        return fields, upper
    except (Unsupported, IndexError, TypeError, ValueError) as error:
        return Unsupported(f"Unknown binding ({error})")


if __package__:
    from . import CustomReaders, NDRRecords
else:
    import CustomReaders
    import NDRRecords


class Translator(NDRRecords.NDRTranslator, CustomReaders.CustomReaders):
    def __init__(self, modules):
        self.modules = modules
        self.guesses = {}
        self.bound = packet_bindings(modules, self.guesses)
        self.ndr_contained = NDRRecords.contained(modules)
        self.failed = {}
        self.types = {}
        self.active = {}
        self.assumed = set()

    @staticmethod
    def declared(cls):
        return declared(cls)

    # Field constructors

    def arguments(self, call, handler):
        """Follow simple custom initializers until the supported base field."""
        order = call.cls.mro()
        args, keywords = list(call.args), dict(call.keywords)
        owner, init = call.cls.attribute("__init__")
        for level in range(8):
            if init is None:
                raise Unsupported("Missing initializer")
            names = [a.arg for a in init.args.args[1:]]
            if len(args) > len(names) and not init.args.vararg:
                raise Unsupported("Field arguments")
            bound = {}
            defaults = init.args.defaults
            for name, value in zip(names[len(names) - len(defaults):], defaults):
                try:
                    if isinstance(value, ast.Name) and value.id not in owner.module.names:
                        value = owner.attribute(value.id)[1].value
                    bound[name] = owner.module.evaluate(value)
                except (Unsupported, AttributeError):
                    bound[name] = Unsupported("Unknown default")
            bound.update(zip(names, args))
            if level == 0:
                first = bound = dict(bound)
            for key, value in keywords.items():
                if key.startswith("endianness") and any(c.node.name == "_EPacketField" for c in order):
                    continue
                if key not in names and not init.args.kwarg:
                    raise Unsupported(f"Unknown argument {key}")
                bound[key] = value
            if order.index(owner) >= order.index(handler) and (names or not init.args.vararg):
                return {**{k: v for k, v in first.items() if k not in bound}, **bound}
            targets = [n for n in ast.walk(init) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                       and n.func.attr == "__init__"]
            direct = [s.value for s in init.body if isinstance(s, ast.Expr) and s.value in targets]
            if len(targets) != len(direct):
                raise Unsupported("Custom field initializer")
            # A class with two bases initializes both. Follow the one which reads the bytes.
            direct = [n for n in direct if len(targets) == 1 or handler.node.name == getattr(
                n.func.value, "id", None)]
            if len(direct) != 1:
                raise Unsupported("Custom field initializer")
            target = direct[0]
            rest = args[len(names):]
            extra = {k: v for k, v in bound.items() if k not in names}
            for node in ast.walk(init):
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                    bound[node.id] = Unsupported("Computed argument")
            evaluator = FieldEvaluator(owner.module, bound)
            args = []
            for argument in target.args:
                if isinstance(argument, ast.Starred):
                    if not init.args.vararg or getattr(argument.value, "id", None) != init.args.vararg.arg:
                        raise Unsupported("Unpacked arguments")
                    args.extend(rest)
                else:
                    args.append(evaluator.soft(argument))
            keywords = {k.arg: evaluator.soft(k.value) for k in target.keywords if k.arg is not None}
            if any(k.arg is None for k in target.keywords):
                keywords.update(extra)
            receiver = target.func.value
            if isinstance(receiver, ast.Call) and getattr(receiver.func, "id", None) == "super":
                following = order[order.index(owner) + 1:]
            else:
                base = evaluator.value(receiver)
                if not isinstance(base, Class):
                    raise Unsupported("Unknown field base")
                args = args[1:]
                following = base.mro()
            owner, init = next(((c, s) for c in following for s in c.node.body
                                if isinstance(s, ast.FunctionDef) and s.name == "__init__"), (None, None))
            if owner is None or owner not in order:
                raise Unsupported("Missing initializer")
        raise Unsupported("Nested initializers")

    def field(self, call, state, last):
        if isinstance(call, Unsupported):
            raise call
        if not isinstance(call, FieldCall):
            raise Unsupported("Unknown field")
        if self.ndr_handler(call):
            return self.ndr(call, state, last)
        custom = False
        order = call.cls.mro()
        reader = call.cls.attribute("getfield")[0]
        for cls in order:
            method = None
            if cls.module.name == "fields" and cls.node.name in ("NetBIOSNameField", "XLEStrLenField"):
                custom = True
            if cls.module.name == "fields" and reader and reader.module.name != "fields" and order.index(
                    reader) > order.index(cls):
                # The byte reader comes from a later base class.
                continue
            if cls.module.name == "fields":
                method = self.standard(cls.node.name)
            else:
                method = {"layers.dns.DNSStrField": self.domain,
                          "layers.inet6.IP6ListField": self.addresses,
                          "contrib.automotive.xcp.utils.XCPEndiannessField": self.configured_order,
                          "contrib.rtps.common_types.EField": self.selected_order,
                          "contrib.pfcp.ExtraDataField": self.element_tail,
                          "contrib.openflow.OFPacketField": self.enclosed,
                          "contrib.openflow3.OFPacketField": self.enclosed,
                          "contrib.dicom.DICOMElementField": self.tagged,
                          "contrib.dicom.DICOMUSField": self.tagged,
                          "contrib.dicom.DICOMULField": self.tagged,
                          "contrib.pfcp.Int40Field": self.forty_bits,
                          "contrib.ethercat.LEBitField": self.low_bits,
                          "contrib.ethercat.LEBitEnumField": self.low_bits,
                          "contrib.http2.AbstractUVarIntField": self.prefix_integer,
                          "contrib.scada.iec104.iec104_fields.LEThreeBytesField": self.reversed_bytes,
                          "layers.tls.handshake.ThreeBytesLenField": self.three_bytes,
                          "layers.inet6._PhantomAutoPadField": self.phantom,
                          "contrib.http2.HPackMagicBitField": self.magic,
                          "contrib.sdnv.SDNV2": self.variable_integer,
                          "layers.quic.QuicVarIntField": self.variable_integer}.get(cls.key)
                method = method or self.custom_reader(cls.key)
            if method:
                bound = self.arguments(call, cls)
                bound["$reader"], bound["$call"] = call.cls, call
                fields = method(cls.node.name, bound, state, last)
                for item in fields:
                    if custom and any(k in item for k in ("type", "choose")) and "_converted" not in item:
                        raise Unsupported(f"Custom record reader {call.cls.node.name}")
                    if custom and not item.pop("_converted", False):
                        item["_opaque"] = True
                return fields
            names = {s.name for s in cls.node.body if isinstance(s, ast.FunctionDef)}
            if "getfield" in names:
                raise Unsupported(f"Custom reader {cls.node.name}")
            if cls.module.name != "fields" or cls.node.name in ("UTCTimeField", "FixedPointField", "MultiFlagsField"):
                custom = custom or bool(names & {"m2i", "i2h", "any2i"})
        raise Unsupported(f"Field type {call.cls.node.name}")

    def standard(self, kind):
        if kind in WRAPPERS:
            return self.wrapper
        if kind in TEXT:
            return self.text
        if kind in WHOLE:
            return self.whole
        table = {"BitLenField": self.byte_integer, "StrStopField": self.stopped,
                 "TrailerField": self.trailer, "FCSField": self.trailer,
                 "ConditionalField": self.conditional, "MultipleTypeField": self.multiple, "PadField": self.padded,
                 "MayEnd": self.ending, "PacketField": self.packet, "PacketLenField": self.packet,
                 "PacketListField": self.packets, "FieldListField": self.values, "StrNullField": self.terminated,
                 "StrNullFieldUtf16": self.terminated, "MultiEnumField": self.enumerated, "NBytesField": self.bytewise,
                 "ReversePadField": self.aligned, "BitExtendedField": self.variable_integer,
                 "IPPrefixField": self.routed_prefix, "IP6PrefixField": self.routed_prefix,
                 "Field": self.enumerated, "UUIDEnumField": self.scalar}
        if kind in table:
            return table[kind]
        if (kind in BITS or kind in FIXED or kind in LENGTHS or kind in (
                "FixedPointField", "UUIDField", "ScalingField", "BitScalingField", "BitMultiEnumField",
                "MultiFlagsField")
                or scalar_field("x", kind)):
            return self.scalar
        return None

    @staticmethod
    def name(bound):
        name = bound.get("name")
        if not isinstance(name, str) or not name or name.startswith("$"):
            raise Unsupported("Field name")
        return name

    def scalar(self, kind, bound, state, last):
        name = self.name(bound)
        item = None
        if kind in FIXED:
            size = bound.get("length")
            if type(size) is int:
                item = binary_field(name, size)
            elif size is None:
                return self.text(kind, bound, state, last)
        elif kind in LENGTHS:
            item = length_field(name, bound.get("fmt"))
            if item and isinstance(bound.get("fmt"), str) and bound["fmt"][-1:].islower():
                item = None
            fmt = bound.get("fmt")
            if item is None and isinstance(fmt, str) and fmt[-1:] in "bhiq":
                item = length_field(name, fmt.upper())
                if item:
                    item["signed"] = True
        elif kind in BITS or kind in ("FixedPointField", "BitMultiEnumField", "MultiFlagsField"):
            item = self.bits(name, bound)
            if isinstance(item, list):
                return item
        elif kind in ("UUIDField", "UUIDEnumField"):
            item = uuid_field(name, bound.get("uuid_fmt"))
        elif kind == "BitScalingField":
            item = self.bits(name, dict(size=bound.get("size")))
            item["scale"] = dict(factor=bound.get("scaling", 1), offset=bound.get("offset", 0),
                                 unit=bound.get("unit", ""))
        elif kind == "ScalingField":
            item = scaled_field(name, bound.get("fmt"), bound.get("scaling"), bound.get("offset"), bound.get("unit"))
        else:
            item = scalar_field(name, kind)
        if not item:
            raise Unsupported(f"Field arguments {kind}")
        item["_default"] = bound.get("default")
        if kind == "FlagsField":
            names = bound.get("names")
            if isinstance(names, (str, list)) and all(isinstance(n, str) for n in names):
                names = {1 << i: n for i, n in enumerate(names)}
            if isinstance(names, dict):
                item["_flags"] = {n: mask for mask, n in names.items() if isinstance(n, str) and type(mask) is int}
        return [item]

    def bits(self, name, bound):
        size = bound.get("size", bound.get("length"))
        if isinstance(size, Function):
            size = SourceModel.explore(size, [None], lambda value: value)
        total, end = bound.get("tot_size", 0), bound.get("end_tot_size", 0)
        if type(size) is not int or type(total) is not int or type(end) is not int or total > 0 or end > 0 or not size:
            raise Unsupported("Bit width")
        width = abs(size)
        if width > 64 and size > 0 and not total and width < 128:
            # Two numbers hold a value which does not fit in one.
            low = dict(name=name + ".low", bits=64)
            if end < -1:
                low["_endSwap"] = -end
            return [dict(name=name + ".high", bits=width - 64, _wide=name), low]
        if width > 64:
            if size < 0 or total or end or width % 8 or width > 524280:
                raise Unsupported("Bit width")
            return dict(name=name, bits=width, binary=True, _opaque=True, _integer=True)
        item = dict(name=name, bits=width)
        if size < 0 and (width % 8 or total or end):
            if total or width >= 16:
                raise Unsupported("Bit order")
            # Scapy only reverses groups of whole bytes, so this size reads like a positive one.
        elif size < 0:
            if width > 8:
                item["littleEndian"] = True
        elif total < -1:
            # The whole byte group is reversed before its first bit is read.
            item["swap"] = -total
        if end < -1:
            item["_endSwap"] = -end
        return item

    def wrapper(self, kind, bound, state, last):
        return self.field(bound.get("fld"), state, last)

    def bytewise(self, kind, bound, state, last):
        size = bound.get("sz")
        if type(size) is not int or not 1 <= size <= 65535:
            raise Unsupported("Byte count")
        if size > 8:
            return [dict(name=self.name(bound), bits=size * 8, binary=True, _opaque=True)]
        return [dict(name=self.name(bound), bits=size * 8, _opaque=True)]

    def enumerated(self, kind, bound, state, last):
        item = struct_field(self.name(bound), bound.get("fmt"))
        if not item:
            raise Unsupported("Struct format")
        item["_default"] = bound.get("default")
        return [item]

    def size(self, function, state, leaf=code_of):
        code = expression(function, state, leaf)
        if code == ["fail"] or type(code) is int and not 0 <= code <= 65535:
            raise Unsupported("Constant length")
        return code

    def three_bytes(self, kind, bound, state, last):
        return [dict(name=self.name(bound), bits=24, _default=bound.get("default"))]

    def forty_bits(self, kind, bound, state, last):
        return [dict(name=self.name(bound), bits=40, _default=bound.get("default"))]

    def low_bits(self, kind, bound, state, last):
        size = bound.get("size")
        if type(size) is not int or size < 1:
            raise Unsupported("Bit width")
        if size > 64:
            if size % 8 or size > 524280:
                raise Unsupported("Bit width")
            return [dict(name=self.name(bound), bits=size, binary=True, _opaque=True)]
        return [dict(name=self.name(bound), bits=size, lsbFirst=True, _default=bound.get("default"))]

    def prefix_integer(self, kind, bound, state, last):
        size = bound.get("size")
        if type(size) is not int or not 1 <= size <= 8:
            raise Unsupported("Integer prefix")
        return [dict(name=self.name(bound), bits=size, varint="prefix", _converted=True)]

    def reversed_bytes(self, kind, bound, state, last):
        return [dict(name=self.name(bound), bits=24, littleEndian=True)]

    def phantom(self, kind, bound, state, last):
        # This marker only controls building. It never occupies wire bytes.
        return []

    def magic(self, kind, bound, state, last):
        fields = self.scalar("BitField", bound, state, last)
        if type(bound.get("default")) is not int:
            raise Unsupported("Magic value")
        fields[0]["require"] = bound["default"]
        return fields

    def variable_integer(self, kind, bound, state, last):
        form = {"QuicVarIntField": "quic", "SDNV2": "big", 7: "msb", 0: "lsb"}.get(
            kind if kind in ("QuicVarIntField", "SDNV2") else bound.get("extension_bit"))
        if not form:
            raise Unsupported("Variable integer")
        return [dict(name=self.name(bound), bits=64, varint=form)]

    def element_tail(self, kind, bound, state, last):
        # The stored length excludes the four bytes holding the element type and length.
        if [f["name"] for f in list(state.fields.values())[:2]] != ["ietype", "length"]:
            raise Unsupported("Element boundary")
        return [dict(name=self.name(bound), bits=0, binary=True,
                     lengthExpr=["-", ["+", "length", 4], ["position"]])]

    def enclosed(self, kind, bound, state, last):
        openflow = Module.load("contrib.openflow" if state.cls.module.name == "contrib.openflow"
                               else "contrib.openflow3").lookup("OpenFlow")
        name, raw = self.name(bound), self.record(Module.load("packet").lookup("Raw"))
        # Scapy keeps a message without a whole header as bytes.
        return [dict(name=name, bits=0, **self.target(openflow), when=[">=", ["-", ["total"], ["position"]], 4],
                     alternative=True,
                     lengthExpr=["|", ["<<", ["peek", 2], 8], ["peek", 3]]),
                dict(name=name, bits=0, choose=dict(type=raw), remaining=True, alternative=True, _filled=True)]

    def tagged(self, kind, bound, state, last):
        members = [dict(name="group", bits=16, littleEndian=True), dict(name="element", bits=16, littleEndian=True),
                   dict(name="length", bits=32, littleEndian=True),
                   dict(name="value", bits=0, binary=True, lengthExpr="length")]
        return [dict(name=self.name(bound), bits=0, members=members, _element=True)]

    def aligned(self, kind, bound, state, last):
        align, fill = bound.get("align"), bound.get("padwith")
        if type(align) is not int or not 1 <= align <= 65535 or not (
                fill is None or isinstance(fill, bytes) and len(fill) == 1):
            raise Unsupported("Padding")
        fields = self.field(bound.get("fld"), state, last)
        always = self.padded_group(fields)
        pad = dict(name="$pad_" + fields[0]["name"], bits=0, binary=True,
                   lengthExpr=["%", ["-", 0, ["position"]], align])
        if fill not in (None, b"\0"):
            pad["fill"] = fill[0]
        if "when" in fields[0] and not always:
            pad["when"] = fields[0]["when"]
        return [pad] + fields

    @staticmethod
    def padded_group(fields):
        """One field, or alternatives of which exactly one is always present."""
        if len(fields) == 1:
            return False
        if not fields or len({f["name"] for f in fields}) != 1 or not all(
                f.get("alternative") for f in fields) or "when" in fields[-1]:
            raise Unsupported("Padded field group")
        return True

    def text(self, kind, bound, state, last):
        item = dict(name=self.name(bound), bits=0, binary=True)
        source = bound.get("length_from")
        # Scapy reads nothing when it has no length.
        item["lengthExpr"] = 0 if source is None else self.size(source, state)
        return [item]

    def whole(self, kind, bound, state, last):
        item = dict(name=self.name(bound), bits=0, binary=True)
        remain = bound.get("remain", 0)
        if type(remain) is not int or remain < 0:
            raise Unsupported("Trailing size")
        if remain:
            item["lengthExpr"] = ["-", ["available"], remain]
        elif last:
            item["remaining"] = True
        elif state.cls.key == "layers.zigbee.ZigbeeSecurityHeader":
            # Scapy moves the final bytes into the next field after reading everything.
            level = code_of(SourceModel.FieldValue(state.fields["nwk_seclevel"]))
            size = ["if", ["in", level, 1, 5], 4, ["if", ["in", level, 2, 6], 8, ["if", ["in", level, 3, 7], 16, 0]]]
            item["lengthExpr"] = ["max", ["-", ["available"], size], 0]
        else:
            raise Unsupported("Unbounded field before another field")
        return [item]

    def terminated(self, kind, bound, state, last):
        item = dict(name=self.name(bound), bits=0, binary=True, nullTerminated=True)
        if kind.endswith("Utf16"):
            item["unit"] = 2
        return [item]

    def domain(self, kind, bound, state, last):
        item = dict(name=self.name(bound), bits=0, binary=True, labels=True, _opaque=True)
        if bound.get("length_from") is not None:
            item["lengthExpr"] = self.size(bound["length_from"], state)
        return [item]

    def conditional(self, kind, bound, state, last):
        code = expression(bound.get("cond"), state, condition)
        if type(code) is int and not code:
            return []
        # A greedy conditional field can precede fields that are absent in the same branch.
        fields = self.field(bound.get("fld"), state, True)
        if type(code) is int:
            return fields
        for item in fields:
            item["when"] = ["and", code, item["when"]] if "when" in item else code
        return fields

    def multiple(self, kind, bound, state, last):
        choices, default = bound.get("flds"), bound.get("dflt")
        if not isinstance(choices, list):
            raise Unsupported("Field choices")
        # A default can take every byte when the fields after it only follow the other choices.
        last = last or state.cls is not None and state.cls.key == "layers.hsrp.HSRPv2"
        result, groups = [], []
        for choice in choices:
            if isinstance(choice, Unsupported) or not isinstance(choice, tuple) or len(choice) < 2:
                raise Unsupported("Field choice")
            condition = choice[1][0] if isinstance(choice[1], tuple) else choice[1]
            groups.append(self.conditional(kind, dict(fld=choice[0], cond=condition), state, last))
            result.extend(groups[-1])
            if result and "when" not in result[-1]:
                break
        else:
            # A default which takes every byte only leaves nothing for later fields to read.
            plain = isinstance(default, FieldCall) and default.cls.node.name == "StrField"
            groups.append(self.field(default, state, last or plain))
            result.extend(groups[-1])
        if len({f["name"].removeprefix("$pad_") if hasattr(str, "removeprefix") else f["name"].replace(
                "$pad_", "", 1) for f in result}) != 1:
            result = self.separate(choices, groups, state)
        for item in result:
            item["alternative"] = True
        return result

    @staticmethod
    def separate(choices, groups, state):
        """Choices which add different fields exclude each other explicitly."""
        if len(choices) != 1 or len(groups) != 2:
            raise Unsupported("Padded or renamed field choices")
        condition = choices[0][1][0] if isinstance(choices[0][1], tuple) else choices[0][1]
        code = ["not", expression(condition, state, SourceModel.code_of)]
        for item in groups[1]:
            item["when"] = ["and", code, item["when"]] if "when" in item else code
        return groups[0] + groups[1]

    def padded(self, kind, bound, state, last):
        align, fill = bound.get("align"), bound.get("padwith")
        if type(align) is not int or not 1 <= align <= 65535 or not (
                fill is None or isinstance(fill, bytes) and len(fill) == 1):
            raise Unsupported("Padding")
        fields = self.field(bound.get("fld"), state, last)
        if fields and fields[0].get("list") and fields[0].get("remaining"):
            # The list leaves nothing to skip.
            return fields
        always = self.padded_group(fields)
        pad = dict(name="$pad_" + fields[0]["name"], bits=0, binary=True,
                   lengthExpr=["%", ["-", 0, ["wire", fields[0]["name"]]], align])
        if fill not in (None, b"\0"):
            pad["fill"] = fill[0]
        if "when" in fields[0] and not always:
            pad["when"] = fields[0]["when"]
        return fields + [pad]

    def trailer(self, kind, bound, state, last):
        """A value read from the end of the packet. The payload lies before it."""
        inner = bound.get("fld")
        if kind == "FCSField":
            field = Class(Module.load("fields"), Module.load("fields").names["Field"])
            inner = FieldCall(field, list(bound["$call"].args), dict(bound["$call"].keywords))
        fields = self.field(inner, state, False)
        if len(fields) != 1 or fields[0]["bits"] % 8 or not set(fields[0]) <= {
                "name", "bits", "littleEndian", "signed"} | {k for k in fields[0] if k.startswith("_")}:
            raise Unsupported("Structured trailer")
        fields[0]["_trailer"] = True
        return fields

    @staticmethod
    def trailing(fields):
        """Place the payload before the trailers. Scapy reads the outermost trailer first."""
        last = [f for f in fields if f.pop("_trailer", False)]
        if not last:
            return fields
        head = fields[:-len(last)]
        if last != fields[-len(last):] or any(f.get("mayEnd") for f in head):
            raise Unsupported("Trailer before another field")
        size = sum(f["bits"] for f in last) // 8
        payload = dict(name="$payload", bits=0, binary=True, _trailed=True,
                       lengthExpr=["max", ["-", ["available"], size], 0])
        return head + [payload] + last[::-1]

    def ending(self, kind, bound, state, last):
        fields = self.field(bound.get("fld"), state, last)
        if not fields:
            raise Unsupported("Optional end")
        fields[-1]["mayEnd"] = True
        return fields

    def reorder(self, call, order, state, last):
        fields = self.field(call, state, last)
        for item in fields:
            if item.get("uuidOrder"):
                item["uuidOrder"] = "mixed" if order == "<" else "network"
            elif item.get("binary") and "lengthExpr" in item:
                # Byte order only affects numbers.
                continue
            elif any(k in item for k in ("binary", "members", "type", "choose", "list", "swap")):
                raise Unsupported("Byte order of a structured field")
            elif item["bits"] % 8 == 0:
                item.pop("littleEndian", None)
                if order == "<" and item["bits"] > 8:
                    item["littleEndian"] = True
            else:
                raise Unsupported("Byte order of a bit field")
        return fields

    def ordered(self, call, little, state, last):
        if type(little) is int:
            return self.reorder(call, "<" if little else ">", state, last)
        fields = []
        for order, code in (("<", little), (">", None)):
            for item in self.reorder(call, order, state, last):
                if code is not None:
                    item["when"] = ["and", code, item["when"]] if "when" in item else code
                item["alternative"] = True
                fields.append(item)
        if len({f["name"] for f in fields}) != 1:
            raise Unsupported("Grouped byte order")
        return fields

    def configured_order(self, kind, bound, state, last):
        return self.ordered(bound.get("fld"), ["!=", ["option", "XCP.byte_order", 1], 1], state, last)

    def selected_order(self, kind, bound, state, last):
        order, source = bound.get("endianness"), bound.get("endianness_from")
        if state.cls:
            little = self.remote_order(state.cls)
            if little is not None:
                return self.ordered(bound.get("fld"), little, state, last)
        if source is not None:
            if not isinstance(source, Function):
                raise Unsupported("Byte order callback")

            def leaf(value):
                # Struct treats network order as big-endian.
                if value not in ("<", ">", "!"):
                    raise Unsupported("Byte order")
                return int(value == "<")
            return self.ordered(bound.get("fld"), simplify(explore(source, [state], leaf, 64)), state, last)
        if order is None:
            return self.field(bound.get("fld"), state, last)
        if order not in ("<", ">"):
            raise Unsupported("Byte order")
        return self.reorder(bound.get("fld"), order, state, last)

    def bounds(self, item, bound, state, last):
        # Scapy gives length_from precedence when both callbacks are present.
        for key in ("length_from", "count_from"):
            source = bound.get(key)
            if isinstance(source, Unsupported):
                raise source
            if isinstance(source, Function) and isinstance(source.node, ast.Lambda) and isinstance(
                    source.node.body, ast.Constant) and source.node.body.value is None:
                bound = dict(bound, **{key: None})
        if bound.get("length_from") is not None:
            # Without a length Scapy reads the rest of the packet.
            item["lengthExpr"] = self.size(bound["length_from"], state,
                                           lambda v: ["available"] if v is None else code_of(v))
        elif bound.get("count_from") is not None:
            item["countExpr"] = self.size(bound["count_from"], state, rounded)
        elif last:
            item["remaining"] = True
        else:
            raise Unsupported("Unbounded list before another field")
        item["list"] = True
        return [item]

    def values(self, kind, bound, state, last):
        element = bound.get("field")
        if isinstance(element, FieldCall):
            # List elements are commonly unnamed.
            keywords = {k: v for k, v in element.keywords.items() if k != "name"}
            if element.args and isinstance(element.args[0], FieldCall):
                element = self.renamed(element, "value")
            else:
                element = FieldCall(element.cls, ["value"] + element.args[1:], keywords)
        inner = self.field(element, state, False)
        if len(inner) == 2 and inner[0]["name"].startswith("$pad_") and inner[0]["lengthExpr"][0] == "%" and (
                "type" in inner[1]) and "when" not in inner[0]:
            # Every element is aligned from the start of the packet.
            inner[0]["lengthExpr"] = ["%", ["-", 0, ["within"]], inner[0]["lengthExpr"][2]]
            return self.bounds(dict(name=self.name(bound), bits=0, members=inner), bound, state, last)
        if len(inner) == 2 and inner[1]["name"].startswith("$pad_") and not any("when" in f for f in inner):
            # The last element can end without its padding.
            inner[1]["lengthExpr"] = ["min", inner[1]["lengthExpr"], ["available"]]
            return self.bounds(dict(name=self.name(bound), bits=0, members=inner), bound, state, last)
        for item in inner:
            for key in ("when", "lengthExpr", "countExpr"):
                if key in item:
                    item[key] = lift(item[key])
        if len(inner) == 1 and set(inner[0]) <= {"name", "bits", "_default"} and 0 < inner[0]["bits"] < 8:
            return self.packed(inner[0]["bits"], bound, state)
        if not inner or len(inner) != 1:
            raise Unsupported("List element")
        if inner[0].get("bits", 0) % 8 or any(k in inner[0] for k in ("when", "alternative", "swap")):
            raise Unsupported("List element")
        return self.bounds(dict(name=self.name(bound), bits=0, members=inner), bound, state, last)

    def packed(self, width, bound, state):
        """Small values which share bytes are grouped by byte."""
        count = self.size(bound.get("count_from"), state) if bound.get("count_from") is not None else None
        if type(count) is not int or 8 % width or count * width % 8:
            raise Unsupported("List element")
        members = [dict(name=f"value{index}", bits=width) for index in range(8 // width)]
        return [dict(name=self.name(bound), bits=0, members=members, list=True, countExpr=count * width // 8,
                     _packed=True)]

    def addresses(self, kind, bound, state, last):
        item = dict(name=self.name(bound), bits=0, members=[dict(name="value", bits=128, binary=True)])
        return self.bounds(item, bound, state, last)

    # Records

    def packet(self, kind, bound, state, last):
        item = dict(name=self.name(bound), bits=0)
        item.update(self.converted(bound, state) or self.target(bound.get("pkt_cls", bound.get("cls")), state))
        if kind == "PacketLenField":
            item["lengthExpr"] = self.size(bound.get("length_from"), state)
        return [item]

    def packets(self, kind, bound, state, last):
        if bound.get("max_count") is not None and type(bound["max_count"]) is not int:
            raise Unsupported("List limit")
        item = dict(name=self.name(bound), bits=0)
        following = bound.get("next_cls_cb")
        if following is not None:
            if not isinstance(following, Function):
                raise Unsupported("List callback")
            item["choose"] = self.dispatch(following, successor=True, state=state)
            if '"$last"' in json.dumps(item["choose"]):
                item["_chained"] = True
            # The callback overrides count_from and decides when to stop.
            return self.bounds(item, dict(bound, count_from=None), state, True)
        item.update(self.converted(bound, state) or self.target(bound.get("pkt_cls"), state))
        return self.bounds(item, bound, state, last)

    def converted(self, bound, state):
        """Translate an m2i method which selects a child from earlier fields or its first bytes."""
        reader = bound.get("$reader")
        owner, method = reader.attribute("m2i") if reader else (None, None)
        if owner is None or owner.module.name == "fields":
            return None
        if owner.key == "contrib.rtps.common_types._EPacketField":
            return dict(self.target(bound.get("pkt_cls", bound.get("cls")), state), _converted=True)
        receiver = SourceModel.Receiver(bound.get("pkt_cls", bound.get("cls")), bound)
        tree = self.dispatch(Function(owner.module, method, bound=[receiver, state]))
        return dict(choose=tree, _converted=True)

    def target(self, value, state=None):
        if isinstance(value, Class) and self.ndr_class(value) and not (
                state and state.cls and self.ndr_class(state.cls)):
            raise Unsupported("NDR stream inside another packet")
        if isinstance(value, Class) and value.key == "contrib.openflow3.OXMID":
            return dict(choose=self.match_types(identifier=True))
        tree = self.dispatch(value, state=state)
        return dict(type=tree["type"]) if set(tree) == {"type"} else dict(choose=tree)

    def dispatch(self, value, direct=False, depth=0, successor=False, state=None):
        if depth > 4:
            raise Unsupported("Nested dispatch")
        if isinstance(value, Instance):
            value = value.cls
        if isinstance(value, Class):
            hook = next((s for s in value.node.body if isinstance(s, ast.FunctionDef)
                         and s.name == "dispatch_hook"), None)
            if value.key == "layers.smb.NETLOGON":
                return self.logon_message(value)
            if hook is None or direct:
                return dict(type=self.record(value))
            function, constructed = Function(value.module, hook, bound=[value]), False
        elif isinstance(value, Function):
            function, constructed = value, True
        else:
            raise Unsupported("Unknown record type")

        def leaf(result):
            if successor and isinstance(result, Function) and isinstance(result.node, ast.Lambda) and isinstance(
                    result.node.body, ast.Call) and any(isinstance(a, ast.Starred) for a in result.node.body.args):
                # A constructor whose extra arguments only change how the record is shown.
                result = Evaluator(result.module, dict(result.env)).value(result.node.body.func)
            if successor:
                return dict(stop=True) if result is None else self.dispatch(result, depth=depth + 1)
            if constructed and result is None:
                # Scapy cannot read a field whose reader returns nothing.
                return dict(fail=True)
            if not constructed and isinstance(result, str):
                # Scapy cannot build a packet from a class name.
                return dict(fail=True)
            if constructed and not isinstance(result, Instance) or not constructed and not isinstance(result, Class):
                raise Unsupported("Dispatcher result")
            return self.dispatch(result, direct=not constructed, depth=depth + 1)

        def convert(node):
            if isinstance(node, dict):
                return node
            if node == ["fail"]:
                return dict(fail=True)
            if node[0] == "if":
                then, other = convert(node[2]), convert(node[3])
                return then if then == other else {"if": node[1], "then": then, "else": other}
            cases = {k: convert(v) for k, v in node[2].items()}
            return dict(switch=node[1], cases=cases, default=convert(node[3]))
        arguments = [state or Opaque(), Last(count=True), Last(), Buffer()] if successor else [Buffer()]
        parameters = [a.arg for a in function.node.args.args]
        if constructed and state is not None and parameters[1:2] == ["_parent"]:
            arguments.append(state)
        return convert(explore(function, arguments, leaf))

    def record(self, cls):
        """Register a complete child type, allowing recursive references."""
        key = cls.key
        if key in self.failed:
            raise Unsupported(self.failed[key])
        if key in self.types:
            return key
        if key in self.active:
            self.assumed.add(key)
            return key
        if key in UNREADABLE:
            self.types[key] = [dict(name="$unreadable", bits=0, binary=True, lengthExpr=["fail"])]
            return key
        if key in UNDECODED:
            self.types[key] = [dict(name="$undecoded", bits=0, binary=True, remaining=True)]
            return key
        self.active[key] = True
        try:
            encoded = any(c.key == "asn1packet.ASN1_Packet" for c in cls.mro())
            for hook in TRANSFORMS:
                owner, stmt = cls.attribute(hook)
                if hook == "pre_dissect" and owner and unchanged(stmt):
                    continue
                if owner and owner.key == "layers.smb2._SMB2_Payload":
                    # Compounded commands follow the first one. They stay together as payload bytes.
                    continue
                if hook == "post_dissect" and key == "layers.radius.RadiusAttr_EAP_Message":
                    # Scapy joins long EAP messages split over several attributes. The records stay separate here.
                    continue
                if hook == "post_dissect" and key == "layers.smb2.SMB2_Create_Context":
                    # Only the class of the data changes. The reader keeps that data as bytes.
                    continue
                if (key, hook) in HANDLED or owner and (owner.key, hook) in HANDLED:
                    continue
                if encoded and owner and owner.module.name == "asn1packet":
                    continue
                if stmt is not None and owner.module.name not in ("packet", "base_classes") and (
                        owner.key != "layers.dcerpc._NDRPacket"):
                    raise Unsupported(f"{key} transforms its bytes")
            fields, complete, reason = ([self.encoded_value(key)], True, None) if encoded else self.layout(cls)
            if not complete:
                raise Unsupported(f"{key} is incomplete ({reason})")
            trailed = any(f.get("_trailed") for f in fields)
            presence = next((f["when"] for f in fields if f.get("_trailed") and "when" in f), None)
            rest = [] if trailed and presence is None else self.tail(cls, fields)
            if presence is not None and rest:
                # Without the trailer every following byte belongs to the payload.
                rest = [dict(f, when=["not", presence], alternative=True) for f in rest]
                fields = [dict(f, alternative=True) if f.get("_trailed") else f for f in fields]
            self.types[key] = fields + rest
            return key
        except Unsupported as error:
            self.failed[key] = str(error)
            raise
        finally:
            del self.active[key]

    def tail(self, cls, fields):
        """Describe which trailing bytes a child keeps as its payload."""
        if any(c.key == "layers.smb2._SMB2_Payload" for c in cls.mro()):
            return [dict(name="$payload", bits=0, binary=True, remaining=True)]
        if cls.key == "contrib.gxrp.GARP_ATTRIBUTE":
            # The application is known from the destination address several layers below.
            return [dict(name="$payload", bits=0, binary=True,
                         lengthExpr=["min", ["max", ["-", "len", 2], 0], ["available"]])]
        packet = Packet(fields, cls)
        owner, hook = cls.attribute("extract_padding")
        payload = dict(name="$payload", bits=0, binary=True)
        padding = Module.load("packet").lookup("Padding")
        whole = lambda v: isinstance(v, Buffer) and v.start == 0 and v.stop is None

        def leaf(value):
            if not isinstance(value, tuple) or len(value) != 2:
                raise Unsupported("Padding hook")
            data, rest = value
            if data in (b"", "", None) and whole(rest):
                return 0
            if whole(data) and rest in (None, b"", ""):
                return ["available"]
            if (isinstance(data, Buffer) and isinstance(rest, Buffer) and data.start == 0 and rest.stop is None
                    and data.stop is not None):
                size, start = code_of(data.stop), code_of(rest.start)
                if size == start:
                    return ["min", ["max", size, 0], ["available"]]
            raise Unsupported("Padding hook")

        size = simplify(explore(Function(owner.module, hook, bound=[packet], owner=owner), [Buffer()], leaf, 256))
        if size == 0:
            return []
        try:
            return self.plain_tail(cls, packet, payload, size, padding)
        except Unsupported as plain:
            if str(plain) == "Bounded padding":
                raise
        tree = self.payload_type(cls, packet)
        item = dict(name="$payload", bits=0, choose=compact(tree))
        return [dict(item, remaining=True) if size == ["available"] else dict(item, lengthExpr=size)]

    def payload_type(self, cls, packet):
        """Translate the class chosen for bytes after a record."""
        padding = Module.load("packet").lookup("Padding")

        def selected(value):
            if isinstance(value, SourceModel.BoundPayload):
                return ["bound"]
            if value == padding:
                return dict(stop=True)
            if value is None:
                # Scapy keeps the payload as bytes when no class is given.
                value = Module.load("packet").lookup("Raw")
            if isinstance(value, str) and cls.module.name == "layers.inet6":
                # The ICMPv6 tables hold class names until the module has loaded.
                value = cls.module.lookup(value) if value in cls.module.names else Module.load(
                    "packet").lookup("Raw")
            if not isinstance(value, Class):
                raise Unsupported("Typed payload")
            return self.undecoded(value)

        def convert(node):
            if isinstance(node, dict):
                return node
            if node == ["bound"]:
                return self.bound_payload(cls, packet, convert)
            if node == ["fail"]:
                return dict(fail=True)
            if node[0] == "if":
                then, other = convert(node[2]), convert(node[3])
                return then if then == other else {"if": node[1], "then": then, "else": other}
            return dict(switch=node[1], cases={k: convert(v) for k, v in node[2].items()}, default=convert(node[3]))
        owner, method = cls.attribute("guess_payload_class")
        return convert(explore(Function(owner.module, method, bound=[packet], owner=owner), [Buffer()], selected))

    def bound_payload(self, cls, packet, convert):
        """Follow Packet.guess_payload_class: the first binding whose values match wins."""
        owner, method = cls.attribute("default_payload_class")

        def selected(value):
            if value == Module.load("packet").lookup("Padding"):
                return dict(stop=True)
            if isinstance(value, str) and cls.module.name == "layers.inet6":
                # The ICMPv6 tables hold class names until the module has loaded.
                value = cls.module.lookup(value) if value in cls.module.names else Module.load(
                    "packet").lookup("Raw")
            if not isinstance(value, Class):
                raise Unsupported("Typed payload")
            return self.undecoded(value)
        result = convert(explore(Function(owner.module, method, bound=[packet], owner=owner), [Buffer()], selected))
        opaque = lambda v: self.undecoded(v) if isinstance(v, (Class, Function)) else selected(v)
        rows = [row for c in cls.mro() for row in self.guesses.get(c, [])]
        if len(rows) > 256:
            raise Unsupported("Many bound payloads")
        for row in reversed(rows):
            if isinstance(row, Unsupported):
                raise row
            values, upper = row
            if any(name not in packet.fields for name in values):
                # Scapy skips a binding whose field does not exist.
                continue
            code = 1
            for name, value in values.items():
                field = SourceModel.FieldValue(packet.fields[name])
                if isinstance(value, str) and packet.fields[name]["bits"] == 48 and field.code is None:
                    test = SourceModel.Evaluator(None, {"$record": packet.fields}).leading(
                        field, bytes.fromhex(value.replace(":", ""))).code
                    code = test if code == 1 else ["and", code, test]
                    continue
                if isinstance(value, str) and packet.fields[name]["bits"] == 48:
                    value = int(value.replace(":", ""), 16)
                if isinstance(value, str) and packet.fields[name]["bits"] == 32 and value.count(".") == 3:
                    value = int(ipaddress.IPv4Address(value))
                if type(value) is not int:
                    raise Unsupported("Bound payload value")
                test = ["==", code_of(SourceModel.FieldValue(packet.fields[name])), value]
                code = test if code == 1 else ["and", code, test]
            chosen = opaque(upper)
            result = chosen if code == 1 else {"if": code, "then": chosen, "else": result}
        return result

    def undecoded(self, cls):
        """A bound payload. A class without a translation keeps its name and its bytes together."""
        padding = Module.load("packet").lookup("Padding")
        if cls == padding:
            return dict(stop=True)
        try:
            return self.dispatch(cls)
        except Unsupported:
            if isinstance(cls, Function):
                raise
            key = cls.key
            if key not in self.types:
                self.types[key] = [dict(name="$undecoded", bits=0, binary=True, remaining=True)]
            return dict(type=key)

    def plain_tail(self, cls, packet, payload, size, padding):
        """Payloads which stay as bytes or always become padding."""
        guess, method = cls.attribute("guess_payload_class")
        default, fallback = cls.attribute("default_payload_class")
        kinds = [self.bound[c] for c in cls.mro() if c in self.bound]
        if kinds and all(kinds) and guess.module.name == "packet" and size == ["available"]:
            return []
        bound = bool(kinds)
        for candidate, stmt in ((guess, method), (default, fallback)):
            if candidate.module.name == "packet":
                continue
            if candidate is default and bound:
                break
            if not isinstance(stmt, ast.FunctionDef):
                raise Unsupported("Payload hook")

            def selected(value):
                if value == padding:
                    return 1
                raise Unsupported("Typed payload")
            explore(Function(candidate.module, stmt, bound=[packet], owner=candidate), [Buffer()], selected, 256)
            if size != ["available"]:
                raise Unsupported("Bounded padding")
            return []
        if bound:
            raise Unsupported(f"{cls.key} has a bound payload")
        return [dict(payload, remaining=True) if size == ["available"] else dict(payload, lengthExpr=size)]

    def layout(self, cls):
        """Translate as many byte-aligned fields as possible."""
        fields = self.special(cls)
        if fields:
            return fields, True, None
        fields, complete, reason = self.read_fields(cls)
        if cls.key == "layers.smb2.SMB2_Create_Context":
            # Scapy picks the data class from the name after reading every field.
            for item in fields:
                if item["name"] == "Buffer.Data":
                    item.pop("type", None)
                    item.update(binary=True, _opaque=True)
        return fields, complete, reason

    @staticmethod
    def vacant(call):
        """A field which never reads anything."""
        source = call.keywords.get("length_from") if isinstance(call, FieldCall) else None
        return isinstance(source, Function) and isinstance(source.node, ast.Lambda) and isinstance(
            source.node.body, ast.Constant) and source.node.body.value == 0

    def read_fields(self, cls):
        calls = declared(cls)
        framed = cls.key == "layers.dcerpc.DceRpc5"
        if framed:
            # Its trailers are located by the fragment and authentication sizes.
            calls = calls[:-3]
        if len(calls) > MAXIMUM:
            raise Unsupported("Too many fields")
        fields, end, pending = [], 0, 0
        ended = swap = dynamic = False
        reason = None
        all_names = {c.args[0] for c in calls if isinstance(c, FieldCall) and c.args and isinstance(c.args[0], str)}
        later = self.following(calls, cls)
        pointers = {self.target_name(c) for c in calls if isinstance(c, FieldCall) and self.is_pointer(c)}
        for index, call in enumerate(calls):
            try:
                state = Packet(fields, cls)
                state.declared = all_names
                state.later = later
                state.pointers = pointers
                added = self.field(call, state, all(map(self.vacant, calls[index + 1:])))
                for item in added:
                    same = [f for f in fields if f["name"] == item["name"]]
                    if same and not (item.get("alternative") and same[-1].get("alternative") and same[-1] in added
                                     or "when" in item and all("when" in f for f in same)):
                        raise Unsupported(f"Duplicate field {item['name']}")
                    if ended:
                        item["_afterEnd"] = True
                    ended = ended or bool(item.get("mayEnd"))
                    width = item["bits"]
                    scalar = not any(k in item for k in ("binary", "members", "type", "choose"))
                    if pending and (not scalar or item.get("littleEndian") or item.get("swap")):
                        raise Unsupported("Unaligned field")
                    item.pop("_endSwap", None)
                    swap = swap or bool(item.get("swap"))
                    if scalar and width % 8 and ("when" in item or item.get("alternative")):
                        # Alignment depends on the values, so the decoder checks it for each record.
                        dynamic, pending = True, 0
                    if scalar and not dynamic:
                        pending = (pending + width) % 8
                    fields.append(item)
            except Unsupported as error:
                reason = str(error)
                break
            if not pending and not dynamic:
                end = len(fields)
        if pending and reason is None:
            reason = "Incomplete byte"
        elif reason is None:
            try:
                fields = self.remote_header(fields) if framed else self.trailing(fields)
                end = len(fields)
            except Unsupported as error:
                return [], False, str(error)
        elif any(f.get("_trailer") for f in fields[:end]):
            end = 0
        return fields[:end], reason is None, reason

    def run(self, classes):
        """Repeat until recursive types no longer depend on an incomplete declaration."""
        known = {}
        while True:
            self.types, self.assumed, self.active = {}, set(), {}
            self.failed = dict(known)
            result = {}
            for cls in classes:
                try:
                    fields, complete, reason = self.layout(cls)
                except Unsupported as error:
                    fields, complete, reason = [], False, str(error)
                result[cls.key] = fields, complete, reason
            broken = {k: self.failed.get(k, "Incomplete recursion") for k in self.assumed if k not in self.types}
            if broken.keys() <= known.keys():
                break
            known.update(broken)
        return result


def names(fields):
    return {f["name"] for f in fields if not f["name"].startswith("$") and not f.get("_part")}


def catalog(modules):
    """Return record layouts, referenced types and the reason each partial declaration stopped."""
    classes = []
    for name in modules:
        module = Module.load(name)
        for node in module.tree.body:
            if isinstance(node, ast.ClassDef) and any(
                    isinstance(s, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "fields_desc"
                                                      for t in s.targets) for s in node.body):
                classes.append(Class(module, node))
    translator = Translator(modules)
    layouts, reasons = {}, {}
    for key, (fields, complete, reason) in translator.run(classes).items():
        if complete and key in UNVERIFIED:
            complete, reason = False, UNVERIFIED[key]
        if fields or complete:
            layouts[key] = dict(complete=complete, fields=fields)
        if not complete:
            reasons[key] = reason
    return layouts, translator.types, reasons


def document(layouts, types, source):
    """Remove translation notes and unused types from the portable JSON."""
    needed, queue = set(), [f for layout in layouts.values() for f in layout["fields"]]
    while queue:
        field = queue.pop()
        queue.extend(field.get("members", []))
        for name in targets(field):
            if name not in needed:
                needed.add(name)
                queue.extend(types[name])
    return dict(version=7, source=source,
                headers={k: dict(v, fields=[exported(f) for f in v["fields"]]) for k, v in layouts.items()},
                types={k: [exported(f) for f in types[k]] for k in sorted(needed)})


def targets(field):
    """List every record type a field can select."""
    def walk(tree):
        if "type" in tree:
            return {tree["type"]}
        if "if" in tree:
            return walk(tree["then"]) | walk(tree["else"])
        if "switch" in tree:
            return set().union(walk(tree["default"]), *map(walk, tree["cases"].values()))
        return set()
    if "choose" in field:
        return walk(field["choose"])
    return {field["type"]} if "type" in field else set()
