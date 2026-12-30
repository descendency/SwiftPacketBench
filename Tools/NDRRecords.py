"""Translate Scapy's DCE/RPC NDR fields, including pointers, arrays and unions, into record layouts.

The transfer syntax and byte order are named options, so one layout covers NDR32, NDR64 and both byte orders.
Nested NDR values are flattened. A pointer called Name adds Name.referent_id, and an array adds Name.max_count.
"""
import ast

if __package__:
    from . import RecordLayouts, SourceModel
    from .SourceModel import Class, Function, Module, Packet, Unsupported, code_of, explore
else:
    import RecordLayouts
    import SourceModel
    from SourceModel import Class, Function, Module, Packet, Unsupported, code_of, explore

NDR64 = ["option", "NDR.ndr64", 0]
BIG = ["option", "NDR.big_endian", 0]
BASE = "layers.dcerpc."
PACKETS = {"NDRPacketField", "_NDRPacketField", "_NDRPacketListField", "NDRConfPacketListField",
           "NDRVarPacketListField", "NDRConfVarPacketListField"}


def both(condition, item):
    item["when"] = ["and", condition, item["when"]] if "when" in item else condition
    return item


def sized(narrow, wide):
    return narrow if narrow == wide else ["if", NDR64, wide, narrow]


def pad(name, align):
    if tuple(align) == (1, 1):
        return []
    return [dict(name="$pad_" + name, bits=0, binary=True,
                 lengthExpr=["%", ["-", 0, ["offset"]], sized(*align)])]


def integer(name, formats, align, part=False, default=None):
    """Return the padding and every width and byte order of an aligned integer."""
    choices = [(formats[0], None)] if formats[0] == formats[1] else [(formats[1], NDR64), (formats[0], None)]
    fields = []
    for code, wide in choices:
        orders = [("<", ["not", BIG]), (">", None)]
        if code in "bBfd":
            orders = [("<", None)]
        for order, test in orders:
            item = RecordLayouts.struct_field(name, order + code)
            if not item:
                raise Unsupported("NDR integer")
            for condition in (test, wide):
                if condition:
                    both(condition, item)
            item.update(_always=True, _default=default)
            if part:
                item["_part"] = True
            fields.append(item)
    if len(fields) > 1:
        for item in fields:
            item["alternative"] = True
    return pad(name, align) + fields


def contained(modules):
    """Find structures whose deferred pointers are handled by an enclosing field."""
    result = set()
    for name in modules:
        module = Module.load(name)
        for node in ast.walk(module.tree):
            if isinstance(node, ast.Call) and getattr(node.func, "id", None) in PACKETS:
                target = node.args[2] if len(node.args) > 2 else next(
                    (k.value for k in node.keywords if k.arg == "pkt_cls"), None)
                try:
                    value = module.evaluate(target) if target is not None else None
                except Unsupported:
                    continue
                if isinstance(value, Class) and not hasattr(value, "recursive"):
                    result.add(value)
    return result


class NDRTranslator:
    """Field handlers mixed into the record translator."""
    def ndr_handler(self, call):
        if not call.cls.module.name == "layers.dcerpc":
            return None
        kinds = {c.node.name for c in call.cls.mro()}
        for kind, handler in (("NDRFullPointerField", self.ndr_pointer), ("NDRUnionField", self.ndr_union),
                              ("NDRPacketField", self.ndr_packet), ("_NDRConfField", self.ndr_array),
                              ("_NDRVarField", self.ndr_array), ("NDRFieldListField", self.ndr_array),
                              ("NDRInt3264EnumField", self.ndr_scalar), ("NDRIntEnumField", self.ndr_scalar),
                              ("NDRInt3264Field", self.ndr_scalar), ("_NDREnumField", self.ndr_scalar),
                              ("_NDRField", self.ndr_scalar), ("NDRByteField", self.ndr_scalar),
                              ("NDRSignedByteField", self.ndr_scalar), ("NDRAlign", self.ndr_align)):
            if kind in kinds:
                return handler
        return None

    @staticmethod
    def ndr_class(cls):
        return any(c.key == BASE + "_NDRPacket" for c in cls.mro())

    @staticmethod
    def constant(cls, name):
        owner, stmt = cls.attribute(name)
        if not isinstance(stmt, ast.Assign):
            raise Unsupported(f"Unknown {name}")
        return owner.module.evaluate(stmt.value)

    @staticmethod
    def argument(call, index, name, default=None):
        value = call.args[index] if len(call.args) > index else call.keywords.get(name, default)
        if isinstance(value, Unsupported):
            raise value
        return value

    def ndr_name(self, call):
        name = self.argument(call, 0, "name")
        if not isinstance(name, str) or not name or name.startswith("$"):
            raise Unsupported("Field name")
        return name

    def following(self, calls, cls):
        """Describe later integers that a deferred value can use as its size."""
        result = {}
        if self.ndr_class(cls):
            for call in calls:
                if isinstance(call, RecordLayouts.FieldCall) and self.ndr_handler(call) == self.ndr_scalar:
                    try:
                        item = self.ndr_scalar(call, None, False)[-1]
                    except Unsupported:
                        continue
                    result[item["name"]] = item
        return result

    def renamed(self, call, name):
        """Name the innermost field, which can sit behind several pointers."""
        inner = call.args[0] if call.args else None
        inner = self.renamed(inner, name) if isinstance(inner, RecordLayouts.FieldCall) else name
        return RecordLayouts.FieldCall(call.cls, [inner] + call.args[1:], call.keywords)

    def ndr(self, call, state, last):
        if state.cls is None or not self.ndr_class(state.cls):
            raise Unsupported("NDR stream inside another packet")
        handler = self.ndr_handler(call)
        if handler is None:
            return self.field(call, state, last)
        return handler(call, state, last)

    def ndr_scalar(self, call, state, last):
        name = self.ndr_name(call)
        kinds = {c.node.name for c in call.cls.mro()}
        default = call.args[1] if len(call.args) > 1 else None
        if "NDRIntEnumField" in kinds:
            # Scapy always reads this enum in little-endian order.
            return pad(name, (4, 4)) + [dict(name=name, bits=32, littleEndian=True, _default=default)]
        if kinds & {"NDRInt3264EnumField", "_NDREnumField"}:
            return integer(name, ("H", "I"), (2, 4), default=default)
        if "NDRInt3264Field" in kinds:
            return integer(name, self.constant(call.cls, "FMTS"), (4, 8), default=default)
        if "NDRByteField" in kinds or "NDRSignedByteField" in kinds:
            code = "b" if "NDRSignedByteField" in kinds else "B"
            return integer(name, (code, code), (1, 1), default=default)
        code = self.constant(call.cls, "FMT")
        return integer(name, (code, code), self.constant(call.cls, "ALIGN"), default=default)

    def ndr_align(self, call, state, last):
        inner, align = self.argument(call, 0, "fld"), self.argument(call, 1, "align")
        if not isinstance(inner, RecordLayouts.FieldCall) or not isinstance(align, (tuple, list)) or len(align) != 2:
            raise Unsupported("NDR alignment")
        fields = self.ndr(inner, state, last)
        return pad(self.ndr_name(inner) + ".start", align) + fields

    def ndr_pointer(self, call, state, last):
        inner = self.argument(call, 0, "fld")
        if not isinstance(inner, RecordLayouts.FieldCall):
            raise Unsupported("Pointer target")
        name = self.target_name(inner)
        embedded = self.constant(call.cls, "EMBEDDED")
        if self.is_pointer(inner):
            if embedded:
                # Its queue drops the second pointer, so the following bytes are misread.
                raise Unsupported("Scapy loses nested embedded pointers")
            marker = name + ".pointer.referent_id"
        else:
            marker = name + ".referent_id"
        fields = integer(marker, ("I", "Q"), (4, 8), part=True)
        outer, state = state, Packet(cls=state.cls)
        state.declared, state.later, state.pointers = outer.declared, outer.later, outer.pointers
        state.fields = {**outer.later, **outer.fields} if embedded else outer.fields
        # A pointer's target always reads its own deferred values.
        state.target = True
        target = self.ndr(inner, state, last)
        for item in target:
            if not self.constant(call.cls, "EMBEDDED_REF"):
                both(["!=", marker, 0], item)
            if embedded:
                item["deferred"] = name
            fields.append(item)
        return fields

    def handles_deferral(self, call, state):
        """Match NDRConstructedType, where only the outermost structure reads deferred targets."""
        return (getattr(state, "target", False) or state.cls not in self.ndr_contained) and self.has_deferral(call)

    def has_deferral(self, call, active=()):
        if not isinstance(call, RecordLayouts.FieldCall):
            return False
        kinds = {c.node.name for c in call.cls.mro()}
        if "NDRFullPointerField" in kinds:
            return self.constant(call.cls, "EMBEDDED")
        if "_NDRPacketListField" in kinds:
            if call.keywords.get("ptr_lvl"):
                return True
            target = self.argument(call, 2, "pkt_cls")
        elif "NDRPacketField" in kinds:
            target = self.argument(call, 2, "pkt_cls")
        elif "NDRUnionField" in kinds:
            choices = [c[0] for c in self.argument(call, 0, "flds") if isinstance(c, tuple)]
            return any(self.has_deferral(c, active) for c in choices + [self.argument(call, 1, "dflt")])
        elif "NDRFieldListField" in kinds:
            return self.has_deferral(self.argument(call, 2, "field"), active)
        else:
            return False
        # Scapy cannot see the fields of a recursive reference when it decides who handles deferral.
        if not isinstance(target, Class) or target in active or hasattr(target, "recursive"):
            return False
        # A field built with this structure reports deferral from any of its embedded pointers.
        return any(self.has_deferral(f, active + (target,)) for f in RecordLayouts.declared(target))

    def ndr_structure(self, name, cls):
        """Return the aligned structure without reading its deferred targets."""
        if not isinstance(cls, Class):
            raise Unsupported("Unknown NDR structure")
        align = self.constant(cls, "ALIGNMENT")
        deported = self.constant(cls, "DEPORTED_CONFORMANTS")
        fields = []
        for index in range(len(deported)):
            suffix = ".max_count" + (str(index) if len(deported) > 1 else "")
            fields += integer(name + suffix, ("I", "Q"), (4, 8), part=True)
        fields += pad(name, align)
        fields.append(dict(name=name, bits=0, type=self.record(cls)))
        if (not deported or hasattr(cls, "recursive")) and align[1] > 1:
            fields.append(dict(name="$pad_" + name + ".end", bits=0, binary=True,
                               lengthExpr=["if", NDR64, ["%", ["-", 0, ["wire", name]], align[1]], 0]))
        return fields

    def ndr_packet(self, call, state, last):
        name = self.ndr_name(call)
        fields = self.ndr_structure(name, self.argument(call, 2, "pkt_cls"))
        if self.handles_deferral(call, state):
            fields[-1]["flush"] = True
        return fields

    def ndr_array(self, call, state, last):
        name = self.ndr_name(call)
        kinds = {c.node.name for c in call.cls.mro()}
        conformant, varying = "_NDRConfField" in kinds, "_NDRVarField" in kinds
        in_struct = call.keywords.get("conformant_in_struct", False)
        source = {k: call.keywords.get(k) for k in ("size_is", "length_is", "count_from", "length_from")}
        for value in source.values():
            if isinstance(value, Unsupported):
                raise value
        fields = []
        if conformant:
            if in_struct:
                fields += pad(name + ".content", self.constant(state.cls, "ALIGNMENT"))
            else:
                fields += integer(name + ".max_count", ("I", "Q"), (4, 8), part=True)
        limit = source["size_is"] or source["count_from"] or source["length_from"]
        notes = {}
        # The stored count replaces this callback in a varying array, so Scapy never calls it.
        code = None if varying or limit is None else self.capacity(limit, state, name + ".max_count", notes)
        if varying:
            for part in (".offset", ".actual_count"):
                fields += integer(name + part, ("I", "Q"), (4, 8), part=True)
            code = name + ".actual_count"
            if source["length_is"] is not None:
                # Scapy falls back to the stored count when the callback returns zero.
                code = self.capacity(source["length_is"], state, code, notes)
        elif "NDRFieldListField" in kinds and not conformant:
            callback = source["length_is"] or source["size_is"]
            code = self.size(callback, state) if callback is not None else code
        item = dict(name=name, bits=0, **notes)
        if kinds & {"StrNullField", "StrLenField"}:
            item["binary"] = True
            wide = "StrFieldUtf16" in kinds
            if wide and varying:
                item["_utf16"] = True
            if "StrNullField" in kinds:
                item["nullTerminated"] = True
                if wide:
                    item["unit"] = 2
            else:
                if code is None:
                    raise Unsupported("Missing length")
                doubled = wide and not self.constant(call.cls, "ON_WIRE_SIZE_UTF16")
                item["lengthExpr"] = ["*", code, 2] if doubled else code
            return fields + [item]
        if code is None:
            raise Unsupported("Missing count")
        item.update(list=True, countExpr=code)
        if "_NDRPacketListField" in kinds:
            target = self.argument(call, 2, "pkt_cls")
            members = self.ndr_structure("value", target)
            if call.keywords.get("ptr_lvl"):
                members = [dict(both(["!=", "value.referent_id", 0], m), deferred="value") for m in members]
                members = integer("value.referent_id", ("I", "Q"), (4, 8), part=True) + members
        else:
            element = self.argument(call, 2, "field")
            if isinstance(element, Class):
                # Scapy fails on these items because it was given a class instead of a field.
                element = RecordLayouts.FieldCall(element, ["value", 0], {})
            if not isinstance(element, RecordLayouts.FieldCall):
                raise Unsupported("List element")
            inner = Packet(cls=state.cls)
            members = self.ndr(self.renamed(element, "value"), inner, False)
            if not self.is_pointer(element):
                for m in members:
                    m.pop("flush", None)
        if any(m["name"].split(".")[0] not in ("value", "$pad_value") for m in members):
            raise Unsupported("List element name")
        item["members"] = members
        if self.handles_deferral(call, state):
            item["flush"] = True
        return fields + [item]

    def capacity(self, callback, state, stored, notes):
        """Return a size, falling back to the stored count when its source is not available yet."""
        path = self.source(callback)
        if path and path not in state.fields and path not in state.declared:
            if state.cls.attribute(path)[1] is None:
                # A response can depend on a size which only the request holds.
                notes["_request"] = path
                return ["or", ["option", "request." + path, 0], stored]
        early = Packet(cls=state.cls)
        early.fields, early.declared = state.fields, state.declared
        early.pointers = state.pointers
        code = RecordLayouts.expression(callback, early, RecordLayouts.condition)
        varying = stored.endswith(".actual_count")
        if code == 0:
            # Only a later field holds this size. The stored count describes the same data.
            if not varying:
                notes["_late"] = path
            return stored
        if varying:
            return ["or", code, stored]
        return self.size(callback, state)

    @staticmethod
    def source(callback):
        """Name the member which a simple callback returns."""
        body = getattr(callback.node, "body", None) if isinstance(callback, Function) else None
        if isinstance(body, ast.Attribute) and isinstance(body.value, ast.Name):
            return body.attr
        return None

    def ndr_union(self, call, state, last):
        choices, default = self.argument(call, 0, "flds"), self.argument(call, 1, "dflt")
        align, formats = self.argument(call, 2, "align"), self.argument(call, 3, "switch_fmt")
        if not isinstance(choices, list) or not isinstance(default, RecordLayouts.FieldCall):
            raise Unsupported("Union arms")
        name = self.target_name(default)
        tag = integer(name + ".tag", tuple(formats), align, part=True)
        union = Packet()
        union.fields["tag"] = tag[-1]
        fields, tests = [], []
        for choice in choices:
            if not isinstance(choice, tuple) or not isinstance(choice[1], tuple):
                raise Unsupported("Union condition")
            condition = choice[1][1]
            if not isinstance(condition, Function):
                raise Unsupported("Union condition")
            test = RecordLayouts.simplify(explore(condition, [state, union], code_of, 64))
            if test in tests:
                continue
            tests.append(test)
            fields += self.arm(choice[0], name, test, state, last)
        excluded = None
        for test in tests:
            excluded = test if excluded is None else ["or", excluded, test]
        fields += self.arm(default, name, ["not", excluded], state, last)
        if self.handles_deferral(call, state):
            # An empty marker reads the targets of whichever arm was selected.
            fields.append(dict(name="$pad_" + name + ".targets", bits=0, binary=True, lengthExpr=0, flush=True))
        return tag + fields

    @staticmethod
    def is_pointer(call):
        return any(c.node.name == "NDRFullPointerField" for c in call.cls.mro())

    def target_name(self, call):
        inner = call.args[0] if call.args else call.keywords.get("fld")
        return self.target_name(inner) if isinstance(inner, RecordLayouts.FieldCall) else self.ndr_name(call)

    def arm(self, call, name, test, state, last):
        if not isinstance(call, RecordLayouts.FieldCall) or self.target_name(call) != name:
            raise Unsupported("Union arm")
        kinds = {c.node.name for c in call.cls.mro()}
        if "StrFixedLenField" in kinds and self.argument(call, 2, "length") == 0:
            fields = [dict(name=name, bits=0, binary=True, lengthExpr=0)]
        else:
            fields = self.ndr(call, state, last)
        for item in fields:
            both(test, item)
            item["alternative"] = True
            if not self.is_pointer(call):
                item.pop("flush", None)
        return fields
