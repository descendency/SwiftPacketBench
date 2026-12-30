"""Export supported Scapy field declarations without evaluating their source."""
import argparse
import ast
import base64
import ipaddress
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import tokenize
import uuid

import scapy
from scapy.all import IP, UDP

if __package__:
    from . import CheckRecords, NDRLayouts, RecordLayouts
    from .PacketLab import inventory
    from .ScapyReplay import BITS, LENGTHS, FIXED, IP6, binary_field, export, length_field, scalar_field, scaled_field, uuid_field
else:
    import CheckRecords
    import NDRLayouts
    import RecordLayouts
    from PacketLab import inventory
    from ScapyReplay import BITS, LENGTHS, FIXED, IP6, binary_field, export, length_field, scalar_field, scaled_field, uuid_field


def literal(arg):
    return arg.value if isinstance(arg, ast.Constant) else None


def number(expr, depth=0):
    """Read constant numeric expressions without calling module code."""
    if depth > 8:
        return None
    if type(literal(expr)) in (int, float):
        return literal(expr)
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.USub):
        n = number(expr.operand, depth + 1)
        return -n if n is not None else None
    if isinstance(expr, ast.BinOp):
        a, b = number(expr.left, depth + 1), number(expr.right, depth + 1)
        if a is None or b is None or abs(a) > 1e100 or abs(b) > 1e100:
            return None
        if isinstance(expr.op, ast.Div) and b:
            return a / b
        if isinstance(expr.op, ast.Mult):
            return a * b
        if isinstance(expr.op, ast.Add):
            return a + b
        if isinstance(expr.op, ast.Sub):
            return a - b
    return None


def metadata_field(expr, imported, name, kind):
    if any(k.arg is None for k in expr.keywords) or any(isinstance(a, ast.Starred) for a in expr.args):
        return None

    def argument(index, key, default):
        return next((k.value for k in expr.keywords if k.arg == key),
                    expr.args[index] if len(expr.args) > index else ast.Constant(default))

    if kind == "UUIDField":
        fmt = argument(2, "uuid_fmt", 0)
        if (isinstance(fmt, ast.Attribute) and isinstance(fmt.value, ast.Name)
                and imported.get(fmt.value.id) == "UUIDField"):
            order = {"FORMAT_BE": 0, "FORMAT_LE": 1, "FORMAT_REV": 2}.get(fmt.attr)
        else:
            order = literal(fmt)
        return uuid_field(name, order)
    return scaled_field(name, literal(argument(6, "fmt", "B")), number(argument(2, "scaling", 1)),
                        number(argument(4, "offset", 0)), literal(argument(3, "unit", "")))


def canonical_uuid(raw, order):
    if order == "mixed":
        return uuid.UUID(bytes_le=raw).bytes
    if order == "reversed":
        return raw[::-1]
    return raw


def declaration(expr, imported):
    if not isinstance(expr, ast.Call) or not isinstance(expr.func, ast.Name) or not expr.args:
        return None
    kind = imported.get(expr.func.id)
    name = literal(expr.args[0])
    if kind == "PostgresTag" and isinstance(name, bytes) and len(name) == 1:
        return dict(name="tag", bits=8)
    if not kind or not isinstance(name, str) or not name:
        return None
    if kind in ("UUIDField", "ScalingField"):
        return metadata_field(expr, imported, name, kind)
    if kind in FIXED:
        pos = FIXED[kind]
        if len(expr.args) > pos + 1 or any(k.arg in (None, "length_from") for k in expr.keywords):
            return None
        length = literal(expr.args[pos]) if len(expr.args) > pos else None
        return binary_field(name, next((literal(k.value) for k in expr.keywords if k.arg == "length"), length))
    if kind in LENGTHS:
        position, default = LENGTHS[kind]
        if any(k.arg is None for k in expr.keywords) or any(isinstance(a, ast.Starred) for a in expr.args):
            return None
        fmt = literal(expr.args[position]) if len(expr.args) > position else default
        fmt = next((literal(k.value) for k in expr.keywords if k.arg == "fmt"), fmt)
        return length_field(name, fmt)
    if kind in BITS:
        if len(expr.args) < 3 or any(k.arg in ("tot_size", "end_tot_size") for k in expr.keywords):
            return None
        size = expr.args[2]
        if isinstance(size, ast.UnaryOp) and isinstance(size.op, ast.USub):
            width = literal(size.operand)
            if (type(width) is int and 8 <= width <= 64 and width % 8 == 0
                    and len(expr.args) <= (3 if kind in ("BitField", "XBitField") else 4)):
                return {"name": name, "bits": width, "littleEndian": True}
            return None
        width = literal(size)
        if len(expr.args) > (3 if kind in ("BitField", "XBitField") else 4):
            return None
    else:
        return scalar_field(name, kind)
    if type(width) is not int or not 1 <= width <= 64:
        return None
    return {"name": name, "bits": width}


def conditional_field(expr, imported, fields):
    """Translate a single flag test or equality on an earlier unsigned field."""
    if (not isinstance(expr, ast.Call) or not isinstance(expr.func, ast.Name)
            or imported.get(expr.func.id) != "ConditionalField" or len(expr.args) != 2):
        return None
    item = declaration(expr.args[0], imported)
    fn = expr.args[1]
    if not item or item["bits"] % 8 or not isinstance(fn, ast.Lambda) or len(fn.args.args) != 1:
        return None
    test = fn.body
    mask, target, inverted = (1 << 64) - 1, 0, True
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], (ast.Eq, ast.NotEq)):
        target = literal(test.comparators[0])
        inverted = isinstance(test.ops[0], ast.NotEq)
        test = test.left
    elif isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        inverted = False
        test = test.operand
    if isinstance(test, ast.BinOp) and isinstance(test.op, ast.BitAnd):
        mask = literal(test.right)
        test = test.left
    if (not isinstance(test, ast.Attribute) or not isinstance(test.value, ast.Name)
            or test.value.id != fn.args.args[0].arg or type(mask) is not int or type(target) is not int
            or not 0 < mask < 1 << 64 or target & mask != target):
        return None
    source = next((f for f in fields if f["name"] == test.attr), None)
    if not source or any(source.get(key) for key in ("signed", "binary", "condition")):
        return None
    item["condition"] = dict(source=test.attr, mask=mask, equals=target, inverted=inverted)
    return item


def variable_field(expr, imported, fields):
    """Recognize direct references only. Never evaluate source expressions."""
    if not isinstance(expr, ast.Call) or not isinstance(expr.func, ast.Name) or not expr.args:
        return None
    if imported.get(expr.func.id) not in {"StrLenField", "XStrLenField"}:
        return None
    name = literal(expr.args[0])
    if not isinstance(name, str) or not name or any(k.arg is None for k in expr.keywords):
        return None
    fn = next((k.value for k in expr.keywords if k.arg == "length_from"),
              expr.args[2] if len(expr.args) > 2 else None)
    if not isinstance(fn, ast.Lambda) or len(fn.args.args) != 1:
        return None
    body, overhead = fn.body, 0
    if isinstance(body, ast.BinOp) and isinstance(body.op, ast.Sub):
        overhead = literal(body.right)
        body = body.left
    if (not isinstance(body, ast.Attribute) or not isinstance(body.value, ast.Name)
            or body.value.id != fn.args.args[0].arg or type(overhead) is not int
            or not 0 <= overhead <= 65535):
        return None
    source = next((f for f in fields if f["name"] == body.attr), None)
    if (not source or source.get("binary") or source.get("signed") or source.get("condition")
            or overhead >= 1 << source["bits"]):
        return None
    return dict(name=name, bits=0, binary=True, lengthFrom=body.attr, lengthIncludes=overhead)


def resolve_list(expr, prior):
    """Resolve local list syntax, leaving unknown expressions as hard prefix boundaries."""
    if isinstance(expr, (ast.List, ast.Tuple)):
        items = []
        for element in expr.elts:
            # Scapy expands a packet class used as a field-list element.
            items.extend(prior.get(element.id, [element]) if isinstance(element, ast.Name) else [element])
            if len(items) > 1024:
                return None
        return items
    if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
        if expr.attr == "fields_desc":
            return prior.get(expr.value.id)
        return prior.get((expr.value.id, expr.attr))
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        left = resolve_list(expr.left, prior)
        if left is not None and len(left) <= 1024:
            right = resolve_list(expr.right, prior)
            if right is None:
                return left + [None]
            if len(left) + len(right) <= 1024:
                return left + right
    if isinstance(expr, ast.Subscript) and isinstance(expr.slice, ast.Slice):
        bounds = (expr.slice.lower, expr.slice.upper, expr.slice.step)
        if any(b is not None and type(literal(b)) is not int for b in bounds):
            return None
        fields = resolve_list(expr.value, prior)
        if fields is not None and None not in fields and expr.slice.step is None:
            return fields[literal(expr.slice.lower):literal(expr.slice.upper)]
    return None


def structured_field(expr, imported, fields, fixed, last):
    """Only embed fixed-size children. Unbounded fields must terminate the layout."""
    if not isinstance(expr, ast.Call) or not isinstance(expr.func, ast.Name) or not expr.args:
        return None
    kind = imported.get(expr.func.id)
    name = literal(expr.args[0])
    if not isinstance(name, str) or not name:
        return None
    if (kind == "PFCPTail" and last and [f["name"] for f in fields[:2]] == ["ietype", "length"]
            and not any(is_variable(f) for f in fields)):
        # The IE length excludes its four-byte type and length pair.
        return dict(name=name, bits=0, binary=True, lengthFrom="length",
                    lengthIncludes=sum(f["bits"] for f in fields[2:]) // 8)
    if kind in ("StrNullField", "StrField", "XStrField") and len(expr.args) == 2 and not expr.keywords:
        if kind == "StrNullField":
            return dict(name=name, bits=0, binary=True, nullTerminated=True)
        return dict(name=name, bits=0, binary=True, remaining=True) if last else None
    if kind not in ("PacketField", "PacketListField", "FieldListField") or len(expr.args) != 3:
        return None
    if any(k.arg != "count_from" for k in expr.keywords):
        return None
    inner = expr.args[2]
    if kind == "FieldListField":
        if not isinstance(inner, ast.Call) or not inner.args:
            return None
        scalar = declaration(ast.Call(func=inner.func, args=[ast.Constant("value"), *inner.args[1:]],
                                      keywords=inner.keywords), imported)
        if not scalar or scalar["bits"] % 8 or not scalar["bits"]:
            return None
        members = [scalar]
    else:
        if not isinstance(inner, ast.Name) or inner.id not in fixed:
            return None
        members = fixed[inner.id]
    width = sum(member["bits"] for member in members)
    if not 0 < width <= 524280:
        return None
    field = dict(name=name, bits=width, members=members)
    if kind == "PacketField":
        return field if not expr.keywords else None
    if not expr.keywords:
        return dict(field, remaining=True) if last else None
    fn = expr.keywords[0].value
    if (not isinstance(fn, ast.Lambda) or len(fn.args.args) != 1 or not isinstance(fn.body, ast.Attribute)
            or not isinstance(fn.body.value, ast.Name) or fn.body.value.id != fn.args.args[0].arg):
        return None
    source = fn.body.attr
    if any(f["name"] == source and not any(f.get(k) for k in ("binary", "signed", "condition", "members"))
           for f in fields):
        return dict(field, countFrom=source)
    return None


def is_variable(field):
    return any(key in field for key in ("members", "remaining", "nullTerminated", "condition", "lengthFrom"))


def qualify_fields(tree):
    """Give scapy.fields module-qualified calls private aliases in this syntax tree."""
    aliases = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            aliases.update(a.asname for a in node.names if a.name == "scapy.fields" and a.asname)
        if isinstance(node, ast.ImportFrom) and node.module == "scapy":
            aliases.update(a.asname or a.name for a in node.names if a.name == "fields")
    if not aliases:
        return
    names = {}
    for expr in ast.walk(tree):
        if (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute)
                and isinstance(expr.func.value, ast.Name) and expr.func.value.id in aliases):
            name = expr.func.attr
            names[name] = "_catalog_" + name
            expr.func = ast.Name(id=names[name], ctx=ast.Load())
    tree.body.append(ast.ImportFrom(module="scapy.fields", level=0,
                                    names=[ast.alias(name=k, asname=v) for k, v in names.items()]))


def iec_shared_fields(base):
    """Read shared IEC element declarations without executing the optional module."""
    path = base / "contrib/scada/iec104/iec104_information_elements.py"
    with tokenize.open(path) as source:
        tree = ast.parse(source.read(), filename=str(path))
    definitions = {}
    # This spelling is part of the source API in Scapy 2.8.
    attr = "informantion_element_fields"
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            for stmt in node.body:
                if (isinstance(stmt, ast.Assign) and any(
                        isinstance(t, ast.Name) and t.id == attr for t in stmt.targets)):
                    fields = resolve_list(stmt.value, definitions)
                    if fields:
                        definitions[(node.name, attr)] = fields
    imports = [node for node in tree.body if isinstance(node, ast.ImportFrom)
               and node.module == "scapy.fields"]
    return definitions, imports


def declarations(tree, variable=False, module=None, shared=None):
    fixed = {}
    prior = dict(shared or {})
    imported = {}
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module == "scapy.fields":
            for alias in node.names:
                imported[alias.asname or alias.name] = alias.name
        if isinstance(node, ast.ImportFrom) and node.module == "scapy.contrib.scada.iec104.iec104_fields":
            for alias in node.names:
                if alias.name == "LEThreeBytesField":
                    imported[alias.asname or alias.name] = alias.name
    if module == "contrib.pfcp":
        imported["ExtraDataField"] = "PFCPTail"
    if module == "contrib.postgres":
        imported["ByteTagField"] = "PostgresTag"
    if module == "contrib.diameter":
        imported.update(I3FieldLenField="X3BytesField", Integer64="SignedLongField")
    for node in tree.body:
        # Class decorators can prepend, replace or reorder fields (e.g. LLTD).
        if not isinstance(node, ast.ClassDef) or node.decorator_list:
            continue
        if (len(node.bases) == 1 and isinstance(node.bases[0], ast.Name)
                and node.bases[0].id in imported and all(
                    isinstance(s, (ast.Pass, ast.Expr)) or isinstance(s, ast.FunctionDef) and s.name == "i2repr"
                    for s in node.body)):
            imported[node.name] = imported[node.bases[0].id]
        for stmt in node.body:
            if not isinstance(stmt, ast.Assign) or not any(
                    isinstance(t, ast.Name) and t.id == "fields_desc" for t in stmt.targets):
                continue
            expressions = resolve_list(stmt.value, prior)
            if not expressions:
                continue
            prior[node.name] = expressions
            if len(expressions) > 1024:
                continue
            fields = []
            names = set()
            pending = end = 0
            for index, expr in enumerate(expressions):
                item = declaration(expr, imported)
                if variable and not item and not pending:
                    item = (variable_field(expr, imported, fields) or conditional_field(expr, imported, fields)
                            or structured_field(expr, imported, fields, fixed, index + 1 == len(expressions)))
                if (not item or item["name"] in names or (not item.get("binary") and not item.get("members") and pending + item["bits"] > 64)
                        or (pending and (item.get("littleEndian") or item.get("binary")))):
                    break
                names.add(item["name"])
                fields.append(item)
                pending += item["bits"]
                if pending % 8 == 0:
                    end = len(fields)
                    pending = 0
            # A fixed header can still consume a variable payload during dissection.
            # Only embed it if its padding hook leaves the entire suffix intact.
            hooks = [method for method in node.body if isinstance(method, ast.FunctionDef)]
            variable_payload = any(method.name in {"guess_payload_class", "dispatch_hook", "do_dissect"}
                                   for method in hooks)
            for method in hooks:
                if method.name == "extract_padding":
                    returns = [r.value for r in ast.walk(method) if isinstance(r, ast.Return)]
                    if not (len(returns) == 1 and isinstance(returns[0], ast.Tuple)
                            and len(returns[0].elts) == 2 and len(method.args.args) == 2
                            and isinstance(returns[0].elts[1], ast.Name)
                            and returns[0].elts[1].id == method.args.args[1].arg):
                        variable_payload = True
            if end == len(expressions) and not variable_payload and not any(is_variable(f) for f in fields):
                fixed[node.name] = fields
            if end:
                yield node.name, {"complete": end == len(expressions), "fields": fields[:end]}


def module_coverage(tree, layouts, records=None, module=None):
    """Count each top-level class declaring fields_desc once, even if assigned twice."""
    counts = dict(fixed=0, prefix=0, decorated=0, dynamic=0, empty=0, unsupported=0)
    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        assignments = [s.value for s in node.body if isinstance(s, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "fields_desc" for t in s.targets)]
        if not assignments:
            continue
        if node.decorator_list:
            category = "decorated"
        elif node.name in layouts:
            category = "fixed" if layouts[node.name]["complete"] else "prefix"
        elif not isinstance(assignments[-1], (ast.List, ast.Tuple)):
            category = "dynamic"
        elif not assignments[-1].elts:
            category = "empty"
        else:
            category = "unsupported"
        counts[category] += 1
        if records is not None:
            name = f"{module}.{node.name}"
            if name in records:
                raise ValueError(f"Duplicate field declaration {name}")
            records[name] = dict(line=assignments[-1].lineno, fixedCategory=category)
    return counts


def catalog(coverage=None, variable=None, ndr=None, records=None):
    base = Path(scapy.__file__).parent
    installed = inventory()
    headers = {}
    for module in installed["layers"] + installed["contrib"]:
        path = base.joinpath(*module.split(".")).with_suffix(".py")
        with tokenize.open(path) as source:
            tree = ast.parse(source.read(), filename=str(path))
        qualify_fields(tree)
        shared = {}
        if module == "contrib.scada.iec104.iec104_information_objects":
            shared, imports = iec_shared_fields(base)
            tree.body.extend(imports)
        layouts = dict(declarations(tree, module=module, shared=shared))
        if ndr is not None:
            for endian, entries in ndr.items():
                for name, layout in NDRLayouts.declarations(tree, endian):
                    if name in layouts:
                        raise ValueError(f"Ambiguous NDR layout for {module}.{name}")
                    entries[f"{module}.{name}"] = layout
        if variable is not None:
            for name, layout in declarations(tree, variable=True, module=module, shared=shared):
                if any(is_variable(f) for f in layout["fields"]):
                    variable[f"{module}.{name}"] = layout
        if coverage is not None:
            coverage[module] = module_coverage(tree, layouts, records, module)
        for name, layout in layouts.items():
            headers[f"{module}.{name}"] = layout
    return {"version": 6, "source": f"Scapy {scapy.__version__}", "headers": headers}


def as_json(field, value):
    if type(getattr(field, "fld", field)).__name__ in IP6:
        value = ipaddress.IPv6Address(value).packed
    if isinstance(value, uuid.UUID):
        value = value.bytes
    if isinstance(value, bytes):
        value = base64.b64encode(value).decode()
    elif isinstance(value, str):
        value = int(value.replace(":", ""), 16) if ":" in value else int(ipaddress.IPv4Address(value))
    else:
        value = int(value)
    return value


def compare_loaded(headers, actual, payload, context=None):
    """Check Swift values against Scapy field readers already in this interpreter."""
    checked = 0
    for key, definition in headers.items():
        module, name = key.rsplit(".", 1)
        cls = getattr(sys.modules.get("scapy." + module), name, None)
        if cls is None:
            continue
        fields = definition["fields"]
        readers = cls.fields_desc[:len(fields)]
        if ([f.name for f in readers] != [f["name"] for f in fields]
                or (definition["complete"] and len(cls.fields_desc) != len(fields))):
            raise ValueError(f"Runtime layout differs from source for {key}")
        remaining = payload
        for field, spec in zip(readers, fields):
            remaining, value = field.getfield(context, remaining)
            if spec.get("members"):
                actual_value = actual[key][field.name]
                rows = value if isinstance(value, list) else [value]
                expected_rows = actual_value if isinstance(actual_value, list) else [actual_value]
                if len(rows) != len(expected_rows):
                    raise ValueError(f"Nested Scapy count mismatch in {key}.{field.name}")
                for row, expected in zip(rows, expected_rows):
                    if not hasattr(row, "getfieldval"):
                        if expected != {"value": as_json(field.field, row)}:
                            raise ValueError(f"List value mismatch in {key}.{field.name}")
                        continue
                    if set(expected) != {f.name for f in row.fields_desc}:
                        raise ValueError(f"Nested field mismatch in {key}.{field.name}")
                    for reader, member in zip(row.fields_desc, spec["members"]):
                        observed = row.getfieldval(reader.name)
                        target = expected[reader.name]
                        if member.get("scale"):
                            target = reader.m2i(row, target)
                        else:
                            observed = as_json(reader, observed)
                        if target != observed:
                            raise ValueError(f"Nested Scapy mismatch in {key}.{field.name}.{reader.name}")
                continue
            if field.name not in actual[key]:
                if value is not None:
                    raise ValueError(f"Unexpected field in {key}.{field.name}")
                continue
            if spec.get("scale"):
                reader = getattr(field, "fld", field)
                if reader.m2i(context, actual[key][field.name]) != value:
                    raise ValueError(f"Scaled value mismatch in {key}.{field.name}")
                continue
            value = as_json(field, value)
            if value != actual[key][field.name]:
                raise ValueError(f"Scapy field mismatch in {key}.{field.name}")
        expected_length = len(payload) if context is not None else sum(
                f["bits"] + (8 * (actual[key][f["lengthFrom"]] - f.get("lengthIncludes", 0)) if "lengthFrom" in f else 0)
                for f in fields if f["name"] in actual[key]) // 8
        if not isinstance(remaining, bytes) or len(payload) - len(remaining) != expected_length:
            raise ValueError(f"Scapy wire length mismatch in {key}")
        checked += 1
    return checked


def verify_measurements(binary, path, headers, capture, actual):
    """Compare the physical values separately from the lossless wire representation."""
    names = [k for k, h in headers.items() if any(f.get("scale") for f in h["fields"])]
    checked = 0
    for start in range(0, len(names), 24):
        batch = names[start:start+24]
        commands = [f"measurements 0 28 {name}" for name in batch]
        output = subprocess.check_output([binary, "inspect", capture, f"catalog {path}", *commands],
                                         text=True).split("\n", 1)[1]
        decoder = json.JSONDecoder()
        for name in batch:
            result, end = decoder.raw_decode(output.lstrip())
            output = output.lstrip()[end:]
            module, cls = name.rsplit(".", 1)
            readers = getattr(sys.modules["scapy." + module], cls).fields_desc
            expected = {}
            for reader, spec in zip(readers, headers[name]["fields"]):
                if not spec.get("scale"):
                    continue
                raw = actual[name][reader.name]
                measured = raw * reader.scaling + reader.offset
                expected[reader.name] = dict(value=float(measured), unit=reader.unit)
                checked += 1
            if result != expected:
                raise ValueError(f"Measurement mismatch in {name}: {result} vs {expected}")
        if output.strip():
            raise ValueError("Unexpected measurements")
    return checked


def verify(binary, path, document):
    # Independent bit slicing tests the Swift reader and its re-encoding check.
    headers = document["headers"]
    if "layers.rip.RIP" not in headers or "layers.rtp.RTP" not in headers:
        raise ValueError("Expected fixed and partial header layouts")
    length = max(sum(f["bits"] for f in h["fields"]) // 8 for h in headers.values())
    with tempfile.TemporaryDirectory() as folder:
        from scapy.layers.rip import RIP
        from scapy.layers.rtp import RTP
        from scapy.contrib.mpls import MPLS
        for layer, complete in [(RIP(cmd=2, version=2), True),
                                (RTP(sequence=513, marker=1, timestamp=12345), False),
                                (MPLS(label=0x12345, cos=3, s=1, ttl=64), True)]:
            cls = type(layer)
            name = cls.__module__[6:] + "." + cls.__name__
            capture = Path(folder) / f"{name}.pcap"
            export(capture, [IP(src="192.0.2.1", dst="192.0.2.2") / UDP() / layer])
            output = subprocess.check_output([binary, "inspect", capture, f"catalog {path}",
                                              f"header 0 28 {name}"], text=True)
            decoded = cls(bytes(layer))
            expected = {f.name: int(decoded.getfieldval(f.name))
                        for f in cls.fields_desc[:None if complete else 9]}
            if json.loads(output.split("\n", 1)[1]) != {"complete": complete, "fields": expected}:
                raise ValueError(f"Scapy field mismatch in {name}")
            encoded = subprocess.check_output([binary, "inspect", capture, f"catalog {path}",
                                               f"encode-header {name} {json.dumps(expected)}"], text=True)
            if bytes.fromhex(encoded.split("\n", 1)[1]) != bytes(layer):
                raise ValueError(f"Scapy encoding mismatch in {name}")
        measurements = 0
        for i, pattern in enumerate((b"\0", b"\xff", bytes(range(256)))):
            packet = IP(src="192.0.2.1", dst="192.0.2.2") / UDP(sport=53001, dport=53002) / (
                pattern * (length // len(pattern) + 1))
            capture = Path(folder) / f"{i}.pcap"
            export(capture, [packet])
            output = subprocess.check_output([binary, "inspect", capture, f"catalog {path}",
                                              "check-headers 0 28"], text=True)
            actual = json.loads(output.split("\n", 1)[1])
            if actual.keys() != headers.keys():
                raise ValueError("Header inventory mismatch")
            payload = bytes(packet)[28:]
            checked = compare_loaded(headers, actual, payload)
            measurements += verify_measurements(binary, path, headers, capture, actual)
            bits = "".join(f"{byte:08b}" for byte in payload)
            for name, header in headers.items():
                offset = 0
                expected = {}
                for field in header["fields"]:
                    end = offset + field["bits"]
                    raw = payload[offset // 8:end // 8]
                    if field.get("binary"):
                        value = base64.b64encode(canonical_uuid(raw, field.get("uuidOrder"))).decode()
                    elif field.get("littleEndian") or field.get("signed"):
                        order = "little" if field.get("littleEndian") else "big"
                        value = int.from_bytes(raw, order, signed=field.get("signed", False))
                    else:
                        value = int(bits[offset:end], 2)
                    expected[field["name"]] = value
                    offset = end
                if expected != actual[name]:
                    raise ValueError(f"Field mismatch in {name}")

    print(f"Compared {measurements} unrounded measurements and units with Scapy")
    print(f"Compared {checked} loaded layouts with Scapy field readers on all three patterns")


def sample(fields, size, selector=None, nested=False):
    """Independent wire vector, including non-byte-aligned preceding count fields."""
    counts = {f["lengthFrom"]: f.get("lengthIncludes", 0) for f in fields if "lengthFrom" in f}
    counts.update({f["countFrom"]: 0 for f in fields if "countFrom" in f})
    selectors = {f["condition"]["source"] for f in fields if "condition" in f}
    values = {}
    wire = []
    for field in fields:
        name, width = field["name"], field["bits"]
        rule = field.get("condition")
        if rule:
            equal = values[rule["source"]] & rule["mask"] == rule["equals"]
            if equal == rule["inverted"]:
                continue
        if field.get("members"):
            many = "countFrom" in field or field.get("remaining")
            count = values[field["countFrom"]] if "countFrom" in field else (size if many else 1)
            members = []
            for index in range(count):
                raw, child = sample(field["members"], index + 1, nested=True)
                members.append(child)
                wire.append("".join(f"{b:08b}" for b in raw))
            values[name] = members if many else members[0]
        elif field.get("remaining") or field.get("nullTerminated"):
            raw = bytes(1 + i % 255 for i in range(size))
            values[name] = base64.b64encode(raw).decode()
            if field.get("nullTerminated"):
                raw += b"\x00"
            wire.append("".join(f"{b:08b}" for b in raw))
        elif field.get("binary"):
            length = (values[field["lengthFrom"]] - field.get("lengthIncludes", 0)
                      if "lengthFrom" in field else width // 8)
            raw = bytes(i % 256 for i in range(length))
            values[name] = base64.b64encode(canonical_uuid(raw, field.get("uuidOrder"))).decode()
            wire.append("".join(f"{b:08b}" for b in raw))
        else:
            value = min(size + counts.get(name, 0), (1 << width) - 1) if name in counts or name in selectors else 0
            if nested:
                value = size % (1 << (width - int(field.get("signed", False))))
            if selector and selector[0] == name:
                value = selector[1]
            values[name] = value
            if field.get("littleEndian"):
                value = int.from_bytes(value.to_bytes(width // 8, "little"), "big")
            wire.append(f"{value:0{width}b}")
    bits = "".join(wire)
    return int(bits or "0", 2).to_bytes(len(bits) // 8, "big"), values


def verify_variable(binary, path, document):
    from types import SimpleNamespace
    headers = document["headers"]
    # ACE headers consume variable trailing data even though their field lists are fixed.
    acl = headers.get("layers.windows.security.WINNT_ACL", {})
    if any(f["name"] == "Aces" and f.get("members") for f in acl.get("fields", [])):
        raise ValueError("Variable payload incorrectly treated as fixed-size records")
    if not headers:
        raise ValueError("Missing length-delimited layouts")
    with tempfile.TemporaryDirectory() as folder:
        capture = Path(folder) / "variables.pcap"
        packet = IP(src="192.0.2.1", dst="192.0.2.2") / UDP(sport=51000, dport=51001)
        cases = [(key, *sample(layout["fields"], size))
                 for key, layout in headers.items() for size in ((0, 1, 3) if any(f.get("members") for f in layout["fields"]) else (0, 7, 255))]
        for key, layout in headers.items():
            fields = layout["fields"]
            widths = {f["name"]: f["bits"] for f in fields}
            counts = {f["lengthFrom"] for f in fields if "lengthFrom" in f}
            tests = set()
            for field in fields:
                rule = field.get("condition")
                if not rule or rule["source"] in counts:
                    continue
                source = rule["source"]
                mask = rule["mask"] & ((1 << widths[source]) - 1)
                for target in (rule["equals"], rule["equals"] ^ (mask & -mask)):
                    if target < 1 << widths[source]:
                        tests.add((source, target))
            cases.extend((key, *sample(fields, 7, test)) for test in sorted(tests))
        export(capture, (packet / raw for _, raw, _ in cases))
        # Reject mismatched counts and malformed JSON byte strings at the Swift boundary.
        short = Path(folder) / "short.pcap"
        export(short, [packet / bytes.fromhex("fde80004616263")])
        name = "layers.dhcp6.DHCP6OptUnknown"
        if name not in headers:
            raise ValueError("Missing DHCPv6 option layout")
        for command in [f"header 0 28 {name}",
                        f"encode-header {name} " + '{"optcode":65000,"optlen":4,"data":"YWJj"}',
                        f"encode-header {name} " + '{"optcode":65000,"data":"!!!"}']:
            result = subprocess.run([binary, "inspect", short, f"catalog {path}", command],
                                    capture_output=True)
            if result.returncode <= 0:
                raise ValueError("Malformed variable field accepted or inspector crashed")
        checked = 0
        for start in range(0, len(cases), 24):
            batch = cases[start:start + 24]
            commands = [f"header {start + n} 28 {key}" for n, (key, _, _) in enumerate(batch)]
            output = subprocess.check_output([binary, "inspect", capture, f"catalog {path}", *commands],
                                             text=True).split("\n", 1)[1]
            decoder = json.JSONDecoder()
            for key, raw, expected in batch:
                response, end = decoder.raw_decode(output.lstrip())
                output = output.lstrip()[end:]
                if response != {"complete": headers[key]["complete"], "fields": expected}:
                    raise ValueError(f"Variable header mismatch for {key}")
                checked += compare_loaded({key: headers[key]}, {key: expected}, raw,
                                          SimpleNamespace(**dict(expected, original=raw)))
            if output.strip():
                raise ValueError("Unexpected inspector output")
            encodes = []
            for key, _, expected in batch:
                values = dict(expected)
                for field in headers[key]["fields"]:
                    for source in ("lengthFrom", "countFrom"):
                        if source in field:
                            values.pop(field[source], None)
                encodes.append(f"encode-header {key} " + json.dumps(values))
            result = subprocess.check_output([binary, "inspect", short, f"catalog {path}", *encodes],
                                             text=True).splitlines()[1:]
            if result != [raw.hex() for _, raw, _ in batch]:
                raise ValueError(f"Variable encoding mismatch in batch starting with {batch[0][0]}")
    print(f"Verified {len(cases)} variable header round trips, including {checked} Scapy reader comparisons")


def absorbs(fields, types):
    """Find nested records which keep trailing bytes and therefore have no fixed size."""
    return any(name in types and any(f["name"] == "$payload" for f in types[name])
               for field in fields for name in RecordLayouts.targets(field))


def compare_coverage(previous, source, records):
    """Reject coverage loss in individual declarations even when aggregate totals rise."""
    rank = {"untranslated": 0, "prefix": 1, "complete": 2}
    if previous.get("source") != source or not previous.get("records"):
        raise ValueError("Expected a same-version inventory with declaration records")
    changes = {}
    losses = []
    for key, before in previous["records"].items():
        after = records.get(key)
        if after is None:
            losses.append(f"{key} missing")
            continue
        old, new = before["status"], after["status"]
        if rank[new] < rank[old] or after["fields"] < before["fields"]:
            losses.append(f"{key} {old} ({before['fields']}) to {new} ({after['fields']})")
        if old != new:
            transition = f"{old} to {new}"
            changes[transition] = changes.get(transition, 0) + 1
    if losses:
        raise ValueError(f"{len(losses)} declaration regressions: " + ", ".join(losses[:10]))
    return changes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify", type=Path)
    parser.add_argument("--baseline", type=Path, help="Fail on per-declaration coverage loss")
    parser.add_argument("--coverage", type=Path, help="Write per-module declaration counts as JSON")
    parser.add_argument("--variable-output", type=Path, help="Write conditional and length-delimited layouts")
    parser.add_argument("--ndr-output", type=Path, help="Write stream-start NDR integer layouts")
    parser.add_argument("--record-output", type=Path, help="Write computed, nested and dispatched record layouts")
    parser.add_argument("--ndr-endian", choices=("little", "big"), default="little")
    args = parser.parse_args()
    if not (args.output or args.verify or args.baseline or args.coverage or args.variable_output or args.ndr_output
            or args.record_output):
        parser.error("Specify an output file or --verify")
    coverage = {}
    variable = {}
    ndr = {"little": {}, "big": {}}
    records = {}
    document = catalog(coverage, variable, ndr, records)
    modules = inventory()
    computed, types, reasons = RecordLayouts.catalog(modules["layers"] + modules["contrib"])
    for key in [k for k, layout in computed.items() if k in variable and absorbs(layout["fields"], types)]:
        # The first child keeps the remaining bytes as its payload, so a fixed-size child list would be wrong.
        del variable[key]
    ndr_counts = {}
    for name, layout in ndr["little"].items():
        group = ndr_counts.setdefault(name.rsplit(".", 1)[0], {"complete": 0, "prefix": 0})
        group["complete" if layout["complete"] else "prefix"] += 1
    totals = {key: sum(row[key] for row in coverage.values()) for key in next(iter(coverage.values()))}
    extensions = {}
    for name, layout in variable.items():
        if name in document["headers"] and document["headers"][name]["complete"]:
            raise ValueError(f"Unexpected variable extension for {name}")
        group = extensions.setdefault(name.rsplit(".", 1)[0], {"complete": 0, "prefix": 0})
        group["complete" if layout["complete"] else "prefix"] += 1
    if args.verify:
        verified, failures, counts = CheckRecords.verify(args.verify.resolve(), computed, types, document["source"])
        missing = {k for k, layout in computed.items() if layout["complete"]} - verified
        if missing or failures:
            raise ValueError(f"Record layout failures: {dict(list(failures.items())[:10])} {sorted(missing)[:10]}")
        print(f"Verified {len(verified)} complete record layouts in Swift and Scapy:", json.dumps(counts))
    names = {key: "fixed" for key in document["headers"]}
    names.update({key: "variable" for key in variable})
    names.update({key: "ndr" for key in ndr["little"]})
    union = {**document["headers"], **variable, **ndr["little"]}

    def extent(layout):
        # Flattened NDR parts and padding describe one Scapy field.
        return layout["complete"], len(RecordLayouts.names(layout["fields"]))
    for key, layout in computed.items():
        if key not in union or extent(layout) >= extent(union[key]):
            union[key], names[key] = layout, "record"
    complete = sum(h["complete"] for h in union.values())
    combined = dict(declarations=sum(totals.values()), complete=complete, prefix=len(union)-complete,
                    untranslated=sum(totals.values())-len(union),
                    representedModules=len({name.rsplit(".", 1)[0] for name in union}))
    print(f"Combined layouts: {complete} complete, {combined['prefix']} prefixes, "
          f"{combined['untranslated']} untranslated out of {combined['declarations']} declarations")
    if not union.keys() <= records.keys() or len(records) != combined["declarations"]:
        raise ValueError("Inconsistent declaration coverage")
    for key, record in records.items():
        if key not in union:
            record.update(status="untranslated", fields=0, reason=reasons.get(key, "Unsupported declaration"))
            continue
        layout = union[key]
        record.update(status="complete" if layout["complete"] else "prefix", catalog=names[key],
                      fields=extent(layout)[1])
        if not layout["complete"] and key in reasons:
            record["reason"] = reasons[key]
    for status in ("complete", "prefix", "untranslated"):
        if sum(r["status"] == status for r in records.values()) != combined[status]:
            raise ValueError(f"Inconsistent {status} count")
    changes = None
    if args.baseline:
        changes = compare_coverage(json.loads(args.baseline.read_text()), document["source"], records)
        print("No declaration regressions. Status changes", json.dumps(changes, sort_keys=True))
    if args.coverage:
        with args.coverage.open("x") as output:
            json.dump(dict(source=document["source"], combined=combined, totals=totals, modules=coverage,
                           variableExtensions=extensions, ndr=ndr_counts, records=records, changes=changes), output, indent=2)
            output.write("\n")
    with tempfile.TemporaryDirectory() as directory:
        path = args.output or Path(directory) / "layouts.json"
        with path.open("x") as output:
            json.dump(document, output, sort_keys=True, separators=(",", ":"))
        extended = dict(document, headers=variable)
        dynamic_path = args.variable_output or Path(directory) / "variable.json"
        with dynamic_path.open("x") as output:
            json.dump(extended, output, sort_keys=True, separators=(",", ":"))
        if args.record_output:
            with args.record_output.open("x") as output:
                json.dump(RecordLayouts.document(computed, types, document["source"]), output,
                          sort_keys=True, separators=(",", ":"))
        for endian, entries in ndr.items():
            destination = args.ndr_output if endian == args.ndr_endian else None
            ndr_path = destination or Path(directory) / f"ndr-{endian}.json"
            with ndr_path.open("x") as output:
                json.dump(dict(document, headers=entries, byteOrder=endian), output, sort_keys=True)
            if args.verify:
                NDRLayouts.verify(args.verify.resolve(), ndr_path, entries, endian)
        if args.verify:
            loaded = inventory()
            CheckRecords.load(loaded["layers"] + loaded["contrib"])
            verify(args.verify.resolve(), path, document)
            verify_variable(args.verify.resolve(), dynamic_path, extended)
        print(f"{len(variable)} variable layouts, "
              f"{sum(h['complete'] for h in variable.values())} reach the end of the declaration")
    headers = document["headers"]
    complete = sum(item["complete"] for item in headers.values())
    modules = len({name.rsplit(".", 1)[0] for name in headers})
    print(f"{complete} fixed declarations and {len(headers)-complete} prefixes across {modules} modules")
    if totals["fixed"] != complete or totals["prefix"] != len(headers) - complete:
        raise ValueError("Ambiguous or duplicate class definitions in catalog")
    print(f"Fixed catalog exclusions: {totals['decorated']} decorated, {totals['dynamic']} dynamic, "
          f"{totals['empty']} empty, {totals['unsupported']} without a supported prefix")
    if args.verify:
        print(f"Verified {len(headers) * 3} layout reads and byte round trips")


if __name__ == "__main__":
    main()
