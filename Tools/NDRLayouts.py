"""Offline NDR integer and context-handle headers at the start of a stream, with explicit byte order."""
import ast
import base64
import json
from pathlib import Path
import subprocess
import tempfile

from scapy.all import IP, UDP

if __package__:
    from .ScapyReplay import export, scalar_field
else:
    from ScapyReplay import export, scalar_field


def declarations(tree, endian):
    """Stop at the first pointer, union, unsupported nested object or context-dependent field."""
    if endian not in ("little", "big"):
        raise ValueError("Expected little or big byte order")
    kinds = {f"NDR{sign}{size}Field" for sign in ("", "Signed")
             for size in ("Short", "Int", "Long")}
    kinds.update(("NDRPacketField", "NDRContextHandle"))
    imported = {alias.asname or alias.name: alias.name for node in tree.body
                if isinstance(node, ast.ImportFrom) and node.module == "scapy.layers.dcerpc"
                for alias in node.names if alias.name in kinds}
    if not imported:
        return
    for node in tree.body:
        if not isinstance(node, ast.ClassDef) or node.decorator_list:
            continue
        for stmt in node.body:
            if (not isinstance(stmt, ast.Assign) or not isinstance(stmt.value, (ast.List, ast.Tuple))
                    or not any(isinstance(t, ast.Name) and t.id == "fields_desc" for t in stmt.targets)):
                continue
            fields, names = [], set()
            offset = 0
            for expr in stmt.value.elts:
                if (not isinstance(expr, ast.Call) or not isinstance(expr.func, ast.Name)
                        or expr.func.id not in imported or not expr.args
                        or not isinstance(expr.args[0], ast.Constant)):
                    break
                name = expr.args[0].value
                if not isinstance(name, str) or not name or name in names or name.startswith("$pad"):
                    break
                kind = imported[expr.func.id]
                if kind == "NDRPacketField":
                    if (len(expr.args) != 3 or not isinstance(expr.args[2], ast.Name)
                            or imported.get(expr.args[2].id) != "NDRContextHandle"):
                        break
                    # Scapy's NDRContextHandle always stores its attributes little-endian.
                    field = dict(name=name, bits=160, members=[
                        dict(name="attributes", bits=32, littleEndian=True),
                        dict(name="uuid", bits=128, binary=True)])
                    alignment = 4
                elif kind == "NDRContextHandle":
                    break
                else:
                    field = scalar_field(name, ("LE" if endian == "little" else "") + kind[3:])
                    alignment = field["bits"] // 8
                width = field["bits"] // 8
                padding = -offset % alignment
                if padding:
                    fields.append(dict(name=f"$pad{offset}", binary=True, bits=padding * 8))
                fields.append(field)
                offset += padding + width
                names.add(name)
            if fields and len(fields) <= 1024:
                yield node.name, dict(complete=len(names) == len(stmt.value.elts), fields=fields)


def verify(binary, path, headers, endian):
    """Use Scapy's alignment and field readers as an independent oracle for both NDR modes."""
    from scapy.layers import dcerpc
    length = max(sum(f["bits"] for f in h["fields"]) // 8 for h in headers.values())
    with tempfile.TemporaryDirectory() as folder:
        capture = Path(folder) / "ndr.pcap"
        packet = IP(src="192.0.2.1", dst="192.0.2.2") / UDP(sport=51000, dport=51001)
        payloads = [bytes((i + first) % 256 for i in range(length)) for first in (0, 128)]
        export(capture, (packet / data for data in payloads))
        for index, payload in enumerate(payloads):
            output = subprocess.check_output([binary, "inspect", capture, f"catalog {path}",
                                              f"check-headers {index} 28"], text=True)
            actual = json.loads(output.split("\n", 1)[1])
            if actual.keys() != headers.keys():
                raise ValueError("NDR catalog mismatch")
            for mode in (False, True):
                context = dcerpc.NDRPacket(ndrendian=endian, ndr64=mode)
                context.original = payload
                for key, layout in headers.items():
                    remaining, expected = payload, {}
                    padding = None
                    for field in layout["fields"]:
                        if field.get("binary"):
                            padding = field["name"]
                            continue
                        if field.get("members"):
                            reader = dcerpc.NDRPacketField(field["name"], None, dcerpc.NDRContextHandle)
                        else:
                            kind = {16: "Short", 32: "Int", 64: "Long"}[field["bits"]]
                            sign = "Signed" if field.get("signed") else ""
                            reader = getattr(dcerpc, f"NDR{sign}{kind}Field")(field["name"], 0)
                        before = remaining
                        remaining, value = reader.getfield(context, remaining)
                        if field.get("members"):
                            value = dict(attributes=value.attributes, uuid=base64.b64encode(value.uuid).decode())
                        expected[field["name"]] = value
                        pad = len(before) - len(remaining) - field["bits"] // 8
                        if pad:
                            expected[padding] = base64.b64encode(before[:pad]).decode()
                        padding = None
                    if expected != actual[key]:
                        raise ValueError(f"NDR alignment or value mismatch in {key}")
    print(f"Verified {len(headers)} {endian}-endian NDR layouts against NDR32 and NDR64 readers")
