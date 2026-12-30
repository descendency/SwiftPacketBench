"""Scapy authoring, extension inventory and local transport for SwiftPacketBench."""
import argparse
import code
import json
from importlib import import_module
import platform
import socket
import time
from decimal import Decimal
from pathlib import Path

import scapy
from scapy import all as layers
from scapy.automaton import Automaton, ATMT
from scapy.pipetool import PipeEngine, Source, Drain, Sink

if __package__:
    from .ScapyFlow import benchmark_flows, export_flows, web_office
    from .ScapyReplay import audit, benchmark, export, inspect_packets, native_fields, native_measurements, native_header, edit_datagram, office, transform
else:
    from ScapyFlow import benchmark_flows, export_flows, web_office
    from ScapyReplay import audit, benchmark, export, inspect_packets, native_fields, native_measurements, native_header, edit_datagram, office, transform


def inventory():
    # Enumerate installed files without executing optional module initializers.
    package = Path(scapy.__file__).parent
    groups = {}
    for group in ("layers", "contrib"):
        groups[group] = sorted(
            ".".join(path.relative_to(package).with_suffix("").parts)
            for path in (package / group).rglob("*.py")
            if not path.name.startswith("_") and path.name != "all.py"
        )
    return {"scapy": scapy.__version__, "platform": platform.system(), **groups}


def extension(module):
    """Load a selected installed Scapy module into the caller's Python session."""
    catalog = inventory()
    if module not in catalog["layers"] and module not in catalog["contrib"]:
        raise ValueError("Select a module from catalog()")
    return import_module("scapy." + module)


def loopback(packets, timeout=1.0):
    """Move fixture datagrams between two connected, ephemeral loopback sockets.

    Preserve the logical endpoints of each fixture for subsequent offline replay.
    Use the receive times as virtual capture offsets. No raw socket is needed.
    """
    sockets = {}
    start = time.monotonic_ns()
    try:
        for original in packets:
            if not isinstance(original, layers.Ether) or not isinstance(original.payload.payload, layers.UDP):
                raise ValueError("Expected Ethernet / IP / UDP fixtures")
            ip = original.payload
            udp = ip.payload
            if isinstance(ip, layers.IP):
                family, host = socket.AF_INET, "127.0.0.1"
            elif isinstance(ip, layers.IPv6):
                family, host = socket.AF_INET6, "::1"
            else:
                raise ValueError("Expected IPv4 or IPv6")
            if family not in sockets:
                pair = sockets[family] = []
                for _ in range(2):
                    sock = socket.socket(family, socket.SOCK_DGRAM)
                    pair.append(sock)
                    sock.settimeout(timeout)
                    sock.bind((host, 0))
                pair[0].connect(pair[1].getsockname())
                pair[1].connect(pair[0].getsockname())
            direction = (ip.src, udp.sport) > (ip.dst, udp.dport)
            sender, receiver = sockets[family][::(-1 if direction else 1)]
            data = bytes(udp.payload)
            if sender.send(data) != len(data) or receiver.recv(65535) != data:
                raise RuntimeError("Loopback datagram mismatch")
            copy = original.copy()
            copy.time = Decimal((time.monotonic_ns() - start) // 1000) / 1000000
            yield copy
    finally:
        for pair in sockets.values():
            for sock in pair:
                sock.close()


class ReplaySink(Sink):
    """Scapy PipeTools sink with explicit, bounded batches and a final flush."""

    def __init__(self, binary, batch=4096, options=()):
        super().__init__()
        if batch < 1:
            raise ValueError("Expected a positive batch size")
        self.binary = binary
        self.batch = batch
        self.options = options
        self.pending = []
        self.reports = []

    def push(self, packet):
        self.pending.append(packet.copy())
        if len(self.pending) >= self.batch:
            self.flush()

    def flush(self):
        if self.pending:
            report = benchmark(self.binary, self.pending, *self.options)
            self.reports.append(report)
            self.pending.clear()

    def stop(self):
        self.flush()


def namespace(binary, packets):
    names = {name: cls for name, cls in vars(layers).items()
             if isinstance(cls, type) and issubclass(cls, layers.Packet)}

    def replay(items=None, *options, pcapng=False):
        return benchmark(binary, packets if items is None else items, *options, pcapng=pcapng)

    def flows(engine, items=None, **options):
        return benchmark_flows(binary, engine, packets if items is None else items, **options)

    def wire_audit(items=None, bindings=()):
        return audit(binary, packets if items is None else items, bindings)

    def native(items=None, *commands):
        return transform(binary, packets if items is None else items, *commands)

    def inspect_native(command, items=None, bindings=()):
        return inspect_packets(binary, packets if items is None else items, command, bindings)

    def fields(packet, layer, occurrence=1, *, prefix=None):
        return native_fields(binary, packet, layer, occurrence, prefix=prefix)

    def measurements(packet, layer, occurrence=1, *, prefix=None):
        return native_measurements(binary, packet, layer, occurrence, prefix=prefix)

    def encode_header(packet, layer, values, occurrence=1, *, prefix=None):
        return native_header(binary, packet, layer, values, occurrence, prefix=prefix)

    def edit_udp(packet, layer, **changes):
        return edit_datagram(binary, packet, layer, changes)

    names.update(web_office=web_office, flows=flows, export_flows=export_flows,
                 measurements=measurements, edit_udp=edit_udp, fields=fields, encode_header=encode_header, inspect_native=inspect_native, native=native, audit=wire_audit, export=export, extension=extension, packets=packets, replay=replay, office=office, loopback=loopback,
                 catalog=inventory, rdpcap=layers.rdpcap, hexdump=layers.hexdump,
                 bind_layers=layers.bind_layers, load_contrib=layers.load_contrib,
                 Automaton=Automaton, ATMT=ATMT, PipeEngine=PipeEngine, Source=Source,
                 Drain=Drain, Sink=Sink, sink=lambda **kw: ReplaySink(binary, **kw))
    return names


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    cmd = parser.add_subparsers(dest="command", required=True)
    cmd.add_parser("catalog")
    generate = cmd.add_parser("export")
    generate.add_argument("path")
    generate.add_argument("sessions", type=int)
    console = cmd.add_parser("shell")
    console.add_argument("binary")
    console.add_argument("capture", nargs="?")
    local = cmd.add_parser("loopback")
    local.add_argument("binary")
    local.add_argument("sessions", type=int)
    local.add_argument("options", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.command == "catalog":
        print(json.dumps(inventory(), indent=2))
    elif args.command == "export":
        if not 1 <= args.sessions <= 16000:
            parser.error("sessions must be 1...16000")
        print(json.dumps(export(args.path, office(args.sessions)), indent=2))
    elif args.command == "loopback":
        if not 1 <= args.sessions <= 16000:
            parser.error("sessions must be 1...16000")
        print(json.dumps(benchmark(args.binary, loopback(office(args.sessions)), *args.options), indent=2))
    else:
        packets = layers.rdpcap(args.capture) if args.capture else layers.PacketList(list(office(4)))
        names = namespace(Path(args.binary).resolve(), packets)
        try:
            import readline
            import rlcompleter
            readline.set_completer(rlcompleter.Completer(names).complete)
            readline.parse_and_bind("bind ^I rl_complete" if "libedit" in (readline.__doc__ or "")
                                    else "tab: complete")
        except ImportError:
            pass
        code.interact(banner="PacketLab | packets.summary() | replay() | catalog() | exit()",
                      local=names, exitmsg="")


if __name__ == "__main__":
    main()
