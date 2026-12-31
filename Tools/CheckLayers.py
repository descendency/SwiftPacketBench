"""Exercise native decoder dispatch and byte replay with offline Scapy frames."""
import argparse
from pathlib import Path
import subprocess
import tempfile

import scapy.all as s
from scapy.layers.pflog import PFLog
from scapy.contrib.coap import CoAP
from scapy.contrib.mqtt import MQTT
from scapy.contrib.automotive.someip import SOMEIP
from scapy.contrib.geneve import GENEVE
from scapy.contrib.mpls import MPLS
from scapy.contrib.ospf import OSPF_Hdr, OSPF_Hello

from ScapyReplay import audit, export
from VerifyEnterprise import require


def vectors():
    mac = dict(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    eth = s.Ether(**mac)
    ip = s.IP(src="192.0.2.1", dst="192.0.2.2")
    v6 = s.IPv6(src="2001:db8::1", dst="2001:db8::2")
    udp = s.UDP(sport=51000, dport=51001)
    inner = eth / ip / s.ICMP()
    yield "Ethernet IPv4 ICMPv4", inner
    yield "IPv6 ICMPv6", eth / v6 / s.ICMPv6EchoRequest()
    yield "ARP", eth / s.ARP(hwsrc=mac["src"], psrc=ip.src, pdst=ip.dst)
    yield "802.1Q MPLS", eth / s.Dot1Q(vlan=31, type=0x8847) / MPLS(label=42) / ip / udp
    yield "LLC STP", s.Dot3(**mac) / s.LLC(dsap=66, ssap=66, ctrl=3) / s.STP()
    yield "CDP", s.Dot3(**mac) / s.LLC() / s.SNAP(OUI=12, code=0x2000) / bytes.fromhex("02b400000001000752310a")
    yield "LLDP", s.Ether(**mac, type=0x88cc) / bytes.fromhex("02070402000000000104020531060200780000")
    yield "EAPOL EAP", eth / s.EAPOL(type=0) / s.EAP(code=3, id=5)
    yield "PPPoE PPP", eth / s.PPPoE(sessionid=1) / s.PPP() / ip / udp
    yield "GRE", eth / ip / s.GRE() / ip / udp
    yield "ERSPAN", eth / ip / s.GRE(proto=0x88be, seqnum_present=1, sequence_number=3) / bytes.fromhex("1064000a00000001") / inner
    yield "EtherIP", eth / s.IP(src=ip.src, dst=ip.dst, proto=97) / b"\x30\0" / inner
    yield "VXLAN", eth / ip / s.UDP(sport=51000, dport=4789) / s.VXLAN(flags=8, vni=12) / inner
    yield "Geneve", eth / ip / s.UDP(sport=51000, dport=6081) / GENEVE(vni=42, proto=0x6558) / inner
    yield "IPv6HopByHop IPv6Routing IPv6DestinationOptions", eth / v6 / s.IPv6ExtHdrHopByHop() / s.IPv6ExtHdrRouting() / s.IPv6ExtHdrDestOpt() / udp
    yield "IPv6Fragment", eth / v6 / s.IPv6ExtHdrFragment(id=5) / udp
    yield "DHCPv4", eth / ip / s.UDP(sport=68, dport=67) / s.BOOTP() / s.DHCP(options=[("message-type", "discover"), "end"])
    yield "DHCPv6", eth / v6 / s.UDP(sport=546, dport=547) / s.DHCP6_Solicit(trid=14)
    yield "DNS UDP", eth / ip / s.UDP(sport=51000, dport=53) / s.DNS(qd=s.DNSQR(qname="example.test"))
    yield "TCP TLS", eth / ip / s.TCP(sport=443, dport=51000, flags="PA") / bytes.fromhex("15030300020100")
    yield "TLS Payload", eth / ip / s.TCP(sport=443, dport=51000, flags="PA") / bytes.fromhex("15030300020100170303")
    yield "OSPF", eth / ip / OSPF_Hdr() / OSPF_Hello()
    yield "SCTP", eth / ip / s.SCTP(sport=5001, dport=5002) / s.SCTPChunkShutdownComplete()
    for name, proto, body in [
        ("AH", 51, "3b0100000000000100000001"),
        ("ESP", 50, "0000000100000002" + "00" * 16),
        ("IGMP", 2, "110a000000000000"),
        ("UDPLite", 136, "c001c00200080001"),
        ("VRRP", 112, "2101640100010000c00002010000000000000000"),
    ]:
        yield name, eth / s.IP(src=ip.src, dst=ip.dst, proto=proto) / bytes.fromhex(body)
    for name, port, data in [
        ("NTP", 123, "23" + "00" * 47),
        ("GTPv1", 2152, "30ff001c00000001" + bytes(ip / udp).hex()),
        ("BFD", 3784, "20c003180000000100000002000f4240000f424000000000"),
        ("RADIUS", 1812, "01010014" + "00" * 16),
        ("WireGuard", 51820, "0400000001000000" + "00" * 24),
        ("DTLS", 443, "15fefd000000000000000100020100"),
        ("DTLS Payload", 443, "15fefd00000000000000010002010017fefd"),
        ("QUIC", 443, "c000000000000000000001"),
        ("NetFlow", 2055, "000a0010000000010000000200000003"),
        ("sFlow", 6343, "0000000500000001c000020100000000000000010000000200000000"),
        ("Syslog", 514, b"<13>test".hex()),
        ("SIP", 5060, b"SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n".hex()),
        ("Kerberos", 88, "7e11300fa003020105a10302011ea603020119"),
        ("L2TP", 1701, "c802000e00010002000300040102"),
    ]:
        yield name, eth / ip / s.UDP(sport=51000, dport=port) / bytes.fromhex(data)
    yield "CoAP", eth / ip / s.UDP(sport=51000, dport=5683) / CoAP(
        code=1, msg_id=42, token=b"xy", options=[("Uri-Path", b"room"), ("Uri-Path", b"temperature")])
    yield "MQTT", eth / ip / s.TCP(sport=51000, dport=1883, flags="PA") / MQTT(type=12)
    yield "SOME/IP", eth / ip / s.UDP(sport=51000, dport=30490) / SOMEIP(srv_id=1, session_id=3)
    yield "LinuxSLL", s.CookedLinux(proto=0x800) / ip / udp
    yield "LinuxSLL2", s.CookedLinuxV2(proto=0x800) / ip / udp
    yield "IPv4", ip / udp
    yield "IPv6", v6 / udp
    yield "PFLog", PFLog(iface=b"en0") / ip / udp
    yield "RUDP", eth / ip / udp / bytes.fromhex("80060100123461")
    yield "Loopback", s.Loopback(type=2) / ip / udp
    yield "802.11", s.Dot11()
    yield "Radiotap 802.11", s.RadioTap(present="Flags", Flags=32) / s.Dot11()


def check(binary):
    seen = set()
    failures = []
    for i, (names, packet) in enumerate(vectors()):
        bindings = {"RUDP": [("udp", 51001, "RUDP")], "MQTT": [("tcp", 1883, "MQTT")],
                    "SOME/IP": [("udp", 30490, "SOME/IP")]}.get(names, [])
        result = audit(binary, [packet], bindings)
        if result["exact"] != 1 or not set(names.split()) <= result["layers"].keys():
            failures.append((names, result))
        seen.update(result["layers"])
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "inventory.pcap"
        export(path, [s.Dot11()])
        registered = set(subprocess.check_output([binary, "inspect", path, "layers"], text=True).splitlines())
    require(not failures, str(failures))
    missing = registered - {"RawIP", "802.11 (padded)"} - seen
    require(not missing, f"missing layer vectors {sorted(missing)}")
    print(f"Verified {i + 1} offline vectors across {len(seen - {'Payload'})} decoded layer types")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    check(parser.parse_args().binary.resolve())
