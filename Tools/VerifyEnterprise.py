"""Independent offline enterprise fixture check. Requires Scapy 2.8.0."""
import argparse
import hashlib
import json
from collections import Counter
from ipaddress import ip_address
from pathlib import Path

from scapy.all import DNS, IP, IPv6, TCP, UDP, PcapReader
from scapy.contrib.coap import CoAP


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify_stream(flow, client, server):
    """Check complete half-streams after sequence and acknowledgment validation."""
    service = flow["service"]
    session = flow["session"]
    if service in {"smtp", "ftp", "imap", "pop3"}:
        commands, responses = {
            "smtp": ([b"EHLO client.example.test", b"QUIT"], [b"220", b"250", b"221"]),
            "ftp": ([b"NOOP", b"QUIT"], [b"220", b"200", b"221"]),
            "imap": ([b"A001 NOOP"], [b"* OK", b"A001 OK"]),
            "pop3": ([b"QUIT"], [b"+OK", b"+OK"]),
        }[service]
        lines = server.split(b"\r\n")
        ok = (client.split(b"\r\n") == commands + [b""] and lines[-1] == b""
              and len(lines) == len(responses) + 1
              and all(line.startswith(code + b" ") for line, code in zip(lines, responses)))
    elif service == "ldap":
        from scapy.layers.ldap import LDAP, LDAP_BindRequest, LDAP_BindResponse
        request, reply = LDAP(bytes(client)), LDAP(bytes(server))
        ok = (request.messageID.val == reply.messageID.val == session % 127 + 1
              and isinstance(request.protocolOp, LDAP_BindRequest)
              and isinstance(reply.protocolOp, LDAP_BindResponse)
              and reply.protocolOp.resultCode.val == 0)
    elif service == "tacacs":
        from scapy.contrib import tacacs
        tacacs.SECRET = "swiftpacketbench"
        ok = True
        for data, kind in ((client, tacacs.TacacsAuthorizationRequest), (server, tacacs.TacacsAuthorizationReply)):
            packet = tacacs.TacacsHeader(bytes(data))
            ok &= isinstance(packet.payload, kind) and packet.session_id == 0x5b000000 + session
            ok &= packet.length == len(data) - 12
            words, layer = [], packet.payload.payload
            while isinstance(layer, tacacs.TacacsPacketArguments):
                words.append(layer.data)
                layer = layer.payload
            ok &= words == ([b"priv-lvl=15"] if data is server else
                            [b"service=shell", b"cmd=show", b"cmd-arg=version", b"cmd-arg=<cr>"])
    elif service == "ldapSASL":
        from scapy.layers.kerberos import KRB_GSS_Wrap
        from scapy.layers.ldap import LDAP, LDAP_SASL_Buffer, LDAP_SearchRequest, LDAP_SearchResponseResultDone
        ok = True
        for data, kind in ((client, LDAP_SearchRequest), (server, LDAP_SearchResponseResultDone)):
            buffer = LDAP_SASL_Buffer(bytes(data))
            wrap = buffer.Buffer.root
            body = bytes(data[20:])
            count = wrap.RRC % len(body)
            message = LDAP((body[count:] + body[:count])[:-wrap.EC])
            ok &= (buffer.BufferLength == len(data) - 4 and isinstance(wrap, KRB_GSS_Wrap)
                   and wrap.SND_SEQ == session and int(wrap.Flags) & 1 == (data is server)
                   and message.messageID.val == session % 127 + 1 and isinstance(message.protocolOp, kind))
    elif service == "dfs":
        from scapy.layers.smb2 import (SMB2_Header, SMB2_IOCTL_Request, SMB2_IOCTL_Response,
                                       SMB2_IOCTL_RESP_GET_DFS_Referral)
        request, reply = SMB2_Header(bytes(client[4:])), SMB2_Header(bytes(server[4:]))
        path = f"\\example.test\\share{session}".encode("utf-16-le")
        ok = (request.MID == reply.MID == session and request.Command == reply.Command == 11
              and SMB2_IOCTL_Request in request and SMB2_IOCTL_Response in reply
              and request[SMB2_IOCTL_Request].CtlCode == reply[SMB2_IOCTL_Response].CtlCode == 0x60194
              and bytes(client[124:]) == b"\4\0" + path + b"\0\0")
        referral = SMB2_IOCTL_RESP_GET_DFS_Referral(bytes(server[116:]))
        names = [entry.NetworkAddress for entry in referral.ReferralBuffer]
        names = [n.decode("utf-16-le") if isinstance(n, bytes) else n for n in names]
        ok &= (referral.PathConsumed == len(path) and [n.rstrip("\0") for n in names]
               == [f"\\files{i}.example.test\\share{session}" for i in (1, 2)])
    elif service == "smb":
        from scapy.layers.smb2 import SMB2_Header
        ok = True
        for direction, data in enumerate((client, server)):
            header = SMB2_Header(bytes(data[4:]))
            ok &= (int.from_bytes(data[:4], "big") == len(data) - 4 == 68
                   and header.Command == 13 and header.MID == session
                   and int(header.Flags) & 1 == direction and data[68:] == b"\4\0\0\0")
    elif service == "modbus":
        from scapy.contrib.modbus import ModbusADURequest, ModbusADUResponse
        req, res = ModbusADURequest(bytes(client)), ModbusADUResponse(bytes(server))
        ok = (req.transId == res.transId == session and req.unitId == res.unitId == 1
              and req.funcCode == res.funcCode == 3 and req.quantity == 1
              and res.registerVal == [42])
    elif service == "http2":
        from scapy.contrib.http2 import H2Frame
        preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
        ok = client == preface + server and len(server) == 18
        for flag in (0, 1):
            frame = H2Frame(bytes(server[9 * flag:9 * (flag + 1)]))
            ok &= frame.type == 4 and frame.stream_id == frame.len == 0 and server[9 * flag + 4] == flag
    elif service == "bgp":
        ok = client == server == b"\xff" * 16 + b"\0\x13\4"
    elif service == "postgres":
        ok = client == b"Q\0\0\0\5\0" and server == b"I\0\0\0\4Z\0\0\0\5I"
    elif service == "mysql":
        ok = client == b"\1\0\0\0\x0e" and server == b"\7\0\0\1\0\0\0\2\0\0\0"
    elif service == "redis":
        ok = client == b"*1\r\n$4\r\nPING\r\n" and server == b"+PONG\r\n"
    else:
        return
    require(ok, f"invalid {service} exchange in session {session}")


def verify(path, manifest):
    require(manifest["schemaVersion"] == 1, "unknown manifest schema")
    require(hashlib.sha256(path.read_bytes()).hexdigest() == manifest["captureSHA256"],
            "capture digest mismatch")
    expected = {}
    services = {"http": 80, "tls": 443, "https12": 443, "https13": 443,
                "ssh": 22, "sshSession": 22, "smtp": 25, "imap": 143, "pop3": 110,
                "ftp": 21, "ldap": 389, "smb": 445, "redis": 6379, "mysql": 3306,
                "postgres": 5432, "tacacs": 49, "ldapSASL": 389, "dfs": 445, "http2": 8080, "modbus": 502, "bgp": 179}
    applications = {"sflow": 6343, "coap": 5683, "dns": 53, "sip": 5060, "ntp": 123, "syslog": 514, "netflow5": 2055}
    sessions = set()
    for flow in manifest["flows"]:
        key = (flow["transport"], ip_address(flow["client"]), flow["clientPort"],
               ip_address(flow["server"]), flow["serverPort"])
        require(key not in expected, f"duplicate flow {key}")
        label = flow["service"]
        ports = services if key[0] == "tcp" else applications
        require(ports.get(label) == key[4], f"wrong service port for {key}")
        session = flow["session"]
        client_port = 49152 + session
        if key[0] == "udp" and client_port == 51820:
            client_port = 65535
        require(client_port == key[2], f"wrong client port for {key}")
        require((session, key[0]) not in sessions, f"duplicate session transport for {key}")
        sessions.add((session, key[0]))
        expected[key] = flow
    require(expected and sessions == {(i, t) for i in range(len(expected) // 2)
                                      for t in ("tcp", "udp")}, "incomplete session pairs")
    observed = {}
    sequences = {}
    streams = {}
    dns = {}
    packets = 0
    previous = -1
    with PcapReader(str(path)) as reader:
        for i, packet in enumerate(reader):
            packets += 1
            time = int(packet.time * 1_000_000)
            require(time >= previous, f"time reversal at {i}")
            previous = time
            ip = packet[IP] if IP in packet else packet[IPv6]
            segment = ip.payload
            require(isinstance(segment, (TCP, UDP)), f"unexpected transport at {i}")
            tcp = isinstance(segment, TCP)
            reply = segment.sport < 49152
            src = (ip_address(ip.src), segment.sport)
            dst = (ip_address(ip.dst), segment.dport)
            key = ("tcp" if tcp else "udp", *(dst + src if reply else src + dst))
            require(key in expected, f"unknown flow at {i}")
            counts = observed.setdefault(key, Counter(firstMicrosecond=time))
            counts["lastMicrosecond"] = time
            side = "server" if reply else "client"
            counts[side + "Packets"] += 1
            counts[side + "Bytes"] += len(packet.original)
            if tcp:
                nxt = sequences.setdefault(key, [None, None])
                if nxt[reply] is None:
                    require(segment.flags.S and bool(segment.flags.A) == reply,
                            f"missing opening SYN at {i}")
                else:
                    require(segment.seq == nxt[reply] and not segment.flags.S,
                            f"sequence mismatch at {i}")
                if segment.flags.A:
                    require(segment.ack == nxt[not reply], f"acknowledgment mismatch at {i}")
                body = segment.original[segment.dataofs * 4:]
                streams.setdefault(key, (bytearray(), bytearray()))[reply].extend(body)
                length = len(body) + int(segment.flags.S) + int(segment.flags.F)
                nxt[reply] = (segment.seq + length) % (1 << 32)
                if segment.flags.F:
                    counts[side + "FIN"] += 1
            elif expected[key]["service"] == "sflow":
                payload = bytes(segment.payload)
                require(len(payload) == 144 and int.from_bytes(payload[16:20], "big") == expected[key]["session"]
                        and int.from_bytes(payload[32:36], "big") == len(payload) - 36
                        and int.from_bytes(payload[52:56], "big") == len(payload) - 56, f"sFlow lengths at {i}")
            elif expected[key]["service"] == "coap":
                message = CoAP(bytes(segment.payload))
                session = expected[key]["session"]
                require(message.msg_id == session and message.token == session.to_bytes(2, "big"),
                        f"CoAP correlation mismatch at {i}")
                require((message.type, message.code) == ((2, 69) if reply else (0, 1)),
                        f"CoAP direction mismatch at {i}")
                if reply:
                    require(bytes(message.payload) == b"21.5", f"CoAP content mismatch at {i}")
                else:
                    require(("Uri-Path", b"temperature") in message.options, f"CoAP path mismatch at {i}")
            elif expected[key]["service"] == "dns":
                msg = packet[DNS]
                question = (msg.id, msg.qd[0].qname, msg.qd[0].qtype)
                require(bool(msg.qr) == reply, f"DNS direction mismatch at {i}")
                if reply:
                    require(dns.pop(key, None) == question and ip_address(msg.an[0].rdata) == key[3],
                            f"DNS answer mismatch at {i}")
                else:
                    dns[key] = question
            # Leave application bytes opaque when independently rebuilding both checksums.
            payload = segment.original[segment.dataofs * 4 if tcp else 8:]
            segment.remove_payload()
            if payload:
                segment.add_payload(payload)
            del segment.chksum
            if isinstance(ip, IP):
                del ip.chksum
                del ip.len
            else:
                del ip.plen
            if not tcp:
                del segment.len
            require(bytes(packet) == packet.original, f"wire mismatch at {i}")
    require(not dns and observed.keys() == expected.keys(), "missing exchanges or flows")
    for key, counts in observed.items():
        for field in ("clientPackets", "clientBytes", "serverPackets", "serverBytes",
                      "firstMicrosecond", "lastMicrosecond"):
            require(counts[field] == expected[key][field], f"{key} differs in {field}")
        if key[0] == "tcp":
            verify_stream(expected[key], *streams[key])
            require(counts["clientFIN"] == counts["serverFIN"] == 1, f"incomplete close {key}")
    print(f"Verified {packets} packets and {len(expected)} flows with Scapy")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("truth", type=Path)
    args = parser.parse_args()
    verify(args.capture, json.loads(args.truth.read_text()))
