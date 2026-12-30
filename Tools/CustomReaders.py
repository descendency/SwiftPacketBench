"""Describe Scapy fields with hand-written getfield methods in the portable record language.

Each reader is keyed by the class that defines getfield. A changed Scapy reader is caught when real Scapy dissects
the generated samples.
"""
if __package__:
    from . import SourceModel
    from .SourceModel import Module, Unsupported
else:
    import SourceModel
    from SourceModel import Module, Unsupported


def u8(name, **extra):
    return dict(name=name, bits=8, **extra)


def u16(name, **extra):
    return dict(name=name, bits=16, **extra)


def data(name, length=None, **extra):
    """Bytes with a computed length, or everything left."""
    extra.update(dict(remaining=True) if length is None else dict(lengthExpr=length))
    return dict(name=name, bits=0, binary=True, **extra)


def line_end(label=""):
    """A carriage return and line feed, added when omitted."""
    return [data(f"$pad_{label}cr", 1, fill=13), data(f"$pad_{label}lf", 1, fill=10)]


def ceiling(bits):
    return ["//", ["+", bits, 7], 8]


def peek16(offset):
    return ["|", ["<<", ["peek", offset], 8], ["peek", offset + 1]]


class CustomReaders:
    """Reader methods used by RecordLayouts.Translator."""
    def custom_reader(self, key):
        return {
            "layers.inet.DestIPField": self.destination,
            "layers.inet.TCPOptionsField": self.tcp_options,
            "layers.dhcp.DHCPOptionsField": self.dhcp_options,
            "layers.dns.ClientSubnetv4": self.subnet,
            "layers.inet6._IP6PrefixField": self.neighbor_prefix,
            "layers.inet6._PREF64": self.translation_prefix,
            "layers.dhcp6._UserClassDataField": self.packets,
            "layers.tls.handshake._ASN1CertLenField": self.three_bytes,
            "layers.tls.handshake._ASN1CertListField": self.certificates,
            "layers.tls.handshake._ASN1CertField": self.certificate,
            "layers.tls.handshake._CertAuthoritiesField": self.authorities,
            "layers.ppp._PPPProtoField": self.compressed_protocol,
            "layers.ms_nrtp.MSBExtendedFieldLen": self.prefixed_length,
            "layers.dot15d4.dot15d4AddressField": self.radio_address,
            "layers.tls.handshake._CipherSuitesField": self.suites,
            "layers.tls.handshake_sslv2._SSLv2CipherSuitesField": self.suites,
            "layers.tls.handshake_sslv2._SSLv2CipherSuiteField": lambda kind, bound, state, last: [
                dict(name=self.name(bound), bits=24)],
            "layers.tls.handshake_sslv2._SSLv2CertDataField": lambda kind, bound, state, last: [
                data(self.name(bound), self.size(bound.get("length_from"), state), _opaque=True)],
            "layers.inet6.NIQueryDataField": self.node_query,
            "layers.inet6.NIReplyDataField": self.node_reply,
            "contrib.http2.HPackStrLenField": lambda kind, bound, state, last: [
                data(self.name(bound), self.size(bound.get("length_from"), state), _opaque=True,
                     _huffman=bound.get("type_from"))],
            "layers.bluetooth4LE.BTLEChanMapField": lambda kind, bound, state, last: [
                dict(name=self.name(bound), bits=40, littleEndian=True)],
            "layers.sctp._SCTPChunkDataField": self.chunk_data,
            "layers.tls.keyexchange.SigAndHashAlgField": self.negotiated(0x303),
            "layers.tls.keyexchange.SigLenField": self.negotiated(0x300),
            "layers.tls.keyexchange.SigValField": self.signature_bytes,
            "layers.tls.keyexchange._TLSSignatureField": self.signature,
            "layers.tls.keyexchange._TLSServerParamsField": self.server_parameters,
            "layers.tls.handshake._TLSCKExchKeysField": lambda kind, bound, state, last: [
                # The key exchange method is only known from an earlier message.
                dict(name=self.name(bound), bits=0, type=self.record(Module.load("packet").lookup("Raw")),
                     lengthExpr=self.size(bound.get("length_from"), state), _converted=True)],
            "layers.ntp.NTPExtPacketListField": self.time_extensions,
            "layers.ssh._SSHHeaderField": self.banner,
            "layers.ssh.SSHPacketStringField": self.typed_string,
            "layers.ssh._SSHPublicKey": self.identified("_SSH_publickeys"),
            "layers.ssh._SSHSignature": self.identified("_SSH_signatures"),
            "layers.ssh._SSHCertificate": self.identified("_SSH_certificates"),
            "layers.inet._ICMPExtensionPadField": lambda *_: [],
            "layers.inet._ICMPExtensionField": self.error_extension,
            "layers.quic.QuicVarLenField": self.short_integer,
            "layers.tls.quic._QuicTransportParametersField": self.transport_parameters,
            "contrib.gtp.FQDNField": self.short_name,
            "contrib.coap._CoAPOptsField": self.message_options,
            "contrib.coap._CoAPPaymark": lambda kind, bound, state, last: [
                # Options only end at this marker or at the end of the message.
                data(self.name(bound), ["min", ["available"], 1], _converted=True)],
            "layers.sixlowpan.IP6FieldLenField": self.shortened_address,
            "contrib.mysql.MySQLByteLenStrField": lambda kind, bound, state, last: [
                dict(name=self.name(bound), bits=0, members=[u8("marker"), data("data", "marker")], _number=True)],
            "contrib.mysql.MySQLTextRowValuesField": self.row_values,
            "contrib.mysql.MySQLLenEncIntField": self.encoded_integer,
            "contrib.mysql.MySQLLenEncStrField": self.encoded_string,
            "contrib.mqttsn.VariableFieldLenField": self.escaped_length,
            "layers.dns._DNSPacketListField": self.name_records,
            "layers.tls.extensions._ExtensionsLenField": self.extensions_length,
            "layers.tls.extensions._ExtensionsField": self.extensions,
            "layers.tls.handshake._VerifyDataField": self.verify_data,
            "layers.zigbee._DiscreteString": self.attribute_value,
            "layers.eap.MKAParamSetPacketListField": self.framed(["+", 4, ["&", peek16(2), 0xfff]]),
            "contrib.bgp.BGPORFEntryPacketListField": self.refresh_filters,
            "contrib.bgp._ORFNLRIPacketField": self.filter_prefix,
            "layers.ntp.NTPPrivateReqPacketListField": self.private_items(False),
            "layers.ntp.NTPPrivateRespPacketListField": self.private_items(True),
            "contrib.bgp.BGPFieldIPv4": self.prefix(4),
            "contrib.bgp.BGPFieldIPv6": self.prefix(16),
            "contrib.bgp.ASPathSegmentPacketListField": self.path_segments,
            "contrib.bgp.BGPOptParamPacketListField": self.framed(["+", 2, ["peek", 1]]),
            "contrib.bgp.BGPCapORFBlockPacketListField": self.framed(["+", 5, ["*", ["peek", 4], 2]]),
            "contrib.bgp._ExtCommsPacketListField": self.framed(["min", 8, ["available"]]),
            "contrib.bgp.BGPPathAttrPacketListField": self.framed(
                ["if", ["&", ["peek", 0], 16], ["+", 4, peek16(2)], ["+", 3, ["peek", 2]]]),
            "contrib.bgp.BGPNLRIPacketListField": self.routes,
            "contrib.bgp.MPReachNLRIPacketListField": self.reachable_routes,
            "contrib.openflow3.MatchField": self.match,
            "contrib.openflow3.OXMPacketListField": self.match_fields,
            "layers.ntlm._NTLMPayloadField": self.offset_payload,
            "contrib.isis.ISIS_AreaIdField": self.area,
            "contrib.eigrp.EigrpIPField": self.eigrp(4),
            "contrib.eigrp.EigrpIP6Field": self.eigrp(16),
            "contrib.ldp.FecTLVField": self.forwarding_classes,
            "contrib.ldp.LabelTLVField": self.label,
            "contrib.ldp.AddressTLVField": self.interface_addresses,
            "contrib.ldp.StatusTLVField": self.fixed_group(
                u16("type"), u16("length"), dict(name="e", bits=1), dict(name="f", bits=1),
                dict(name="code", bits=30), dict(name="messageID", bits=32), u16("messageType")),
            "contrib.ldp.CommonHelloTLVField": self.fixed_group(
                u16("type"), u16("length"), u16("holdTime"), dict(name="targeted", bits=1),
                dict(name="request", bits=1), dict(name="reserved", bits=14)),
            "contrib.ldp.CommonSessionTLVField": self.fixed_group(
                u16("type"), u16("length"), u16("version"), u16("keepalive"), dict(name="advertisement", bits=1),
                dict(name="loopDetection", bits=1), dict(name="reserved", bits=6), u8("pathVectorLimit"),
                u16("maximumLength"), dict(name="receiver", bits=32), u16("labelSpace")),
            "contrib.mqtt.VariableFieldLenField": self.continued_length,
        }.get(key)

    # Internet options and addresses

    def destination(self, kind, bound, state, last):
        return self.scalar("IPField", bound, state, last)

    def group(self, bound, members, **extra):
        """A list whose elements Scapy stores as tuples or converted values."""
        return dict(name=self.name(bound), bits=0, members=members, list=True, _element=True, **extra)

    def tcp_options(self, kind, bound, state, last):
        if "dataofs" not in state.fields:
            raise Unsupported("TCP header length")
        option = [u8("kind"),
                  # Scapy ignores everything after the end marker.
                  data("$padding", ["available"], when=["==", "kind", 0]),
                  u8("length", when=[">", "kind", 1]),
                  data("value", ["-", "length", 2], when=[">", "kind", 1])]
        return [self.group(bound, option, lengthExpr=["max", ["*", ["-", "dataofs", 5], 4], 0])]

    def dhcp_options(self, kind, bound, state, last):
        normal = ["and", ["!=", "code", 0], ["!=", "code", 255]]
        return [self.group(bound, [u8("code"), u8("length", when=normal), data("value", "length", when=normal)],
                           remaining=True)]

    def subnet(self, kind, bound, state, last):
        bits = self.size(bound.get("length_from"), state)
        maximum = 16 if bound["$reader"].node.name == "ClientSubnetv6" else 4
        return [data(self.name(bound), ["min", ceiling(bits), maximum], _opaque=True, _address=maximum)]

    def neighbor_prefix(self, kind, bound, state, last):
        size = ["*", 8, ["-", "len", 1]]
        return [data(self.name(bound), ["if", ["<=", size, 16], size, ["fail"]], _opaque=True, _address=16)]

    def translation_prefix(self, kind, bound, state, last):
        return [dict(name=self.name(bound), bits=96, binary=True, _opaque=True, _address=16)]

    def routed_prefix(self, kind, bound, state, last):
        """IPPrefixField and IP6PrefixField round the prefix length up to whole words."""
        source, word = bound.get("length_from"), bound.get("wordbytes", 1)
        if source is None or type(word) is not int or word < 1:
            raise Unsupported("Prefix length")
        bits = self.size(source, state)
        limit = 4 if kind == "IPPrefixField" else 16
        size = ["*", ["//", ["+", bits, word * 8 - 1], word * 8], word]
        # Scapy cannot convert a prefix longer than an address.
        return [data(self.name(bound), ["if", ["<=", size, limit], size, ["fail"]], _opaque=True,
                     _address=limit)]

    def prefix(self, limit):
        def read(kind, bound, state, last):
            size = ceiling("bits")
            members = [u8("bits"), data("address", ["if", ["<=", size, limit], size, ["fail"]])]
            return [dict(name=self.name(bound), bits=0, members=members, _element=True)]
        return read

    def eigrp(self, limit):
        def read(kind, bound, state, last):
            bits = self.size(bound.get("length_from"), state)
            if limit == 4:
                size = ["if", ["<=", bits, 8], 1, ["if", ["<=", bits, 16], 2, ["if", ["<=", bits, 24], 3, 4]]]
            else:
                size = ["if", ["<=", bits, 128], ["min", ["+", ["//", bits, 8], 1], 16], ["fail"]]
            return [data(self.name(bound), size, _opaque=True, _address=limit)]
        return read

    def area(self, kind, bound, state, last):
        return [data(self.name(bound), self.size(bound.get("length_from"), state), _opaque=True)]

    def compressed_protocol(self, kind, bound, state, last):
        name = self.name(bound)
        # The empty marker records which form was used.
        return [data("$compressed", 0, when=["&", ["peek", 0], 1]),
                u8(name, when=["has", "$compressed"], alternative=True), u16(name, alternative=True)]

    def prefixed_length(self, kind, bound, state, last):
        return [dict(name=self.name(bound), bits=64, varint="msb")]

    def stopped(self, kind, bound, state, last):
        """Bytes up to a known pattern, which can be part of the value."""
        stop, extra = bound.get("stop"), bound.get("additional", 0)
        if not isinstance(stop, bytes) or not stop or type(extra) is not int or not -len(stop) <= extra:
            raise Unsupported("Stop pattern")
        place = ["find", ["position"], *stop]
        size = ["if", [">=", place, 0], ["-", ["+", place, len(stop) + extra], ["position"]], ["available"]]
        item = data(self.name(bound), size)
        if extra <= 0:
            item["_stop"] = stop, len(stop) + extra
        return [item]

    def banner(self, kind, bound, state, last):
        """SSH version lines. Scapy stops after the line which starts with SSH-."""
        first = ["find", 0, *b"SSH-"]
        later = ["+", ["find", 0, *b"\r\nSSH-"], 2]
        start = ["if", ["==", first, 0], 0, ["if", [">=", later, 2], later, ["-", ["total"], 1]]]
        size = ["if", [">", ["available"], 0], ["+", ["find", start, *b"\r\n"], 2], 0]
        size = ["if", [">", size, 1], size, ["available"]]
        members = [data("value", ["-", ["find", 0, *b"\r\n"], 0])] + line_end()
        return [dict(name=self.name(bound), bits=0, members=members, list=True, lengthExpr=size, _whole="banner",
                     _converted=True)]

    def chunk_data(self, kind, bound, state, last):
        """A whole SCTP message is decoded by its protocol number. A fragment stays as bytes."""
        def convert(node):
            return node
        raw = dict(type=self.record(Module.load("packet").lookup("Raw")))
        whole = ["and", ["==", "beginning", 1], ["==", "ending", 1]]
        choose = raw
        for values, upper in reversed(self.guesses.get(state.cls, [])):
            code = whole
            for name, value in values.items():
                if name not in state.fields or type(value) is not int:
                    raise Unsupported("SCTP payload binding")
                code = ["and", code, ["==", self.number(state, name), value]]
            choose = {"if": code, "then": self.undecoded(upper), "else": choose}
        return [dict(name=self.name(bound), bits=0, choose=choose, _converted=True,
                     lengthExpr=self.size(bound.get("length_from"), state))]

    def time_extensions(self, kind, bound, state, last):
        """NTP extensions come before a fixed-size authenticator."""
        tail = Module.load("layers.ntp").lookup("_NTP_AUTH_MD5_TAIL_SIZE")
        stored = peek16(2)
        size = ["if", ["<", ["available"], 16], ["available"],
                ["if", ["<", stored, 1], ["available"], ["min", stored, ["available"]]]]
        extension = self.record(Module.load("layers.ntp").lookup("NTPExtension"))
        choose = {"if": [">=", size, 16], "then": dict(type=extension),
                  "else": dict(type=self.record(Module.load("packet").lookup("Raw")))}
        return [dict(name=self.name(bound), bits=0, choose=choose, list=True, _converted=True, elementExpr=size,
                     lengthExpr=["max", ["-", ["available"], tail], 0])]

    # Text messages

    def text_message(self, *names):
        """An HTTP or RTSP start line and headers. The body stays as payload bytes."""
        def read():
            line = ["find", 0, *b"\r\n"]
            first = ["find", 0, 32]
            second = ["find", ["+", first, 1], 32]
            three = ["and", [">", first, 0], ["and", [">", second, ["+", first, 1]], ["<", ["+", second, 1], line]]]
            gap = lambda n: data(f"$pad_space{n}", 1, when=["has", names[n]], fill=32)
            until = lambda place: ["-", place, ["position"]]
            headers = ["-", ["+", ["find", line, *b"\r\n\r\n"], 2], ["position"]]
            colon = ["find", 0, 58]
            named = ["and", [">=", colon, 0], ["<", colon, line]]
            members = [data("name", colon, when=named), data("$pad_colon", 1, when=["has", "name"], fill=58),
                       data("value", until(line))] + line_end()
            return [data(names[0], first, when=three, _whole="message"), gap(0),
                    data(names[1], until(["find", ["position"], 32]), when=["has", names[0]]), gap(1),
                    data(names[2], until(line), when=["has", names[0]]),
                    # A start line without three parts is kept whole.
                    data("$line", line, when=["not", ["has", names[0]]])] + line_end() + [
                dict(name="$headers", bits=0, members=members, list=True, lengthExpr=headers)] + line_end("end_")
        return read

    def special(self, cls):
        """Records which Scapy reads with its own do_dissect method."""
        reader = {
            "layers.http.HTTPRequest": self.text_message("Method", "Path", "Http_Version"),
            "layers.http.HTTPResponse": self.text_message("Http_Version", "Status_Code", "Reason_Phrase"),
            "contrib.oam.OAM_TEST_TLV": self.checked_test,
            "layers.tls.record.TLS": self.plain_record,
            "contrib.rtsp.RTSPRequest": self.text_message("Method", "Request_Uri", "Version"),
            "contrib.rtsp.RTSPResponse": self.text_message("Version", "Status_Code", "Reason_Phrase"),
        }.get(cls.key)
        return reader() if reader else None

    @staticmethod
    def checked_test():
        """An Ethernet OAM test pattern, with its checksum after the pattern."""
        checked = ["in", "pat_type", 1, 3]
        size = ["if", checked, ["if", [">=", "length", 5], ["-", "length", 5], ["fail"]],
                ["if", [">=", "length", 1], ["min", ["-", "length", 1], ["available"]], ["fail"]]]
        return [u8("type"), u16("length"), u8("pat_type"), data("$payload", size, _trailed=True, _whole="own"),
                dict(name="crc", bits=32, when=checked)]

    def remote_header(self, fields):
        """The end of a connection-oriented DCE/RPC fragment, located by its stored sizes."""
        verifier = self.record(Module.load("layers.dcerpc").lookup("CommonAuthVerifier"))
        trailer = self.record(Module.load("layers.dcerpc").lookup("DceRpcSecVT"))
        end = ["min", ["total"], "frag_len"]
        start = ["-", ["-", end, "auth_len"], 8]
        start = ["if", [">=", start, 16], start, ["fail"]]
        signed = ["!=", "auth_len", 0]
        padding = ["path", "auth_verifier", "auth_pad_length"]
        body = ["if", signed, ["-", start, padding], end]
        magic = ["find", 16, *b"\x8a\xe3\x13\x71\x02\xf4\x36\x71"]
        found = ["and", [">=", magic, 0], ["<=", ["+", magic, 8], body]]
        fields[0]["_whole"] = "remote"
        return fields + [
            dict(name="auth_verifier", bits=0, type=verifier, at=start, lengthExpr=["+", "auth_len", 8], when=signed),
            data("auth_padding", padding, at=["-", start, padding], when=signed),
            data("$payload", ["-", ["if", found, magic, body], 16], at=16, _trailed=True),
            dict(name="vt_trailer", bits=0, type=trailer, at=magic, lengthExpr=["-", body, magic], when=found)]

    def typed_string(self, kind, bound, state, last):
        """An SSH string whose bytes are another record."""
        child = self.dispatch(bound["sub_cls"])
        members = [dict(name="length", bits=32), dict(name="value", bits=0, **child, lengthExpr="length", _filled=True)]
        return [dict(name=self.name(bound), bits=0, members=members, _packet=True, _converted=True)]

    def node_query(self, kind, bound, state, last):
        """An address or name, chosen by the ICMPv6 node information code."""
        size = ["if", ["==", "qtype", 0], 0,
                ["if", ["==", "code", 0], 16, ["if", ["==", "code", 2], 4, ["available"]]]]
        return [data(self.name(bound), size, _opaque=True)]

    def node_reply(self, kind, bound, state, last):
        """A name, or whole address entries, carried by a successful node information reply."""
        left = ["available"]
        whole = lambda size: ["*", ["//", left, size], size]
        size = left
        for qtype, code in ((4, whole(8)), (3, whole(20)), (2, ["if", ["<", left, 4], 0, left]), (0, 0)):
            size = ["if", ["==", "qtype", qtype], code, size]
        return [data(self.name(bound), ["if", ["==", "code", 0], size, 0], _opaque=True)]

    def suites(self, kind, bound, state, last):
        """Cipher suites and compression methods are lists of fixed-size numbers."""
        form = {"!H": 16, "!B": 8, "B": 8}.get(bound.get("itemfmt"))
        if kind == "_SSLv2CipherSuitesField":
            form = 24
        if not form:
            raise Unsupported("Suite size")
        return self.bounds(dict(name=self.name(bound), bits=0, members=[dict(name="value", bits=form)],
                                _converted=True), bound, state, last)

    def byte_integer(self, kind, bound, state, last):
        """A big-endian integer whose bit length is always a multiple of eight."""
        code = self.size(bound.get("length_from"), state)
        if state.cls.key == "layers.sixlowpan.LoWPAN_HC1":
            # Bits which complete the last byte.
            return [dict(name=self.name(bound), bits=width, when=["==", code, width], alternative=True, _spare=True)
                    for width in range(1, 8)]
        if not isinstance(code, list) or code[0] != "*" or code[2] != 8:
            raise Unsupported("Bit width")
        return [data(self.name(bound), code[1], _opaque=True, _integer=True)]

    def identified(self, table):
        def read(kind, bound, state, last):
            """SSH keys and signatures follow the algorithm name at the start of the record."""
            module = Module.load("layers.ssh")
            if list(state.fields) != ["format_identifier"]:
                raise Unsupported("SSH algorithm name")
            state.fields["format_identifier"]["_samples"] = [
                (dict(length=len(label), value=label), len(label).to_bytes(4, "big") + label)
                for label in module.lookup(table)]
            if not state.fields["format_identifier"]["_samples"]:
                del state.fields["format_identifier"]["_samples"]
            choose = dict(type=self.record(Module.load("packet").lookup("Raw")))
            for label, cls in reversed(list(module.lookup(table).items())):
                test = ["==", ["earlier", 3], len(label)]
                for index, byte in enumerate(label):
                    test = ["and", test, ["==", ["earlier", 4 + index], byte]]
                choose = {"if": test, "then": self.dispatch(cls), "else": choose}
            return [dict(name=self.name(bound), bits=0, choose=choose, _converted=True)]
        return read

    def shortened_address(self, kind, bound, state, last):
        """The last bytes of an IPv6 address. The omitted ones come from its context."""
        size = self.size(bound["length_of"], state,
                         lambda value: ["fail"] if value is None else SourceModel.code_of(value))
        return [data(self.name(bound), size, _opaque=True, _shortened=True)]

    def message_options(self, kind, bound, state, last):
        """CoAP options, which Scapy reads as a chain of payloads."""
        key = "contrib.coap._CoAPOpt"
        fields, complete, reason = self.layout(Module.load("contrib.coap").lookup("_CoAPOpt"))
        if not complete:
            raise Unsupported(f"{key} is incomplete ({reason})")
        self.types[key] = fields
        # Scapy also reads one option from a message without any, so only messages with options agree.
        return [dict(name=self.name(bound), bits=0, list=True, remaining=True, _filled=True, _options=True,
                     choose={"if": ["==", ["peek", 0], 255], "then": dict(stop=True), "else": dict(type=key)})]

    def row_values(self, kind, bound, state, last):
        """Text columns, where one marker means no value."""
        size = ["if", ["<", "marker", 0xfb], "marker", ["default", "value", 0]]
        members = self.encoded_length() + [data("data", size, when=["!=", "marker", 0xfb])]
        return self.bounds(dict(name=self.name(bound), bits=0, members=members, _columns=True), bound, state, last)

    def error_extension(self, kind, bound, state, last):
        """RFC 4884 extensions follow 128 bytes of the original packet."""
        when = [">=", ["total"], 144]
        header = self.record(Module.load("layers.inet").lookup("ICMPExtension_Header"))
        return [data("$payload", ["-", 136, ["position"]], when=when, _trailed=True),
                dict(name="ext", bits=0, type=header, when=when, remaining=True, _converted=True)]

    def radio_address(self, kind, bound, state, last):
        """An 802.15.4 address of 2 or 8 bytes, chosen by the header below."""
        name = self.name(bound)
        if bound.get("adjust") is not None:
            function = bound["adjust"]
            size = SourceModel.explore(function, [state, None], SourceModel.code_of)
            if size != 8:
                raise Unsupported("Radio address size")
            return [dict(name=name, bits=64, littleEndian=True)]
        source = bound.get("length_of")
        if not isinstance(source, str) or bound.get("fmt") != "<H":
            raise Unsupported("Radio address size")
        mode = lambda value: ["and", ["context", "underlayer"], ["==", ["context", "underlayer", source], value]]
        return [dict(name=name, bits=16, littleEndian=True, when=mode(2), alternative=True),
                dict(name=name, bits=64, littleEndian=True, when=mode(3), alternative=True),
                data(name, ["fail"], alternative=True)]

    def short_integer(self, kind, bound, state, last):
        return [dict(name=self.name(bound), bits=64, varint="quic")]

    def transport_parameters(self, kind, bound, state, last):
        """Known parameter numbers fit in the first byte of a shortest-form integer."""
        module = Module.load("layers.tls.quic")
        cases = {str(k): self.dispatch(v) for k, v in sorted(module.lookup("_QUIC_TP_cls").items())}
        choose = dict(switch=["peek", 0], cases=cases, default=self.dispatch(module.lookup("QUIC_TP_Unknown")))
        # Scapy looks at the first parameter even when the list is empty, and fails.
        return self.bounds(dict(name=self.name(bound), bits=0, choose=choose, _filled=True), bound, state, last)

    def escaped_length(self, kind, bound, state, last):
        name = self.name(bound)
        return [u8("$escape", when=["==", ["peek", 0], 1]), u16(name, when=["has", "$escape"], alternative=True),
                u8(name, alternative=True)]

    def short_name(self, kind, bound, state, last):
        """Scapy drops the last byte of the decoded name when showing it."""
        return self.domain(kind, bound, state, last)

    def encoded_length(self):
        """MySQL stores small integers in one byte and marks wider ones."""
        wide = [dict(name="value", bits=bits, littleEndian=True, when=["==", "marker", mark], alternative=True)
                for mark, bits in ((0xfc, 16), (0xfd, 24), (0xfe, 64))]
        return [u8("marker")] + wide

    def encoded_integer(self, kind, bound, state, last):
        return [dict(name=self.name(bound), bits=0, members=self.encoded_length(), _number=True)]

    def encoded_string(self, kind, bound, state, last):
        size = ["if", ["<", "marker", 0xfb], "marker", ["default", "value", 0]]
        return [dict(name=self.name(bound), bits=0, members=self.encoded_length() + [data("data", size)],
                     _number=True)]

    # Lists whose reader measures each element before decoding it

    def framed(self, length):
        """Give every element its own bounds, as Scapy does by slicing before it builds the child."""
        def read(kind, bound, state, last):
            fields = self.packets(kind, dict(bound, max_count=None), state, last)
            fields[0]["elementExpr"] = length
            return fields
        return read

    def refresh_filters(self, kind, bound, state, last):
        """Route refresh filters. Scapy measures a prefix by the maximum length stored before it."""
        module = Module.load("contrib.bgp")
        prefix = dict(type=self.record(module.lookup("BGPORFAddressPrefix")))
        known = ["in", "orf_type", 64, 128]
        choose = {"if": known, "then": prefix, "else": {
            "if": ["==", "orf_type", 65], "then": dict(fail=True),
            "else": dict(type=self.record(Module.load("packet").lookup("Raw")))}}
        return self.bounds(dict(name=self.name(bound), bits=0, choose=choose, _converted=True, elementExpr=[
            "if", known, ["+", 8, ceiling(["peek", 6])], ["available"]]), bound, state, last)

    def filter_prefix(self, kind, bound, state, last):
        # Scapy never passes the address family on, so every prefix uses the IPv4 default.
        return [dict(name=self.name(bound), bits=0, _converted=True,
                     type=self.record(Module.load("contrib.bgp").lookup("BGPNLRI_IPv4")))]

    def private_items(self, response):
        def read(kind, bound, state, last):
            """NTP mode 7 items. Scapy stops early when a request has no padding after them."""
            size, wanted = "data_item_size", "nb_items"
            count = ["//", ["available"], size]
            if not response:
                spare = ["-", ["available"], ["*", size, wanted]]
                count = ["if", ["<", spare, 0], 0, ["+", ["//", spare, size], 1]]
            fields = self.packets(kind, dict(bound, length_from=None, max_count=None), state, last)
            fields[0].pop("remaining", None)
            fields[0].update(countExpr=["if", ["==", size, 0], 0, ["min", wanted, count]], elementExpr=size, list=True)
            if response:
                return fields
            rest = ["-", ["available"], 28]
            return fields + [data(self.name(bound) + ".rest", ["if", ["<", rest, 0], ["fail"], rest],
                                  when=["==", "auth", 1], _converted=True, _rest=True)]
        return read

    def path_segments(self, kind, bound, state, last):
        width = ["if", ["option", "bgp.use_2_bytes_asn", 1], 2, 4]
        return self.framed(["+", 2, ["*", ["peek", 1], width]])(kind, bound, state, last)

    def routes(self, kind, bound, state, last):
        """Scapy guesses whether routes carry path identifiers. A session negotiates this, so it is an option here."""
        version = bound.get("ip_mode")
        module = Module.load("contrib.bgp")
        fields = []
        for suffix, when in (("_AP", ["option", "bgp.add_path", 0]), ("", None)):
            item = dict(name=self.name(bound), bits=0, alternative=True,
                        type=self.record(module.lookup(f"BGPNLRI_{version}{suffix}")))
            if when:
                item["when"] = when
            fields += self.bounds(item, dict(bound, count_from=None), state, last)
        return fields

    def reachable_routes(self, kind, bound, state, last):
        when = ["and", ["==", "afi", 2], ["==", "safi", 1]]
        size = ["+", 1, ceiling(["peek", 0])]
        fields = self.framed(size)(kind, bound, state, last)
        fields[0]["when"] = when
        return fields

    def match(self, kind, bound, state, last):
        """An OpenFlow match does not keep the bytes which follow it."""
        module = Module.load(bound["$reader"].module.name)
        members, complete, reason = self.layout(module.lookup("OFPMatch"))
        if not complete:
            raise Unsupported(f"OFPMatch is incomplete ({reason})")
        # A match is padded to eight bytes, which its length does not include.
        padding = dict(name="$pad_match", bits=0, binary=True,
                       lengthExpr=["min", ["available"], ["%", ["-", 0, "len"], 8]])
        return [dict(name=self.name(bound), bits=0, members=members + [padding], _packet=True)]

    def match_types(self, identifier=False):
        """Model the classes which openflow3 creates in a loop from its name and size tables."""
        module = Module.load("contrib.openflow3")
        cases = {}
        for index, (name, field, size) in sorted(module.lookup("ofp_oxm_constr").items()):
            for mask in (0, 1):
                # Scapy leaves the mask suffix out of identifier names.
                key = f"contrib.openflow3.{name}{'ID' if identifier else 'HM' * mask}"
                fields = [u16("class_"), dict(name="field", bits=7), dict(name="hasmask", bits=1), u8("len")]
                for label in [] if identifier else [field] + [field + "_mask"] * mask:
                    if size > 8:
                        fields.append(dict(name=label, bits=size * 8, binary=True, _opaque=True, _integer=True))
                    else:
                        fields.append(dict(name=label, bits=size * 8))
                self.types[key] = fields
                cases[str(index * 2 + mask)] = dict(type=key)
        raw = dict(type=self.record(Module.load("packet").lookup("Raw")))
        return dict(switch=["peek", 2], cases=cases, default=raw)

    def match_fields(self, kind, bound, state, last):
        item = dict(name=self.name(bound), bits=0, choose=self.match_types(), elementExpr=["+", ["peek", 3], 4])
        return self.bounds(item, bound, state, last)

    # Byte order chosen by a lower header

    def remote_order(self, cls):
        """DCE/RPC bodies use the order in the header below them, and nested elements inherit it."""
        names = [c.key for c in cls.mro()]
        order = lambda *path: ["and", ["context", *path, "underlayer"],
                               ["==", ["context", *path, "underlayer", "endian"], 1]]
        if "layers.dcerpc._DceRpcPayload" in names:
            return order()
        if cls.module.name == "layers.dcerpc" and "contrib.rtps.common_types.EPacket" in names:
            up = "parent"
            return ["if", ["and", ["context", up], ["context", up, up]], order(up, up), order(up)]
        return None

    # Values located by stored offsets

    def offset_payload(self, kind, bound, state, last):
        """Values located by offset fields, which Scapy measures from the start of the buffer."""
        name, suffix = self.name(bound), bound.get("offset_name", "BufferOffset")
        offset, calls = bound.get("offset"), bound.get("fields")
        if not isinstance(calls, list) or not isinstance(suffix, str):
            raise Unsupported("Offset payload fields")
        base = offset if type(offset) is int else self.size(offset, state)
        # The buffer starts after every earlier field.
        start, bits = 0, 0
        for item in state.fields.values():
            scalar = not any(k in item for k in ("binary", "members", "type", "choose", "varint"))
            fixed = "when" not in item and not item.get("alternative")
            if fixed and "lengthExpr" not in item and "at" not in item and (
                    scalar or item.get("binary") and item["bits"]):
                bits += item["bits"]
            elif scalar and item["bits"] % 8:
                raise Unsupported("Optional bits before an offset payload")
            else:
                start = ["+", start, ["wire", item["name"]]]
        if bits % 8:
            raise Unsupported("Unaligned offset payload")
        start = ["+", start, bits // 8] if start else bits // 8
        total = ["total"]
        if bound.get("length_from") is not None:
            total = ["min", total, ["+", start, self.size(bound["length_from"], state)]]
        entries = []
        for call in calls:
            if isinstance(call, Unsupported):
                raise call
            items = [f for f in self.field(call, state, True) if not f["name"].startswith("$")]
            if not items or len({f["name"] for f in items}) != 1:
                raise Unsupported("Grouped offset payload")
            label = items[0]["name"]
            if label + suffix not in state.fields:
                raise Unsupported(f"Unknown field {label}{suffix}")
            place = ["-", self.number(state, label + suffix), base]
            size = self.number(state, label + "Len") if label + "Len" in state.fields else None
            entries.append((items, label, place, size))
        filled = [">", total, start]
        end, result = 0, []
        for items, label, place, size in entries:
            if size is None:
                size = ["-", ["-", total, start], place]
                for _, other, elsewhere, _ in entries:
                    if other != label:
                        size = ["if", [">", elsewhere, place], ["min", size, ["-", elsewhere, place]], size]
            present = ["and", filled, ["and", [">=", place, 0], [">", size, 0]]]
            end = ["max", end, ["if", [">=", place, 0], ["+", place, size], 0]]
            for item in items:
                item = dict(item, name=f"{name}.{label}", at=["+", start, place], lengthExpr=size)
                item.pop("remaining", None)
                item["when"] = ["and", present, item["when"]] if "when" in item else present
                result.append(item)
        result.append(dict(name="$pad_" + name, bits=0, binary=True, when=filled,
                           lengthExpr=["max", ["-", ["+", start, end], ["position"]], 0]))
        return result

    @staticmethod
    def number(state, name):
        return SourceModel.code_of(SourceModel.FieldValue(state.fields[name]))

    # ASN.1

    def encoded_value(self, key):
        """An ASN.1 packet is carried as one DER element. Its contents are not translated."""
        first = ["peek", 1]
        size = ["if", ["<", first, 128], ["+", 2, first],
                ["if", ["==", first, 129], ["+", 3, ["peek", 2]],
                 ["if", ["==", first, 130], ["+", 4, peek16(2)], ["fail"]]]]
        return data("der", ["if", ["available"], size, 0], _asn1=key)

    def name_records(self, kind, bound, state, last):
        """Select a resource record from the type stored after its owner name."""
        module = Module.load("layers.dns")
        if isinstance(bound.get("pkt_cls"), SourceModel.Class):
            return self.packets(kind, bound, state, last)
        at = lambda n: ["at", ["+", ["name"], n]]
        pair = lambda n: ["|", ["<<", at(n), 8], at(n + 1)]
        cases = {str(k): dict(type=self.record(v)) for k, v in sorted(module.lookup("DNSRR_DISPATCHER").items())}
        item = dict(name=self.name(bound), bits=0, _unset="rdlen", elementExpr=["+", ["+", ["name"], 10], pair(8)],
                    choose=dict(switch=pair(0), cases=cases, default=dict(type=self.record(module.lookup("DNSRR")))))
        return self.bounds(item, bound, state, last)

    # Zigbee attributes

    def attribute_value(self, kind, bound, state, last):
        sizes = Module.load("layers.zigbee").lookup("_ZCL_attr_length")
        groups = {}
        for key, size in sizes.items():
            groups.setdefault(size if size is None or type(size) is int else tuple(size), []).append(key)
        code = ["available"]
        for size, keys in groups.items():
            if size is None:
                continue
            if isinstance(size, tuple):
                count, fmt = size
                order = range(count - 1, -1, -1) if fmt[0] == "<" else range(count)
                length = None
                for index in order:
                    length = ["peek", index] if length is None else ["|", ["<<", length, 8], ["peek", index]]
                size = ["+", length, count]
            code = ["if", ["in", "attribute_data_type", *keys], size, code]
        return [data(self.name(bound), code)]

    # TLS certificates

    def certificates(self, kind, bound, state, last):
        item = dict(name=self.name(bound), bits=0, _element=True,
                    members=[dict(name="length", bits=24), data("certificate", "length", _sample="certificate")])
        return self.bounds(item, bound, state, last)

    def certificate(self, kind, bound, state, last):
        if bound.get("length_from") is not None:
            raise Unsupported("Bounded certificate")
        return [dict(name=self.name(bound), bits=0, _element=True,
                     members=[dict(name="length", bits=24), data("certificate", "length", _sample="certificate")])]

    def authorities(self, kind, bound, state, last):
        item = dict(name=self.name(bound), bits=0, _element=True,
                    members=[u16("length"), data("name", "length")])
        return self.bounds(item, bound, state, last)

    def extensions_length(self, kind, bound, state, last):
        """Older handshakes omit the extension length when no bytes remain for it."""
        size = self.extension_bytes(bound.get("length_of"), state)
        return [u16(self.name(bound), when=[">=", size, 0])]

    def extension_bytes(self, name, state):
        for call in self.declared(state.cls):
            if getattr(call, "args", None) and call.args[0] == name:
                return self.size(call.keywords.get("length_from"), state)
        raise Unsupported("Extension length")

    def extensions(self, kind, bound, state, last):
        if state.cls.node.name == "TLS13HelloRetryRequest":
            raise Unsupported("Key share selected by the random value")
        size = self.size(bound.get("length_from"), state)
        module, shares = Module.load("layers.tls.extensions"), Module.load("layers.tls.keyexchange_tls13")
        unknown = module.lookup("TLS_Ext_Unknown")
        nested = {"TLS_Ext_KeyShare": shares.lookup("_tls_ext_keyshare_cls"),
                  "TLS_Ext_PreSharedKey": shares.lookup("_tls_ext_presharedkey_cls"),
                  "TLS_Ext_SupportedVersions": module.lookup("_tls_ext_supported_version_cls"),
                  "TLS_Ext_EarlyDataIndication": module.lookup("_tls_ext_early_data_cls")}
        cases = {}
        for number, cls in sorted(module.lookup("_tls_ext_cls").items()):
            table = nested.get(cls.node.name)
            cases[str(number)] = self.dispatch(cls) if table is None else dict(
                switch="msgtype", cases={str(k): self.dispatch(v) for k, v in sorted(table.items())},
                default=self.dispatch(unknown))
        raw = dict(type=self.record(Module.load("packet").lookup("Raw")))
        whole = [">=", ["available"], 4]
        item = dict(name=self.name(bound), bits=0, list=True, lengthExpr=["max", size, 0],
                    elementExpr=["if", whole, ["+", 4, peek16(2)], ["available"]],
                    choose={"if": whole, "then": dict(switch=peek16(0), cases=cases, default=self.dispatch(unknown)),
                            "else": raw})
        return [item]

    def verify_data(self, kind, bound, state, last):
        version = ["option", "TLS.version", 0]
        size = ["if", ["==", version, 0x300], 36,
                ["if", [">=", version, 0x304], ["option", "TLS.hash_length", 32], 12]]
        return [data(self.name(bound), size)]

    @staticmethod
    def older(version):
        """Whether a negotiated TLS version is below this one. Zero means that none is known."""
        current = ["option", "TLS.version", 0]
        return ["and", current, ["<", current, version]]

    def negotiated(self, version):
        """A 16-bit number which older TLS versions leave out."""
        def read(kind, bound, state, last):
            return [u16(self.name(bound), when=["not", self.older(version)])]
        return read

    def signature_bytes(self, kind, bound, state, last):
        # Scapy guesses 256 bytes for SSLv2 when it has no certificate.
        return [data(self.name(bound), ["if", self.older(0x300), 256, self.size(bound.get("length_from"), state)])]

    def signature(self, kind, bound, state, last):
        record = self.record(Module.load("layers.tls.keyexchange").lookup("_TLSSignature"))
        return [dict(name=self.name(bound), bits=0, type=record, _converted=True,
                     when=["!=", self.size(bound.get("length_from"), state), 0])]

    def server_parameters(self, kind, bound, state, last):
        """Key exchange parameters without a known cipher suite. The signature algorithm after them confirms a guess."""
        module = Module.load("layers.tls.keyexchange")
        known = sorted(Module.load("layers.tls.handshake").lookup("_tls_hash_sig"))
        byte = lambda place: ["earlier", ["+", place, 4]]
        word = lambda place: ["|", ["<<", byte(place), 8], byte(["+", place, 1])]
        fits = lambda place: [">=", ["total"], ["+", place, 6]]
        # Three byte strings, each after its own size.
        ends = [["+", 2, word(0)]]
        for _ in range(2):
            ends.append(["+", ["+", ends[-1], 2], word(ends[-1])])
        ephemeral = ["and", fits(0), ["and", fits(ends[0]), ["and", fits(ends[1]), ["and", fits(ends[2]), [
            "in", word(ends[2]), *known]]]]]
        point = ["+", 4, byte(3)]
        curve = ["and", fits(2), ["==", byte(0), 3]]
        named = ["and", curve, ["and", fits(point), ["in", word(point), *known]]]
        raw = dict(type=self.record(Module.load("packet").lookup("Raw")))
        # The size computed below already tells these apart. It leaves room for the signature.
        whole = lambda size: ["and", ["<", ["available"], "msglen"], ["==", ["available"], size]]
        reaches = lambda place: [">=", ["available"], ["+", place, 2]]
        dispatched = ["and", reaches(0), ["and", reaches(ends[0]), ["and", reaches(ends[1]), whole(ends[2])]]]
        choose = {"if": dispatched, "then": self.dispatch(module.lookup("ServerDHParams")), "else": {
            "if": ["and", [">=", ["available"], 4], ["and", ["==", byte(0), 3], whole(point)]],
            "then": self.dispatch(module.lookup("ServerECDHNamedCurveParams")), "else": {
                "if": ["==", byte(0), 3], "then": raw, "else": dict(fail=True)}}}
        size = ["if", ephemeral, ends[2], ["if", named, point, self.size(bound.get("length_from"), state)]]
        # The checker writes whole messages so that the guess has something to confirm it.
        first = next(iter(state.fields.values()))
        first["_whole"] = "exchange"
        return [dict(name=self.name(bound), bits=0, choose=choose, lengthExpr=size, _converted=True, _measured=True)]

    def plain_record(self):
        """A TLS record sent before encryption starts, or whose protection is unknown."""
        module = Module.load("layers.tls.record")
        cases = {str(k): self.dispatch(v) for k, v in sorted(
            Module.load("layers.tls.handshake").lookup("_tls_handshake_cls").items())}
        raw = dict(type=self.record(Module.load("packet").lookup("Raw")))
        kinds = {"20": "TLSChangeCipherSpec", "21": "TLSAlert", "23": "TLSApplicationData"}
        choose = dict(switch="type", default=raw, cases={
            "22": dict(switch=["peek", 0], cases=cases, default=raw),
            **{k: self.dispatch(module.lookup(name)) for k, name in kinds.items()}})
        return [u8("type", _whole="own"), u16("version"), u16("len"),
                dict(name="msg", bits=0, choose=choose, list=True, lengthExpr="len", _filled=True)]

    def logon_message(self, base):
        """Replies share one operation code. The version before the closing tokens tells two forms apart."""
        kind = lambda name: dict(type=self.record(base.module.lookup("NETLOGON_" + name)))
        # The mailslot header before the message has a fixed size.
        place = ["find", 35, 255, 255, 255, 255]
        older = ["and", [">=", place, 39], ["==", ["&", ["earlier", ["-", place, 4]], 3], 1]]
        reply = kind("SAM_LOGON_RESPONSE")
        return dict(switch=["peek", 0], default=dict(type=self.record(base)), cases={
            "7": kind("LOGON_QUERY"), "18": kind("SAM_LOGON_REQUEST"), "21": reply, "25": reply,
            "19": {"if": older, "then": kind("SAM_LOGON_RESPONSE_NT40"), "else": reply},
            "23": kind("SAM_LOGON_RESPONSE_EX")})

    # Label distribution

    def fixed_group(self, *members):
        def read(kind, bound, state, last):
            return [dict(name=self.name(bound), bits=0, members=[dict(m) for m in members], _element=True)]
        return read

    def forwarding_classes(self, kind, bound, state, last):
        size = ceiling("bits")
        entry = [u8("element"), u16("family"), u8("bits"),
                 data("address", ["if", ["<=", size, 4], size, ["fail"]])]
        members = [u16("type"), u16("length"), dict(name="entries", bits=0, members=entry, list=True,
                                                   lengthExpr="length")]
        return [dict(name=self.name(bound), bits=0, members=members, _element=True)]

    def label(self, kind, bound, state, last):
        members = [u16("type"), u16("length"), dict(name="label", bits=32), data("$padding", ["-", "length", 4])]
        return [dict(name=self.name(bound), bits=0, members=members, _element=True)]

    def interface_addresses(self, kind, bound, state, last):
        members = [u16("type"), u16("length"), u16("family"),
                   dict(name="addresses", bits=0, members=[dict(name="value", bits=32)], list=True,
                        lengthExpr=["-", "length", 2])]
        return [dict(name=self.name(bound), bits=0, members=members, _element=True)]

    # Integers with their own length markers

    def continued_length(self, kind, bound, state, last):
        return [dict(name=self.name(bound), bits=64, varint="msb", maximum=(1 << 28) - 1)]
