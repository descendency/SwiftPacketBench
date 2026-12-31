# Enterprise fixtures and Scapy compatibility

SwiftPacketBench builds offline captures in Swift, replays them through SwiftPacket and checks the results. PacketCraft remains independent of SwiftPacket. Scapy 2.8.0 is an optional second implementation for checking the exported packets.

## Roadmap priorities

Windows and BSD support have **very low priority**. Current work targets macOS and Linux workflows.

| Phase | Status |
| --- | --- |
| 11 | [Native inventory](ProtocolInventory.md) generated from the sibling standard registry and explicit serializer declarations. Run `python3 Tools/ProtocolInventory.py --check` to detect drift. |
| 12 | The [enterprise examples](#enterprise-service-exchanges) cover 21 TCP service choices and seven UDP applications. SwiftPacket and the independent Python checker verify the 12 added services. |
| 13–15 | The optional activity model reuses host identities, varies arrivals and pauses, and carries several HTTP transactions per connection. |
| 16–17 | The [workday profile](Examples/workday.json) combines bursts, a shared link and multi-hour capture time. |
| 18–19 | [SwiftFlow replay and regression checks](FlowBench/README.md) verify serial and parallel results against the generator manifest. |
| 20 | [Scapy-authored flow replay](#scapy-authored-flow-replay) now checks both engines against one capture. The [verification suite](#verified-benchmark-coverage) covers 57 standard layers, three inspector codecs, 17 TCP message formats, [offline editing](#edit-and-reassemble-captures), capture merging and native TCP and UDP loopback. The [portable catalogs](#portable-header-catalog) translate 4,544 of 4,623 Scapy field declarations (98%), including computed lengths, nested and recursive records, type dispatch, values stored at offsets, typed payloads and DCE/RPC pointers, arrays and unions. PacketLab supports [calibrated readings](#calibrated-readings-and-identifiers), nested records, counted lists and [UDP edits](#edit-an-application-datagram). General Scapy APIs, contributed modules and live backends still have [coverage limits](#scope-against-scapy-280). |
| 21 | [Layouts written from specifications](#layouts-written-from-specifications) cover TACACS+, protected LDAP, DFS referrals and TLS 1.3 records. They are counted separately from the Scapy translation. |
| 22 | [Flow generation](FlowGeneration.md) plans traffic from a profile and a seed, runs scripted connections and records the expected flows. It measures how much of each modelled protocol the output exercises. Its own roadmap lists the next protocols. |

### Verified benchmark coverage

[VerifyParity.py](Tools/VerifyParity.py) runs the registry, wire, header catalog, editing, interoperability and replay checks against built binaries. It writes a JSON report with binary hashes, platform information and the output of each successful check. A failed check exits with a nonzero status. The optional SwiftFlow binary comes from the [SwiftFlow guide](FlowBench/README.md).

```sh
"$py" -B Tools/VerifyParity.py "$bench" --flow "$flow" --loopback > parity.json
```

Omit `--flow "$flow"` for a standalone SwiftPacket run. Omit `--loopback` for offline-only checks. Add `--full` to expand batch sizes, queue depths and worker counts. Add `--scale` with `--loopback` for 16,000 service sessions instead of 120. The separate Swift test suites exercise individual APIs. The installed module counts describe the Python environment and do not imply native coverage.

The full macOS release matrix passed 1,344 configurations, 16,128 verified replays and 32,465,664 frames. With both `--flow` and `--loopback`, the suite reuses the exact services capture and truth manifest for SwiftFlow. The JSON report includes a `serviceCapture` object with its digest, packet and flow counts, transport totals, worker counts and application transactions. To exercise both sets of checks in one run, add `--full --scale` to the command above.

On macOS with Scapy 2.8.0 and the updated sibling SwiftPacket checkout, the five example profiles at seed 42 and 120 sessions each produced 11,628 packets. Every record survived native byte replay in both PCAP and Scapy-written PCAPNG. The interoperability check also compares the reassembled bytes of one TCP connection per service in each profile against Scapy's ordered segment payloads.

Run `"$py" -B Tools/CheckLab.py "$bench" --loopback --scale` to generate 16,000 services sessions and compare Swift loopback totals with an independent Scapy pass. This opt-in test reads the entire capture and opens local sockets.

The services profile at seed 42 and 16,000 sessions produced 242,707 packets across 32,000 flows. All packets reserialized exactly. Scapy and Swift agreed on 8,000 TCP sessions per address family, 387,608 forward bytes, 1,478,147 reverse bytes and 25,109 UDP datagrams carrying 2,293,092 bytes. SwiftFlow 0.12.0 verified the flow manifest in serial mode and with two and four workers, including 2,381 DNS, 1,246 HTTP and 1,203 Redis transactions. These results measure the tested examples. The number of registered SwiftPacket layers does not measure the percentage of Scapy features implemented.

## Generate and check an office workload

From the package directory with the sibling SwiftPacket checkout available, run

```sh
swift build -c release
bench="$(swift build -c release --show-bin-path)/swift-packet-bench"
"$bench" --enterprise 120 --seed 42 --profile Examples/office.json \
  --workers 1,4 --repeat 3 --truth office-flows.json --json office.pcap > office-report.json
```

Use fresh PCAP and flow file paths. The benchmark writes the capture before timing and the manifest after all passes verify. For an independent check, use a Python environment with Scapy installed.

```sh
python3 -m venv /tmp/spb-check
/tmp/spb-check/bin/python -m pip install scapy==2.8.0 cryptography h11 dnspython
/tmp/spb-check/bin/python Tools/VerifyEnterprise.py office.pcap office-flows.json
```

The checker validates the capture digest, packet lengths and checksums by rebuilding headers, TCP sequence and acknowledgment progression, FINs, DNS replies, per-direction packet and byte counts, and first and last timestamps. It treats application payloads as opaque during reserialization. SwiftPacketBench separately verifies application events and reassembled stream bytes. Use the checker on enterprise fixtures with in-order TCP delivery.

Run the full offline interoperability check with `/tmp/spb-check/bin/python -B Tools/CheckInterop.py "$bench"`. It checks the office, sensors, services, workday and directory profiles in Scapy, rewrites them to PCAPNG, verifies byte replay for both formats, checks the replay counts and request/reply totals, then exercises SwiftPacket with Scapy-generated DNS and CoAP packets.

## Enterprise service exchanges

Use the local SwiftPacket checkout containing the HTTP/2 preface fix, public layer inventory, captured-byte serializers, and the CoAP and Kerberos layers. The two layers follow SwiftPacket 0.8.0. From the package root run

```sh
"$bench" --enterprise 120 --seed 42 --profile Examples/services.json \
  --truth services.json services.pcap
/tmp/spb-check/bin/python -B Tools/VerifyEnterprise.py services.pcap services.json
"$bench" inspect services.pcap audit
/tmp/spb-check/bin/python -B Tools/CheckLayers.py "$bench"
```

The [services profile](Examples/services.json) mixes HTTP with the following TCP exchanges. Each new application message is split across two segments. SwiftPacket parses the complete fixture messages during generation and checks the reassembled bytes after timing. The Python verifier reconstructs each direction, checks framing and correlates replies. It uses Scapy's LDAP, SMB2, Modbus and HTTP/2 decoders and explicit wire expectations for the other services.

| Service | Port | Sample exchange |
| --- | --- | --- |
| smtp | 25 | Greeting, EHLO and QUIT |
| imap | 143 | Greeting and tagged NOOP |
| pop3 | 110 | Greeting and QUIT |
| ftp | 21 | Greeting, NOOP and QUIT |
| ldap | 389 | Anonymous LDAPv3 bind and result |
| smb | 445 | SMB2 echo with a matching message ID |
| redis | 6379 | RESP PING and PONG |
| mysql | 3306 | COM_PING and OK |
| postgres | 5432 | Empty query, EmptyQueryResponse and ReadyForQuery |
| http2 | 8080 | Cleartext preface, SETTINGS and acknowledgments |
| modbus | 502 | One holding register read and response |
| bgp | 179 | Bidirectional KEEPALIVE |

These are short framing samples. Database, SMB and BGP messages assume established application state and omit login or negotiation. The captures contain the TCP open and close. The profile sends no traffic to a live service.

## Benchmark external captures and Scapy layers

```sh
"$bench" replay office.pcap --workers 1,4 --warmup 1 --repeat 3 > replay.json
/tmp/spb-check/bin/python Tools/ScapyReplay.py "$bench" 120 --workers 1,4 > scapy.json
"$bench" --enterprise 100 --profile Examples/sensors.json --truth sensors.json sensors.pcap
/tmp/spb-check/bin/python Tools/VerifyEnterprise.py sensors.pcap sensors.json
```

Replay reads a PCAP or PCAPNG into memory, counts records and captured bytes, then performs an untimed default single-worker pass. Each measured pass must reproduce the reference flow table and aggregate checksums-valid counts, datagrams and events without flow evictions. These checks measure consistency. A decoder error shared by every worker configuration can go undetected. The separate replay JSON schema has no synthetic session count and is not accepted by the preset comparison command.

[ScapyReplay.py](Tools/ScapyReplay.py) constructs alternating IPv4 and IPv6 DNS and CoAP exchanges with Scapy and verifies the temporary capture's digest and byte and packet counts against Swift. From Python, import `benchmark` from `Tools.ScapyReplay` and pass a binary path, an iterable of Scapy packets and optional replay arguments. For mixed link types set the keyword argument pcapng=True. Set packet timestamps explicitly for reproducible bytes. Standard and contributed Scapy layers can be serialized this way even when SwiftPacket only decodes their outer headers. No Python dependency is needed for native fixtures or replay.

For interactive Python authoring, run `/tmp/spb-check/bin/python` from this repository. Scapy provides field completion in compatible shells, packet inspection, layer composition and contributed protocols. The bridge accepts the resulting packets directly.

```python
from scapy.all import rdpcap, DNS
from Tools.ScapyReplay import benchmark
packets = rdpcap("office.pcap")
dns = packets[DNS]
dns[0].show()
report = benchmark(".build/release/swift-packet-bench", dns, "--workers", "1,4")
print(report["counts"])
```

## Shape the traffic

Without a profile, seed 1 selects from a weighted mix of HTTP, TLS 1.2 and 1.3 with encrypted HTTP, and SSH sessions. Each session has one TCP connection and one UDP exchange or export. Clients alternate IPv4 and IPv6. DNS runs before TCP and resolves to the application server. NTP, SIP OPTIONS, one-way syslog, sFlow v5 and NetFlow v5 run after TCP. SYN packets advertise MSS, SACK support and window scaling. HTTP uses a mix of GET and POST, with replies split at 1,400 payload bytes.

Copy [office.json](Examples/office.json) to adjust the mix. Include all six base fields. The optional activity block is described in the [workday guide](FlowBench/README.md). Each occurrence in an array gets equal weight. Sampling is deterministic for the same profile, seed, session count and generator revision.

| Field | Values |
| --- | --- |
| services | Nonempty array drawn from http, tls, https12, https13, ssh, sshSession and the [service table](#enterprise-service-exchanges) |
| applications | Nonempty array of dns, ntp, sip, syslog, coap, sflow or netflow5 |
| concurrency | 1–1,024 sessions per wave |
| startSpread | 1–60,000,000 microseconds, exclusive upper bound on the start offset |
| replyJitter | 1–60,000,000 microseconds, exclusive upper bound on jitter added to 500 µs when direction changes |
| httpResponseSizes | Nonempty list of HTTP response body lengths from 1 to 8,192 bytes |

Within a wave, timestamps determine record order. A session index breaks ties. Same-direction gaps are 30–329 µs. Waves have 20–120 ms of idle time. Replay runs as fast as possible. Timestamps affect capture-time analysis and never make the benchmark sleep.

The model uses documentation addresses, shared service hosts, synthetic HTTP bodies and deterministic encrypted fixtures. It models short transactions. It does not reproduce a measured office traffic distribution, real certificate trust, independent DNS infrastructure or long-lived user behavior.

## Expected flows for SwiftFlow

The version 1 JSON manifest includes the seed, profile, SHA-256 of the exact PCAP and an array of flows in first-observed order. Group by zero-based session to join TCP and UDP. Match each flow using transport, client and server IPs, and both ports. The service is the planned fixture label. Packet and byte totals are directional and include Ethernet headers, excluding FCS, padding and PCAP headers. Time is expressed in microseconds from the capture epoch. A one-way export has zero server packets.

The generator records these expectations before decoding. New manifests also include the TCP close timestamp and expected HTTP or DNS transaction count where applicable. The [optional SwiftFlow package](FlowBench/README.md) checks these records against the engine.

### Scapy-authored flow replay

Use [ScapyFlow.py](Tools/ScapyFlow.py) with Scapy 2.8.0 and the [release binaries](FlowBench/README.md). The command writes both benchmark reports to standard output. All traffic stays in a temporary PCAP.

```sh
"$py" -B Tools/ScapyFlow.py "$bench" "$flow" 512 --http-requests 4 > web.json
```

This workload produced 11,264 packets across 1,536 flows on macOS. SwiftFlow reported 512 successful DNS transactions and 2,048 HTTP transactions in serial mode and with two and four workers. Sessions start every 10 ms. DNS and CoAP precede a keep-alive connection with segmented HTTP requests, TCP timestamps and alternating client and server closes. Omit `--http-requests` for UDP only. The scaled UDP check in `VerifyParity.py --flow "$flow" --scale` verified 64,000 packets, 32,000 flows and 16,000 DNS transactions.

In PacketLab, use a fresh iterable for each operation. The first example benchmarks in temporary storage. The second saves a reusable capture and manifest at new paths.

```python
items, planned = web_office(32, requests=3)
report = flows("/absolute/path/to/flow-replay", items, expectations=planned, repeats=5)
items, planned = web_office(32, requests=3)
export_flows("web.pcap", "web.json", items, expectations=planned)
```

For custom packets, supply expected TCP transactions as a dictionary such as
`{("tcp", "192.0.2.1", 40000, "198.51.100.2", 80): ("http", 2)}`.
Supported analyzer names are `http`, `tls`, `ssh` and `redis`. UDP port 53 requires successful single-question DNS exchanges paired by ID and question. Other flows must produce no analyzer transactions. Scapy derives directional packet totals, frame sizes and timestamps by rereading the exported bytes before either benchmark runs. The Swift generator's four profiles also undergo this independent check against their original manifests.

Use ordered, full, unpadded Ethernet frames with direct IPv4 or IPv6 and TCP or UDP. The first packet identifies the client. Use a unique five-tuple per connection, a three-way TCP handshake and one FIN per side, optionally followed by the final ACK. The reader checks these flag patterns and records the actual ACK size and direction. It does not simulate TCP sequence validation, reordering, timeout splitting or retransmission recovery. Use the general replay command for other capture shapes.

## Inspect and export a selection

```sh
"$bench" inspect office.pcap summary 'list 5' 'show 0' 'hex 0'
"$bench" inspect office.pcap 'filter udp port 53' pairs 'write dns.pcap'
"$bench" inspect office.pcap chart
"$bench" inspect office.pcap csv > layers.csv
"$bench" inspect office.pcap
```

The last command reads commands from standard input until quit or EOF. A filter starts from the full capture. Use reset to clear it. Selection preserves record indices. Fragment generation creates fresh indices. The chart counts packets containing each layer. Pairs match ARP, ICMPv4 and ICMPv6 echo, DNS, NTP, SIP, CoAP, bound SOME/IP requests and TCP SYNs. The matches command returns JSON with answered pairs, unanswered requests and replies without a matching request. Repeated pending requests share the first request index. Write exports a nonempty selection to a new file. Classic PCAP requires one link type. A .pcapng extension enables mixed link types, nanosecond timestamps, per-record comments and direction. Interface numbers are reassigned in first-seen order by input ID and link type. Interface names and capture statistics are omitted. Inspection holds records in memory. Use `graph` for a Graphviz DOT graph of directional packet counts, `diagram 0` for decoded layer byte ranges, `history` to list prior commands and `again 1` to repeat a command. The diagram uses the byte counts reported by each layer. It assumes contiguous headers.

## Edit and reassemble captures

The following commands operate on the examples generated above. Each invocation starts with the original capture.

```sh
"$bench" inspect services.pcap sessions
"$bench" inspect services.pcap 'has CoAP' 'where ip6' 'write-if-any sensors6.pcapng'
"$bench" inspect services.pcap 'filter udp' loopback
"$bench" inspect services.pcap 'loopback tcp'
"$bench" inspect office.pcap 'fragment 1280' defrag 'write reassembled.pcapng'
```

* `sessions` groups records with a connection key by bidirectional tuple, in first-seen order. The first column is a record index for `session INDEX`. Reused tuples share a group. `where BPF` and `has LAYER` narrow the current selection. `filter BPF` starts again from the original capture. `reset` discards selection edits.
* `tcp-data INDEX BASE64` replaces a data segment in a complete, ordered PacketCraft connection. It adjusts subsequent sequence and acknowledgment numbers modulo 2³² and recalculates IP and TCP checksums. Both directions and the close handshake must be present. Retransmissions, missing data, stale acknowledgments and post-SYN options are unsupported. The caller supplies application framing, including lengths. This command does not resegment data, adjust timestamps or regenerate a flow manifest.
* `fragment MTU` splits canonical PacketCraft Ethernet frames at the specified IP MTU. `defrag` keeps unfragmented records and emits complete datagrams as bare IP at the completing record's time and index. Buffered fragments are omitted. The pending count describes the engine at end of input and excludes expired state. Use PCAPNG for mixed output.
* `loopback` sends each selected UDP payload to a connected local socket of the same address family and checks the received bytes. Destinations are fixed to 127.0.0.1 and ::1 with ephemeral ports. The command skips non-UDP records, returns packet and payload byte counts, and leaves the capture unchanged. No capture device access is required.
* `loopback tcp` groups selected TCP records by bidirectional tuple. Each group must start with a client SYN, contain untruncated records and produce gap-free streams ending in both directions. Swift transfers the reassembled application data through connected local sockets and compares every received byte. It reports session counts per family and byte counts per direction. It reuses a connection per family, so the totals do not measure connection setup, packet timing or simultaneous connections. Neither loopback mode contacts the captured endpoints.

### Additional application layers

The inspector adds three Swift codecs through `DecoderRegistry.inspection`. CoAP on UDP 5683 exposes the message ID, token, ordered options including repeated and extended options, and payload. Use `bind tcp 1883 MQTT` for MQTT fixed headers and variable remaining lengths, or `bind udp 30490 SOME/IP` for a SOME/IP header and payload. Use `show INDEX` to inspect decoded JSON. Binary fields use base64. MQTT accepts complete frames in one TCP segment and leaves their bodies opaque. SOME/IP handles a single message. These bindings leave the benchmark pipeline's standard decoder registry unchanged.

Use `ApplicationLayer<Unit>` in a LayerStack to rebuild fields in Swift. A custom ApplicationUnit supplies a name, Codable fields, a wire initializer and an encoder. Install it in a local registry and route the desired port to its layer type. Decoding checks that re-encoding reproduces the supplied bytes.

Use `unit INDEX` to export a decoded CoAP, SOME/IP or MQTT unit as JSON, then `replace INDEX JSON` with a complete edited value. For UDP the operation rebuilds enclosing lengths and checksums. For TCP it uses the ordered connection requirements above. Binary fields use base64. Use `write` to persist a separate capture.

### Decode a Scapy field layout in Swift

Use the PacketLab shell to pass a fixed header to Swift without registering a new port or compiling Python code into the benchmark.

```python
MPLS = extension("contrib.mpls").MPLS
packet = IP(src="192.0.2.1", dst="192.0.2.2") / UDP(sport=51000, dport=40000) / MPLS(label=200, cos=3, s=1, ttl=64)
values = fields(packet, MPLS)
values["label"] = 201
assert encode_header(packet, MPLS, values) == bytes(MPLS(label=201, cos=3, s=1, ttl=64))
inspect_native("matches")
inspect_native("unit 2")
```

The example assumes PacketLab's default fixture for the last two calls. Outside the shell use `Tools.ScapyReplay.native_fields(binary, packet, layer, occurrence=1, prefix=None)`. Use `Tools.ScapyReplay.native_header(binary, packet, layer, values, occurrence=1, prefix=None)` to return new header bytes. Supply integers for numeric fields and Python `bytes` for binary fields. For a directly length-delimited byte string, omit its count to derive the new length or supply a matching count. The original packet stays unchanged. An occurrence is one-based and prefix counts fields. The adapter derives an offset from contiguous Scapy payloads. Swift checks each decode by re-encoding it. Integers use network byte order by default. Byte-aligned integers can specify `littleEndian: true`. The CLI equivalent is `fields INDEX LAYOUT_JSON`. A layout contains a byte offset and an array named fields with name and bits for each entry.

The adapter rejects unsupported fields, reversed groups spanning multiple fields, noncontiguous payloads and incomplete byte groups. A standalone byte-aligned flag word may use little-endian order. A fixed prefix can be selected explicitly, for example the first nine RTP fields before the source list. MAC and IPv4 values are returned as integers. IPv6 addresses are 16-byte strings. PacketLab evaluates conditional field presence on the Scapy template. To switch to a different set of fields, supply a matching template. This is header extraction, without protocol-specific state or validation. The interoperability tests compare RIP, RIPng, TFTP, TZSP, PROFINET IO, VQP, DHCPv6 Solicit, MPLS and the RTP prefix, including a stacked MPLS example.

### Edit an application datagram

This PacketLab example uses a DHCPv6 option as a standalone test record. It tests application lengths and IP/UDP checksums without requiring a DHCP server.

```python
Option = extension("layers.dhcp6").DHCP6OptUnknown
base = IPv6(src="2001:db8::1", dst="2001:db8::2") / UDP(sport=53000, dport=53001)
original = base / Option(optcode=65000, data=b"abc")
edited = edit_udp(original, Option, data=b"longer value")
assert fields(edited, Option)["optlen"] == 12
assert bytes(edited) == bytes(base / Option(optcode=65000, data=b"longer value"))
audit([original, edited])
```

Outside the shell use `Tools.ScapyReplay.edit_datagram(binary, packet, layer, changes)` with a dictionary of edits. The helper accepts a complete, unfragmented IPv4 or IPv6 UDP fixture with an optional Ethernet header and one supported application header. Swift encodes the application bytes. Scapy rebuilds the network and transport headers on a copy. Swift checks byte identity and checksum validity before returning the result. Reassemble fragmented input first.

For counted integer lists, PacketLab returns ordinary Python lists. Swift reads the count and encodes the elements. The following example changes the contributing sources on a header-only RTP fixture. The adapter derives the count, rejects counts outside the four-bit range and preserves the original packet.

```python
RTP = extension("layers.rtp").RTP
fixture = base / RTP(sequence=12, sync=[1, 2])
updated = edit_udp(fixture, RTP, sync=[9, 10, 11])
assert fields(updated, RTP)["numsync"] == 3
assert fields(fixture, RTP)["sync"] == [1, 2]
```

The bridge also accepts fixed-size `PacketField` children as dictionaries and `PacketListField` rows as lists of dictionaries. Use a direct count or place a list at the end of the message. The [telemetry test](Tools/CheckLab.py) checks edits to a batch containing a null-terminated site name, one fixed reading, a counted list of readings and a binary comment. It verifies the resulting datagram against Scapy after shrinking, growing or emptying the list. Dynamic child classes, variable-size children and RTP media payload editing remain outside this helper.

### Calibrated readings and identifiers

PacketLab exposes the raw integer with `fields` and the unrounded engineering value and unit with `measurements`. For example, this fixture stores the temperature as 235 quarter-degree steps above −40 °C.

```python
from scapy.fields import ScalingField
from scapy.packet import Packet

class Sensor(Packet):
    fields_desc = [ScalingField("temperature", 0, scaling=0.25, offset=-40, fmt="<h", unit="C")]

reading = IP(src="192.0.2.1", dst="192.0.2.2") / UDP(sport=53000, dport=53001) / Sensor(temperature=18.75)
assert fields(reading, Sensor)["temperature"] == 235
assert measurements(reading, Sensor)["temperature"] == {"value": 18.75, "unit": "C"}
```

The Swift `HeaderLayout.Field.measurement(_:)` method applies the factor and offset. `quantize(_:)` reverses the conversion with ties-to-even rounding and checks the integer range. Keep the raw value for byte-exact replay, especially with 64-bit counts that exceed floating-point precision. PacketLab accepts UUID values as 16 canonical network-order bytes. Swift maps them to network, mixed-endian or reversed wire order. UTC timestamp fields retain their integer ticks. Calendar interpretation depends on the protocol's epoch and units.

### Portable header catalog

The exporter writes two kinds of catalog. Header catalogs hold fixed and simple variable layouts. The [record catalog](#record-catalog) holds the complete translation, including computed, nested and dispatched records.

[ScapyCatalog.py](Tools/ScapyCatalog.py) reads field declarations from installed Scapy sources, including local field-list references, slices and concatenation. The resulting JSON file works in Swift without Python. Use a new output path. These commands use record 2 of the seed 42 services example, an IPv4 packet with a 14-byte Ethernet header.

```sh
"$py" -B Tools/ScapyCatalog.py --output layouts.json --variable-output variable.json --ndr-output ndr.json --coverage modules.json --verify "$bench"
"$bench" inspect services.pcap 'catalog layouts.json' headers
"$bench" inspect services.pcap 'catalog layouts.json' 'header 2 14 layers.inet.IP'
"$bench" inspect services.pcap 'catalog layouts.json' 'encode-header layers.rip.RIP {"cmd":2,"version":2,"null":0}'
"$bench" inspect services.pcap 'catalog variable.json' 'encode-header layers.dhcp6.DHCP6OptUnknown {"optcode":65000,"data":"YWJj"}'
```

`header INDEX OFFSET NAME` reads from the supplied frame offset. Check the layer first with `list` or `diagram`. The catalog does not infer a protocol from the bytes. `encode-header` returns hexadecimal bytes for exactly the fields supplied by the layout. The RIP example produces `02020000`. A partial layout encodes only its prefix. Use `HeaderCatalog(data:)` and `layout(at:)` in Swift. The original `decode(_:)` and `encode(_:)` methods handle unsigned values. Use `decodeValues(_:)` and `encodeValues(_:)` for signed and binary data.

Version 6 adds calibration metadata and UUID byte order to the version 5 record and list formats. Swift reads versions 1 through 6. Use `measurements INDEX OFFSET NAME` for calibrated top-level fields in the active catalog. JSON uses base64 for binary data. The DHCPv6 example derives a three-byte option length and produces `fde80003616263`.

* A variable byte field names a previous unsigned field in `lengthFrom`. The optional `lengthIncludes` counts additional bytes included in the stored length. For example, a Diameter attribute with a 12-byte header and a four-byte value stores 16. Swift rejects underflow, stale counts and truncated input. For PFCP elements with fixed leading fields, the stored length includes those fields and the extra data, excluding the four-byte element header. PostgreSQL tags and explicit message lengths are exposed as integers. Supply the correct PostgreSQL length when editing a message.
* A `condition` names an earlier unconditional unsigned `source`, applies a bitwise `mask`, compares with `equals` and optionally inverts the result using `inverted`. A field that fails its condition consumes no bytes and must be absent from the encoding input. Conditions require byte-aligned fields.
* A record contains a `members` array. Its `bits` must equal the sum of the fixed member widths. With `countFrom`, Swift reads a list of records and derives the count during encoding if omitted. Integer lists use a single member named `value` in the JSON catalog. PacketLab converts that representation to and from plain integers.
* A binary field with `nullTerminated` excludes the terminating zero from the decoded value. A missing terminator or an embedded zero in the supplied value causes an error. A final `remaining` field consumes all bytes from the cursor to the end of the supplied data. For lists the byte count must be a multiple of the record width. Use an exact message boundary, since Ethernet padding and unrelated trailing data would otherwise be included.
* The separate NDR catalog assumes that the selected byte offset starts an NDR stream. It uses little-endian integers by default. Pass `--ndr-endian big` when exporting a catalog for big-endian streams. Explicit padding fields preserve alignment bytes. The supported layouts include integer fields and fixed context handles common to NDR32 and NDR64. Use the record catalog for other nested structures, pointers and unions.

For example, this command encodes a nested SMB2 file identifier within a close request. It returns 24 bytes in hexadecimal. The inspector leaves the capture unchanged.

```sh
"$bench" inspect services.pcap 'catalog variable.json' 'encode-header layers.smb2.SMB2_Close_Request {"StructureSize":24,"Flags":0,"Reserved":0,"FileId":{"Persistent":1,"Volatile":2}}'
```

The exporter reads Python syntax without evaluating source expressions. It skips decorated classes because decorators can reorder fields. At an unsupported expression it keeps the last whole-byte prefix. A true `complete` flag means the field declaration was translated. Scapy defaults, complex callbacks, packet bindings, checksums and build hooks still require protocol-specific logic. Running `--verify` additionally loads selected Scapy readers, including Diameter and IEC 104, to compare their results with Swift.

#### Record catalog

`--record-output` writes a version 7 catalog. Swift evaluates its lengths, counts and conditions as bounded integer expressions. No Python code runs.

```sh
"$py" -B Tools/ScapyCatalog.py --record-output records.json --coverage modules.json --verify "$bench"
"$bench" inspect services.pcap 'record-catalog records.json' 'encode-record layers.dns.SvcParam {"key":4,"value":[{"value":3221225985},{"value":3221225986}]}'
"$bench" inspect services.pcap 'record-catalog records.json' 'record 2 14 layers.inet.IP'
```

The first `encode-record` example derives the eight-byte length and returns `00040008c0000201c0000202`. Use `RecordCatalog(data:)` in Swift. Decoding accepts a record only if encoding its values reproduces the same bytes. Encoding derives omitted lengths, counts and padding when one value satisfies the layout.

* A `choose` entry selects a record type from the next bytes. Decoded records store the selected type in `$type`, which is required when encoding them.
* `context` supplies fields from a parent or underlayer. Pass it as JSON after the layout name in the `record` command.
* `record-options` sets protocol options for later commands. For NDR streams use `{"NDR.ndr64":1}` for the 64-bit transfer syntax and `{"NDR.big_endian":1}` for big-endian data. The defaults are NDR32 and little-endian.
* NDR values are flattened. A pointer named `Buffer` adds `Buffer.referent_id`, arrays add `Buffer.max_count`, and unions add `Buffer.tag`. Targets of embedded pointers follow the outermost structure, in pointer order.
* A `$payload` field holds what a nested Scapy packet keeps as its payload, either as bytes or as a typed record. Fields starting with `$pad_` preserve alignment bytes.
* A payload type that cannot be translated keeps its type name and stores its bytes in `$undecoded`. This applies to 51 of the 3,333 nested types.
* Values that a header locates by offset are named after their buffer, such as `Buffer.Path` in SMB2. Encoding derives omitted offsets and lengths, and fills gaps with zeros.
* A frame check sequence or other trailer follows `$payload` and is read from the end of the record.
* A `find` expression returns the position of a byte pattern and `same` compares a byte field with a constant. A list can stop after an element because `$last` exposes its values, and `within` gives the position in the record which holds a list.
* Session values which Scapy keeps in its configuration are options. Examples are `XCP.MAX_CTO`, `XCP.timestamp_size` and `homeplugav.length`. Sizes from an RPC request use names starting with `request.`.
* Records nest up to 24 levels, and one decode reads at most 200,000 records.

The decoder rejects input that Scapy would keep as raw bytes after a failed read. Some layouts also differ from Scapy in what they return:

| Area | Behavior |
| --- | --- |
| ASN.1 values, including Kerberos, SPNEGO and X.509 | One DER element stored as bytes, without decoding its contents |
| BGP routes with path identifiers | Enabled with the `bgp.add_path` option. Scapy guesses from the data |
| NTLM version fields | Follow the `NTLM.variant` option, which defaults to 2 |
| RADIUS EAP messages split over several attributes | Each attribute stays separate. Scapy joins them |
| Compounded SMB2 commands | The first command is decoded. Later ones stay in `$payload` |
| TLS records | Decoded as plaintext. A malformed message is rejected, and a client key exchange stays as bytes because its method comes from an earlier message |
| TLS server key exchange | The parameters are identified by the signature number that follows them |
| RPC arrays whose size comes from the request | Set the matching `request.` option |
| RPC arrays whose size field follows the array | The array's own stored count is used |
| HTTP/1 and RTSP headers | A start line without three parts separated by single spaces is returned whole in `$line`. A blank line must end the headers |
| SSH identification lines | A line without a carriage return and line feed is rejected |
| CoAP messages without options | No option is returned. Scapy returns one empty option |
| BGP outbound route filters | Prefixes are read as IPv4 using the maximum length, as in Scapy. Filter type 65 is rejected |
| NTP private requests | As in Scapy, the last items stay unread when no padding follows them |
| GARP attribute payloads | Stored as bytes |
| Lists of values narrower than a byte | Grouped by byte. Integers wider than 64 bits are split into `.high` and `.low` |
| Linux tun and tap headers | Read as little-endian. Scapy uses the byte order of the host |
| SMB2 create contexts | The data stays as bytes. Scapy selects a class from the context name |
| Compressed HTTP/2 header strings | Huffman-coded bytes are not expanded |
| ICMP extensions | Located after 128 bytes of the original packet, as in Scapy, without using the length field |
| IPv6 jumbograms inside another record | Rejected |

[CheckRecords.py](Tools/CheckRecords.py) builds samples with a separate Python encoder. It decodes them in Swift, dissects the same bytes with the original Scapy class and compares the values. NDR layouts must pass in all four combinations of transfer syntax and byte order. The TLS layouts require the Python `cryptography` package.

| Scapy 2.8.0 field coverage | Result |
| --- | --- |
| Fixed catalog | 1,797 complete lists and 1,537 prefixes across 192 modules |
| Record catalog | 4,538 complete lists verified against Scapy and 54 prefixes |
| Record checks | 18,200 samples and 106,224 values compared with Scapy. 18,073 truncated samples did not crash the inspector |
| Variable catalog | 437 complete lists and 100 prefixes |
| NDR catalog | 136 complete lists and 157 prefixes, counted once across byte orders |
| Fixed checks | 10,002 round trips with three byte patterns and direct Scapy comparisons for all 3,334 layouts |
| Variable checks | 1,821 round trips including targeted selector values, nested records and derived counts, each compared with Scapy |
| Measurement checks | 555 conversions across 185 fields, checked against Scapy factors, offsets and units |
| NDR checks | 293 layouts with two patterns per byte order, compared with both NDR32 and NDR64 readers |

Across the catalogs, 4,544 of 4,623 explicit declarations (98%) are fully translated, 48 have a supported prefix and 31 remain untranslated. The catalogs represent 211 of 279 installed modules. Six complete layouts come only from the older catalogs. Most are abstract base classes that Scapy cannot dissect alone. Another 2,566 record values were checked only for their boundaries because Scapy converts them to another representation.

The remaining 79 declarations fall into two groups. About 20 have no usable reference because the Scapy class is abstract, needs a live parent or misreads its own bytes. The PROFIsafe seeds and explicit elliptic curve parameters are examples. The others are LoRaWAN, .NET remoting (MS-NRTP), RTPS data, TCPROS, OPC DA and SecOC messages, COM object references, Kerberos claims containers, SMB2 DFS referrals, TACACS+ argument lists, the LDAP SASL buffer and encrypted TLS 1.3 and SSLv2 records. The optional `--coverage` report includes deduplicated totals in `combined`. Its `records` object gives the source line, translated field count and status of each declaration, plus the reason an incomplete one stopped. The `totals` and `modules` sections describe the fixed catalog alone. Counts exclude inherited-only classes and do not measure native protocol or API parity.

Run `"$py" -B Tools/ScapyCatalog.py --baseline modules.json --coverage next.json --verify "$bench"` to compare two inventories from the same Scapy version. The check fails if a declaration disappears, drops in status or loses translated fields. It does not detect a change in field semantics by counting fields. The wire checks run separately with `--verify`.

### Layouts written from specifications

Some Scapy classes cannot be translated because they depend on live state or misread their own bytes. The layouts below come from the published specification instead. They correspond to five of the 79 untranslated Scapy declarations and are **counted separately**, so the Scapy total stays at 4,544 of 4,623.

| Format | Source | Coverage |
| --- | --- | --- |
| `tacacs` | RFC 8907 | All seven authentication, authorization and accounting bodies, their argument lists and the shared-secret obfuscation |
| `sasl` | RFC 4422, RFC 4121 and MS-NLMP | LDAP security buffers holding Kerberos wrap tokens, including rotation, or NTLM signatures |
| `dfs` | MS-DFSC | SMB2 referral responses in versions 1 to 4, including domain name lists |
| `tls13` | RFC 8446 | Decryption with an endpoint key log, including early data, key updates, padding and handshake messages that span records |

`decode-stream` decodes both directions of one complete TCP connection. Give the packet index, the format and, for TACACS+ or TLS, a file with the shared secret or the key log. Secrets are read only from files.

```sh
"$bench" --enterprise 120 --seed 42 --profile Examples/directory.json --truth directory.json directory.pcap
"$bench" inspect directory.pcap sessions
printf swiftpacketbench > secret.txt
"$bench" inspect directory.pcap 'decode-stream INDEX tacacs secret.txt'
```

The [directory profile](Examples/directory.json) adds three services to HTTP, HTTPS over TLS 1.3 and LDAP.

| Service | Port | Sample exchange |
| --- | --- | --- |
| tacacs | 49 | Obfuscated command authorization request and reply |
| ldapSASL | 389 | Root search and result in integrity-only Kerberos wrap tokens |
| dfs | 445 | SMB2 referral request and a version 4 response with two targets |

In Swift, use `TACACSPacket`, `SASLBuffer` and `DFSReferral` from PacketCraft and `TLS13Stream` from BenchScenarios. Each PacketCraft type encodes a decoded message back to the same bytes.

[CheckSpecifications.py](Tools/CheckSpecifications.py) builds 1,500 messages of each format outside Swift. Scapy confirms the parts it reads correctly, and the Python `cryptography` package seals the TLS records with all three standard cipher suites. Of 12,000 truncated or altered samples, every truncated one was rejected. The Swift tests also decode the five RFC 8448 connections and the referral trace published in MS-DFSC.

Scapy 2.8.0 differs from the specifications in these cases. The checker reports a failure if a later version changes any of them.

- TLS 1.3 padding is not removed, so a padded record shows the wrong content type.
- Version 2 DFS referrals are read as version 1.
- Kerberos wrap token rotation is not undone.
- Rebuilding a dissected TACACS+ packet writes the body in clear text while the header still marks it as obfuscated.

Limits: Sealed Kerberos and NTLM content stays encrypted. Wrap token checksums in generated captures are filler, and no checksum or signature is verified. SMB1 and encrypted SMB3 referrals are not decoded. Generated samples do not replace captures from real servers, which have been checked only for TLS 1.3 and DFS through the published traces.

### Schedule and combine traffic

```sh
"$bench" inspect services.pcap 'retime 500000000 1 2' 'write accelerated.pcapng'
"$bench" merge office.pcap accelerated.pcapng combined.pcapng
```

`retime START_NS NUMERATOR DENOMINATOR` places the first selected packet at an absolute nanosecond timestamp and scales each elapsed interval from that origin by the fraction. Arithmetic rounds down to the nearest nanosecond. Timestamps must be ordered and fit the output format. Merge sorts by capture time with stable input order for ties and assigns fresh record indices. PCAPNG preserves distinct input interfaces. Scheduling changes capture metadata only. Combining overlapping endpoint tuples may cause a flow analyzer to group them together. Original per-capture manifests do not describe a merged workload.

### Return native results to Scapy

```python
from Tools.ScapyReplay import office, transform
from scapy.all import UDP
coap = transform(".build/release/swift-packet-bench", office(8), "has CoAP", "where ip6")
assert len(coap) == 8 and all(UDP in packet for packet in coap)
```

The PacketLab shell exposes the same operation as `native(packets, "has CoAP")`. A temporary PCAPNG carries the result back into a Scapy PacketList. An empty selection returns an empty list. The bridge accepts only offline selection, binding and editing commands. Use inspect_native for JSON results from audit, matches, messages, unit, fields or follow.

## Author fixtures in Swift

```swift
import BenchScenarios
import Foundation
import PacketCraft

let layout = try MessageLayout([
  .integer("version", bytes: 1), .length16(of: "body"), .bytes("body")
])
let message = try layout.encode(["version": .integer(1), "body": .bytes(Data("hello".utf8))])
let route = Ether(vlan: 37) / IP4()
var tcp = TCPConversation(route, clientPort: 50123, serverPort: 8080)
var capture = Capture()
for event in [TCPConversation.Event.open, .transfer(.client, message),
              .transfer(.server, Data("ok".utf8)), .close(.client)] {
  for record in try tcp.step(event, after: 500) {
    try capture.append(raw: record.data, microseconds: record.microseconds)
  }
}
let packets = try await PacketList(data: capture.data)
let selected = try packets.filter("vlan and tcp")
```

Each step advances the virtual clock by the requested delay, then emits records one microsecond apart. The stream supports in-order data, immediate acknowledgments, wraparound, graceful close and reset. Use the existing Scenario schedules for deliberate reordering and duplicates.

For a new UDP application, implement DatagramFixture and put .custom(yourFixture) in Scenario.applications. Set replies to true to include the optional response. DatagramCheck verifies payload bytes, ports and checksums. Add protocol-specific semantic checks when SwiftPacket has a decoder. FlowExport demonstrates a single-record NetFlow v5 fixture.

Use PacketList.editing to change canonical PacketCraft frames and write the result to a new capture. EditableFrame checks for a byte-exact round trip before allowing edits. Unsupported headers, fragments, truncation, padding and bad checksums are rejected. For a length change in an ordered TCP fixture, use PacketList.replacingTCPData(at:with:) to repair both directions.

## Extend offline scenarios

A MessageLayout can group named bit fields in most-significant-bit order. Each group must occupy 1–8 whole bytes. Conditional integers can depend on a preceding unconditional integer or packed field. The combinations method streams a Cartesian product and rejects a product above the limit before emitting any data.

```swift
let layout = try MessageLayout([
  .bits([("version", 4), ("kind", 4)]),
  .conditionalInteger("status", bytes: 2, when: "kind", equals: 1),
  .bytes("body")
])
var table = DatagramBindings()
try table.bind("telemetry", port: 40011, layout: layout)
var variants = Capture()
try layout.combinations(["kind": .integer(1), "body": .bytes(Data())],
  varying: [("version", [.integer(1), .integer(2)]), ("status", [.integer(0), .integer(1)])]
) { bytes in
  try variants.append(Ether() / IP4() / .udp(src: 50000, dst: 40011) / bytes)
}
let batch = try await PacketList(data: variants.data)
for entry in batch.entries {
  if let decoded = try table.decode(entry.packet) { print(decoded.fields) }
}
```

Bindings apply to the innermost UDP layer, preferring destination port over source. Duplicate registrations fail. The standard table decodes the CoAP fixed header and preserves the remaining token, options and content bytes as a single field. The sensor profile uses a confirmable GET and a piggybacked acknowledgment with text/plain content.

FixtureMachine accepts a transition closure, state, typed inputs and outputs. Advancing the virtual clock emits due timeouts before same-time input. A transition may replace or clear its deadline. The default timer limit bounds a cascade at 1,024 transitions per advance. The timedFixtureMachine test demonstrates a retry followed by cancellation.

## Native replay and reassembly checks

`inspect file.pcap layers` lists the built-in decoder names. Use `bind udp 51001 RUDP` to interpret a nonstandard port locally in that inspector. Bindings also accept tcp, ip and ether with decimal values. Use `bindings-reset` to restore the standard registry. Filters and binding changes preserve original packet indices.

`audit` decodes each selected record and reserializes with length and checksum repair disabled. Its JSON lists exact matches and groups failures by original index. Truncated captures and decode errors are counted separately. A match can include opaque application bytes or an incomplete record preserved as payload. The separate checkedNetwork and checkedTransport counts include only records with a checksum verdict. The invalidNetwork and invalidTransport arrays list failing indices. Byte equality alone cannot prove checksum validity.

`repair` recomputes checksums on invalid packets in the selection. It rejects truncated captures, decode errors, fragmented packets and records that cannot be rebuilt losslessly. It requires successful validation after repair. Run `audit` before and after, then `write` to a fresh file. On macOS the privileged one-packet loopback capture reproduced its exact bytes but failed IPv4 and UDP validation. A repaired copy passed both checks. Capture-time checksum values alone cannot establish what would have appeared on a physical network.

`follow INDEX` uses the selected TCP packet as the forward direction and returns both directions of that tuple as JSON. Chunks carry base64 data, sequence number, reverse direction, skipped bytes and an end marker. Tuple reuse can yield several exchanges. Filtering out packets can change reassembly.

`messages INDEX FORMAT` reassembles the indexed TCP tuple and lists frame offsets, lengths and summaries grouped by direction. Supported formats are dns, mqtt, smtp, ftp, pop3, imap, redis, mysql, postgres, modbus, ldap, bgp, smb and http2. Use dns for length-prefixed DNS over TCP and postgres for tagged messages. Output includes the HTTP/2 preface when present. The command rejects gaps reported by the reassembler and incomplete frames. It does not reconstruct missing capture data or negotiate protocol state.

[CheckLayers.py](Tools/CheckLayers.py) checks 53 offline examples against the runtime layer list. Some examples use explicit wire values inside Scapy envelopes. Raw IP dispatches to IPv4 or IPv6 and padded Wi-Fi dispatches to 802.11. RUDP, MQTT and SOME/IP use local port bindings. The test checks for the expected layer as well as identical bytes, so an opaque fallback cannot stand in for that layer.

## Interactive reports and Python console

Run the following from the repository root with the binary and environment above.

```sh
"$bench" inspect office.pcap 'report office.html'
py=/tmp/spb-check/bin/python
"$py" -B Tools/PacketLab.py catalog
"$py" -B Tools/PacketLab.py shell "$bench" office.pcap
```

Open the standalone HTML file locally. Select packets or bytes, focus a time bin to inspect its range, and select a protocol for median, p95 and maximum response times. The file includes aggregate layer counts and individual exchange durations. It omits packet contents, addresses and file names. A preceding filter limits the report to the selection.

The optional shell runs Python with Scapy packet classes, tab completion when readline is available, Automaton, ATMT and PipeTools. It executes Python code with the caller's privileges. Use trusted code and installed extensions. Start without a filename for a 16-packet example. At the prompt try

```python
packets.summary()
audit()["exact"]
dns = packets[DNS]
replay(dns, "--workers", "1,4")["counts"]
coap = extension("contrib.coap")
catalog()["layers"]
output = sink(batch=128)
for packet in dns:
    output.push(packet)

output.stop()
print(output.reports[0]["counts"])
```

The catalog enumerates installed modules without importing them. An entry does not guarantee the module's optional dependencies are available. Each PipeTools sink batch is a separate replay with fresh flow state. Use one batch when a conversation crosses a batch boundary.

### Bounded capture

```sh
"$bench" interfaces
"$bench" record lo0 'udp port 5683' 1000 10 local.pcap
```

The optional record command requires an authorized capture interface, a nonempty BPF filter, a packet limit from 1 through 1,000,000, a duration in seconds from 1 through 3,600, and a new output path. It opens the interface in nonpromiscuous mode and stops at the earlier bound. The interface name varies by system. If no packet matches, the result is a header-only PCAP. A capture error may leave partial output. The loopback example below uses ephemeral ports, so the example port filter above is for a separate CoAP fixture on port 5683.

### Portable handoff and loopback

```sh
"$py" -B Tools/PacketLab.py export handoff.pcap 120
"$bench" replay handoff.pcap --workers 1,4
"$py" -B Tools/PacketLab.py loopback "$bench" 32 --workers 1,4
"$py" -B Tools/CheckLab.py "$bench" --loopback
```

The export command runs without a Swift compiler or binary. Copy the PCAP to the machine running SwiftPacket and compare the printed SHA-256 with the replay JSON. The Python export function streams each frame once and stores nanosecond timestamps. Classic PCAP accepts one link type. A .pcapng path selects mixed-link export with an interface for each combination of link type and Scapy sniffed_on value. The bridge writes comments and packet direction when supplied, and retains the wire length of unmodified truncated packets. Swift's writer retains a single comment per record. Both formats reject unsupported link types and existing paths.

Loopback creates two connected ephemeral sockets per IP family on 127.0.0.1 and ::1. Each DNS or CoAP payload crosses the local UDP stack, and the receiver checks byte identity. Scapy keeps the fixture addresses and ports and uses relative receive times in the reconstructed capture. The throughput measurement covers SwiftPacket replay only. It excludes socket I/O and does not measure physical network performance. Both IP families must be enabled for this example. Omit --loopback from CheckLab to keep the test offline.

## Native Swift extensions

LayerStack accepts any SwiftPacket SerializableLayer. It can reopen a decoded packet only when serialization with length and checksum updates disabled reproduces every input byte. Replace a typed occurrence to edit a nested header. Use bytes(options:) for explicit length and checksum control. The opt-in stack uses SwiftPacket's serializer, while the fixed benchmark presets continue to use PacketCraft.

```swift
import SwiftPacket

var catalog = ProtocolCatalog()
try catalog.register(CoAPHeader.self, on: [.udp(5683)])
let list = try await PacketList(data: capture.data, registry: catalog.registry)
for record in list.entries {
  guard record.packet.layer(FixtureLayer<CoAPHeader>.self) != nil else { continue }
  var stack = try LayerStack(decoded: record.packet)
  try stack.replace(FixtureLayer<CoAPHeader>.self) { old in
    var fields = old.fields
    fields["messageID"] = .integer(123)
    return try FixtureLayer<CoAPHeader>(fields)
  }
  let updated = try stack.bytes()
  print(updated.count)
}
```

A FixtureProtocol declares a stable identifier, display name and MessageLayout. ProtocolCatalog installs the corresponding decoder into a local copy of SwiftPacket's standard registry. Bind by TCP or UDP port, IP protocol number or EtherType. A catalog rejects duplicate custom identifiers and conflicting custom routes. Registered layouts consume the remaining application data. TCP bindings operate on segments rather than reassembled messages.

Use .nested16("name", childLayout) with .message(childValues) for a length-delimited submessage. The variants method returns a lazy, random-access Cartesian product. Indexing one combination does not encode or allocate the other combinations.

## Scope against Scapy 2.8.0

| Area | Native benchmark support | Additional coverage and limits |
| --- | --- | --- |
| Crafting | LayerStack, field replacement, independent PacketCraft fixtures | Scapy authors arbitrary additional layers via Python |
| Fields | 4,544 of 4,623 Scapy field declarations, including computed, recursive and NDR records | Checksums, build hooks and 79 declarations remain. Specification-based layouts cover five of them separately. Custom Swift protocols can supply their own serializers |
| Protocols | SwiftPacket decoders and custom registries | Scapy modules run in Python. Opaque payloads can be replayed without native semantic decoding |
| Transport | Bounded libpcap recording, offline replay and exchange matching | Swift TCP and UDP plus Python UDP loopback tested. Live libpcap capture verified on macOS loopback with elevated privileges. No external routing or physical-interface tests |
| Generation | Seeded schedules, stress scenarios, lazy Cartesian products | Scapy packet iterables work with export and replay |
| State machines | Scripted TCP and timed FixtureMachine | Python Automaton and PipeTools sink |
| Console | Inspection commands and history | Python language and completion through PacketLab |
| Reporting | Interactive HTML, DOT graphs, byte diagrams, CSV, JSON and PCAP | HTML uses capture time, not wall-clock replay duration |
| Platforms | SwiftPacket targets macOS and Linux | Portable Python handoff. Native Windows and BSD builds remain unverified |
| Extensions | Typed Swift catalog with local bindings and portable mixed-endian header layouts | Scapy module inventory, selected imports and compatibility tests |

These are benchmark workflows. A full native port of every Scapy layer and live networking backend is outside the verified coverage. CheckLab exercises representative modules and link types, not every installed module.
