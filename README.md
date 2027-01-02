# SwiftPacketBench

Generate deterministic Ethernet captures in Swift and replay them through the local SwiftPacket parallel pipeline. The default replay stays in memory. File readers use offline captures. The benchmark presets and replay run without capture privileges. The optional `record` command requires access to the selected live interface.

Use the [SwiftFlow workday guide](FlowBench/README.md) to replay a multi-hour enterprise workload through serial and parallel engines and check each flow against its expected record. [Replay Scapy-authored traffic](ScapyParity.md#scapy-authored-flow-replay) to benchmark SwiftPacket and SwiftFlow on the same DNS, CoAP and HTTP capture.

[Generate flows](FlowGeneration.md) from a traffic profile and a seed, add scripted connections with packet faults, and compare a flow monitor with the expected records. Models for web, DNS, TLS, SSH, mail, FTP, SMB, LDAP, Kerberos, TACACS+, HTTP/2, QUIC with HTTP/3, Redis, MySQL, PostgreSQL, NTP, syslog, SIP, DHCP, BGP, Modbus, CoAP, RADIUS, SNMP, DNP3, RDP, MQTT, RFB, IRC, XMPP, OCSP, Telnet, NFS, NetBIOS, BitTorrent and others each cover most of their listed behaviours. A profile can come from a measured Zeek log and can have host roles and linked flows. TCP connections can cross lossy networks, an exporter can describe the traffic as NetFlow, IPFIX or sFlow, and labelled attack patterns with harmless look-alikes can test a detector.

The [services profile](ScapyParity.md#enterprise-service-exchanges) adds twelve TCP exchanges. It requires the updated sibling SwiftPacket checkout. Use [native replay checks](ScapyParity.md#native-replay-and-reassembly-checks) to audit captured bytes and follow TCP streams.

Use the [offline editor](ScapyParity.md#edit-and-reassemble-captures) to select sessions, change TCP payloads, reassemble datagrams and return a packet list to Scapy.

See the [interactive console, reports and capture commands](ScapyParity.md#interactive-reports-and-python-console) for Scapy integration and live loopback checks.

Start with the [enterprise workload and offline packet tools](ScapyParity.md) for a seeded traffic mix, expected flow records and independent Scapy verification.

Use the [portable header catalog](ScapyParity.md#portable-header-catalog) to decode and encode fixed and variable fields, calibrated readings, UUIDs, nested and recursive records, counted lists and DCE/RPC NDR structures in Swift. [Edit a UDP fixture](ScapyParity.md#edit-an-application-datagram) in PacketLab and verify the rebuilt packet.

Decode TACACS+, protected LDAP, DFS referrals and TLS 1.3 streams with the [layouts written from specifications](ScapyParity.md#layouts-written-from-specifications).

Run the [compatibility verification suite](ScapyParity.md#verified-benchmark-coverage) to check the built binaries against Scapy and generate a JSON report.

See [benchmark results and verification](BENCHMARKS.md) for measured throughput at 4,096 and 16,000 sessions and instructions to reproduce the runs. The [performance review](PERFORMANCE.md) explains where the time goes and lists the speed of each protocol decoder.

## SwiftPacket benchmark compatibility

The package also builds `packet-bench` for decoder, reassembly and capture microbenchmarks and `stage-bench` for isolated stages, serial comparisons, worker scaling, synchronized archives and queue profiling. The [replacement guide](REPLACEMENT.md) maps every profile, explains the report formats and lists the CI checks. The original capture generator stays separate from PacketCraft so historical measurements keep the same inputs.

```sh
swift build -c release
bin="$(swift build -c release --show-bin-path)"
swift Tools/VerifyReplacement.swift "$bin"
```

## Run

Use Swift 6.4, the version that this is tested with, and a sibling checkout at `../SwiftPacket` that includes `ParallelPipeline`, a public `LayerType.allBuiltIn` and byte-exact serialization for TLS, DTLS, QUIC, SIP, NetFlow, sFlow and Linux SLL2. The `coverage` and `decoders` commands also need SwiftPacket 0.9.0 or later. The benchmark links SwiftPacket's umbrella product, which requires libpcap. macOS supplies it with the SDK. Linux needs the libpcap development package.

```sh
swift test
swift run -c release swift-packet-bench
swift run -c release swift-packet-bench 1000 sample.pcap
swift run -c release swift-packet-bench --stress 1000 stress.pcap
swift run -c release swift-packet-bench --mixed 32 mixed.pcap
swift run -c release swift-packet-bench --conversations 120 conversations.pcap
swift run -c release swift-packet-bench --encrypted 120 encrypted.pcap
swift run -c release swift-packet-bench --lan 120 lan.pcap
swift run -c release swift-packet-bench --enterprise 120 --truth flows.json office.pcap
swift run -c release swift-packet-bench replay office.pcap --workers 1,4 --repeat 3
swift run -c release swift-packet-bench inspect office.pcap 'report office.html'
```

On this Mac, the standalone Command Line Tools required an explicit Swift Testing macro path. The command below also keeps the test bundle outside synced folders, where Finder metadata can interfere with code signing.

```sh
swift test --scratch-path "$TMPDIR/SwiftPacketBench" -Xswiftc -plugin-path -Xswiftc "$(xcode-select -p)/usr/lib/swift/host/plugins/testing"
```

If the environment blocks dSYM generation, add `-debug-info-format none` after `-c release`.

The optional session count defaults to 4,096 and accepts 1 through 16,000. The optional output path must be new. The program exits with a failure if verification fails. Run several passes because pipeline startup and scheduling affect individual measurements.

## Repeated measurements

Build once, then use the release binary for each run. The following command generates one capture and replays it 18 times. It discards one verified warmup at each worker count and keeps five samples per count.

```sh
swift build -c release
bench="$(swift build -c release --show-bin-path)/swift-packet-bench"
"$bench" --encrypted 4096 --workers 1,2,4 --warmup 1 --repeat 5 --json > before.json
```

The CLI rotates the first worker count each round. Each pass opens a new reader and runs a fresh pipeline. Generation, SHA-256, optional export and post-run verification are outside the measured interval. A failed warmup or measured pass fails the command. See `--help` for all options.

| Flag | Default | Accepted values |
| --- | --- | --- |
| `--archive` | Off | Write, sync and verify a temporary pcap per pass |
| `--reader` | memory | `memory`, `file`, `dispatch` or `next` |
| `--workers` | 4 | Comma-separated distinct counts from 1 through 64 |
| `--batch-size` | 2,048 | 1–65,536 packets |
| `--in-flight` | Twice the workers, at least 4 | 1–64 batches |
| `--unfused` | Fused decoding | Separate decoding and monitoring |
| `--warmup` | 0 | 0–100 discarded passes per worker count |
| `--repeat` | 1 | 1–1,000 measured passes per worker count |
| `--json` | Human-readable report | One JSON object on stdout, diagnostics on stderr |

### Choose a capture reader

- `memory` opens the generated bytes with SwiftPacket's `CaptureFileReader(data:)`.
- `file` opens the exported pcap with `CaptureFileReader(contentsOf:)`.
- `dispatch` uses `PcapFileReader` with native libpcap batch dispatch.
- `next` uses the same offline libpcap reader with native batch dispatch disabled.

File modes create a temporary pcap when you omit the output path. A supplied path must be new and is retained after the run. Writing happens once before timing. Opening the reader is timed on each pass. The benchmark checks file bytes after each replay, so the filesystem cache may be warm. These measurements include processing and should not be interpreted as cold disk throughput.

### Include capture writing

```sh
"$bench" --stress 4096 --reader dispatch --archive --warmup 1 --repeat 5
```

`--archive` includes creation of a new SwiftPacket `CaptureFileWriter`, ordered output and the pipeline’s final file synchronization in each timing. After the timer stops, the verifier compares the entire archive with the generated pcap, including timestamps, original and captured lengths, malformed records and record order. The archive is temporary. An optional positional pcap path still retains the generated input. Allow space for both copies when combining a file reader with archiving.

For a programmatic replay of the generated bytes use `try await workload.measure(archive: true)`. File replay also supports `archive: true`. Both use classic little-endian microsecond Ethernet pcap with snapshot length 65,593. The byte comparison is specific to that format.

### Report fields

Schema version 1 records the SwiftPacket version, build mode, preset, reader, archive setting, session count, SHA-256 of the complete pcap, verification totals and pipeline settings. Each entry in `series` contains the worker count, raw samples and a summary. Samples include elapsed nanoseconds, packets per worker, batch count, peak outstanding batches and queued bytes, plus the pipeline's admission, retirement and finalization times. Use elapsed time for throughput. `archiveStallNanoseconds` measures the part of retirement spent waiting for archive writes after analysis finishes. Internal phase timings can overlap.

The median averages the middle pair for even sample counts. The p95 uses the nearest rank of the sorted durations, so it equals the maximum for fewer than 20 samples. Packets per second and nanoseconds per packet use the median duration. These percentiles describe **whole replays**.

### Run the full suite

```sh
swift Tools/RunSuite.swift "$bench" before
swift Tools/RunSuite.swift "$bench" archived 4096 --reader dispatch --archive
```

Supply a **new** directory. Each command runs the seven presets sequentially in separate release processes, producing seven JSON files and a linked `Summary.md` with median duration, p95 and packet rate. The optional session count defaults to 4,096. The runner uses 1, 2, 4, 6 and 8 workers with one warmup and 20 measured passes each. Optional `--reader`, `--archive` and `--unfused` flags apply to every preset. A failure leaves completed reports available for inspection. A full archive suite can write many gigabytes across temporary files.

### Compare SwiftPacket revisions

After changing the sibling SwiftPacket checkout, rebuild the benchmark with the same toolchain. Run the same command with `> after.json`, then compare the files.

```sh
"$bench" compare before.json after.json
"$bench" compare before.json after.json --max-slowdown 10 --json
```

The comparison recomputes medians from raw times and checks worker accounting. It requires matching captures, presets, verified totals, build mode, reader, archive setting, pipeline settings, worker order and pass counts. The SwiftPacket versions may differ. Keep the machine, compiler, power mode and background load comparable yourself. Record the commit IDs separately because multiple commits can share a version.

For suite results, compare matching files such as `"$bench" compare before/encrypted.json after/encrypted.json`.

Positive percentages mean longer median elapsed time. A change from 10 ms to 11 ms is +10%. The optional limit fails only when a worker count exceeds it. With no limit, timing changes are informational. The CLI exits with 0 on success, 1 for a failed run or incompatible report, 2 for invalid arguments and 3 for a slowdown above the limit. Redirect reports to separate paths. Shell redirection truncates existing files.

## Presets at 120 sessions

| Preset | Frames | Frame bytes | Flows | HTTP messages | TLS events | SSH events |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `--baseline` | 960 | 108,322 | 240 | 240 | 0 | 0 |
| `--stress` | 1,340 | 132,447 | 245 | 240 | 0 | 0 |
| `--mixed` | 1,324 | 127,168 | 242 | 240 | 0 | 0 |
| `--conversations` | 2,940 | 280,806 | 242 | 80 | 80 | 160 |
| `--encrypted` | 4,420 | 507,343 | 242 | 0 | 200 | 160 |
| `--lan` | 720 | 134,760 | 242 | 0 | 0 | 0 |
| `--enterprise` (seed 1) | 2,387 | 294,937 | 240 | 110 | 114 | 64 |

## Build a packet

The PacketCraft target has no SwiftPacket dependency. Its encoder computes lengths and checksums independently so a shared serialization bug cannot make a decode test pass.

```swift
import Foundation
import PacketCraft

let route = Ether() / IP4(src: "192.0.2.7", dst: "198.51.100.2")
let request = route / .udp(src: 50123, dst: 40000) / Data("hello".utf8)
let syn = route / .tcp(src: 50124, dst: 80, seq: 100)
var capture = Capture()
try capture.append(syn)
try capture.append(request)

let bytes = try request.bytes()
try capture.append(raw: bytes.prefix(30), originalLength: bytes.count)
```

Layer order is checked at compile time. Address strings and packet size are checked during serialization. Ethernet II frames omit padding and FCS. Unfragmented IPv4 uses DF and a fixed 20-byte header. TCP accepts up to 40 bytes of options padded to a multiple of four bytes. Classic pcap records default to one microsecond apart starting at Unix time zero. Use `append(raw:originalLength:microseconds:)` to supply exact bytes or timestamps.

## What the benchmark exercises

Each default session contributes seven TCP frames and one UDP datagram. A three-way handshake precedes a GET split inside the Host header, an HTTP 204 response and an acknowledgment. The capture ends without connection teardown. UDP payloads cycle through 0, 1, 63, 512 and 1,472 bytes. Client addresses rotate across 254 hosts to distribute work, and each session has a distinct source port. UDP uses 65535 in place of 51820 to avoid triggering the WireGuard decoder on unrelated payloads.

Timing starts before opening the selected capture reader and ends when the pipeline returns. It includes pcap parsing, dispatch, decoding, checksum validation, flow accounting, stream reassembly and event collection. Generation, optional file export and comparison against expectations are outside the timer. The byte count excludes pcap headers.

The verifier checks packet and byte totals, both checksum counts, exact per-connection packet and byte totals, and the ordered frame indices and HTTP message kinds including request targets and connection keys. Tests also cover fixed wire bytes, size limits, truncation and a corrupted replay.

## Mixed IPv4 and IPv6 traffic

Run `swift run -c release swift-packet-bench --mixed 32` to exercise all 32 combinations of two IP families, four tunnels and four UDP applications. With fewer sessions you get the beginning of that sequence. Larger runs repeat it. The original baseline and `--stress` remain IPv4 workloads.

The mixed capture starts with an ICMPv6 echo request and three IPv6 fragments in reverse order. The verifier expects one UDP datagram containing 3,001 payload bytes. It then interleaves up to 64 sessions. Each session sends ten TCP frames and one tunneled UDP frame, for 356 frames in the 32-session run. TCP carries a POST with a session-specific body and a two-chunk HTTP 200 response. The delivery schedule duplicates and reorders request pieces. The verifier checks the request body and the de-chunked response against the original session.

| Sessions, numbered from 1 | UDP tunnel | Encapsulated data |
| --- | --- | --- |
| 1–8 | IP-in-IP | Bare IP with protocol 4 or 41 |
| 9–16 | GRE version 0 | Bare IP with key 123 |
| 17–24 | VXLAN on UDP 4789 | Ethernet with VNI 42 |
| 25–32 | Geneve on UDP 6081 | Ethernet with VNI 73 |

Within each block, odd sessions use IPv4 and even sessions use IPv6. Each pair carries one application in order, starting with a DNS AAAA query, followed by an NTPv4 client request, a syslog message and a SIP OPTIONS request. The preset uses the same inner and outer family. PacketCraft also accepts different inner and outer families.

The pipeline reports innermost flow keys. IPv6 has no IP header checksum, so IPv6-only frames do not increment the valid network checksum count. After timing ends, a second decode of the relevant records checks tunnel fields, inner UDP bytes, application fields and applicable outer checksums. This extra decode contributes to command runtime and is excluded from the reported packets per second.

## Complete conversations

Use `swift run -c release swift-packet-bench --conversations 120` for a complete cycle. It covers three TCP services, two IP families, five UDP messages and four tunnels. Each session has its own TCP connection and UDP flow. The two directions share a flow key. The first four frames are the IPv6 probes from the mixed preset.

| Service | Exchange | Verification |
| --- | --- | --- |
| HTTP | POST and a two-chunk 200 response | Target, body, response status and de-chunked body |
| TLS 1.3 | ClientHello and ServerHello, encrypted extensions, both Finished messages and both close alerts | Session-specific SNI, ALPN offer, version, cipher suite and both reassembled byte streams |
| SSH 2.0 | Both banners and KEXINIT packets, Curve25519 exchange, signed host reply and both NEWKEYS packets | Direction, software banners, algorithm lists and both reassembled byte streams |
| DNS | A and AAAA queries with compressed answers for 192.0.2.42 and 2001:db8::2a | Transaction ID, question, response code, answer type, TTL and payload |
| NTPv4 | Client request and stratum-one server response | Origin timestamp echoes the request transmit time, receive and transmit times advance |
| SIP | OPTIONS and 200 OK | Call-ID, CSeq, response status and payload |
| UDP syslog | One message to the collector | Priority and message text. The collector sends no acknowledgment. |

The preset interleaves up to 64 connections. Each begins with a three-way handshake and ends with FIN, ACK, FIN, ACK. The configured delivery order applies to the HTTP request, each TLS hello, and each SSH identification and KEXINIT message. Later handshake records are sent once. TCP sequence numbers advance by unique bytes, including across wraparound. Both UDP directions use the same tunnel with reversed outer endpoints. The TCP traffic stays outside those tunnels.

A 120-session run should verify 2,940 frames, 242 flows, 80 HTTP messages, 80 TLS discoveries and 160 SSH discoveries. These are event counts. The workload contains 40 TCP connections for each service. Use fewer sessions for a quick check or a multiple of 120 for a balanced run.

### Verification boundaries

SwiftPacket reports the hello events for TLS and identification and KEXINIT events for SSH. The benchmark compares their order, frame indices, directions, fields and flow keys. A separate untimed pass runs SwiftPacket's TCP reassembler over handshake traffic. It checks both directions against the original unsegmented bytes and rejects gaps, truncation, unexpected resets and missing closes. This covers records that do not have a corresponding pipeline event. The generator and these extra checks are outside the throughput timer.

The fixtures use deterministic, public test inputs. Never use them for real connections. In `--conversations`, TLS 1.3 uses an external pre-shared key, PSK-only negotiation, SHA-256 and AES-128-GCM. SSH ends at NEWKEYS. PacketCraft uses CryptoKit on macOS and Swift Crypto on Linux.

### Encrypted application sessions

Run `swift run -c release swift-packet-bench --encrypted 120` to keep the UDP conversations and replace the TCP services with these three exchanges.

| Service | Generated traffic |
| --- | --- |
| `.https12` | TLS 1.2 with P-256 ECDHE, ECDSA, extended master secret and AES-128-GCM. The server presents a synthetic leaf for bench.example.test and a test CA. Both sides send Finished, then a GET, a 200 response and close alerts. |
| `.https13` | TLS 1.3 with a pre-shared key, session-specific SNI, both Finished messages, encrypted HTTP/1.1 request and response, and close alerts. |
| `.sshSession` | SSH 2.0 through NEWKEYS, then AES-GCM protected service negotiation, public-key authentication, channel setup, a synthetic echo subsystem, bidirectional data, exit status, channel close and disconnect. |

The TLS 1.2 certificate record also follows the duplicate and reordering schedule. The verifier checks the subject, DNS name, issuer relationship and both certificate fingerprints. At 120 sessions, the 200 TLS events include 40 certificate events. The pipeline sees no plaintext HTTP messages inside TLS. The extra TCP pass checks the encrypted bytes in each direction. Unit tests independently verify signatures, derive traffic keys and decrypt the application records. Throughput excludes these cryptographic tests.

TLS 1.2 and SSH each rotate through eight pre-signed examples. Distinct connections can carry repeated payloads. The CA is a local fixture and requires no trust-store changes. SSH never starts a process. The original four presets retain their previous traffic.

### Build a conversation in Swift

```swift
import BenchScenarios
import PacketCraft

var conversation = Scenario.conversations
conversation.services = [.tls, .ssh]
conversation.concurrency = 8
conversation.applications = [.dns(DNSQuery("bench.example", id: 17))]
conversation.tunnels = []
let batch = try Workload(sessions: 32, scenario: conversation)
let (stats, duration) = try await batch.measure()
print(stats.packets, duration, batch.tlsEvents, batch.sshEvents)

let options = Datagram.sipOptions(id: 123)
let outgoing = try options.bytes(clientPort: 49152)
let incoming = try options.response(clientPort: 49152)
let flights = try Handshake.tls.flights(session: 17)
for flight in flights {
  print(flight.server ? "server" : "client", flight.bytes.count)
}
```

`Datagram.response()` returns an optional application payload. A DNS type other than A or AAAA yields a successful response with no answers. Syslog yields `nil`. Pass the same client port when constructing both SIP directions. Each handshake flight contains application bytes and a sender flag. PacketCraft does not open a socket.

## Programmable scenarios

The `BenchScenarios` library exports `Scenario` and `Workload`. Use the following inside an async throwing function.

```swift
import BenchScenarios

var plan = Scenario()
plan.concurrency = 16
plan.delivery = [0, 2, 2, 1, 0]
plan.initialSequence = UInt32.max - 8
plan.fragmentMTU = 1500
plan.fragmentPayloadBytes = 4096
plan.order = .reverse
plan.faults = [.badUDPChecksum, .shortHeader]
plan.taggedProbes = true

let workload = try Workload(sessions: 500, scenario: plan)
let (report, nanoseconds) = try await workload.measure()
print(report.packets, nanoseconds)
```

| Setting | Effect |
| --- | --- |
| `services` | Cycle through a nonempty array of `.http`, `.tls`, `.ssh`, `.https12`, `.https13` and `.sshSession`. Default is HTTP only. |
| `replies` | Generate matching UDP replies when defined. Defaults to false. |
| `teardown` | Include a four-packet TCP close. Defaults to false. |
| `family` | Select `.ipv4`, `.ipv6` or `.alternating` for sessions. Probe families are independent. |
| `applications` | Cycle through PacketCraft `Datagram` values. An empty array keeps the original opaque UDP payloads. |
| `tunnels` | Cycle through `Tunnel` values after each complete application cycle. Only UDP data frames are encapsulated. An empty array sends native datagrams. |
| `httpBodies` | Enable POST requests and chunked HTTP 200 responses in place of GET and 204. |
| `ipv6Probes` | Include the ICMPv6 and reverse-order IPv6 fragment checks once per capture. |
| `concurrency` | Interleave 1–1,024 connections in round-robin order. Each wave finishes before the next begins. The pipeline worker count is independent. |
| `delivery` | Send the indexed request pieces in order. Include both 0 and 1, plus 2 to select a three-piece split. Repeat an index for a byte-identical retransmission. Accepts up to 32 entries. |
| `initialSequence` | Client SYN sequence number. Data and ACK numbers wrap at 32 bits. |
| `fragmentMTU` | Set to enable two interleaved IPv4 UDP datagrams sharing endpoints and ports. Use at least 28 bytes and less than the original IP length. |
| `fragmentPayloadBytes` | UDP payload per datagram, default 513, maximum 65,507. Choose an MTU yielding at most 1,024 fragments per datagram. |
| `order` | Use `.forward`, `.reverse` or `.missingLast`. The last case must yield zero reassembled datagrams. |
| `faults` | Add up to 64 records using `.badIPChecksum`, `.badUDPChecksum`, `.shortHeader` or `.invalidIHL`. |
| `taggedProbes` | Include an ICMPv4 echo request and a DNS A query on VLAN 37. |

The CLI's `--stress` option selects `Scenario.stress`. Each capture begins with 20 records comprising two tagged probes, four malformed records and two reverse-order datagrams split into seven fragments each. These probes appear once per capture. The rest consists of waves of up to 64 connections, with 11 frames per session. The schedule `[0, 2, 2, 1, 0]` sends the last piece twice while the middle is missing. The request should complete exactly once when piece 1 fills the gap. The final duplicate should produce no event.

The timed pipeline verifies the aggregate reassembly count and reports checksum counts only for records where validation succeeds. A separate untimed pass checks individual probe outcomes, fragment offsets, flags and reassembled UDP payloads. The pipeline report does not expose reassembled bytes, so this pass uses SwiftPacket's IPDefragmenter directly. A `flowEvictions(n)` error reports how many entries were evicted across the pipeline workers. Increase `configuration.maximumFlows` for programs that exceed the per-worker capacity. A `record(n)` error identifies the zero-based capture index. To compare another capture against the same expectations, supply its bytes to `measure(replaying:)`.

## Address allocation and neighbor discovery

`--lan` alternates IPv4 and IPv6 clients on VLAN 37 in waves of up to 64. Each session represents one client and contributes six packets. There is no TCP traffic.

- IPv4 clients exchange DHCP Discover, Offer, Request and ACK messages, then resolve the gateway with an ARP request and reply. Broadcast DHCP traffic shares two flow keys across clients. ARP contributes frames and bytes without an IP flow.
- IPv6 clients exchange DHCPv6 Solicit, Advertise, Request and Reply messages, then send a Neighbor Solicitation and receive a router's Neighbor Advertisement. Each IPv6 client adds four flow keys. The generator assumes an existing link-local address and a known gateway.

A separate decode verifies VLANs, MAC and network addresses, transaction IDs, assigned addresses, lease options, checksums and neighbor flags. Use `Workload(leases:)` for untagged traffic or supply a VLAN explicitly. A standalone `AddressLease` returns raw Ethernet frames in wire order.

```swift
import BenchScenarios
import PacketCraft

let lan = try Workload(leases: 67, family: .alternating, concurrency: 8, vlan: 37)
let (lanReport, _) = try await lan.measure()
print(lanReport.packets, lanReport.flows.count)
// To verify an existing export of these exact bytes, use
// try await lan.measure(replayingFile: url, libpcap: true)

let client = AddressLease(clientID: 42)
let dhcp4 = try client.ipv4()
let dhcp6 = try client.ipv6()
```

For custom packets, call `arpRequest(sender:target:)` or `arpReply(sender:target:)` on an Ethernet layer. Call `neighborSolicitation(target:)` or `neighborAdvertisement(target:router:)` on an Ethernet/IPv6 frame. The caller selects the Ethernet and IP destinations. The encoder sets hop limit 255, computes the ICMPv6 checksum and omits the source link-layer option when soliciting from the unspecified address.

## PacketCraft examples

```swift
let tagged = Ether(vlan: 37) / IP4(id: 42)
let echo = tagged / .echo(id: 7, sequence: 1) / Data("hello".utf8)
let query = try DNSQuery("bench.example", id: 123, type: 28).bytes()
let dns = tagged / .udp(src: 42000, dst: 53) / query
let large = tagged / .udp(src: 42000, dst: 40001) / Data(count: 4096)
for fragment in try large.fragments(mtu: 1500).reversed() {
  try capture.append(raw: fragment)
}
```

The MTU excludes Ethernet and the optional 802.1Q tag. PacketCraft computes the transport checksum before splitting, aligns nonfinal pieces to eight bytes, and recalculates every IPv4 header checksum. A packet that already fits is returned unchanged. Choose distinct IPv4 IDs for simultaneous fragmented datagrams with the same source, destination and protocol.

### IPv6 and tunnel construction

```swift
import Foundation
import PacketCraft

let route6 = Ether(vlan: 12) / IP6(src: "2001:db8:1::1", dst: "2001:db8:2::2", hopLimit: 32)
let ntp = Datagram.ntp(transmitTimestamp: 0xe123456789abcdef)
let inner = route6 / .udp(src: 45000, dst: ntp.port) / (try ntp.bytes())
let outer = Ether() / IP4(src: "192.0.2.1", dst: "192.0.2.2")
let wire = try Tunnel.vxlan(vni: 100).encapsulate(inner.bytes(), over: outer)
var trace = Capture()
try trace.append(raw: wire)
try trace.append(route6 / .echo(id: 20, sequence: 1))

let large6 = route6 / .udp(src: 45000, dst: 40000) / Data(count: 4096)
for part in try large6.fragments(mtu: 1280, id: 0x12345678).reversed() {
  try trace.append(raw: part)
}
```

IPv6 supports compressed and full hexadecimal addresses, traffic class, a 20-bit flow label, hop limit, TCP, UDP and ICMPv6 echo. The IPv6 fragment builder accepts MTUs from 1,280 through 65,575 and inserts a Fragment header only when the packet exceeds the MTU. Capture supports tagged IPv6 packets up to 65,593 bytes including Ethernet. Zone identifiers, dotted-decimal IPv6 suffixes, jumbograms and other IPv6 extension headers are outside this implementation.

VXLAN and Geneve retain the inner Ethernet header and its optional tag. GRE and IP-in-IP remove Ethernet and a single optional 802.1Q tag. GRE supports an optional key. Geneve uses transparent Ethernet bridging without options. The caller is responsible for choosing payload sizes that fit the intended path MTU after encapsulation.

### Custom application mix

```swift
import BenchScenarios
import PacketCraft

var custom = Scenario.mixed
custom.family = .ipv6
custom.applications = [
  .dns(DNSQuery("host.example", id: 42, type: 28)),
  .ntp(transmitTimestamp: 0xe123456789abcdef),
  .syslog(priority: 13, message: "capture started"),
  .sipOptions(id: 99)
]
custom.tunnels = [.gre(), .geneve(vni: 12, source: 49000)]
let run = try Workload(sessions: 64, scenario: custom)
let (result, _) = try await run.measure()
print(result.packets)
```

## Correctness checks

```sh
swift test
swift test -c release
swift test --sanitize address
swift test --sanitize thread
SPB_CASES=1000 swift test -c release --filter scenarioSweep
SPB_FIRST_CASE=42 SPB_CASES=1 swift test -c release --filter scenarioSweep
```

The scenario sweep runs eight cases by default. Each case mixes all six TCP services with varied retransmissions, delivery order, IPv4 fragment boundaries, missing fragments, malformed probes, sequence numbers, IP family, application replies, teardown and pipeline scheduling. To replay a failure use its reported case number with `SPB_CASES=1`.

The standalone matrix runs the built CLI as a subprocess. It checks the SHA-256 and exact totals of seven fixed 120-session captures, then validates each sample's worker distribution, batch count and outstanding batch limit. Review changes to the wire bytes before updating the constants in `Tools/VerifyMatrix.swift`.

```sh
swift build -c release
bench="$(swift build -c release --show-bin-path)/swift-packet-bench"
swift Tools/VerifyMatrix.swift "$bench"
swift Tools/VerifyMatrix.swift "$bench" --full --all-readers
swift Tools/VerifyMatrix.swift "$bench" --all-readers --archive
```

The quick matrix performs 56 replays. The full matrix tries 1, 2, 3, 4, 6 and 8 workers, eight batch sizes from 1 through 65,536, queue depths 1, 2 and 4, both fused settings and two repeats. It performs 4,032 replays in memory or 16,128 with `--all-readers`. Add `--archive` to repeat a matrix with writing and synchronization enabled. Use `--pause-ms N` to space out process launches during a soak. Matrix runs check correctness. Collect performance numbers separately on an otherwise idle machine.

This tool operates offline and does not send traffic, sniff interfaces, implement TCP congestion control or simulate wall-clock network delays.
