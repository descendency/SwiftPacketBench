# SwiftPacket performance review

December 31, 2026 · SwiftPacket 0.9.0 (`a1577e9`) · SwiftPacketBench 0.34.0 (`0007091`) · Apple M4 Pro (8 performance and 4 efficiency cores, 24 GB) · macOS 27.4 · Swift 6.4, release build

## Summary

SwiftPacket's parallel pipeline analyzes **4.5 to 6.4 million packets per second** with eight workers on most of the traffic tested, and 0.9 to 2.0 million with one. On traffic with realistic packet sizes that is 3 to 5.6 GB/s. "Analyze" means reading, decoding, checking checksums, counting flows, joining fragments and TCP streams, and finding HTTP, TLS and SSH messages.

Three things limit it, in this order of importance:

1. **Choosing a worker is slow for some packets.** Packets with a VLAN tag, and most UDP that is not DNS or port 443, are decoded in full on the reading thread just to choose a worker. A capture made only of VLAN traffic stops at 2.7 million packets per second, and more than four workers do not help.
2. **The default queue is too short for bursts.** When one large download fills several batches, the other workers wait. On web browsing traffic, 64 batches in flight instead of 4 raised the rate from 3.4 to 6.2 million packets per second.
3. **Reading is serial.** At eight workers the reading thread is busy for 81% of the time on office traffic, so it is close to being the limit there.

Version 0.9.0 is as fast as 0.8.0 with one worker and about 1 to 2% slower with four.

These are replays of files on one Mac. They say nothing about live capture, packet loss or Linux. [Live capture](FlowGeneration.md#live-capture) has its own check.

**The first two limits are fixed** in SwiftPacket 0.10.0. The next section has the new numbers, and the rest of this review describes 0.9.0.

## Update after the review

### Worker choice and queue

SwiftPacket now chooses a worker for VLAN, ARP, ICMP and ordinary UDP packets without decoding them. By default it keeps twice as many batches in flight as it has workers, and at least 4. Millions of packets per second:

| Traffic | 4 workers, before | After | Change | 8 workers, before | After | Change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| lan | 2.78 | 3.31 | +19% | 2.68 | 4.13 | +54% |
| Browsing | 3.28 | 3.68 | +12% | 3.49 | 4.69 | +34% |
| Office | 5.05 | 5.55 | +10% | 5.83 | 6.68 | +15% |
| enterprise | 2.98 | 3.10 | +4% | 4.45 | 4.56 | +2% |
| encrypted | 3.25 | 3.32 | +2% | 5.32 | 5.42 | +2% |
| baseline | 3.39 | 3.33 | −2% | 4.69 | 4.68 | 0% |
| mixed | 2.50 | 2.49 | 0% | 3.70 | 3.59 | −3% |

One worker is as fast as before. On `lan` the reading thread now takes 63 ns per packet, down from 353.

The longer queue has a price. With eight workers the peak of queued data rose from 8.5 to 33 MB on office traffic and from 10 to 35 MB on browsing traffic. On the mixed traffic of `stage-bench`, 99% of batches were ready within 4.5 ms with four workers, up from 2.8 ms, and within 2.8 ms with eight, up from 2.0 ms. Set `inFlight` to 4 to get the old behavior.

### Protocol decoders

The new `decoders` command times the decoder of each protocol on one thread, outside the pipeline. The input is 4,400 generated flows that walk through every case of the protocols, so the connections are short and varied. Each TCP segment goes to a connection decoder by itself. Decoders of single messages get whole messages. A message is whatever the decoder returns: a packet, a frame, an event or a flow record. The numbers are the median of three runs, which differed by at most 6%.

| Protocol | Bytes per call | MB/s | ns per call | ns per message |
| --- | ---: | ---: | ---: | ---: |
| TLS, decrypted | 1,239 | 908 | 1,365 | 3,162 |
| QUIC with HTTP/3, decrypted | 719 | 95 | 7,546 | 1,914 |
| SSH, decrypted | 1,117 | 978 | 1,142 | 3,300 |
| HTTP/1.1 | 876 | 2,023 | 433 | 265 |
| HTTP/2, without its TLS | 1,900 | 1,488 | 1,277 | 612 |
| HTTP/2, clear text | 958 | 1,538 | 623 | 689 |
| SMB, checked and decrypted | 1,263 | 503 | 2,511 | 2,479 |
| IMAP | 841 | 1,054 | 798 | 932 |
| POP3 | 925 | 2,133 | 434 | 1,017 |
| SMTP | 249 | 299 | 834 | 723 |
| FTP control | 18 | 34 | 539 | 513 |
| PostgreSQL | 55 | 367 | 150 | 150 |
| MySQL | 64 | 245 | 261 | 260 |
| Redis | 138 | 530 | 261 | 261 |
| LDAP | 163 | 120 | 1,367 | 1,367 |
| Kerberos, TCP | 869 | 192 | 4,534 | 4,534 |
| Kerberos, UDP | 491 | 107 | 4,611 | 4,611 |
| DNS, UDP | 64 | 118 | 548 | 548 |
| DNS, TCP | 96 | 178 | 540 | 540 |
| DHCP | 338 | 274 | 1,239 | 1,239 |
| NTP | 76 | 105 | 731 | 731 |
| SIP, UDP | 378 | 83 | 4,585 | 4,595 |
| SIP, TCP | 378 | 80 | 4,706 | 4,706 |
| Syslog, UDP | 120 | 52 | 2,292 | 2,292 |
| Syslog, TCP | 143 | 56 | 2,558 | 2,558 |
| CoAP | 120 | 404 | 300 | 300 |
| BGP | 50 | 230 | 218 | 218 |
| Modbus | 24 | 152 | 164 | 164 |
| TACACS+ | 35 | 28 | 1,284 | 1,284 |
| IPFIX | 1,087 | 60 | 18,166 | 1,378 |

- **QUIC is the expensive one that matters.** Short connections run at 95 MB/s on one core and long ones at about 270 MB/s, against 0.9 to 1.7 GB/s for TLS. Much of web traffic is QUIC, so decrypt only the connections you need.
- Kerberos, SIP and syslog cost 2 to 5 µs per message. They rarely carry enough traffic for that to matter, except on a busy syslog collector.
- Nothing slowed down with size. Replies of 2 MB ran about as fast as those of 200 KB, or faster.

The first run showed two slow decoders, which are now faster:

| Work | Before | After |
| --- | ---: | ---: |
| SIP message, UDP | 9.5 µs | 4.6 µs |
| SIP message, TCP | 16.1 µs | 4.7 µs |
| POP3, messages of 2 MB | 351 MB/s | 3,273 MB/s |
| SMTP, messages of 2 MB | 357 MB/s | 3,056 MB/s |

SIP searched its text character by character and, in a stream, parsed each header twice. Mail text was searched byte by byte for its last line.

### Decryption and reading, in 0.10.1

SwiftPacket 0.10.1 decrypts faster than 0.10.0. MB/s on one core, before and after:

| Protocol | Short connections | | | Replies of 2 MB | | |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| QUIC with HTTP/3 | 102 | 152 | +48% | 293 | 422 | +44% |
| SSH | 1,041 | 1,230 | +18% | 2,359 | 2,640 | +12% |
| TLS | 948 | 1,045 | +10% | 1,822 | 1,961 | +8% |
| SMB | 539 | 642 | +19% | | | 0% |

Key derivation and the block cipher for packet headers used many small arrays. CryptoKit also takes about 480 ns longer to read a 12-byte nonce from an array than from raw bytes, and every packet has one. What is left for QUIC is mostly the work inside CryptoKit.

On large captures the reading thread mostly waits for memory, because each packet header tells where the next one is. A minimal C program needs 84 to 94 ns per packet just to follow the headers of an office capture of 1.8 GB. That sets a limit near 11 million packets per second for one reading thread on this Mac. SwiftPacket now asks for the next header while it works on the current packet:

| 8 workers | Before | After | Change | Reading thread, ns per packet |
| --- | ---: | ---: | ---: | ---: |
| Office | 6.77 | 7.45 | +10% | 137 → 122 |
| Browsing | 4.54 | 4.54 | 0% | 123 → 114 |
| Presets that fit in the caches | | | −2% to +1% | unchanged |

Going past that limit needs several threads that read parts of one file.

## Throughput

Millions of packets per second, from the median replay. Speedup compares eight workers with one.

### Traffic from the flow generator

20,000 planned flows each (16,000 for coverage), seed 1, nine replays per worker count.

| Traffic | Packets | Mean size | 1 worker | 2 | 4 | 6 | 8 | Speedup | GB/s at 8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Office | 2,624,775 | 961 B | 1.97 | 3.46 | 4.84 | 5.57 | 5.83 | 2.96× | 5.60 |
| Browsing | 4,606,192 | 901 B | 1.89 | 2.66 | 3.22 | 3.40 | 3.45 | 1.83× | 3.11 |
| Packet loss | 2,139,229 | 783 B | 1.63 | 3.06 | 4.75 | 5.75 | 6.37 | 3.91× | 4.99 |
| All protocols | 374,439 | 494 B | 1.31 | 2.49 | 4.20 | 5.38 | 6.14 | 4.69× | 3.03 |

### Presets with 16,000 sessions

These have many short connections and small packets, so they stress flow setup and message parsing. 20 replays per worker count.

| Preset | Packets | 1 worker | 2 | 4 | 6 | 8 | Speedup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| baseline | 128,000 | 1.28 | 2.23 | 3.54 | 4.36 | 4.82 | 3.76× |
| stress | 176,020 | 1.35 | 2.33 | 3.44 | 4.23 | 4.83 | 3.58× |
| mixed | 176,004 | 0.93 | 1.64 | 2.48 | 3.22 | 3.76 | 4.04× |
| conversations | 391,452 | 1.18 | 2.16 | 3.26 | 4.63 | 5.05 | 4.28× |
| encrypted | 588,778 | 1.24 | 2.28 | 3.52 | 4.80 | 5.53 | 4.44× |
| lan | 96,000 | 1.42 | 2.08 | 2.74 | 2.77 | 2.71 | 1.91× |
| enterprise | 329,169 | 1.09 | 2.01 | 2.86 | 3.94 | 4.46 | 4.08× |

The 95th percentile was within 9% of the median in every row. With 4,096 sessions the rates were within 8% of these.

In a 15-second repeated run on the benchmark's mixed traffic, eight workers held 5.09 million packets per second. Every full one-second window was within 1% of that. Peak memory was 143 MB, including a 16 MB capture.

## Where the time goes

`stage-bench` adds one stage at a time on a single thread. The mix has 20,000 packets with a mean of about 780 bytes.

| Stage | Added ns per packet | Share |
| --- | ---: | ---: |
| Read | 27 | 3% |
| Decode | 288 | 30% |
| Checksums | 56 | 6% |
| Flow table | 78 | 8% |
| IP defragmentation | 18 | 2% |
| TCP and application streams | 246 | 26% |
| TLS and SSH fingerprints | 60 | 6% |
| Write pcap | 183 | 19% |
| **Total** | **957** | |

Decoding and stream assembly take more than half. A plain TCP packet decodes in about 130 ns, so the average is pulled up by the few packets that carry a message.

### Decoding

| Packet | `StackDecoder` | `Packet.decode` |
| --- | ---: | ---: |
| TCP acknowledgment, IPv4 | 132 ns, 0 allocations | 332 ns, 4 allocations |
| TCP data, 1,428 bytes | 154 ns, 0 | 396 ns, 4 |
| DNS response | 429 ns, 3 | 632 ns, 7 |
| VXLAN with inner TCP | 379 ns, 1 | 770 ns, 8 |
| TLS ClientHello | 998 ns, 8 | 1,188 ns, 12 |
| QUIC Initial | 6,480 ns, 36 | 6,761 ns, 40 |

- `StackDecoder` is about 2.5 times as fast as `Packet.decode` on ordinary packets and allocates nothing. It also scales better: from 6.0 to 11.8 million packets per second with two threads, where `Packet.decode` goes from 2.2 to 2.5.
- A QUIC Initial costs as much as 49 acknowledgments, because its keys must be derived and its contents decrypted. A flood of new QUIC connections would be the most expensive ordinary traffic.

### Streams

| Work | ns per segment | Allocations |
| --- | ---: | ---: |
| TCP reassembly, in order | 66 | 0.1 |
| TCP reassembly, every other segment late | 109 | 0.1 |
| TLS bulk data | 84 | 0.1 |
| HTTP responses, 20 KB | 297 | 0.6 |
| TLS ClientHello | 1,435 | 9 |
| SSH handshake | 2,025 | 25 |
| TLS certificates | 2,472 | 15 |
| HTTP requests, several per segment | 3,451 | 32 |

Reassembly itself is cheap. The cost is in the messages. In the pipeline, a ClientHello is parsed once as a packet and again as a stream. Leaving TLS to the stream stage (`Defer TLS`) saves about 33 ns per packet, or 10% of decoding.

### Reading and writing

- The choice of file reader matters little. With four workers, all four readers were within 6% of each other.
- Writing an archive cost 1 to 9% of throughput with four workers in these short replays, because it runs beside the analysis.
- Over a longer run, storage does matter. Six workers with a rotating archive averaged 3.59 million packets per second (2.9 GB/s written) for 15 seconds. The rate fell from 4.7 million in the first second to between 3.2 and 3.8 million from the third second on, and the pipeline waited for the disk for a quarter of the time.
- A separate decode pass (`--unfused`) was 5 to 8% slower with four workers.

## What limits scaling

### 1. Choosing a worker for VLAN and other packets

`MonitorRoute.hash` has a fast path for untagged IPv4 and IPv6 with TCP, DNS or port 443. All other packets go through a full `StackDecoder` pass on the reading thread. The worker then decodes them again.

| `lan` preset, 16,000 sessions | Time on the reading thread | Whole replay |
| --- | ---: | ---: |
| 1 worker (no choice to make) | 4.4 ms | 68 ms |
| 2 workers | 34 ms | 46 ms |
| 4 workers | 33 ms | 35 ms |
| 8 workers | 33 ms | 35 ms |

The choice costs about 300 ns per packet. With four or more workers the reading thread is busy for 94% of the replay. Every packet of this preset has a VLAN tag. The other captures have few such packets: 12.5% in `baseline`, 9% in `mixed`, 3% in `enterprise` and about 1% or less in the first 400,000 packets of office, browsing and packet loss.

VLAN tags are normal on trunk ports and many monitoring taps, so real deployments may meet this limit even though most test traffic does not.

### 2. Bursts of one flow

All packets of a pair of hosts go to one worker, which keeps their order. In browsing traffic one download can fill whole batches. With only four batches in flight, seven workers then have nothing to do.

| Browsing, 8 workers | Batches in flight | Batch size | Million packets/s | Peak queued data |
| --- | ---: | ---: | ---: | ---: |
| Default | 4 | 2,048 | 3.44 | 10 MB |
| | 16 | 2,048 | 4.72 | 35 MB |
| | 64 | 2,048 | 6.15 | 134 MB |
| | 4 | 8,192 | 4.44 | 35 MB |
| | 16 | 8,192 | 6.13 | 133 MB |

The rate follows the amount of queued data. Work was also uneven over the whole capture: the busiest worker had 1.9 times the average. Office traffic gained 12% and packet loss traffic 6% from 16 batches. The presets gained little: `encrypted` changed by 2 to 4%, and `enterprise` by 4% with 16 batches but lost 5% with 8. A longer queue delays results, and this review did not measure by how much.

A single flow never goes faster than one worker.

### 3. The reading thread

| 8 workers | Share of the replay spent admitting packets |
| --- | ---: |
| lan | 94% |
| Office | 81% |
| Packet loss | 74% |
| All protocols | 60% |
| encrypted | 46% |
| Browsing | 43% |
| enterprise | 28% |

On large captures this work took about 115 to 140 ns per packet, against 27 ns for reading alone in the stage benchmark. The difference includes choosing the worker, building the batch and reading a capture far larger than the processor caches. That sets a ceiling near 7 million packets per second for office traffic, and it now reaches 5.8.

### 4. Reference counting and copies

A sampling profile of the pipeline (four seconds, waiting excluded) shows what the busy threads do:

| Work | All protocols, 1 worker | Browsing, 8 workers |
| --- | ---: | ---: |
| Retain, release and access checks | 23% | 22% |
| Copying and destroying Swift values | 18% | 31% |
| Dictionary lookups and hashing | 9% | 6% |
| Copying and comparing memory | 6% | 6% |
| Allocation | 3% | 3% |
| Parsing and everything else | 41% | 32% |

Between 40 and 55% of the time goes to managing values and not to parsing. `CaptureInfo`, `StreamEvent` and `Data` are the types that appear most. The groups come from function names, so take them as approximate.

## Changes since earlier versions

- **0.8.0 to 0.9.0.** Six pairs of runs in alternating order. With one worker the difference was between −0.2 and +0.3%. With four it was 1.1 to 2.1% slower on `enterprise`, `mixed` and `encrypted`. The difference is small, but 15 of 18 pairs went the same way. The cause is unknown.
- **0.6.0 to 0.9.0.** Compared with [BENCHMARKS.md](BENCHMARKS.md), one worker is within 4%. At eight workers, `mixed` is 5% faster, `stress` 7% slower and `lan` 10% slower. These were single sessions on different days, so they are not proof of a change.

## Recommendations

| # | Change | Expected effect | Evidence |
| --- | --- | --- | --- |
| 1, done | Teach the fast path of `MonitorRoute.hash` about VLAN tags, then ICMP and ordinary UDP. Tunnels and fragments must keep the full decode. | Removes up to 300 ns per such packet from the serial part. `lan` should then scale like the other presets. | Measured cause, estimated effect |
| 2, done | Let the default for `inFlight` grow with the number of workers, for example 16 for eight workers. Until then, set it by hand. | +37% on browsing, +12% on office, for about 25 MB more | Measured |
| 3, done | Profile the reading thread on large captures: records, batches and cold memory. | Raises the ceiling of about 7 million packets per second | Measured limit, unknown gain |
| 4 | Pass `CaptureInfo` and `StreamEvent` with fewer copies. | Part of the 40 to 55% spent on managing values | Profile only |
| 5 | Parse each ClientHello once, as a stream. | About 33 ns per packet on the stage mix | Measured |
| 6, done | Profile `QUICConnection`: keys, packet protection and frames. | Faster decryption of the slowest common protocol | Measured cost, unknown gain |

For users of the library:

- Use `ParallelPipeline`, or `StackDecoder` with the synchronous engines. Use `Packet.decode` where convenience matters more than speed.
- Do not call the actor-based reassemblers from the main actor in a loop. `TCPReassembler` took 8.9 µs per packet from there and 0.53 µs from a detached task. The rest is thread switching. In 0.9.0, `packet-bench` measured its actors from the main actor too. The corrected rows are 549 ns for `TCPReassembler` (was 8,978), 817 ns for `TCPConnectionAssembler` (9,514) and 458 ns for `IPDefragmenter` (8,597).
- If you only need some protocols, select them. Decoding only DNS as an application lowered the decoding stage from 322 to 224 ns.
- Keep batches at 1,024 packets or more. Batches of 64 cost about 40% of throughput.

## What this review does not cover

- **Live capture.** All input was files. Packet loss, kernel buffers and batch delay on a real interface are not measured. A [later check](FlowGeneration.md#live-capture) over virtual interfaces lost no packets on macOS, and shows where the loss begins on Linux.
- **Linux**, including the AF_PACKET reader.
- **The protocol decoders inside the pipeline.** It does not call them. The `decoders` command measures each one alone on one thread, and not with many connections open at once.
- **SwiftFlow and SwiftBeat**, which add their own work to each packet.

## Method

- Timed runs ran one after another, never beside a build or another test. The Mac was in normal use, with a load average between 3 and 5 before and after. No process was pinned to a core.
- Each replay opens a reader on a capture in memory, runs a fresh pipeline and ends when it returns. Generating, hashing and checking are not timed. The tool checks packet, flow and event counts after each replay.
- `packet-bench` ran three times. Most rows agreed within 4%. `StackDecoder` with eight threads ranged from 15.5 to 28.8 million packets per second, so this review does not use that figure.
- `stage-bench` ran seven rounds per row.
- The main-actor comparison used a small separate program and is not part of either package.

```sh
swift build -c release
bin="$(swift build -c release --show-bin-path)"
"$bin/packet-bench"
"$bin/stage-bench" --rounds 7
for mode in parallel io selection streams tls scale; do "$bin/stage-bench" --$mode --rounds 7; done
swift Tools/RunSuite.swift "$bin/swift-packet-bench" suite-16000 16000

"$bin/swift-packet-bench" flows --profile Examples/flows-browsing.json --count 20000 --seed 1 browsing.pcap
"$bin/swift-packet-bench" replay browsing.pcap --workers 1,2,4,6,8 --warmup 1 --repeat 9
"$bin/swift-packet-bench" replay browsing.pcap --workers 8 --in-flight 64 --warmup 1 --repeat 5

"$bin/swift-packet-bench" flows --profile Examples/flows-coverage.json --count 7600 --truth flows.jsonl \
  --exporter Examples/export-ipfix.json --export export.pcap flows.pcap
"$bin/swift-packet-bench" decoders flows.pcap flows.jsonl --export export.pcap

"$bin/stage-bench" --parallel --soak --workers-only --workers 8 --analysis-only --seconds 15
"$bin/stage-bench" --parallel --soak --workers-only --workers 6 --continuous --write-ahead 16 --seconds 15
```

The browsing capture takes 4.2 GB of disk space, and the replay keeps it in memory.
