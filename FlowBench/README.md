# Replay an enterprise capture through SwiftFlow

This optional package keeps SwiftFlow out of the main benchmark's dependencies. Use sibling checkouts of SwiftPacket and SwiftFlow next to SwiftPacketBench. Tested on macOS with the local SwiftPacket checkout based on 0.7.0 (0182a01) with the HTTP/2 preface fix and SwiftFlow 0.12.0 (de57a95). SwiftPM currently warns that SwiftFlow declares SwiftPacket by URL while this package uses the local checkout. The release build used the local version. Future SwiftPM versions may require aligning those dependencies.

From the SwiftPacketBench root run

```sh
swift build -c release
swift build --package-path FlowBench -c release
bench="$(swift build -c release --show-bin-path)/swift-packet-bench"
flow="$(swift build --package-path FlowBench -c release --show-bin-path)/flow-replay"
"$bench" --enterprise 1536 --seed 42 --profile Examples/workday.json \
  --truth day.json day.pcap
"$flow" day.pcap day.json 5 0,4 > before.json
python3 Tools/CheckFlow.py verify "$bench" "$flow"
```

The fourth argument lists engine configurations. Zero selects the serial FlowEngine. Positive values select runParallel with that many workers. Each configuration discards one verified warmup and retains the requested number of samples (default three). Pass order rotates. The measured interval includes decoding, stateful analysis and collecting flow and transaction events. Reading the input file, hashing, opening the memory reader, engine setup, and verification are outside it. Packet events are disabled. Reports include SwiftFlow version, build mode, capture digest, transaction totals and all samples.

After rebuilding the engine, measure the same capture and compare the reports.

```sh
"$flow" day.pcap day.json 5 0,4 > after.json
python3 Tools/CheckFlow.py compare before.json after.json --max-slowdown 10
```

The comparator recomputes medians from the raw times and exits 3 if any increase exceeds the optional percentage limit. It rejects mismatched input digests, counts, builds, engine configurations or sample counts. Use comparable host load and compiler settings.

To run generated flows through SwiftFlow without a capture file, use `flow-check` from the same build. See [Generate flows](../FlowGeneration.md#check-the-output).

## What is verified

The reader checks the manifest digest and packet total. Final events must match each directional five-tuple exactly once, with matching packet counts, frame bytes, first and close times, and connection state. HTTP, DNS, SSH, Redis and TLS analyzers must produce the expected successful transaction counts for each corresponding flow. Other services are checked at flow level and must produce no unexpected transactions. The [services profile](../Examples/services.json) exercises Redis alongside mail, directory, database and other application exchanges. The same totals must hold across passes.

The adapter uses the enterprise generator's untagged Ethernet layout. In SwiftFlow 0.12 the IPBytes fields include link headers and flow closure occurs on the second FIN. The final ACK contributes to the capture total but falls outside that closed flow. For generator manifests the verifier subtracts one client ACK (54 bytes on IPv4, 74 on IPv6) and checks closeMicrosecond. [Scapy-authored fixtures](../ScapyParity.md#scapy-authored-flow-replay) supply an optional `tcpTail` record with `fromServer` and `frameBytes`. The verifier subtracts that many bytes and one packet from the indicated side. Zero bytes means the capture ends at the second FIN and no packet is subtracted. Older manifests without that field only bound TCP closure by the last packet. Do not use this adapter for unrelated captures or arbitrary TCP teardown patterns.

## Modeling a workday

[workday.json](../Examples/workday.json) reuses 16 client identities per address family across four server addresses per family. Each HTTP connection carries four requests with a random pause between them. Every sixth wave compresses arrival times to one tenth of the configured spread. Five-minute idle periods separate waves. The optional shared FIFO link models serialization delay at 10 Mbps including minimum frame length, FCS, preamble and inter-frame gap. It does not implement congestion control or packet loss. Timestamp gaps never delay replay.

All activity settings except linkMbps are required when activity is present. Client and server counts range from 1 to 254, HTTP requests from 1 to 16, and burstEvery from 1 to 16,000. Think time is sampled from half to one and a half times thinkMicroseconds (maximum setting 20 seconds). Wave gaps may reach one day. With activity enabled, replyJitter is capped at two seconds. Omit linkMbps to disable queuing. The profile is synthetic and its distribution is not calibrated to production observations.
