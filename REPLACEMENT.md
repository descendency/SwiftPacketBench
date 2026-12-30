# Replacing the SwiftPacket benchmarks

SwiftPacketBench now builds the two original command names alongside its verified replay tool. The reference is SwiftPacket 0.6.0 at commit `199a5b57114a9eeae3729d9c75714990fdd39e96`. The measurement loops, traffic generator, harness and queue visualization were migrated from that checkout. The targets import the SwiftPacket library through SwiftPM. They do not launch or import SwiftPacket's benchmark executables.

## Choose the measurement

| Question | Command | What is measured |
| --- | --- | --- |
| Did a small decoder, serializer, reassembler or file reader slow down? | `packet-bench 2000` | Individual operations, thread scaling, streams, flow turnover and capture APIs |
| Which processing stage changed? | `stage-bench` | Read, write, BPF, decoding, flow keys, checksums, serialization, reassembly, protocol parsers and incremental pipeline costs |
| How does the bounded pipeline compare with serial processing on the original mix? | `stage-bench --parallel` | Serial control, worker counts, decoder, routing policy and queue depth with synchronized output |
| Does the pipeline produce the right results on independently constructed traffic? | `swift-packet-bench --encrypted 120` | Exact expected events, flows, checksums, certificates and reassembled streams |
| Can the archive sustain repeated input? | `stage-bench --parallel --soak --continuous` | Repeated passes, rotation, synchronization, storage waits, worker distribution and throughput windows |

The three commands deliberately keep separate measurement contracts. The original stages use a seed-42 mix with 400 active sessions. The six newer presets use PacketCraft to generate independent expected results. Equal packet counts do not make these workloads interchangeable.

## Build and smoke test

Check out SwiftPacket and SwiftPacketBench as siblings. Run these commands from SwiftPacketBench. The [README](README.md) covers Swift 6, libpcap and the standalone macOS Command Line Tools flags.

```sh
swift test
swift build -c release
bin="$(swift build -c release --show-bin-path)"
"$bin/packet-bench" 2000
"$bin/stage-bench" --quick
"$bin/stage-bench" --parallel --rounds 1
"$bin/stage-bench" --parallel --native --rounds 1
swift Tools/VerifyMatrix.swift "$bin/swift-packet-bench" --all-readers
```

The first four executable invocations reproduce the SwiftPacket CI benchmark smoke tests. The matrix adds the generated workloads. None of these checks requires live capture, an interface or root privileges.

For fuller coverage, run the following checks on a machine with sufficient temporary disk space.

```sh
swift test -c release
swift Tools/VerifyReplacement.swift "$bin"
swift Tools/VerifyReplacement.swift "$bin" --storage
```

The second verifier invocation includes the first. It adds the million-frame replay and one-second soaks. Allow several GB of free space for the input, archives and temporary files. The million-frame input alone is 923,501,880 bytes. Keep repeated storage tests out of shared performance measurements.

### Standalone macOS toolchain

With the default SwiftPM build system, use the macro path in the README if Swift Testing cannot load. If you need the deprecated native build system with the standalone Command Line Tools, the test framework may also need to be located explicitly. The following configuration passed on the test Mac.

```sh
dev="$(xcode-select -p)"
fw="$dev/Library/Developer/Frameworks"
swift test --build-system native -c release -debug-info-format none \
  --scratch-path "$TMPDIR/SwiftPacketBench-native" \
  -Xswiftc -plugin-path -Xswiftc "$dev/usr/lib/swift/host/plugins/testing" \
  -Xswiftc "-F$fw" -Xlinker -rpath -Xlinker "$fw" -Xlinker "-F$fw"
```

The replay and stage launchers live in separate targets so that test bundles link the implementation without running a command-line entry point.

## Coverage and output compatibility

`packet-bench` defaults to 2,000,000 iterations. The positional argument changes the decoder loops and scales serialization and TCP checksum loops. Other work stays fixed, even at 2,000 iterations. The verifier checks 29 per-packet timing rows, thread scaling for both decoders, two 1,044,480-byte HTTP bodies, six 200,000-packet flow measurements, 50,000 fragments and all eight 500,000-packet capture paths. The executable also checks decoded ports, byte counts and expected deliveries.

`stage-bench` accepts a case-insensitive substring of `group / name` or one profile. The inventory below was collected from the original executable and is frozen in [StageInventory.tsv](Tools/StageInventory.tsv).

| Profile | Rows | Coverage |
| --- | ---: | --- |
| Default | 84 | Individual stages and cumulative pipeline |
| `--decode` | 11 | Mixed packet decoding |
| `--dispatch` | 5 | HTTP rejection, queueing, split headers and pipelining |
| `--streams` | 21 | Transport and application stream assembly |
| `--selection` | 21 | Five application selection policies and stream parity |
| `--tls` | 23 | ClientHello fields, extensions, records, split messages and server flights |
| `--io` | 14 | pcap and pcapng encoding, writing, replay and checksum sizes |
| `--scale` | 10 | Partitioning, ordered writer, serial, parallel and skewed shards |
| `--parallel` | 10 | Serial, 1/2/3/4/6/8 workers, general decoder, static routing and depth one |
| `--parallel --native` | 3 | Serial, libpcap next and batch dispatch |

The verifier also repeats `--scale` and `--parallel` with `--large`. There are 222 rows across 12 runs and 199 distinct group/name pairs. It checks order, timing fields, frame and byte totals, flows, events and datagrams where reported. The integration tests check classic pcap SHA-256 digests from the original generator at 512 frames in debug and 20,000 and 100,000 frames in release. Review changes to the generator before updating those digests.

| Original mix | pcap bytes | Flows | Events | Reassembled datagrams |
| ---: | ---: | ---: | ---: | ---: |
| 20,000 frames | 15,949,378 | 1,479 | 1,295 | 22 |
| 100,000 frames | 89,486,442 | 3,769 | 3,443 | 50 |

```sh
"$bin/stage-bench" "TCP reassembly" --rounds 7 --json reassembly.json
"$bin/stage-bench" --selection --rounds 7 --json selection.json
"$bin/stage-bench" --parallel --large --rounds 7 --json parallel.json
```

The stage harness keeps the original 15 rounds, adaptive warmup for synchronous operations and upper middle sample for even round counts. `--quick` shortens calibration and defaults to one round. It is a correctness check. The optional `--json FILE` writes an array of `group`, `name`, `median`, `fastest` and optional `allocations`. Times are nanoseconds per operation. Allocation counting requires Darwin and an available malloc logger slot. Long-running sustain and soak modes report directly to stdout and leave the stage array empty. Use a distinct queue trace path for continuous runs.

The newer `swift-packet-bench --json` writes a replay report to stdout. Its `compare` command accepts those replay reports only. Stage and queue JSON files use different schemas. Existing stage and queue output paths are replaced atomically. Use fresh paths to retain earlier results. Invalid options and conflicting modes fail with status 2. Internal parity assertions can terminate a failing benchmark process.

## Sustained and continuous replay

```sh
"$bin/stage-bench" --parallel --sustain
"$bin/stage-bench" --parallel --soak --seconds 2
"$bin/stage-bench" --parallel --soak --workers-only --workers 6 --analysis-only --seconds 2
"$bin/stage-bench" --parallel --soak --continuous --workers 4 --seconds 2 \
  --write-ahead 4 --coalesce 2 --prepare-next --sliding --segment-passes 3 \
  --queue-profile queue.json
swift Tools/QueueProfile.swift queue.json > queue.html
```

- `--sustain` runs one million frames per pass in serial, four-worker, four-worker, serial order. Each pass compares the complete synchronized archive and analysis totals.
- `--soak` repeats a fixed capture, resetting flow state per pass. It defaults to ten seconds per mode or two with `--brief`. Use `--seconds` (1–86,400) and `--frames` (1–1,000,000) to change the run. Select `--serial-only` or `--workers-only` to isolate a mode.
- `--workers`, `--batch` and `--depth` set worker count, batch size and in-flight depth. Use `--static` to disable adaptive routing. `--analysis-only` skips archive writes.
- `--continuous` runs the worker pipeline with an open rotating archive. It requires writing. Use `--segment-passes` to set rotation size, `--preallocate` to reserve space and `--prepare-next` to prepare the next segment. `--nocache` requests uncached writes on Darwin.
- `--write-ahead` permits 0–256 outstanding submissions. `--coalesce` accepts 1–16 batches and requires at least that count minus one in write-ahead capacity. `--sliding` advances the submission window as receipts arrive.
- Repeat `--destination DIR` for up to 16 existing output directories. The benchmark creates unique children, checks segment sizes, retains the newest complete segment per directory for a byte comparison, then removes the temporary children on normal exit.
- `--queue-profile FILE` records 10 ms windows during continuous replay. The Swift renderer accepts multiple trace paths, checks lane and window accounting, and emits a self-contained interactive HTML report. Treat the occupancy chart as wall time. It includes scheduling delays.

## Cutover checklist

1. Build SwiftPacketBench against the exact SwiftPacket revision under test. In CI, check out the two repositories side by side. Keep SwiftPacket's own library tests and portability checks.
2. Run the smoke commands above on each supported platform. Pin the SwiftPacketBench revision for repeatable comparisons. Run storage checks on a dedicated runner.
3. Redirect references in SwiftPacket's CI, README and parallel pipeline guide to this package. Move any historical reports needed for comparison. The original Python queue renderer can be replaced by `Tools/QueueProfile.swift`.
4. Once consumers are switched, retire the two benchmark source directories, targets and the explicit `packet-bench` product in SwiftPacket. The sibling checkout is unchanged by this migration.
