# SwiftPacketBench verification and performance

December 29, 2026 · Apple Silicon · macOS 27.4 · Apple Swift 6.4 · SwiftPacket 0.6.0 at `199a5b5`

At both capture sizes, eight workers delivered the highest median rate among the tested counts for five of six workloads. LAN peaked at six workers. At 16,000 sessions the difference between six and eight workers on LAN was under 2%, so the measurements give little reason to prefer one of those two settings for that workload.

The 16,000-session encrypted workload processed 588,778 frames per replay. With eight workers its median duration was 108.66 ms and its p95 was 110.57 ms. SwiftPacket analyzed the visible handshake metadata and reassembled the streams. The measured interval excludes application decryption tests.

For comparison with the original SwiftPacket executables, see [benchmark migration results](#benchmark-migration-results).

## How to read these results

Each suite ran the six presets sequentially in release mode. Each preset used one warmup and 20 measured replays per worker count, rotating the starting worker count each round. Batch size was 2,048 with up to four batches in flight. Timing started before opening the capture reader and ended when the pipeline returned. Generation, export, hash calculation and post-run checks were excluded. The performance tables use analysis without archive writing. Separate correctness runs included writing and synchronization.

The two scaling tables use fused decoding with in-memory input. Throughput is the frame count divided by the median elapsed time. The p95 is the 19th sorted time out of 20. The machine was shared, with no CPU pinning or filesystem cache reset. The timed suites ran separately from all matrix and sanitizer jobs. Results describe these offline traces on this machine. They cannot establish live capture loss, sustainable line rate or a regression threshold for a different machine.

## 16,000 sessions

Median throughput in millions of packets per second. Speedup compares eight workers with one.

| Preset | Frames | 1 worker | 2 | 4 | 6 | 8 | Speedup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| baseline | 128,000 | 1.33 | 2.28 | 3.37 | 4.33 | 4.75 | 3.58× |
| stress | 176,020 | 1.38 | 2.48 | 3.58 | 4.42 | 5.19 | 3.77× |
| mixed | 176,004 | 0.91 | 1.62 | 2.50 | 2.98 | 3.60 | 3.95× |
| conversations | 391,452 | 1.18 | 2.08 | 3.66 | 4.41 | 5.15 | 4.35× |
| encrypted | 588,778 | 1.25 | 2.26 | 3.52 | 4.41 | 5.42 | 4.35× |
| lan | 96,000 | 1.43 | 2.20 | 3.03 | 3.07 | 3.02 | 2.12× |

## 4,096 sessions

Median throughput in millions of packets per second. Speedup compares eight workers with one.

| Preset | Frames | 1 worker | 2 | 4 | 6 | 8 | Speedup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| baseline | 32,768 | 1.36 | 2.34 | 3.70 | 4.47 | 4.70 | 3.46× |
| stress | 45,076 | 1.43 | 2.48 | 3.59 | 4.40 | 5.02 | 3.50× |
| mixed | 45,060 | 0.95 | 1.68 | 2.53 | 2.96 | 3.53 | 3.72× |
| conversations | 100,202 | 1.22 | 2.14 | 3.54 | 4.06 | 4.99 | 4.10× |
| encrypted | 150,712 | 1.27 | 2.29 | 3.53 | 4.44 | 5.56 | 4.37× |
| lan | 24,576 | 1.46 | 2.17 | 2.92 | 2.99 | 2.89 | 1.98× |

## Reader and decoder measurements

Each column uses the same 4,096-session capture at four workers. Rates are millions of packets per second. Only the final column disables fused decoding. The two libpcap readers use offline files.

| Preset | Memory | Swift file | libpcap dispatch | libpcap next | Memory unfused |
| --- | ---: | ---: | ---: | ---: | ---: |
| baseline | 3.70 | 3.36 | 3.11 | 2.97 | 3.46 |
| stress | 3.59 | 3.52 | 3.41 | 3.37 | 3.57 |
| mixed | 2.53 | 2.55 | 2.49 | 2.44 | 2.52 |
| conversations | 3.54 | 3.57 | 3.61 | 3.62 | 3.37 |
| encrypted | 3.53 | 3.53 | 3.40 | 3.40 | 3.42 |
| lan | 2.92 | 2.78 | 2.28 | 2.26 | 2.81 |

## Original replay verification

- All 54 Swift tests passed separately in debug, release, Address Sanitizer and Thread Sanitizer runs on macOS. Linux was not tested.
- Across development builds, 120,000 deterministic scenarios passed. Cases 0–99,999 and 102,560–119,999 ran in release mode, 100,000–102,047 under Thread Sanitizer and 102,048–102,559 under Address Sanitizer. Each case generated 12 sessions across the six TCP services, for 1,440,000 sessions overall.
- The full read-only matrix and full archive matrix each passed 1,152 configurations, 13,824 replays and 26,966,016 frames. Both matrices used the final release executable and the same six 120-session captures across all four readers. The final read-only run was split into four parallel jobs by reader.
- Every preset also passed at 16,000 sessions on every reader with archive verification, one batch in flight, 65,536 packets per batch and 1, 4 and 64 workers. All four original 120-session presets retained their earlier pcap bytes.
- The six performance suites produced 36 reports with 3,600 measured samples and 180 warmups. A separate check recomputed the timing summaries, validated worker and batch totals, and matched the SHA-256 of each 4,096-session capture across reader and decoder settings.

## Reproduce

Run from the package root. Each results directory must be new. The [README](README.md) covers the local toolchain flags, sweep controls and report comparison.

```sh
swift build -c release
bench="$(swift build -c release --show-bin-path)/swift-packet-bench"
SPB_CASES=100000 swift test -c release --filter scenarioSweep
SPB_FIRST_CASE=100000 SPB_CASES=2048 swift test --sanitize thread --filter scenarioSweep
SPB_FIRST_CASE=102048 SPB_CASES=512 swift test --sanitize address --filter scenarioSweep
SPB_FIRST_CASE=102560 SPB_CASES=17440 swift test -c release --filter scenarioSweep
swift Tools/VerifyMatrix.swift "$bench" --full --all-readers
swift Tools/VerifyMatrix.swift "$bench" --full --all-readers --archive
swift Tools/RunSuite.swift "$bench" standard
swift Tools/RunSuite.swift "$bench" large 16000
swift Tools/RunSuite.swift "$bench" unfused 4096 --unfused
for reader in file dispatch next; do
  swift Tools/RunSuite.swift "$bench" "suite-$reader" 4096 --reader "$reader"
done
```

## Benchmark migration results

The [replacement guide](REPLACEMENT.md) lists the commands and coverage. For this comparison, both versions of `stage-bench` were compiled directly with Apple Swift 6.4, `-swift-version 6 -O -whole-module-optimization`, and linked with identical release objects for SwiftPacket 0.6.0 at `199a5b5`. These timings were taken before the executable entry points were separated from the testable modules. Each invocation used the original 20,000-frame mix and synchronized archive output. The original ran first and last, with the migrated executable twice in between. Each invocation ran both `--parallel` and `--parallel --native` with seven measured rounds per row.

The table shows the arithmetic mean of each executable's two reported medians in ns/packet. Positive change means greater elapsed time. These measurements include file synchronization on a shared Mac. Two runs per build cannot establish a stable regression or improvement.

| Profile | Path | Original ns/packet | Migrated ns/packet | Change |
| --- | --- | ---: | ---: | ---: |
| Bounded | Serial | 1014.6 | 992.2 | -2.2% |
| Bounded | 1 | 901.9 | 888.7 | -1.5% |
| Bounded | 2 | 523.8 | 499.4 | -4.6% |
| Bounded | 3 | 382.7 | 401.9 | +5.0% |
| Bounded | 4 | 334.2 | 343.3 | +2.7% |
| Bounded | 6 | 265.1 | 269.4 | +1.6% |
| Bounded | 8 | 266.7 | 270.0 | +1.2% |
| Bounded | 4 general | 340.9 | 339.2 | -0.5% |
| Bounded | 4 static | 318.8 | 339.0 | +6.4% |
| Bounded | 4 depth 1 | 499.1 | 521.1 | +4.4% |
| Native | Serial | 994.3 | 984.4 | -1.0% |
| Native | pcap_next_ex | 382.4 | 370.3 | -3.2% |
| Native | pcap_dispatch | 360.9 | 364.3 | +1.0% |

The four-worker bounded path took 343.3 ns/packet after migration and 334.2 ns/packet before it. The largest increase was the four-worker static policy at 6.4%. Use a fresh baseline on the target machine before setting a performance gate.

### Migration checks

- Both versions produced the same 222 ordered measurements across 12 stage configurations. The replacement checked all 29 per-packet timings, thread scaling and both HTTP body totals in the microbenchmark.
- The original and migrated sustained tests each generated 1,000,000 frames and 923,501,880 pcap bytes. Both verified synchronized output in serial and four-worker passes. The short soak checks reported zero missing frames. The continuous runs exercised two temporary destinations, preallocation, write-ahead, coalescing, preparation of the next segment and sliding submission. A separate macOS run exercised uncached output.
- The Swift queue summary matched the original renderer's aggregate, per-lane, per-second and zoom values on two traces within the original display precision.
- All 58 tests passed separately in debug, release, Address Sanitizer and Thread Sanitizer builds. The four-reader quick matrix passed 384 additional replays over 749,056 frames across read-only and archive modes.
- In a clean temporary checkout with both original benchmark targets and source directories removed, all three executables built and ran, and 58 release tests passed with the default SwiftPM build system. The native build system also passed all 58 tests after separating executable entry points and supplying the standalone Command Line Tools framework path. Linux validation and the SwiftPacket repository cutover remain outstanding.
