// Standalone black-box test for the installed executable and its JSON contract.
// Run with swift Tools/VerifyMatrix.swift .build/release/swift-packet-bench [--full] [--all-readers] [--archive] [--pause-ms N]
import Foundation

struct Fixture {
  let name: String
  let totals: [Int]
  let digest: String

  init(_ name: String, _ totals: [Int], _ digest: String) {
    self.name = name
    self.totals = totals
    self.digest = digest
  }
}

// Fixed, independently reviewed 120-session captures. Do not refresh these
// automatically on an encoder change. Inspect changed frames first.
let fixtures = [
  Fixture(
    "baseline", [960, 108322, 240, 0, 240, 0, 0, 0],
    "ca730f6ce125e177e963d1d0c6d7ce4e6dbaf83bf5ec1bf43e7d142e3097eb86"),
  Fixture(
    "stress", [1340, 132447, 245, 2, 240, 0, 0, 0],
    "fd45334e4256c63b621241a46eda45ef5f6a214b403fc4ff77f7c89e4f100052"),
  Fixture(
    "mixed", [1324, 127168, 242, 1, 240, 0, 0, 0],
    "25f44fecf787ccca6b2c75d84b7e321ed6f58298843f70c4d1508d1d47d56181"),
  Fixture(
    "conversations", [2940, 280806, 242, 1, 80, 80, 160, 0],
    "4ed04dd4f7b93ea162998641a8dc28b71f7d7f65a768c3c567c0f5a1c44cfda8"),
  Fixture(
    "encrypted", [4420, 507343, 242, 1, 0, 200, 160, 40],
    "aeb48ec14915e046c54badef7615cb4bcc01091ea3c86507817e3107c44bd1b5"),
  Fixture(
    "enterprise", [2387, 294937, 240, 0, 110, 114, 64, 16],
    "960aa6b1d5a05c01a21cf3c82e6ac2f626ebc147e35bc23c2119304637a52a8b"),
  Fixture(
    "lan", [720, 134760, 242, 0, 0, 0, 0, 0],
    "28c50831ee17e68737735beb4657423a29cb164f9ceef6dd6c85c21f0c79eff1"),
]

struct Report: Decodable {
  struct Series: Decodable {
    struct Sample: Decodable {
      let packetsByWorker: [Int]
      let nanoseconds, batches, peakInFlight: Int
    }
    let workers: Int
    let samples: [Sample]
  }
  let schemaVersion, sessions, batchSize, inFlight, warmups: Int
  let preset, reader, captureSHA256: String
  let packets, frameBytes, flows, datagrams, httpMessages, tlsEvents, sshEvents,
    certificateEvents: Int
  let fused, archive: Bool
  let series: [Series]
}

func fail(_ reason: String) -> Never {
  FileHandle.standardError.write(Data("Matrix failed: \(reason)\n".utf8))
  exit(1)
}

func status(_ message: String) {
  FileHandle.standardOutput.write(Data((message + "\n").utf8))
}

var args = CommandLine.arguments.dropFirst().makeIterator()
guard let path = args.next(), FileManager.default.isExecutableFile(atPath: path) else {
  fail("Supply the path to the swift-packet-bench executable")
}
var readers = ["memory"]
var archive = false
var full = false
var pause = 0
while let arg = args.next() {
  switch arg {
  case "--full": full = true
  case "--archive": archive = true
  case "--all-readers": readers = ["memory", "file", "dispatch", "next"]
  case "--pause-ms":
    guard let value = args.next().flatMap(Int.init), (0...60000).contains(value) else {
      fail("Expected --pause-ms 0...60000")
    }
    pause = value
  default: fail("Unknown option \(arg)")
  }
}

let sizes = full ? [1, 3, 17, 64, 127, 511, 2048, 65536] : [17, 2048]
let depths = full ? [1, 2, 4] : [2]
let workers = full ? [1, 2, 3, 4, 6, 8] : [1, 4]
let repeats = full ? 2 : 1
var configurations = 0
var passes = 0
var packets = 0

for size in sizes {
  for depth in depths {
    for fused in [true, false] {
      for reader in readers {
        for fixture in fixtures {
          if configurations > 0 && pause > 0 { Thread.sleep(forTimeInterval: Double(pause) / 1000) }
          var options = [
            "--" + fixture.name, "120", "--json", "--reader", reader, "--workers",
            workers.map(String.init).joined(separator: ","),
            "--batch-size", String(size), "--in-flight", String(depth), "--repeat", String(repeats),
          ]
          if archive { options.append("--archive") }
          if !fused { options.append("--unfused") }
          let label = options.joined(separator: " ")
          let task = Process()
          task.executableURL = URL(fileURLWithPath: path)
          task.arguments = options
          let pipe = Pipe()
          task.standardOutput = pipe
          do {
            try task.run()
            let result = pipe.fileHandleForReading.readDataToEndOfFile()
            task.waitUntilExit()
            guard task.terminationStatus == 0 else {
              fail("exit \(task.terminationStatus) for \(label)")
            }
            let report = try JSONDecoder().decode(Report.self, from: result)
            guard report.schemaVersion == 1, report.archive == archive, report.reader == reader,
              report.preset == fixture.name,
              report.sessions == 120,
              report.batchSize == size, report.inFlight == depth, report.fused == fused,
              report.warmups == 0, report.series.map(\.workers) == workers
            else { fail("configuration for \(label)") }
            let totals = [
              report.packets, report.frameBytes, report.flows, report.datagrams,
              report.httpMessages,
              report.tlsEvents, report.sshEvents, report.certificateEvents,
            ]
            guard totals == fixture.totals else { fail("totals \(totals) for \(label)") }
            guard report.captureSHA256 == fixture.digest else {
              fail("capture \(report.captureSHA256) for \(label)")
            }
            for run in report.series {
              guard run.samples.count == repeats else { fail("sample count for \(label)") }
              for sample in run.samples {
                guard sample.nanoseconds > 0, sample.packetsByWorker.count == run.workers,
                  sample.packetsByWorker.reduce(0, +) == report.packets,
                  sample.batches == (report.packets + size - 1) / size,
                  (1...depth).contains(sample.peakInFlight)
                else { fail("worker or batch accounting for \(label) at \(run.workers) workers") }
                passes += 1
                packets += report.packets
              }
            }
            configurations += 1
          } catch { fail("\(error) for \(label)") }
        }
      }
      status(
        "Verified size \(size), depth \(depth), fused \(fused) | \(passes) passes | \(packets) frames"
      )
    }
  }
}
status("Passed \(configurations) configurations, \(passes) verified replays, \(packets) frames")
