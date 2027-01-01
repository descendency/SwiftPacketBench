import Foundation

struct CompareArguments {
  let before: URL
  let after: URL
  var limit: Double?
  var json = false

  init(_ values: [String]) throws {
    guard values.count >= 2 else { throw UsageError("Supply two benchmark reports") }
    before = URL(fileURLWithPath: values[0])
    after = URL(fileURLWithPath: values[1])
    var remaining = values.dropFirst(2).makeIterator()
    while let option = remaining.next() {
      switch option {
      case "--max-slowdown" where limit == nil:
        guard let argument = remaining.next(), let percent = Double(argument),
          percent.isFinite, percent >= 0
        else {
          throw UsageError("Supply a finite, nonnegative slowdown percentage")
        }
        limit = percent
      case "--json" where !json: json = true
      default: throw UsageError("Unknown or duplicate comparison option \(option)")
      }
    }
  }
}

struct ReportError: Error, CustomStringConvertible {
  let description: String
  init(_ description: String) { self.description = description }
}

extension Results {
  static func read(_ file: URL) throws -> Self {
    do {
      return try JSONDecoder().decode(Self.self, from: Data(contentsOf: file))
    } catch {
      throw ReportError("Cannot read benchmark report \(file.path): \(error)")
    }
  }

  /// Recompute summaries from the samples. Never trust saved throughput values.
  func checkedMedians() throws -> [Double] {
    guard schemaVersion == 1, (1...16000).contains(sessions), packets > 0,
      (1...65536).contains(batchSize), (1...64).contains(inFlight),
      (0...100).contains(warmups), (1...64).contains(series.count),
      Set(series.map(\.workers)).count == series.count,
      captureSHA256.utf8.count == 64, captureSHA256.allSatisfy(\.isHexDigit),
      let count = series.first?.samples.count, (1...1000).contains(count)
    else { throw ReportError("Invalid or unsupported benchmark report") }
    let batches = (packets - 1) / batchSize + 1
    return try series.map { run in
      let depth = run.inFlight ?? inFlight
      guard (1...64).contains(run.workers), (1...64).contains(depth), run.samples.count == count else {
        throw ReportError("Invalid worker or sample count")
      }
      for sample in run.samples {
        guard sample.nanoseconds > 0, sample.batches == batches,
          (1...min(depth, batches)).contains(sample.peakInFlight),
          sample.packetsByWorker.count == run.workers
        else {
          throw ReportError("Inconsistent benchmark sample")
        }
        var remaining = packets
        for value in sample.packetsByWorker {
          guard (0...remaining).contains(value) else { throw ReportError("Invalid worker total") }
          remaining -= value
        }
        guard remaining == 0 else { throw ReportError("Missing packets in worker totals") }
      }
      return Distribution(times: run.samples.map(\.nanoseconds), packets: packets).medianNanoseconds
    }
  }
}

struct Comparison: Encodable {
  struct Change: Encodable {
    let workers: Int
    let beforeNanoseconds: Double
    let afterNanoseconds: Double
    let slowdownPercent: Double
    let exceedsLimit: Bool
  }

  let preset: String
  let captureSHA256: String
  let beforeVersion: String
  let afterVersion: String
  let maxSlowdownPercent: Double?
  let changes: [Change]
  var failed: Bool { changes.contains(where: \.exceedsLimit) }

  init(_ before: Results, _ after: Results, limit: Double? = nil) throws {
    let previous = try before.checkedMedians()
    let current = try after.checkedMedians()
    guard before.preset == after.preset, before.sessions == after.sessions,
      before.captureSHA256 == after.captureSHA256
    else {
      throw ReportError("Cannot compare different captures or presets")
    }
    guard before.build == after.build, before.reader == after.reader,
      before.archive == after.archive,
      before.warmups == after.warmups,
      before.batchSize == after.batchSize, before.inFlight == after.inFlight,
      before.series.map({ $0.inFlight ?? before.inFlight }) == after.series.map({ $0.inFlight ?? after.inFlight }),
      before.fused == after.fused, before.series.map(\.workers) == after.series.map(\.workers),
      before.series.first?.samples.count == after.series.first?.samples.count
    else {
      throw ReportError(
        """
        Build mode, reader, archive, pipeline settings, worker order and pass counts must match. \
        The default of --in-flight depends on the SwiftPacket version, so set it for a comparison.
        """)
    }
    guard before.packets == after.packets, before.frameBytes == after.frameBytes,
      before.flows == after.flows, before.datagrams == after.datagrams,
      before.httpMessages == after.httpMessages, before.tlsEvents == after.tlsEvents,
      before.sshEvents == after.sshEvents, before.certificateEvents == after.certificateEvents
    else {
      throw ReportError("Verification totals differ")
    }
    preset = before.preset
    captureSHA256 = before.captureSHA256
    beforeVersion = before.swiftPacketVersion
    afterVersion = after.swiftPacketVersion
    maxSlowdownPercent = limit
    changes = before.series.indices.map { i in
      let delta = 100 * (current[i] - previous[i]) / previous[i]
      return Change(
        workers: before.series[i].workers, beforeNanoseconds: previous[i],
        afterNanoseconds: current[i], slowdownPercent: delta,
        exceedsLimit: limit.map { delta > $0 } ?? false)
    }
  }

  func render(json: Bool) throws -> String {
    if json { return try jsonString(self) }
    var lines = ["\(preset) | SwiftPacket \(beforeVersion) → \(afterVersion) | median elapsed time"]
    for change in changes {
      let old = String(format: "%.3f", change.beforeNanoseconds / 1e6)
      let new = String(format: "%.3f", change.afterNanoseconds / 1e6)
      let delta = String(format: "%+.2f", change.slowdownPercent)
      let verdict = change.exceedsLimit ? " | exceeds limit" : ""
      lines.append("Workers \(change.workers) | \(old) → \(new) ms | \(delta)%\(verdict)")
    }
    return lines.joined(separator: "\n")
  }
}
