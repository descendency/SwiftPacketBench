import Foundation
import SwiftFlowCore
import SwiftPacketCore

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

struct Failure: Error, CustomStringConvertible {
  let description: String
  init(_ reason: String) { description = reason }
}

struct Manifest: Decodable {
  struct Expected: Decodable {
    let client, server, transport, service: String
    let clientPort, serverPort: UInt16
    let clientBytes, serverBytes, clientPackets, serverPackets: Int
    let firstMicrosecond, lastMicrosecond: UInt64
    let transactions: Int?
    let closeMicrosecond: UInt64?
    struct Tail: Decodable {
      let fromServer: Bool
      let frameBytes: Int  // Zero when the capture ends at the second FIN.
    }
    let tcpTail: Tail?
  }
  let schemaVersion: Int
  let captureSHA256: String
  let flows: [Expected]
}

struct Key: Hashable {
  let proto: String
  let client, server: FlowEndpoint
}

final class Collector: @unchecked Sendable {
  private let lock = NSLock()
  private var flows = [SwiftFlowCore.Flow]()
  private var transactions = [Key: [String: Int]]()
  func receive(_ event: FlowEvent) {
    switch event {
    case .flow(let flow): lock.withLock { flows.append(flow) }
    case .transaction(let tx, _):
      let key = Key(proto: tx.transport.name, client: tx.client, server: tx.server)
      lock.withLock {
        transactions[key, default: [:]][tx.type + "." + tx.status.rawValue, default: 0] += 1
      }
    default: break
    }
  }

  func verify(_ expected: [Key: Manifest.Expected]) throws -> [String: Int] {
    var remaining = expected
    for flow in flows {
      let key = Key(proto: flow.transport.name, client: flow.originator, server: flow.responder)
      guard let row = remaining.removeValue(forKey: key) else {
        throw Failure("Unexpected or duplicate flow \(key)")
      }
      // FlowTable emits on the second FIN. The trailing ACK is counted only by the capture.
      let tcp = row.transport == "tcp"
      // Original generator manifests always have one bare client ACK.
      let trailingBytes = row.tcpTail?.frameBytes ?? (tcp ? (row.client.contains(":") ? 74 : 54) : 0)
      let serverTail = row.tcpTail?.fromServer ?? false
      let clientBytes = serverTail ? 0 : trailingBytes
      let serverBytes = serverTail ? trailingBytes : 0
      let end = flow.start.timeIntervalSince1970 * 1e6 + flow.duration * 1e6
      let expectedEnd = tcp ? row.closeMicrosecond : row.lastMicrosecond
      guard flow.originatorPackets + (clientBytes > 0 ? 1 : 0) == row.clientPackets,
        flow.responderPackets + (serverBytes > 0 ? 1 : 0) == row.serverPackets,
        flow.originatorIPBytes + clientBytes == row.clientBytes,
        flow.responderIPBytes + serverBytes == row.serverBytes,
        abs(flow.start.timeIntervalSince1970 * 1e6 - Double(row.firstMicrosecond)) < 1,
        expectedEnd.map({ abs(end - Double($0)) < 1 }) ?? (end <= Double(row.lastMicrosecond) + 1),
        flow.state == (row.serverPackets > 0 ? .finished : .attempted)
      else { throw Failure("Flow mismatch \(key) expected \(row), observed \(flow)") }
      let analyzer: String?
      switch row.service {
      case "http", "dns", "redis": analyzer = row.service
      case "https12", "https13", "tls": analyzer = "tls"
      case "ssh", "sshSession": analyzer = "ssh"
      default: analyzer = nil
      }
      if let analyzer {
        guard transactions[key] == [analyzer + ".ok": row.transactions ?? 1] else {
          throw Failure(
            "Transaction mismatch for \(row.service) \(key) got \(transactions[key] ?? [:])")
        }
      } else if transactions[key] != nil {
        throw Failure("Unexpected transaction for \(row.service) \(key)")
      }
    }
    guard transactions.keys.allSatisfy({ expected[$0] != nil }) else {
      throw Failure("Transaction without a matching flow")
    }
    guard remaining.isEmpty else { throw Failure("Missing \(remaining.count) flows") }
    var totals = [String: Int]()
    for counts in transactions.values {
      for (name, n) in counts { totals[name, default: 0] += n }
    }
    return totals
  }
}

struct Report: Encodable {
  struct Series: Encodable {
    let workers: Int
    let nanoseconds: [UInt64]
    let medianNanoseconds: Double
    let packetsPerSecond: Double
  }
  let swiftFlowVersion, captureSHA256: String
  let build: String
  let flows, packets: Int
  let transactions: [String: Int]
  let series: [Series]
}

func run(_ args: [String]) async throws -> Report {
  guard (2...4).contains(args.count),
    let repeats = Int(args.count > 2 ? args[2] : "3"), (1...1000).contains(repeats)
  else { throw Failure("Usage: flow-replay input.pcap truth.json [repeats] [0,4]") }
  let workers = try (args.count == 4 ? args[3] : "0,4").split(
    separator: ",", omittingEmptySubsequences: false
  ).map {
    guard let n = Int($0), (0...64).contains(n) else { throw Failure("Workers must be 0...64") }
    return n
  }
  guard Set(workers).count == workers.count else { throw Failure("Duplicate worker count") }
  let bytes = try Data(contentsOf: URL(fileURLWithPath: args[0]))
  let manifest = try JSONDecoder().decode(
    Manifest.self, from: Data(contentsOf: URL(fileURLWithPath: args[1])))
  let digest = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
  guard manifest.schemaVersion == 1, manifest.captureSHA256 == digest, !manifest.flows.isEmpty
  else {
    throw Failure("Invalid enterprise manifest or capture digest mismatch")
  }
  var expected = [Key: Manifest.Expected]()
  var count = 0
  for row in manifest.flows {
    guard let client = IPAddress(row.client), let server = IPAddress(row.server),
      (1...1_000_000).contains(row.clientPackets), (0...1_000_000).contains(row.serverPackets)
    else {
      throw Failure("Invalid flow expectation")
    }
    if let tail = row.tcpTail {
      let minimum = row.client.contains(":") ? 74 : 54
      guard row.transport == "tcp", let close = row.closeMicrosecond,
        row.firstMicrosecond <= close,
        close <= row.lastMicrosecond,
        tail.frameBytes == 0 ? close == row.lastMicrosecond : (minimum...65535).contains(tail.frameBytes)
      else { throw Failure("Invalid TCP tail") }
    }
    let key = Key(
      proto: row.transport, client: FlowEndpoint(address: client, port: row.clientPort),
      server: FlowEndpoint(address: server, port: row.serverPort))
    guard expected.updateValue(row, forKey: key) == nil else {
      throw Failure("Duplicate expected flow")
    }
    count += row.clientPackets + row.serverPackets
  }
  var registry = AnalyzerRegistry()
  registry.register(HTTPConnectionAnalyzer.self)
  registry.register(TLSConnectionAnalyzer.self)
  registry.register(SSHConnectionAnalyzer.self)
  registry.register(RESPConnectionAnalyzer.self)
  var samples = Array(repeating: [UInt64](), count: workers.count)
  var reference: [String: Int]?
  for pass in 0...repeats {
    for j in workers.indices {
      let i = (pass + j) % workers.count
      let collector = Collector()
      var bus = FlowEventBus()
      bus.subscribe { collector.receive($0) }
      let engine = FlowEngine(analyzers: registry, configuration: .init(packetEvents: false))
      let reader = try CaptureFileReader(data: bytes)
      defer { reader.close() }
      let start = DispatchTime.now().uptimeNanoseconds
      let summary =
        workers[i] == 0
        ? try await engine.run(source: reader, bus: bus)
        : try await engine.runParallel(source: reader, bus: bus, workers: workers[i])
      let elapsed = DispatchTime.now().uptimeNanoseconds - start
      try Task.checkCancellation()
      guard summary.packets == count else { throw Failure("Packet count mismatch") }
      let totals = try collector.verify(expected)
      if let reference, reference != totals {
        throw Failure("Transaction totals changed across passes")
      }
      reference = totals
      if pass > 0 { samples[i].append(elapsed) }
    }
  }
  let series = workers.indices.map { i in
    let times = samples[i].sorted()
    let median = (Double(times[(repeats - 1) / 2]) + Double(times[repeats / 2])) / 2
    return Report.Series(
      workers: workers[i], nanoseconds: samples[i], medianNanoseconds: median,
      packetsPerSecond: Double(count) * 1e9 / max(1, median))
  }
  #if DEBUG
    let build = "debug"
  #else
    let build = "release"
  #endif
  return Report(
    swiftFlowVersion: SwiftFlowVersion.current, captureSHA256: digest, build: build,
    flows: expected.count,
    packets: count, transactions: reference ?? [:], series: series)
}

do {
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
  print(
    String(
      decoding: try encoder.encode(await run(Array(CommandLine.arguments.dropFirst()))),
      as: UTF8.self))
} catch {
  FileHandle.standardError.write(Data("Flow replay failed: \(error)\n".utf8))
  exit(1)
}
