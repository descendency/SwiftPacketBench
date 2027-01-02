import FlowCraft
import Foundation
import SwiftFlowCore
import SwiftPacketCore

let usage = """
  Usage: flow-check [--profile FILE --count N] [--script FILE] [--incidents FILE] [--seed N]
                    [--workers LIST] [--secrets] [--coverage]
         flow-check flows.pcap flows.jsonl [--workers LIST] [--secrets] [--coverage]
         flow-check --live SEND,RECEIVE [--speed N] [--capture pcap|afpacket] [--profile FILE ...]
         flow-check --exporter FILE export.pcap export.jsonl

  Runs generated flows through SwiftFlow and compares every flow and transaction record.
  The first form needs no capture file. --workers defaults to 0,4 where 0 is the serial engine.
  With --secrets, SwiftFlow gets the key log and must report what is inside encrypted connections.
  With --exporter, it reads the NetFlow, IPFIX or sFlow messages of that exporter and compares every record.
  With --live, it sends the packets on one network interface and captures them on another that is connected to it.
  At speed 1 it compares every record. At any other speed, or 0 for the highest, it measures what gets lost.
  With --coverage, the report shows which of the generated behaviours the records tell.
  """

/// The generator as a SwiftPacket packet sequence.
struct GeneratedPackets: AsyncSequence, AsyncIteratorProtocol, Sendable {
  typealias Element = CapturedPacket
  var stream: FlowStream
  let verifier: Verifier

  func makeAsyncIterator() -> Self { self }

  mutating func next() async throws -> CapturedPacket? {
    let packet = try stream.next()
    for flow in stream.finished { verifier.expect(flow) }
    stream.finished.removeAll(keepingCapacity: true)
    guard let packet else { return nil }
    return CapturedPacket(
      data: Data(packet.bytes),
      info: CaptureInfo(
        timestampNanoseconds:
          Int64(FlowCapture.epochSeconds) * 1_000_000_000 + Int64(packet.microsecond) * 1000,
        captureLength: packet.bytes.count, originalLength: packet.originalLength),
      linkType: .ethernet)
  }
}

struct Report: Encodable {
  let workers: Int
  let flows, movedFlows, editedFlows, partialFlows, packets: Int
  let states, transactions: [String: Int]
  let edited: [String: String]
  let seconds: Double
  let peakMemoryMiB: Int
  /// With `--coverage`, the share of the behaviours that the records show.
  let coverage: [String: RecordCoverage.Row]?
}

private func check(_ verifier: Verifier, workers: Int) throws {
  guard verifier.problemCount == 0 else {
    throw Failure(
      "\(verifier.problemCount) differences with \(workers) workers, "
        + "\(verifier.matched) flows match\n" + verifier.problems.joined(separator: "\n"))
  }
}

func run(_ arguments: [String]) async throws -> any Encodable {
  var values = arguments.makeIterator()
  var options = [String: String]()
  var paths = [String]()
  var measuresCoverage = false
  var hasSecrets = false
  while let value = values.next() {
    if value == "--coverage" {
      measuresCoverage = true
      continue
    }
    if value == "--secrets" {
      hasSecrets = true
      continue
    }
    guard value.hasPrefix("--") else {
      paths.append(value)
      continue
    }
    guard
      ["--profile", "--count", "--script", "--incidents", "--seed", "--workers", "--live", "--speed", "--capture"]
        .contains(value),
      options[value] == nil, let text = values.next()
    else { throw Failure(usage) }
    options[value] = text
  }
  func file(_ path: String) throws -> Data { try Data(contentsOf: URL(fileURLWithPath: path)) }
  let decoder = JSONDecoder()
  let workers = try (options["--workers"] ?? "0,4").split(separator: ",").map {
    guard let count = Int($0), (0...64).contains(count) else { throw Failure("Workers must be 0 to 64") }
    return count
  }
  let capture = paths.count == 2 ? try file(paths[0]) : nil
  let truth =
    try paths.count == 2
    ? file(paths[1]).split(separator: 10).map { try decoder.decode(ExpectedFlow.self, from: Data($0)) }
    : []
  guard paths.isEmpty != (capture != nil), !workers.isEmpty else { throw Failure(usage) }
  guard paths.isEmpty || Set(options.keys).isSubset(of: ["--workers"]) else { throw Failure(usage) }
  let profile = try options["--profile"].map { try decoder.decode(FlowProfile.self, from: file($0)) }
  let script = try options["--script"].map { try decoder.decode(FlowScript.self, from: file($0)) }
  let incidents = try options["--incidents"].map { try decoder.decode(IncidentPlan.self, from: file($0)) }
  guard let count = Int(options["--count"] ?? "0"), let seed = UInt64(options["--seed"] ?? "1")
  else { throw Failure(usage) }

  var lines = [String]()
  if hasSecrets {
    for flow in truth { lines += flow.keyLog ?? [] }
    if capture == nil {
      // The engine needs all secrets at the start, so the first pass only collects them.
      var stream = try FlowStream(profile: profile, flows: count, script: script, incidents: incidents, seed: seed)
      while try stream.next() != nil {
        for flow in stream.finished { lines += flow.keyLog ?? [] }
        stream.finished.removeAll(keepingCapacity: true)
      }
      for flow in stream.finished { lines += flow.keyLog ?? [] }
    }
  }
  var secrets = hasSecrets ? SessionSecrets.parse(lines.joined(separator: "\n")) : SessionSecrets()
  // The secret of every generated connection.
  secrets.tacacs = "bench-secret"

  var registry = AnalyzerRegistry()
  // Both match the HTTP/2 preface, so the more exact one comes first.
  registry.register(HTTP2ConnectionAnalyzer.self)
  registry.register(HTTPConnectionAnalyzer.self)
  registry.register(secrets: secrets)
  registry.register(RESPConnectionAnalyzer.self)
  registry.register(DNSTCPConnectionAnalyzer.self)
  registry.register(KerberosConnectionAnalyzer.self)
  registry.register(SIPConnectionAnalyzer.self)
  registry.register(SyslogConnectionAnalyzer.self)
  registry.register(ModbusConnectionAnalyzer.self)
  registry.register(DNP3ConnectionAnalyzer.self)
  registry.register(MQTTConnectionAnalyzer.self)
  registry.register(RFBConnectionAnalyzer.self)
  registry.register(TelnetConnectionAnalyzer.self)
  registry.register(RloginConnectionAnalyzer.self)
  registry.register(RSHConnectionAnalyzer.self)
  registry.register(RPCConnectionAnalyzer.self)
  registry.register(NetBIOSSessionAnalyzer.self)
  registry.register(IdentConnectionAnalyzer.self)
  registry.register(FingerConnectionAnalyzer.self)
  registry.register(BitTorrentConnectionAnalyzer.self)
  registry.register(GnutellaConnectionAnalyzer.self)
  registry.register(NCPConnectionAnalyzer.self)
  registry.register(BGPConnectionAnalyzer.self)
  let engine = FlowEngine(
    analyzers: registry, configuration: .init(quic: .init(keyLog: secrets.tls), packetEvents: false))
  if options["--live"] != nil {
    guard capture == nil else { throw Failure(usage) }
    let plan = try LivePlan(options)
    var live = [LiveReport]()
    for workerCount in workers {
      let verifier = Verifier(measuresCoverage: false, hasSecrets: hasSecrets, tolerance: 50_000)
      live.append(
        try await checkLive(
          plan,
          stream: try FlowStream(profile: profile, flows: count, script: script, incidents: incidents, seed: seed),
          engine: engine, workers: workerCount, verifier: verifier))
      try check(verifier, workers: workerCount)
    }
    return live
  }
  var reports = [Report]()
  for workerCount in workers {
    let verifier = Verifier(measuresCoverage: measuresCoverage, hasSecrets: hasSecrets)
    var bus = FlowEventBus()
    bus.subscribe { verifier.receive($0) }
    let start = Date()
    let packets: Int
    // Monitors that inspect content join IP fragments first, as SwiftBeat does.
    if let capture {
      for flow in truth { verifier.expect(flow) }
      let reader = try CaptureFileReader(data: capture)
      defer { reader.close() }
      packets = try await process(reader.packets().defragmented())
    } else {
      let source = GeneratedPackets(
        stream: try FlowStream(profile: profile, flows: count, script: script, incidents: incidents, seed: seed),
        verifier: verifier)
      packets = try await process(source.defragmented())
    }
    func process<Source: AsyncSequence & Sendable>(_ source: Source) async throws -> Int
    where Source.Element == CapturedPacket {
      workerCount == 0
        ? try await engine.run(source, bus: bus).packets
        : try await engine.runParallel(source, bus: bus, workers: workerCount).packets
    }
    let seconds = Date().timeIntervalSince(start)
    verifier.finish()
    try check(verifier, workers: workerCount)
    var resources = rusage()
    #if os(Linux)
      getrusage(Int32(RUSAGE_SELF.rawValue), &resources)
    #else
      getrusage(RUSAGE_SELF, &resources)
    #endif
    #if os(Linux)
      let peak = Int(resources.ru_maxrss) >> 10
    #else
      let peak = Int(resources.ru_maxrss) >> 20
    #endif
    reports.append(
      Report(
        workers: workerCount, flows: verifier.matched, movedFlows: verifier.movedFlows, editedFlows: verifier.editedFlows,
        partialFlows: verifier.partialFlows,
        packets: packets, states: verifier.states, transactions: verifier.outcomes,
        edited: verifier.edited,
        seconds: seconds, peakMemoryMiB: peak, coverage: verifier.coverage?.rows))
  }
  return reports
}

do {
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
  let arguments = Array(CommandLine.arguments.dropFirst())
  let output: Data
  if arguments.first == "--exporter" {
    guard arguments.count == 4 else { throw Failure(usage) }
    let files = arguments.dropFirst().map { URL(fileURLWithPath: $0) }
    let settings = try JSONDecoder().decode(ExportSettings.self, from: Data(contentsOf: files[0]))
    output = try encoder.encode(try await checkExports(files[1], truth: files[2], settings: settings, workers: [0, 4]))
  } else {
    output = try encoder.encode(try await run(arguments))
  }
  print(String(decoding: output, as: UTF8.self))
} catch {
  FileHandle.standardError.write(Data("Flow check failed: \(error)\n".utf8))
  exit(1)
}
