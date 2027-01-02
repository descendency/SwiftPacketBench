import FlowCraft
import Foundation
import SwiftFlowCore
import SwiftPacketCore

struct ExportReport: Encodable {
  let workers, records, lost, unread, missed: Int
  var counters: Int?
}

/// Compares the flow records that SwiftFlow reads from NetFlow or IPFIX messages with the truth of the exporter.
func checkExports(_ capture: URL, truth: URL, settings: ExportSettings, workers: [Int]) async throws -> [ExportReport] {
  final class Results: @unchecked Sendable {
    var flows = [ExportedFlow]()
    var weirds = [String: Int]()
  }
  let decoder = JSONDecoder()
  if settings.format == .sflow { return try await checkSamples(capture, truth: truth, settings: settings, workers: workers) }
  let expected = try Data(contentsOf: truth).split(separator: 10).map {
    try decoder.decode(ExportedRecord.self, from: Data($0))
  }
  let readable = expected.filter { $0.lost != true && $0.unread != true }
  let engine = FlowEngine(
    analyzers: AnalyzerRegistry(), configuration: .init(packetEvents: false, weirdDetection: true))
  var reports = [ExportReport]()
  func compare(_ count: Int, _ flows: [ExportedFlow], _ weirds: [String: Int]) throws {
    var weirds = weirds
    // One exporter keeps its records in order.
    for (number, (want, got)) in zip(readable, flows).enumerated() {
      if let reason = difference(want, got, settings) {
        throw Failure("Record \(number) with \(count) workers: \(reason)\nexpected \(want)\ngot \(got)")
      }
    }
    guard readable.count == flows.count else {
      throw Failure("\(readable.count) records expected, \(flows.count) read with \(count) workers")
    }
    let lost = expected.filter { $0.lost == true }.count
    let unread = expected.filter { $0.unread == true }.count
    let missed = weirds.removeValue(forKey: Weird.Name.flowExportGap) ?? 0
    let unknown = weirds.removeValue(forKey: Weird.Name.flowExportWithoutTemplate) ?? 0
    guard weirds.isEmpty else { throw Failure("Unexpected: \(weirds)") }
    // A gap at the very end leaves no trace.
    guard (missed == 0 || lost > 0 || settings.lossPercent ?? 0 > 0) && (unread > 0) == (unknown > 0),
      missed > 0 || lost < 10
    else { throw Failure("\(lost) records lost and \(unread) without template, but \(missed) gaps and \(unknown) sets") }
    reports.append(ExportReport(workers: count, records: readable.count, lost: lost, unread: unread, missed: missed))
  }
  for count in workers {
    let results = Results()
    var bus = FlowEventBus()
    bus.subscribe {
      switch $0 {
      case .exportedFlow(let flow, _): results.flows.append(flow)
      case .weird(let weird): results.weirds[weird.name, default: 0] += 1
      case .flow(let flow) where flow.service != (settings.format == .ipfix ? "ipfix" : "netflow"):
        results.weirds["service \(flow.service ?? "-")", default: 0] += 1
      default: break
      }
    }
    if settings.container == .messages {
      let end = FlowEndpoint(address: IPAddress("0.0.0.0")!)
      var reader = FlowExportReader()
      let messages = try reader.read(file: Data(contentsOf: capture), from: end, to: end)
      results.flows = messages.flatMap(\.flows)
      if messages.contains(where: { $0.isMalformed || $0.missed > 0 }) { results.weirds["damaged file"] = 1 }
      if messages.contains(where: { $0.unreadSets > 0 }) { results.weirds[Weird.Name.flowExportWithoutTemplate] = 1 }
      try compare(count, results.flows, results.weirds)
      continue
    }
    let reader = try CaptureFileReader(data: Data(contentsOf: capture))
    defer { reader.close() }
    if count == 0 {
      _ = try await engine.run(reader.packets(), bus: bus)
    } else {
      _ = try await engine.runParallel(reader.packets(), bus: bus, workers: count)
    }
    try compare(count, results.flows, results.weirds)
  }
  return reports
}

private func difference(_ want: ExportedRecord, _ got: ExportedFlow, _ settings: ExportSettings) -> String? {
  func name(_ number: UInt16) -> String? {
    settings.optionRecords == true ? [1: "eth0", 2: "eth1"][number] : nil
  }
  let isTCP = want.protocol == 6
  let reasons = ["", "idle", "active", "end", "forced", "resources"]
  let limit: UInt64 = settings.shortCounters == true || settings.format == .netflow5 ? 1 << 32 : .max
  let sampling = settings.sampling.flatMap { $0 > 1 ? UInt32($0) : nil }
  var checks: [(String, Bool)] = [
    ("format", got.format == (settings.format == .ipfix ? "ipfix" : "netflow")),
    ("domain", got.domain == settings.domain ?? 1),
    ("source", got.source.address.description == want.source && got.source.port == want.sourcePort),
    ("destination", got.destination.address.description == want.destination && got.destination.port == want.destinationPort),
    ("protocol", got.transport.rawValue == want.protocol), ("tos", got.typeOfService == want.tos),
    ("flags", got.tcpFlags?.rawValue == (isTCP ? UInt16(want.tcpFlags) : nil)),
    ("packets", got.packets == want.packets % limit), ("octets", got.bytes == want.octets % limit),
    ("interfaces", got.input == UInt32(want.input) && got.output == UInt32(want.output)),
    ("application", got.application == want.application),
    ("end reason", got.endReason == (want.endReason == 0 ? nil : reasons[Int(want.endReason)])),
  ]
  checks += [
    ("reverse packets", got.reversePackets == want.reverse.map { $0.packets % limit }),
    ("reverse octets", got.reverseBytes == want.reverse.map { $0.octets % limit }),
    ("reverse flags", got.reverseTCPFlags?.rawValue == (isTCP ? want.reverse.map { UInt16($0.tcpFlags) } : nil)),
  ]
  if settings.container != .messages {
    checks.append(("exporter", got.exporter.address.description == settings.exporter ?? "10.3.0.1" && got.uid != nil))
  }
  // The options may come after the first records.
  if settings.format != .netflow5, settings.optionRecords == true {
    checks.append(("interface names", got.inputName == name(want.input) && got.outputName == name(want.output)))
    checks.append(("sampling", got.samplingInterval == sampling ?? 1))
  } else if settings.format == .netflow5 {
    checks.append(("sampling", got.samplingInterval == sampling))
  }
  // NetFlow 9 gives the time of its clock in whole seconds.
  let tolerance = settings.format == .netflow9 ? 1.0 : 0.0015
  func isNear(_ date: Date?, _ milliseconds: UInt64) -> Bool {
    guard let date else { return false }
    return abs(date.timeIntervalSince1970 - Double(milliseconds) / 1000) <= tolerance
  }
  checks += [("start", isNear(got.start, want.firstMillisecond)), ("end", isNear(got.end, want.lastMillisecond))]
  return checks.first { !$0.1 }?.0
}

// MARK: - sFlow

/// Compares the packets and counters that SwiftFlow reads from sFlow datagrams with those that the agent sent.
private func checkSamples(
  _ capture: URL, truth: URL, settings: ExportSettings, workers: [Int]
) async throws -> [ExportReport] {
  final class Results: @unchecked Sendable {
    var packets = [[String: String]]()
    var counters = [[String: String]]()
    var problems = [String: Int]()
    var missed = 0
  }
  let decoder = JSONDecoder()
  let expected = try Data(contentsOf: truth).split(separator: 10).map {
    try decoder.decode(SampledRecord.self, from: Data($0))
  }
  let arrived = expected.filter { $0.lost != true }
  let engine = FlowEngine(
    analyzers: AnalyzerRegistry(), configuration: .init(packetEvents: false, weirdDetection: true))
  let agent = settings.exporter ?? "10.3.0.1"
  var reports = [ExportReport]()
  for count in workers {
    let results = Results()
    var bus = FlowEventBus()
    bus.subscribe {
      switch $0 {
      case .exportedFlow(let flow, _):
        results.packets.append(fields(flow))
        if flow.details?["agent"] != [agent] || flow.exporter.address.description != agent || flow.uid == nil
          || flow.domain != settings.domain ?? 1 || flow.packets != 1 || flow.format != "sflow"
        {
          results.problems["agent of a packet", default: 0] += 1
        }
      case .exportedCounters(let counters, _):
        results.counters.append(fields(counters))
        if counters.agent != agent || counters.uid == nil || counters.subAgent != settings.domain ?? 1 {
          results.problems["agent of counters", default: 0] += 1
        }
      case .weird(let weird) where weird.name == Weird.Name.flowExportGap: results.missed += 1
      case .weird(let weird): results.problems[weird.name, default: 0] += 1
      case .flow(let flow) where flow.service != "sflow":
        results.problems["service \(flow.service ?? "-")", default: 0] += 1
      default: break
      }
    }
    let reader = try CaptureFileReader(data: Data(contentsOf: capture))
    defer { reader.close() }
    if count == 0 {
      _ = try await engine.run(reader.packets(), bus: bus)
    } else {
      _ = try await engine.runParallel(reader.packets(), bus: bus, workers: count)
    }
    for (kind, found) in [(SampledRecord.Kind.packet, results.packets), (.counters, results.counters)] {
      let wanted = arrived.filter { $0.kind == kind }.map(\.fields)
      for (number, (want, got)) in zip(wanted, found).enumerated() where want != got {
        let names = Set(want.keys).union(got.keys).filter { want[$0] != got[$0] }.sorted()
        let text = names.map { "\($0) is \(got[$0] ?? "-"), expected \(want[$0] ?? "-")" }.joined(separator: ", ")
        throw Failure("\(kind.rawValue) \(number) with \(count) workers: \(text)")
      }
      guard wanted.count == found.count else {
        throw Failure("\(wanted.count) \(kind.rawValue) expected, \(found.count) read with \(count) workers")
      }
    }
    let lost = expected.count - arrived.count
    guard results.problems.isEmpty else { throw Failure("Unexpected: \(results.problems)") }
    guard results.missed == 0 || lost > 0, results.missed > 0 || lost < 10 else {
      throw Failure("\(lost) samples lost, but \(results.missed) gaps")
    }
    reports.append(
      ExportReport(
        workers: count, records: results.packets.count, lost: lost, unread: 0, missed: results.missed,
        counters: results.counters.count))
  }
  return reports
}

/// The details of a record with one value each, without the agent.
private func plain(_ details: ProtocolDetails?) -> [String: String] {
  var result = [String: String]()
  for (name, values) in details?.values ?? [:] where name != "agent" { result[name] = values.joined(separator: ",") }
  return result
}

/// A sampled packet by the names of the truth file.
private func fields(_ flow: ExportedFlow) -> [String: String] {
  var result = plain(flow.details)
  result["source"] = flow.source.address.description
  result["destination"] = flow.destination.address.description
  result["sourcePort"] = String(flow.source.port)
  result["destinationPort"] = String(flow.destination.port)
  result["protocol"] = String(flow.transport.rawValue)
  result["tos"] = flow.typeOfService.map(String.init)
  result["octets"] = flow.bytes.map(String.init)
  result["tcpFlags"] = flow.tcpFlags.map { String($0.rawValue) }
  result["input"] = flow.input.map(String.init)
  result["output"] = flow.output.map(String.init)
  result["sampling"] = flow.samplingInterval.map(String.init)
  // The names come with the first counters.
  for (name, number) in [(flow.inputName, flow.input), (flow.outputName, flow.output)] {
    if let name, name != "eth\(Int(number ?? 0) - 1)" { result["wrong name"] = name }
  }
  return result
}

private func fields(_ counters: ExportedCounters) -> [String: String] {
  var result = plain(counters.details)
  let types = ["interface": "0", "vlan": "1", "entity": "2"]
  result["sourceType"] = types[counters.sourceType] ?? counters.sourceType
  result["sourceIndex"] = String(counters.sourceIndex)
  // The truth names only counters that differ from a fixed value.
  if counters.sourceType == "vlan", result["discards"] == "0" { result["discards"] = nil }
  for (number, name) in SFlowCounterRecord.ethernetNames.enumerated() where number != 1 && number != 12 {
    if result[name] == String(number + 1) { result[name] = nil }
  }
  guard let interface = counters.interface else { return result }
  result["interface"] = String(interface.index)
  result["name"] = interface.name
  result["speed"] = String(interface.speed)
  result["inOctets"] = String(interface.inBytes)
  result["outOctets"] = String(interface.outBytes)
  result["inUnicast"] = String(interface.inUnicast)
  result["inMulticast"] = String(interface.inMulticast)
  result["inBroadcast"] = String(interface.inBroadcast)
  result["outUnicast"] = String(interface.outUnicast)
  let rest = [
    interface.inDiscards, interface.inErrors, interface.inUnknownProtocols, interface.outMulticast,
    interface.outBroadcast, interface.outDiscards, interface.outErrors,
  ]
  let isPlain = interface.type == 6 && interface.duplex == "full" && interface.isEnabled && interface.isUp
  if !isPlain || interface.isPromiscuous || rest.contains(where: { $0 != 0 }) { result["wrong interface"] = "yes" }
  return result
}
