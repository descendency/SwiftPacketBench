import Foundation
import Testing

@testable import FlowCraft

/// Two connections with a long pause, so that every timeout applies.
private func packets() throws -> [GeneratedPacket] {
  func connection(_ port: UInt16, pause: UInt64, ending: Conversation.Ending) -> FlowScript.Connection {
    var item = FlowScript.Connection(
      "c\(port)", start: UInt64(port), client: "10.0.0.1", clientPort: port, server: "10.0.0.2", serverPort: 80)
    item.messages = [
      .init(.client, text: "ask"), .init(.server, fill: 5000), .init(.client, text: "more", pauseMicroseconds: pause),
    ]
    item.ending = ending
    return item
  }
  var stream = try FlowStream(
    script: FlowScript([
      connection(1000, pause: 4_000_000, ending: .closed), connection(2000, pause: 20_000_000, ending: .abandoned),
    ]))
  var result = [GeneratedPacket]()
  while let packet = try stream.next() { result.append(packet) }
  return result
}

private func export(
  _ format: ExportSettings.Format, _ change: (inout ExportSettings) -> Void = { _ in }
) throws -> FlowExporter {
  var settings = ExportSettings(format: format)
  change(&settings)
  var exporter = try FlowExporter(settings)
  for packet in try packets() { exporter.observe(packet) }
  try exporter.finish()
  return exporter
}

/// However the exporter splits flows, the counters must add up to the packets on the wire.
@Test func exportedCountersAddUp() throws {
  let all = try packets()
  let octets = all.reduce(0) { $0 + $1.originalLength - 14 }
  for format in [ExportSettings.Format.netflow5, .netflow9, .ipfix] {
    for both in format == .ipfix ? [false, true] : [false] {
      for small in [false, true] {
        let records = try export(format) {
          $0.bidirectional = both ? true : nil
          $0.activeSeconds = 3
          if small { $0.cacheFlows = 1 }
        }.exported
        #expect(records.reduce(0) { $0 + $1.packets + ($1.reverse?.packets ?? 0) } == UInt64(all.count))
        #expect(records.reduce(0) { $0 + $1.octets + ($1.reverse?.octets ?? 0) } == UInt64(octets))
      }
    }
  }
}

@Test func timeoutsDecideTheEndReason() throws {
  func reasons(_ change: (inout ExportSettings) -> Void) throws -> [UInt8] {
    try export(.ipfix) {
      $0.bidirectional = true
      change(&$0)
    }.exported.map(\.endReason)
  }
  // The first connection closes. The second goes quiet, continues, and is open at the end.
  #expect(try reasons { _ in } == [3, 1, 4])
  #expect(try reasons { $0.idleSeconds = 60 } == [3, 4])
  #expect(try reasons { $0.idleSeconds = 60; $0.activeSeconds = 10 } == [3, 2, 4])
  #expect(try reasons { $0.cacheFlows = 1 }.contains(5))
}

@Test func messagesHaveTheirFormat() throws {
  func messages(_ exporter: FlowExporter) -> [[UInt8]] { exporter.output.map { Array($0.bytes.dropFirst(42)) } }
  let old = try messages(export(.netflow5))
  #expect(old.allSatisfy { $0[1] == 5 && $0.count == 24 + 48 * Int($0[3]) })
  let new = try messages(export(.ipfix))
  #expect(new.allSatisfy { $0[1] == 10 && $0.count == Int($0[2]) << 8 | Int($0[3]) })
  // RFC 7011: the sequence number counts the records before the message, and templates are none.
  let sequence = new.map { $0[8..<12].reduce(0) { $0 << 8 | Int($1) } }
  #expect(sequence.first == 0 && sequence == sequence.sorted())
  // Template 256 comes first.
  #expect(Array(new[0][16..<18]) == [0, 2] && Array(new[0][20..<22]) == [1, 0])
  let lost = try export(.ipfix) { $0.lossPercent = 50; $0.idleSeconds = 1 }
  #expect(lost.summary.lostMessages > 0)
  #expect(lost.output.count == lost.summary.messages - lost.summary.lostMessages)
  #expect(lost.exported.contains { $0.lost == true })
}

@Test func samplingCountsEveryNthPacket() throws {
  let all = try packets()
  let sampled = try export(.netflow9) { $0.sampling = 4 }
  #expect(sampled.exported.reduce(0) { $0 + $1.packets } == UInt64(all.count / 4))
}

@Test func exportersRejectMistakes() {
  let changes: [(inout ExportSettings) -> Void] = [
    { $0.transport = .tcp }, { $0.container = .messages }, { $0.bidirectional = true },
    { $0.applicationNames = true }, { $0.templateSeconds = 5 }, { $0.optionRecords = true },
    { $0.shortCounters = false }, { $0.domain = 256 }, { $0.sampling = 0 }, { $0.lossPercent = 51 },
    { $0.cacheFlows = 0 }, { $0.exporter = "2001:db8::1" }, { $0.exporter = "nowhere" },
  ]
  for change in changes {
    var settings = ExportSettings(format: .netflow5)
    change(&settings)
    #expect(throws: (any Error).self) { try FlowExporter(settings) }
  }
}

// MARK: - sFlow

@Test func samplesComeFromRandomPackets() throws {
  let all = try packets()
  let whole = try export(.sflow) { $0.counterSeconds = 2 }
  let samples = whole.sampled.filter { $0.kind == .packet }
  #expect(samples.count == all.count && whole.exported.isEmpty)
  #expect(samples.allSatisfy { $0.fields["frameLength"].flatMap(Int.init)! >= 58 })
  // The last report has everything that both interfaces received before it.
  let last = whole.sampled.last { $0.kind == .counters }!
  let before = all.filter { $0.microsecond < last.exportMicrosecond }
  let reports = whole.sampled.filter { $0.kind == .counters && $0.exportMicrosecond == last.exportMicrosecond }
  let octets = reports.reduce(0) { $0 + Int($1.fields["inOctets"]!)! }
  #expect(octets == before.reduce(0) { $0 + $1.originalLength + 4 })

  // Every fourth packet on average, but not in a fixed rhythm.
  let some = try export(.sflow) { $0.sampling = 4 }.sampled.filter { $0.kind == .packet }
  let pools = some.filter { $0.fields["input"] == "1" }.map { Int($0.fields["samplePool"]!)! }
  #expect(pools == pools.sorted() && !some.isEmpty && some.count < all.count)
  #expect(try export(.sflow) { $0.sampling = 4 }.sampled == export(.sflow) { $0.sampling = 4 }.sampled)
}

@Test func samplesFillDatagrams() throws {
  let exporter = try export(.sflow) { $0.extendedRecords = true; $0.packetFields = true; $0.expandedSamples = true }
  let datagrams = exporter.output.map { Array($0.bytes.dropFirst(42)) }
  #expect(datagrams.count == exporter.summary.messages && datagrams.count > 1)
  for (number, datagram) in datagrams.enumerated() {
    #expect(datagram.count % 4 == 0 && datagram.count <= 1428)
    #expect(Array(datagram[0..<8]) == [0, 0, 0, 5, 0, 0, 0, 1])
    #expect(datagram[16..<20].reduce(0) { $0 << 8 | Int($1) } == number + 1)
  }
}

@Test func agentsRejectMistakes() {
  let changes: [(ExportSettings.Format, (inout ExportSettings) -> Void)] = [
    (.sflow, { $0.activeSeconds = 5 }), (.sflow, { $0.transport = .tcp }), (.sflow, { $0.container = .messages }),
    (.sflow, { $0.optionRecords = true }), (.sflow, { $0.headerBytes = 20 }), (.sflow, { $0.headerBytes = 300 }),
    (.sflow, { $0.counterSeconds = 0 }), (.ipfix, { $0.headerBytes = 128 }), (.netflow9, { $0.packetFields = true }),
  ]
  for (format, change) in changes {
    var settings = ExportSettings(format: format)
    change(&settings)
    #expect(throws: (any Error).self) { try FlowExporter(settings) }
  }
}
