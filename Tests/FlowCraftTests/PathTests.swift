import Foundation
import PacketCraft
import Testing

@testable import FlowCraft

private typealias Fault = NetworkPath.Fault

/// Runs one connection over a path, and returns its packets with the expected record.
private func run(
  up: Int = 100, down: Int = 30_000, ending: Conversation.Ending = .closed, seed: UInt64 = 1,
  roundTrip: UInt64 = 20_000, _ change: (inout NetworkPath) -> Void
) throws -> (steps: [PacketStep], flow: ExpectedFlow) {
  var path = NetworkPath(name: "test")
  change(&path)
  try path.validate("test")
  var conversation = Conversation(.tcp, serverPort: 80)
  conversation.messages = [
    Message(fromServer: false, Content(fill: 1, count: up)),
    Message(fromServer: true, Content(fill: 2, count: down)),
  ]
  conversation.ending = ending
  var packets = FlowPackets(
    conversation, start: 0, roundTrip: roundTrip, segmentSize: 1460, clientSequence: 7,
    serverSequence: 9, path: path, seed: seed)
  var tally = FlowTally(
    ExpectedFlow(
      id: 0, name: "test", scripted: true, edited: false, transport: .tcp, client: "", server: "",
      clientPort: 1, serverPort: 80, firstMicrosecond: 0, lastMicrosecond: 0, ending: ending,
      transactions: [], decrypted: nil, behaviours: [], protocol: nil, keyLog: nil),
    path: PathTally(path, client: 7, server: 9))
  var steps = [PacketStep]()
  while let step = packets.next() {
    steps.append(step)
    tally.note(step, flags: step.flags, payload: step.length, frame: 0, packets: 1)
  }
  return (steps, tally.finished(packets))
}

/// Loss may delay a connection, but both sides must get every byte.
@Test func lossyConnectionsComplete() throws {
  let endings: [Conversation.Ending] = [.closed, .closedByServer, .reset, .resetByServer]
  for seed in 1...300 as ClosedRange<UInt64> {
    let result = try run(ending: endings[Int(seed % 4)], seed: seed) {
      $0.lossPercent = 15
      $0.lossRun = seed % 3 == 0 ? 2 : nil
      $0.capture = [.client, .middle, .server][Int(seed % 3)]
      $0.selectiveAcknowledgment = seed % 5 != 0
      $0.reorderPercent = 5
      $0.duplicatePercent = 2
      $0.congestion = seed % 2 == 0 ? .reno : .cubic
    }
    let path = try #require(result.flow.path)
    #expect(path.fromClient.streamBytes == 100 && path.fromServer.streamBytes == 30_000)
    #expect(path.fromClient.missingBytes == 0 && path.fromServer.missingBytes == 0)
    #expect(result.flow.ending == endings[Int(seed % 4)] && path.stoppedEarly == nil)
    #expect(result.steps.map(\.time) == result.steps.map(\.time).sorted())
  }
}

@Test func lossIsAsFrequentAsAsked() throws {
  for run in [1.0, 4.0] {
    let result = try FlowCraftTests.run(down: 40_000_000) {
      $0.lossPercent = 1
      $0.lossRun = run
      $0.capture = .server
      $0.duplicatePercent = 0
    }
    let stream = try #require(result.flow.path?.fromServer)
    let share = Double(stream.repeatedBytes) / Double(stream.streamBytes)
    #expect((0.007...0.013).contains(share), "\(share)")
  }
}

/// RFC 5681: the window doubles per round trip, and a loss halves it.
@Test func windowFollowsTheRules() throws {
  func rounds(_ change: (inout NetworkPath) -> Void) throws -> [Int] {
    let result = try run(down: 400_000, roundTrip: 100_000) {
      $0.capture = .server
      $0.receiveBuffer = 1 << 22
      $0.congestion = .reno
      change(&$0)
    }
    let data = result.steps.filter { $0.fromServer && $0.length > 0 }
    return Dictionary(grouping: data) { ($0.time - data[0].time) / 100_000 }.sorted { $0.key < $1.key }
      .map(\.value.count)
  }
  let clean = try rounds { _ in }
  #expect(Array(clean.prefix(4)) == [10, 20, 40, 80])
  // Packet 0 is the SYN-ACK and packet 1 the acknowledgment of the request.
  let lossy = try rounds { $0.faults = [Fault(.lose, from: .server, packet: 45)] }
  #expect(lossy[2] == 40)
  // The 14 segments before the loss let the window grow to 54, and half of that remains.
  #expect(lossy[4] == 27 && lossy[5...9].allSatisfy { (27...30).contains($0) }, "\(lossy)")
}

@Test func timersDouble() throws {
  let result = try run(ending: .unanswered) { _ in }
  let times = result.steps.map(\.time)
  #expect(zip(times.dropFirst(), times).map { $0 - $1 } == [1, 2, 4, 8, 16, 32].map { $0 * 1_000_000 })
  let cut = try run(ending: .closed) {
    $0.capture = .server
    $0.faults = [Fault(.cut, from: .server, packet: 5)]
  }
  #expect(cut.flow.ending == .abandoned && cut.flow.path?.stoppedEarly == true)
  let copies = cut.steps.filter { $0.fromServer && $0.seq == cut.steps.last!.seq }.map(\.time)
  let waits = zip(copies.dropFirst(), copies).map { $0 - $1 }.suffix(4)
  #expect(zip(waits.dropFirst(), waits).allSatisfy { $0 == 2 * $1 }, "\(waits)")
}

@Test func capturePlaceDecidesWhatIsSeen() throws {
  let places: [(NetworkPath.Place, repeated: Int64, late: Int)] = [(.client, 0, 1), (.server, 1460, 0)]
  for (place, repeated, late) in places {
    let path = try #require(
      try run {
        $0.capture = place
        $0.faults = [Fault(.lose, from: .server, packet: 4)]
      }.flow.path)
    #expect(path.fromServer.repeatedBytes == repeated && path.fromServer.latePackets == late)
    #expect(path.behaviours.contains("retransmit.fast"))
  }
  let missed = try #require(try run { $0.faults = [Fault(.miss, from: .server, packet: 4)] }.flow.path)
  #expect(missed.fromServer.missingBytes == 1460 && missed.behaviours == ["capture.missed"])
}

@Test func congestionFillsTheQueue() throws {
  func path(_ ecn: Bool) throws -> ExpectedPath {
    try #require(
      try run(down: 3_000_000) {
        $0.kilobitsPerSecond = 20_000
        $0.queuePackets = 40
        $0.capture = .server
        $0.ecn = ecn
      }.flow.path)
  }
  #expect(try path(false).fromServer.repeatedBytes > 0)
  let marked = try path(true)
  #expect(marked.behaviours.contains("ecn.echo") && marked.behaviours.contains("ecn.reduced"))
}

@Test func pathsRejectMistakes() {
  let changes: [(inout NetworkPath) -> Void] = [
    { $0.lossPercent = 51 }, { $0.lossPercent = .nan }, { $0.lossRun = 0.5 }, { $0.queuePackets = 3 },
    { $0.segmentSize = 40 }, { $0.receiveBuffer = 100 }, { $0.kilobitsPerSecond = 1 },
    { $0.faults = [Fault(.lose, from: .client, packet: -1)] },
    { $0.faults = [Fault(.delay, from: .client, packet: 1)] },
    { $0.faults = [Fault(.mark, from: .client, packet: 1)] },
  ]
  for change in changes {
    #expect(throws: FlowError.self) { try run(change) }
  }
}
