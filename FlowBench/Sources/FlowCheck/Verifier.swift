import FlowCraft
import Foundation
import SwiftFlowCore

struct Failure: Error, CustomStringConvertible {
  let description: String
  init(_ reason: String) { description = reason }
}

/// Compares SwiftFlow's records with the expected ones while both are still being produced.
/// Either side can arrive first. Matched flows are forgotten, so memory stays bounded.
final class Verifier: @unchecked Sendable {
  typealias Observed = SwiftFlowCore.Flow

  private struct Key: Hashable {
    let transport, client, server: String
  }
  private struct Match {
    let expected: ExpectedFlow
    let uid: String
  }

  private let lock = NSLock()
  private var expected = [Key: [ExpectedFlow]]()
  private var observed = [Key: [Observed]]()
  private var transactions = [String: [SwiftFlowCore.Transaction]]()
  /// Matched flows that may still receive transactions.
  private var settling = [Match]()
  private var clock: UInt64 = 0

  private(set) var matched = 0
  /// What SwiftFlow made of each connection with packet edits, by flow name.
  private(set) var edited = [String: String]()
  private(set) var editedFlows = 0
  private(set) var states = [String: Int]()
  private(set) var outcomes = [String: Int]()
  private(set) var problems = [String]()
  private(set) var problemCount = 0

  private func report(_ problem: String) {
    problemCount += 1
    if problems.count < 20 { problems.append(problem) }
  }

  func expect(_ flow: ExpectedFlow) {
    lock.withLock {
      func endpoint(_ address: String, _ port: UInt16) -> String {
        "\(FlowEndpoint(address: IPAddress(address)!, port: port))"
      }
      let key = Key(
        transport: flow.transport.rawValue, client: endpoint(flow.client, flow.clientPort),
        server: endpoint(flow.server, flow.serverPort))
      clock = max(clock, flow.lastMicrosecond)
      if let found = Self.take(key, from: &observed) {
        compare(flow, found)
      } else {
        expected[key, default: []].append(flow)
      }
      if settling.count >= 4096 { settle(final: false) }
    }
  }

  func receive(_ event: FlowEvent) {
    lock.withLock {
      switch event {
      case .flow(let flow):
        let key = Key(
          transport: flow.transport.name, client: "\(flow.originator)", server: "\(flow.responder)")
        if let wanted = Self.take(key, from: &expected) {
          compare(wanted, flow)
        } else {
          observed[key, default: []].append(flow)
        }
      case .transaction(let transaction, _):
        transactions[transaction.uid ?? "", default: []].append(transaction)
      default: break
      }
    }
  }

  private static func take<T>(_ key: Key, from table: inout [Key: [T]]) -> T? {
    guard var list = table[key] else { return nil }
    let first = list.removeFirst()
    table[key] = list.isEmpty ? nil : list
    return first
  }

  private func compare(_ expected: ExpectedFlow, _ found: Observed) {
    // SwiftFlow finishes a flow at its close. Packets after that belong to no record.
    func matches(
      _ totals: ExpectedFlow.Totals, _ late: ExpectedFlow.Totals, _ packets: Int, _ frames: Int,
      _ payload: Int
    ) -> Bool {
      totals.packets - late.packets == packets && totals.frameBytes - late.frameBytes == frames
        && totals.payloadBytes - late.payloadBytes == payload
    }
    let state: ConnState =
      switch expected.transport {
      case .udp: expected.fromServer.packets > 0 ? .finished : .attempted
      case .tcp:
        switch expected.ending {
        case .closed, .closedByServer: .finished
        case .reset: .resetByOriginator
        case .resetByServer: .resetByResponder
        case .refused: .rejected
        case .unanswered: .attempted
        case .abandoned: .established
        }
      }
    let start = found.start.timeIntervalSince1970 * 1e6 - Double(FlowCapture.epochSeconds) * 1e6
    let end = Double(expected.closeMicrosecond ?? expected.lastMicrosecond)
    let sameTotals =
      matches(
        expected.fromClient, expected.clientAfterClose, found.originatorPackets,
        found.originatorIPBytes, found.originatorBytes)
      && matches(
        expected.fromServer, expected.serverAfterClose, found.responderPackets,
        found.responderIPBytes, found.responderBytes)
    var faults = [String]()
    if !sameTotals { faults.append("totals") }
    if found.state != state { faults.append("state \(found.state.rawValue)") }
    if abs(start - Double(expected.firstMicrosecond)) >= 1.5 { faults.append("start \(start)") }
    if abs(start + found.duration * 1e6 - end) >= 1.5 { faults.append("end") }
    // Edits may change what a monitor should report. Show the result without a verdict.
    if expected.edited {
      editedFlows += 1
      if edited.count < 100 {
        edited[expected.name] =
          faults.isEmpty ? "as sent" : "differs in \(faults.joined(separator: ", "))"
      }
      faults = []
    }
    if faults.isEmpty {
      matched += 1
      states[found.state.rawValue, default: 0] += 1
    } else {
      report("\(expected.name): wrong \(faults.joined(separator: ", ")). Expected \(expected) found \(found)")
    }
    settling.append(Match(expected: expected, uid: found.uid))
  }

  private func settle(final: Bool) {
    settling.removeAll { match in
      let found = transactions[match.uid] ?? []
      let wanted = match.expected.transactions
      // SwiftFlow reports an unanswered DNS query after ten seconds.
      guard
        final || (found.count >= wanted.count && match.expected.lastMicrosecond + 60_000_000 < clock)
      else { return false }
      transactions[match.uid] = nil
      guard !match.expected.edited else { return true }
      var left = found
      for item in wanted {
        guard let place = left.firstIndex(where: { Self.agree(item, $0) }) else {
          let list = left.map { "\($0.type) \($0.query ?? "") -> \($0.response ?? "") \($0.status.rawValue)" }
          report("\(match.expected.name) flow \(match.expected.id): no transaction \(item) in \(list)")
          return true
        }
        left.remove(at: place)
        outcomes["\(item.kind) \(item.outcome.rawValue)", default: 0] += 1
      }
      if let extra = left.first {
        report(
          "\(match.expected.name) flow \(match.expected.id): unexpected \(extra.type) transaction "
            + "\(extra.query ?? "") -> \(extra.response ?? "") \(extra.status.rawValue)")
      }
      return true
    }
  }

  private static func agree(_ wanted: ExpectedTransaction, _ found: SwiftFlowCore.Transaction) -> Bool {
    guard found.type == wanted.kind, found.status.rawValue == wanted.outcome.rawValue else { return false }
    /// SwiftFlow writes a number for DNS names that SwiftPacket does not know.
    func same(_ text: String?, _ other: String?, _ split: Character, _ number: (String) -> String?) -> Bool {
      guard let text else { return true }
      if text == other { return true }
      guard wanted.kind == "dns" else { return false }
      let name = text.prefix { $0 != split }
      return number(String(name)).map { $0 + text.dropFirst(name.count) } == other
    }
    return same(wanted.request, found.query, " ") { DNSRegistry.typeNumber($0).map { "TYPE\($0)" } }
      && same(wanted.response, found.response, ",") { DNSRegistry.codeNumber($0).map { "RCODE-\($0)" } }
  }

  /// Checks what remains after the engine has flushed.
  func finish() {
    lock.withLock {
      settle(final: true)
      for flow in expected.values.joined() { report("\(flow.name) flow \(flow.id) is missing") }
      for flow in observed.values.joined() { report("Unexpected flow \(flow)") }
      for list in transactions.values {
        report("Transaction without a flow: \(list[0].type) \(list[0].query ?? "")")
      }
    }
  }
}
