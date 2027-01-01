import Foundation
import PacketCraft

/// What a correct flow monitor should report for one connection.
public struct ExpectedFlow: Codable, Equatable, Sendable {
  public struct Totals: Codable, Equatable, Sendable {
    public var packets = 0
    /// Captured or truncated, frames count at their original length.
    public var frameBytes = 0
    public var payloadBytes = 0
    /// Packets that continue a fragmented one. A monitor that joins fragments counts neither them
    /// nor their headers. Nil if there are none.
    public var laterFragments: Int?
  }

  public let id: UInt64
  /// The service from the profile, or the name of a scripted connection.
  public let name: String
  public let scripted: Bool
  /// True when packet edits may change the reported state and transactions.
  public let edited: Bool
  public let transport: Conversation.Transport
  public let client, server: String
  public let clientPort, serverPort: UInt16
  public let firstMicrosecond: UInt64
  public var lastMicrosecond: UInt64
  /// The second FIN or the first RST.
  public var closeMicrosecond: UInt64?
  public var fromClient = Totals()
  public var fromServer = Totals()
  /// The part of the totals that follows the close, such as the last acknowledgment.
  public var clientAfterClose = Totals()
  public var serverAfterClose = Totals()
  /// How the connection really ended. A path that is cut leaves it open.
  public var ending: Conversation.Ending
  public let transactions: [ExpectedTransaction]
  /// What a monitor should report in place of `transactions` if it has the secrets of `keyLog`.
  /// Nil if they make no difference.
  public let decrypted: [ExpectedTransaction]?
  public let behaviours: [String]
  /// The protocol model, if one wrote the messages.
  public let `protocol`: String?
  /// Lines of a key log file that decrypt the connection. TLS follows the NSS format and SSH the
  /// format of Wireshark.
  public let keyLog: [String]?
  /// What followed after the client took another port. A monitor sees that as a second flow.
  public var moved: Moved?
  /// The effect of a simulated network path.
  public var path: ExpectedPath?
  /// Flows of one client with the same number belong together.
  public var visit: UInt64?
  public var part: Part?
  /// The group of clients in the profile.
  public var role: String?
  /// The incident that this flow belongs to. Its name is then the kind of the incident.
  public var incident: Int?

  public struct Moved: Codable, Equatable, Sendable {
    public let clientPort: UInt16
    public let firstMicrosecond: UInt64
    public var lastMicrosecond: UInt64
    public var fromClient = Totals()
    public var fromServer = Totals()
  }

  /// When the last packet of any flow was sent.
  public var endMicrosecond: UInt64 { max(lastMicrosecond, moved?.lastMicrosecond ?? 0) }

  public enum Part: String, Codable, Sendable {
    /// Asks for the address of the next connection.
    case lookup
    /// Prepares the connection in another way, such as a Kerberos ticket.
    case before
    case first
    /// A further connection of the same visit.
    case further
  }
}

struct FlowTally {
  var flow: ExpectedFlow
  private var clientFIN = false
  private var serverFIN = false

  private var path: PathTally?

  init(_ flow: ExpectedFlow, path: PathTally? = nil) {
    self.flow = flow
    self.path = path
  }

  mutating func note(_ step: PacketStep, flags: Flags, payload: Int, frame: Int, packets: Int) {
    func add(_ totals: inout ExpectedFlow.Totals) {
      totals.packets += packets
      totals.frameBytes += frame
      totals.payloadBytes += payload
      if packets > 1 { totals.laterFragments = (totals.laterFragments ?? 0) + packets - 1 }
    }
    if flow.moved != nil {
      flow.moved!.lastMicrosecond = max(flow.moved!.lastMicrosecond, step.time)
      if step.fromServer { add(&flow.moved!.fromServer) } else { add(&flow.moved!.fromClient) }
      return
    }
    flow.lastMicrosecond = max(flow.lastMicrosecond, step.time)
    if step.fromServer { add(&flow.fromServer) } else { add(&flow.fromClient) }
    if flow.closeMicrosecond != nil {
      if step.fromServer { add(&flow.serverAfterClose) } else { add(&flow.clientAfterClose) }
      return
    }
    guard flow.transport == .tcp else { return }
    path?.note(step)
    if flags.contains(.fin) {
      if step.fromServer { serverFIN = true } else { clientFIN = true }
    }
    if flags.contains(.rst) || (clientFIN && serverFIN) { flow.closeMicrosecond = step.time }
  }

  /// The record once the last packet is known.
  func finished(_ packets: FlowPackets) -> ExpectedFlow {
    var result = flow
    guard let path else { return result }
    result.path = path.finish(missed: packets.missed)
    if packets.gaveUp, flow.closeMicrosecond == nil, flow.ending.connects {
      result.ending = .abandoned
      result.path?.stoppedEarly = true
    }
    return result
  }
}
