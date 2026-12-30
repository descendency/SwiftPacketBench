import Foundation

/// A two-ended offline TCP fixture. The caller supplies application bytes and
/// a virtual clock. This models in-order delivery and immediate acknowledgments.
public struct TCPConversation: Sendable {
  public enum Side: Sendable { case client, server }
  public enum State: Sendable { case idle, established, closed, reset }
  public private(set) var state: State = .idle
  public private(set) var microseconds: UInt64 = 0
  private var clientSequence: UInt32
  private var serverSequence: UInt32
  private let clientPort, serverPort: UInt16
  private let encode: @Sendable (Side, Segment, Data) throws -> Data

  public init(
    _ path: IPv4Frame, clientPort: UInt16, serverPort: UInt16,
    clientSequence: UInt32 = 100, serverSequence: UInt32 = 200
  ) {
    let reverse =
      Ether(src: path.ether.dst, dst: path.ether.src, vlan: path.ether.vlan)
      / IP4(src: path.ip.dst, dst: path.ip.src)
    self.init(clientPort, serverPort, clientSequence, serverSequence) { side, segment, payload in
      try ((side == .client ? path : reverse) / segment / payload).bytes()
    }
  }

  public init(
    _ path: IPv6Frame, clientPort: UInt16, serverPort: UInt16,
    clientSequence: UInt32 = 100, serverSequence: UInt32 = 200
  ) {
    let reverse =
      Ether(src: path.ether.dst, dst: path.ether.src, vlan: path.ether.vlan)
      / IP6(src: path.ip.dst, dst: path.ip.src)
    self.init(clientPort, serverPort, clientSequence, serverSequence) { side, segment, payload in
      try ((side == .client ? path : reverse) / segment / payload).bytes()
    }
  }

  private init(
    _ client: UInt16, _ server: UInt16, _ first: UInt32, _ second: UInt32,
    encode: @escaping @Sendable (Side, Segment, Data) throws -> Data
  ) {
    clientPort = client
    serverPort = server
    clientSequence = first
    serverSequence = second
    self.encode = encode
  }

  public enum Event: Sendable {
    case open
    case transfer(Side, Data)
    case close(Side)
    case reset(Side)
  }

  public struct Record: Sendable {
    public let side: Side
    public let microseconds: UInt64
    public let data: Data
  }

  /// Each transition is atomic. A rejected event leaves both sequence numbers
  /// and the capture clock untouched. Packet spacing is one microsecond.
  public mutating func step(_ event: Event, after delay: UInt64 = 0) throws -> [Record] {
    var copy = self
    let records = try copy.apply(event, after: delay)
    self = copy
    return records
  }

  private mutating func apply(_ event: Event, after delay: UInt64) throws -> [Record] {
    let (start, overflow) = microseconds.addingReportingOverflow(delay)
    guard !overflow else { throw CraftError.timestampOverflow }
    microseconds = start
    var output = [Record]()
    func emit(_ sender: Side, _ flags: Flags, _ data: Data = Data()) throws {
      guard UInt32(exactly: microseconds / 1_000_000) != nil else {
        throw CraftError.timestampOverflow
      }
      let c = sender == .client
      let segment = Segment.tcp(
        src: c ? clientPort : serverPort, dst: c ? serverPort : clientPort,
        seq: c ? clientSequence : serverSequence,
        ack: flags.contains(.ack) ? (c ? serverSequence : clientSequence) : 0, flags: flags)
      output.append(
        Record(side: sender, microseconds: microseconds, data: try encode(sender, segment, data)))
      let advance = UInt32(data.count) + (flags.contains(.syn) || flags.contains(.fin) ? 1 : 0)
      if c { clientSequence &+= advance } else { serverSequence &+= advance }
      microseconds += 1
    }
    switch (state, event) {
    case (.idle, .open):
      try emit(.client, .syn)
      try emit(.server, [.syn, .ack])
      try emit(.client, .ack)
      state = .established
    case (.established, .transfer(let sender, let bytes)):
      guard !bytes.isEmpty else { throw CraftError.invalidFixture }
      for offset in stride(from: 0, to: bytes.count, by: 1400) {
        let part = Data(bytes.dropFirst(offset).prefix(1400))
        try emit(sender, offset + part.count == bytes.count ? [.psh, .ack] : .ack, part)
        try emit(sender == .client ? .server : .client, .ack)
      }
    case (.established, .close(let sender)):
      let peer: Side = sender == .client ? .server : .client
      try emit(sender, [.fin, .ack])
      try emit(peer, .ack)
      try emit(peer, [.fin, .ack])
      try emit(sender, .ack)
      state = .closed
    case (.established, .reset(let sender)):
      try emit(sender, [.rst, .ack])
      state = .reset
    default: throw CraftError.invalidFixture
    }
    return output
  }
}
