import Foundation
import PacketCraft
import SwiftPacket

/// An in-memory inspection view. Selection preserves original record indices.
public struct PacketList: Sendable {
  public struct Entry: Sendable {
    public let index: Int
    public let record: CapturedPacket
    fileprivate let registry: DecoderRegistry
    public var packet: Packet { record.decoded(using: registry) }
  }
  public let entries: [Entry]

  public init(data: Data, registry: DecoderRegistry = .standard) async throws {
    let reader = try CaptureFileReader(data: data)
    defer { reader.close() }
    var all = [Entry]()
    for try await record in reader.packets() {
      all.append(Entry(index: all.count, record: record, registry: registry))
    }
    entries = all
  }

  private init(_ entries: [Entry]) { self.entries = entries }

  /// Apply local decoder bindings without changing the capture or record indices.
  public func decoding(using registry: DecoderRegistry) -> Self {
    Self(entries.map { Entry(index: $0.index, record: $0.record, registry: registry) })
  }

  public func filter(_ expression: String) throws -> Self {
    let program = try MultiLinkBPFProgram(expression)
    return Self(try entries.filter { try program.matches($0.record) })
  }

  /// Edit complete canonical Ethernet records. Length and checksum repair
  /// is local to each packet. No cross-packet TCP sequence adjustment.
  public func editing(_ transform: (Int, inout EditableFrame) throws -> Void) throws -> Self {
    Self(
      try entries.map { entry in
        let info = entry.record.info
        guard entry.record.linkType == .ethernet, info.captureLength == info.originalLength
        else { throw CraftError.invalidFixture }
        var frame = try EditableFrame(entry.record.data)
        try transform(entry.index, &frame)
        let bytes = try frame.bytes()
        let updated = CaptureInfo(
          timestampNanoseconds: info.timestampNanoseconds,
          captureLength: bytes.count, originalLength: bytes.count, interfaceID: info.interfaceID,
          comment: info.comment, direction: info.direction)
        return Entry(
          index: entry.index,
          record: CapturedPacket(data: bytes, info: updated, linkType: .ethernet),
          registry: entry.registry)
      })
  }

  /// Rebuild only invalid checksums on complete, losslessly decoded packets.
  public func repairingChecksums() throws -> Self {
    Self(
      try entries.map { entry in
        let packet = entry.packet
        guard entry.record.info.captureLength == entry.record.info.originalLength,
          packet.decodeFailure == nil, !packet.contains(.ipv6Fragment),
          !packet.layers(ofType: IPv4.self).contains(where: {
            $0.moreFragments || $0.fragmentOffset != 0
          })
        else { throw CraftError.invalidFixture }
        guard packet.isNetworkChecksumValid == false || packet.isTransportChecksumValid == false
        else { return entry }
        let stack = try LayerStack(decoded: packet)
        let data = try stack.bytes(options: .init(fixLengths: false, computeChecksums: true))
        guard data.count == packet.data.count else { throw CraftError.invalidFixture }
        let record = CapturedPacket(
          data: data, info: entry.record.info, linkType: entry.record.linkType)
        let rebuilt = record.decoded(using: entry.registry)
        guard rebuilt.decodeFailure == nil, rebuilt.isNetworkChecksumValid != false,
          rebuilt.isTransportChecksumValid != false,
          rebuilt.layers.map({ $0.layerType }) == packet.layers.map({ $0.layerType })
        else { throw CraftError.invalidFixture }
        return Entry(index: entry.index, record: record, registry: entry.registry)
      })
  }

  public func containing(_ layer: LayerType) -> Self {
    Self(entries.filter { $0.packet.contains(layer) })
  }

  /// Group both directions by network and transport tuple in first-seen order.
  public var sessions: [(key: ConnectionKey, packets: PacketList)] {
    var keys = [ConnectionKey]()
    var groups = [ConnectionKey: [Entry]]()
    for entry in entries {
      guard let key = entry.packet.connectionKey else { continue }
      if groups[key] == nil { keys.append(key) }
      groups[key, default: []].append(entry)
    }
    return keys.map { ($0, Self(groups[$0] ?? [])) }
  }

  public func session(at index: Int) -> Self? {
    guard let key = entries.first(where: { $0.index == index })?.packet.connectionKey else {
      return nil
    }
    return Self(entries.filter { $0.packet.connectionKey == key })
  }

  /// PCAPNG retains packet annotations and remaps interfaces in first-seen order.
  public func write(to url: URL) throws {
    struct Interface: Hashable {
      let link: LinkType
      let id: UInt32?
      init(_ packet: CapturedPacket) {
        link = packet.linkType
        id = packet.info.interfaceID
      }
    }
    let ng = url.pathExtension.lowercased() == "pcapng"
    guard let first = entries.first?.record,
      entries.allSatisfy({ entry in
        let ns = entry.record.info.timestampNanoseconds
        return ns >= 0
          && (ng
            || (entry.record.linkType == first.linkType
              && ns / 1_000_000_000 <= Int64(UInt32.max)))
      }),
      let maximum = entries.map({ $0.record.data.count }).max(),
      let snapshot = UInt32(exactly: max(262144, maximum))
    else { throw CraftError.invalidCaptureLength }
    let writer = try CaptureFileWriter(
      url: url, linkType: first.linkType, format: ng ? .pcapng : .pcap, snapshotLength: snapshot,
      timestampPrecision: .nanosecond, exclusive: true)
    defer { writer.close() }
    var interfaces = [Interface(first): UInt32(0)]
    for entry in entries {
      let record = entry.record
      let key = Interface(record)
      if ng && interfaces[key] == nil {
        interfaces[key] = try writer.addInterface(linkType: key.link, snapshotLength: snapshot)
      }
      try writer.write(record, interfaceID: interfaces[key] ?? 0)
    }
    try writer.flush()
  }

  public var layers: [String: Int] {
    var counts = [String: Int]()
    for entry in entries {
      for layer in Set(entry.packet.layers.map({ $0.layerType.name })) {
        counts[layer, default: 0] += 1
      }
    }
    return counts
  }

  public struct Exchange: Encodable, Equatable, Sendable {
    public let kind: String
    public let request, response: Int
    public let nanoseconds: Int64
  }

  /// First request to first matching reply. Ignore duplicate retransmissions
  /// and unmatched records. TCP matches only the opening SYN/SYN-ACK pair.
  public var exchanges: [Exchange] { matchExchanges().answered }

  public struct Matches: Encodable, Sendable {
    public let answered: [Exchange]
    public let unanswered: [Int]
    public let unmatchedReplies: [Int]
  }

  public func matchExchanges() -> Matches {
    struct Key: Hashable {
      let network: Flow
      let transport: Flow?
      let kind: String
      let token: UInt64
      let question: String
      let type: UInt16
    }
    var pending = [Key: Entry]()
    var results = [Exchange]()
    var orphaned = [Int]()
    for entry in entries {
      let p = entry.packet
      var network = p.networkFlow
      var ports = p.transportFlow
      let reply: Bool
      let kind: String
      let token: UInt64
      var question = ""
      var type: UInt16 = 0
      if let arp = p.layer(ARP.self), let operation = arp.op, arp.protocolType == 0x800,
        let source = arp.senderIPv4, let target = arp.targetIPv4
      {
        network = Flow(source: Endpoint(source), destination: Endpoint(target))
        reply = operation == .reply
        kind = "ARP"
        token = 0
      } else if let dns = p.layer(DNS.self), p.layer(UDP.self) != nil, let q = dns.questions.first {
        reply = dns.isResponse
        kind = "DNS"
        token = UInt64(dns.id)
        question = q.name.lowercased()
        type = q.type
        question += "\u{0}\(q.recordClass)"
      } else if let v4 = p.layer(ICMPv4.self), v4.code == 0,
        let id = v4.identifier, let sequence = v4.sequenceNumber, v4.isEchoRequest || v4.isEchoReply
      {
        reply = v4.isEchoReply
        ports = nil
        kind = "ICMPv4"
        token = UInt64(id) << 16 | UInt64(sequence)
      } else if let v6 = p.layer(ICMPv6.self), v6.code == 0,
        let id = v6.identifier, let sequence = v6.sequenceNumber, v6.isEchoRequest || v6.isEchoReply
      {
        reply = v6.isEchoReply
        ports = nil
        kind = "ICMPv6"
        token = UInt64(id) << 16 | UInt64(sequence)
      } else if let some = p.layer(ApplicationLayer<SomeIPMessage>.self)?.unit,
        [0, 128, 129].contains(some.messageType)
      {
        kind = "SOME/IP"
        reply = some.messageType != 0
        token = UInt64(some.client) << 16 | UInt64(some.session)
        question = "\(some.service)/\(some.method)"
      } else if let udp = p.layer(UDP.self),
        udp.sourcePort == 5683 || udp.destinationPort == 5683
          || p.contains(ApplicationLayer<CoAPMessage>.layerType)
      {
        guard
          let message = p.layer(ApplicationLayer<CoAPMessage>.self)?.unit
            ?? (try? CoAPMessage(wire: udp.payload)),
          message.code != 0, message.type != 3
        else { continue }
        reply = message.code >> 5 >= 2
        kind = "CoAP"
        question = message.token.base64EncodedString()
        token = 0
      } else if let ntp = p.layer(NTP.self), ntp.mode == 3 || ntp.mode == 4 {
        reply = ntp.mode == 4
        kind = "NTP"
        token = reply ? ntp.originTimestamp : ntp.transmitTimestamp
      } else if let sip = p.layer(SIP.self), let id = sip.callID, let seq = sip.header("CSeq") {
        switch sip.kind {
        case .request: reply = false
        case .response(_, let status, _):
          guard status >= 200 else { continue }
          reply = true
        }
        kind = "SIP"
        question = id + "\u{0}" + seq
        token = 0
      } else if let tcp = p.layer(TCP.self), tcp.syn, !tcp.rst {
        reply = tcp.ack
        kind = "TCP"
        token = UInt64(reply ? tcp.acknowledgmentNumber &- 1 : tcp.sequenceNumber)
      } else {
        continue
      }
      guard let network else { continue }
      let key = Key(
        network: reply ? network.reversed : network,
        transport: reply ? ports?.reversed : ports, kind: kind, token: token, question: question,
        type: type)
      if !reply {
        if pending[key] == nil { pending[key] = entry }
      } else if let request = pending[key] {
        if kind == "CoAP", let response = p.layer(UDP.self)?.payload,
          response.first.map({ ($0 >> 4) & 3 == 2 }) == true,
          let original = request.packet.layer(UDP.self)?.payload,
          !response.dropFirst(2).prefix(2).elementsEqual(original.dropFirst(2).prefix(2))
        {
          orphaned.append(entry.index)
          continue
        }
        let (delta, overflow) = entry.record.info.timestampNanoseconds.subtractingReportingOverflow(
          request.record.info.timestampNanoseconds)
        guard !overflow, delta >= 0 else {
          orphaned.append(entry.index)
          continue
        }
        pending.removeValue(forKey: key)
        results.append(
          Exchange(kind: kind, request: request.index, response: entry.index, nanoseconds: delta))
      } else {
        orphaned.append(entry.index)
      }
    }
    return Matches(
      answered: results, unanswered: pending.values.map(\.index).sorted(),
      unmatchedReplies: orphaned)
  }
}

extension PacketList {
  public struct StreamChunk: Encodable, Sendable {
    public let reverse: Bool
    public let sequence: UInt32
    public let gap: Int
    public let end: Bool
    public let data: Data
  }

  /// Follow both directions of the selected TCP tuple. Direction is relative
  /// to the indexed record. Preserve gaps and teardown boundaries.
  public func follow(_ index: Int) -> [StreamChunk]? {
    func key(_ packet: Packet) -> TCPStreamKey? {
      guard packet.contains(.tcp), let network = packet.networkFlow,
        let transport = packet.transportFlow
      else { return nil }
      return TCPStreamKey(network: network, transport: transport)
    }
    guard let reference = entries.first(where: { $0.index == index }),
      let forward = key(reference.packet)
    else { return nil }
    let reverse = forward.reversed
    var engine = TCPReassembler.Engine()
    var chunks: [StreamChunk] = []
    func collect(_ deliveries: [TCPSegmentDelivery]) {
      for part in deliveries {
        chunks.append(
          StreamChunk(
            reverse: part.stream != forward, sequence: part.sequenceNumber,
            gap: part.gapLength, end: part.isEnd, data: part.data))
      }
    }
    for entry in entries {
      let packet = entry.packet
      guard let stream = key(packet), stream == forward || stream == reverse else { continue }
      collect(engine.process(packet))
    }
    collect(engine.flush(force: true))
    return chunks
  }
}

extension PacketList {
  /// Replace one data segment in a complete, ordered PacketCraft connection.
  /// Validate both original sequence spaces before returning the edited list.
  public func replacingTCPData(at index: Int, with data: Data) throws -> Self {
    guard !data.isEmpty, data.count <= 65535, let group = session(at: index),
      let first = group.entries.first?.packet, first.contains(.tcp),
      let network = first.networkFlow, let ports = first.transportFlow
    else { throw CraftError.invalidFixture }
    let forward = TCPStreamKey(network: network, transport: ports)
    var next = [TCPStreamKey: UInt32]()
    var delta = [TCPStreamKey: UInt32]()
    var closed = Set<TCPStreamKey>()
    var acknowledged = Set<TCPStreamKey>()
    var cursor = group.entries.makeIterator()
    let result = try group.editing { i, frame in
      guard let packet = cursor.next()?.packet,
        let network = packet.networkFlow, let ports = packet.transportFlow,
        case .tcp(let src, let dst, let seq, let ack, let flags, let window, let options) = frame
          .segment,
        !flags.contains(.rst), flags.rawValue & 0xe0 == 0,
        options.isEmpty || flags.contains(.syn)
      else { throw CraftError.invalidFixture }
      let key = TCPStreamKey(network: network, transport: ports)
      let peer = key.reversed
      let syn = flags.contains(.syn)
      let fin = flags.contains(.fin)
      let count = frame.payload.count
      guard key == forward || key == forward.reversed,
        key != peer, syn == (next[key] == nil),
        !syn || (count == 0 && !fin),
        !closed.contains(key) || (count == 0 && !fin),
        seq == (next[key] ?? seq),
        flags.contains(.ack) == (next[peer] != nil),
        ack == (next[peer] ?? 0)
      else { throw CraftError.invalidFixture }
      if closed.contains(peer) { acknowledged.insert(peer) }
      if fin { closed.insert(key) }
      next[key] = seq &+ UInt32(count) &+ (syn || fin ? 1 : 0)
      frame.segment = .tcp(
        src: src, dst: dst, seq: seq &+ (delta[key] ?? 0),
        ack: ack &+ (delta[peer] ?? 0), flags: flags, window: window, options: options)
      if i == index {
        guard count > 0, next[peer] != nil else { throw CraftError.invalidFixture }
        delta[key] = UInt32(truncatingIfNeeded: data.count - count)
        frame.payload = data
      }
    }
    guard acknowledged.count == 2 else { throw CraftError.invalidFixture }
    let changed = Dictionary(uniqueKeysWithValues: result.entries.map { ($0.index, $0) })
    return Self(entries.map { changed[$0.index] ?? $0 })
  }
}

extension PacketList {
  /// Completed datagrams are bare IP at the completing fragment's index.
  /// Incomplete fragments do not appear in the result.
  public func defragmented() -> (packets: Self, fragments: Int, completed: Int, pending: Int) {
    var engine = IPDefragmenter.Engine()
    var output = [Entry]()
    var fragments = 0
    var completed = 0
    for entry in entries {
      switch engine.process(entry.record, using: entry.registry) {
      case .passThrough: output.append(entry)
      case .incomplete: fragments += 1
      case .reassembled(let packet):
        fragments += 1
        completed += 1
        output.append(Entry(index: entry.index, record: packet, registry: entry.registry))
      }
    }
    return (Self(output), fragments, completed, engine.pendingCount)
  }

  /// Fragment canonical Ethernet packets and assign fresh output indices.
  public func fragmented(mtu: Int) throws -> Self {
    var output = [Entry]()
    for entry in entries {
      let info = entry.record.info
      guard entry.record.linkType == .ethernet, info.captureLength == info.originalLength
      else { throw CraftError.invalidFixture }
      let pieces: [Data]
      switch try EditableFrame(entry.record.data) {
      case .ipv4(let frame): pieces = try frame.fragments(mtu: mtu)
      case .ipv6(let frame):
        pieces = try frame.fragments(mtu: mtu, id: UInt32(truncatingIfNeeded: entry.index))
      }
      for bytes in pieces {
        let updated = CaptureInfo(
          timestampNanoseconds: info.timestampNanoseconds,
          captureLength: bytes.count, originalLength: bytes.count, interfaceID: info.interfaceID,
          comment: info.comment, direction: info.direction)
        let record = CapturedPacket(data: bytes, info: updated, linkType: .ethernet)
        output.append(Entry(index: output.count, record: record, registry: entry.registry))
      }
    }
    return Self(output)
  }
}

extension PacketList {
  /// Replace a complete bound unit and retain the record's capture metadata.
  public func replacing<U: ApplicationUnit>(_ unit: U, at index: Int) throws -> Self {
    guard let entry = entries.first(where: { $0.index == index }),
      entry.record.info.captureLength == entry.record.info.originalLength
    else { throw CraftError.invalidFixture }
    let packet = entry.packet
    let type = ApplicationLayer<U>.self
    guard packet.layer(type) != nil, packet.layers.last?.layerType == type.layerType,
      !packet.contains(.ipv6Fragment),
      !packet.layers(ofType: IPv4.self).contains(where: {
        $0.moreFragments || $0.fragmentOffset != 0
      })
    else { throw CraftError.invalidFixture }
    let replacement = try ApplicationLayer(unit)
    if packet.contains(.tcp) {
      return try replacingTCPData(at: index, with: replacement.layerContents)
    }
    guard packet.contains(.udp) else { throw CraftError.invalidFixture }
    var stack = try LayerStack(decoded: packet)
    try stack.replace(type) { _ in replacement }
    let bytes = try stack.bytes()
    let info = entry.record.info
    let updated = CaptureInfo(
      timestampNanoseconds: info.timestampNanoseconds, captureLength: bytes.count,
      originalLength: bytes.count, interfaceID: info.interfaceID, comment: info.comment,
      direction: info.direction)
    let record = CapturedPacket(data: bytes, info: updated, linkType: entry.record.linkType)
    let result = record.decoded(using: entry.registry)
    guard result.layer(type)?.layerContents == replacement.layerContents,
      result.isNetworkChecksumValid != false, result.isTransportChecksumValid == true
    else { throw CraftError.invalidFixture }
    return Self(
      entries.map {
        $0.index == index ? Entry(index: index, record: record, registry: entry.registry) : $0
      })
  }
}

extension PacketList {
  private static func retag(_ entry: Entry, index: Int, time: Int64, interface: UInt32?) -> Entry {
    let record = entry.record
    let info = record.info
    let metadata = CaptureInfo(
      timestampNanoseconds: time, captureLength: info.captureLength,
      originalLength: info.originalLength, interfaceID: interface, comment: info.comment,
      direction: info.direction)
    return Entry(
      index: index,
      record: CapturedPacket(
        data: record.data, info: metadata,
        linkType: record.linkType), registry: entry.registry)
  }

  /// Scale elapsed times by an exact rational. Round down to whole nanoseconds.
  public func retimed(start: Int64, numerator: UInt64 = 1, denominator: UInt64 = 1) throws -> Self {
    guard start >= 0, numerator > 0, denominator > 0 else { throw CraftError.timestampOverflow }
    guard let origin = entries.first?.record.info.timestampNanoseconds else { return self }
    var previous = origin
    return Self(
      try entries.map { entry in
        let info = entry.record.info
        let time = info.timestampNanoseconds
        guard time >= previous else { throw CraftError.timestampOverflow }
        previous = time
        let elapsed = UInt64(bitPattern: time) &- UInt64(bitPattern: origin)
        let product = elapsed.multipliedFullWidth(by: numerator)
        guard product.high < denominator else { throw CraftError.timestampOverflow }
        let scaled = denominator.dividingFullWidth(product).quotient
        guard scaled <= UInt64(Int64.max - start) else { throw CraftError.timestampOverflow }
        return Self.retag(
          entry, index: entry.index, time: start + Int64(scaled), interface: info.interfaceID)
      })
  }

  /// Stable input order breaks timestamp ties. Keep interfaces distinct across files.
  public static func merged(_ captures: [Self]) throws -> Self {
    var records = [Entry]()
    var nextID: UInt32 = 0
    for capture in captures {
      var ids = [UInt32?: UInt32]()
      for entry in capture.entries {
        let info = entry.record.info
        if ids[info.interfaceID] == nil {
          guard nextID < UInt32.max else { throw CraftError.invalidCaptureLength }
          ids[info.interfaceID] = nextID
          nextID += 1
        }
        records.append(
          retag(
            entry, index: records.count, time: info.timestampNanoseconds,
            interface: ids[info.interfaceID]))
      }
    }
    records.sort { $0.record.info.timestampNanoseconds < $1.record.info.timestampNanoseconds }
    return Self(
      records.enumerated().map {
        Entry(
          index: $0.offset, record: $0.element.record,
          registry: $0.element.registry)
      })
  }
}
