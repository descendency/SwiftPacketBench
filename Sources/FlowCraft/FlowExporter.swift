import Foundation
import PacketCraft

/// How a router or probe summarizes the captured packets into flow records.
public struct ExportSettings: Codable, Equatable, Sendable {
  public enum Format: String, Codable, Sendable { case netflow5, netflow9, ipfix, sflow }
  public enum Transport: String, Codable, Sendable { case udp, tcp }
  public enum Container: String, Codable, Sendable {
    /// Packets from the exporter to the collector.
    case pcap
    /// The messages alone, as in an IPFIX file (RFC 5655).
    case messages
  }

  public var format: Format
  public var transport: Transport?
  public var container: Container?
  public var exporter: String?
  public var collector: String?
  public var port: UInt16?
  /// The exporter's number for itself: engine ID, source ID or observation domain.
  public var domain: UInt32?
  /// A flow that lasts longer is reported in parts.
  public var activeSeconds: UInt64?
  public var idleSeconds: UInt64?
  /// How long a flow stays after FIN or RST, to take in the last packets.
  public var closeSeconds: UInt64?
  /// The oldest flow leaves early when there are more.
  public var cacheFlows: Int?
  /// Only every packet with this distance is counted. In sFlow the distance is random, with this mean.
  public var sampling: Int?
  /// One record for both directions (RFC 5103).
  public var bidirectional: Bool?
  /// Names of applications in fields of variable length.
  public var applicationNames: Bool?
  /// Counters of four bytes instead of eight (RFC 7011 section 6.2).
  public var shortCounters: Bool?
  /// Records about sampling, interfaces and the exporter itself.
  public var optionRecords: Bool?
  /// How often templates are repeated over UDP.
  public var templateSeconds: UInt64?
  /// Until then a collector sees records without their template.
  public var firstTemplateSeconds: UInt64?
  /// Share of messages that never arrive. The sequence numbers show the gaps.
  public var lossPercent: Double?
  /// sFlow: how much of each sampled packet is sent, or 0 for none.
  public var headerBytes: Int?
  /// sFlow: the agent also sends the header fields that it read itself.
  public var packetFields: Bool?
  /// sFlow: what the agent knows about the path of a packet, and counters of several kinds.
  public var extendedRecords: Bool?
  /// sFlow: numbers of sources and interfaces have words of their own.
  public var expandedSamples: Bool?
  /// sFlow: how often the counters are sent.
  public var counterSeconds: UInt64?

  public init(format: Format) { self.format = format }

  func validate() throws {
    func check(_ ok: Bool, _ reason: String) throws {
      guard ok else { throw FlowError("Export: \(reason)") }
    }
    let ipfix = format == .ipfix
    if format == .sflow {
      let others: [Any?] = [
        activeSeconds, idleSeconds, closeSeconds, cacheFlows, optionRecords, shortCounters, templateSeconds,
        firstTemplateSeconds,
      ]
      try check(others.allSatisfy { $0 == nil }, "sFlow has samples and no flow records")
      try check([0, nil].contains(headerBytes) || (64...256).contains(headerBytes!), "headerBytes must be 0 or 64 to 256")
      try check((1...86_400).contains(counterSeconds ?? 1), "counterSeconds must be 1 to 86,400")
    } else {
      let others: [Any?] = [headerBytes, packetFields, extendedRecords, expandedSamples, counterSeconds]
      try check(others.allSatisfy { $0 == nil }, "only sFlow has samples of packets")
    }
    try check(ipfix || transport != .tcp, "only IPFIX can use TCP")
    try check(ipfix || container != .messages, "only IPFIX has a file format")
    try check(ipfix || bidirectional != true, "only IPFIX has records for both directions")
    try check(ipfix || applicationNames != true, "only IPFIX has fields of variable length")
    try check(
      format != .netflow5 || (optionRecords ?? false) == false && templateSeconds == nil && firstTemplateSeconds == nil,
      "NetFlow 5 has no templates or options")
    try check(format != .netflow5 || shortCounters != false, "NetFlow 5 always has short counters")
    for seconds in [activeSeconds, idleSeconds, templateSeconds] {
      try check((1...86_400).contains(seconds ?? 1), "timeouts must be 1 to 86,400 seconds")
    }
    try check((0...3600).contains(closeSeconds ?? 0), "closeSeconds must be 0 to 3,600")
    try check((0...86_400).contains(firstTemplateSeconds ?? 0), "firstTemplateSeconds is limited to a day")
    try check((1...10_000_000).contains(cacheFlows ?? 1), "cacheFlows must be 1 to 10,000,000")
    try check((1...16_383).contains(sampling ?? 1), "sampling must be 1 to 16,383")
    try check((0...50).contains(lossPercent ?? 0), "lossPercent must be 0 to 50")
    try check(
      lossPercent == nil || transport != .tcp && container != .messages, "only datagrams can get lost")
    try check(
      firstTemplateSeconds == nil || transport != .tcp, "over TCP the templates come first")
    try check(format != .netflow5 || domain ?? 0 <= 255, "the engine ID of NetFlow 5 is limited to 255")
  }

  /// What the documents about flow export define.
  static let coverageName = "export"
  static let behaviours: [Behaviour] = [
    ("format.netflow5", "Cisco NetFlow 5"), ("format.netflow9", "RFC 3954"), ("format.ipfix", "RFC 7011"),
    ("format.sflow", "sFlow 5"), ("transport.udp", "RFC 7011"), ("transport.tcp", "RFC 7011"),
    ("transport.sctp", "RFC 7011"), ("transport.tls", "RFC 7011"), ("container.file", "RFC 5655"),
    ("family.ipv4", "RFC 7011"), ("family.ipv6", "RFC 7011"),
    ("template.data", "RFC 7011"), ("template.options", "RFC 7011"), ("template.repeated", "RFC 7011"),
    ("template.late", "RFC 7011"), ("template.withdrawn", "RFC 7011"), ("template.changed", "RFC 7011"),
    ("set.padded", "RFC 7011"), ("field.enterprise", "RFC 7011"), ("field.variable", "RFC 7011"),
    ("field.variable-long", "RFC 7011"), ("field.short", "RFC 7011"), ("field.list", "RFC 6313"),
    ("record.bidirectional", "RFC 5103"), ("record.sampling", "RFC 5477"),
    ("record.interfaces", "RFC 7012"), ("record.statistics", "RFC 7011"),
    ("record.type-information", "RFC 5610"), ("record.anonymized", "RFC 6235"),
    ("end.idle", "RFC 7012"), ("end.active", "RFC 7012"), ("end.detected", "RFC 7012"),
    ("end.forced", "RFC 7012"), ("end.resources", "RFC 7012"),
    ("sampling.count", "RFC 5475"), ("sampling.random", "RFC 5475"), ("sampling.hash", "RFC 5475"),
    ("sequence.gap", "RFC 7011"), ("packet.fragment", "RFC 7012"), ("mediator.aggregated", "RFC 7015"),
    ("sample.flow", "sFlow 5"), ("sample.counters", "sFlow 5"), ("sample.expanded", "sFlow 5"),
    ("sample.discarded", "sFlow discarded packets"), ("packet.header", "sFlow 5"), ("packet.ethernet", "sFlow 5"),
    ("packet.ipv4", "sFlow 5"), ("packet.ipv6", "sFlow 5"), ("path.switch", "sFlow 5"), ("path.router", "sFlow 5"),
    ("path.gateway", "sFlow 5"), ("path.user", "sFlow 5"), ("path.url", "sFlow 5"), ("path.mpls", "sFlow 5"),
    ("path.nat", "sFlow 5"), ("counters.interface", "sFlow 5"), ("counters.ethernet", "sFlow 5"),
    ("counters.vlan", "sFlow 5"), ("counters.processor", "sFlow 5"), ("counters.token-ring", "sFlow 5"),
    ("counters.vg", "sFlow 5"), ("counters.port-name", "sFlow LAG counters"), ("output.multiple", "sFlow 5"),
    ("output.discarded", "sFlow 5"), ("agent.ipv6", "sFlow 5"),
  ].map { Behaviour(name: $0.0, source: $0.1) }
}

/// One flow record as the collector should read it.
public struct ExportedRecord: Codable, Equatable, Sendable {
  public struct Reverse: Codable, Equatable, Sendable {
    public var packets, octets: UInt64
    public var tcpFlags: UInt8
  }
  public var source, destination: String
  public var sourcePort, destinationPort: UInt16
  public var `protocol`, tos, tcpFlags: UInt8
  /// IP packets, with fragments apart, and their bytes from the IP header on.
  public var packets, octets: UInt64
  public var firstMillisecond, lastMillisecond: UInt64
  /// The numbers of `flowEndReason`: idle, active, end detected, forced, lack of resources.
  public var endReason: UInt8
  public var reverse: Reverse?
  public var application: String?
  public var input, output: UInt16
  public var exportMicrosecond: UInt64
  /// The message with this record never arrived.
  public var lost: Bool?
  /// No template had arrived before this record, so a collector cannot read it.
  public var unread: Bool?
}

/// Meters packets as a router does, and writes NetFlow or IPFIX messages. For sFlow it samples them as a switch does.
public struct FlowExporter: Sendable {
  private struct Key: Hashable {
    var addresses: [UInt8]
    var ports: UInt32
    var proto, tos: UInt8
  }
  private struct Entry {
    var record: ExportedRecord
    let sourceBytes, targetBytes: [UInt8]
    let key: Key
    let order: UInt64
    var first, last: UInt64
    var isClosing = false
  }

  public struct Summary: Codable, Equatable, Sendable {
    public internal(set) var records = 0
    public internal(set) var messages = 0
    public internal(set) var lostMessages = 0
    /// NetFlow 5 cannot describe IPv6.
    public internal(set) var skippedPackets = 0
    public internal(set) var coverage: [BehaviourCoverage.Row] = []
  }

  public let settings: ExportSettings
  public private(set) var summary = Summary()
  /// Records whose message is complete. Empty this list to keep memory bounded.
  public var exported: [ExportedRecord] = []
  /// The samples of sFlow whose datagram is complete. Empty this list as well.
  public var sampled: [SampledRecord] = []
  /// Finished packets for the capture, or whole messages.
  public var output: [GeneratedPacket] = []

  private var agent: SFlowAgent?
  private var cache: [Key: Entry] = [:]
  private var order: UInt64 = 0
  private var second: UInt64 = 0
  private var clock: UInt64 = 0
  private var counter = 0
  private var waiting: [Entry] = []
  private var waitingBytes = 0
  /// Records and messages so far, for the sequence numbers.
  private var recordCount: UInt32 = 0
  private var messageCount: UInt32 = 0
  private var octetCount: UInt64 = 0
  private var flowCount: UInt32 = 0
  private var nextTemplate: UInt64
  private var sentTemplate = false
  /// Whether the collector can read records.
  private var hasTemplate = false
  private var names = Set<String>()
  private var rng = FixtureRandom(seed: 0x5eed)
  private var writer: FrameWriter
  private var session: [(time: UInt64, bytes: [UInt8])] = []
  private let from, to: HostAddress
  private let epoch: UInt64

  /// The exporter had been running for an hour.
  static let uptime: UInt64 = 3_600_000

  public init(_ settings: ExportSettings, epochSeconds: UInt64 = FlowCapture.epochSeconds) throws {
    try settings.validate()
    self.settings = settings
    epoch = epochSeconds
    from = try HostAddress(settings.exporter ?? "10.3.0.1", mac: [2, 4, 0, 0, 0, 1])
    to = try HostAddress(settings.collector ?? "10.3.0.2", mac: [2, 4, 0, 0, 0, 2])
    guard from.isIPv6 == to.isIPv6 else { throw FlowError("Export: the addresses mix IPv4 and IPv6") }
    writer = FrameWriter(from: from, port: 50_000, to: to, port: Self.port(settings), tcp: false)
    nextTemplate = (settings.firstTemplateSeconds ?? 0) * 1_000_000
    names = [
      "format.\(settings.format.rawValue)",
      settings.container == .messages ? "container.file" : "transport.\((settings.transport ?? .udp).rawValue)",
    ]
    if settings.format == .sflow { agent = SFlowAgent(settings, agent: from) }
  }

  private static func port(_ settings: ExportSettings) -> UInt16 {
    settings.port ?? (settings.format == .sflow ? 6343 : settings.format == .ipfix ? 4739 : 2055)
  }

  // MARK: Metering

  /// Counts one captured packet. Call in time order.
  public mutating func observe(_ packet: GeneratedPacket) {
    if agent != nil {
      guard packet.bytes.count >= 34, packet.bytes.count >= (packet.bytes[12] == 0x86 ? 54 : 34) else { return }
      let (input, output) = (Self.interface(packet.bytes, 6), Self.interface(packet.bytes, 0))
      agent!.observe(packet, input: UInt32(input), output: UInt32(output))
      sendSamples()
      return
    }
    advance(to: packet.microsecond)
    counter += 1
    if let distance = settings.sampling, distance > 1, counter % distance != 0 { return }
    let bytes = packet.bytes
    guard bytes.count >= 34 else { return }
    let v6 = bytes[12] == 0x86
    if v6, settings.format == .netflow5 {
      summary.skippedPackets += 1
      return
    }
    guard bytes.count >= (v6 ? 54 : 34) else { return }
    let header = v6 ? 54 : 34
    let source = Array(v6 ? bytes[22..<38] : bytes[26..<30])
    let target = Array(v6 ? bytes[38..<54] : bytes[30..<34])
    let proto = v6 ? bytes[20] : bytes[23]
    let tos = v6 ? bytes[14] << 4 | bytes[15] >> 4 : bytes[15]
    func word(_ place: Int) -> UInt32 {
      place + 1 < bytes.count ? UInt32(bytes[place]) << 8 | UInt32(bytes[place + 1]) : 0
    }
    let octets = UInt64(v6 ? 40 + word(18) : word(16))
    // Only the first fragment has ports.
    let isLater = !v6 && word(20) & 0x1fff != 0
    let ports = isLater ? 0 : word(header) << 16 | word(header + 2)
    let flags = proto == 6 && !isLater && bytes.count > header + 13 ? bytes[header + 13] : 0
    if !v6, word(20) & 0x3fff != 0 { names.insert("packet.fragment") }
    // The two low bits carry congestion marks and do not separate flows.
    var key = Key(addresses: source + target, ports: ports, proto: proto, tos: tos & 0xfc)
    var isReverse = false
    if settings.bidirectional == true, cache[key] == nil {
      let other = Key(addresses: target + source, ports: ports << 16 | ports >> 16, proto: proto, tos: tos & 0xfc)
      if cache[other] != nil {
        key = other
        isReverse = true
      }
    }
    let time = packet.microsecond
    if let entry = cache[key], time - entry.first >= (settings.activeSeconds ?? 60) * 1_000_000 {
      expire([entry], 2)
      if isReverse {
        key = Key(addresses: source + target, ports: ports, proto: proto, tos: tos & 0xfc)
        isReverse = false
      }
    }
    let milliseconds = epoch * 1000 + time / 1000
    if cache[key] == nil {
      if cache.count >= settings.cacheFlows ?? 65_536,
        let oldest = cache.values.min(by: { ($0.last, $0.order) < ($1.last, $1.order) })
      {
        expire([oldest], 5)
      }
      let input = Self.interface(bytes, 6)
      let output = Self.interface(bytes, 0)
      cache[key] = Entry(
        record: ExportedRecord(
          source: Self.text(source), destination: Self.text(target),
          sourcePort: UInt16(ports >> 16), destinationPort: UInt16(ports & 0xffff), protocol: proto,
          tos: tos & 0xfc, tcpFlags: 0, packets: 0, octets: 0, firstMillisecond: milliseconds,
          lastMillisecond: milliseconds, endReason: 0,
          reverse: settings.bidirectional == true ? .init(packets: 0, octets: 0, tcpFlags: 0) : nil,
          application: settings.applicationNames == true
            ? Self.application(UInt16(ports >> 16), UInt16(ports & 0xffff), proto) : nil,
          input: input, output: output, exportMicrosecond: 0),
        sourceBytes: source, targetBytes: target, key: key, order: order, first: time, last: time)
      order += 1
    }
    cache[key]!.last = time
    cache[key]!.record.lastMillisecond = milliseconds
    if isReverse {
      cache[key]!.record.reverse!.packets += 1
      cache[key]!.record.reverse!.octets += octets
      cache[key]!.record.reverse!.tcpFlags |= flags
    } else {
      cache[key]!.record.packets += 1
      cache[key]!.record.octets += octets
      cache[key]!.record.tcpFlags |= flags
    }
    let both = cache[key]!.record.tcpFlags & (cache[key]!.record.reverse?.tcpFlags ?? 0xff)
    if flags & 4 != 0 || both & 1 != 0 { cache[key]!.isClosing = true }
  }

  /// Generated hosts have the number of their side in the MAC address.
  private static func interface(_ bytes: [UInt8], _ place: Int) -> UInt16 {
    UInt16(bytes[place + 1] == 3 ? bytes[place + 5] : bytes[place + 1])
  }

  static func text(_ bytes: [UInt8]) -> String {
    guard bytes.count == 16 else { return bytes.map(String.init).joined(separator: ".") }
    // RFC 5952: the longest run of zero groups shrinks.
    let groups = stride(from: 0, to: 16, by: 2).map { Int(bytes[$0]) << 8 | Int(bytes[$0 + 1]) }
    var best = 0..<0
    var place = 0
    while place < 8 {
      var end = place
      while end < 8, groups[end] == 0 { end += 1 }
      if end - place > max(1, best.count) { best = place..<end }
      place = max(end, place + 1)
    }
    func join(_ range: Range<Int>) -> String {
      groups[range].map { String($0, radix: 16) }.joined(separator: ":")
    }
    return best.isEmpty ? join(0..<8) : join(0..<best.lowerBound) + "::" + join(best.upperBound..<8)
  }

  private static func application(_ source: UInt16, _ target: UInt16, _ proto: UInt8) -> String {
    let known: [UInt16: String] = [
      20: "ftp-data", 21: "ftp", 22: "ssh", 25: "smtp", 53: "domain", 80: "http", 88: "kerberos",
      110: "pop3", 123: "ntp", 143: "imap", 179: "bgp", 389: "ldap", 443: "https", 445: "microsoft-ds",
      502: "mbap", 514: "syslog", 3306: "mysql", 5060: "sip", 5432: "postgresql", 6379: "redis",
    ]
    return known[target] ?? known[source] ?? "unknown-\(proto == 6 ? "tcp" : "udp")-\(min(source, target))"
  }

  /// Checks the timeouts once per second of capture time.
  private mutating func advance(to time: UInt64) {
    clock = time
    while second < time / 1_000_000 {
      guard !cache.isEmpty || settings.optionRecords == true || !sentTemplate else {
        second = time / 1_000_000
        break
      }
      second += 1
      clock = second * 1_000_000
      let idle = (settings.idleSeconds ?? 15) * 1_000_000
      let active = (settings.activeSeconds ?? 60) * 1_000_000
      let closing = (settings.closeSeconds ?? 1) * 1_000_000
      let entries = cache.values.sorted { $0.order < $1.order }
      expire(entries.filter { $0.isClosing && clock - $0.last >= closing }, 3)
      expire(entries.filter { !($0.isClosing && clock - $0.last >= closing) && clock - $0.last >= idle }, 1)
      expire(entries.filter { cache[$0.key]?.order == $0.order && clock - $0.first >= active }, 2)
      send()
    }
    clock = time
  }

  private mutating func expire(_ entries: [Entry], _ reason: UInt8) {
    for entry in entries {
      cache[entry.key] = nil
      var entry = entry
      entry.record.endReason = reason
      waiting.append(entry)
      if settings.format == .netflow5 {
        if waiting.count == 30 { send() }
        continue
      }
      // The next record must fit as well. IPv6 records are the longest.
      waitingBytes += data(entry).count
      if waitingBytes > 1200 { send() }
    }
  }

  /// Exports what is left when the exporter stops.
  public mutating func finish() throws {
    agent?.finish()
    sendSamples()
    if agent == nil {
      expire(cache.values.sorted { $0.order < $1.order }, 4)
      send()
    }
    if settings.transport == .tcp, settings.container != .messages { try sendSession() }
    var coverage = BehaviourCoverage()
    coverage.note(ExportSettings.coverageName, names)
    summary.coverage = coverage.rows
  }

  // MARK: Messages

  private mutating func sendSamples() {
    guard let agent, !agent.ready.isEmpty else { return }
    self.agent!.ready = []
    names.formUnion(agent.names)
    for (time, datagram) in agent.ready {
      clock = time
      let lost = isLost()
      summary.messages += 1
      summary.lostMessages += lost ? 1 : 0
      summary.records += datagram.records.count
      sampled += datagram.records.map { record in
        var record = record
        if lost { record.lost = true }
        return record
      }
      if !lost { write(datagram.bytes) }
    }
  }

  private mutating func isLost() -> Bool {
    let rate = UInt64(((settings.lossPercent ?? 0) * 10_000).rounded())
    let lost = rate > 0 && rng.next() % 1_000_000 < rate
    if lost { names.insert("sequence.gap") }
    return lost
  }

  private mutating func write(_ bytes: [UInt8]) {
    var frame = [UInt8]()
    // Messages stay far below the size limit of a packet.
    try! writer.write(Content(bytes), from: 0, count: bytes.count, seq: 0, ack: 0, flags: [], change: nil, to: &frame)
    output.append(GeneratedPacket(microsecond: clock, bytes: frame, originalLength: frame.count))
  }

  static func big<T: FixedWidthInteger>(_ value: T) -> [UInt8] {
    withUnsafeBytes(of: value.bigEndian) { Array($0) }
  }

  private struct Field {
    var id: UInt16
    var length: UInt16
    var enterprise: UInt32?
    init(_ id: UInt16, _ length: UInt16, _ enterprise: UInt32? = nil) {
      (self.id, self.length, self.enterprise) = (id, length, enterprise)
    }
    var bytes: [UInt8] {
      FlowExporter.big(id | (enterprise == nil ? 0 : 0x8000)) + FlowExporter.big(length)
        + (enterprise.map { FlowExporter.big($0) } ?? [])
    }
  }

  private var counterSize: UInt16 { settings.shortCounters == true ? 4 : 8 }

  /// Fields of the records about IPv4 (template 256) or IPv6 (template 257).
  private func fields(v6: Bool) -> [Field] {
    let ipfix = settings.format == .ipfix
    var fields = v6 ? [Field(27, 16), Field(28, 16)] : [Field(8, 4), Field(12, 4)]
    fields += [
      Field(7, 2), Field(11, 2), Field(4, 1), Field(5, 1), Field(6, ipfix ? 2 : 1),
      Field(2, counterSize), Field(1, counterSize),
    ]
    fields += ipfix ? [Field(152, 8), Field(153, 8), Field(136, 1)] : [Field(22, 4), Field(21, 4)]
    fields += [Field(10, 4), Field(14, 4)]
    if settings.bidirectional == true {
      fields += [Field(2, counterSize, 29305), Field(1, counterSize, 29305), Field(6, 2, 29305)]
    }
    if settings.applicationNames == true { fields.append(Field(96, 65535)) }
    return fields
  }

  private func data(_ entry: Entry) -> [UInt8] {
    let record = entry.record
    func counter(_ value: UInt64) -> [UInt8] {
      counterSize == 4 ? Self.big(UInt32(truncatingIfNeeded: value)) : Self.big(value)
    }
    var bytes = entry.sourceBytes + entry.targetBytes
    bytes += Self.big(record.sourcePort) + Self.big(record.destinationPort)
    bytes += [record.protocol, record.tos]
    if settings.format == .ipfix {
      bytes += Self.big(UInt16(record.tcpFlags))
      bytes += counter(record.packets) + counter(record.octets)
      bytes += Self.big(record.firstMillisecond) + Self.big(record.lastMillisecond) + [record.endReason]
    } else {
      bytes += [record.tcpFlags] + counter(record.packets) + counter(record.octets)
      bytes += Self.big(uptime(record.firstMillisecond)) + Self.big(uptime(record.lastMillisecond))
    }
    bytes += Self.big(UInt32(record.input)) + Self.big(UInt32(record.output))
    if let reverse = record.reverse {
      bytes += counter(reverse.packets) + counter(reverse.octets) + Self.big(UInt16(reverse.tcpFlags))
    }
    if let name = record.application { bytes += variable(name, long: record.protocol == 17) }
    return bytes
  }

  /// RFC 7011 section 7 also allows the long form for short values.
  private func variable(_ text: String, long: Bool) -> [UInt8] {
    let size = text.utf8.count
    return (long ? [255] + Self.big(UInt16(size)) : [UInt8(size)]) + Array(text.utf8)
  }

  private func uptime(_ millisecond: UInt64) -> UInt32 {
    UInt32(truncatingIfNeeded: millisecond - epoch * 1000 + Self.uptime)
  }

  private func set(_ id: UInt16, _ body: [UInt8]) -> [UInt8] {
    let padding = (4 - body.count % 4) % 4
    return Self.big(id) + Self.big(UInt16(4 + body.count + padding)) + body + Array(repeating: 0, count: padding)
  }

  private func template(_ id: UInt16, _ fields: [Field], scope: Int = 0) -> [UInt8] {
    let bytes = fields.flatMap(\.bytes)
    guard scope > 0 else { return Self.big(id) + Self.big(UInt16(fields.count)) + bytes }
    if settings.format == .ipfix {
      return Self.big(id) + Self.big(UInt16(fields.count)) + Self.big(UInt16(scope)) + bytes
    }
    return Self.big(id) + Self.big(UInt16(4 * scope)) + Self.big(UInt16(4 * (fields.count - scope))) + bytes
  }

  /// The option templates with their fields. The first field is the scope.
  private var optionTemplates: [(UInt16, [Field])] {
    settings.format == .ipfix
      ? [
        (258, [Field(302, 2), Field(304, 2), Field(305, 4), Field(306, 4)]),
        (259, [Field(10, 4), Field(82, 8), Field(83, 24)]),
        (260, [Field(149, 4), Field(41, 8), Field(40, 8), Field(42, 8)]),
      ]
      : [
        (258, [Field(1, 4), Field(34, 4), Field(35, 1)]),
        (259, [Field(2, 4), Field(82, 8), Field(83, 24)]),
        (260, [Field(1, 4), Field(41, 4), Field(40, 4), Field(42, 4)]),
      ]
  }

  private var domain: UInt32 { settings.domain ?? 1 }

  private func optionSets() -> [(bytes: [UInt8], records: Int)] {
    let distance = UInt32(settings.sampling ?? 1)
    let ipfix = settings.format == .ipfix
    let sampling =
      ipfix
      ? Self.big(UInt16(1)) + Self.big(UInt16(1)) + Self.big(UInt32(1)) + Self.big(distance - 1)
      : Self.big(domain) + Self.big(distance) + [1]
    func fixed(_ text: String, _ size: Int) -> [UInt8] {
      Array(text.utf8) + Array(repeating: 0, count: size - text.utf8.count)
    }
    let interfaces = [(1, "eth0", "Clients"), (2, "eth1", "Servers")].flatMap { number, name, description in
      Self.big(UInt32(number)) + fixed(name, 8) + fixed(description, 24)
    }
    // Totals without the message that carries them.
    let statistics =
      ipfix
      ? Self.big(domain) + Self.big(UInt64(messageCount)) + Self.big(octetCount) + Self.big(UInt64(flowCount))
      : Self.big(domain) + Self.big(messageCount) + Self.big(UInt32(truncatingIfNeeded: octetCount))
        + Self.big(flowCount)
    return [(set(258, sampling), 1), (set(259, interfaces), 2), (set(260, statistics), 1)]
  }

  /// Sends waiting records, and templates when they are due.
  private mutating func send() {
    let format = settings.format
    if format != .netflow5, clock >= nextTemplate, !sentTemplate || settings.transport != .tcp && settings.container != .messages {
      let ipfix = format == .ipfix
      if sentTemplate { names.insert("template.repeated") }
      if !sentTemplate, settings.firstTemplateSeconds ?? 0 > 0, flowCount > 0 { names.insert("template.late") }
      names.insert("template.data")
      let both = template(256, fields(v6: false)) + template(257, fields(v6: true))
      var sets = [(bytes: set(ipfix ? 2 : 0, both), records: ipfix ? 0 : 2)]
      if settings.optionRecords == true {
        names.formUnion(["template.options", "record.sampling", "record.interfaces", "record.statistics"])
        let options = optionTemplates.map { template($0.0, $0.1, scope: 1) }
        // NetFlow 9 collectors expect one option template per set.
        sets += ipfix ? [(set(3, options.flatMap { $0 }), 0)] : options.map { (set(1, $0), 1) }
        sets += optionSets()
      }
      if message(sets, records: []) { hasTemplate = true }
      sentTemplate = true
      nextTemplate = clock + (settings.templateSeconds ?? 60) * 1_000_000
    }
    guard !waiting.isEmpty else { return }
    let entries = waiting
    waiting = []
    waitingBytes = 0
    for entry in entries {
      if format == .ipfix { names.insert(["", "end.idle", "end.active", "end.detected", "end.forced", "end.resources"][Int(entry.record.endReason)]) }
      names.insert(entry.sourceBytes.count == 4 ? "family.ipv4" : "family.ipv6")
    }
    if settings.sampling ?? 1 > 1 { names.insert("sampling.count") }
    if format == .netflow5 {
      message([(entries.flatMap(record5), entries.count)], records: entries.map(\.record))
      return
    }
    if settings.shortCounters == true { names.insert("field.short") }
    if settings.bidirectional == true { names.formUnion(["field.enterprise", "record.bidirectional"]) }
    if settings.applicationNames == true { names.insert("field.variable") }
    var sets = [(bytes: [UInt8], records: Int)]()
    var records = [ExportedRecord]()
    for (id, size) in [(UInt16(256), 4), (257, 16)] {
      let mine = entries.filter { $0.sourceBytes.count == size }
      guard !mine.isEmpty else { continue }
      let body = mine.flatMap(data)
      if body.count % 4 != 0 { names.insert("set.padded") }
      if settings.applicationNames == true, mine.contains(where: { $0.record.protocol == 17 }) {
        names.insert("field.variable-long")
      }
      sets.append((set(id, body), mine.count))
      records += mine.map(\.record)
    }
    message(sets, records: records)
  }

  private func record5(_ entry: Entry) -> [UInt8] {
    let record = entry.record
    var bytes = entry.sourceBytes + entry.targetBytes + [10, 255, 0, UInt8(truncatingIfNeeded: record.output)]
    bytes += Self.big(record.input) + Self.big(record.output)
    bytes += Self.big(UInt32(truncatingIfNeeded: record.packets))
    bytes += Self.big(UInt32(truncatingIfNeeded: record.octets))
    bytes += Self.big(uptime(record.firstMillisecond)) + Self.big(uptime(record.lastMillisecond))
    bytes += Self.big(record.sourcePort) + Self.big(record.destinationPort)
    bytes += [0, record.tcpFlags, record.protocol, record.tos]
    // Private AS numbers and the length of each network.
    bytes += Self.big(64512 + record.input) + Self.big(64512 + record.output) + [24, 24, 0, 0]
    return bytes
  }

  /// Returns whether the message arrives.
  @discardableResult
  private mutating func message(_ sets: [(bytes: [UInt8], records: Int)], records: [ExportedRecord]) -> Bool {
    let count = sets.reduce(0) { $0 + $1.records }
    let body = sets.flatMap(\.bytes)
    let seconds = UInt32(truncatingIfNeeded: epoch + clock / 1_000_000)
    var bytes: [UInt8]
    switch settings.format {
    case .netflow5:
      let sampling = settings.sampling.map { $0 > 1 ? 0x4000 | UInt16($0) : 0 } ?? 0
      bytes = [0, 5] + Self.big(UInt16(count)) + Self.big(uptime(epoch * 1000 + clock / 1000))
      bytes += Self.big(seconds) + Self.big(UInt32(clock % 1_000_000 * 1000)) + Self.big(flowCount)
      bytes += [0, UInt8(truncatingIfNeeded: domain)] + Self.big(sampling)
    case .netflow9:
      bytes = [0, 9] + Self.big(UInt16(count)) + Self.big(uptime(epoch * 1000 + clock / 1000))
      bytes += Self.big(seconds) + Self.big(messageCount) + Self.big(domain)
    case .ipfix:
      bytes = [0, 10] + Self.big(UInt16(16 + body.count)) + Self.big(seconds) + Self.big(recordCount)
      bytes += Self.big(domain)
    case .sflow: preconditionFailure("the agent writes these messages")
    }
    bytes += body
    let lost = isLost()
    messageCount &+= 1
    octetCount += UInt64(bytes.count)
    recordCount &+= UInt32(count)
    flowCount &+= UInt32(records.count)
    summary.messages += 1
    summary.lostMessages += lost ? 1 : 0
    summary.records += records.count
    exported += records.map { record in
      var record = record
      record.exportMicrosecond = clock
      if settings.format != .ipfix { record.endReason = 0 }
      if lost { record.lost = true }
      if !lost, !hasTemplate, settings.format != .netflow5 { record.unread = true }
      return record
    }
    guard !lost else { return false }
    if settings.container == .messages {
      output.append(GeneratedPacket(microsecond: clock, bytes: bytes, originalLength: bytes.count))
    } else if settings.transport == .tcp {
      session.append((clock, bytes))
    } else {
      write(bytes)
    }
    return true
  }

  /// One connection carries every message, and withdraws the templates at the end.
  private mutating func sendSession() throws {
    names.insert("template.withdrawn")
    var sets = [(set(2, Self.big(UInt16(2)) + Self.big(UInt16(0))), 0)]
    if settings.optionRecords == true { sets.append((set(3, Self.big(UInt16(3)) + Self.big(UInt16(0))), 0)) }
    message(sets, records: [])
    var conversation = Conversation(.tcp, serverPort: Self.port(settings))
    var time: UInt64 = 0
    for message in session {
      conversation.messages.append(
        Message(fromServer: false, Content(message.bytes), pause: message.time - time))
      time = message.time
    }
    session = []
    let flow = ReadyFlow(
      name: "export", start: 0, client: from, server: to, clientPort: 50_000, roundTrip: 500,
      conversation: conversation, clientSequence: 1000, serverSequence: 5000)
    var (packets, _) = try flow.packets()
    var client = FrameWriter(from: from, port: 50_000, to: to, port: Self.port(settings), tcp: true)
    var server = FrameWriter(from: to, port: Self.port(settings), to: from, port: 50_000, tcp: true)
    while let step = packets.next() {
      var frame = [UInt8]()
      let content = step.message >= 0 ? conversation.messages[step.message].content : nil
      func write(_ writer: inout FrameWriter) throws {
        try writer.write(
          content, from: step.offset, count: step.length, seq: step.seq, ack: step.ack, flags: step.flags,
          change: nil, to: &frame)
      }
      if step.fromServer { try write(&server) } else { try write(&client) }
      output.append(GeneratedPacket(microsecond: step.time, bytes: frame, originalLength: frame.count))
    }
  }
}
