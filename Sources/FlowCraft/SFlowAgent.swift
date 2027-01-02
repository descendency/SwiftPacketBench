import PacketCraft

/// One sampled packet, or the counters of one source, as a collector should read it.
public struct SampledRecord: Codable, Equatable, Sendable {
  public enum Kind: String, Codable, Sendable { case packet, counters }
  public var kind: Kind
  /// Names follow the registry of IPFIX where it has one.
  public var fields: [String: String]
  public var exportMicrosecond: UInt64
  /// The datagram with this sample never arrived.
  public var lost: Bool?
}

/// A switch that sends random packets and its counters with sFlow version 5.
struct SFlowAgent {
  struct Datagram {
    var bytes: [UInt8]
    var records: [SampledRecord]
  }
  /// What the agent keeps for each interface.
  private struct Port {
    var inOctets: UInt64 = 0
    var outOctets: UInt64 = 0
    var inPackets: [UInt32] = [0, 0, 0]
    var outPackets: [UInt32] = [0, 0, 0]
    /// The packets that could have been sampled.
    var pool: UInt32 = 0
    /// The packets until the next sample.
    var skip = 0
    var samples: UInt32 = 0
    var polls: UInt32 = 0
  }

  let settings: ExportSettings
  private let agent: HostAddress
  private(set) var names: Set<String> = ["format.sflow"]
  private var ports = [UInt32: Port]()
  private var nextPoll: UInt64
  private var polls: UInt32 = 0
  private var second: UInt64 = 0
  private var clock: UInt64 = 0
  private var waiting = [(bytes: [UInt8], record: SampledRecord)]()
  private var waitingBytes = 0
  private var sequence: UInt32 = 0
  private var rng = FixtureRandom(seed: 0x5f10)
  /// Complete datagrams with their time.
  var ready = [(time: UInt64, datagram: Datagram)]()

  init(_ settings: ExportSettings, agent: HostAddress) {
    self.settings = settings
    self.agent = agent
    nextPoll = (settings.counterSeconds ?? 20) * 1_000_000
    if agent.isIPv6 { names.insert("agent.ipv6") }
  }

  private var rate: Int { settings.sampling ?? 1 }

  /// The distance is random, so that a pattern in the traffic cannot hide (section 3.1 of the specification).
  private mutating func distance() -> Int {
    rate == 1 ? 1 : 1 + Int(rng.next() % UInt64(2 * rate - 1))
  }

  // MARK: Packets

  mutating func observe(_ packet: GeneratedPacket, input: UInt32, output: UInt32) {
    advance(to: packet.microsecond)
    let bytes = packet.bytes
    // Frames without their checksum, which hosts do not capture.
    let length = UInt64(packet.originalLength + 4)
    let isBroadcast = bytes[0..<6].allSatisfy { $0 == 255 }
    let kind = isBroadcast ? 2 : bytes[0] & 1 == 1 ? 1 : 0
    var port = ports[input] ?? Port()
    if port.pool == 0 { port.skip = distance() }
    port.inOctets += length
    port.inPackets[kind] += 1
    port.pool += 1
    port.skip -= 1
    let isSampled = port.skip == 0
    if isSampled {
      port.skip = distance()
      port.samples += 1
    }
    ports[input] = port
    if kind == 0 {
      ports[output, default: Port()].outOctets += length
      ports[output]!.outPackets[0] += 1
    }
    if isSampled { sample(packet, input, kind == 0 ? output : nil, port) }
  }

  private mutating func sample(_ packet: GeneratedPacket, _ input: UInt32, _ output: UInt32?, _ port: Port) {
    let bytes = packet.bytes
    let v6 = bytes[12] == 0x86
    let header = v6 ? 54 : 34
    func word(_ place: Int) -> UInt32 {
      place + 1 < bytes.count ? UInt32(bytes[place]) << 8 | UInt32(bytes[place + 1]) : 0
    }
    let source = Array(v6 ? bytes[22..<38] : bytes[26..<30])
    let target = Array(v6 ? bytes[38..<54] : bytes[30..<34])
    let proto = v6 ? bytes[20] : bytes[23]
    let service = v6 ? bytes[14] << 4 | bytes[15] >> 4 : bytes[15]
    let octets = v6 ? 40 + word(18) : word(16)
    let isLater = !v6 && word(20) & 0x1fff != 0
    let hasPorts = !isLater && (proto == 6 || proto == 17)
    let (from, to) = hasPorts ? (word(header), word(header + 2)) : (0, 0)
    let flags = proto == 6 && !isLater && bytes.count > header + 13 ? bytes[header + 13] : 0
    let length = UInt32(packet.originalLength + 4)
    if !v6, word(20) & 0x3fff != 0 { names.insert("packet.fragment") }
    names.formUnion(["sample.flow", v6 ? "family.ipv6" : "family.ipv4"])
    if rate > 1 { names.insert("sampling.random") }
    if output == nil { names.insert("output.multiple") }

    var fields = [
      "source": FlowExporter.text(source), "destination": FlowExporter.text(target), "sourcePort": "\(from)",
      "destinationPort": "\(to)", "protocol": "\(proto)", "tos": "\(service)", "octets": "\(octets)",
      "frameLength": "\(length)", "input": "\(input)", "samplePool": "\(port.pool)", "sampling": "\(rate)",
      "sourceMacAddress": Self.card(bytes[6..<12]), "destinationMacAddress": Self.card(bytes[0..<6]),
    ]
    if proto == 6 { fields["tcpFlags"] = "\(flags)" }
    if let output { fields["output"] = "\(output)" } else { fields["outputCount"] = "0" }

    var records = [[UInt8]]()
    let headerBytes = settings.headerBytes ?? 128
    if headerBytes > 0 {
      names.insert("packet.header")
      records.append(Self.record(1, Self.words(1, length, 4) + Self.opaque(Array(bytes.prefix(headerBytes)))))
    }
    if settings.packetFields == true || headerBytes == 0 {
      names.formUnion(["packet.ethernet", v6 ? "packet.ipv6" : "packet.ipv4"])
      records.append(
        Self.record(
          2, Self.words(length) + bytes[6..<12] + [0, 0] + bytes[0..<6] + [0, 0] + Self.words(word(12))))
      records.append(
        Self.record(
          v6 ? 4 : 3,
          Self.words(octets, UInt32(proto)) + source + target + Self.words(from, to, UInt32(flags), UInt32(service))))
    }
    if settings.extendedRecords == true {
      let out = output ?? 0
      let hop: [UInt8] = v6 ? [0xfd, 0] + Array(repeating: 0, count: 13) + [UInt8(out)] : [10, 255, 0, UInt8(out)]
      let address = Self.words(v6 ? 2 : 1) + hop
      let length: UInt32 = v6 ? 64 : 24
      let family = v6 ? "IPv6" : "IPv4"
      names.formUnion(["path.switch", "path.router", "path.gateway", "path.user"])
      records.append(Self.record(1001, Self.words(1, 0, 2, 5)))
      records.append(Self.record(1002, address + Self.words(length, length)))
      let path = Self.words(2, 2, 2, 64_512 + out, 65_000, 1, 2, 65_001, 65_002)
      records.append(
        Self.record(
          1003, address + Self.words(64_512, 64_512 + input, 64_999) + path + Self.words(1, 64_512 << 16 | 100, 150)))
      let user = "port\(input)"
      records.append(Self.record(1004, Self.words(106) + Self.text(user) + Self.words(106) + Self.text("")))
      fields.merge([
        "vlanId": "1", "postVlanId": "2", "ipNextHop\(family)Address": FlowExporter.text(hop),
        "source\(family)PrefixLength": "\(length)", "destination\(family)PrefixLength": "\(length)",
        "bgpNextHop\(family)Address": FlowExporter.text(hop), "bgpSourceAsNumber": "\(64_512 + input)",
        "bgpDestinationAsNumber": "65002", "sourceUser": user,
      ]) { $1 }
      if hasPorts, proto == 6, from == 80 || to == 80 {
        names.insert("path.url")
        records.append(
          Self.record(1005, Self.words(from == 80 ? 1 : 2) + Self.text("GET / HTTP/1.1") + Self.text("www.example.test")))
        fields["url"] = "GET / HTTP/1.1"
        fields["host"] = "www.example.test"
      }
    }
    let isExpanded = settings.expandedSamples == true
    if isExpanded { names.insert("sample.expanded") }
    let places =
      isExpanded
      ? Self.words(0, input, output == nil ? 2 : 0, output ?? 0) : Self.words(input, output ?? 2 << 30)
    add(
      isExpanded ? 3 : 1,
      Self.words(port.samples) + sourceID(0, input) + Self.words(UInt32(rate), port.pool, 0) + places
        + Self.words(UInt32(records.count)) + records.flatMap { $0 }, .packet, fields)
  }

  private func sourceID(_ type: UInt32, _ index: UInt32) -> [UInt8] {
    settings.expandedSamples == true ? Self.words(type, index) : Self.words(type << 24 | index)
  }

  // MARK: Counters

  private mutating func poll() {
    names.formUnion(["sample.counters", "counters.interface"])
    func send(_ type: UInt32, _ index: UInt32, _ count: UInt32, _ records: [[UInt8]], _ fields: [String: String]) {
      add(
        settings.expandedSamples == true ? 4 : 2,
        Self.words(count) + sourceID(type, index) + Self.words(UInt32(records.count)) + records.flatMap { $0 },
        .counters, fields.merging(["sourceType": "\(type)", "sourceIndex": "\(index)"]) { $1 })
    }
    for (number, var port) in ports.sorted(by: { $0.key < $1.key }) {
      port.polls += 1
      ports[number] = port
      let (inside, outside) = (port.inPackets, port.outPackets)
      var bytes = Self.words(number, 6) + Self.long(1_000_000_000) + Self.words(1, 3) + Self.long(port.inOctets)
      bytes += Self.words(inside[0], inside[1], inside[2], 0, 0, 0) + Self.long(port.outOctets)
      bytes += Self.words(outside[0], outside[1], outside[2], 0, 0, 0)
      var records = [Self.record(1, bytes)]
      var fields = [
        "interface": "\(number)", "speed": "1000000000", "inOctets": "\(port.inOctets)", "outOctets": "\(port.outOctets)",
        "inUnicast": "\(inside[0])", "inMulticast": "\(inside[1])", "inBroadcast": "\(inside[2])",
        "outUnicast": "\(outside[0])",
      ]
      if settings.extendedRecords == true {
        names.formUnion(["counters.ethernet", "counters.port-name"])
        // Every counter has another value, which shows whether a reader keeps their order.
        records.append(Self.record(2, (1...13).flatMap { Self.words($0) }))
        records.append(Self.record(1005, Self.text("eth\(number - 1)")))
        fields["name"] = "eth\(number - 1)"
        fields["dot3StatsFCSErrors"] = "2"
        fields["dot3StatsSymbolErrors"] = "13"
      }
      send(0, number, port.polls, records, fields)
    }
    guard settings.extendedRecords == true else { return }
    names.formUnion(["counters.vlan", "counters.processor"])
    polls += 1
    let octets = ports.values.reduce(0) { $0 + $1.inOctets }
    let counts = (0..<3).map { kind in ports.values.reduce(0) { $0 + $1.inPackets[kind] } }
    send(
      1, 1, polls, [Self.record(5, Self.words(1) + Self.long(octets) + Self.words(counts[0], counts[1], counts[2], 0))],
      ["vlan": "1", "octets": "\(octets)", "unicast": "\(counts[0])", "multicast": "\(counts[1])", "broadcast": "\(counts[2])"])
    // An agent can say that it does not know a load.
    send(
      2, 1, polls, [Self.record(1001, Self.words(1250, 1000, .max) + Self.long(8 << 30) + Self.long(5 << 30))],
      ["load5Seconds": "12.5", "load1Minute": "10.0", "totalMemory": "\(8 << 30 as UInt64)", "freeMemory": "\(5 << 30 as UInt64)"])
  }

  // MARK: Datagrams

  /// A sample waits for at most a second.
  private mutating func advance(to time: UInt64) {
    while second < time / 1_000_000 {
      guard !waiting.isEmpty || !ports.isEmpty else {
        second = time / 1_000_000
        while nextPoll <= time { nextPoll += (settings.counterSeconds ?? 20) * 1_000_000 }
        break
      }
      second += 1
      clock = second * 1_000_000
      if clock >= nextPoll {
        poll()
        nextPoll += (settings.counterSeconds ?? 20) * 1_000_000
      }
      send()
    }
    clock = time
  }

  mutating func finish() { send() }

  private mutating func add(_ format: UInt32, _ body: [UInt8], _ kind: SampledRecord.Kind, _ fields: [String: String]) {
    let bytes = Self.record(format, body)
    if waitingBytes + bytes.count > 1400 { send() }
    waiting.append((bytes, SampledRecord(kind: kind, fields: fields, exportMicrosecond: 0)))
    waitingBytes += bytes.count
  }

  private mutating func send() {
    guard !waiting.isEmpty else { return }
    sequence += 1
    var bytes = Self.words(5, agent.isIPv6 ? 2 : 1) + agent.bytes
    let uptime = UInt32(truncatingIfNeeded: FlowExporter.uptime + clock / 1000)
    bytes += Self.words(settings.domain ?? 1, sequence, uptime, UInt32(waiting.count))
    bytes += waiting.flatMap(\.bytes)
    let records = waiting.map { item in
      var record = item.record
      record.exportMicrosecond = clock
      return record
    }
    ready.append((clock, Datagram(bytes: bytes, records: records)))
    waiting = []
    waitingBytes = 0
  }

  // MARK: XDR (RFC 4506)

  private static func words(_ values: UInt32...) -> [UInt8] { values.flatMap { FlowExporter.big($0) } }
  private static func long(_ value: UInt64) -> [UInt8] { FlowExporter.big(value) }
  private static func opaque(_ bytes: [UInt8]) -> [UInt8] {
    words(UInt32(bytes.count)) + bytes + Array(repeating: 0, count: (4 - bytes.count % 4) % 4)
  }
  private static func text(_ text: String) -> [UInt8] { opaque(Array(text.utf8)) }
  private static func record(_ format: UInt32, _ body: [UInt8]) -> [UInt8] { words(format) + opaque(body) }

  private static func card(_ bytes: ArraySlice<UInt8>) -> String {
    bytes.map { ($0 < 16 ? "0" : "") + String($0, radix: 16) }.joined(separator: ":")
  }
}
