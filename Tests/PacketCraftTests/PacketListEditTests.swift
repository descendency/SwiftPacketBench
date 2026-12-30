import BenchScenarios
import Foundation
import PacketCraft
import SwiftPacket
import Testing

@Test(arguments: [false, true])
func editConversation(ipv6: Bool) async throws {
  var tcp =
    ipv6
    ? TCPConversation(
      Ether() / IP6(), clientPort: 51001, serverPort: 7000, clientSequence: .max - 3)
    : TCPConversation(
      Ether() / IP4(), clientPort: 51001, serverPort: 7000, clientSequence: .max - 3)
  var capture = Capture()
  try capture.append(Ether() / IP4() / .udp(src: 51000, dst: 7001) / Data([1]))
  for event in [
    TCPConversation.Event.open, .transfer(.client, Data([1, 2, 3])),
    .transfer(.server, Data([4, 5])), .transfer(.client, Data([6])), .close(.client),
  ] {
    for record in try tcp.step(event) { try capture.append(raw: record.data) }
  }
  let original = try await PacketList(data: capture.data)
  #expect(original.sessions.count == 2)
  #expect(original.containing(.udp).entries.count == 1)
  #expect(throws: CraftError.self) { try original.replacingTCPData(at: 1, with: Data([1])) }
  #expect(throws: CraftError.self) {
    try original.filter("tcp and src port 51001").replacingTCPData(at: 4, with: Data([1]))
  }
  for payload in [Data([9]), Data(repeating: 10, count: 1024)] {
    let changed = try original.replacingTCPData(at: 4, with: payload)
    #expect(changed.entries[0].record == original.entries[0].record)
    #expect(changed.entries.allSatisfy { $0.packet.isTransportChecksumValid == true })
    let chunks = try #require(changed.follow(1))
    #expect(chunks.allSatisfy { $0.gap == 0 })
    #expect(chunks.filter { !$0.reverse }.flatMap { $0.data } == Array(payload) + [6])
    let restored = try changed.replacingTCPData(at: 4, with: Data([1, 2, 3]))
    #expect(restored.entries.map(\.record) == original.entries.map(\.record))
  }
}

@Test func applicationUnits() throws {
  for n in [0, 12, 13, 268, 269, 1024] {
    let body = Data(repeating: 7, count: n)
    let coap = CoAPMessage(
      type: 0, code: 1, messageID: 501, token: Data([1]),
      options: [.init(UInt16(n), body), .init(UInt16(n), Data())], payload: Data([255]))
    #expect(try CoAPMessage(wire: coap.encoded()) == coap)
    let frames = MQTTFrames([.init(type: 3, body: body), .init(type: 12)])
    #expect(try MQTTFrames(wire: frames.encoded()) == frames)
    let some = SomeIPMessage(service: 3, method: 4, client: 5, session: 6, payload: body)
    #expect(try SomeIPMessage(wire: some.encoded()) == some)
    #expect(throws: CraftError.self) { try SomeIPMessage(wire: some.encoded().dropLast()) }
  }
  for input: [UInt8] in [
    [64, 1, 0, 0, 255], [64, 1, 0, 0, 240], [64, 1, 0, 0, 14, 1], [73, 1, 0, 0],
  ] {
    #expect(throws: CraftError.self) { try CoAPMessage(wire: Data(input)) }
  }
  for input: [UInt8] in [[192, 1, 0], [192, 128, 0], [48, 128, 128, 128, 128, 0], [48, 3, 0]] {
    #expect(throws: CraftError.self) { try MQTTFrames(wire: Data(input)) }
  }
}

@Test func mixedInterfaces() async throws {
  let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
  defer { try? FileManager.default.removeItem(at: folder) }
  let source = folder.appendingPathComponent("source.pcapng")
  let output = folder.appendingPathComponent("output.pcapng")
  let writer = try CaptureFileWriter(
    url: source, linkType: .ethernet, format: .pcapng,
    timestampPrecision: .nanosecond, exclusive: true)
  let second = try writer.addInterface(linkType: .raw)
  for i in [UInt32(0), second, 0] {
    let data = Data([1, 2, 3])
    let info = CaptureInfo(
      timestampNanoseconds: 123_456_789, captureLength: 3,
      originalLength: 8, comment: "test", direction: .inbound)
    try writer.write(
      CapturedPacket(data: data, info: info, linkType: i == 0 ? .ethernet : .raw), interfaceID: i)
  }
  try writer.flush()
  writer.close()
  let list = try await PacketList(data: Data(contentsOf: source))
  try list.write(to: output)
  #expect(throws: (any Error).self) { try list.write(to: output) }
  #expect(throws: CraftError.self) { try list.write(to: folder.appendingPathComponent("bad.pcap")) }
  let copy = try await PacketList(data: Data(contentsOf: output))
  #expect(copy.entries.count == 3)
  #expect(copy.entries.map(\.record) == list.entries.map(\.record))
}

@Test func reassemblePacketList() async throws {
  var capture = Capture()
  let payload = Data(repeating: 11, count: 3400)
  try capture.append(Ether() / IP4() / .udp(src: 50100, dst: 7010) / payload)
  try capture.append(Ether() / IP6() / .udp(src: 50101, dst: 7011) / payload)
  let list = try await PacketList(data: capture.data)
  let pieces = try list.fragmented(mtu: 1280)
  #expect(pieces.entries.count == 6)
  let result = pieces.defragmented()
  #expect(result.completed == 2)
  #expect(result.fragments == 6)
  #expect(result.pending == 0)
  #expect(result.packets.entries.map(\.index) == [2, 5])
  for entry in result.packets.entries {
    #expect(entry.record.linkType == .raw)
    #expect(entry.packet.layer(UDP.self)?.payload == payload)
    #expect(entry.packet.isTransportChecksumValid == true)
  }
}

@Test(arguments: EnterpriseStream.allCases)
func applicationReassembly(_ service: EnterpriseStream) async throws {
  var profile = EnterpriseProfile()
  profile.services = [try #require(Scenario.Service(rawValue: service.rawValue))]
  let capture = try Workload(enterpriseSessions: 2, profile: profile).capture
  let packets = try await PacketList(data: capture.data)
  let format = try #require(StreamFormat(rawValue: service.rawValue))
  for group in packets.containing(.tcp).sessions {
    let index = try #require(group.packets.entries.first?.index)
    let messages = try packets.messages(at: index, as: format)
    let count = try service.flights(session: 0).count + (service == .http2 ? 1 : 0)
    #expect(messages.count == count)
    #expect(messages.contains(where: { $0.reverse }))
    #expect(messages.contains(where: { !$0.reverse }))
  }
}

@Test func splitApplicationUnits() async throws {
  let query = try DNSQuery("example.test", id: 12).bytes()
  let dns = Data([0, UInt8(query.count)]) + query
  let mqtt = try MQTTFrames([.init(type: 3, body: Data(repeating: 7, count: 256)), .init(type: 12)])
    .encoded()
  for (format, wire) in [(StreamFormat.dns, dns + dns), (.mqtt, mqtt)] {
    var capture = Capture()
    var tcp = TCPConversation(Ether() / IP4(), clientPort: 50000, serverPort: 7000)
    for event in [
      TCPConversation.Event.open, .transfer(.client, Data(wire.prefix(1))),
      .transfer(.client, Data(wire.dropFirst())), .close(.client),
    ] {
      for record in try tcp.step(event) { try capture.append(raw: record.data) }
    }
    let list = try await PacketList(data: capture.data)
    let frames = try list.messages(at: 0, as: format)
    #expect(frames.count == 2)
    #expect(frames.map(\.length).reduce(0, +) == wire.count)
    let damaged = try list.replacingTCPData(at: 5, with: Data([255]))
    #expect(throws: (any Error).self) { try damaged.messages(at: 0, as: format) }
  }
}

@Test func checksumRepair() async throws {
  let original = try (Ether() / IP4() / .udp(src: 50123, dst: 9000) / Data([7, 9])).bytes()
  var broken = original
  broken[24] ^= 1
  broken[40] ^= 1
  var capture = Capture()
  try capture.append(raw: broken)
  let list = try await PacketList(data: capture.data)
  let before = list.audit()
  #expect(before.exact == 1)
  #expect(before.invalidNetwork == [0])
  #expect(before.invalidTransport == [0])
  let repaired = try list.repairingChecksums()
  #expect(repaired.entries.first?.record.data == original)
  #expect(list.entries.first?.record.data == broken)
  try capture.append(raw: broken, originalLength: broken.count + 2)
  let partial = try await PacketList(data: capture.data)
  #expect(throws: CraftError.self) { try partial.repairingChecksums() }
}

@Test func pairedApplications() async throws {
  var capture = Capture()
  let source = IP4()
  let destination = IP4(src: source.dst, dst: source.src)
  try capture.append(Ether() / source / .echo(id: 7, sequence: 9))
  try capture.append(Ether() / destination / .echo(id: 7, sequence: 9, reply: true))
  let token = Data([1, 2, 3, 4, 5, 6, 7, 8])
  let request = CoAPMessage(type: 0, code: 1, messageID: 127, token: token)
  let reply = CoAPMessage(type: 1, code: 69, messageID: 128, token: token)
  try capture.append(Ether() / source / .udp(src: 51000, dst: 5683) / request.encoded())
  try capture.append(Ether() / destination / .udp(src: 5683, dst: 51000) / reply.encoded())
  var some = SomeIPMessage(service: 12, method: 8, client: 1, session: 2)
  try capture.append(Ether() / source / .udp(src: 51001, dst: 30490) / some.encoded())
  some.messageType = 128
  try capture.append(Ether() / destination / .udp(src: 30490, dst: 51001) / some.encoded())
  var registry = DecoderRegistry.inspection
  registry.route(udpPort: 30490, to: ApplicationLayer<SomeIPMessage>.layerType)
  let list = try await PacketList(data: capture.data, registry: registry)
  #expect(list.exchanges.map(\.kind) == ["ICMPv4", "CoAP", "SOME/IP"])
}

@Test func scaledMerge() async throws {
  var capture = Capture()
  for time: UInt64 in [10, 13, 19] {
    try capture.append(raw: Data([UInt8(time)]), microseconds: time)
  }
  let a = try await PacketList(data: capture.data)
  let b = try a.retimed(start: 10000, numerator: 1, denominator: 2)
  let merged = try PacketList.merged([a, b])
  #expect(
    merged.entries.map { $0.record.info.timestampNanoseconds } == [
      10000, 10000, 11500, 13000, 14500, 19000,
    ])
  #expect(merged.entries.map { $0.record.info.interfaceID } == [0, 1, 1, 0, 1, 0])
  #expect(merged.entries.map(\.index) == Array(0..<6))
  #expect(throws: CraftError.timestampOverflow) { try a.retimed(start: .max) }
  #expect(throws: CraftError.timestampOverflow) { try a.retimed(start: 0, numerator: .max) }
  #expect(throws: CraftError.timestampOverflow) { try a.retimed(start: 0, denominator: 0) }
  let exact = try a.retimed(start: 10000, numerator: .max, denominator: .max)
  #expect(exact.entries.map(\.record) == a.entries.map(\.record))
}

@Test func headerSchemaValidation() throws {
  let data = Data([0, 0xa5] + Array(repeating: UInt8.max, count: 8))
  let layout = HeaderLayout(
    offset: 1,
    fields: [
      .init(name: "high", bits: 3), .init(name: "low", bits: 5), .init(name: "wide", bits: 64),
    ])
  #expect(try layout.decode(data) == ["high": 5, "low": 5, "wide": UInt64.max])
  for invalid in [
    HeaderLayout(offset: -1, fields: layout.fields),
    HeaderLayout(offset: .max, fields: layout.fields),
    HeaderLayout(offset: 2, fields: layout.fields),
    HeaderLayout(offset: 0, fields: [.init(name: "x", bits: 3)]),
    HeaderLayout(offset: 0, fields: [.init(name: "x", bits: 0)]),
    HeaderLayout(offset: 0, fields: [.init(name: "x", bits: 8), .init(name: "x", bits: 8)]),
    HeaderLayout(offset: 0, fields: [.init(name: "x", bits: 65)]),
  ] {
    #expect(throws: CraftError.self) { try invalid.decode(data) }
  }
}

@Test func portableCatalog() throws {
  let input =
    #"{"version":1,"source":"fixture","headers":{"sensor":{"complete":false,"fields":[{"name":"kind","bits":4},{"name":"size","bits":12}]}}}"#
  let catalog = try HeaderCatalog(data: Data(input.utf8))
  let header = try #require(catalog.headers["sensor"])
  let layout = header.layout(at: 1)
  let values = try layout.decode(Data([0, 0x23, 0x45, 0xff]))
  #expect(!header.complete)
  #expect(values == ["kind": 2, "size": 0x345])
  #expect(try layout.encode(values) == Data([0x23, 0x45]))
  #expect(throws: CraftError.self) { try layout.encode(["kind": 16, "size": 1]) }
  #expect(throws: CraftError.self) { try layout.encode(["kind": 1]) }
}

@Test func mixedByteOrderHeaders() throws {
  let layout = HeaderLayout(
    offset: 0,
    fields: [
      .init(name: "version", bits: 8), .init(name: "index", bits: 24, littleEndian: true),
      .init(name: "size", bits: 16), .init(name: "clock", bits: 64, littleEndian: true),
    ])
  let wire = Data([1, 3, 2, 1, 0, 10, 8, 7, 6, 5, 4, 3, 2, 1])
  var values: [String: UInt64] = [
    "version": 1, "index": 0x010203, "size": 10, "clock": 0x0102_0304_0506_0708,
  ]
  #expect(try layout.decode(wire) == values)
  #expect(try layout.encode(values) == wire)
  values["index"] = 1 << 24
  #expect(throws: CraftError.self) { try layout.encode(values) }
  let invalid = HeaderLayout(
    offset: 0,
    fields: [
      .init(name: "a", bits: 4), .init(name: "b", bits: 4, littleEndian: true),
    ])
  #expect(throws: CraftError.self) { try invalid.decode(wire) }
}

@Test func variableHeaderValues() throws {
  let layout = HeaderLayout(
    offset: 1,
    fields: [
      .init(name: "delta", bits: 16, littleEndian: true, signed: true),
      .init(name: "tag", bits: 16, binary: true),
      .init(name: "size", bits: 8),
      .init(name: "body", bits: 0, binary: true, lengthFrom: "size"),
      .init(name: "tail", bits: 64, signed: true),
    ])
  var values: [String: HeaderLayout.Value] = [
    "delta": .negative(-32768), "tag": .bytes(Data([0, 255])),
    "body": .bytes(Data([3, 0, 5])), "tail": .negative(.min),
  ]
  let encoded = try layout.encodeValues(values)
  #expect(encoded == Data([0, 128, 0, 255, 3, 3, 0, 5, 128, 0, 0, 0, 0, 0, 0, 0]))
  values["size"] = .unsigned(3)
  let packet = Data([1, 2]) + encoded
  #expect(try layout.decodeValues(packet.dropFirst()) == values)
  #expect(throws: CraftError.self) { try layout.decodeValues(packet.dropLast(2)) }
  values["body"] = .bytes(Data())
  #expect(throws: CraftError.self) { try layout.encodeValues(values) }
  values["size"] = nil
  #expect(try layout.encodeValues(values).count == 13)
  values["delta"] = .unsigned(32768)
  #expect(throws: CraftError.self) { try layout.encodeValues(values) }
  values["delta"] = .negative(-32769)
  #expect(throws: CraftError.self) { try layout.encodeValues(values) }
  let malformed = HeaderLayout(
    offset: 0, fields: [.init(name: "x", bits: 0, binary: true, lengthFrom: "missing")])
  #expect(throws: CraftError.self) { try malformed.decodeValues(Data()) }
}

@Test func portableConditionalHeader() throws {
  let layout = HeaderLayout(
    offset: 0,
    fields: [
      .init(name: "flags", bits: 8),
      .init(name: "size", bits: 16),
      .init(
        name: "tag", bits: 16, condition: .init(source: "flags", mask: 2, equals: 0, inverted: true)
      ),
      .init(name: "body", bits: 0, binary: true, lengthFrom: "size", lengthIncludes: 3),
    ])
  var fields: [String: HeaderLayout.Value] = ["flags": .unsigned(0), "body": .bytes(Data([1, 2]))]
  #expect(try layout.encodeValues(fields) == Data([0, 0, 5, 1, 2]))
  fields["tag"] = .unsigned(42)
  #expect(throws: CraftError.self) { try layout.encodeValues(fields) }
  fields["flags"] = .unsigned(3)
  let raw = Data([3, 0, 5, 0, 42, 1, 2])
  #expect(try layout.encodeValues(fields) == raw)
  fields["size"] = .unsigned(5)
  #expect(try layout.decodeValues(raw) == fields)
  #expect(throws: CraftError.self) { try layout.decodeValues(Data([0, 0, 2])) }
  #expect(throws: CraftError.self) { try layout.decodeValues(Data([3, 0, 3])) }
  let invalid = HeaderLayout(
    offset: 0,
    fields: [
      .init(name: "tag", bits: 8, condition: .init(source: "later", equals: 0)),
      .init(name: "later", bits: 8),
    ])
  #expect(throws: CraftError.self) { try invalid.decodeValues(raw) }
}

@Test func nestedAndCountedLayouts() throws {
  let item: [HeaderLayout.Field] = [
    .init(name: "n", bits: 16, littleEndian: true), .init(name: "flags", bits: 8),
  ]
  let layout = HeaderLayout(
    offset: 1,
    fields: [
      .init(name: "label", bits: 0, binary: true, nullTerminated: true),
      .init(name: "count", bits: 8),
      .init(name: "items", bits: 24, members: item, countFrom: "count"),
      .init(name: "extra", bits: 0, binary: true, remaining: true),
    ])
  let record = HeaderLayout.Value.record(["n": .unsigned(513), "flags": .unsigned(3)])
  var values: [String: HeaderLayout.Value] = [
    "label": .bytes(Data([65])), "items": .list([record, record]), "extra": .bytes(Data([0, 9])),
  ]
  let wire = Data([65, 0, 2, 1, 2, 3, 1, 2, 3, 0, 9])
  #expect(try layout.encodeValues(values) == wire)
  values["count"] = .unsigned(2)
  #expect(try layout.decodeValues(Data([99]) + wire) == values)
  values["count"] = .unsigned(1)
  #expect(throws: CraftError.self) { try layout.encodeValues(values) }
  #expect(throws: CraftError.self) { try layout.decodeValues(Data([0, 65, 0, 4, 1])) }
  #expect(throws: CraftError.self) { try layout.decodeValues(Data([0, 65])) }
  let tail = HeaderLayout(
    offset: 0, fields: [.init(name: "rows", bits: 24, members: item, remaining: true)])
  #expect(try tail.decodeValues(Data()) == ["rows": .list([])])
  #expect(throws: CraftError.self) { try tail.decodeValues(Data([1, 2])) }
  #expect(try tail.decodeValues(Data([1, 2, 3])) == ["rows": .list([record])])
  let invalid = HeaderLayout(offset: 0, fields: [.init(name: "row", bits: 16, members: item)])
  #expect(throws: CraftError.self) { try invalid.decodeValues(Data([1, 2])) }
}

@Test func scaledReadingsAndUUIDOrder() throws {
  let temp = HeaderLayout.Field(
    name: "temp", bits: 8, signed: true, scale: .init(factor: 0.5, offset: -10, unit: "C"))
  #expect(try temp.measurement(.negative(-10)) == -15)
  #expect(try temp.quantize(-15) == .negative(-10))
  #expect(try temp.quantize(-8.75) == .unsigned(2))
  #expect(throws: CraftError.self) { try temp.quantize(54) }
  #expect(throws: CraftError.self) { try temp.quantize(.nan) }
  let uuid = Data(0..<16)
  for order in [HeaderLayout.UUIDOrder.network, .mixed, .reversed] {
    let layout = HeaderLayout(
      offset: 0, fields: [.init(name: "id", bits: 128, binary: true, uuidOrder: order), temp])
    let values: [String: HeaderLayout.Value] = ["id": .bytes(uuid), "temp": .negative(-10)]
    let wire = try layout.encodeValues(values)
    if order == .mixed { #expect(Array(wire.prefix(9)) == [3, 2, 1, 0, 5, 4, 7, 6, 8]) }
    if order == .reversed { #expect(wire.first == 15) }
    #expect(try layout.decodeValues(wire) == values)
  }
}
