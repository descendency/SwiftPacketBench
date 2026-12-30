import BenchScenarios
import Foundation
import PacketCraft
import SwiftPacket

struct Inspector {
  private var registry = DecoderRegistry.inspection
  private var all: PacketList
  var selected: PacketList
  private var catalog: HeaderCatalog?
  private var records: RecordCatalog?
  private var recordOptions = [String: Int64]()
  private var history = [String]()
  static let help = """
    summary | list [count] | show INDEX | hex INDEX | pairs | matches | follow INDEX | loopback [udp|tcp] | audit | chart | csv
    bind udp|tcp|ip|ether NUMBER LAYER | bindings-reset | layers
    messages INDEX FORMAT | sessions | session INDEX | has LAYER | tcp-data INDEX BASE64
    catalog FILE | headers | header INDEX OFFSET NAME | measurements INDEX OFFSET NAME | check-headers INDEX [OFFSET]
    record-catalog FILE | records | record-options JSON | record INDEX OFFSET NAME [CONTEXT_JSON] | encode-record NAME JSON | probe-records FILE
    decode-stream INDEX tacacs|sasl|dfs|tls13 [SECRET_FILE] | probe-specifications FILE
    encode-header NAME JSON | fields INDEX LAYOUT_JSON | unit INDEX | replace INDEX JSON
    fragment MTU | defrag | repair | retime START_NS NUMERATOR DENOMINATOR
    diagram INDEX | graph | history | again NUMBER
    report NEW.html | filter BPF | where BPF | write NEW.pcap[ng] | write-if-any NEW.pcap[ng] | reset | help | quit
    """

  init(_ packets: PacketList) {
    all = packets.decoding(using: registry)
    selected = all
  }

  mutating func execute(_ command: String) throws -> String {
    let words = command.split(maxSplits: 1, whereSeparator: { $0.isWhitespace })
    let option = words.count == 2 ? String(words[1]) : ""
    if words.first == "history" {
      return history.enumerated().map { "\($0.offset + 1)  \($0.element)" }.joined(separator: "\n")
    }
    if words.first == "again" {
      guard let n = Int(option), n > 0, n <= history.count else {
        throw UsageError("Unknown history number")
      }
      return try execute(history[n - 1])
    }
    history.append(command)
    switch words.first {
    case "help": return Self.help
    case "layers":
      return DecoderRegistry.inspectionLayers.filter { registry.decoder(for: $0) != nil }
        .map(\.name).sorted().joined(separator: "\n")
    case "bindings-reset", "bind":
      if words.first == "bindings-reset" {
        registry = .inspection
      } else {
        let parts = option.split(separator: " ", maxSplits: 2)
        guard parts.count == 3, let number = UInt16(parts[1]),
          let layer = DecoderRegistry.inspectionLayers.first(where: {
            $0.name.lowercased() == parts[2].lowercased()
          }),
          registry.decoder(for: layer) != nil
        else { throw UsageError("Expected a route number and registered layer name") }
        switch parts[0] {
        case "udp": registry.route(udpPort: number, to: layer)
        case "tcp": registry.route(tcpPort: number, to: layer)
        case "ether": registry.route(etherType: EtherType(rawValue: number), to: layer)
        case "ip" where number <= 255:
          registry.route(ipProtocol: IPProtocol(rawValue: UInt8(number)), to: layer)
        default: throw UsageError("Expected udp, tcp, ether or ip with a valid number")
        }
      }
      all = all.decoding(using: registry)
      selected = selected.decoding(using: registry)
    case "catalog":
      let loaded = try HeaderCatalog(data: Data(contentsOf: URL(fileURLWithPath: option)))
      catalog = loaded
      return "\(loaded.headers.count) header layouts"
    case "headers":
      guard let catalog else { throw UsageError("Load a catalog first") }
      return catalog.headers.keys.sorted().joined(separator: "\n")
    case "record-catalog":
      let loaded = try RecordCatalog(data: Data(contentsOf: URL(fileURLWithPath: option)))
      records = loaded
      return "\(loaded.headers.count) record layouts, \(loaded.types.count) nested types"
    case "records":
      guard let records else { throw UsageError("Load a record catalog first") }
      return records.headers.keys.sorted().joined(separator: "\n")
    case "record-options":
      recordOptions = try JSONDecoder().decode([String: Int64].self, from: Data(option.utf8))
      return "\(recordOptions.count) record options"
    case "record":
      let args = option.split(separator: " ", maxSplits: 3)
      guard let records, args.count >= 3, let index = Int(args[0]), let offset = Int(args[1]),
        let definition = records.headers[String(args[2])],
        let entry = selected.entries.first(where: { $0.index == index })
      else { throw UsageError("Expected a loaded record catalog, index, byte offset and name") }
      let context =
        args.count == 4
        ? try JSONDecoder().decode([String: HeaderLayout.Value].self, from: Data(args[3].utf8))
        : [:]
      let decoded = try records.decode(
        String(args[2]), from: entry.record.data, at: offset, context: context,
        options: recordOptions)
      return try jsonString(
        RecordReport(
          complete: definition.complete, bytes: decoded.byteCount, fields: decoded.fields))
    case "encode-record":
      let args = option.split(separator: " ", maxSplits: 1)
      guard let records, args.count == 2, records.headers[String(args[0])] != nil else {
        throw UsageError("Expected a loaded record catalog, name and JSON field values")
      }
      let values = try JSONDecoder().decode(
        [String: HeaderLayout.Value].self, from: Data(args[1].utf8))
      return try records.encode(String(args[0]), values, options: recordOptions).map { String(format: "%02x", $0) }
        .joined()
    case "probe-records":
      guard let records else { throw UsageError("Load a record catalog first") }
      let probes = try JSONDecoder().decode(
        [RecordProbe].self, from: Data(contentsOf: URL(fileURLWithPath: option)))
      return try jsonString(probes.map { $0.run(records) })
    case "encode-header":
      let args = option.split(separator: " ", maxSplits: 1)
      guard args.count == 2, let definition = catalog?.headers[String(args[0])] else {
        throw UsageError("Expected a catalog name and JSON field values")
      }
      let values = try JSONDecoder().decode(
        [String: HeaderLayout.Value].self, from: Data(args[1].utf8))
      return try definition.layout().encodeValues(values).map { String(format: "%02x", $0) }
        .joined()
    case "header", "measurements", "check-headers":
      let args = option.split(separator: " ", maxSplits: 2)
      guard let catalog, let first = args.first, let index = Int(first),
        let entry = selected.entries.first(where: { $0.index == index })
      else {
        throw UsageError("Expected a loaded catalog and selected record")
      }
      if words.first == "check-headers" {
        guard args.count <= 2, let offset = Int(args.count == 2 ? args[1] : "0"), offset >= 0
        else { throw UsageError("Expected a record index and optional byte offset") }
        return try jsonString(
          catalog.headers.mapValues { try $0.layout(at: offset).decodeValues(entry.record.data) })
      }
      guard args.count == 3, let offset = Int(args[1]),
        let definition = catalog.headers[String(args[2])]
      else { throw UsageError("Expected a record index, byte offset and catalog name") }
      let values = try definition.layout(at: offset).decodeValues(entry.record.data)
      if words.first == "measurements" {
        struct Measurement: Encodable {
          let value: Double
          let unit: String
        }
        var report = [String: Measurement]()
        for field in definition.fields {
          if let scale = field.scale, let value = values[field.name] {
            report[field.name] = Measurement(value: try field.measurement(value), unit: scale.unit)
          }
        }
        return try jsonString(report)
      }
      struct Decoded: Encodable {
        let complete: Bool
        let fields: [String: HeaderLayout.Value]
      }
      return try jsonString(Decoded(complete: definition.complete, fields: values))
    case "fields":
      let args = option.split(separator: " ", maxSplits: 1)
      guard args.count == 2, let index = Int(args[0]),
        let entry = selected.entries.first(where: { $0.index == index })
      else {
        throw UsageError("Expected a record index and a header layout")
      }
      let layout = try JSONDecoder().decode(HeaderLayout.self, from: Data(args[1].utf8))
      return try jsonString(layout.decodeValues(entry.record.data))
    case "unit", "replace":
      let args = option.split(separator: " ", maxSplits: 1)
      let replacing = words.first == "replace"
      guard args.count == (replacing ? 2 : 1), let index = Int(args[0]),
        let packet = selected.entries.first(where: { $0.index == index })?.packet
      else {
        throw UsageError("Expected a selected application record")
      }
      func process<U: ApplicationUnit>(_ unit: U) throws -> String {
        if replacing {
          let value = try JSONDecoder().decode(U.self, from: Data(args[1].utf8))
          selected = try selected.replacing(value, at: index)
          return try jsonString(value)
        }
        return try jsonString(unit)
      }
      if let layer = packet.layer(ApplicationLayer<CoAPMessage>.self) {
        return try process(layer.unit)
      }
      if let layer = packet.layer(ApplicationLayer<SomeIPMessage>.self) {
        return try process(layer.unit)
      }
      if let layer = packet.layer(ApplicationLayer<MQTTFrames>.self) {
        return try process(layer.unit)
      }
      throw UsageError("Expected CoAP, SOME/IP or MQTT")
    case "tcp-data":
      let parts = option.split(separator: " ", maxSplits: 1)
      guard parts.count == 2, let index = Int(parts[0]),
        let data = Data(base64Encoded: String(parts[1]))
      else {
        throw UsageError("Expected record index and base64 payload")
      }
      selected = try selected.replacingTCPData(at: index, with: data)
    case "retime":
      let args = option.split(separator: " ")
      guard args.count == 3, let start = Int64(args[0]), let n = UInt64(args[1]),
        let d = UInt64(args[2])
      else {
        throw UsageError("Expected start in nanoseconds and two positive scale integers")
      }
      selected = try selected.retimed(start: start, numerator: n, denominator: d)
    case "repair": selected = try selected.repairingChecksums()
    case "fragment":
      guard let mtu = Int(option) else { throw UsageError("Expected IP MTU") }
      selected = try selected.fragmented(mtu: mtu)
    case "defrag":
      let result = selected.defragmented()
      selected = result.packets
      return
        "\(result.fragments) fragments, \(result.completed) completed, \(result.pending) pending"
    case "sessions":
      return selected.sessions.map { group in
        "\(group.packets.entries.first?.index ?? -1)  \(group.packets.entries.count) packets  \(group.key)"
      }.joined(separator: "\n")
    case "session":
      guard let index = Int(option), let group = selected.session(at: index) else {
        throw UsageError("Expected a selected network record index")
      }
      selected = group
    case "has":
      guard
        let layer = DecoderRegistry.inspectionLayers.first(where: {
          $0.name.lowercased() == option.lowercased()
        })
      else {
        throw UsageError("Expected a layer name")
      }
      selected = selected.containing(layer)
    case "filter", "where":
      guard !option.isEmpty else { throw UsageError("Expected a BPF expression") }
      selected = try (words.first == "filter" ? all : selected).filter(option)
    case "report":
      guard !option.isEmpty else { throw UsageError("Expected a new report path") }
      let html = try CaptureReport(selected).html()
      try Data(html.utf8).write(to: URL(fileURLWithPath: option), options: .withoutOverwriting)
    case "write", "write-if-any":
      guard !option.isEmpty else { throw UsageError("Expected a new PCAP path") }
      if words.first == "write" || !selected.entries.isEmpty {
        try selected.write(to: URL(fileURLWithPath: option))
      }
    case "reset": selected = all
    case "list":
      guard let count = Int(option.isEmpty ? "20" : option), count >= 0 else {
        throw UsageError("Expected a count")
      }
      return selected.entries.prefix(count).map {
        "\($0.index)  \($0.record.info.timestampNanoseconds) ns  \($0.packet.summary)"
      }.joined(separator: "\n")
    case "graph":
      var links = [String: Int]()
      for entry in selected.entries {
        guard let f = entry.packet.networkFlow else { continue }
        links["  \"\(f.source)\" -> \"\(f.destination)\"", default: 0] += 1
      }
      return
        (["digraph traffic {"]
        + links.sorted { $0.key < $1.key }.map {
          "\($0.key) [label=\"\($0.value)\"]"
        } + ["}"]).joined(separator: "\n")
    case "diagram", "hex", "show":
      guard let index = Int(option), let e = selected.entries.first(where: { $0.index == index })
      else { throw UsageError("Expected an original record index in the selection") }
      if words.first == "hex" { return e.record.data.hexDump() }
      let packet = e.packet
      if words.first == "diagram" {
        var offset = 0
        return packet.layers.map { layer in
          let size = layer.layerContents.count
          defer { offset += size }
          return "[\(offset)..<\(offset + size)] \(layer.layerType.name) (\(size) bytes)"
        }.joined(separator: "\n")
      }
      var lines = [
        packet.summary, "\(e.record.info.timestampNanoseconds) ns, \(e.record.data.count) bytes",
      ]
      if let network = packet.networkFlow { lines.append(network.description) }
      if let transport = packet.transportFlow { lines.append(transport.description) }
      if let tcp = packet.layer(TCP.self) {
        lines.append(
          "seq=\(tcp.sequenceNumber) ack=\(tcp.acknowledgmentNumber) flags=\(tcp.flags.rawValue) window=\(tcp.window)"
        )
      }
      if let dns = packet.layer(DNS.self) {
        lines.append("DNS id=\(dns.id) reply=\(dns.isResponse) answers=\(dns.answers.count)")
      }
      func describe<U: ApplicationUnit>(_ type: U.Type) throws -> Bool {
        guard let message = packet.layer(ApplicationLayer<U>.self) else { return false }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        lines.append(
          U.name + " " + String(decoding: try encoder.encode(message.unit), as: UTF8.self))
        return true
      }
      if try describe(CoAPMessage.self) || describe(MQTTFrames.self) || describe(SomeIPMessage.self)
      {
        return lines.joined(separator: "\n")
      }
      if let message = try DatagramBindings.standard().decode(packet) {
        lines.append(message.name)
        for (name, value) in message.fields.sorted(by: { $0.key < $1.key }) {
          lines.append("  \(name) = \(value)")
        }
      }
      return lines.joined(separator: "\n")
    case "messages":
      let args = option.split(separator: " ")
      guard args.count == 2, let index = Int(args[0]),
        let format = StreamFormat.allCases.first(where: {
          $0.rawValue.lowercased() == args[1].lowercased()
        })
      else {
        throw UsageError(
          "Expected a TCP index and format "
            + StreamFormat.allCases.map(\.rawValue).joined(separator: ", "))
      }
      return try jsonString(selected.messages(at: index, as: format))
    case "decode-stream":
      let args = option.split(separator: " ", maxSplits: 2).map(String.init)
      guard args.count >= 2, let index = Int(args[0]) else {
        throw UsageError("Expected a TCP index, tacacs, sasl, dfs or tls13, and a secret file")
      }
      // Secrets come from files so they stay out of the command history.
      let secret = try args.count == 3 ? Data(contentsOf: URL(fileURLWithPath: args[2])) : nil
      switch args[1] {
      case "tacacs":
        // Text editors usually end a file with a line break.
        let key = secret.map { Data($0.last == 10 ? $0.dropLast() : $0) }
        return try jsonString(selected.tacacs(at: index, secret: key))
      case "sasl": return try jsonString(selected.protectedLDAP(at: index))
      case "dfs": return try jsonString(selected.referrals(at: index))
      case "tls13":
        guard let secret else { throw UsageError("Expected a key log file") }
        return try jsonString(selected.tls13(at: index, keyLog: .parse(secret)))
      default: throw UsageError("Expected tacacs, sasl, dfs or tls13")
      }
    case "probe-specifications":
      let probes = try JSONDecoder().decode(
        [SpecificationProbe].self, from: Data(contentsOf: URL(fileURLWithPath: option)))
      return try jsonString(probes.map { $0.run() })
    case "follow":
      guard let index = Int(option), let chunks = selected.follow(index) else {
        throw UsageError("Expected a TCP record index in the selection")
      }
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys]
      return String(decoding: try encoder.encode(chunks), as: UTF8.self)
    case "loopback":
      if option == "tcp" { return try jsonString(selected.verifyTCPOnLoopback()) }
      guard option.isEmpty || option == "udp" else { throw UsageError("Expected udp or tcp") }
      return try jsonString(selected.verifyLoopback())
    case "audit":
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys]
      return String(decoding: try encoder.encode(selected.audit()), as: UTF8.self)
    case "matches": return try jsonString(selected.matchExchanges())
    case "pairs":
      return selected.exchanges.map {
        "\($0.kind)  \($0.request) -> \($0.response)  \($0.nanoseconds) ns"
      }.joined(separator: "\n")
    case "chart", "csv":
      let counts = selected.layers.sorted { $0.key < $1.key }
      if words.first == "csv" {
        return (["layer,packets"] + counts.map { "\($0.key),\($0.value)" }).joined(separator: "\n")
      }
      let peak = counts.map(\.value).max() ?? 1
      return counts.map {
        "\($0.key) \(String(repeating: "#", count: max(1, 40 * $0.value / peak))) \($0.value)"
      }.joined(separator: "\n")
    case "summary": break
    default: throw UsageError(Self.help)
    }
    return
      "\(selected.entries.count) packets, \(selected.entries.reduce(0) { $0 + $1.record.data.count }) captured bytes"
  }

  static func run(_ args: [String]) async throws {
    guard let path = args.first else { throw UsageError("Expected a capture file") }
    var shell = try await Inspector(PacketList(data: Data(contentsOf: URL(fileURLWithPath: path))))
    if args.count > 1 {
      for command in args.dropFirst() { print(try shell.execute(command)) }
      return
    }
    print(help)
    while let line = readLine() {
      if line == "quit" { break }
      do { print(try shell.execute(line)) } catch { print(error) }
    }
  }
}

private struct RecordReport: Encodable {
  let complete: Bool
  let bytes: Int
  let fields: [String: HeaderLayout.Value]
}

/// One decode in a batch. An optional edit is encoded from its values with derived fields omitted.
private struct RecordProbe: Decodable {
  let name: String
  let data: Data
  let context: [String: HeaderLayout.Value]?
  let options: [String: Int64]?
  let values: [String: HeaderLayout.Value]?

  struct Result: Encodable {
    let bytes: Int?
    let fields: [String: HeaderLayout.Value]?
    let encoded: Data?
  }

  func run(_ catalog: RecordCatalog) -> Result {
    let decoded = try? catalog.decode(
      name, from: data, context: context ?? [:], options: options ?? [:])
    let encoded = values.flatMap {
      try? catalog.encode(name, $0, context: context ?? [:], options: options ?? [:])
    }
    return Result(bytes: decoded?.byteCount, fields: decoded?.fields, encoded: encoded)
  }
}

/// Decode and re-encode one message for the independent checker.
private struct SpecificationProbe: Decodable {
  let format: String
  let data: Data
  let secret: Data?
  let server: Data?
  let keyLog: String?

  struct Result: Encodable {
    var bytes: Int?
    var encoded: Data?
    var tacacs: TACACSPacket?
    var sasl: SASLBuffer?
    var referral: DFSReferral?
    var records: [TLS13Stream.Record]?
  }

  func run() -> Result {
    var result = Result()
    do {
      switch format {
      case "tacacs":
        let (packet, count) = try TACACSPacket.decode(data, secret: secret)
        result = Result(bytes: count, encoded: try packet.encode(secret: secret), tacacs: packet)
      case "sasl":
        let (buffer, count) = try SASLBuffer.decode(data)
        result = Result(bytes: count, encoded: try buffer.encode(), sasl: buffer)
      case "dfs":
        let referral = try DFSReferral.decode(data)
        result = Result(bytes: data.count, encoded: try referral.encode(), referral: referral)
      case "tls13":
        result.records = try TLS13Stream.decrypt(
          client: data, server: server ?? Data(), keyLog: .parse(keyLog ?? ""))
      default: break
      }
    } catch { return Result() }
    return result
  }
}
