import Foundation

/// One line of a flow log.
struct FlowSample {
  var start: Double
  var duration: Double?
  var client, server: String
  var port: UInt16
  var isTCP: Bool
  var service: String
  var state: String
  var history: String
  var up, down: UInt64?
}

/// Builds a profile from measured flows. Only weights and percentiles reach the profile, and no
/// addresses or names.
public struct Calibration {
  public struct Options: Sendable {
    /// Keep only flows from these addresses or IPv4 networks such as `10.0.0.0/8`.
    public var clients: [String] = []
    /// Services with a smaller share of the flows are left out.
    public var leastShare = 0.001
    public init() {}
  }

  public struct Report: Codable, Equatable, Sendable {
    public var lines = 0
    public var flows = 0
    /// Lines that do not reach the profile, by reason.
    public var skipped: [String: Int] = [:]
    public var clients = 0
    public var hours = 0.0
    public var services: [Service] = []

    public struct Service: Codable, Equatable, Sendable {
      public let name: String
      public let flows: Int
      /// Connections that begin a visit.
      public let visits: Int
      public let lookupPercent: Int
    }
  }

  /// The percentiles of a list, with the largest value as a segment of its own.
  static func quantiles(_ values: [UInt64]) throws -> Quantiles {
    let sorted = values.sorted()
    guard let largest = sorted.last, sorted.count > 1 else {
      return .fixed(sorted.first ?? 0)
    }
    let last = Double(sorted.count - 1)
    var places = [0, 1, 5, 10, 20, 30, 40, 50, 60, 70, 80, 90, 95, 98, 99, 99.5, 99.9]
      .filter { $0 < 100 * (last - 1) / last }
    // Without this point, the largest value would stretch the whole last percent.
    places.append((100 * (last - 1) / last * 10_000).rounded() / 10_000)
    places = places.enumerated().filter { $0.offset == 0 || $0.element > places[$0.offset - 1] + 0.0001 }.map(\.element)
    if places[0] != 0 { places[0] = 0 }
    return try Quantiles(
      places.map { place in
        let position = place / 100 * last
        let low = Int(position)
        let part = position - Double(low)
        let next = sorted[min(low + 1, sorted.count - 1)]
        return sorted[low] + UInt64((Double(next - sorted[low]) * part).rounded())
      } + [largest], percentiles: places + [100])
  }

  // MARK: Reading

  /// Reads `conn.log` of Zeek as tab-separated text or JSON, or the CSV form of the UWF datasets.
  static func read(_ data: Data, _ report: inout Report) throws -> [FlowSample] {
    var names = [String]()
    var separator: Character = "\t"
    var result = [FlowSample]()
    let decoder = JSONDecoder()
    for raw in data.split(separator: 10) {
      let line = raw.last == 13 ? raw.dropLast() : raw
      guard let first = line.first else { continue }
      var fields = [String: String]()
      if first == UInt8(ascii: "#") {
        let text = String(decoding: line, as: UTF8.self)
        if text.hasPrefix("#fields") { names = text.split(separator: "\t").dropFirst().map(String.init) }
        continue
      }
      if first == UInt8(ascii: "{") {
        guard let object = try? decoder.decode([String: Value].self, from: Data(line)) else {
          throw FlowError("Line \(report.lines + 1) is no JSON object")
        }
        fields = object.compactMapValues(\.text)
      } else {
        // Undefined bytes in a log must not stop the reading.
        let parts = String(decoding: line, as: UTF8.self).split(separator: separator, omittingEmptySubsequences: false)
        if names.isEmpty {
          names = String(decoding: line, as: UTF8.self).split(separator: ",").map {
            Self.csvNames[String($0)] ?? String($0)
          }
          separator = ","
          guard names.contains("id.orig_h") else {
            throw FlowError("This is no conn.log. It has no line of field names")
          }
          continue
        }
        guard parts.count == names.count else {
          report.lines += 1
          report.skipped["damaged line", default: 0] += 1
          continue
        }
        for (name, part) in zip(names, parts) where part != "-" && part != "" && part != "(empty)" {
          fields[name] = String(part)
        }
      }
      report.lines += 1
      guard let start = fields["ts"].flatMap(seconds), let client = fields["id.orig_h"],
        let server = fields["id.resp_h"], let port = fields["id.resp_p"].flatMap(UInt16.init),
        let transport = fields["proto"]
      else {
        report.skipped["no time, address or port", default: 0] += 1
        continue
      }
      guard transport == "tcp" || transport == "udp" else {
        report.skipped["\(transport) is not modelled", default: 0] += 1
        continue
      }
      func bytes(_ name: String) -> UInt64? { fields[name].flatMap(Double.init).flatMap { UInt64(exactly: $0) } }
      /// Zeek leaves the bytes of a single datagram out, but counts those of its IP packet.
      func payload(_ side: String) -> UInt64? {
        if let count = bytes("\(side)_bytes"), count > 0 || transport == "tcp" { return count }
        guard transport == "udp", let total = bytes("\(side)_ip_bytes"), let packets = bytes("\(side)_pkts") else {
          return nil
        }
        let headers = packets * (client.contains(":") ? 48 : 28)
        return total > headers ? total - headers : 0
      }
      let duration = fields["duration"].flatMap(Double.init).flatMap { $0.isFinite && $0 >= 0 ? $0 : nil }
      result.append(
        FlowSample(
          start: start, duration: duration, client: client, server: server, port: port, isTCP: transport == "tcp",
          service: fields["service"] ?? "", state: fields["conn_state"] ?? "", history: fields["history"] ?? "",
          up: payload("orig"), down: payload("resp")))
    }
    return result
  }

  private static let csvNames = [
    "src_ip_zeek": "id.orig_h", "src_port_zeek": "id.orig_p", "dest_ip_zeek": "id.resp_h",
    "dest_port_zeek": "id.resp_p",
  ]

  /// Zeek writes seconds since 1970, or ISO 8601 text if configured so.
  private static func seconds(_ text: String) -> Double? {
    if let value = Double(text) { return value.isFinite && value >= 0 && value < 1e11 ? value : nil }
    let style = Date.ISO8601FormatStyle(includingFractionalSeconds: true)
    return ((try? style.parse(text)) ?? (try? Date.ISO8601FormatStyle().parse(text)))?.timeIntervalSince1970
  }

  private enum Value: Decodable {
    case string(String)
    case number(Double)
    case other
    init(from decoder: any Decoder) throws {
      let box = try decoder.singleValueContainer()
      if let text = try? box.decode(String.self) {
        self = .string(text)
      } else if let number = try? box.decode(Double.self) {
        self = .number(number)
      } else {
        self = .other
      }
    }
    var text: String? {
      switch self {
      case .string(let text): text
      case .number(let number): Int(exactly: number).map(String.init) ?? String(number)
      case .other: nil
      }
    }
  }

  /// Whether an address is one of `networks`.
  static func contains(_ networks: [String], _ address: String) throws -> Bool {
    func number(_ text: some StringProtocol) -> UInt32? {
      let parts = text.split(separator: ".", omittingEmptySubsequences: false).map { UInt8($0) }
      guard parts.count == 4, parts.allSatisfy({ $0 != nil }) else { return nil }
      return parts.reduce(0) { $0 << 8 | UInt32($1!) }
    }
    for network in networks {
      let parts = network.split(separator: "/")
      guard parts.count == 2 else {
        if network == address { return true }
        continue
      }
      guard let base = number(parts[0]), let length = Int(parts[1]), (0...32).contains(length) else {
        throw FlowError("\(network) is no IPv4 network")
      }
      guard let value = number(address) else { continue }
      let shift = UInt32(32 - length)
      if length == 0 || value >> shift == base >> shift { return true }
    }
    return false
  }

  private static let privateNetworks = [
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
  ]

  // MARK: Models

  private static let named: [String: (tcp: String?, udp: String?)] = [
    "http": ("http", nil), "ssl": ("tls", "quic"), "dns": ("dns-tcp", "dns"), "quic": (nil, "quic"),
    "ssh": ("ssh", nil), "smtp": ("smtp", nil), "imap": ("imap", nil), "pop3": ("pop3", nil),
    "ftp": ("ftp", nil), "smb": ("smb", nil), "gssapi,smb": ("smb", nil), "krb_tcp": ("kerberos", nil),
    "krb": ("kerberos", "kerberos-udp"), "krb_udp": (nil, "kerberos-udp"), "ldap_tcp": ("ldap", nil),
    "ldap": ("ldap", nil), "mysql": ("mysql", nil), "postgresql": ("postgres", nil), "redis": ("redis", nil),
    "ntp": (nil, "ntp"), "syslog": ("syslog-tcp", "syslog"), "sip": ("sip-tcp", "sip"), "modbus": ("modbus", nil),
    "radius": (nil, "radius"), "snmp": (nil, "snmp"), "gssapi,ntlm,smb": ("smb", nil), "ntlm,ldap_tcp": ("ldap", nil),
    "dnp3_tcp": ("dnp3", nil), "dnp3_udp": (nil, "dnp3-udp"),
    "mqtt": ("mqtt", nil), "rfb": ("rfb", nil), "irc": ("irc", nil), "xmpp": ("xmpp", nil),
    "rdp": ("rdp", nil), "rdpeudp": (nil, "rdpeudp"),
  ]
  private static let ports: [UInt16: (tcp: String?, udp: String?)] = [
    21: ("ftp", nil), 22: ("ssh", nil), 25: ("smtp", nil), 53: ("dns-tcp", "dns"), 80: ("http", nil),
    88: ("kerberos", "kerberos-udp"), 110: ("pop3", nil), 123: (nil, "ntp"), 143: ("imap", nil),
    179: ("bgp", nil), 389: ("ldap", nil), 443: ("tls", "quic"), 445: ("smb", nil), 514: ("syslog-tcp", "syslog"),
    3389: ("rdp", "rdpeudp"),
    3306: ("mysql", nil), 5060: ("sip-tcp", "sip"), 5432: ("postgres", nil), 5683: (nil, "coap"),
    161: (nil, "snmp"), 162: (nil, "snmp-trap"), 1812: (nil, "radius"), 1813: (nil, "radius-accounting"),
    6379: ("redis", nil), 8080: ("http", nil), 8443: ("tls", nil),
    20000: ("dnp3", "dnp3-udp"),
    1883: ("mqtt", nil), 5222: ("xmpp", nil), 5269: ("xmpp-server", nil), 5900: ("rfb", nil), 6667: ("irc", nil),
  ]

  static func model(_ flow: FlowSample) -> String {
    // Zeek calls NetBIOS names DNS, but their packets have another form of names and records.
    if flow.port == 137, !flow.isTCP { return "opaque-udp" }
    for service in [flow.service] + flow.service.split(separator: ",").map(String.init) {
      if let found = named[service], let name = flow.isTCP ? found.tcp : found.udp { return name }
    }
    // A failed connection has no service, but its port tells what the client wanted.
    if let found = ports[flow.port], let name = flow.isTCP ? found.tcp : found.udp { return name }
    return flow.isTCP ? "opaque" : "opaque-udp"
  }

  private static func ending(_ flow: FlowSample) -> Conversation.Ending {
    guard flow.isTCP else { return .closed }
    switch flow.state {
    case "REJ": return .refused
    case "S0", "SH": return .unanswered
    case "RSTO", "RSTOS0": return .reset
    case "RSTR", "RSTRH": return .resetByServer
    case "SF":
      // The history shows the side that sent the first FIN.
      let first = flow.history.first { $0 == "F" || $0 == "f" }
      return first == "f" ? .closedByServer : .closed
    case "S2": return .closed
    case "S3": return .closedByServer
    default: return .abandoned
    }
  }

  // MARK: Profile

  private struct Key: Hashable {
    let model: String
    let port: UInt16
    var name: String { "\(model) \(port)" }
  }

  public static func profile(from data: Data, _ options: Options = .init()) throws -> (FlowProfile, Report) {
    var report = Report()
    var flows = try read(data, &report)
    if !options.clients.isEmpty {
      let count = flows.count
      flows = try flows.filter { try contains(options.clients, $0.client) }
      if count > flows.count { report.skipped["another client", default: 0] += count - flows.count }
    }
    flows.sort { $0.start < $1.start }
    var groups = [Key: [Int]]()
    for (index, flow) in flows.enumerated() {
      groups[Key(model: model(flow), port: flow.port), default: []].append(index)
    }
    let least = max(5, Int((Double(flows.count) * options.leastShare).rounded(.up)))
    for (key, members) in groups where members.count < least || key.model == "dhcp" {
      report.skipped["rare service", default: 0] += members.count
      groups[key] = nil
    }
    guard !groups.isEmpty else { throw FlowError("No service has enough flows for a profile") }
    // A stable order gives the same profile on every run.
    let keys = groups.keys.sorted { (groups[$0]!.count, $0.name) > (groups[$1]!.count, $1.name) }.prefix(250)
    for key in groups.keys where !keys.contains(key) {
      report.skipped["rare service", default: 0] += groups[key]!.count
      groups[key] = nil
    }

    // MARK: Links
    let resolver = keys.first { $0.model == "dns" }
    var lookups = [String: [Int]]()
    for index in resolver.map({ groups[$0]! }) ?? [] { lookups[flows[index].client, default: []].append(index) }
    var usedLookups = Set<Int>()
    var waits = [UInt64]()
    var visits = [Key: [[Int]]]()
    var linked = [Key: Int]()
    var found = [Key: [Int]]()
    var asked = [Key: Int]()
    var sames = [Key: (same: Int, all: Int)]()
    let web: Set<String> = ["http", "tls", "quic"]
    for key in keys {
      guard web.contains(key.model) else {
        visits[key] = groups[key]!.map { [$0] }
        continue
      }
      var open = [String: Int]()
      var list = [[Int]]()
      for index in groups[key]! {
        let flow = flows[index]
        var needsName = true
        if let place = open[flow.client], flow.start - flows[list[place].last!].start < visitGap {
          let isSame = flows[list[place][0]].server == flow.server
          sames[key, default: (0, 0)].all += 1
          if isSame { sames[key]!.same += 1 }
          needsName = !isSame
          list[place].append(index)
        } else {
          open[flow.client] = list.count
          list.append([index])
        }
        guard needsName else { continue }
        asked[key, default: 0] += 1
        if let lookup = lookup(before: flow, lookups[flow.client] ?? [], flows, usedLookups) {
          usedLookups.insert(lookup)
          found[key, default: []].append(lookup)
          linked[key, default: 0] += 1
          waits.append(UInt64((flow.start - end(flows[lookup])) * 1e6))
        }
      }
      visits[key] = list
    }
    if let resolver { visits[resolver]!.removeAll { usedLookups.contains($0[0]) } }

    // MARK: Services
    var services = [FlowProfile.Service]()
    for key in keys {
      // Lookups that lead to a connection all have an answer. The others decide about failures.
      let own = groups[key]!.filter { !usedLookups.contains($0) }
      let members = (own.count < 5 ? groups[key]! : own).map { flows[$0] }
      let servers = Dictionary(grouping: members, by: \.server).values.map { UInt64($0.count) }
      let count = min(250, servers.count)
      let outside = try members.filter { flow in
        try !contains(privateNetworks, flow.server) && !flow.server.lowercased().hasPrefix("f")
      }.count
      let starts = visits[key]!
      let share = (linked[key] ?? 0) * 100 / max(1, asked[key] ?? 0)
      var service = FlowProfile.Service(
        name: key.name, protocol: key.model, port: key.port, servers: count, weight: UInt64(starts.count),
        external: outside * 2 > members.count, shapes: try shapes(members))
      if count > 1 { service.popularity = try quantiles(servers) }
      if share > 0, let resolver {
        service.before = [
          FlowProfile.Link(
            service: resolver.name, percent: UInt64(share), waitMicroseconds: try quantiles(waits),
            shapes: try shapes(found[key]!.map { flows[$0] }))
        ]
      }
      if starts.contains(where: { $0.count > 1 }) {
        let gaps = starts.flatMap { list in
          zip(list, list.dropFirst()).map { micros(flows[$1].start - flows[$0].start) }
        }
        let same = sames[key]!
        service.visit = FlowProfile.Visit(
          connections: try quantiles(starts.map { UInt64(min(1000, $0.count)) }), gapMicroseconds: try quantiles(gaps),
          sameServerPercent: UInt64(same.same * 100 / max(1, same.all)))
      }
      services.append(service)
      report.services.append(
        Report.Service(name: key.name, flows: groups[key]!.count, visits: starts.count, lookupPercent: share))
      report.flows += groups[key]!.count
    }

    // MARK: Hosts and times
    let used = keys.flatMap { groups[$0]! }.map { flows[$0] }
    let activity = Dictionary(grouping: used, by: \.client).values.map { UInt64($0.count) }
    let times = keys.flatMap { visits[$0]!.map { flows[$0[0]].start } }.sorted()
    let gaps = zip(times, times.dropFirst()).map { micros($1 - $0) }
    let span = (times.last ?? 0) - (times.first ?? 0)
    report.clients = min(60_000, activity.count)
    report.hours = (span / 36).rounded() / 100
    let refused = used.filter { $0.isTCP && $0.state == "REJ" }.compactMap { $0.duration.map(micros) }
    var profile = FlowProfile(
      clients: report.clients,
      meanGapMicroseconds: max(1, min(3_600_000_000, UInt64(span * 1e6) / UInt64(max(1, gaps.count)))),
      // Only a refused connection lasts exactly one round trip. Too few of them say little.
      roundTripMicroseconds: refused.count >= 30
        ? try quantiles(refused.map { min($0, 1_000_000) })
        : try Quantiles([500, 10_000, 25_000, 60_000, 250_000], percentiles: [0, 25, 50, 90, 100]),
      services: services)
    profile.gapMicroseconds = try quantiles(gaps)
    profile.ipv6Percent = UInt64(used.filter { $0.client.contains(":") }.count * 100 / max(1, used.count))
    if activity.count > 1 {
      profile.roles = [
        FlowProfile.Role(name: "clients", clients: report.clients, weight: 1, activity: try quantiles(activity))
      ]
    }
    if span >= 82_800 { profile.hours = hours(times) }
    profile.about = "Calibrated from \(report.flows) flows of \(activity.count) clients in \(report.hours) hours"
    try profile.validate()
    return (profile, report)
  }

  private static let visitGap = 1.0
  private static let lookupGap = 1.0

  private static func micros(_ seconds: Double) -> UInt64 {
    UInt64(max(0, min(seconds, 86_400)) * 1e6)
  }
  private static func end(_ flow: FlowSample) -> Double { flow.start + (flow.duration ?? 0) }

  /// The latest unused lookup that ended shortly before a connection.
  private static func lookup(
    before flow: FlowSample, _ lookups: [Int], _ flows: [FlowSample], _ used: Set<Int>
  ) -> Int? {
    var low = 0
    var high = lookups.count
    while low < high {
      let middle = (low + high) / 2
      if flows[lookups[middle]].start <= flow.start { low = middle + 1 } else { high = middle }
    }
    // A slow lookup starts long before it ends, so look back over some more.
    return lookups[..<low].suffix(50).reversed().first { index in
      let end = end(flows[index])
      return !used.contains(index) && end <= flow.start && end > flow.start - lookupGap
        && (flows[index].down ?? 0) > 0
    }
  }

  /// Flows per hour of the day, divided by the times that the data contain this hour.
  private static func hours(_ times: [Double]) -> [UInt64] {
    var counts = Array(repeating: 0.0, count: 24)
    for time in times { counts[Int(time / 3600) % 24] += 1 }
    var seen = Array(repeating: 0.0, count: 24)
    for hour in Int(times.first! / 3600)...Int(times.last! / 3600) { seen[hour % 24] += 1 }
    let rates = zip(counts, seen).map { $1 > 0 ? $0 / $1 : 0 }
    let largest = rates.max()!
    return rates.map { UInt64(($0 / largest * 10_000).rounded()) }
  }

  /// Groups of connections that end or carry data alike, so that size and time stay related.
  private static func shapes(_ flows: [FlowSample]) throws -> [FlowProfile.Shape] {
    func shape(_ members: [FlowSample], exchanges: Quantiles) throws -> FlowProfile.Shape {
      var result = FlowProfile.Shape(
        weight: UInt64(members.count), exchanges: exchanges, up: .fixed(0), down: .fixed(0),
        thinkMicroseconds: .fixed(1000))
      if members[0].isTCP {
        result.endings = Dictionary(grouping: members) { ending($0).rawValue }.mapValues { UInt64($0.count) }
      }
      result.durationMicroseconds = try quantiles(members.map { micros($0.duration ?? 0) })
      return result
    }
    var result = [FlowProfile.Shape]()
    let failed = flows.filter { !ending($0).connects }
    for group in [failed.filter { ending($0) == .refused }, failed.filter { ending($0) == .unanswered }]
    where !group.isEmpty {
      var item = try shape(group, exchanges: .fixed(1))
      // The retries of an unanswered connection set its length.
      if ending(group[0]) == .unanswered { item.durationMicroseconds = nil }
      result.append(item)
    }
    let connected = flows.filter { ending($0).connects }
    let silent = connected.filter { $0.isTCP && ($0.up ?? 0) == 0 && ($0.down ?? 0) == 0 }
    if !silent.isEmpty {
      result.append(try shape(silent, exchanges: .fixed(0)))
    }
    // A monitor that starts late knows no bytes of a datagram flow. Such flows say nothing here.
    var busy = connected.filter { ($0.up ?? 0) > 0 || ($0.down ?? 0) > 0 }
    busy.sort { ($0.down ?? 0, $0.up ?? 0, $0.duration ?? 0) < ($1.down ?? 0, $1.up ?? 0, $1.duration ?? 0) }
    let parts = max(1, min(8, busy.count / 25))
    for part in 0..<parts where !busy.isEmpty {
      let members = Array(busy[busy.count * part / parts..<busy.count * (part + 1) / parts])
      let limit: UInt64 = 1 << 32
      let ups = members.map { min($0.up ?? 0, limit) }
      // conn.log does not count requests. This assumes one for each 800 bytes from the client.
      var item = try shape(members, exchanges: quantiles(ups.map { max(1, min(100, $0 / 800)) }))
      item.clientBytes = try quantiles(ups)
      item.serverBytes = try quantiles(members.map { min($0.down ?? 0, limit) })
      result.append(item)
    }
    if result.isEmpty { result.append(.fixed) }
    return result
  }
}
