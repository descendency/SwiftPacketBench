import Foundation
import PacketCraft
import SwiftPacket

public enum BenchError: Error, Equatable {
  case usage, invalidSchedule, totals, checksums, flows, http, datagrams
  case record(Int)
  case handshake, transcript, fileChanged, archiveMismatch
  case flowEvictions(Int)
}

public struct Workload {
  public init(sessions: Int, scenario: Scenario = .init()) throws {
    guard (1...16000).contains(sessions) else { throw BenchError.usage }
    try scenario.validate()
    try addProbes(scenario)
    requiresFIN = scenario.teardown
    for base in stride(from: 0, to: sessions, by: scenario.concurrency) {
      let wave = try (base..<min(sessions, base + scenario.concurrency)).map {
        try Self.session($0, scenario: scenario, transcripts: &transcripts)
      }
      // One packet per active connection per round, including handshakes.
      for step in 0..<(wave.map(\.count).max() ?? 0) {
        for stream in wave where step < stream.count {
          let item = stream[step]
          if let fact = item.fact {
            discoveries[capture.count] = fact
            eventFlows[capture.count] = item.key
            if fact == .certificates { certificateEvents += 1 }
            if fact.isTLS { tlsEvents += 1 } else { sshEvents += 1 }
          }
          if let event = item.event {
            events[capture.count] = event
            eventFlows[capture.count] = item.key
            if !item.body.isEmpty { bodies[capture.count] = item.body }
          }
          if let check = item.check { checks[capture.count] = check }
          try append(item.data, key: item.key, ip: !item.v6)
        }
      }
    }
  }

  public internal(set) var capture = Capture()
  public private(set) var events: [Int: HTTPMessage.Kind] = [:]
  public private(set) var tlsEvents = 0
  public private(set) var sshEvents = 0
  public private(set) var certificateEvents = 0
  private var discoveries: [Int: Discovery] = [:]
  private var eventFlows: [Int: ConnectionKey] = [:]
  private var bodies: [Int: Data] = [:]
  var transcripts: [TCPStreamKey: Data] = [:]
  var requiresFIN = false
  var leaseChecks: [LeaseCheck] = []
  var checks: [Int: DatagramCheck] = [:]
  var flows: [ConnectionKey: FlowTotals] = [:]
  var validIP = 0
  var validTransport = 0
  var probes: [Probe] = []
  var datagrams = 0

  mutating func append(
    _ data: Data, key: ConnectionKey?, ip: Bool = true, transport: Bool = true, original: Int? = nil
  ) throws {
    try capture.append(raw: data, originalLength: original)
    if ip { validIP += 1 }
    if transport { validTransport += 1 }
    if let key {
      flows[key, default: FlowTotals()].packets += 1
      flows[key]?.bytes += data.count
    }
  }

  private struct Item {
    let data: Data
    let key: ConnectionKey
    let event: HTTPMessage.Kind?
    let v6: Bool
    var body = Data()
    var check: DatagramCheck?
    var fact: Discovery?
  }

  private static func session(
    _ index: Int, scenario: Scenario, transcripts: inout [TCPStreamKey: Data]
  ) throws -> [Item] {
    let host = UInt8(index % 254 + 1)
    let v6 = scenario.family == .ipv6 || (scenario.family == .alternating && index % 2 == 1)
    let port = UInt16(49152 + index)
    let network: Flow
    let client: Route
    let server: Route
    let link = Ether()
    let back = Ether(src: link.dst, dst: link.src)
    if v6 {
      let ip = IP6(src: "2001:db8:1::\(String(host, radix: 16))", dst: "2001:db8:2::1")
      client = .v6(link / ip)
      server = .v6(back / IP6(src: ip.dst, dst: ip.src))
      network = Flow(
        source: Endpoint(IPv6Address(high: 0x2001_0db8_0001_0000, low: UInt64(host))),
        destination: Endpoint(IPv6Address(high: 0x2001_0db8_0002_0000, low: 1)))
    } else {
      let ip = IP4(src: "192.0.2.\(host)")
      client = .v4(link / ip)
      server = .v4(back / IP4(src: ip.dst, dst: ip.src))
      network = Flow(
        source: Endpoint(IPv4Address(192, 0, 2, host)),
        destination: Endpoint(IPv4Address(198, 51, 100, 2)))
    }
    // SwiftPacket routes UDP 51820 to WireGuard before checking SIP and syslog.
    // The 16,000-session range ends at 65151, so the replacement is unique.
    let udpPort = port == 51820 ? UInt16.max : port
    func key(_ dst: UInt16, _ proto: IPProtocol) -> ConnectionKey {
      let ports = Flow(
        source: Endpoint(port: proto == .udp ? udpPort : port), destination: Endpoint(port: dst))
      return ConnectionKey(network: network, transport: ports, proto: proto)
    }
    let group = scenario.family == .alternating ? index / 2 : index
    let service = scenario.services[group % scenario.services.count]
    let destination = service.handshake?.port ?? 80
    let tcp = key(destination, .tcp)
    var items: [Item] = []
    func send(
      _ route: Route, _ segment: Segment, payload: Data = Data(), event: HTTPMessage.Kind? = nil,
      body: Data = Data()
    ) throws {
      items.append(
        Item(data: try route.encode(segment, payload), key: tcp, event: event, v6: v6, body: body))
    }
    let first = scenario.initialSequence &+ 1
    try send(client, .tcp(src: port, dst: destination, seq: scenario.initialSequence))
    try send(server, .tcp(src: destination, dst: port, seq: 200, ack: first, flags: [.syn, .ack]))
    try send(client, .tcp(src: port, dst: destination, seq: first, ack: 201, flags: .ack))
    var clientNext = first
    var serverNext: UInt32 = 201
    if service == .http {
      let target = "/bench/\(index)"
      let method = scenario.httpBodies ? "POST" : "GET"
      let body = scenario.httpBodies ? Data("session=\(index)".utf8) : Data()
      let response = scenario.httpBodies ? Data("ok-\(index)".utf8) : Data()
      let head = Data("\(method) \(target) HTTP/1.1\r\nHo".utf8)
      let content = scenario.httpBodies ? "Content-Length: \(body.count)\r\n" : ""
      let tail = Data("st: example.test\r\n\(content)\r\n".utf8) + body
      let reply =
        scenario.httpBodies
        ? Data(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n\(String(response.count - 2,radix:16))\r\n-\(index)\r\n0\r\n\r\n"
            .utf8)
        : Data("HTTP/1.1 204 No Content\r\n\r\n".utf8)
      let parts =
        scenario.parts == 2 ? [head, tail] : [Data(head.prefix(4)), Data(head.dropFirst(4)), tail]
      var seen = Set<Int>()
      for part in scenario.delivery {
        let offset = parts.prefix(part).reduce(0) { $0 + $1.count }
        let complete = seen.insert(part).inserted && seen.count == parts.count
        let flags: Flags = part == parts.count - 1 ? [.psh, .ack] : .ack
        try send(
          client, .tcp(src: port, dst: 80, seq: first &+ UInt32(offset), ack: 201, flags: flags),
          payload: parts[part],
          event: complete ? .request(method: method, target: target, version: "HTTP/1.1") : nil,
          body: complete ? body : Data())
      }
      let end = first &+ UInt32(head.count + tail.count)
      try send(
        server, .tcp(src: 80, dst: port, seq: 201, ack: end, flags: [.psh, .ack]), payload: reply,
        event: .response(
          version: "HTTP/1.1", statusCode: scenario.httpBodies ? 200 : 204,
          reason: scenario.httpBodies ? "OK" : "No Content"), body: response)
      try send(
        client, .tcp(src: port, dst: 80, seq: end, ack: 201 + UInt32(reply.count), flags: .ack))
      clientNext = end
      serverNext += UInt32(reply.count)
    } else if let handshake = service.handshake {
      let outgoing = TCPStreamKey(
        network: network,
        transport: Flow(source: Endpoint(port: port), destination: Endpoint(port: destination)))
      for (number, flight) in try handshake.flights(session: UInt32(index)).enumerated() {
        let fact = Discovery.expected(service, number, index)
        let data = flight.bytes
        transcripts[flight.server ? outgoing.reversed : outgoing, default: Data()] += data
        let parts: [Data]
        if fact != nil {
          let cut = data.count / 2
          parts =
            scenario.parts == 2
            ? [Data(data.prefix(cut)), Data(data.dropFirst(cut))]
            : [Data(data.prefix(3)), Data(data[3..<cut]), Data(data.dropFirst(cut))]
        } else {
          parts = [data]
        }
        var seen = Set<Int>()
        for part in fact == nil ? [0] : scenario.delivery {
          let offset = UInt32(parts.prefix(part).reduce(0) { $0 + $1.count })
          let complete = seen.insert(part).inserted && seen.count == parts.count
          let segment =
            flight.server
            ? Segment.tcp(
              src: destination, dst: port, seq: serverNext &+ offset, ack: clientNext,
              flags: [.psh, .ack])
            : Segment.tcp(
              src: port, dst: destination, seq: clientNext &+ offset, ack: serverNext,
              flags: [.psh, .ack])
          let raw = try (flight.server ? server : client).encode(segment, parts[part])
          items.append(Item(data: raw, key: tcp, event: nil, v6: v6, fact: complete ? fact : nil))
        }
        if flight.server {
          serverNext &+= UInt32(data.count)
        } else {
          clientNext &+= UInt32(data.count)
        }
      }
      try send(
        client, .tcp(src: port, dst: destination, seq: clientNext, ack: serverNext, flags: .ack))
    }
    if scenario.teardown {
      try send(
        client,
        .tcp(src: port, dst: destination, seq: clientNext, ack: serverNext, flags: [.fin, .ack]))
      clientNext &+= 1
      try send(
        server, .tcp(src: destination, dst: port, seq: serverNext, ack: clientNext, flags: .ack))
      try send(
        server,
        .tcp(src: destination, dst: port, seq: serverNext, ack: clientNext, flags: [.fin, .ack]))
      try send(
        client,
        .tcp(src: port, dst: destination, seq: clientNext, ack: serverNext &+ 1, flags: .ack))
    }
    let apps = scenario.applications
    let app = apps.isEmpty ? nil : apps[group % apps.count]
    let tunnels = scenario.tunnels
    let tunnel = tunnels.isEmpty ? nil : tunnels[(group / max(1, apps.count)) % tunnels.count]
    let size = [0, 1, 63, 512, 1472][index % 5]
    let bytes =
      try app?.bytes(clientPort: scenario.replies ? udpPort : nil)
      ?? Data(repeating: UInt8(truncatingIfNeeded: index), count: size)
    let dst = app?.port ?? 40000
    func datagram(_ payload: Data, reply: Bool) throws {
      let route = reply ? server : client
      let udp = Segment.udp(src: reply ? dst : udpPort, dst: reply ? udpPort : dst)
      var data = try route.encode(udp, payload)
      if let tunnel {
        let outer = reply ? back : link
        if v6 {
          let ip = reply ? IP6(src: "2001:db8::2", dst: "2001:db8::1") : IP6()
          data = try tunnel.encapsulate(data, over: outer / ip)
        } else {
          let ip =
            reply
            ? IP4(src: "203.0.113.2", dst: "203.0.113.1")
            : IP4(src: "203.0.113.1", dst: "203.0.113.2")
          data = try tunnel.encapsulate(data, over: outer / ip)
        }
      }
      let check =
        app == nil && tunnel == nil
        ? nil
        : DatagramCheck(
          tunnel: tunnel, app: app, v6: v6, payload: payload, reply: reply, clientPort: udpPort)
      items.append(Item(data: data, key: key(dst, .udp), event: nil, v6: v6, check: check))
    }
    try datagram(bytes, reply: false)
    if scenario.replies, let response = try app?.response(clientPort: udpPort) {
      try datagram(response, reply: true)
    }
    return items
  }

  private func verify(
    _ report: ParallelPipeline.Report, observed: [ParallelPipeline.Output<Observation>]
  ) throws {
    guard report.packets == capture.count, report.bytes == capture.frameBytes else {
      throw BenchError.totals
    }
    guard report.workers.reduce(0, { $0 + $1.validNetwork }) == validIP,
      report.workers.reduce(0, { $0 + $1.validTransport }) == validTransport
    else { throw BenchError.checksums }
    guard report.workers.reduce(0, { $0 + $1.datagrams }) == datagrams else {
      throw BenchError.datagrams
    }
    let evicted = report.workers.reduce(0) { $0 + $1.flowEvictions }
    guard evicted == 0 else { throw BenchError.flowEvictions(evicted) }
    guard report.flows == flows else { throw BenchError.flows }
    guard observed.map(\.index) == eventFlows.keys.sorted(),
      observed.allSatisfy({
        if let fact = discoveries[$0.index] {
          return $0.value.fact == fact && $0.value.flow == eventFlows[$0.index]
        }
        return $0.value.kind == events[$0.index] && $0.value.flow == eventFlows[$0.index]
          && $0.value.body == (bodies[$0.index] ?? Data())
      })
    else { throw discoveries.isEmpty ? BenchError.http : BenchError.handshake }
  }
}

extension Workload {
  public func measure(
    replaying data: Data? = nil, configuration: ParallelPipeline.Configuration = .init(),
    archive: Bool = false
  ) async throws -> (
    ParallelPipeline.Report, UInt64
  ) {
    let bytes = data ?? capture.data
    return try await measure(configuration: configuration, archive: archive, bytes: bytes) {
      try CaptureFileReader(data: bytes)
    }
  }

  /// Replay an exported copy of this workload. The timed interval includes opening
  /// the file. File identity and application checks happen after pipeline completion.
  public func measure(
    replayingFile url: URL, libpcap: Bool = false,
    configuration: ParallelPipeline.Configuration = .init(), archive: Bool = false
  ) async throws -> (ParallelPipeline.Report, UInt64) {
    guard url.isFileURL else { throw BenchError.usage }
    return try await measure(
      configuration: configuration, archive: archive, bytes: capture.data, file: url
    ) {
      if libpcap { return try PcapFileReader(url: url) }
      return try CaptureFileReader(contentsOf: url)
    }
  }

  private func measure(
    configuration: ParallelPipeline.Configuration, archive: Bool, bytes: Data, file: URL? = nil,
    open: () throws -> any ClosablePacketSource
  ) async throws -> (ParallelPipeline.Report, UInt64) {
    let pipeline = try ParallelPipeline(configuration: configuration)
    let events = EventCollector()
    let output = try archive ? TemporaryCapture() : nil
    defer { output?.remove() }
    let start = DispatchTime.now().uptimeNanoseconds
    let reader = try open()
    defer { reader.close() }
    let writer = try output.map {
      try CaptureFileWriter(
        url: $0.url, linkType: .ethernet, format: .pcap,
        snapshotLength: Capture.snapshotLength, exclusive: true)
    }
    defer { writer?.close() }
    let report = try await pipeline.run(
      source: reader, writer: writer,
      transform: Observation.init, consume: { outputs, _ in events.append(outputs) })
    let elapsed = DispatchTime.now().uptimeNanoseconds - start
    // ParallelPipeline waits for the archive flush and sync before returning.
    if let output, try Data(contentsOf: output.url, options: .mappedIfSafe) != bytes {
      throw BenchError.archiveMismatch
    }
    if let file, try Data(contentsOf: file, options: .mappedIfSafe) != bytes {
      throw BenchError.fileChanged
    }
    try verify(report, observed: events.snapshot)
    if !leaseChecks.isEmpty { try await verifyLeases(bytes) }
    if !probes.isEmpty { try await verifyProbes(bytes) }
    if !checks.isEmpty || !transcripts.isEmpty {
      try await verifyApplications(bytes)
    }
    return (report, elapsed)
  }
}

private struct Observation: Sendable {
  let flow: ConnectionKey
  let kind: HTTPMessage.Kind?
  let body: Data?
  let fact: Discovery?

  init(_ event: StreamEvent) {
    flow = event.connection
    fact = Discovery.read(event)
    if case .http(let http) = event {
      kind = http.message.kind
      body = http.bodyTruncated ? nil : http.body
    } else {
      kind = nil
      body = nil
    }
  }
}

private final class EventCollector: @unchecked Sendable {
  typealias Output = ParallelPipeline.Output<Observation>
  private let lock = NSLock()
  private var values: [Output] = []
  func append(_ batch: [Output]) { lock.withLock { values.append(contentsOf: batch) } }
  var snapshot: [Output] { lock.withLock { values } }
}

private enum Route {
  case v4(IPv4Frame)
  case v6(IPv6Frame)
  func encode(_ segment: Segment, _ payload: Data) throws -> Data {
    switch self {
    case .v4(let network): return try (network / segment / payload).bytes()
    case .v6(let network): return try (network / segment / payload).bytes()
    }
  }
}
