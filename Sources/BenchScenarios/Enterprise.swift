import Foundation
import PacketCraft
import SwiftPacket

/// Generated from planned exchanges before replay. Byte counts include Ethernet.
public struct ExpectedFlow: Codable, Equatable, Sendable {
  public let session: Int
  public let transactions: Int?
  public private(set) var closeMicrosecond: UInt64?
  public let service, transport, client, server: String
  public let clientPort, serverPort: UInt16
  public let firstMicrosecond: UInt64
  public private(set) var lastMicrosecond: UInt64
  public private(set) var clientPackets = 0, serverPackets = 0
  public private(set) var clientBytes = 0, serverBytes = 0

  init(session: Int, key: ConnectionKey, service: String, time: UInt64, httpRequests: Int) throws {
    guard let src = key.transport?.source.port, let dst = key.transport?.destination.port,
      src >= 49152, dst < 49152
    else { throw BenchError.flows }
    self.session = session
    transactions =
      service == "http" ? httpRequests : (service == "dns" || service == "redis" ? 1 : nil)
    self.service = service
    transport = key.proto == .tcp ? "tcp" : "udp"
    client = key.network.source.description
    server = key.network.destination.description
    clientPort = src
    serverPort = dst
    firstMicrosecond = time
    lastMicrosecond = time
  }

  mutating func observe(reply: Bool, bytes: Int, time: UInt64) {
    lastMicrosecond = time
    if reply {
      if transport == "tcp" { closeMicrosecond = time }
      serverPackets += 1
      serverBytes += bytes
    } else {
      clientPackets += 1
      clientBytes += bytes
    }
  }
}

/// Repeated entries increase selection probability. Timing is in microseconds.
public struct EnterpriseProfile: Codable, Equatable, Sendable {
  public struct Activity: Codable, Equatable, Sendable {
    public var clientsPerFamily: Int
    public var servers: Int
    public var requestsPerConnection: Int
    public var thinkMicroseconds: UInt64
    public var waveGapMicroseconds: UInt64
    public var burstEvery: Int
    public var linkMbps: UInt32?
    public init(
      clientsPerFamily: Int = 16, servers: Int = 4, requestsPerConnection: Int = 3,
      thinkMicroseconds: UInt64 = 500_000, waveGapMicroseconds: UInt64 = 30_000_000,
      burstEvery: Int = 5, linkMbps: UInt32? = nil
    ) {
      self.clientsPerFamily = clientsPerFamily
      self.servers = servers
      self.requestsPerConnection = requestsPerConnection
      self.thinkMicroseconds = thinkMicroseconds
      self.waveGapMicroseconds = waveGapMicroseconds
      self.burstEvery = burstEvery
      self.linkMbps = linkMbps
    }
  }
  public var activity: Activity?
  public enum Application: String, Codable, Sendable {
    case syslog, ntp, sip, netflow5, dns, coap, sflow
  }
  public var services: [Scenario.Service] = [
    .http, .http, .http, .https13, .https13, .https12, .sshSession,
  ]
  public var applications: [Application] = [
    .syslog, .ntp, .sip, .netflow5, .dns, .dns, .dns, .dns, .dns, .dns,
  ]
  public var concurrency = 64
  public var startSpread: UInt64 = 40_000
  public var replyJitter: UInt64 = 12_000
  public var httpResponseSizes = [64, 256, 1024, 4096]
  public init() {}

  func validate() throws {
    if let a = activity {
      guard (1...254).contains(a.clientsPerFamily), (1...254).contains(a.servers),
        (1...16).contains(a.requestsPerConnection), a.thinkMicroseconds <= 20_000_000,
        a.waveGapMicroseconds <= 86_400_000_000, (1...16000).contains(a.burstEvery),
        a.linkMbps != 0, replyJitter <= 2_000_000
      else { throw BenchError.invalidSchedule }
    }
    guard (1...1024).contains(concurrency), !services.isEmpty, !applications.isEmpty,
      (1...60_000_000).contains(startSpread), (1...60_000_000).contains(replyJitter),
      !httpResponseSizes.isEmpty, httpResponseSizes.allSatisfy({ (1...8192).contains($0) })
    else { throw BenchError.invalidSchedule }
  }
}

extension Workload {
  /// Sessions share a capture clock. Sort one bounded wave at a time, preserving
  /// per-stream ordering even when two clients start at the same instant.
  public init(
    enterpriseSessions sessions: Int, seed: UInt64 = 1, profile: EnterpriseProfile = .init()
  ) throws {
    try profile.validate()
    let concurrency = profile.concurrency
    guard (1...16000).contains(sessions)
    else { throw BenchError.invalidSchedule }
    requiresFIN = true
    var rng = FixtureRandom(seed: seed)
    var clock: UInt64 = 0
    struct Scheduled {
      let time: UInt64
      let index: Int
      let service: String
      let item: Item
    }
    for base in stride(from: 0, to: sessions, by: concurrency) {
      var wave = [Scheduled]()
      var positions = [ConnectionKey: Int]()
      for index in base..<min(base + concurrency, sessions) {
        var plan = Scenario()
        plan.family = .alternating
        plan.replies = true
        plan.teardown = true
        plan.initialSequence = UInt32(truncatingIfNeeded: rng.next())
        plan.httpBodies = rng.next() % 3 != 0
        let service = profile.services[Int(rng.next() % UInt64(profile.services.count))]
        let responseSize = profile.httpResponseSizes[
          Int(rng.next() % UInt64(profile.httpResponseSizes.count))]
        plan.services = [service]
        let name: String
        switch service {
        case .http: name = "example.test"
        case .tls, .https13: name = "session-\(index).example.test"
        default: name = "bench.example.test"
        }
        let app: Datagram
        let application = profile.applications[Int(rng.next() % UInt64(profile.applications.count))]
        switch application {
        case .syslog:
          app = .syslog(priority: 134, message: "session \(index) complete")
        case .ntp:
          app = .ntp(transmitTimestamp: 0xe123_4567_0000_0000 + UInt64(index))
        case .sip:
          app = .sipOptions(id: UInt32(index))
        case .netflow5:
          app = .custom(FlowExport(sequence: UInt32(index)))
        case .sflow: app = .custom(InterfaceSample(sequence: UInt32(index)))
        case .coap:
          app = .custom(CoAPRead(id: UInt16(index)))
        case .dns:
          app = .dns(DNSQuery(name, id: UInt16(index), type: index.isMultiple(of: 2) ? 1 : 28))
        }
        plan.applications = [app]
        var items = try Self.session(
          index, scenario: plan, responseSize: responseSize, activity: profile.activity,
          transcripts: &transcripts)
        if case .dns = app {
          // Resolve the application endpoint before the TCP handshake.
          items = Array(items.suffix(2)) + items.dropLast(2)
        }
        let burst =
          profile.activity.map { (base / concurrency + 1).isMultiple(of: $0.burstEvery) } ?? false
        var time =
          clock + rng.next() % (burst ? max(1, profile.startSpread / 10) : profile.startSpread)
        var previous: Bool?
        for item in items {
          if let previous {
            time +=
              previous == item.reply
              ? 30 + rng.next() % 300 : 500 + rng.next() % profile.replyJitter
          }
          if item.newRequest, let a = profile.activity {
            time += a.thinkMicroseconds / 2 + rng.next() % (a.thinkMicroseconds + 1)
          }
          previous = item.reply
          wave.append(
            Scheduled(
              time: time, index: index,
              service: item.check == nil ? service.rawValue : application.rawValue, item: item))
        }
      }
      wave.sort { ($0.time, $0.index) < ($1.time, $1.index) }
      for event in wave {
        let item = event.item
        // One shared FIFO uplink. Timestamp the end of serialization, including
        // minimum frame padding, FCS, preamble and inter-frame gap.
        if let rate = profile.activity?.linkMbps {
          let bits = UInt64(max(60, item.data.count) + 24) * 8
          clock = max(clock, event.time) + (bits + UInt64(rate) - 1) / UInt64(rate)
        } else {
          clock = event.time
        }
        if positions[item.key] == nil {
          positions[item.key] = expectedFlows.count
          expectedFlows.append(
            try ExpectedFlow(
              session: event.index, key: item.key,
              service: event.service, time: clock,
              httpRequests: profile.activity?.requestsPerConnection ?? 1))
        }
        guard let slot = positions[item.key] else { throw BenchError.flows }
        expectedFlows[slot].observe(reply: item.reply, bytes: item.data.count, time: clock)
        try record(item, time: clock)
      }
      clock += profile.activity?.waveGapMicroseconds ?? (20_000 + rng.next() % 100_000)
    }
  }
}
