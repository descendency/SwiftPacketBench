import FlowCraft
import Foundation
import SwiftPacket

extension DecodeCoverage {
  /// Checks for routers and controllers.
  static let devices: [String: Check] = [
    "bgp": Check(
      scope: [
        "message", "attribute", "origin", "path", "community", "capability", "family", "evpn", "update", "restart",
        "refresh", "shutdown", "error", "peer",
      ],
      loose: ["path", "capability", "peer", "update.replace"], observe: bgp),
    "modbus": Check(
      scope: ["function", "exception", "diagnostic", "file", "identification", "interface", "session.gateway"],
      observe: modbus),
    "dnp3": dnp3, "dnp3-udp": dnp3,
  ]
  private static let dnp3 = Check(
    scope: [
      "function", "indication", "qualifier", "object", "command", "status", "message.several-frames",
      "message.several-fragments", "link", "session.broadcast",
    ],
    observe: dnp3)

  private static func bgp(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    let families: [BGPFamily: String] = [
      .ipv4Unicast: "ipv4-unicast", BGPFamily(afi: 1, safi: 2): "ipv4-multicast",
      BGPFamily(afi: 1, safi: 4): "ipv4-labeled", BGPFamily(afi: 1, safi: 128): "ipv4-vpn",
      .ipv6Unicast: "ipv6-unicast", BGPFamily(afi: 2, safi: 4): "ipv6-labeled",
      BGPFamily(afi: 2, safi: 128): "ipv6-vpn", .evpn: "l2vpn-evpn", BGPFamily(afi: 1, safi: 133): "ipv4-flowspec",
      BGPFamily(afi: 1, safi: 132): "route-target", BGPFamily(afi: 16388, safi: 71): "link-state",
    ]
    let sides = [flow.client, flow.server].map { stream in
      messages(stream) { BGPMessage.parse($0).map { ($0, $0.bytesConsumed) } }
    }
    let opens = sides.map { $0.first?.open }
    let notifications = sides.joined().compactMap(\.notification)
    var shown = Set<String>()
    if let client = opens[0] {
      if client.capabilities.isEmpty { shown.insert("capability.none") }
      if let server = opens[1] {
        shown.insert(client.autonomousSystem == server.autonomousSystem ? "peer.internal" : "peer.external")
      }
    }
    for notice in notifications {
      shown.insert(notice.code == 4 ? "error.4" : "error.\(notice.code).\(notice.subcode)")
      if notice.shutdownReason != nil { shown.insert("shutdown.reason") }
    }

    for (side, list) in sides.enumerated() {
      let options =
        if let own = opens[side], let other = opens[1 - side] {
          BGPSessionOptions(sender: own, receiver: other)
        } else { BGPSessionOptions() }
      var known = Set<BGPPrefix>()
      for (index, message) in list.enumerated() {
        switch message.type {
        case .open: shown.insert("message.OPEN")
        case .update: shown.insert("message.UPDATE")
        case .notification: shown.insert("message.NOTIFICATION")
        case .keepalive: shown.insert("message.KEEPALIVE")
        case .routeRefresh: shown.insert("message.ROUTE-REFRESH")
        }
        if message.length > 4096 { shown.insert("message.extended") }
        for capability in message.open?.capabilities ?? [] { note(capability, &shown) }
        // The truth record leaves out what a rejected message holds.
        let isLast = index == list.count - 1
        func isRejected(_ code: UInt8) -> Bool { isLast && notifications.contains { $0.code == code } }
        if let refresh = message.routeRefresh, !isRejected(7) {
          if refresh.kind == .begin { shown.insert("refresh.begin") }
          if refresh.kind == .end { shown.insert("refresh.end") }
          if !refresh.filters.isEmpty { shown.insert("refresh.filter") }
        }
        guard let update = message.update(options: options), !isRejected(3) else { continue }
        if update.endOfRIB != nil { shown.insert("restart.end-of-rib") }
        if !update.announced.isEmpty || !update.withdrawn.isEmpty { shown.insert("family.ipv4-unicast") }
        for prefix in update.announced {
          if !known.insert(prefix).inserted { shown.insert("update.replace") }
          if prefix.pathID != nil { shown.insert("update.path-identifier") }
        }
        var (added, removed) = (update.announced.count, update.withdrawn.count)
        for attribute in update.attributes {
          shown.insert("attribute.\(attribute.name ?? "unknown")")
          switch attribute.value {
          case .origin(let origin):
            shown.insert("origin.\(origin == .igp ? "IGP" : origin == .egp ? "EGP" : "INCOMPLETE")")
          case .asPath(let path):
            if path.isEmpty { shown.insert("path.empty") }
            for segment in path {
              switch segment.kind {
              case .set: shown.insert("path.AS_SET")
              case .sequence: shown.insert("path.AS_SEQUENCE")
              case .confederationSequence: shown.insert("path.AS_CONFED_SEQUENCE")
              case .confederationSet: shown.insert("path.AS_CONFED_SET")
              }
              if zip(segment.numbers, segment.numbers.dropFirst()).contains(where: ==) {
                shown.insert("path.prepended")
              }
            }
          case .communities(let list):
            for item in list { shown.insert("community.\(item.name ?? "private")") }
          case .reachable(let family, let hop, let routes):
            added += routes.count
            if let name = families[family] { shown.insert("family.\(name)") }
            if family == .ipv4Unicast, hop.count >= 16 { shown.insert("update.ipv6-next-hop") }
            for case .evpn(let route) in routes {
              switch route.kind {
              case .ethernetAutoDiscovery: shown.insert("evpn.auto-discovery")
              case .macIPAdvertisement: shown.insert("evpn.mac-ip")
              case .inclusiveMulticast: shown.insert("evpn.multicast")
              case .ethernetSegment: shown.insert("evpn.segment")
              case .ipPrefix: shown.insert("evpn.prefix")
              case .other: break
              }
            }
          case .unreachable(_, let routes): removed += routes.count
          case .other where attribute.name != nil: shown.insert("attribute.\(attribute.name!) unread")
          default: break
          }
        }
        if added > 1 { shown.insert("update.several-prefixes") }
        if removed > 0 { shown.insert("update.withdraw") }
      }
    }
    return shown
  }

  private static func note(_ capability: BGPCapability, _ shown: inout Set<String>) {
    let names: [UInt8: String] = [
      1: "multiprotocol", 2: "route-refresh", 3: "outbound-filter", 5: "extended-next-hop", 6: "extended-message",
      9: "role", 64: "graceful-restart", 65: "four-octet-as", 69: "add-path", 70: "enhanced-refresh",
      71: "long-lived-restart", 73: "fqdn",
    ]
    // Three capabilities have no value.
    guard let name = names[capability.code], capability.value != .other || [2, 6, 70].contains(capability.code)
    else { return }
    shown.insert("capability.\(name)")
    if case .gracefulRestart(let restart) = capability.value {
      if restart.isRestarting { shown.insert("restart.restarting") }
      if restart.families.values.contains(true) { shown.insert("restart.forwarding") }
    }
  }

  private static func modbus(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    let diagnostics: [UInt16: String] = [
      0: "echo", 2: "register", 3: "delimiter", 4: "listen-only", 10: "clear", 11: "bus-messages", 12: "bus-errors",
      13: "bus-exceptions", 14: "server-messages", 15: "server-silences", 16: "server-naks", 17: "server-busy",
      18: "bus-overruns", 20: "clear-overrun",
    ]
    var shown = Set<String>()
    for (stream, isRequest) in [(flow.client, true), (flow.server, false)] {
      for message in messages(stream, { ModbusTCPMessage.parse($0).map { ($0, $0.bytesConsumed) } }) {
        if isRequest, message.unitID != 255, message.unitID != 0 { shown.insert("session.gateway") }
        guard let body = message.body(isRequest: isRequest) else { continue }
        shown.insert("function.\(message.functionName ?? "user-defined")")
        switch body {
        case .exception(let exception): shown.insert("exception.\(exception)")
        case .diagnostic(let kind, let data):
          if kind.rawValue == 1 {
            shown.insert(data.first == 0xff ? "diagnostic.restart-clear-log" : "diagnostic.restart")
          } else if let name = diagnostics[kind.rawValue] {
            shown.insert("diagnostic.\(name)")
          }
        case .fileContents(let groups): if groups.count > 1 { shown.insert("file.several-groups") }
        case .identification(let answer):
          let levels: [UInt8: String] = [1: "basic", 2: "regular", 3: "extended", 4: "single"]
          if let level = levels[answer.level] { shown.insert("identification.\(level)") }
          if answer.nextObject != nil { shown.insert("identification.more-follows") }
        case .encapsulated(let type, _): if type == 13 { shown.insert("interface.canopen") }
        default: break
        }
      }
    }
    return shown
  }

  private static func dnp3(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    func read(_ frame: DNP3Frame, _ reassembler: inout DNP3Reassembler) {
      guard let message = reassembler.add(frame) else {
        if let name = frame.functionName, frame.userData.isEmpty || frame.function == 3 { shown.insert("link.\(name)") }
        if !frame.userData.isEmpty { shown.insert("message.several-frames") }
        return
      }
      if frame.isPrimary, frame.function == 3 { shown.insert("link.CONFIRMED_USER_DATA") }
      if frame.isBroadcast { shown.insert("session.broadcast") }
      if message.function != .response { shown.insert("function.\(message.function.name ?? "unknown")") }
      if !message.isFirst { shown.insert("message.several-fragments") }
      shown.formUnion((message.indications?.names ?? []).map { "indication.\($0)" })
      let (objects, isComplete) = message.objects
      // A truth record never has this, so an object that the decoder cannot read shows.
      if !isComplete { shown.insert("object.unknown") }
      for object in objects {
        shown.insert("object.\(object.group):\(object.variation)")
        shown.insert(String(format: "qualifier.%02X", object.qualifier))
        shown.formUnion(object.relayCommands.map { "command.\($0.operation)" })
        guard message.function.isResponse else { continue }
        for status in object.relayCommands.map(\.status) + object.setPoints.map(\.status) where status.rawValue != 0 {
          shown.insert("status.\(status)")
        }
        for case .status(_, _, let code) in object.files where code != 0 {
          shown.insert("status.\(DNP3FileStatus(rawValue: code))")
        }
        shown.formUnion(object.securityErrors.map { "status.\($0)" })
      }
    }
    func frame(_ data: Data) -> (DNP3Frame, Int)? {
      guard case .frame(let frame) = DNP3Frame.parse(data) else { return nil }
      return (frame, frame.bytesConsumed)
    }
    if record.transport == .tcp {
      for stream in [flow.client, flow.server] {
        var reassembler = DNP3Reassembler()
        for frame in messages(stream, frame) { read(frame, &reassembler) }
      }
    } else {
      var reassemblers = [DNP3Reassembler(), DNP3Reassembler()]
      for datagram in flow.datagrams {
        for frame in messages(datagram.layer.layerContents + datagram.layer.layerPayload, frame) { read(frame, &reassemblers[datagram.fromServer ? 1 : 0]) }
      }
    }
    return shown
  }
}
