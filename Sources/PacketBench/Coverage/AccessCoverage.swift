import FlowCraft
import Foundation
import SwiftPacket

extension DecodeCoverage {
  /// Checks for who may use a network, and for how devices are managed.
  static let access: [String: Check] = [
    "radius": Check(scope: ["message", "login", "attribute", "message-authenticator"], observe: radius),
    "radius-accounting": Check(scope: ["message", "status", "cause", "counter"], observe: radius),
    "snmp": Check(scope: snmpParts.union(["request", "error", "value", "exception", "engine", "report"]), observe: snmp),
    "snmp-trap": Check(scope: snmpParts.union(["trap"]), observe: snmp),
  ]
  private static let snmpParts: Set = ["version", "operation", "security"]

  // MARK: RADIUS

  private static func radius(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    for case (let fromServer, let message as RADIUS) in flow.datagrams {
      shown.insert("message.\(message.codeName)")
      var service: String?
      for attribute in message.attributes {
        switch (attribute.name, attribute.contents) {
        case ("User-Name", .text) where !fromServer: shown.insert("attribute.user")
        case ("Calling-Station-Id", .text): shown.insert("attribute.station")
        case ("Framed-IP-Address", .address): shown.insert("attribute.address")
        case ("Framed-IPv6-Address", .addressV6): shown.insert("attribute.ipv6-address")
        case ("NAS-IPv6-Address", .addressV6): shown.insert("attribute.ipv6-nas")
        case ("Reply-Message", .text): shown.insert("attribute.message")
        case ("Tunnel-Client-Endpoint", .text): shown.insert("attribute.tunnel")
        case ("Tunnel-Private-Group-ID", .text): shown.insert("attribute.vlan")
        case ("Connect-Info", .text): shown.insert("attribute.connect-info")
        case ("Message-Authenticator", .bytes): shown.insert("message-authenticator")
        case ("CHAP-Password", .bytes): shown.insert("login.CHAP")
        case ("EAP-Message", .bytes): shown.insert("login.EAP")
        case ("Service-Type", .number(_, let name)): service = name
        case ("Vendor-Specific", .vendor(let vendor, let inner)):
          shown.insert("attribute.vendor")
          if vendor == 311, inner.contains(where: { $0.type == 25 }) { shown.insert("login.MS-CHAPv2") }
        case ("Acct-Status-Type", .number(_, let name?)): shown.insert("status.\(name)")
        case ("Acct-Terminate-Cause", .number(_, let name?)): shown.insert("cause.\(name)")
        case ("Acct-Input-Gigawords", .number): shown.insert("counter.gigawords")
        default: break
        }
      }
      // Devices without a login send their address as the password.
      if message.attribute(2) != nil { shown.insert(service == "Call-Check" ? "login.mac" : "login.PAP") }
    }
    return shown
  }

  // MARK: SNMP

  private static let trapNames = [
    "coldStart", "warmStart", "linkDown", "linkUp", "authenticationFailure", "egpNeighborLoss",
  ]
  private static let reportNames = [
    "usmStatsUnsupportedSecLevels", "usmStatsNotInTimeWindows", "usmStatsUnknownUserNames", "usmStatsUnknownEngineIDs",
    "usmStatsWrongDigests", "usmStatsDecryptionErrors",
  ]

  private static func snmp(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    for (fromServer, layer) in flow.datagrams {
      guard let message = SNMPMessage.parse(Data(layer.layerContents + layer.layerPayload)) else { continue }
      shown.insert("version.\(message.version.name)")
      if let security = message.security, !fromServer {
        shown.insert(
          "security." + (security.isEncrypted ? "authPriv" : security.isAuthenticated ? "authNoPriv" : "noAuthNoPriv"))
      }
      guard let pdu = message.pdu else { continue }
      if pdu.kind != .response, pdu.kind != .report { shown.insert("operation.\(pdu.kind.name)") }
      if pdu.kind.isRequest, pdu.bindings.count > 1 { shown.insert("request.several-names") }
      if pdu.errorStatus > 0 { shown.insert("error.\(pdu.errorName)") }
      if pdu.kind == .set || pdu.kind == .response { shown.formUnion(pdu.bindings.compactMap { behaviour(of: $0.value) }) }
      if let trap = pdu.trap { shown.insert("trap.\(trap.name ?? "enterprise")") }
      for binding in pdu.bindings {
        if binding.name == "1.3.6.1.6.3.1.1.4.1.0", case .object(let trap) = binding.value {
          shown.insert("trap.\(known(trap, "1.3.6.1.6.3.1.1.5.", trapNames) ?? "enterprise")")
        }
        if pdu.kind == .report, let name = known(binding.name, "1.3.6.1.6.3.15.1.1.", reportNames) {
          shown.insert("report.\(name)")
          if name == "usmStatsUnknownEngineIDs" { shown.insert("engine.discovery") }
        }
      }
    }
    return shown
  }

  /// The entry of `names` that the number after `start` counts from one.
  private static func known(_ object: String, _ start: String, _ names: [String]) -> String? {
    guard object.hasPrefix(start), let number = object.dropFirst(start.count).split(separator: ".").first.flatMap({ Int($0) })
    else { return nil }
    return names.indices.contains(number - 1) ? names[number - 1] : nil
  }

  private static func behaviour(of value: SNMPValue) -> String? {
    switch value {
    case .null, .other: nil
    case .integer: "value.integer"
    case .octets: "value.octets"
    case .object: "value.object"
    case .address: "value.address"
    case .counter: "value.counter"
    case .gauge: "value.gauge"
    case .ticks: "value.ticks"
    case .opaque: "value.opaque"
    case .counter64: "value.counter64"
    case .noSuchObject: "exception.noSuchObject"
    case .noSuchInstance: "exception.noSuchInstance"
    case .endOfView: "exception.endOfMibView"
    }
  }
}
