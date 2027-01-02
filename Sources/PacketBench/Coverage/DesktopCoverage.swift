import FlowCraft
import Foundation
import SwiftPacket

extension DecodeCoverage {
  /// Checks for remote desktops.
  static let desktops: [String: Check] = [
    "rdp": Check(
      scope: [
        "request", "offer", "security", "answer", "failure", "client", "color-depth", "channel", "method", "level",
        "certificate", "result", "login", "auth", "credssp", "session.tls", "session.credssp", "session.disconnect",
      ], observe: rdp),
    "rdpeudp": Check(
      scope: [
        "client-version", "server-version", "mode", "request", "handshake.cookie-hash", "handshake.downgrade",
        "handshake.smaller-datagrams",
      ], observe: { flow, _ in rdpeudp(flow.datagrams.map { ($0.fromServer, Data($0.layer.layerContents + $0.layer.layerPayload)) }) }),
  ]

  /// Reads both sides of an RDP connection, whose login can come before RDP's own messages.
  struct DesktopReader {
    enum Message {
      case rdp(RDPMessage), login(CredSSPMessage)
      case authorization(UInt32)
    }
    private var security = RDPSecurityProtocols.standard
    private var logsIn = false, awaitsAuthorization = false

    mutating func next(_ bytes: Data, _ fromServer: Bool) -> (message: Message, step: Step)? {
      if logsIn {
        if awaitsAuthorization, fromServer {
          guard bytes.count >= 4 else { return nil }
          (logsIn, awaitsAuthorization) = (false, false)
          return (.authorization(bytes.prefix(4).reversed().reduce(0) { $0 << 8 | UInt32($1) }), .took(4))
        }
        guard case .message(let message, let count) = CredSSPMessage.parse(bytes) else { return nil }
        if message.hasCredentials {
          awaitsAuthorization = security.contains(.credSSPEarlyAuthorization)
          logsIn = awaitsAuthorization
        }
        return (.login(message), .took(count))
      }
      guard case .message(let message, let count) = RDPFramer.parse(bytes) else { return nil }
      if case .connectionConfirm(.selected(let chosen, _)) = message, chosen != .standard {
        security = chosen
        logsIn = !chosen.isDisjoint(with: [.credSSP, .credSSPEarlyAuthorization])
        return (.rdp(message), .secures(count))
      }
      return (.rdp(message), .took(count))
    }
  }

  private static func rdp(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    var reader = DesktopReader()
    converse(flow, record) { bytes, fromServer in
      guard let (message, step) = reader.next(bytes, fromServer) else { return .incomplete }
      if case .secures = step { shown.insert("session.tls") }
      switch message {
      case .rdp(let message): note(message, &shown)
      case .login(let message):
        shown.insert("session.credssp")
        for token in message.tokens where NTLMMessage.parse(SPNEGOToken.parse(token)?.token ?? token) != nil {
          shown.insert("auth.NTLM")
        }
        if message.errorCode == 0xc000_006d { shown.insert("credssp.STATUS_LOGON_FAILURE") }
      case .authorization(let code): if code == 5 { shown.insert("credssp.ACCESS_DENIED") }
      }
      return step
    }
    return shown
  }

  private static func note(_ message: RDPMessage, _ shown: inout Set<String>) {
    switch message {
    case .connectionRequest(let request):
      if request.cookie != nil { shown.insert("request.cookie") }
      if request.routingToken != nil { shown.insert("request.routing-token") }
      guard let offer = request.protocols else {
        shown.insert("request.old-client")
        return
      }
      if offer != .standard { for name in offer.names { shown.insert("offer.\(name)") } }
      for (bit, name) in [(1, "restricted-admin"), (2, "redirected-authentication"), (8, "correlation")] as [(UInt8, String)]
      where request.flags & bit != 0 { shown.insert("request.\(name)") }
    case .connectionConfirm(.accepted): shown.insert("answer.old-server")
    case .connectionConfirm(.selected(let chosen, _)): for name in chosen.names { shown.insert("security.\(name)") }
    case .connectionConfirm(.failure(let failure)): shown.insert("failure.\(failure)")
    case .clientSettings(let settings):
      if let core = settings.core {
        if let depth = core.highColorDepth {
          shown.insert("color-depth.\(core.wants32Bits ? 32 : depth)")
        } else {
          shown.insert("client.minimal")
        }
        if core.productID?.isEmpty == false { shown.insert("client.product-id") }
      }
      for channel in settings.channels { shown.insert("channel.\(channel.name)") }
      if settings.monitorCount ?? 1 > 1 { shown.insert("client.monitors") }
      if settings.redirectedSession != nil { shown.insert("client.redirected-session") }
    case .serverSettings(let settings):
      if settings.result == 11 { shown.insert("result.too-many-channels") }
      if settings.conferenceResult == 1 { shown.insert("result.user-rejected") }
      if settings.conferenceResult == 2 { shown.insert("result.resources-not-available") }
      if let method = settings.encryptionMethod, method != 0, let level = settings.encryptionLevel {
        shown.formUnion([
          "method.\(RDPServerSettings.methodName(method))", "level.\(RDPServerSettings.levelName(level))", "security.RDP",
        ])
      }
      if settings.isCertificateTemporary { shown.insert("certificate.temporary") }
      switch settings.certificate {
      case .proprietary(keyBits: 512, exponent: 65537)?: shown.insert("certificate.proprietary")
      case .x509(let chain)? where chain.allSatisfy({ (try? X509Certificate(der: $0)) != nil }): shown.insert("certificate.x509")
      default: break
      }
    case .data(_, true, let data):
      guard let info = RDPClientInfo(data), info.user == "alice", info.clientAddress != nil else { return }
      if info.hasPassword { shown.insert("login.password") }
      if info.isAutomaticLogin { shown.insert("login.automatic") }
      if !info.shell.isEmpty { shown.insert("login.shell") }
    case .disconnect(reason: 3): shown.insert("session.disconnect")
    default: break
    }
  }

  private static func rdpeudp(_ datagrams: [(fromServer: Bool, bytes: Data)]) -> Set<String> {
    var shown = Set<String>()
    var request: RDPEUDPHandshake?
    for (fromServer, bytes) in datagrams {
      guard let handshake = RDPEUDPHandshake(bytes), handshake.isAnswer == fromServer else { continue }
      let version = handshake.version.map { $0 == 0x101 ? 3 : Int($0) } ?? 1
      shown.insert("\(fromServer ? "server" : "client")-version.\(version)")
      shown.insert(handshake.isLossy ? "mode.lossy" : "mode.reliable")
      if handshake.correlationID != nil { shown.insert("request.correlation") }
      if handshake.cookieHash != nil { shown.insert("handshake.cookie-hash") }
      if handshake.downstreamMTU < 1232 { shown.insert("handshake.smaller-datagrams") }
      if let request, fromServer, RDPEUDPHandshake.version(of: request, and: handshake) < (request.version == 0x101 ? 3 : Int(request.version ?? 1)) {
        shown.insert("handshake.downgrade")
      }
      if !fromServer { request = handshake }
    }
    return shown
  }
}
