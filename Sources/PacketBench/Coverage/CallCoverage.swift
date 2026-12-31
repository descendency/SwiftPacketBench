import FlowCraft
import Foundation
import SwiftPacket

extension DecodeCoverage {
  /// Checks for telephone calls.
  static let calls: [String: Check] = [
    "sip": Check(
      scope: sipScope,
      observe: { flow, record in
        sip(flow.datagrams.map { ($0.fromServer, $0.layer) }, record)
      }),
    "sip-tcp": Check(
      scope: sipScope,
      observe: { flow, record in
        var found: [(Bool, any Layer)] = []
        converse(flow, record) { bytes, fromServer in
          switch SIPFramer.parse(bytes) {
          case .message(let message, let count):
            found.append((fromServer, message))
            return .took(count)
          case .keepAlive(let count):
            found.append((fromServer, Payload(bytes.prefix(count))))
            return .took(count)
          case .incomplete, .malformed: return .incomplete
          }
        }
        return sip(found, record)
      }),
  ]

  private static let sipScope: Set<String> = [
    "auth", "code", "content", "event", "form", "header", "keepalive", "method", "path", "registration", "sdp",
  ]
  private static let sipHeaders: [String] =
    ((try? ProtocolCatalog.model("sip").behaviours) ?? []).compactMap {
      $0.name.hasPrefix("header.") ? String($0.name.dropFirst(7)) : nil
    }

  private static func sip(_ layers: [(fromServer: Bool, layer: any Layer)], _ record: ExpectedFlow) -> Set<String> {
    let password = (record.keyLog ?? []).lazy.compactMap { line -> String? in
      let words = line.split(separator: " ")
      return words.first == "SIP_PASSWORD" ? String(words[2]) : nil
    }.first
    var shown = Set<String>()
    /// The REGISTER requests without an answer, and the contacts of each registration.
    var waiting: [String: SIP.Registration] = [:]
    var known: [String: Set<String>] = [:]
    /// Whether the caller has sent an offer that waits for its answer.
    var offers: [String: Bool] = [:]
    for (_, layer) in layers {
      guard let message = layer as? SIP else {
        if let payload = layer as? Payload, payload.bytes.allSatisfy({ $0 == 13 || $0 == 10 }) {
          shown.insert("keepalive.crlf")
        }
        continue
      }
      let id = message.callID ?? ""
      let number = "\(message.sequence?.number ?? 0) \(id)"
      let media = message.sessionDescription
      switch message.kind {
      case .request(let method, _, _):
        shown.insert("method.\(method)")
        if method == "INVITE" || method == "UPDATE" { offers[number] = media != nil }
        if media != nil { shown.insert(method == "ACK" ? "sdp.answer" : "sdp.offer") }
        if let password, let login = message.credentials.first {
          let isRight = login.isAuthentic(password: password, method: method) == true
          shown.insert("auth.\(isRight ? login.parameters["algorithm"] ?? "unread" : "wrong-password")")
        }
        if let registration = message.registration { waiting[number] = registration }
        if method == "NOTIFY", let event = message.event {
          shown.insert("event.\(event.value)")
          if message.subscriptionState?.value == "terminated" { shown.insert("event.terminated") }
          if event.value == "message-summary", message.messageSummary?.counts["voice-message"]?.old != 8 {
            shown.insert("event.unread")
          }
        }
      case .response(_, let code, _):
        shown.insert("code.\(code)")
        if media != nil { shown.insert(offers[number] == false ? "sdp.offer" : "sdp.answer") }
        guard message.sequence?.method == "REGISTER", (200..<300).contains(code), let request = waiting[number] else { break }
        switch request {
        case .query: if message.contacts.count == 2 { shown.insert("registration.query") }
        case .removal: shown.insert("registration.removal")
        case .bindings(let contacts):
          guard Set(contacts.map(\.uri)).isSubset(of: message.contacts.map(\.uri)) else { break }
          shown.insert("registration.bindings")
          if known[id]?.isSuperset(of: contacts.map(\.uri)) == true { shown.insert("registration.refresh") }
          known[id, default: []].formUnion(contacts.map(\.uri))
        }
      }
      for name in sipHeaders where message.header(name) != nil { shown.insert("header.\(name)") }
      if message.headers.contains(where: { $0.name.count == 1 }) { shown.insert("form.compact") }
      // The decoder joins folded lines, so the bytes tell that there was one.
      let head = message.layerContents.dropLast(message.body.count)
      if head.range(of: Data("\r\n ".utf8)) != nil, message.header("Via") != nil { shown.insert("form.folded") }
      if message.vias.count > 1 { shown.insert("path.several-hops") }

      if let media { note(media, &shown) }
      for part in message.body.isEmpty ? [] : message.entity.allParts {
        switch part.contentType.value {
        case "multipart/mixed": if part.parts.count == 2 { shown.insert("content.multipart") }
        case "application/sdp": shown.insert(media == nil ? "content.unread" : "content.sdp")
        case "application/isup": if message.telephoneMessage?.name == "initial address" { shown.insert("content.isup") }
        case "application/pidf+xml": if message.presence == ["t1": true] { shown.insert("content.pidf") }
        case "application/dtmf-relay": if message.keyPress?.durationMilliseconds == 160 { shown.insert("content.dtmf-relay") }
        case "message/sipfrag": if message.fragment != nil { shown.insert("content.sipfrag") }
        case "text/plain": if part.text?.isEmpty == false { shown.insert("content.text") }
        default: break
        }
      }
    }
    return shown
  }

  private static func note(_ session: SessionDescription, _ shown: inout Set<String>) {
    for media in session.media {
      if media.direction == .sendOnly { shown.insert("sdp.hold") }
      if media.kind == "video" { shown.insert(media.isRejected ? "sdp.rejected-stream" : "sdp.video") }
      if media.hasTelephoneEvents { shown.insert("sdp.dtmf") }
      if media.cryptos.first?.key.count == 30 { shown.insert("sdp.srtp") }
      if media.candidates.first?.kind == "host", media.iceCredentials != nil { shown.insert("sdp.ice") }
      if media.fingerprint?.bytes.count == 32, media.setup == "actpass" { shown.insert("sdp.dtls") }
    }
  }
}
