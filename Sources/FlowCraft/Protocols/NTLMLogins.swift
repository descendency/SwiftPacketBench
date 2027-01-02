import Foundation

// What a monitor should report for the NTLM logins that other protocols carry.

extension NTLM {
  /// The login as one transaction, whatever carried it.
  func expected(isEmpty: Bool = false, accepted: Bool = true) -> ExpectedTransaction {
    ExpectedTransaction(
      "ntlm", request: isEmpty ? "anonymous" : "\(domain)\\\(user)", response: accepted ? "accepted" : "refused",
      accepted ? .ok : .error,
      fields: details([
        "user": user, "domain": domain, "host": "WS01", "target": "EXAMPLE", "server": "\(host.lowercased()).example.test",
      ]))
  }
}

extension HTTPModel {
  /// The requests of an NTLM login: an offer, the proof after the challenge and, if it is right, a further page.
  struct NTLMSteps {
    let login: NTLM
    /// `NTLM` or `Negotiate`, which wraps the messages (RFC 4178).
    let scheme: String
    let offer, challenge, proof: String

    init(_ scheme: String, _ out: inout ConversationBuilder) {
      let login = NTLM(host: "WEB1", seals: false, &out.rng)
      let isWrapped = scheme == "Negotiate"
      func header(_ token: [UInt8]) -> String { "\(scheme) \(Data(token).base64EncodedString())" }
      self.login = login
      self.scheme = scheme
      offer = header(isWrapped ? SPNEGO.ntlm(login.negotiate) : login.negotiate)
      challenge = header(isWrapped ? SPNEGO.more(login.challenge) : login.challenge)
      let last = login.authenticate(isEmpty: false)
      proof = header(isWrapped ? SPNEGO.answer(last) : last)
      if !out.conversation.keyLog.contains(Self.key) { out.logKey(Self.key) }
    }
    private static let key = "NTLM_HASH \(hex(NTLM.hash))"
  }
}
