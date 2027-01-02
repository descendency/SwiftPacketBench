import Foundation
import PacketCraft

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

/// Questions and answers about revoked certificates, as RFC 6960 and RFC 8954 define them. Their signatures prove
/// nothing.
enum OCSP {
  /// The certificate in question: hashes of its issuer's name and key, and its number.
  struct ID: Sendable {
    var usesSHA256 = false
    var nameHash, keyHash, serial: [UInt8]

    /// `issuer` is its encoded name, and `key` the content of its public key.
    init(issuer: [UInt8], key: [UInt8], serial: [UInt8], usesSHA256: Bool = false) {
      func hash(_ bytes: [UInt8]) -> [UInt8] {
        usesSHA256 ? Array(SHA256.hash(data: bytes)) : Array(Insecure.SHA1.hash(data: bytes))
      }
      (nameHash, keyHash) = (hash(issuer), hash(key))
      self.serial = Array(serial.drop { $0 == 0 })
      self.usesSHA256 = usesSHA256
    }

    fileprivate var encoded: [UInt8] {
      let algorithm = DER.object(usesSHA256 ? [2, 16, 840, 1, 101, 3, 4, 2, 1] : [1, 3, 14, 3, 2, 26])
      return DER.sequence(
        DER.sequence(algorithm, [5, 0]), DER.tlv(4, nameHash), DER.tlv(4, keyHash), DER.integer(serial))
    }
    /// As the truth shows it.
    fileprivate var text: String { "\(usesSHA256 ? "sha256" : "sha1") \(hex(nameHash)) \(hex(keyHash)) \(hex(serial))" }
  }

  enum Status: Sendable {
    case good, unknown
    case revoked(UInt64, Int?)
  }

  struct Answer: Sendable {
    var id: ID
    var status = Status.good
    var thisUpdate: UInt64
    var nextUpdate: UInt64?
  }

  enum Responder: Sendable {
    case name(String)
    case key([UInt8])
  }

  /// The names of RFC 5280 section 5.3.1. Number 7 is not used.
  static let reasons: [(Int, String)] = [
    (0, "unspecified"), (1, "keyCompromise"), (2, "cACompromise"), (3, "affiliationChanged"), (4, "superseded"),
    (5, "cessationOfOperation"), (6, "certificateHold"), (8, "removeFromCRL"), (9, "privilegeWithdrawn"),
    (10, "aACompromise"),
  ]
  static let failures: [(Int, String)] = [
    (1, "malformedRequest"), (2, "internalError"), (3, "tryLater"), (5, "sigRequired"), (6, "unauthorized"),
  ]

  private static let basic: [UInt64] = [1, 3, 6, 1, 5, 5, 7, 48, 1, 1]

  /// `seconds` since 1970 as GeneralizedTime.
  static func time(_ seconds: UInt64) -> [UInt8] {
    // The days of years that begin in March, so that a leap day is the last.
    let days = Int(seconds / 86_400) + 719_468
    let era = days / 146_097
    let day = days % 146_097
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365
    let rest = day - (365 * year + year / 4 - year / 100)
    let month = (5 * rest + 2) / 153
    let date = (month < 10 ? month + 3 : month - 9, rest - (153 * month + 2) / 5 + 1)
    func two(_ value: Int) -> String { value < 10 ? "0\(value)" : "\(value)" }
    let clock = Int(seconds % 86_400)
    return DER.text(
      "\(year + era * 400 + (date.0 < 3 ? 1 : 0))\(two(date.0))\(two(date.1))"
        + "\(two(clock / 3600))\(two(clock / 60 % 60))\(two(clock % 60))Z", 0x18)
  }

  private static func nonce(_ value: [UInt8], _ tag: UInt8) -> [UInt8] {
    DER.context(
      tag, DER.sequence(DER.sequence(DER.object([1, 3, 6, 1, 5, 5, 7, 48, 1, 2]), DER.tlv(4, DER.tlv(4, value)))))
  }
  private static func signature(_ rng: inout FixtureRandom) -> [UInt8] {
    DER.sequence(DER.object([1, 2, 840, 10045, 4, 3, 2])) + DER.tlv(3, [0] + Certificate.signature(.p256, &rng))
  }

  static func request(
    _ ids: [ID], nonce: [UInt8]? = nil, name: String? = nil, signed: Bool = false, _ rng: inout FixtureRandom
  ) -> [UInt8] {
    var body = name.map { DER.context(1, DER.context(4, Certificate.common($0))) } ?? []
    body += DER.tlv(0x30, ids.flatMap { DER.sequence($0.encoded) })
    body += nonce.map { self.nonce($0, 2) } ?? []
    return DER.sequence(DER.tlv(0x30, body), signed ? DER.context(0, DER.tlv(0x30, signature(&rng))) : [])
  }

  static func response(
    _ answers: [Answer], from responder: Responder, at time: UInt64, nonce: [UInt8]? = nil,
    certificate: [UInt8]? = nil, _ rng: inout FixtureRandom
  ) -> [UInt8] {
    let list = answers.flatMap { answer in
      let status: [UInt8] =
        switch answer.status {
        case .good: [0x80, 0]
        case .unknown: [0x82, 0]
        case .revoked(let date, let reason):
          DER.tlv(0xa1, self.time(date) + (reason.map { DER.context(0, DER.enumerated($0)) } ?? []))
        }
      return DER.sequence(
        answer.id.encoded, status, self.time(answer.thisUpdate),
        answer.nextUpdate.map { DER.context(0, self.time($0)) } ?? [])
    }
    let name =
      switch responder {
      case .name(let name): DER.context(1, Certificate.common(name))
      case .key(let hash): DER.context(2, DER.tlv(4, hash))
      }
    let body = DER.sequence(name, self.time(time), DER.tlv(0x30, list), nonce.map { self.nonce($0, 1) } ?? [])
    let whole = DER.sequence(body, signature(&rng), certificate.map { DER.context(0, DER.sequence($0)) } ?? [])
    return DER.sequence(
      DER.enumerated(0), DER.context(0, DER.sequence(DER.object(basic), DER.tlv(4, whole))))
  }

  static func failure(_ status: Int) -> [UInt8] { DER.sequence(DER.enumerated(status)) }

  /// What a monitor should say about one message, in the order of the columns of `ocsp.log`. Those that were
  /// asked for and got no answer come last.
  static func truth(
    _ method: String, status: String?, asked: [ID] = [], _ answers: [Answer] = [], from responder: Responder? = nil,
    at time: UInt64? = nil
  ) -> String {
    let source: String =
      switch responder {
      case .name(let name): "CN=\(name)"
      case .key(let hash): hex(hash)
      case nil: "-"
      }
    let end = "\(time.map { "\($0)" } ?? "-") \(source)"
    func text(_ value: UInt64?) -> String { value.map { "\($0)" } ?? "-" }
    var rows = answers.map { answer in
      let status: String =
        switch answer.status {
        case .good: "good - -"
        case .unknown: "unknown - -"
        case .revoked(let date, let reason):
          "revoked \(date) \(reason.flatMap { number in reasons.first { $0.0 == number }?.1 } ?? "-")"
        }
      return "\(method) successful \(answer.id.text) \(status) \(answer.thisUpdate) \(text(answer.nextUpdate)) \(end)"
    }
    let known = Set(answers.map(\.id.text))
    rows += asked.filter { !known.contains($0.text) }.map { "\(method) \(status ?? "-") \($0.text) - - - - - \(end)" }
    if rows.isEmpty { rows = ["\(method) \(status ?? "-") - - - - - - - - - \(end)"] }
    return rows.joined(separator: "; ")
  }
}

extension Certificate {
  /// An answer that the first certificate of a chain is good, with what it says. Its issuer may be missing.
  static func staple(_ chain: [[UInt8]], issuer: String, _ rng: inout FixtureRandom) -> (bytes: [UInt8], truth: String) {
    // version, serial number
    func element(_ bytes: [UInt8], _ place: Int) -> Range<Int> {
      let count = Int(bytes[place + 1])
      guard count >= 128 else { return place + 2..<place + 2 + count }
      let start = place + 2 + count - 128
      return start..<start + bytes[place + 2..<start].reduce(0) { $0 << 8 | Int($1) }
    }
    let leaf = chain[0]
    let body = element(leaf, element(leaf, 0).lowerBound)
    let serial = Array(leaf[element(leaf, body.lowerBound + 5)])
    let id = OCSP.ID(issuer: common(issuer), key: chain.count > 1 ? key(chain[1]) : rng.bytes(65), serial: serial)
    let update = captureStart - rng.next() % 200_000
    let answer = OCSP.Answer(id: id, thisUpdate: update, nextUpdate: update + 604_800)
    let responder = OCSP.Responder.key(id.keyHash)
    return (
      OCSP.response([answer], from: responder, at: update, &rng),
      OCSP.truth("stapled", status: "successful", [answer], from: responder, at: update)
    )

    /// The content of the public key of a certificate.
    func key(_ bytes: [UInt8]) -> [UInt8] {
      let body = element(bytes, element(bytes, 0).lowerBound)
      var place = body.lowerBound
      // The key follows the version, number, algorithm, issuer, validity and subject.
      for _ in 0..<6 { place = element(bytes, place).upperBound }
      let first = element(bytes, element(bytes, place).lowerBound)
      return Array(bytes[element(bytes, first.upperBound)].dropFirst())
    }
  }
}

/// The second at which captures begin.
private let captureStart = UInt64(FlowCapture.epochSeconds)

extension ConversationBuilder {
  /// Adds a field to the latest transaction.
  mutating func amend(_ name: String, _ value: String) {
    func add(_ list: inout [ExpectedTransaction]) {
      guard let last = list.indices.last else { return }
      list[last].fields = (list[last].fields ?? [:]).merging([name: value]) { $1 }
    }
    if !isSecured { add(&conversation.transactions) }
    add(&conversation.decrypted)
  }

  /// A request of HTTP for a model of something that HTTP carries.
  mutating func visit(
    _ method: String, _ target: String, _ headers: [(String, String)] = [], body: Content? = nil, status: Int = 200,
    type: String, answer: Content, _ name: String, _ truth: String?
  ) {
    let known = conversation.behaviours
    HTTPModel.visit(method, target, headers, body: body, status: status, type: type, answer: answer, &self)
    conversation.behaviours = known
    if let truth { amend(name, truth) }
  }
}

/// OCSP over HTTP (RFC 6960 appendix A).
struct OCSPModel: ProtocolModel {
  let name = "ocsp"
  let port: UInt16 = 80
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours =
    behaviourList([
      "RFC 6960 appendix A.1": "method.POST method.GET path.escaped path.plain",
      "RFC 6960 section 4.1":
        "request.named request.signed request.several id.sha1 id.sha256 request.service-locator",
      "RFC 6960 section 4.2":
        "status.successful status.malformedRequest status.internalError status.tryLater status.sigRequired "
        + "status.unauthorized certificate.good certificate.revoked certificate.unknown responder.name responder.key "
        + "answer.certificate answer.several answer.partial answer.no-next-update answer.archive-cutoff",
      "RFC 8954": "nonce", "RFC 9110": "server.unavailable",
    ]) + OCSP.reasons.map { Behaviour(name: "reason.\($0.1)", source: "RFC 5280 section 5.3.1") }

  private struct Options {
    var method = "POST"
    var escapes = true
    var count = 1
    var usesSHA256 = false
    var nonce = false
    var named = false, signed = false
    var status = OCSP.Status.good
    /// How many of the certificates get an answer.
    var answered = Int.max
    var byName = false
    var certificate = false
    var hasNext = true
    var failure: (Int, String)?
    /// The server answers with a page.
    var unavailable = false
  }

  private static func ask(_ options: Options, _ out: inout ConversationBuilder) {
    out.site = out.site ?? "ocsp.example.test"
    let issuer = Certificate.common("Bench Issuing CA 1")
    let key = PublicKey.p256(&out.rng)
    let ids = (0..<options.count).map { _ in
      OCSP.ID(issuer: issuer, key: key, serial: [0x4d] + out.rng.bytes(15), usesSHA256: options.usesSHA256)
    }
    let nonce = options.nonce ? out.rng.bytes(16) : nil
    let request = OCSP.request(
      ids, nonce: nonce, name: options.named ? "bench-client" : nil, signed: options.signed, &out.rng)
    let update = UInt64(FlowCapture.epochSeconds) - out.number(600..<300_000)
    var answers = [OCSP.Answer]()
    var responder: OCSP.Responder?
    var body: [UInt8]
    var status: String?
    if let (code, name) = options.failure {
      (body, status) = (OCSP.failure(code), name)
      out.cover("status.\(name)")
    } else {
      answers = ids.prefix(options.answered).map {
        OCSP.Answer(id: $0, status: options.status, thisUpdate: update, nextUpdate: options.hasNext ? update + 604_800 : nil)
      }
      var certificate: [UInt8]?
      if options.certificate {
        certificate = Certificate(subject: "Bench OCSP Responder", issuer: "Bench Issuing CA 1").encoded(&out.rng)
        out.cover("answer.certificate")
      }
      responder =
        options.byName ? .name("Bench OCSP Responder") : .key(Array(Insecure.SHA1.hash(data: key)))
      body = OCSP.response(answers, from: responder!, at: update, nonce: nonce, certificate: certificate, &out.rng)
      status = "successful"
    }
    let type: String
    if options.unavailable {
      (answers, responder, status) = ([], nil, nil)
      body = Array("<html><body>Service Unavailable</body></html>\n".utf8)
      type = "text/html"
      out.cover("server.unavailable")
    } else {
      type = "application/ocsp-response"
      if options.failure == nil {
        out.cover("status.successful", options.byName ? "responder.name" : "responder.key")
        switch options.status {
        case .good: out.cover("certificate.good")
        case .unknown: out.cover("certificate.unknown")
        case .revoked(_, let reason):
          out.cover("certificate.revoked")
          if let name = OCSP.reasons.first(where: { $0.0 == reason })?.1 { out.cover("reason.\(name)") }
        }
        if answers.count > 1 { out.cover("answer.several") }
        if answers.count < ids.count { out.cover("answer.partial") }
        if !options.hasNext { out.cover("answer.no-next-update") }
      }
    }
    let truth = OCSP.truth(
      options.method, status: status, asked: ids, answers, from: responder, at: status == "successful" ? update : nil)
    let code = options.unavailable ? 503 : 200
    if options.method == "POST" {
      out.visit(
        "POST", "/", [("Content-Type", "application/ocsp-request")], body: Content(request), status: code, type: type,
        answer: Content(body), "ocsp", truth)
    } else {
      var path = Data(request).base64EncodedString()
      if options.escapes {
        for (letter, code) in [("/", "%2F"), ("+", "%2B"), ("=", "%3D")] {
          path = path.replacingOccurrences(of: letter, with: code)
        }
      }
      out.visit("GET", "/" + path, status: code, type: type, answer: Content(body), "ocsp", truth)
      // Some requests have nothing to escape.
      out.cover(path.contains("%") ? "path.escaped" : "path.plain")
    }
    out.cover("method.\(options.method)", options.usesSHA256 ? "id.sha256" : "id.sha1")
    if ids.count > 1 { out.cover("request.several") }
    if options.nonce { out.cover("nonce") }
    if options.named { out.cover("request.named") }
    if options.signed { out.cover("request.signed") }
  }

  private static func recipe(_ name: String, _ weight: UInt64, _ set: @escaping @Sendable (inout Options) -> Void) -> Recipe {
    Recipe(name, weight, ends: false) { out in
      var options = Options()
      set(&options)
      ask(options, &out)
    }
  }

  private static let revocation = UInt64(FlowCapture.epochSeconds) - 5_000_000

  private static let recipes: [Recipe] =
    [
      recipe("post", 500) { _ in },
      recipe("get", 300) { $0.method = "GET" },
      recipe("get.plain", 60) { ($0.method, $0.escapes) = ("GET", false) },
      recipe("nonce", 60) { $0.nonce = true },
      recipe("sha256", 20) { ($0.usesSHA256, $0.byName) = (true, true) },
      recipe("responder", 60) { ($0.certificate, $0.byName) = (true, true) },
      recipe("several", 20) { $0.count = 3 },
      recipe("partial", 5) { ($0.count, $0.answered) = (3, 1) },
      recipe("signed", 5) { ($0.signed, $0.named) = (true, true) },
      recipe("no-next-update", 20) { $0.hasNext = false },
      recipe("unknown", 10) { $0.status = .unknown },
      recipe("revoked", 20) { $0.status = .revoked(revocation, nil) },
      recipe("unavailable", 10) { $0.unavailable = true },
      recipe("get.unavailable", 5) { ($0.method, $0.unavailable) = ("GET", true) },
    ]
    + OCSP.reasons.map { number, name in
      recipe("revoked.\(name)", 2) { $0.status = .revoked(revocation, number) }
    }
    + OCSP.failures.map { failure in recipe("failure.\(failure.1)", 5) { $0.failure = failure } }
}
