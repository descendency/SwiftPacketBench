import PacketCraft

/// TLS over TCP from SSL 3.0 to TLS 1.3. Each case is one connection.
struct TLSModel: ProtocolModel {
  let name = "tls"
  let port: UInt16 = 443
  let transport = Conversation.Transport.tcp

  private struct Recipe {
    let info: ProtocolCase
    let options: TLSOptions
  }

  var cases: [ProtocolCase] { Self.recipes.map(\.info) }

  func build(_ index: Int, _ out: inout ConversationBuilder) throws {
    try TLSSession.write(Self.recipes[index].options, &out)
  }

  private static func recipe(
    _ name: String, _ weight: UInt64, _ change: (inout TLSOptions) -> Void = { _ in }
  ) -> Recipe {
    var options = TLSOptions()
    change(&options)
    return Recipe(info: ProtocolCase(name, weight, ends: true), options: options)
  }

  /// TLS 1.2 with the most common suite.
  private static func older(
    _ name: String, _ weight: UInt64, _ change: @escaping (inout TLSOptions) -> Void = { _ in }
  ) -> Recipe {
    recipe(name, weight) {
      $0.version = 0x0303
      $0.suite = .rsa128
      $0.key = .rsa(2048)
      change(&$0)
    }
  }

  private static let recipes: [Recipe] = modern + classic + failures

  private static let modern: [Recipe] = [
    recipe("full", 2500) {
      $0.group = .hybrid
      $0.tickets = 2
    },
    recipe("full.x25519", 1500) {
      $0.suite = .aes256
      $0.key = .rsa(2048)
      $0.tickets = 1
      $0.close = .clientOnly
    },
    recipe("full.library", 600) {
      $0.browser = false
      $0.alpn = "http/1.1"
      $0.tickets = 1
    },
    recipe("chacha20", 200) {
      $0.suite = .chacha
      $0.tickets = 2
    },
    recipe("group.p256", 150) { $0.group = .p256 },
    recipe("group.p384", 40) {
      $0.group = .p384
      $0.suite = .aes256
      $0.key = .p384
    },
    recipe("group.ffdhe2048", 4) {
      $0.group = .ffdhe2048
      $0.browser = false
    },
    recipe("aes-ccm", 4) {
      $0.suite = .ccm
      $0.browser = false
      $0.alpn = nil
    },
    recipe("hello-retry", 60) {
      $0.retry = true
      $0.group = .p384
      $0.suite = .aes256
    },
    recipe("resume", 1500) {
      $0.resumption = .psk
      $0.tickets = 1
    },
    recipe("resume.psk-only", 10) {
      $0.resumption = .pskOnly
      $0.browser = false
      $0.alpn = nil
    },
    recipe("early-data", 100) {
      $0.resumption = .psk
      $0.earlyData = true
    },
    recipe("early-data.rejected", 15) {
      $0.resumption = .psk
      $0.earlyData = false
    },
    recipe("client-certificate", 40) {
      $0.browser = false
      $0.clientCertificate = .sent
      $0.alpn = nil
    },
    recipe("client-certificate.missing", 6) {
      $0.browser = false
      $0.clientCertificate = .missing
      $0.alpn = nil
    },
    recipe("post-handshake-auth", 3) {
      $0.browser = false
      $0.postHandshakeCertificate = true
      $0.alpn = "http/1.1"
    },
    recipe("key-update", 10) { $0.updatesKeys = true },
    recipe("stapled", 300) {
      $0.stapled = true
      $0.timestamps = true
    },
    recipe("certificate.compressed", 200) { $0.compressedCertificate = true },
    recipe("certificate.ed25519", 5) {
      $0.key = .ed25519
      $0.browser = false
      $0.alpn = nil
    },
    recipe("record-limit", 10) {
      $0.recordLimit = 512
      $0.browser = false
      $0.alpn = "http/1.1"
    },
    recipe("record-padding", 10) { $0.padding = 64 },
    recipe("hello.fragmented", 20) { $0.helloPieces = [5, 200, 90] },
    recipe("no-server-name", 40) {
      $0.sendsName = false
      $0.addressCertificate = true
    },
    recipe("dns", 60) {
      $0.alpn = "dot"
      $0.browser = false
    },
    recipe("no-close-alert", 200) { $0.close = .neither },
  ]

  private static let classic: [Recipe] = [
    older("tls12", 400) { $0.tickets = 1 },
    older("tls12.ecdsa", 200) {
      $0.suite = .ecdsa128
      $0.key = .p256
      $0.falseStart = true
    },
    older("tls12.aes256", 100) {
      $0.suite = .rsa256
      $0.chain = 2
      $0.alpn = "http/1.1"
      $0.browser = false
    },
    older("tls12.p384", 20) {
      $0.suite = .ecdsa256
      $0.key = .p384
      $0.group = .p384
    },
    older("tls12.chacha20", 30) { $0.suite = .rsaChaCha },
    older("tls12.cbc", 30) {
      $0.suite = .rsaCBC
      $0.group = .p256
      $0.browser = false
      $0.alpn = "http/1.1"
    },
    older("tls12.cbc-sha256", 10) {
      $0.suite = .keyCBC256
      $0.browser = false
      $0.alpn = "http/1.1"
    },
    older("tls12.cbc-sha384", 10) {
      $0.suite = .rsaCBC384
      $0.browser = false
      $0.alpn = "http/1.1"
    },
    older("tls12.ccm8", 5) {
      $0.suite = .ccm8
      $0.key = .p256
      $0.browser = false
      $0.alpn = nil
    },
    older("tls12.rsa", 40) {
      $0.suite = .keyRSA
      $0.browser = false
      $0.alpn = nil
    },
    older("tls12.dhe", 20) {
      $0.suite = .dhe
      $0.browser = false
      $0.alpn = nil
    },
    older("tls12.psk", 5) {
      $0.suite = .psk
      $0.browser = false
      $0.alpn = nil
    },
    older("tls12.session-id", 60) { $0.resumption = .session },
    older("tls12.ticket", 120) { $0.resumption = .ticket },
    older("tls12.client-certificate", 40) {
      $0.clientCertificate = .sent
      $0.browser = false
      $0.alpn = nil
    },
    older("tls12.client-certificate.missing", 10) {
      $0.clientCertificate = .missing
      $0.browser = false
      $0.alpn = nil
    },
    older("tls12.stapled", 60) {
      $0.stapled = true
      $0.timestamps = true
    },
    older("tls12.renegotiation", 5) {
      $0.renegotiates = true
      $0.browser = false
      $0.alpn = "http/1.1"
    },
    older("tls12.name-warning", 5) { $0.warnsAboutName = true },
    older("tls12.no-server-name", 20) {
      $0.sendsName = false
      $0.addressCertificate = true
      $0.browser = false
      $0.alpn = nil
    },
    older("tls12.wildcard", 60) { $0.subject = "*.example.test" },
    older("tls12.self-signed", 60) {
      $0.selfSigned = true
      $0.browser = false
      $0.alpn = nil
    },
    older("tls12.expired", 10) {
      $0.expired = true
      $0.browser = false
      $0.alpn = nil
    },
    recipe("tls11", 8) {
      $0.version = 0x0302
      $0.suite = .keyCBC
      $0.key = .rsa(2048)
      $0.alpn = nil
    },
    recipe("tls10", 15) {
      $0.version = 0x0301
      $0.suite = .rsaCBC
      $0.key = .rsa(1024)
      $0.group = .p256
      $0.alpn = nil
    },
    recipe("tls10.3des", 3) {
      $0.version = 0x0301
      $0.suite = .triple
      $0.key = .rsa(2048)
      $0.alpn = nil
    },
    recipe("tls10.rc4-md5", 2) {
      $0.version = 0x0301
      $0.suite = .rc4MD5
      $0.key = .rsa(1024)
      $0.alpn = nil
    },
    recipe("ssl3.3des", 2) {
      $0.version = 0x0300
      $0.suite = .triple
      $0.key = .rsa(1024)
      $0.sendsName = false
      $0.alpn = nil
    },
    recipe("ssl3", 2) {
      $0.version = 0x0300
      $0.suite = .rc4
      $0.key = .rsa(1024)
      $0.sendsName = false
      $0.alpn = nil
    },
  ]

  /// Alerts that a server sends in place of its first message.
  private static let refusals: [(UInt8, String)] = [
    (10, "unexpected_message"), (40, "handshake_failure"), (47, "illegal_parameter"),
    (49, "access_denied"), (50, "decode_error"), (70, "protocol_version"),
    (71, "insufficient_security"), (80, "internal_error"), (86, "inappropriate_fallback"),
    (109, "missing_extension"), (110, "unsupported_extension"), (112, "unrecognized_name"),
    (115, "unknown_psk_identity"), (120, "no_application_protocol"),
  ]
  /// Alerts with which a client rejects the certificate.
  private static let rejections: [(UInt8, String)] = [
    (42, "bad_certificate"), (43, "unsupported_certificate"), (44, "certificate_revoked"),
    (45, "certificate_expired"), (46, "certificate_unknown"), (48, "unknown_ca"),
    (90, "user_canceled"), (113, "bad_certificate_status_response"),
  ]

  private static let failures: [Recipe] =
    refusals.map { code, name in
      recipe("refused.\(name)", code == 40 || code == 70 ? 20 : 3) {
        $0.refusal = (code, name)
        // Half of the refused clients are not browsers.
        $0.browser = code % 2 == 0
      }
    }
    + rejections.map { code, name in
      older("rejected.\(name)", code == 48 || code == 46 ? 20 : 3) {
        $0.rejection = (code, name)
        $0.browser = false
      }
    }
    + [
      recipe("rejected.tls13", 20) { $0.rejection = (48, "unknown_ca") },
      older("failed.bad_record_mac", 3) { $0.failure = (20, "bad_record_mac") },
      older("failed.decrypt_error", 2) { $0.failure = (51, "decrypt_error") },
      recipe("unanswered", 10) { $0.silent = true },
    ]

  let behaviours: [Behaviour] = {
    let groups: [(String, [String])] = [
      ("RFC 6101", ["version.ssl3"]), ("RFC 2246", ["version.tls1.0"]), ("RFC 4346", ["version.tls1.1"]),
      (
        "RFC 5246",
        [
          "version.tls1.2", "exchange.rsa", "exchange.dhe", "cipher.aes-cbc", "cipher.3des", "cipher.rc4",
          "handshake.full", "handshake.resume.session-id", "handshake.hello-request",
          "handshake.renegotiation", "compression.deflate", "exchange.anonymous",
        ]
      ),
      (
        "RFC 8446",
        [
          "version.tls1.3", "handshake.hello-retry", "handshake.resume.psk", "exchange.psk-ecdhe",
          "handshake.early-data", "early-data.accepted", "early-data.rejected",
          "handshake.new-session-ticket", "handshake.key-update", "handshake.post-handshake-auth",
          "handshake.unanswered", "record.fragmented", "record.padding", "group.secp256r1",
          "group.secp384r1", "extension.supported_versions", "extension.key_share",
          "extension.psk_key_exchange_modes", "extension.pre_shared_key", "extension.cookie",
          "extension.early_data", "extension.post_handshake_auth", "extension.signature_algorithms",
          "close.both", "close.one-sided", "close.without-alert", "certificate.chain",
          "certificate.client", "certificate.client.empty",
        ]
      ),
      ("RFC 4492", ["exchange.ecdhe", "extension.supported_groups", "extension.ec_point_formats"]),
      ("RFC 4279", ["exchange.psk"]), ("RFC 5054", ["exchange.srp"]),
      ("RFC 5077", ["handshake.resume.ticket", "extension.session_ticket"]),
      ("RFC 5288", ["cipher.aes-gcm"]), ("RFC 6655", ["cipher.aes-ccm"]), ("RFC 7905", ["cipher.chacha20"]),
      ("RFC 8422", ["group.x25519"]), ("RFC 7919", ["group.ffdhe2048"]),
      ("draft-ietf-tls-ecdhe-mlkem", ["group.x25519-mlkem768"]), ("RFC 7748", ["group.x448"]),
      ("RFC 7918", ["handshake.false-start"]),
      (
        "RFC 6066",
        [
          "extension.server_name", "extension.status_request", "extension.max_fragment_length",
          "certificate.ocsp-stapling",
        ]
      ),
      ("RFC 5746", ["extension.renegotiation_info"]), ("RFC 7627", ["extension.extended_master_secret"]),
      ("RFC 7301", ["extension.alpn", "application.h2", "application.http/1.1"]),
      ("RFC 7858", ["application.dot"]), ("RFC 7366", ["extension.encrypt_then_mac"]),
      ("RFC 6962", ["extension.signed_certificate_timestamp", "certificate.transparency"]),
      ("RFC 7685", ["extension.padding"]), ("RFC 8449", ["extension.record_size_limit"]),
      ("RFC 8879", ["extension.compress_certificate", "certificate.compressed"]),
      ("RFC 8701", ["extension.grease"]), ("RFC 6520", ["extension.heartbeat"]),
      ("RFC 9345", ["extension.delegated_credential"]), ("RFC 7250", ["certificate.raw-public-key"]),
      ("RFC 9849", ["extension.encrypted_client_hello", "handshake.ech-accepted"]),
      (
        "RFC 5280",
        [
          "certificate.rsa", "certificate.ecdsa-p256", "certificate.ecdsa-p384", "certificate.self-signed",
          "certificate.expired", "certificate.ip-address", "certificate.wildcard",
        ]
      ),
      ("RFC 8410", ["certificate.ed25519"]),
      (
        "RFC 8446 section 6",
        (Self.refusals + Self.rejections).map { "alert.\($0.1)" }
          + [
            "alert.bad_record_mac", "alert.decrypt_error", "alert.certificate_required",
            "alert.record_overflow",
          ]
      ),
      ("RFC 6066 section 3", ["alert.unrecognized_name.warning"]),
    ]
    return groups.flatMap { source, names in names.map { Behaviour(name: $0, source: source) } }
  }()
}
