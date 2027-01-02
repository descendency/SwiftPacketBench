import FlowCraft
import Foundation
import SwiftPacket

extension DecodeCoverage {
  /// Checks for encrypted connections.
  static let security: [String: Check] = [
    "tls": Check(
      scope: [
        "alert", "application", "certificate", "cipher", "early-data", "exchange", "extension", "group",
        "handshake.early-data", "handshake.full", "handshake.hello-request", "handshake.hello-retry",
        "handshake.key-update", "handshake.new-session-ticket", "handshake.post-handshake-auth",
        "handshake.renegotiation", "handshake.resume.psk", "handshake.resume.session-id", "handshake.resume.ticket",
        "record", "version",
      ],
      observe: tls),
    "ssh": Check(
      scope: [
        "auth", "channel", "cipher", "disconnect", "global", "hostkey", "kex", "request", "sftp", "shell", "transfer",
        "transport", "version",
      ],
      observe: ssh),
  ]

  private static func tls(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var session = TLSSessionDecryptor(keyLog: .parse((record.keyLog ?? []).joined(separator: "\n")))
    var readers = [false: TLSHandshakeReader(), true: TLSHandshakeReader()]
    var rest = [false: Data(), true: Data()]
    var shown = Set<String>()
    var offer, answer: TLSHandshakeHello?
    /// Whether the client has completed its first handshake.
    var isOpen = false
    var isResumed: Bool { answer?[41] != nil }

    func note(_ certificates: [TLSCertificateEntry]) {
      guard let leaf = certificates.first?.certificate else { return _ = shown.insert("certificate.unread") }
      let key = [
        "rsaEncryption": "rsa", "Ed25519": "ed25519", "ecPublicKey": "ecdsa-p\(leaf.publicKeyBits ?? 0)",
      ][leaf.publicKeyAlgorithm] ?? leaf.publicKeyAlgorithm
      shown.insert("certificate.\(key)")
      if certificates.count > 1 { shown.insert("certificate.chain") }
      if leaf.isSelfIssued { shown.insert("certificate.self-signed") }
      if !leaf.isValid(at: Date(timeIntervalSince1970: Double(FlowCapture.epochSeconds))) { shown.insert("certificate.expired") }
      for name in leaf.subjectAlternativeNames {
        if case .ipv4 = name { shown.insert("certificate.ip-address") }
        if name.value.hasPrefix("*.") { shown.insert("certificate.wildcard") }
      }
      for item in certificates[0].extensions {
        if case .status(let status) = item.content, status.status == 0 { shown.insert("certificate.ocsp-stapling") }
        if case .certificateTimestamps = item.content { shown.insert("certificate.transparency") }
      }
    }

    func note(_ message: TLSHandshakeMessage, fromServer: Bool) {
      switch message {
      case .helloRequest: shown.insert("handshake.hello-request")
      case .clientHello(let hello):
        if isOpen { shown.insert("handshake.renegotiation") }
        offer = hello
        for item in hello.extensions {
          if case .other = item.content { shown.insert("extension.\(item.name ?? String(item.type)) unread") }
          shown.insert("extension.\(item.name ?? String(item.type))")
        }
        if hello[42] != nil { shown.insert("handshake.early-data") }
      case .serverHello(let hello):
        if hello.isRetryRequest { return _ = shown.insert("handshake.hello-retry") }
        answer = hello
        let versions: [UInt16: String] = [
          0x0300: "ssl3", 0x0301: "tls1.0", 0x0302: "tls1.1", 0x0303: "tls1.2", 0x0304: "tls1.3",
        ]
        shown.insert("version.\(versions[hello.chosenVersion]!)")
        let suite = TLS.cipherSuiteName(for: hello.cipherSuites[0])
        let ciphers = [
          "_GCM": "aes-gcm", "CHACHA20": "chacha20", "_CCM": "aes-ccm", "_AES_128_CBC": "aes-cbc", "_AES_256_CBC": "aes-cbc", "3DES": "3des", "RC4": "rc4",
        ]
        for (part, name) in ciphers where suite.contains(part) { shown.insert("cipher.\(name)") }
        if case .applicationProtocols(let list)? = hello[16]?.content { shown.insert("application.\(list[0])") }
        if case .certificateTimestamps? = hello[18]?.content { shown.insert("certificate.transparency") }
        if hello.chosenVersion == 0x0304 {
          if case .keyShares(let shares)? = hello[51]?.content {
            shown.insert("group.\(groupNames[shares[0].group]!)")
            shown.insert(hello[41] != nil ? "exchange.psk-ecdhe" : "exchange.ecdhe")
          } else {
            shown.insert("exchange.psk")
          }
          shown.insert(hello[41] != nil ? "handshake.resume.psk" : "handshake.full")
        } else if !hello.sessionID.isEmpty, hello.sessionID == offer?.sessionID {
          if case .sessionTicket(let ticket)? = offer?[35]?.content, !ticket.isEmpty {
            shown.insert("handshake.resume.ticket")
          } else {
            shown.insert("handshake.resume.session-id")
          }
        } else if !isOpen {
          shown.insert("handshake.full")
        }
      case .encryptedExtensions(let list):
        for item in list { if case .applicationProtocols(let names) = item.content { shown.insert("application.\(names[0])") } }
        if offer?[42] != nil { shown.insert(list.contains { $0.type == 42 } ? "early-data.accepted" : "early-data.rejected") }
      case .certificate(let context, let list):
        if fromServer {
          note(list)
        } else {
          shown.insert(!context.isEmpty ? "handshake.post-handshake-auth" : list.isEmpty ? "certificate.client.empty" : "certificate.client")
        }
      case .compressedCertificate(_, _, let list):
        shown.insert("certificate.compressed")
        note(list)
      case .certificateStatus(let status): if status.status == 0 { shown.insert("certificate.ocsp-stapling") }
      case .serverKeyExchange(let exchange):
        switch exchange.parameters {
        case .ellipticCurve(let group, _): shown.formUnion(["exchange.ecdhe", "group.\(groupNames[group]!)"])
        case .finiteField: shown.insert("exchange.dhe")
        case .sharedKey: shown.insert("exchange.psk")
        case .other: shown.insert("exchange.unread")
        }
      case .clientKeyExchange:
        if let suite = answer?.cipherSuites.first, TLSCipherSuite.keyExchange(for: suite) == .rsa { shown.insert("exchange.rsa") }
      case .newSessionTicket: shown.insert("handshake.new-session-ticket")
      case .keyUpdate: shown.insert("handshake.key-update")
      case .finished: if !fromServer { isOpen = true }
      case .other(let type, _): if session.version != nil { shown.insert("handshake.\(type) unread") }
      default: break
      }
    }

    for turn in flow.turns {
      let side = turn.fromServer
      rest[side]! += turn.bytes
      while let part = TLSRecord.parse(rest[side]!) {
        rest[side] = rest[side]!.dropFirst(part.wireLength)
        guard let content = session.receive(part, fromServer: side) else { continue }
        if content.paddingLength > 0 { shown.insert("record.padding") }
        switch content.contentType {
        case 21 where content.bytes.count == 2:
          let alert = TLSAlert(level: content.bytes.first!, descriptionCode: content.bytes.last!)
          if alert.descriptionCode == 0 { break }
          shown.insert("alert.\(alert.descriptionName)\(alert.descriptionCode == 112 && !alert.isFatal ? ".warning" : "")")
        case 22:
          for message in readers[side]!.receive(content.bytes) { note(message, fromServer: side) }
          if let version = readers[true]!.version {
            readers[false]!.version = version
            readers[false]!.cipherSuite = readers[true]!.cipherSuite
          }
          if readers[side]!.pendingBytes > 0, !side, offer == nil { shown.insert("record.fragmented") }
        default: break
        }
      }
    }
    return shown
  }
  static let groupNames: [UInt16: String] = [
    23: "secp256r1", 24: "secp384r1", 25: "secp521r1", 29: "x25519", 30: "x448", 256: "ffdhe2048", 0x11EC: "x25519-mlkem768",
  ]

  private static func ssh(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var connection = SSHConnection(keyLog: .parse((record.keyLog ?? []).joined(separator: "\n")))
    var shown = Set<String>()
    var pings = [Data]()
    /// Open channels with the numbers that each side gives them, the client first.
    var channels: [(Set<UInt32>)] = [[], []]
    var names: [[UInt32: String]] = [[:], [:]]
    /// Input and output of the program in each session, by the number at the receiver.
    var streams: [[UInt32: Data]] = [[:], [:]]
    /// The program in a session, by the number of the server.
    var programs: [UInt32: String] = [:]
    var files = [Bool: Set<String>]()
    var keys = 0
    /// Places of the data that is asked for, and how the data came.
    var places: [UInt32: UInt64] = [:]
    var size: UInt64 = 0
    var moved = MovedParts(size: 0)

    func note(_ packet: SFTPPacket) {
      switch packet.content {
      case .attributes(let attributes): size = attributes.size ?? 0
      case .open: moved = MovedParts(size: size)
      case .read(_, let place, _): places[packet.id!] = place
      case .write(_, let place, let bytes): moved.add(place, bytes.count)
      case .data(let bytes): if let id = packet.id, let place = places[id] { moved.add(place, bytes.count) }
      default: break
      }
      switch packet.content {
      case .read(_, _, let count): files[false, default: []].insert("read")
      case .write(_, _, let bytes): files[false, default: []].insert("write")
      case .data(let bytes): files[true, default: []].insert("read")
      case .names(let list) where list.count == 2 && list[1].name == "data.csv" && list[1].attributes.mode == 0o100644: shown.insert("sftp.list")
      case .result(.noSuchFile, _): shown.insert("sftp.error")
      case .rename("data.csv", "old.csv"), .remove("old.csv"), .makeDirectory("folder", _): files[false, default: []].insert("\(packet.id!)")
      case .other: shown.insert("sftp.unread")
      default: break
      }
    }

    for turn in flow.turns {
      for packet in connection.receive(turn.bytes, fromServer: turn.fromServer) {
        let side = turn.fromServer ? 1 : 0
        guard let message = packet.message else { shown.insert("transport.unread"); continue }
        switch message {
        case .disconnect(let reason, _):
          shown.insert("disconnect.\(reason.rawValue == 14 ? "no-more-auth-methods" : reason.description)")
        case .ignore: shown.insert("transport.ignore")
        case .unimplemented: shown.insert("transport.unimplemented")
        case .debug(let text, _): shown.insert(text == "debug message" ? "transport.debug" : "transport.unread")
        case .serviceAccept(let name): if name == "ssh-userauth" { shown.insert("transport.service") }
        case .extensions(let list): if list.first?.name == "server-sig-algs" { shown.insert("transport.ext-info") }
        case .ping(let bytes): pings.append(bytes)
        case .pong(let bytes): if pings.contains(bytes) { shown.insert("transport.ping") }

        case .authRequest(let user, _, let method):
          guard user == "bench" else { shown.insert("auth.unread"); continue }
          switch method {
          case .none: shown.insert("auth.none")
          case .password: shown.insert("auth.password")
          case .passwordChange(let old, let new): if (old, new) == ("old", "new") { shown.insert("auth.password-change") }
          case .publicKey(_, _, let signature): shown.insert(signature == nil ? "auth.publickey-query" : "auth.publickey")
          case .hostBased(_, _, let host, _, _): if host == "client.example.test" { shown.insert("auth.hostbased") }
          case .keyboardInteractive: break
          case .other: shown.insert("auth.unread")
          }
        case .authFailure(_, let isPartial): shown.insert(isPartial ? "auth.partial-success" : "auth.failure")
        case .authSuccess: shown.insert("auth.success")
        case .authBanner: shown.insert("auth.banner")
        case .authAnswers(let list): if list == ["correct horse", "123456"] { shown.insert("auth.keyboard-interactive") }

        case .globalRequest(let name, _, let request):
          switch request {
          case .forward: shown.insert("global.tcpip-forward")
          case .cancelForward(_, let port): if port == 40022 { shown.insert("global.cancel-tcpip-forward") }
          case .hostKeys(let list): if list.count == 1 { shown.insert("global.hostkeys") }
          case .other: shown.insert(name == "keepalive@openssh.com" ? "global.keepalive" : "global.unread")
          }
        case .requestSuccess: shown.insert("global.success")
        case .requestFailure: shown.insert("global.failure")

        case .channelOpen(let kind, let sender, _, _):
          let name =
            switch kind {
            case .session: "session"
            case .x11: "x11"
            case .directTCPIP: "direct-tcpip"
            case .forwardedTCPIP: "forwarded-tcpip"
            case .directStreamLocal(let path): path == "/run/app.sock" ? "direct-streamlocal@openssh.com" : "unread"
            case .agent: "auth-agent@openssh.com"
            case .other: "unread"
            }
          names[side][sender] = name
        case .channelConfirmation(let recipient, let sender, _, _):
          shown.formUnion(["channel.open", "channel.\(names[1 - side][recipient] ?? "unread")"])
          channels[side].insert(sender)
          channels[1 - side].insert(recipient)
          if channels[0].count > 1, names[1 - side][recipient] == "session" { shown.insert("channel.multiplexed") }
        case .channelOpenFailure: shown.insert("channel.open-failure")
        case .channelWindowAdjust: shown.insert("channel.window-adjust")
        case .channelData(let recipient, let bytes):
          shown.insert("channel.data")
          if side == 0, bytes.count == 1, programs[recipient] == "shell" { keys += 1 }
          let program = programs[side == 0 ? recipient : recipient + 3]
          streams[side][recipient, default: Data()] += bytes
          if program == "sftp" {
            while let part = try? SFTPPacket.parse(streams[side][recipient]!) {
              streams[side][recipient] = streams[side][recipient]!.dropFirst(part.wireLength)
              note(part)
            }
          } else if program?.hasPrefix("scp ") == true, side == 0,
            case .file(0o644, let size, "file")? = (try? SCPMessage.parse(streams[0][recipient]!))?.message, size > 0
          {
            shown.insert("transfer.scp")
          }
        case .channelExtendedData(_, let type, _): if type == 1 { shown.insert("channel.extended-data") }
        case .channelEOF: shown.insert("channel.eof")
        case .channelClose(let recipient):
          shown.insert("channel.close")
          channels[1 - side].remove(recipient)
        case .channelRequest(let recipient, let name, _, let request):
          switch request {
          case .shell: programs[recipient] = "shell"
          case .execute(let command): programs[recipient] = command
          case .subsystem(let name): programs[recipient] = name
          case .terminal(let type, let size, let modes):
            if type != "xterm-256color" || size.columns != 120 || modes[129] != 38400 { shown.insert("request.unread") }
          case .exitStatus(let code): if ![0, 127].contains(code) { shown.insert("request.unread") }
          case .other: shown.insert("request.unread")
          default: break
          }
          shown.insert("request.\(name)")
        case .channelFailure: shown.insert("channel.request-failure")
        case .other: shown.insert("transport.unread")
        default: break
        }
      }
    }
    if keys > 5 { shown.insert("shell.keystrokes") }
    for name in ["read", "write"] where files[false]?.contains(name) == true && (name == "write" || files[true]?.contains(name) == true) {
      shown.insert("sftp.\(name)")
    }
    if moved.repeats { shown.insert("sftp.rewritten") } else if moved.goesBack { shown.insert("sftp.unordered") } else if moved.first ?? 0 > 0 {
      shown.insert("sftp.resumed")
    }
    if files[false, default: []].filter({ Int($0) != nil }).count == 3 { shown.insert("sftp.manage") }

    if let server = connection.serverIdentification {
      if connection.clientIdentification == nil {
        shown.insert("version.server-only")
      } else {
        shown.insert("version.2.0")
        if server.protocolVersion == "1.99" { shown.insert("version.1.99") }
        if server.comments != nil { shown.insert("version.comment") }
      }
      if connection.greeting.first == "Welcome to the lab." { shown.insert("version.greeting") }
    } else if connection.clientIdentification?.protocolVersion == "1.5" {
      shown.insert("version.mismatch")
    }
    if let algorithms = connection.algorithms {
      shown.formUnion(["kex.\(algorithms.keyExchange)", "hostkey.\(algorithms.hostKey)", "cipher.\(algorithms.ciphers[0])"])
      if connection.isStrict, connection.keyExchangeCount > 0 { shown.insert("kex.strict") }
    }
    if connection.keyExchangeCount > 1 { shown.insert("kex.rekey") }
    if let isRight = connection.isGuessRight { shown.insert(isRight ? "kex.guess.right" : "kex.guess.wrong") }
    return shown
  }
}
