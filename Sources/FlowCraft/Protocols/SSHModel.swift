import PacketCraft

/// SSH 2.0 with key exchange, login, channels and file transfer. Each case is one connection.
struct SSHModel: ProtocolModel {
  let name = "ssh"
  let port: UInt16 = 22
  let transport = Conversation.Transport.tcp

  private struct Recipe {
    let info: ProtocolCase
    let options: SSHOptions
  }

  var cases: [ProtocolCase] { Self.recipes.map(\.info) }

  func build(_ index: Int, _ out: inout ConversationBuilder) throws {
    try SSHSession.write(Self.recipes[index].options, &out)
  }

  private static func recipe(
    _ name: String, _ weight: UInt64, _ change: (inout SSHOptions) -> Void = { _ in }
  ) -> Recipe {
    var options = SSHOptions()
    change(&options)
    return Recipe(info: ProtocolCase(name, weight, ends: true), options: options)
  }

  private static let recipes: [Recipe] = [
    recipe("exec", 300) { $0.exchange = .streamlined },
    recipe("exec.failed", 30) { $0.activities = [.failedExec] },
    recipe("exec.killed", 5) { $0.activities = [.killed] },
    recipe("shell", 250) {
      $0.exchange = .lattice
      $0.logins = [.none, .banner, .keyboard]
      $0.activities = [.hostKeys, .shell]
    },
    recipe("shell.password", 100) {
      $0.cipher = .aes256GCM
      $0.logins = [.none, .failure, .password]
      $0.activities = [.shell]
    },
    recipe("sftp.read", 100) { $0.activities = [.sftpRead] },
    recipe("sftp.read.program", 10) { $0.activities = [.sftpReadProgram] },
    recipe("sftp.write", 80) { $0.activities = [.sftpWrite] },
    recipe("sftp.read.resumed", 10) { $0.activities = [.sftpReadResumed] },
    recipe("sftp.read.unordered", 30) { $0.activities = [.sftpReadUnordered] },
    recipe("sftp.write.resumed", 10) { $0.activities = [.sftpWriteResumed] },
    recipe("sftp.write.rewritten", 5) { $0.activities = [.sftpRewrite] },
    recipe("sftp.list", 60) { $0.activities = [.sftpList] },
    recipe("scp", 60) {
      $0.logins = [.publicKey]
      $0.activities = [.scp]
    },
    recipe("bulk", 10) { $0.activities = [.bulk] },
    recipe("multiplexed", 20) { $0.activities = [.multiplexed, .exec] },
    recipe("subsystem.refused", 3) { $0.activities = [.subsystemRefused] },
    recipe("forward.local", 30) { $0.activities = [.localForward, .streamForward, .refusedForward] },
    recipe("forward.remote", 10) { $0.activities = [.remoteForward] },
    recipe("forward.agent", 10) { $0.activities = [.agent] },
    recipe("forward.x11", 3) { $0.activities = [.x11] },
    recipe("keepalive", 30) { $0.activities = [.exec, .keepAlive, .ping] },
    recipe("rekey", 10) {
      $0.activities = [.exec, .exec]
      $0.rekeys = true
    },
    recipe("login.password-change", 3) { $0.logins = [.passwordChange] },
    recipe("login.hostbased", 3) { $0.logins = [.hostBased] },
    recipe("login.two-factor", 20) { $0.logins = [.partial, .password] },
    recipe("login.failed", 200) {
      $0.clientVersion = "SSH-2.0-libssh2_1.11.0"
      $0.strict = false
      $0.extensionInfo = false
      $0.logins = [.none, .failure, .failure, .failure]
      $0.loginFails = true
    },
    recipe("kex.nistp256", 20) {
      $0.exchange = .p256
      $0.hostKey = .ecdsa
    },
    recipe("kex.nistp384", 5) { $0.exchange = .p384 },
    recipe("kex.group14", 10) {
      $0.exchange = .group14
      $0.hostKey = .rsa256
    },
    recipe("kex.group16", 5) {
      $0.exchange = .group16
      $0.hostKey = .rsa512
      $0.cipher = .aes256GCM
    },
    recipe("kex.group-exchange", 8) {
      $0.exchange = .negotiatedGroup
      $0.hostKey = .rsa512
    },
    recipe("kex.guess", 3) { $0.guess = true },
    recipe("kex.guess.wrong", 3) { $0.guess = false },
    recipe("host-certificate", 10) { $0.hostKey = .certificate },
    recipe("chacha20", 400) { $0.cipher = .chacha },
    recipe("aes-ctr", 40) {
      $0.cipher = .aes256CTR
      $0.strict = false
    },
    recipe("aes-cbc", 5) {
      $0.cipher = .aes128CBC
      $0.exchange = .group14
      $0.hostKey = .rsa256
      $0.clientVersion = "SSH-2.0-PuTTY_Release_0.70"
      $0.serverVersion = "SSH-1.99-Cisco-1.25"
      $0.strict = false
      $0.extensionInfo = false
    },
    recipe("greeting", 5) { $0.greeting = ["Welcome to the lab.", "Access is logged."] },
    recipe("ignored-messages", 5) {
      $0.strict = false
      $0.noise = true
    },
    recipe("no-disconnect", 60) { $0.disconnects = false },
    recipe("stopped.version", 60) { $0.stop = .bannerOnly },
    recipe("stopped.mismatch", 5) {
      $0.clientVersion = "SSH-1.5-Scanner"
      $0.stop = .protocolMismatch
    },
    recipe("stopped.no-common-kex", 10) { $0.stop = .noCommonExchange },
    recipe("stopped.host-key", 5) { $0.stop = .hostKeyRejected },
    recipe("stopped.too-many", 5) { $0.stop = .refusedByServer },
  ]

  let behaviours: [Behaviour] = {
    let groups: [(String, [String])] = [
      (
        "RFC 4253",
        [
          "version.2.0", "version.1.99", "version.comment", "version.greeting", "version.server-only",
          "version.mismatch", "kex.guess.right", "kex.guess.wrong", "kex.rekey", "cipher.aes128-cbc",
          "transport.service", "transport.ignore", "transport.debug", "transport.unimplemented",
          "disconnect.key-exchange-failed", "disconnect.host-key-not-verifiable",
          "disconnect.too-many-connections", "disconnect.by-application",
          "disconnect.no-more-auth-methods", "compression.zlib",
        ]
      ),
      ("RFC 8731", ["kex.curve25519-sha256"]),
      ("RFC 5656", ["kex.ecdh-sha2-nistp256", "kex.ecdh-sha2-nistp384", "hostkey.ecdsa-sha2-nistp256"]),
      ("RFC 8268", ["kex.diffie-hellman-group14-sha256", "kex.diffie-hellman-group16-sha512"]),
      ("RFC 4419", ["kex.diffie-hellman-group-exchange-sha256"]),
      ("draft-ietf-sshm-ntruprime-ssh", ["kex.sntrup761x25519-sha512"]),
      ("draft-ietf-sshm-mlkem-hybrid-kex", ["kex.mlkem768x25519-sha256"]),
      ("OpenSSH PROTOCOL", ["kex.strict", "transport.ping", "global.keepalive", "global.hostkeys"]),
      ("RFC 8709", ["hostkey.ssh-ed25519"]), ("RFC 8332", ["hostkey.rsa-sha2-256", "hostkey.rsa-sha2-512"]),
      ("OpenSSH PROTOCOL.certkeys", ["hostkey.ssh-ed25519-cert-v01@openssh.com"]),
      ("OpenSSH PROTOCOL.u2f", ["auth.security-key"]),
      ("RFC 5647", ["cipher.aes128-gcm@openssh.com", "cipher.aes256-gcm@openssh.com"]),
      ("OpenSSH PROTOCOL.chacha20poly1305", ["cipher.chacha20-poly1305@openssh.com"]),
      ("RFC 4344", ["cipher.aes256-ctr"]), ("RFC 8308", ["transport.ext-info"]),
      (
        "RFC 4252",
        [
          "auth.none", "auth.password", "auth.password-change", "auth.publickey", "auth.publickey-query",
          "auth.hostbased", "auth.banner", "auth.failure", "auth.partial-success", "auth.success",
        ]
      ),
      ("RFC 4256", ["auth.keyboard-interactive"]), ("RFC 4462", ["auth.gssapi", "kex.gssapi"]),
      (
        "RFC 4254",
        [
          "channel.open", "channel.open-failure", "channel.data", "channel.extended-data",
          "channel.window-adjust", "channel.eof", "channel.close", "channel.request-failure",
          "channel.multiplexed", "channel.session", "channel.x11", "channel.direct-tcpip",
          "channel.forwarded-tcpip", "request.pty-req", "request.shell", "request.exec",
          "request.subsystem", "request.env", "request.window-change", "request.signal",
          "request.exit-status", "request.exit-signal", "request.x11-req", "request.xon-xoff",
          "global.tcpip-forward", "global.cancel-tcpip-forward", "global.success", "global.failure",
          "shell.keystrokes",
        ]
      ),
      (
        "OpenSSH PROTOCOL section 2",
        ["channel.direct-streamlocal@openssh.com", "channel.tun@openssh.com"]
      ),
      ("draft-ietf-sshm-ssh-agent", ["channel.auth-agent@openssh.com", "request.auth-agent-req@openssh.com"]),
      ("draft-ietf-secsh-filexfer-02", ["sftp.read", "sftp.write", "sftp.list", "sftp.manage", "sftp.error", "sftp.resumed", "sftp.unordered", "sftp.rewritten"]),
      ("OpenSSH scp", ["transfer.scp"]),
    ]
    return groups.flatMap { source, names in names.map { Behaviour(name: $0, source: source) } }
  }()
}
