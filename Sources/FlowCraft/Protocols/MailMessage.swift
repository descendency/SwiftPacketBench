import Foundation
import PacketCraft

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

/// Internet messages of RFC 5322 with the MIME structures that mail programs send.
enum MailMessage: String, CaseIterable {
  case plain, quotedPrintable, alternative, attachment, related, calendar, forwarded, files
  case report, receipt, pgpSigned, smimeSigned, dkim, dotted

  /// The behaviour that a message of this form shows.
  var behaviour: String {
    switch self {
    case .plain: "content.text"
    case .quotedPrintable: "content.quoted-printable"
    case .alternative: "content.alternative"
    case .attachment: "content.attachment"
    case .related: "content.related"
    case .calendar: "content.calendar"
    case .forwarded: "content.forwarded"
    case .files: "content.several-files"
    case .report: "content.delivery-report"
    case .receipt: "content.read-receipt"
    case .pgpSigned: "content.pgp-signed"
    case .smimeSigned: "content.smime-signed"
    case .dkim: "content.dkim"
    case .dotted: "content.dot-stuffed"
    }
  }

  /// A message with several files shows what its parts do.
  var shown: Set<String> {
    self == .files
      ? [behaviour, Self.attachment.behaviour, Self.quotedPrintable.behaviour, Self.forwarded.behaviour] : [behaviour]
  }

  static let behaviours: KeyValuePairs<String, String> = [
    "RFC 5322": "content.text", "RFC 5321 section 4.5.2": "content.dot-stuffed",
    "RFC 2045": "content.quoted-printable", "RFC 2046": "content.alternative content.attachment content.forwarded",
    "RFC 2183": "content.several-files", "RFC 5321 section 4.5.3.1.7": "content.large", "RFC 2387": "content.related", "RFC 6047": "content.calendar", "RFC 3464": "content.delivery-report",
    "RFC 8098": "content.read-receipt", "RFC 3156": "content.pgp-signed",
    "RFC 8551": "content.smime-signed content.smime-encrypted", "RFC 6376": "content.dkim",
  ]

  /// The largest attachment.
  static let limit = 1 << 24
  /// Many monitors do not read messages of this size.
  static let large = 5 << 20

  /// A message and the files that a monitor should find in it.
  struct Mail {
    var content: Content
    /// `message_file` for the whole message, and `attachments` for the parts with a file name.
    var fields: [String: String]
  }

  func mail(
    from: String = "alice@example.test", to: String = "bob@example.net", size: Int, _ rng: inout FixtureRandom
  ) -> Mail {
    var attachments = [String]()
    let content = content(from: from, to: to, size: size, &rng, &attachments)
    var digest = FileDigest()
    digest.add(content)
    var fields = ["message_file": digest.text()!]
    if !attachments.isEmpty { fields["attachments"] = attachments.joined(separator: ", ") }
    return Mail(content: content, fields: fields)
  }

  private func content(
    from: String, to: String, size: Int, _ rng: inout FixtureRandom, _ attachments: inout [String]
  ) -> Content {
    let number = rng.next() % 1_000_000
    let mark = "=_part_\(number)"
    var fields = [
      "Date: Tue, 14 Nov 2023 22:13:20 +0000", "From: <\(from)>", "To: <\(to)>",
      "Message-ID: <\(number)@example.test>", "MIME-Version: 1.0",
    ]
    let line = "The quick brown fox jumps over the lazy dog near the quiet river bank.\r\n"
    let lines = max(1, min(size, Self.limit) / 72)
    var text = Content()
    if lines > 100 {
      // Long texts repeat one block, which keeps them small in memory.
      text = Content(String(repeating: line, count: lines))
    } else {
      for index in 0..<lines { text.append("\(index + 1) " + line) }
    }
    func part(_ headers: String..., body: Content) -> Content {
      var result = Content("--\(mark)\r\n" + headers.map { $0 + "\r\n" }.joined() + "\r\n")
      result.append(body)
      result.append("\r\n")
      return result
    }
    func parts(_ kind: String, _ items: Content...) -> Content {
      fields.append("Content-Type: multipart/\(kind); boundary=\"\(mark)\"")
      var result = Content("This is a multi-part message.\r\n")
      for item in items { result.append(item) }
      result.append("--\(mark)--\r\n")
      return result
    }
    func add(_ name: String, _ content: Content) {
      var digest = FileDigest()
      digest.add(content)
      attachments.append(digest.text(name: name)!)
    }
    func binary(_ count: Int, name: String? = nil) -> Content {
      // 57 bytes fill one line of base64.
      let bytes = rng.bytes(57)
      let rows = max(1, count / 57)
      if let name { add(name, Content(Array(repeating: bytes, count: rows).flatMap { $0 })) }
      return Content(String(repeating: Data(bytes).base64EncodedString() + "\r\n", count: rows))
    }
    let note = Content("See below.\r\n")
    var subject = "Status \(number)"
    let body: Content
    switch self {
    case .plain:
      fields.append("Content-Type: text/plain; charset=us-ascii")
      body = text
    case .quotedPrintable:
      subject = "=?UTF-8?Q?Gr=C3=BC=C3=9Fe_\(number)?="
      fields += ["Content-Type: text/plain; charset=utf-8", "Content-Transfer-Encoding: quoted-printable"]
      body = Content("Sch=C3=B6ne Gr=C3=BC=C3=9Fe =\r\nund bis bald\r\n") + text
    case .alternative:
      body = parts(
        "alternative", part("Content-Type: text/plain", body: text),
        part("Content-Type: text/html", body: Content("<html><body>") + text + Content("</body></html>")))
    case .attachment:
      body = parts(
        "mixed", part("Content-Type: text/plain", body: note),
        part(
          "Content-Type: application/pdf; name=\"report.pdf\"", "Content-Transfer-Encoding: base64",
          "Content-Disposition: attachment; filename=\"report.pdf\"", body: binary(min(size, Self.limit), name: "report.pdf")))
    case .related:
      body = parts(
        "related",
        part("Content-Type: text/html", body: Content("<html><img src=\"cid:logo@example.test\"></html>")),
        part(
          "Content-Type: image/png", "Content-ID: <logo@example.test>",
          "Content-Transfer-Encoding: base64", body: binary(500)))
    case .calendar:
      let event = """
        BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//example//bench//EN\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r
        UID:\(number)@example.test\r\nDTSTAMP:20231114T221320Z\r\nDTSTART:20231116T090000Z\r
        SUMMARY:Review\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n
        """
      body = parts(
        "alternative", part("Content-Type: text/plain", body: note),
        part("Content-Type: text/calendar; method=REQUEST", body: Content(event)))
    case .forwarded:
      let inner = Content(
        "From: <carol@example.net>\r\nTo: <\(from)>\r\nSubject: Original\r\n"
          + "Date: Mon, 13 Nov 2023 10:00:00 +0000\r\n\r\n") + text
      body = parts(
        "mixed", part("Content-Type: text/plain", body: note),
        part("Content-Type: message/rfc822", body: inner))
    case .files:
      // Parts with every encoding, and a message that is a file and holds another one.
      let rows = max(1, min(size, Self.limit) / 128)
      func named(_ name: String, _ type: String, _ encoding: String, _ body: Content) -> Content {
        part(
          "Content-Type: \(type)", "Content-Transfer-Encoding: \(encoding)",
          "Content-Disposition: attachment; filename=\"\(name)\"", body: body)
      }
      let pdf = named("report.pdf", "application/pdf", "base64", binary(min(size, Self.limit) / 2, name: "report.pdf"))
      add("prices.csv", Content(String(repeating: "Größe;1=1;ja\r\n", count: rows)))
      let csv = named(
        "prices.csv", "text/csv; charset=utf-8", "quoted-printable",
        Content(String(repeating: "Gr=C3=B6=C3=9Fe;=\r\n1=3D1;ja\r\n", count: rows)))
      add("notes.txt", text)
      let notes = named("notes.txt", "text/plain", "7bit", text)
      let place = attachments.count
      let inner = Content(
        "From: <carol@example.net>\r\nTo: <\(from)>\r\nSubject: Original\r\n"
          + "Date: Mon, 13 Nov 2023 10:00:00 +0000\r\nMIME-Version: 1.0\r\n"
          + "Content-Type: multipart/mixed; boundary=\"=_inner_\(number)\"\r\n\r\n--=_inner_\(number)\r\n"
          + "Content-Type: image/png; name=\"photo.png\"\r\nContent-Transfer-Encoding: base64\r\n\r\n")
        + binary(min(size, Self.limit) / 8, name: "photo.png") + Content("\r\n--=_inner_\(number)--\r\n")
      add("original.eml", inner)
      attachments.swapAt(place, place + 1)
      body = parts(
        "mixed", part("Content-Type: text/plain", body: note), pdf, csv, notes,
        named("original.eml", "message/rfc822", "7bit", inner))
    case .report:
      subject = "Undelivered Mail Returned to Sender"
      let status = """
        Reporting-MTA: dns; mail.example.test\r\n\r\nFinal-Recipient: rfc822; nobody@example.net\r
        Action: failed\r\nStatus: 5.1.1\r\nDiagnostic-Code: smtp; 550 5.1.1 No such user\r\n
        """
      body = parts(
        "report; report-type=delivery-status", part("Content-Type: text/plain", body: note),
        part("Content-Type: message/delivery-status", body: Content(status)))
    case .receipt:
      let receipt = """
        Final-Recipient: rfc822;\(from)\r\nOriginal-Message-ID: <1@example.net>\r
        Disposition: manual-action/MDN-sent-manually; displayed\r\n
        """
      body = parts(
        "report; report-type=disposition-notification", part("Content-Type: text/plain", body: note),
        part("Content-Type: message/disposition-notification", body: Content(receipt)))
    case .pgpSigned:
      let armor =
        "-----BEGIN PGP SIGNATURE-----\r\n\r\n" + Data(rng.bytes(45)).base64EncodedString()
        + "\r\n=abcd\r\n-----END PGP SIGNATURE-----\r\n"
      add("signature.asc", Content(armor))
      body = parts(
        "signed; micalg=pgp-sha256; protocol=\"application/pgp-signature\"",
        part("Content-Type: text/plain", body: text),
        part("Content-Type: application/pgp-signature; name=\"signature.asc\"", body: Content(armor)))
    case .smimeSigned:
      body = parts(
        "signed; micalg=sha-256; protocol=\"application/pkcs7-signature\"",
        part("Content-Type: text/plain", body: text),
        part(
          "Content-Type: application/pkcs7-signature; name=\"smime.p7s\"",
          "Content-Transfer-Encoding: base64", body: binary(1500, name: "smime.p7s")))
    case .dkim:
      fields.append("Content-Type: text/plain")
      body = text
      let hash = Data(SHA256.hash(data: body.bytes)).base64EncodedString()
      // The body hash is right. The signature is random.
      fields.insert(
        "DKIM-Signature: v=1; a=rsa-sha256; c=simple/simple; d=example.test; s=bench;\r\n"
          + "\th=from:to:subject:date; bh=\(hash);\r\n\tb=\(Data(rng.bytes(256)).base64EncodedString())",
        at: 0)
    case .dotted:
      fields.append("Content-Type: text/plain")
      body = Content("One line follows with a dot.\r\n.\r\n.hidden\r\n..two\r\n") + text
    }
    return Content((fields + ["Subject: \(subject)", "", ""]).joined(separator: "\r\n")) + body
  }

  /// The message with escaped dots and the final line of SMTP and POP3.
  static func stuffed(_ message: Content) -> Content {
    var result = Content()
    for part in message.parts {
      guard case .bytes(let bytes) = part else { continue }
      var fresh = result.count == 0 || result.endsLine
      if !fresh && !bytes.contains(46) {
        result.append(bytes)
        continue
      }
      var copy = [UInt8]()
      copy.reserveCapacity(bytes.count + 8)
      for byte in bytes {
        if fresh && byte == 46 { copy.append(46) }
        copy.append(byte)
        fresh = byte == 10
      }
      result.append(copy)
    }
    result.append(".\r\n")
    return result
  }
}

extension Content {
  fileprivate var endsLine: Bool {
    if case .bytes(let bytes)? = parts.last { return bytes.last == 10 }
    return false
  }
}
