import Foundation
import SwiftFlowCore
import SwiftPacketCore

/// What SwiftFlow reads in files, as the truth file writes it.
enum FileRecords {
  private static func hex(_ bytes: Data) -> String { bytes.map { String(format: "%02x", $0) }.joined() }
  private static func seconds(_ date: Date?) -> String { date.map { "\(Int($0.timeIntervalSince1970))" } ?? "-" }

  static func ocsp(_ transaction: SwiftFlowCore.Transaction) -> String? {
    let rows = transaction.ocsp.flatMap { exchange in
      exchange.results.map { result in
        let response = exchange.response
        let id = result.certificate.map {
          "\($0.hashAlgorithm) \(hex($0.issuerNameHash)) \(hex($0.issuerKeyHash)) \($0.serialNumberHex)"
        }
        let status: String =
          switch result.answer?.status {
          case .good: "good - -"
          case .unknown: "unknown - -"
          case .revoked(let date, let reason): "revoked \(seconds(date)) \(reason.map(OCSPResponse.reasonName) ?? "-")"
          case nil: "- - -"
          }
        let responder: String =
          switch response?.responder {
          case .name(let name): name
          case .keyHash(let hash): hex(hash)
          case nil: "-"
          }
        return [
          exchange.method ?? "-", response?.statusName ?? "-", id ?? "- - - -", status, seconds(result.answer?.thisUpdate),
          seconds(result.answer?.nextUpdate), seconds(response?.producedAt), responder,
        ].joined(separator: " ")
      }
    }
    return rows.isEmpty ? nil : rows.joined(separator: "; ")
  }

  static func program(_ transaction: SwiftFlowCore.Transaction) -> String? {
    let programs = programs(transaction)
    return programs.isEmpty ? nil : programs.map(text).joined(separator: "; ")
  }

  static func programs(_ transaction: SwiftFlowCore.Transaction) -> [PortableExecutable] {
    transaction.files.compactMap { if case .program(let program)? = $0.contents { program } else { nil } }
  }

  private static func text(_ program: PortableExecutable) -> String {
    func list(_ items: [(Bool?, String)]) -> String {
      let names = items.filter { $0.0 == true }.map(\.1)
      return names.isEmpty ? "-" : names.joined(separator: ",")
    }
    let header = program.optionalHeader
    let protections = header?.protections
    let tables: [(PortableExecutable.Table, String)] = [
      (.exports, "exports"), (.imports, "imports"), (.certificates, "certificates"), (.debug, "debug"),
      (.commonLanguageRuntime, "dotnet"),
    ]
    return [
      program.machineName ?? "\(program.machine)", "\(program.timestamp)",
      header.map { "\($0.system.major).\($0.system.minor)" } ?? "-",
      program.subsystemName ?? header.map { "\($0.subsystem)" } ?? "-",
      list([
        (program.optionalHeaderSize > 0, "exe"), (program.isLibrary, "dll"), (header?.is64Bit, "64bit"),
        (protections?.contains(.dynamicBase), "aslr"), (protections?.contains(.noExecute), "dep"),
        (protections?.contains(.codeIntegrity), "integrity"),
        (protections.map { !$0.contains(.noExceptionHandlers) }, "seh"),
      ]),
      list(tables.map { (header?.has($0.0), $0.1) }),
      program.sections.isEmpty ? "-" : program.sections.map(\.name).joined(separator: ","),
    ].joined(separator: " ")
  }

  /// Where the records show the behaviours of the models `ocsp` and `pe`.
  static let ocspRules: [String: CoverageRule] = [
    "method": .record { value, record in record.ocsp.first?.method == value },
    "path": .left(.encoding), "nonce": .test { $0.records.contains { $0.ocsp.contains { $0.request?.nonce != nil } } },
    "request.named": .record { $1.ocsp.contains { $0.request?.requestor != nil } },
    "request.signed": .record { $1.ocsp.contains { $0.request?.isSigned == true } },
    "request.several": .record { $1.ocsp.contains { ($0.request?.certificates.count ?? 0) > 1 } },
    "id": .record { value, record in record.ocsp.contains { $0.request?.certificates.first?.hashAlgorithm == value } },
    "status": .record { value, record in record.ocsp.contains { $0.response?.statusName == value } },
    "certificate": .record { value, record in
      record.ocsp.flatMap { $0.response?.answers ?? [] }.contains {
        switch $0.status {
        case .good: value == "good"
        case .revoked: value == "revoked"
        case .unknown: value == "unknown"
        }
      }
    },
    "reason": .record { value, record in
      record.ocsp.flatMap { $0.response?.answers ?? [] }.contains {
        if case .revoked(_, let reason?) = $0.status { OCSPResponse.reasonName(reason) == value } else { false }
      }
    },
    "responder": .record { value, record in
      record.ocsp.contains {
        switch $0.response?.responder {
        case .name: value == "name"
        case .keyHash: value == "key"
        case nil: false
        }
      }
    },
    "answer.certificate": .record { $1.ocsp.contains { $0.response?.certificates.isEmpty == false } },
    "answer.several": .record { $1.ocsp.contains { ($0.response?.answers.count ?? 0) > 1 } },
    "answer.partial": .record { $1.ocsp.contains { $0.response?.answers.isEmpty == false && $0.results.contains { $0.answer == nil } } },
    "answer.no-next-update": .record { $1.ocsp.contains { $0.response?.answers.contains { $0.nextUpdate == nil } == true } },
    "server.unavailable": .record { $1.ocsp.contains { $0.answer == nil } && $1.status == .error },
  ]

  private static func rule(_ accept: @escaping @Sendable (String, PortableExecutable) -> Bool) -> CoverageRule {
    .record { value, record in programs(record).contains { accept(value, $0) } }
  }
  private static func header(_ accept: @escaping @Sendable (String, PortableExecutable.OptionalHeader) -> Bool) -> CoverageRule {
    rule { value, program in program.optionalHeader.map { accept(value, $0) } ?? false }
  }

  static let programRules: [String: CoverageRule] = [
    "machine": rule { $1.machineName == $0.uppercased() }, "machine.unknown": rule { $1.machineName == nil },
    "kind.driver": rule { $1.characteristics.contains(.system) }, "kind.library": rule { $1.isLibrary },
    "kind.program": rule { !$1.isLibrary && !$1.characteristics.contains(.system) },
    "sections.packed": rule { $1.sections.first?.name == "UPX0" },
    "format.pe32": header { !$1.is64Bit }, "format.pe32+": header { $1.is64Bit },
    "subsystem": rule { value, program in
      program.subsystemName
        == ["gui": "WINDOWS_GUI", "console": "WINDOWS_CUI", "native": "NATIVE", "efi": "EFI_APPLICATION"][value]
        && program.optionalHeader != nil
    },
    "protection.aslr": header { $1.protections.contains(.dynamicBase) },
    "protection.dep": header { $1.protections.contains(.noExecute) },
    "protection.integrity": header { $1.protections.contains(.codeIntegrity) },
    "protection.no-seh": header { $1.protections.contains(.noExceptionHandlers) },
    "protection.none": header {
      $1.protections.isDisjoint(with: [.dynamicBase, .noExecute, .codeIntegrity, .noExceptionHandlers])
    },
    "table.exports": header { $1.has(.exports) }, "table.imports": header { $1.has(.imports) },
    "table.certificates": header { $1.has(.certificates) }, "table.debug": header { $1.has(.debug) },
    "table.dotnet": header { $1.has(.commonLanguageRuntime) },
    "system.old": header { $1.system.major < 5 },
    "transfer.download": .record { $1.query?.hasPrefix("GET ") == true },
    "transfer.upload": .record { $1.query?.hasPrefix("PUT ") == true }, "transfer.several": .left(.sequence),
    "malformed.dos": .test { view in
      view.records.contains { record in
        record.files.contains { $0.mimeType == "application/x-dosexec" && $0.contents == nil }
      }
    },
    "malformed.cut": rule { $1.sections.isEmpty && $1.optionalHeader != nil && $1.sectionCount <= 96 },
    "malformed.sections": rule { $1.sectionCount > 96 },
    "malformed.no-optional-header": rule { $1.optionalHeaderSize == 0 },
    "malformed.optional-header": rule { $1.optionalHeaderSize > 0 && $1.optionalHeader == nil },
  ]
}
