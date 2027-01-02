import FlowCraft
import Foundation
import SwiftPacket

extension DecodeCoverage {
  /// Checks for remote shells, and for the services of ONC RPC.
  static let remote: [String: Check] = {
    let calls: Set<String> = ["credential", "reply"]
    let lookups = calls.union(["v2", "v3", "v4", "lookup.missing", "registration"])
    let files = calls.union(["v2", "v3", "status", "creation", "stability"])
    return [
      "telnet": Check(scope: ["command", "option", "values", "authentication", "session.encrypted"], observe: telnet),
      "rlogin": Check(
        scope: ["window.size"],
        observe: { flow, _ in
          guard case .request(let request) = RloginRequest.parse(flow.client) else { return [] }
          return RloginWindow.parse(flow.client.dropFirst(request.bytesConsumed)) == nil ? [] : ["window.size"]
        }),
      "rsh": Check(
        scope: ["errors"],
        observe: { flow, _ in
          guard case .request(let request) = RemoteShellRequest.parse(flow.client) else { return [] }
          return [request.errorPort == nil ? "errors.none" : "errors.connection"]
        }),
      "portmapper": Check(scope: lookups, observe: remoteProcedures),
      "portmapper-tcp": Check(scope: lookups.union(["record"]), observe: remoteProcedures),
      "mount": Check(scope: calls.union(["v1", "v3", "flavor", "status"]), observe: remoteProcedures),
      "nfs": Check(scope: files.union(["record", "gss", "v4", "minor", "operation"]), observe: remoteProcedures),
      "nfs-udp": Check(scope: files, observe: remoteProcedures),
    ]
  }()

  private static func telnet(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    let options: [UInt8: String] = [
      1: "echo", 3: "suppress-go-ahead", 24: "terminal-type", 31: "window-size", 32: "terminal-speed", 35: "display",
      37: "authentication", 38: "encryption", 39: "environment",
    ]
    var shown = Set<String>()
    for stream in [flow.client, flow.server] {
      var reader = TelnetReader()
      items: for item in reader.read(stream) {
        switch item {
        case .text: break
        case .command(244): shown.insert("command.IP")
        case .command(246): shown.insert("command.AYT")
        case .command(let code): shown.insert("command.\(code)")
        case .negotiation(.will, let option): shown.insert("option.\(options[option.rawValue] ?? option.description)")
        case .negotiation(.wont, _): shown.insert("option.refused")
        case .negotiation: break
        case .values(let option, let bytes):
          switch TelnetValues(option, bytes) {
          case .text, .windowSize: shown.insert("values.\(options[option.rawValue] ?? option.description)")
          case .environment(let variables):
            shown.insert("values.environment")
            if variables.contains(where: { $0.name == "USER" }) { shown.insert("values.user") }
          case .authenticationReply(_, .accepted): shown.insert("authentication.accepted")
          case .authenticationReply(_, .rejected): shown.insert("authentication.rejected")
          case .encryptionStart:
            shown.insert("session.encrypted")
            break items
          default: break
          }
        }
      }
    }
    return shown
  }

  /// Everything that the messages of ONC RPC say, in datagrams or in records of a stream.
  private static func remoteProcedures(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    var messages = flow.datagrams.map { ($0.fromServer, Data($0.layer.layerContents + $0.layer.layerPayload)) }
    for (fromServer, stream) in [(false, flow.client), (true, flow.server)] {
      var (rest, message) = (stream, Data())
      while let mark = RPCRecordMark(rest), rest.count >= RPCRecordMark.size + mark.length {
        message += rest.dropFirst(RPCRecordMark.size).prefix(mark.length)
        rest = rest.dropFirst(RPCRecordMark.size + mark.length)
        if !mark.isLast { shown.insert("record.parts") }
        guard mark.isLast else { continue }
        messages.append((fromServer, message))
        message = Data()
      }
    }
    var calls: [UInt32: RPCCall] = [:]
    for (fromServer, bytes) in messages where !fromServer {
      guard let message = RPCMessage.parse(bytes), let call = message.call else { continue }
      calls[message.transactionID] = call
      note(call, &shown)
    }
    for (fromServer, bytes) in messages where fromServer {
      guard let message = RPCMessage.parse(bytes), let reply = message.reply, let call = calls[message.transactionID] else { continue }
      if let error = reply.errorName { shown.insert("reply.\(error)") }
      guard let results = reply.results else { continue }
      if let security = call.credential.security {
        if security.procedure != 0 { continue }
        if security.service == 3 {
          shown.insert("v\(call.version).\(NFS3.name(procedure: call.procedure) ?? "")")
          continue
        }
      }
      switch call.program {
      case 100_000: note(lookup: call, results, &shown)
      case 100_005: note(mount: call, results, &shown)
      case 100_003: note(files: call, unsigned(results, call), &shown)
      default: break
      }
    }
    return shown
  }

  private static func note(_ call: RPCCall, _ shown: inout Set<String>) {
    switch call.credential.flavor {
    case 0: shown.insert("credential.none")
    case 1: if call.credential.system != nil { shown.insert("credential.sys") }
    default: break
    }
    guard let security = call.credential.security else { return }
    shown.insert("credential.gss")
    if let service = [1: "none", 2: "integrity", 3: "privacy"][security.service] { shown.insert("gss.\(service)") }
    if security.procedure == 1 { shown.insert("gss.init") }
    if security.procedure == 3 { shown.insert("gss.destroy") }
  }

  /// What is in front of a checksum: a length, the number of the call, and the values.
  private static func unsigned(_ bytes: Data, _ call: RPCCall) -> Data {
    guard let security = call.credential.security, security.service == 2, bytes.count >= 8 else { return bytes }
    let length = bytes.prefix(4).reduce(0) { $0 << 8 | Int($1) }
    return Data(bytes.dropFirst(8).prefix(max(0, length - 4)))
  }

  private static func note(lookup call: RPCCall, _ results: Data, _ shown: inout Set<String>) {
    guard (try? PortMapperCall(version: call.version, procedure: call.procedure, call.arguments)) != nil,
      let reply = try? PortMapperReply(version: call.version, procedure: call.procedure, results),
      let name = PortMapperCall.name(version: call.version, procedure: call.procedure)
    else { return }
    shown.insert("v\(call.version).\(name)")
    switch reply {
    case .port(0), .address(""): shown.insert("lookup.missing")
    case .done(false): shown.insert("registration.refused")
    default: break
    }
  }

  private static func note(mount call: RPCCall, _ results: Data, _ shown: inout Set<String>) {
    guard (try? NFSMountCall(procedure: call.procedure, call.arguments)) != nil,
      let reply = try? NFSMountReply(version: call.version, procedure: call.procedure, results)
    else { return }
    if case .failed(let status) = reply {
      shown.insert(call.version == 1 ? "v1.refused" : "status.\(status.name ?? "unknown")")
      return
    }
    if let name = NFSMountCall.name(procedure: call.procedure) { shown.insert("v\(call.version).\(name)") }
    if case .mounted(_, let flavors) = reply { for flavor in flavors { shown.insert("flavor.\(RPCAuthentication.name(ofFlavor: flavor))") } }
  }

  private static func note(files call: RPCCall, _ results: Data, _ shown: inout Set<String>) {
    let arguments = unsigned(call.arguments, call)
    switch call.version {
    case 2:
      guard let name = NFS2.name(procedure: call.procedure) else { return }
      let isRefused = NFS2.status(procedure: call.procedure, results).map { $0.rawValue != 0 } ?? false
      shown.insert(isRefused ? "v2.refused" : "v2.\(name)")
    case 3:
      guard let request = try? NFS3.Call(procedure: call.procedure, arguments),
        let reply = try? NFS3.Reply(procedure: call.procedure, results), let name = NFS3.name(procedure: call.procedure)
      else { return }
      shown.insert(reply.status.rawValue == 0 ? "v3.\(name)" : "status.\(reply.status.name ?? "unknown")")
      switch request {
      case .create(_, .unchecked): shown.insert("creation.unchecked")
      case .create(_, .guarded): shown.insert("creation.guarded")
      case .create(_, .exclusive): shown.insert("creation.exclusive")
      case .write(_, _, _, let stability?, _): shown.insert("stability.\(stability.name)")
      default: break
      }
    default:
      guard call.procedure == 1 else {
        shown.insert("v4.NULL")
        return
      }
      guard let compound = try? NFS4Compound(call: arguments), let reply = try? NFS4Compound.Reply(results) else { return }
      shown.insert("minor.\(compound.minorVersion)")
      for operation in compound.operations { shown.insert("operation.\(operation.name)") }
      if reply.status.rawValue != 0 { shown.insert("v4.refused") }
    }
  }
}
