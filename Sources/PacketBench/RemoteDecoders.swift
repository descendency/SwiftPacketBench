import Foundation
import SwiftPacket

extension DecoderBenchmark {
  /// Decoders for remote shells, and for the services of ONC RPC.
  static let remote: [String: Decoder] = [
    "telnet": connection({ _ in [TelnetReader(), TelnetReader()] }) { readers, bytes, fromServer in
      let items = readers[fromServer ? 1 : 0].read(bytes)
      for case .values(let option, let values) in items { keep(TelnetValues(option, values)) }
      return (items.count, false)
    },
    "rlogin": start { bytes in
      guard case .request(let request) = RloginRequest.parse(bytes) else { return nil }
      return request.bytesConsumed
    },
    "rsh": start { bytes in
      guard case .request(let request) = RemoteShellRequest.parse(bytes) else { return nil }
      return request.bytesConsumed
    },
    "portmapper": datagrams(), "portmapper-tcp": records(), "mount": datagrams(), "nfs": records(), "nfs-udp": datagrams(),
  ]

  /// A decoder for what the client says first. Nothing else has a form.
  private static func start(_ parse: @escaping @Sendable (Data) -> Int?) -> Decoder {
    Decoder { _ in
      { tally in
        var isRead = false
        return { bytes, fromServer in
          if fromServer || isRead { return .incomplete }
          guard let count = parse(bytes) else { return .incomplete }
          isRead = true
          tally.messages += 1
          return .took(count)
        }
      }
    }
  }

  private static func datagrams() -> Decoder {
    Decoder(input: .datagrams) { _ in
      { tally in
        var calls: [UInt32: RPCCall] = [:]
        return { bytes, _ in
          if read(bytes, &calls) { tally.messages += 1 }
          return .took(bytes.count)
        }
      }
    }
  }

  /// Each piece is one record. A message in several records is put together first.
  private static func records() -> Decoder {
    Decoder { _ in
      { tally in
        var calls: [UInt32: RPCCall] = [:]
        var parts = [Data(), Data()]
        return { bytes, fromServer in
          guard let mark = RPCRecordMark(bytes), bytes.count >= RPCRecordMark.size + mark.length else { return .incomplete }
          let side = fromServer ? 1 : 0
          let record = bytes.dropFirst(RPCRecordMark.size).prefix(mark.length)
          if mark.isLast {
            let message = parts[side].isEmpty ? Data(record) : parts[side] + record
            parts[side] = Data()
            if read(message, &calls) { tally.messages += 1 }
          } else {
            parts[side] += record
          }
          return .took(RPCRecordMark.size + mark.length)
        }
      }
    }
  }

  private static func read(_ bytes: Data, _ calls: inout [UInt32: RPCCall]) -> Bool {
    guard let message = RPCMessage.parse(bytes) else { return false }
    switch message.body {
    case .call(let call):
      calls[message.transactionID] = call
      switch (call.program, call.version) {
      case (100_000, _): keep(try? PortMapperCall(version: call.version, procedure: call.procedure, call.arguments))
      case (100_003, 3): keep(try? NFS3.Call(procedure: call.procedure, call.arguments))
      case (100_003, 4): keep(try? NFS4Compound(call: call.arguments))
      case (100_005, _): keep(try? NFSMountCall(procedure: call.procedure, call.arguments))
      default: break
      }
    case .reply(let reply):
      guard let call = calls[message.transactionID], let results = reply.results else { break }
      switch (call.program, call.version) {
      case (100_000, _): keep(try? PortMapperReply(version: call.version, procedure: call.procedure, results))
      case (100_003, 3): keep(try? NFS3.Reply(procedure: call.procedure, results))
      case (100_003, 4): keep(try? NFS4Compound.Reply(results))
      case (100_005, _): keep(try? NFSMountReply(version: call.version, procedure: call.procedure, results))
      default: break
      }
    }
    return true
  }
}
