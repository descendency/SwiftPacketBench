import Foundation

/// Bytes without a known protocol, sized by the profile.
struct OpaqueModel: ProtocolModel {
  let transport: Conversation.Transport
  let name: String
  let port: UInt16 = 40000
  let behaviours: [Behaviour] = []
  let cases = [ProtocolCase("exchange", 1)]

  init(transport: Conversation.Transport = .tcp) {
    self.transport = transport
    name = transport == .tcp ? "opaque" : "opaque-udp"
  }

  func build(_ index: Int, _ out: inout ConversationBuilder) {
    let sizes = [(false, max(1, out.upSize())), (true, out.downSize())]
    for (fromServer, size) in sizes {
      var left = size
      // One datagram has at most 1,200 bytes, as in QUIC.
      let limit = transport == .tcp ? size : 1200
      while left > 0 {
        let content = Content(fill: fromServer ? 0xa5 : 0x5a, count: min(left, limit))
        if fromServer { out.server(content) } else { out.client(content) }
        left -= content.count
      }
    }
  }
}
