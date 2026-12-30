import Foundation
import PacketCraft
import SwiftPacket

struct DatagramCheck: Sendable {
  let tunnel: Tunnel?
  let app: Datagram?
  let v6: Bool
  let payload: Data
  let reply: Bool
  let clientPort: UInt16

  func matches(_ packet: Packet) -> Bool {
    let udp = packet.layers(ofType: UDP.self)
    let count = tunnel == nil ? 1 : 2
    guard packet.decodeFailure == nil, packet.isTransportChecksumValid == true,
      udp.last?.payload == payload
    else { return false }
    if v6 {
      let layers = packet.layers(ofType: IPv6.self)
      guard layers.count == count, let outer = layers.first else { return false }
      if udp.count == 2,
        !udp[0].isChecksumValid(source: outer.sourceAddress, destination: outer.destinationAddress)
      {
        return false
      }
    } else {
      let layers = packet.layers(ofType: IPv4.self)
      guard layers.count == count, layers.allSatisfy({ $0.isChecksumValid }),
        let outer = layers.first
      else { return false }
      if udp.count == 2,
        !udp[0].isChecksumValid(source: outer.sourceAddress, destination: outer.destinationAddress)
      {
        return false
      }
    }
    switch tunnel {
    case .ipInIP:
      let proto = v6 ? packet.layer(IPv6.self)?.nextHeader : packet.layer(IPv4.self)?.proto
      guard proto == (v6 ? .ipv6 : .ipv4) else { return false }
    case .gre(let key):
      guard let gre = packet.layer(GRE.self), gre.key == key,
        gre.protocolType == (v6 ? .ipv6 : .ipv4)
      else { return false }
    case .vxlan(let vni, let source):
      guard let vx = packet.layer(VXLAN.self), vx.vniValid, vx.vni == vni,
        udp.count == 2, udp[0].sourcePort == source, udp[0].destinationPort == 4789
      else { return false }
    case .geneve(let vni, let source):
      guard let geneve = packet.layer(Geneve.self), geneve.vni == vni,
        geneve.protocolType == .transparentEthernetBridging,
        udp.count == 2, udp[0].sourcePort == source, udp[0].destinationPort == 6081
      else { return false }
    case nil: break
    }
    let service = app?.port ?? 40000
    guard udp.last?.sourcePort == (reply ? service : clientPort),
      udp.last?.destinationPort == (reply ? clientPort : service)
    else { return false }
    switch app {
    case .custom(let fixture):
      if let sample = fixture as? InterfaceSample {
        guard let counters = packet.layer(SFlow.self) else { return false }
        return counters.version == 5 && counters.sequenceNumber == sample.sequence
          && counters.sampleCount == 1 && counters.agentIPv4 == IPv4Address(192, 0, 2, 1)
      }
      guard let export = fixture as? FlowExport else { return true }
      guard let flow = packet.layer(NetFlow.self), flow.version == 5,
        flow.flowSequence == export.sequence, flow.records.count == 1,
        let record = flow.records.first
      else { return false }
      return record.packetCount == export.packets && record.octetCount == export.octets
        && record.destinationPort == 443 && record.proto == .tcp
    case .dns(let query):
      let name = query.name.hasSuffix(".") ? String(query.name.dropLast()) : query.name
      guard let dns = packet.layer(DNS.self) else { return false }
      guard dns.isResponse == reply, dns.responseCode == 0 else { return false }
      if reply && (query.type == 1 || query.type == 28) {
        guard dns.answers.count == 1, let answer = dns.answers.first, answer.name == name,
          answer.type == query.type, answer.ttl == 60, answer.recordClass == 1
        else { return false }
      } else if !dns.answers.isEmpty {
        return false
      }
      return dns.id == query.id && dns.questions.map(\.name) == [name]
        && dns.questions.first?.type == query.type
    case .ntp(let time):
      guard let ntp = packet.layer(NTP.self) else { return false }
      if reply {
        return ntp.version == 4 && ntp.mode == 4 && ntp.stratum == 1 && ntp.originTimestamp == time
          && ntp.receiveTimestamp == time &+ 0x1000000 && ntp.transmitTimestamp == time &+ 0x1100000
      }
      return ntp.version == 4 && ntp.mode == 3 && ntp.transmitTimestamp == time
    case .syslog(let priority, let text):
      guard let log = packet.layer(Syslog.self) else { return false }
      return log.priority == priority
        && log.message == "1 - bench.example packetbench - - - \(text)"
    case .sipOptions(let id):
      guard let sip = packet.layer(SIP.self) else { return false }
      guard sip.header("CSeq") == "1 OPTIONS", sip.callID == "\(id)@bench.example" else {
        return false
      }
      if reply { return sip.kind == .response(version: "SIP/2.0", statusCode: 200, reason: "OK") }
      return sip.kind
        == .request(method: "OPTIONS", requestURI: "sip:service@example.test", version: "SIP/2.0")
        && sip.callID == "\(id)@bench.example"
    case nil: return true
    }
  }
}

extension Workload {
  func verifyApplications(_ data: Data) async throws {
    let reader = try CaptureFileReader(data: data)
    defer { reader.close() }
    // Later handshake records have no pipeline events. Compare the actual
    // reassembled half-streams against the bytes before TCP segmentation.
    var engine = TCPReassembler.Engine()
    var offsets: [TCPStreamKey: Int] = [:]
    var ended: Set<TCPStreamKey> = []
    var index = 0
    for try await record in reader.packets() {
      defer { index += 1 }
      if let check = checks[index] {
        guard check.matches(record.decoded(using: .standard)) else {
          throw BenchError.record(index)
        }
        continue
      }
      guard !transcripts.isEmpty else { continue }
      let packet = record.decoded(using: .standard)
      guard let tcp = packet.layer(TCP.self),
        tcp.sourcePort != 80, tcp.destinationPort != 80
      else { continue }
      guard !tcp.rst else { throw BenchError.transcript }
      for delivery in engine.process(packet) {
        let stream = delivery.stream
        let offset = offsets[stream, default: 0]
        let end = offset + delivery.data.count
        guard let expected = transcripts[stream], !ended.contains(stream), !delivery.hasGap,
          end <= expected.count, expected[offset..<end] == delivery.data
        else { throw BenchError.transcript }
        offsets[stream] = end
        if delivery.isEnd { ended.insert(stream) }
      }
    }
    guard transcripts.allSatisfy({ offsets[$0.key] == $0.value.count }),
      ended.count == (requiresFIN ? transcripts.count : 0)
    else { throw BenchError.transcript }
  }
}
