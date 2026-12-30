import Foundation
import SwiftPacket

extension PacketList {
  /// Count each captured frame once. A byte match can include opaque payloads.
  public struct WireAudit: Encodable, Sendable {
    public let packets: Int
    public fileprivate(set) var invalidNetwork = [Int]()
    public fileprivate(set) var invalidTransport = [Int]()
    public fileprivate(set) var checkedNetwork = 0
    public fileprivate(set) var checkedTransport = 0
    public fileprivate(set) var exact = 0
    public fileprivate(set) var layers = [String: Int]()
    public fileprivate(set) var failures = [String: [Int]]()
  }

  public func audit() -> WireAudit {
    var report = WireAudit(packets: entries.count)
    for entry in entries {
      let packet = entry.packet
      for layer in Set(packet.layers.map({ $0.layerType.name })) {
        report.layers[layer, default: 0] += 1
      }
      if let valid = packet.isNetworkChecksumValid {
        report.checkedNetwork += 1
        if !valid { report.invalidNetwork.append(entry.index) }
      }
      if entry.record.info.captureLength == entry.record.info.originalLength,
        let valid = packet.isTransportChecksumValid
      {
        report.checkedTransport += 1
        if !valid { report.invalidTransport.append(entry.index) }
      }
      let reason: String
      if entry.record.info.captureLength < entry.record.info.originalLength {
        reason = "truncated"
      } else if let failure = packet.decodeFailure {
        reason = "decode: " + (failure.failedLayerType?.name ?? "unknown")
      } else {
        do {
          _ = try LayerStack(decoded: packet)
          report.exact += 1
          continue
        } catch SerializationError.layerNotSerializable(let type) {
          reason = "unsupported: " + type.name
        } catch {
          reason = "serialization: " + String(describing: error)
        }
      }
      report.failures[reason, default: []].append(entry.index)
    }
    return report
  }
}
