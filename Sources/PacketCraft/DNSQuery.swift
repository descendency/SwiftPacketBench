import Foundation

/// One recursive IN question. Accepts ASCII names with an optional final dot.
public struct DNSQuery: Sendable {
  public var name: String
  public var id, type: UInt16

  public init(_ name: String, id: UInt16 = 1, type: UInt16 = 1) {
    self.name = name
    self.id = id
    self.type = type
  }

  public func bytes() throws -> Data {
    let domain = name.hasSuffix(".") ? name.dropLast() : name[...]
    guard !name.isEmpty, domain.utf8.count <= 253 else { throw CraftError.invalidDNSName }
    var data = Data([UInt8(id >> 8), UInt8(truncatingIfNeeded: id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0])
    if !domain.isEmpty {
      for label in domain.split(separator: ".", omittingEmptySubsequences: false) {
        guard (1...63).contains(label.utf8.count),
          label.utf8.allSatisfy({ (33...126).contains($0) })
        else { throw CraftError.invalidDNSName }
        data.append(UInt8(label.utf8.count))
        data.append(contentsOf: label.utf8)
      }
    }
    data.append(contentsOf: [0, UInt8(type >> 8), UInt8(truncatingIfNeeded: type), 0, 1])
    return data
  }
}
