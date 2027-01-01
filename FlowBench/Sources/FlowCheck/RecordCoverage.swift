import FlowCraft
import Foundation
import SwiftFlowCore

/// Measures how many of the generated behaviours show in SwiftFlow's records.
///
/// A behaviour counts as reported if a rule of ``CoverageRules`` finds it in the records of every
/// flow that has it. A rule that also finds it in flows without it is a difference, which proves
/// that the rule reads the record and does not guess.
struct RecordCoverage {
  struct Row: Encodable {
    var flows = 0
    var reported = 0
    var total = 0
    var percent: Double { total == 0 ? 0 : (Double(reported) * 1000 / Double(total)).rounded() / 10 }
    /// Behaviours that no record shows.
    var missing = [String]()
    /// Behaviours that the records show for some of the flows, or for flows without them.
    var differences = [String]()
    /// Behaviours that records leave out on purpose, by reason.
    var left = [String: Int]()

    private enum Key: String, CodingKey { case flows, reported, total, percent, missing, differences, left }
    func encode(to encoder: any Encoder) throws {
      var values = encoder.container(keyedBy: Key.self)
      try values.encode(flows, forKey: .flows)
      try values.encode(reported, forKey: .reported)
      try values.encode(total, forKey: .total)
      try values.encode(percent, forKey: .percent)
      try values.encode(missing, forKey: .missing)
      try values.encode(differences, forKey: .differences)
      try values.encode(left, forKey: .left)
    }
  }

  private struct Count { var flows = 0, shown = 0, extra = 0 }
  private var counts = [String: [String: Count]]()
  private var flows = [String: Int]()

  mutating func note(_ flow: ExpectedFlow, _ records: [SwiftFlowCore.Transaction]) {
    // Attacks use protocols in their own way, and edits change what a record can say.
    guard let name = flow.protocol, !flow.behaviours.isEmpty, !flow.edited, flow.incident == nil else { return }
    flows[name, default: 0] += 1
    let view = RecordView(records)
    let own = Set(flow.behaviours)
    var counts = self.counts[name] ?? [:]
    for behaviour in own.union(counts.keys) {
      let isShown = CoverageRules.rule(for: behaviour, of: name)?.shows(behaviour, view) ?? false
      if own.contains(behaviour) {
        counts[behaviour, default: Count()].flows += 1
        if isShown { counts[behaviour]!.shown += 1 }
      } else if isShown {
        counts[behaviour]!.extra += 1
      }
    }
    self.counts[name] = counts
  }

  var rows: [String: Row] {
    var rows = [String: Row]()
    for (name, behaviours) in counts {
      var row = Row()
      row.flows = flows[name]!
      for (behaviour, count) in behaviours.sorted(by: { $0.key < $1.key }) where count.flows > 0 {
        let rule = CoverageRules.rule(for: behaviour, of: name)
        if case .left(let reason)? = rule {
          row.left[reason.rawValue, default: 0] += 1
          continue
        }
        row.total += 1
        let isLoose = CoverageRules.isLoose(behaviour, of: name)
        if count.shown == count.flows, isLoose || count.extra == 0 {
          row.reported += 1
        } else if count.shown == 0 {
          row.missing.append(behaviour)
        } else {
          row.differences.append("\(behaviour) in \(count.shown) of \(count.flows) flows, and in \(count.extra) others")
        }
      }
      rows[name] = row
    }
    return rows
  }
}

/// The words of all records of one flow.
struct RecordView {
  let records: [SwiftFlowCore.Transaction]
  private let cache = Cache()

  private final class Cache {
    var words = [Place: Set<Substring>]()
  }
  enum Place: Hashable {
    case request, response, certificate
    case field(TransactionField)
  }

  init(_ records: [SwiftFlowCore.Transaction]) { self.records = records }

  func texts(_ place: Place) -> [String] {
    records.compactMap { record in
      switch place {
      case .request: record.query
      case .response: record.response
      case .field(let field): record.bufferText(field)
      case .certificate: record.certificates.first.map { "\($0.keyAlgorithm) \($0.signatureAlgorithm)" }
      }
    }
  }
  /// The texts themselves and their parts between spaces and commas.
  func words(_ place: Place) -> Set<Substring> {
    if let known = cache.words[place] { return known }
    var words = Set<Substring>()
    for text in texts(place) {
      words.insert(text[...])
      words.formUnion(text.split { $0 == " " || $0 == "," })
    }
    cache.words[place] = words
    return words
  }
  func has(_ field: TransactionField) -> Bool { records.contains { $0.buffers[field] != nil } }
}

/// How a behaviour shows in a record.
enum CoverageRule {
  /// Why records leave something out.
  enum Reason: String {
    /// How bytes are packed, such as padding or compression of names.
    case encoding
    /// How many records a connection has and when, which the records already tell together.
    case sequence
  }

  /// The value, or another word for it, is a word at one of these places.
  case word([RecordView.Place], [String: String] = [:])
  /// Anything that a closure finds.
  case test(@Sendable (RecordView) -> Bool)
  case left(Reason)

  func shows(_ behaviour: String, _ view: RecordView) -> Bool {
    switch self {
    case .word(let places, let names):
      let value = behaviour.drop { $0 != "." }.dropFirst()
      let word = names[String(value)].map { $0[...] } ?? value
      return places.contains { view.words($0).contains(word) }
    case .test(let find): return find(view)
    case .left: return false
    }
  }
}
