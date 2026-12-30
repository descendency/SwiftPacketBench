import BenchScenarios
import Foundation
import PacketCraft
import Testing

private func catalog(_ headers: String, types: String = "{}") throws -> RecordCatalog {
  let json = "{\"version\":7,\"source\":\"test\",\"headers\":{\(headers)},\"types\":\(types)}"
  return try RecordCatalog(data: Data(json.utf8))
}

private typealias Values = [String: RecordCatalog.Value]

@Test func recordLengths() throws {
  let layouts = try catalog(
    """
    "option":{"complete":true,"fields":[{"name":"kind","bits":8},{"name":"size","bits":8},
      {"name":"data","bits":0,"binary":true,"lengthExpr":["-","size",2]},
      {"name":"$pad_data","bits":0,"binary":true,"lengthExpr":["%",["-",0,["wire","data"]],4]}]}
    """)
  let values: Values = ["kind": .unsigned(7), "data": .bytes(Data([1, 2, 3]))]
  let bytes = try layouts.encode("option", values)
  #expect(bytes == Data([7, 5, 1, 2, 3, 0]))
  let decoded = try layouts.decode("option", from: Data([9]) + bytes + Data([8]), at: 1)
  #expect(decoded.byteCount == 6)
  #expect(decoded.fields["size"] == .unsigned(5))
  // A length below its fixed overhead, truncation and a contradictory length are rejected.
  for bad in [Data([7, 1]), Data(bytes.dropLast()), Data()] {
    #expect(throws: (any Error).self) { try layouts.decode("option", from: bad) }
  }
  var stale = values
  stale["size"] = .unsigned(9)
  #expect(throws: (any Error).self) { try layouts.encode("option", stale) }
  stale["size"] = nil
  stale["other"] = .unsigned(1)
  #expect(throws: (any Error).self) { try layouts.encode("option", stale) }
}

@Test func recordDispatch() throws {
  let layouts = try catalog(
    """
    "rows":{"complete":true,"fields":[{"name":"rows","bits":0,"list":true,"remaining":true,
      "choose":{"switch":["peek",0],"cases":{"1":{"type":"t.Byte"},"2":{"type":"t.Tree"}},
        "default":{"fail":true}}}]}
    """,
    types: """
      {"t.Byte":[{"name":"tag","bits":8},{"name":"value","bits":8}],
       "t.Tree":[{"name":"tag","bits":8},{"name":"count","bits":8},
         {"name":"rows","bits":0,"type":"t.Tree","list":true,"countExpr":"count"}]}
      """)
  let bytes = Data([1, 9, 2, 1, 2, 0])
  let decoded = try layouts.decode("rows", from: bytes)
  guard case .list(let rows) = decoded.fields["rows"], case .record(let tree) = rows.last else {
    Issue.record("Expected nested records")
    return
  }
  #expect(rows.count == 2)
  #expect(tree["$type"] == .name("t.Tree"))
  #expect(try layouts.encode("rows", decoded.fields) == bytes)
  #expect(throws: (any Error).self) { try layouts.decode("rows", from: Data([3, 0])) }
  // Each nested level uses two bytes, so untrusted input must not exhaust the stack.
  let deep = Data((0..<5000).flatMap { _ in [UInt8(2), 1] })
  #expect(throws: (any Error).self) { try layouts.decode("rows", from: deep) }
}

@Test func recordIntegers() throws {
  let layouts = try catalog(
    """
    "quic":{"complete":true,"fields":[{"name":"n","bits":64,"varint":"quic"}]},
    "msb":{"complete":true,"fields":[{"name":"n","bits":64,"varint":"msb"}]},
    "lsb":{"complete":true,"fields":[{"name":"n","bits":64,"varint":"lsb"}]},
    "big":{"complete":true,"fields":[{"name":"n","bits":64,"varint":"big"}]},
    "prefix":{"complete":true,"fields":[{"name":"flag","bits":3},{"name":"n","bits":5,"varint":"prefix"}]},
    "swap":{"complete":true,"fields":[{"name":"a","bits":4,"swap":2},{"name":"b","bits":12}]},
    "low":{"complete":true,"fields":[{"name":"a","bits":3,"lsbFirst":true},{"name":"b","bits":5,"lsbFirst":true}]}
    """)
  // The first four values come from RFC 9000, unsigned LEB128, its shifted form and RFC 6256.
  let cases: [(String, UInt64, [UInt8])] = [
    ("quic", 15293, [0x7b, 0xbd]), ("msb", 300, [0xac, 0x02]), ("lsb", 300, [0x59, 0x04]),
    ("big", 0xabc, [0x95, 0x3c]),
  ]
  for (name, value, bytes) in cases {
    #expect(try layouts.encode(name, ["n": .unsigned(value)]) == Data(bytes))
    #expect(try layouts.decode(name, from: Data(bytes)).fields["n"] == .unsigned(value))
    #expect(throws: (any Error).self) { try layouts.decode(name, from: Data(bytes.dropLast())) }
  }
  // RFC 7541 encodes 1337 with a five-bit prefix as 1f 9a 0a.
  let hpack: Values = ["flag": .unsigned(5), "n": .unsigned(1337)]
  #expect(try layouts.encode("prefix", hpack) == Data([0xbf, 0x9a, 0x0a]))
  #expect(try layouts.decode("prefix", from: Data([0xbf, 0x9a, 0x0a])).fields == hpack)
  #expect(
    try layouts.decode("swap", from: Data([0x34, 0x12])).fields
      == ["a": .unsigned(1), "b": .unsigned(0x234)])
  #expect(
    try layouts.decode("low", from: Data([0b10110_011])).fields
      == ["a": .unsigned(3), "b": .unsigned(0b10110)])
  // An overlong form decodes to the same number but cannot be reproduced.
  #expect(throws: (any Error).self) { try layouts.decode("msb", from: Data([0x80, 0x00])) }
}

@Test func recordContext() throws {
  let layouts = try catalog(
    """
    "body":{"complete":true,"fields":[{"name":"x","bits":0,"binary":true,
      "lengthExpr":["-",["context","underlayer","len"],1]}]},
    "order":{"complete":true,"fields":[
      {"name":"n","bits":16,"littleEndian":true,"when":["option","Test.little",0],"alternative":true},
      {"name":"n","bits":16,"alternative":true}]},
    "sized":{"complete":true,"fields":[{"name":"a","bits":8},
      {"name":"b","bits":8,"when":[">",["total"],2],"alternative":true},
      {"name":"b","bits":16,"alternative":true}]}
    """)
  let bytes = Data([1, 2, 3])
  let context: Values = ["underlayer": .record(["len": .unsigned(3)])]
  #expect(try layouts.decode("body", from: bytes, context: context).byteCount == 2)
  #expect(throws: (any Error).self) { try layouts.decode("body", from: bytes) }
  #expect(try layouts.decode("order", from: bytes).fields["n"] == .unsigned(0x102))
  #expect(
    try layouts.decode("order", from: bytes, options: ["Test.little": 1]).fields["n"]
      == .unsigned(0x201))
  #expect(throws: (any Error).self) { try layouts.decode("sized", from: Data([1, 2])) }
}

@Test func deferredValues() throws {
  // Two embedded pointers precede an integer. Their targets follow the structure in pointer order.
  let pointer = { (name: String, count: String) in
    """
    {"name":"\(name).id","bits":32,"littleEndian":true},
    {"name":"$pad_\(name)","bits":0,"binary":true,"deferred":"\(name)",
      "lengthExpr":["%",["-",0,["offset"]],4],"when":["!=","\(name).id",0]},
    {"name":"\(name)","bits":0,"binary":true,"deferred":"\(name)","lengthExpr":"\(count)",
      "when":["!=","\(name).id",0]}
    """
  }
  let layouts = try catalog(
    """
    "call":{"complete":true,"fields":[{"name":"item","bits":0,"type":"t.Item","flush":true},
      {"name":"status","bits":8}]}
    """,
    types: """
      {"t.Item":[{"name":"na","bits":8},{"name":"nb","bits":8},{"name":"skip","bits":16},
        \(pointer("a", "na")),\(pointer("b", "nb"))]}
      """)
  let item: Values = [
    "skip": .unsigned(0), "a.id": .unsigned(1), "a": .bytes(Data([0xaa])),
    "b.id": .unsigned(2), "b": .bytes(Data([0xb1, 0xb2])),
  ]
  let bytes = try layouts.encode("call", ["item": .record(item), "status": .unsigned(9)])
  #expect(
    bytes == Data([1, 2, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0xaa, 0, 0, 0, 0xb1, 0xb2, 9]))
  let decoded = try layouts.decode("call", from: bytes)
  guard case .record(let result) = decoded.fields["item"] else {
    Issue.record("Expected a structure")
    return
  }
  #expect(result["b"] == .bytes(Data([0xb1, 0xb2])))
  #expect(result["$box"] == nil)
  #expect(result["na"] == .unsigned(1))
  // A null pointer has no target.
  let null = try layouts.decode("call", from: Data([1, 1] + [UInt8](repeating: 0, count: 10) + [9]))
  #expect(null.byteCount == 13)
  for size in 0..<bytes.count {
    #expect(throws: (any Error).self) { try layouts.decode("call", from: bytes.prefix(size)) }
  }
  // Callers cannot supply the reader's internal placeholder.
  var forged = item
  forged["$box"] = .unsigned(99)
  #expect(throws: (any Error).self) {
    try layouts.encode("call", ["item": .record(forged), "status": .unsigned(9)])
  }
}

@Test func invalidRecordCatalogs() throws {
  let field = "{\"name\":\"n\",\"bits\":8}"
  for bad in [
    "\"x\":{\"complete\":true,\"fields\":[{\"name\":\"n\",\"bits\":0,\"type\":\"missing\"}]}",
    "\"x\":{\"complete\":true,\"fields\":[{\"name\":\"n\",\"bits\":65}]}",
    "\"x\":{\"complete\":true,\"fields\":[{\"name\":\"$box\",\"bits\":8}]}",
    "\"x\":{\"complete\":true,\"fields\":[\(field),{\"name\":\"m\",\"bits\":8,\"when\":[\"nope\",1]}]}",
  ] {
    #expect(throws: (any Error).self) { try catalog(bad) }
  }
  #expect(throws: (any Error).self) {
    try RecordCatalog(data: Data("{\"version\":6,\"source\":\"\",\"headers\":{},\"types\":{}}".utf8))
  }
  // Division by zero and overflow are input errors rather than traps.
  let layouts = try catalog(
    """
    "div":{"complete":true,"fields":[\(field),{"name":"d","bits":0,"binary":true,"lengthExpr":["//",4,"n"]}]},
    "mul":{"complete":true,"fields":[{"name":"n","bits":63},{"name":"z","bits":1},
      {"name":"d","bits":0,"binary":true,"lengthExpr":["*","n",9]}]}
    """)
  #expect(throws: (any Error).self) { try layouts.decode("div", from: Data([0, 1, 2])) }
  #expect(throws: (any Error).self) {
    try layouts.decode("mul", from: Data(repeating: 255, count: 8))
  }
}

@Test func recordOffsets() throws {
  let layouts = try catalog(
    """
    "stored":{"complete":true,"fields":[{"name":"offset","bits":8},{"name":"size","bits":8},
      {"name":"body","bits":0,"binary":true,"at":"offset","lengthExpr":"size",
        "when":[">","size",0]}]}
    """)
  let decoded = try layouts.decode("stored", from: Data([4, 2, 0, 0, 7, 8]))
  #expect(decoded.byteCount == 6)
  #expect(decoded.fields["body"] == .bytes(Data([7, 8])))
  // The writer fills the gap and derives an omitted offset.
  #expect(try layouts.encode("stored", decoded.fields) == Data([4, 2, 0, 0, 7, 8]))
  #expect(try layouts.encode("stored", ["body": .bytes(Data([7]))]) == Data([2, 1, 7]))
  // Offsets outside the record are rejected.
  for bad in [Data([9, 1, 0]), Data([255, 255])] {
    #expect(throws: (any Error).self) { try layouts.decode("stored", from: bad) }
  }
}

@Test func recordElements() throws {
  let layouts = try catalog(
    """
    "rows":{"complete":true,"fields":[{"name":"rows","bits":0,"list":true,"remaining":true,
      "members":[{"name":"kind","bits":8},{"name":"size","bits":8},
        {"name":"data","bits":0,"binary":true,"remaining":true}],
      "elementExpr":["+",["peek",1],2]}]},
    "small":{"complete":true,"fields":[{"name":"n","bits":64,"varint":"msb","maximum":300}]}
    """)
  let bytes = Data([1, 1, 9, 2, 0])
  let decoded = try layouts.decode("rows", from: bytes)
  guard case .list(let rows) = decoded.fields["rows"], case .record(let first) = rows.first else {
    Issue.record("Expected rows")
    return
  }
  #expect(rows.count == 2)
  #expect(first["data"] == .bytes(Data([9])))
  #expect(try layouts.encode("rows", decoded.fields) == bytes)
  #expect(throws: (any Error).self) { try layouts.decode("rows", from: Data([1, 5, 9])) }
  #expect(try layouts.decode("small", from: Data([0xac, 2])).fields["n"] == .unsigned(300))
  #expect(throws: (any Error).self) { try layouts.decode("small", from: Data([0xad, 2])) }
}

@Test func recordReferences() throws {
  let layouts = try catalog(
    """
    "typed":{"complete":true,"fields":[{"name":"tag","bits":16,"binary":true},
      {"name":"body","bits":0,"choose":{"if":["==",["earlier",1],65],
        "then":{"type":"t.A"},"else":{"type":"t.B"}}}]},
    "path":{"complete":true,"fields":[{"name":"head","bits":0,"members":[{"name":"size","bits":8}]},
      {"name":"data","bits":0,"binary":true,"lengthExpr":["path","head","size"]}]},
    "marked":{"complete":true,"fields":[
      {"name":"$short","bits":0,"binary":true,"lengthExpr":0,"when":["&",["peek",0],1]},
      {"name":"n","bits":8,"when":["has","$short"],"alternative":true},
      {"name":"n","bits":16,"alternative":true}]},
    "padded":{"complete":true,"fields":[{"name":"data","bits":0,"binary":true,"nullTerminated":true},
      {"name":"$pad_data","bits":0,"binary":true,"fill":32,
        "lengthExpr":["%",["-",0,["position"]],4]}]}
    """,
    types: """
      {"t.A":[{"name":"a","bits":8}],"t.B":[{"name":"b","bits":16}]}
      """)
  // The type follows a byte of the containing record, not a byte of the child.
  for (bytes, type) in [(Data([0, 65, 1]), "t.A"), (Data([0, 66, 65, 65]), "t.B")] {
    let decoded = try layouts.decode("typed", from: bytes)
    guard case .record(let body) = decoded.fields["body"] else {
      Issue.record("Expected a record")
      return
    }
    #expect(body["$type"] == .name(type))
    #expect(try layouts.encode("typed", decoded.fields) == bytes)
  }
  let nested = try layouts.decode("path", from: Data([2, 5, 6, 7]))
  #expect(nested.byteCount == 3)
  #expect(nested.fields["data"] == .bytes(Data([5, 6])))
  #expect(throws: (any Error).self) { try layouts.decode("path", from: Data([4, 5])) }
  #expect(try layouts.decode("marked", from: Data([3, 9])).byteCount == 1)
  #expect(try layouts.decode("marked", from: Data([2, 9])).fields["n"] == .unsigned(521))
  #expect(try layouts.encode("padded", ["data": .bytes(Data([1]))]) == Data([1, 0, 32, 32]))
}

@Test func recordPayloads() throws {
  let layouts = try catalog(
    """
    "outer":{"complete":true,"fields":[{"name":"inner","bits":0,"type":"t.Head"}]},
    "tail":{"complete":true,"fields":[{"name":"kind","bits":8},
      {"name":"$payload","bits":0,"binary":true,"lengthExpr":["max",["-",["available"],2],0]},
      {"name":"check","bits":16}]}
    """,
    types: """
      {"t.Head":[{"name":"kind","bits":8},{"name":"$payload","bits":0,"remaining":true,
         "choose":{"switch":"kind","cases":{"1":{"type":"t.Body"},"2":{"stop":true}},
           "default":{"fail":true}}}],
       "t.Body":[{"name":"size","bits":8,"when":["==",["context","underlayer","kind"],1]}]}
      """)
  let bytes = Data([1, 7])
  let decoded = try layouts.decode("outer", from: bytes)
  guard case .record(let inner) = decoded.fields["inner"],
    case .record(let body) = inner["$payload"]
  else {
    Issue.record("Expected a payload")
    return
  }
  #expect(body["size"] == .unsigned(7))
  #expect(try layouts.encode("outer", decoded.fields) == bytes)
  #expect(try layouts.decode("outer", from: Data([2, 7])).byteCount == 1)
  #expect(throws: (any Error).self) { try layouts.decode("outer", from: Data([3, 7])) }
  // A trailer is read from the end, after the payload.
  let trailed = try layouts.decode("tail", from: Data([1, 8, 9, 0, 5]))
  #expect(trailed.fields["$payload"] == .bytes(Data([8, 9])))
  #expect(trailed.fields["check"] == .unsigned(5))
  #expect(throws: (any Error).self) { try layouts.decode("tail", from: Data([1, 5])) }
}

@Test func recordSearches() throws {
  let layouts = try catalog(
    """
    "line":{"complete":true,"fields":[
      {"name":"text","bits":0,"binary":true,"lengthExpr":["find",0,13,10]},
      {"name":"end","bits":16}]},
    "named":{"complete":true,"fields":[{"name":"id","bits":0,"binary":true,"lengthExpr":2},
      {"name":"extra","bits":8,"when":["same","id",65,66]}]},
    "chain":{"complete":true,"fields":[{"name":"rows","bits":0,"list":true,"remaining":true,
      "choose":{"if":["and",["has","$last"],["==",["path","$last","kind"],0]],
        "then":{"stop":true},"else":{"type":"t.Row"}}}]},
    "aligned":{"complete":true,"fields":[{"name":"head","bits":8},
      {"name":"rows","bits":0,"list":true,"remaining":true,"members":[
        {"name":"$pad_value","bits":0,"binary":true,"lengthExpr":["%",["-",0,["within"]],4]},
        {"name":"value","bits":8}]}]}
    """,
    types: """
      {"t.Row":[{"name":"kind","bits":8}]}
      """)
  let line = Data([72, 13, 73, 13, 10, 13, 10])
  let read = try layouts.decode("line", from: line)
  #expect(read.byteCount == 5)
  #expect(read.fields["text"] == .bytes(Data([72, 13, 73])))
  #expect(try layouts.encode("line", read.fields) == line.prefix(5))
  // A missing pattern gives a negative length.
  #expect(throws: (any Error).self) { try layouts.decode("line", from: Data([72, 13])) }

  let named = try layouts.decode("named", from: Data([65, 66, 7]))
  #expect(named.fields["extra"] == .unsigned(7))
  #expect(try layouts.encode("named", named.fields) == Data([65, 66, 7]))
  #expect(try layouts.decode("named", from: Data([65, 67, 7])).byteCount == 2)

  // The list includes the row which ends it.
  let chain = try layouts.decode("chain", from: Data([5, 6, 0, 7]))
  #expect(chain.byteCount == 3)
  #expect(try layouts.encode("chain", chain.fields) == Data([5, 6, 0]))

  // Padding counts from the start of the record which holds the list, not of each row.
  let bytes = Data([9, 0, 0, 0, 1, 0, 0, 0, 2])
  let aligned = try layouts.decode("aligned", from: bytes)
  guard case .list(let rows) = aligned.fields["rows"] else {
    Issue.record("Expected rows")
    return
  }
  #expect(rows.count == 2)
  #expect(try layouts.encode("aligned", aligned.fields) == bytes)
}

@Test func searchedOffsets() throws {
  let layouts = try catalog(
    """
    "trailed":{"complete":true,"fields":[{"name":"kind","bits":8},
      {"name":"$payload","bits":0,"binary":true,
        "lengthExpr":["-",["if",[">=",["find",1,254,255],0],["find",1,254,255],["total"]],1]},
      {"name":"mark","bits":16,"at":["find",1,254,255],"when":[">=",["find",1,254,255],0]}]}
    """)
  let bytes = Data([1, 8, 9, 254, 255])
  let decoded = try layouts.decode("trailed", from: bytes)
  #expect(decoded.fields["$payload"] == .bytes(Data([8, 9])))
  #expect(decoded.fields["mark"] == .unsigned(0xfeff))
  #expect(try layouts.encode("trailed", decoded.fields) == bytes)
  let plain = try layouts.decode("trailed", from: Data([1, 8, 9]))
  #expect(plain.fields["mark"] == nil)
  #expect(try layouts.encode("trailed", plain.fields) == Data([1, 8, 9]))
}
