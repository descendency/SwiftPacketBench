/// Modbus over TCP: a master reads and writes the registers of controllers.
struct ModbusModel: ProtocolModel {
  let name = "modbus"
  let port: UInt16 = 502
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "Modbus Application Protocol 1.1b3 section 6":
      "function.READ_COILS function.READ_DISCRETE_INPUTS function.READ_HOLDING_REGISTERS "
      + "function.READ_INPUT_REGISTERS function.WRITE_SINGLE_COIL function.WRITE_SINGLE_REGISTER "
      + "function.READ_EXCEPTION_STATUS function.DIAGNOSTICS function.GET_COMM_EVENT_COUNTER "
      + "function.GET_COMM_EVENT_LOG function.WRITE_MULTIPLE_COILS function.WRITE_MULTIPLE_REGISTERS "
      + "function.REPORT_SERVER_ID function.READ_FILE_RECORD function.WRITE_FILE_RECORD "
      + "function.MASK_WRITE_REGISTER function.READ_WRITE_MULTIPLE_REGISTERS function.READ_FIFO_QUEUE "
      + "function.ENCAPSULATED_INTERFACE",
    "Modbus Application Protocol 1.1b3 section 5": "function.user-defined",
    "Modbus Application Protocol 1.1b3 section 6.8":
      "diagnostic.echo diagnostic.restart diagnostic.restart-clear-log diagnostic.register "
      + "diagnostic.delimiter diagnostic.listen-only diagnostic.clear diagnostic.bus-messages "
      + "diagnostic.bus-errors diagnostic.bus-exceptions diagnostic.server-messages "
      + "diagnostic.server-silences diagnostic.server-naks diagnostic.server-busy "
      + "diagnostic.bus-overruns diagnostic.clear-overrun",
    "Modbus Application Protocol 1.1b3 section 6.14": "file.several-groups",
    "Modbus Application Protocol 1.1b3 section 6.21":
      "identification.basic identification.regular identification.extended identification.single "
      + "identification.more-follows",
    "Modbus Application Protocol 1.1b3 section 6.20": "interface.canopen",
    "Modbus Application Protocol 1.1b3 section 7":
      "exception.ILLEGAL_FUNCTION exception.ILLEGAL_DATA_ADDRESS exception.ILLEGAL_DATA_VALUE "
      + "exception.SERVER_DEVICE_FAILURE exception.ACKNOWLEDGE exception.SERVER_DEVICE_BUSY "
      + "exception.MEMORY_PARITY_ERROR exception.GATEWAY_PATH_UNAVAILABLE exception.GATEWAY_TARGET_FAILED",
    "Modbus Messaging on TCP/IP 1.0b section 4":
      "session.outstanding session.out-of-order session.gateway session.unanswered session.split "
      + "session.combined",
    "Modbus Application Protocol 1.1b3 section 4.3": "registers.changed registers.written",
    "Modbus/TCP Security 3.6": "session.tls",
  ])

  private static let functions: [UInt8: String] = [
    1: "READ_COILS", 2: "READ_DISCRETE_INPUTS", 3: "READ_HOLDING_REGISTERS", 4: "READ_INPUT_REGISTERS",
    5: "WRITE_SINGLE_COIL", 6: "WRITE_SINGLE_REGISTER", 7: "READ_EXCEPTION_STATUS", 8: "DIAGNOSTICS",
    11: "GET_COMM_EVENT_COUNTER", 12: "GET_COMM_EVENT_LOG", 15: "WRITE_MULTIPLE_COILS",
    16: "WRITE_MULTIPLE_REGISTERS", 17: "REPORT_SERVER_ID", 20: "READ_FILE_RECORD", 21: "WRITE_FILE_RECORD",
    22: "MASK_WRITE_REGISTER", 23: "READ_WRITE_MULTIPLE_REGISTERS", 24: "READ_FIFO_QUEUE",
    43: "ENCAPSULATED_INTERFACE",
  ]
  private static let exceptions: [UInt8: String] = [
    1: "ILLEGAL_FUNCTION", 2: "ILLEGAL_DATA_ADDRESS", 3: "ILLEGAL_DATA_VALUE", 4: "SERVER_DEVICE_FAILURE",
    5: "ACKNOWLEDGE", 6: "SERVER_DEVICE_BUSY", 8: "MEMORY_PARITY_ERROR", 10: "GATEWAY_PATH_UNAVAILABLE",
    11: "GATEWAY_TARGET_FAILED",
  ]

  /// A request and its answer, without the TCP header of Modbus.
  private struct Exchange {
    let request: [UInt8]
    var response: [UInt8]?
    var unit: UInt8 = 255
    let id: UInt16

    init(_ request: [UInt8], _ response: [UInt8]?, unit: UInt8 = 255, _ out: inout ConversationBuilder) {
      (self.request, self.response, self.unit) = (request, response, unit)
      // Consecutive exchanges must differ.
      id = UInt16(out.turn & 0xfff) << 4 | UInt16(out.number(0..<16))
    }
    init(_ request: [UInt8], _ response: [UInt8]?, unit: UInt8, id: UInt16) {
      (self.request, self.response, self.unit, self.id) = (request, response, unit, id)
    }

    func frame(_ body: [UInt8]) -> [UInt8] { be(id) + [0, 0] + be(UInt16(body.count + 1)) + [unit] + body }

    func note(_ out: inout ConversationBuilder) {
      let known = functions[request[0]]
      out.cover("function.\(known ?? "user-defined")")
      if unit != 255 && unit != 0 { out.cover("session.gateway") }
      let text = "\(known ?? "FUNCTION_\(request[0])") unit \(unit)"
      let fields = ["function": known ?? "FUNCTION_\(request[0])", "unit": String(unit)]
      guard let response else {
        return out.expect(ExpectedTransaction("modbus", request: text, .unanswered, fields: fields))
      }
      guard response[0] & 0x80 != 0 else {
        return out.expect(ExpectedTransaction("modbus", request: text, response: "OK", .ok, fields: fields))
      }
      let exception = exceptions[response[1]]!
      out.cover("exception.\(exception)")
      out.expect(ExpectedTransaction("modbus", request: text, response: exception, .error, fields: fields))
    }

    func run(_ out: inout ConversationBuilder) {
      out.client(Content(frame(request)))
      if let response { out.server(Content(frame(response)), pause: out.number(200..<20_000)) }
      note(&out)
    }
  }

  private static func run(_ request: [UInt8], _ response: [UInt8]?, unit: UInt8 = 255, _ out: inout ConversationBuilder)
  {
    let exchange = Exchange(request, response, unit: unit, &out)
    exchange.run(&out)
  }

  /// A read of bits or registers with random values.
  private static func read(
    _ function: UInt8, _ limit: UInt64, unit: UInt8 = 255, _ out: inout ConversationBuilder
  ) -> Exchange {
    let count = Int(out.number(1..<limit + 1))
    let size = function < 3 ? (count + 7) / 8 : count * 2
    var values = out.rng.bytes(size)
    // Unused bits at the end are zero.
    if function < 3, count % 8 > 0 { values[size - 1] &= 1 << UInt8(count % 8) - 1 }
    let start = UInt16(out.number(0..<9000))
    return Exchange([function] + be(start) + be(UInt16(count)), [function, UInt8(size)] + values, unit: unit, &out)
  }

  /// A read of holding registers with known values.
  private static func holding(_ start: UInt16, _ values: [UInt16], _ out: inout ConversationBuilder) {
    run([3] + be(start) + be(UInt16(values.count)), [3, UInt8(values.count * 2)] + values.flatMap { be($0) }, &out)
  }

  private static func diagnostic(
    _ code: UInt16, _ name: String, _ weight: UInt64 = 2, data: UInt16 = 0, counts: Bool = false
  )
    -> Recipe
  {
    Recipe("diagnostic.\(name)", weight, ends: code == 4) { out in
      let value = counts ? UInt16(out.number(0..<500)) : data
      run([8] + be(code) + be(data), code == 4 ? nil : [8] + be(code) + be(value), &out)
      out.cover("diagnostic.\(name)")
      // The device stays silent from now on, so nothing can follow.
      if code == 4 { out.cover("session.unanswered") }
    }
  }

  private static func refusal(_ code: UInt8, _ request: [UInt8], unit: UInt8 = 255, _ weight: UInt64 = 3) -> Recipe {
    Recipe("exception.\(exceptions[code]!)", weight, ends: false) { out in
      run(request, [request[0] | 0x80, code], unit: unit, &out)
    }
  }

  private static let objects: [(UInt8, String)] = [
    (0, "Example Controls"), (1, "PLC-200"), (2, "V2.14"), (3, "https://controls.example.test"),
    (4, "Bench PLC"), (5, "200-AC"), (6, "Pump station"), (0x80, "Rack 3, slot 1"),
  ]
  /// Device identification in the encapsulated interface.
  private static func identify(_ level: UInt8, _ from: UInt8, _ to: UInt8, more: Bool, _ out: inout ConversationBuilder)
  {
    let list = objects.filter { $0.0 >= from && $0.0 <= to }
    var reply: [UInt8] = [43, 14, level, 0x83, more ? 0xff : 0, more ? to + 1 : 0, UInt8(list.count)]
    for (id, text) in list { reply += [id] + vector8(Array(text.utf8)) }
    run([43, 14, level, from], reply, &out)
    out.cover("identification.\(["", "basic", "regular", "extended", "single"][Int(level)])")
    if more { out.cover("identification.more-follows") }
  }

  private static let recipes: [Recipe] = [
    Recipe("read.coils", 120, ends: false) { read(1, 2000, &$0).run(&$0) },
    Recipe("read.inputs", 100, ends: false) { read(2, 2000, &$0).run(&$0) },
    Recipe("read.holding", 400, ends: false) { read(3, 125, &$0).run(&$0) },
    Recipe("poll.registers", 60, ends: false) { out in
      // Measured values that drift from read to read, next to settings that stay.
      let start = UInt16(out.number(0..<9000))
      var values = (0..<out.number(4..<30)).map { _ in UInt16(out.number(0..<4000)) }
      for turn in 0..<out.number(3..<7) {
        holding(start, values, &out)
        // The second read finds another value for certain, and the later ones do so sometimes.
        for index in values.indices where index % 2 == 0 && (turn == 0 || out.number(0..<3) == 0) {
          values[index] = (values[index] &+ UInt16(out.number(1..<20))) % 4000
        }
      }
      out.cover("registers.changed")
    },
    Recipe("write.checked", 20, ends: false) { out in
      // A new setting, with a read before and after it.
      let start = UInt16(out.number(0..<9000))
      var values = (0..<out.number(2..<9)).map { _ in UInt16(out.number(0..<4000)) }
      holding(start, values, &out)
      let index = Int(out.number(0..<UInt64(values.count)))
      values[index] += UInt16(out.number(1..<500))
      let body = [6] + be(start + UInt16(index)) + be(values[index])
      run(body, body, &out)
      holding(start, values, &out)
      for index in values.indices { values[index] += 1 }
      let head = [16] + be(start) + be(UInt16(values.count))
      run(head + [UInt8(values.count * 2)] + values.flatMap { be($0) }, head, &out)
      holding(start, values, &out)
      out.cover("registers.changed", "registers.written")
    },
    Recipe("read.input-registers", 250, ends: false) { read(4, 125, &$0).run(&$0) },
    Recipe("read.gateway", 60, ends: false) { out in
      let unit = UInt8(out.number(1..<248))
      read(3, 60, unit: unit, &out).run(&out)
    },
    Recipe("write.coil", 40, ends: false) { out in
      let body = [5] + be(UInt16(out.number(0..<2000))) + out.pick([[0xff, 0], [0, 0]])
      run(body, body, &out)
    },
    Recipe("write.register", 60, ends: false) { out in
      let body = [6] + be(UInt16(out.number(0..<2000))) + out.rng.bytes(2)
      run(body, body, &out)
    },
    Recipe("write.coils", 15, ends: false) { out in
      let place = be(UInt16(out.number(0..<2000)))
      let count = Int(out.number(1..<200))
      let bytes = (count + 7) / 8
      var values = out.rng.bytes(bytes)
      if count % 8 > 0 { values[bytes - 1] &= 1 << UInt8(count % 8) - 1 }
      let head = [15] + place + be(UInt16(count))
      run(head + [UInt8(bytes)] + values, head, &out)
    },
    Recipe("write.registers", 50, ends: false) { out in
      let count = Int(out.number(1..<124))
      let head = [16] + be(UInt16(out.number(0..<2000))) + be(UInt16(count))
      run(head + [UInt8(count * 2)] + out.rng.bytes(count * 2), head, &out)
    },
    Recipe("write.mask", 5, ends: false) { out in
      let body = [22] + be(UInt16(out.number(0..<2000))) + [0, 0xf2, 0, 0x25]
      run(body, body, &out)
    },
    Recipe("read-write", 12, ends: false) { out in
      let (reads, writes) = (Int(out.number(1..<126)), Int(out.number(1..<122)))
      let ranges = be(UInt16(3)) + be(UInt16(reads)) + be(UInt16(14)) + be(UInt16(writes))
      run(
        [23] + ranges + [UInt8(writes * 2)] + out.rng.bytes(writes * 2),
        [23, UInt8(reads * 2)] + out.rng.bytes(reads * 2), &out)
    },
    Recipe("read.fifo", 4, ends: false) { out in
      let count = Int(out.number(0..<32))
      let body = be(UInt16(count)) + out.rng.bytes(count * 2)
      run([24, 0x04, 0xde], [24] + be(UInt16(body.count)) + body, &out)
    },
    Recipe("read.file", 4, ends: false) { out in
      // Two groups from different files, as in section 6.14 of the specification.
      let groups: [UInt8] = [6, 0, 4, 0, 1, 0, 2] + [6, 0, 3, 0, 9, 0, 2]
      let answers = [5, 6] + out.rng.bytes(4) + [5, 6] + out.rng.bytes(4)
      run([20] + vector8(groups), [20] + vector8(answers), &out)
      out.cover("file.several-groups")
    },
    Recipe("write.file", 3, ends: false) { out in
      let body = [21] + vector8([6, 0, 4, 0, 7, 0, 3] + out.rng.bytes(6))
      run(body, body, &out)
    },
    Recipe("status.exception", 5, ends: false) { run([7], [7, 0x6d], unit: 1, &$0) },
    Recipe("status.events", 3, ends: false) { run([11], [11, 0, 0, 1, 8], unit: 1, &$0) },
    Recipe("status.log", 3, ends: false) { run([12], [12, 8, 0, 0, 1, 8, 1, 0x21, 0x20, 0], unit: 1, &$0) },
    Recipe("server-id", 6, ends: false) { run([17], [17] + vector8([1, 0xff] + Array("PLC-200".utf8)), &$0) },
    diagnostic(0, "echo", 8, data: 0xa537), diagnostic(1, "restart"),
    diagnostic(1, "restart-clear-log", data: 0xff00), diagnostic(2, "register", counts: true),
    diagnostic(3, "delimiter", data: 0x0a00), diagnostic(4, "listen-only", 1), diagnostic(10, "clear"),
    diagnostic(11, "bus-messages", counts: true), diagnostic(12, "bus-errors", counts: true),
    diagnostic(13, "bus-exceptions", counts: true), diagnostic(14, "server-messages", counts: true),
    diagnostic(15, "server-silences", counts: true), diagnostic(16, "server-naks", counts: true),
    diagnostic(17, "server-busy", counts: true), diagnostic(18, "bus-overruns", counts: true),
    diagnostic(20, "clear-overrun"),
    Recipe("identify.basic", 10, ends: false) { identify(1, 0, 2, more: false, &$0) },
    Recipe("identify.regular", 4, ends: false) { out in
      identify(2, 0, 2, more: true, &out)
      identify(2, 3, 6, more: false, &out)
    },
    Recipe("identify.extended", 2, ends: false) { identify(3, 0, 0x80, more: false, &$0) },
    Recipe("identify.single", 3, ends: false) { identify(4, 1, 1, more: false, &$0) },
    Recipe("canopen", 2, ends: false) { out in
      run([43, 13, 0x40, 1, 2, 0], [43, 13, 0x40, 1, 2, 0] + out.rng.bytes(4), &out)
      out.cover("interface.canopen")
    },
    Recipe("user-defined", 3, ends: false) { out in run([100, 1, 2], [100] + out.rng.bytes(12), &out) },
    refusal(1, [7]), refusal(2, [3, 0xff, 0xf0, 0, 0x20], 12), refusal(3, [3, 0, 0, 0, 0xff], 6),
    refusal(4, [5, 0, 10, 0xff, 0]), refusal(5, [16, 0, 0, 0, 1, 2, 0, 1]), refusal(6, [6, 0, 1, 0, 9]),
    refusal(8, [20, 7, 6, 0, 4, 0, 1, 0, 2]), refusal(10, [3, 0, 0, 0, 1], unit: 77),
    refusal(11, [3, 0, 0, 0, 1], unit: 12, 8),
    Recipe("pipeline", 20, ends: false) { out in
      let first = UInt16(out.turn & 0xfff) << 4
      let list = (0..<out.number(2..<9)).map { index in
        let one = read(3, 20, &out)
        return Exchange(one.request, one.response, unit: 255, id: first + UInt16(index))
      }
      if out.number(0..<2) == 0 {
        out.client(Content(list.flatMap { $0.frame($0.request) }))
        out.cover("session.combined")
      } else {
        for item in list { out.client(Content(item.frame(item.request)), pause: 30) }
      }
      // A gateway answers in the order in which its devices do.
      let order = out.number(0..<2) == 0 ? list : list.reversed()
      if order[0].id != first { out.cover("session.out-of-order") }
      for item in order { out.server(Content(item.frame(item.response!)), pause: 400) }
      for item in list { item.note(&out) }
      out.cover("session.outstanding")
    },
    Recipe("split", 4, ends: false) { out in
      let item = read(4, 125, &out)
      let bytes = item.frame(item.request)
      out.client(Content(bytes[..<7]))
      out.client(Content(bytes[7...]), pause: 300)
      out.server(Content(item.frame(item.response!)))
      item.note(&out)
      out.cover("session.split")
    },
    Recipe("unanswered", 4, ends: false) { out in
      run([3, 0, 0, 0, 1], nil, unit: 9, &out)
      out.cover("session.unanswered")
    },
  ]
}
