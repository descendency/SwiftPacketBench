/// DNP3 over TCP and UDP: a control center polls and commands the stations of a power or water network.
struct DNP3Model: ProtocolModel {
  let transport: Conversation.Transport
  let name: String
  let port: UInt16 = 20000
  let cases: [ProtocolCase]
  let behaviours: [Behaviour]
  private let recipes: [Recipe]

  init(transport: Conversation.Transport = .tcp) {
    let isStream = transport == .tcp
    self.transport = transport
    name = isStream ? "dnp3" : "dnp3-udp"
    // A frame cannot continue in the next datagram.
    recipes = Self.recipes + (isStream ? Self.streamRecipes : [])
    cases = recipes.map(\.info)
    behaviours = Self.known + (isStream ? Self.streamKnown : [])
  }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try recipes[index].build(&out) }

  private static let streamKnown = behaviourList([
    "IEEE 1815-2012 clause 13": "message.split", "IEC 62351-3": "session.tls",
  ])
  private static let known = behaviourList([
    "IEEE 1815-2012 clause 4.2.2.5":
      "function.CONFIRM function.READ function.WRITE function.SELECT function.OPERATE function.DIRECT_OPERATE "
      + "function.DIRECT_OPERATE_NR function.IMMED_FREEZE function.IMMED_FREEZE_NR function.FREEZE_CLEAR "
      + "function.FREEZE_CLEAR_NR function.FREEZE_AT_TIME function.FREEZE_AT_TIME_NR function.COLD_RESTART "
      + "function.WARM_RESTART function.INITIALIZE_DATA function.INITIALIZE_APPL function.START_APPL "
      + "function.STOP_APPL function.SAVE_CONFIG function.ENABLE_UNSOLICITED function.DISABLE_UNSOLICITED "
      + "function.ASSIGN_CLASS function.DELAY_MEASURE function.RECORD_CURRENT_TIME function.OPEN_FILE "
      + "function.CLOSE_FILE function.DELETE_FILE function.GET_FILE_INFO function.AUTHENTICATE_FILE "
      + "function.ABORT_FILE function.ACTIVATE_CONFIG function.AUTHENTICATE_REQ function.AUTHENTICATE_REQ_NR "
      + "function.UNSOLICITED_RESPONSE function.AUTHENTICATE_RESP function.unknown",
    "IEEE 1815-2012 clause 4.2.2.6":
      "indication.BROADCAST indication.CLASS_1_EVENTS indication.CLASS_2_EVENTS indication.CLASS_3_EVENTS "
      + "indication.NEED_TIME indication.LOCAL_CONTROL indication.DEVICE_TROUBLE indication.DEVICE_RESTART "
      + "indication.NO_FUNC_CODE_SUPPORT indication.OBJECT_UNKNOWN indication.PARAMETER_ERROR "
      + "indication.EVENT_BUFFER_OVERFLOW indication.ALREADY_EXECUTING indication.CONFIG_CORRUPT",
    "IEEE 1815-2012 clause 4.2.2.7":
      "qualifier.00 qualifier.01 qualifier.06 qualifier.07 qualifier.08 qualifier.17 qualifier.28 qualifier.5B",
    "IEEE 1815-2012 annex A":
      "object.0:242 object.0:243 object.0:246 object.0:247 object.0:248 object.0:250 object.0:252 object.0:254 "
      + "object.1:0 object.1:1 object.1:2 object.2:0 object.2:1 object.2:2 object.2:3 object.3:0 object.3:1 "
      + "object.3:2 object.4:0 object.4:1 object.4:2 object.4:3 object.10:0 object.10:1 object.10:2 object.11:0 "
      + "object.11:1 object.11:2 object.12:1 object.12:2 object.12:3 object.13:1 object.13:2 object.20:0 "
      + "object.20:1 object.20:2 object.20:5 object.20:6 object.21:0 object.21:1 object.21:2 object.21:5 "
      + "object.21:6 object.21:9 object.21:10 object.22:0 object.22:1 object.22:2 object.22:5 object.22:6 "
      + "object.23:0 object.23:1 object.23:2 object.23:5 object.23:6 object.30:0 object.30:1 object.30:2 "
      + "object.30:3 object.30:4 object.30:5 object.30:6 object.31:0 object.31:1 object.31:2 object.31:3 "
      + "object.31:4 object.31:5 object.31:6 object.31:7 object.31:8 object.32:0 object.32:1 object.32:2 "
      + "object.32:3 object.32:4 object.32:5 object.32:6 object.32:7 object.32:8 object.33:0 object.33:1 "
      + "object.33:2 object.33:3 object.33:4 object.33:5 object.33:6 object.33:7 object.33:8 object.34:0 "
      + "object.34:1 object.34:2 object.34:3 object.40:0 object.40:1 object.40:2 object.40:3 object.40:4 "
      + "object.41:1 object.41:2 object.41:3 object.41:4 object.42:0 object.42:1 object.42:2 object.42:3 "
      + "object.42:4 object.42:5 object.42:6 object.42:7 object.42:8 object.43:1 object.43:2 object.43:3 "
      + "object.43:4 object.43:5 object.43:6 object.43:7 object.43:8 object.50:1 object.50:2 object.50:3 "
      + "object.50:4 object.51:1 object.51:2 object.52:1 object.52:2 object.60:1 object.60:2 object.60:3 "
      + "object.60:4 object.70:2 object.70:3 object.70:4 object.70:5 object.70:6 object.70:7 object.70:8 "
      + "object.80:1 object.90:1 object.91:1 object.101:1 object.101:2 object.101:3 object.102:1 object.110:12 "
      + "object.111:12 object.112:6 object.113:0 object.113:8 object.120:1 object.120:2 object.120:3 object.120:4 "
      + "object.120:5 object.120:6 object.120:7 object.120:9 object.121:1 object.122:1 object.122:2",
    "IEEE 1815-2012 annex A.33 to A.36, data sets": "object.85:1 object.86:1 object.87:0 object.87:1 object.88:1",
    "IEEE 1815-2012 clause 11.9.4.1":
      "command.NUL command.PULSE_ON command.PULSE_OFF command.LATCH_ON command.LATCH_OFF command.CLOSE_PULSE_ON "
      + "command.TRIP_PULSE_ON",
    "IEEE 1815-2012 table 11-7":
      "status.TIMEOUT status.NO_SELECT status.FORMAT_ERROR status.NOT_SUPPORTED status.ALREADY_ACTIVE "
      + "status.HARDWARE_ERROR status.LOCAL status.TOO_MANY_OBJS status.NOT_AUTHORIZED "
      + "status.AUTOMATION_INHIBIT status.PROCESSING_LIMITED status.OUT_OF_RANGE",
    "IEEE 1815-2012 annex A.27": "status.PERMISSION_DENIED status.FILE_NOT_FOUND status.FILE_LOCKED",
    "IEEE 1815-2012 clause 7": "status.AUTHENTICATION_FAILED",
    "IEEE 1815-2012 clause 8": "message.several-frames",
    "IEEE 1815-2012 clause 4.2.2.4": "message.several-fragments",
    "IEEE 1815-2012 clause 9":
      "link.RESET_LINK_STATES link.TEST_LINK_STATES link.CONFIRMED_USER_DATA link.REQUEST_LINK_STATUS link.ACK "
      + "link.LINK_STATUS link.NOT_SUPPORTED session.broadcast",
    "IEEE 1815-2012 clause 4.1":
      "session.repeated session.unanswered session.several-stations session.crossing session.unsolicited-retry",
  ])

  private static let functions = [
    "CONFIRM", "READ", "WRITE", "SELECT", "OPERATE", "DIRECT_OPERATE", "DIRECT_OPERATE_NR", "IMMED_FREEZE",
    "IMMED_FREEZE_NR", "FREEZE_CLEAR", "FREEZE_CLEAR_NR", "FREEZE_AT_TIME", "FREEZE_AT_TIME_NR", "COLD_RESTART",
    "WARM_RESTART", "INITIALIZE_DATA", "INITIALIZE_APPL", "START_APPL", "STOP_APPL", "SAVE_CONFIG",
    "ENABLE_UNSOLICITED", "DISABLE_UNSOLICITED", "ASSIGN_CLASS", "DELAY_MEASURE", "RECORD_CURRENT_TIME",
    "OPEN_FILE", "CLOSE_FILE", "DELETE_FILE", "GET_FILE_INFO", "AUTHENTICATE_FILE", "ABORT_FILE",
    "ACTIVATE_CONFIG", "AUTHENTICATE_REQ", "AUTHENTICATE_REQ_NR",
  ]
  /// A device never answers these.
  private static let silent: Set<UInt8> = [0, 6, 8, 10, 12, 33]
  /// Bit 0 is the lowest one of the first byte, and bit 8 that of the second.
  private static let indications = [
    "BROADCAST", "CLASS_1_EVENTS", "CLASS_2_EVENTS", "CLASS_3_EVENTS", "NEED_TIME", "LOCAL_CONTROL",
    "DEVICE_TROUBLE", "DEVICE_RESTART", "NO_FUNC_CODE_SUPPORT", "OBJECT_UNKNOWN", "PARAMETER_ERROR",
    "EVENT_BUFFER_OVERFLOW", "ALREADY_EXECUTING", "CONFIG_CORRUPT",
  ]
  /// The indications with which a device says that it did not do something.
  private static let refusals: Set<String> = [
    "NO_FUNC_CODE_SUPPORT", "OBJECT_UNKNOWN", "PARAMETER_ERROR", "ALREADY_EXECUTING",
  ]
  private static let commandStatus = [
    "", "TIMEOUT", "NO_SELECT", "FORMAT_ERROR", "NOT_SUPPORTED", "ALREADY_ACTIVE", "HARDWARE_ERROR", "LOCAL",
    "TOO_MANY_OBJS", "NOT_AUTHORIZED", "AUTOMATION_INHIBIT", "PROCESSING_LIMITED", "OUT_OF_RANGE",
  ]
  private static let fileStatus = ["", "PERMISSION_DENIED", "INVALID_MODE", "FILE_NOT_FOUND", "FILE_LOCKED"]

  // MARK: Objects

  /// An object header and the data behind it (clause 4.2.2.7).
  private struct Object {
    let group, variation, qualifier: UInt8
    /// The range and the data.
    let rest: [UInt8]
    /// Of relays.
    var commands: [String] = []
    /// What the device could not do.
    var problem = ""

    var bytes: [UInt8] { [group, variation, qualifier] + rest }

    private init(_ group: UInt8, _ variation: UInt8, _ qualifier: UInt8, _ rest: [UInt8]) {
      (self.group, self.variation, self.qualifier, self.rest) = (group, variation, qualifier, rest)
    }
    /// All points, whose number nobody says.
    static func all(_ group: UInt8, _ variation: UInt8) -> Self { Self(group, variation, 6, []) }
    /// Points that follow each other.
    static func range(_ group: UInt8, _ variation: UInt8, _ first: Int, _ count: Int, _ data: [UInt8] = []) -> Self {
      let last = first + count - 1
      return last < 256
        ? Self(group, variation, 0, [UInt8(first), UInt8(last)] + data)
        : Self(group, variation, 1, le(UInt16(first)) + le(UInt16(last)) + data)
    }
    /// So many things without an index.
    static func count(_ group: UInt8, _ variation: UInt8, _ data: [UInt8], _ count: Int = 1) -> Self {
      count < 256
        ? Self(group, variation, 7, [UInt8(count)] + data) : Self(group, variation, 8, le(UInt16(count)) + data)
    }
    /// Points with an index before each.
    static func indexed(_ group: UInt8, _ variation: UInt8, _ items: [(index: Int, data: [UInt8])]) -> Self {
      items.allSatisfy { $0.index < 256 }
        ? Self(group, variation, 0x17, [UInt8(items.count)] + items.flatMap { [UInt8($0.index)] + $0.data })
        : Self(group, variation, 0x28, le(UInt16(items.count)) + items.flatMap { le(UInt16($0.index)) + $0.data })
    }
    /// One object with its size before it.
    static func sized(_ group: UInt8, _ variation: UInt8, _ data: [UInt8]) -> Self {
      Self(group, variation, 0x5b, [1] + le(UInt16(data.count)) + data)
    }
  }

  /// The parts of each variation from 1 on: `B` flags with a state, `D` flags with a state of two bits, `F` other
  /// flags, `C` a status, `2` and `4` whole numbers of so many bytes, `S` and `L` a short and a long float, `T` a
  /// time and `t` the part of a time. Variations of another kind are empty.
  private static let formats: [UInt8: [String]] = [
    1: ["", "B"], 2: ["B", "BT", "Bt"], 3: ["", "D"], 4: ["D", "DT", "Dt"], 10: ["", "B"], 11: ["B", "BT"],
    13: ["C", "CT"], 20: ["F4", "F2", "", "", "4", "2"],
    21: ["F4", "F2", "", "", "F4T", "F2T", "", "", "4", "2"], 22: ["F4", "F2", "", "", "F4T", "F2T"],
    23: ["F4", "F2", "", "", "F4T", "F2T"], 30: ["F4", "F2", "4", "2", "FS", "FL"],
    31: ["F4", "F2", "F4T", "F2T", "4", "2", "FS", "FL"], 32: analogEvents, 33: analogEvents, 34: ["2", "4", "S"],
    40: ["F4", "F2", "FS", "FL"], 42: analogEvents, 43: analogEvents.map { "C" + $0.dropFirst() },
    101: ["2", "4", "44"], 121: ["F24"], 122: ["F24", "F24T"],
  ]
  private static let analogEvents = ["F4", "F2", "F4T", "F2T", "FS", "FL", "FST", "FLT"]
  /// Variations that pack so many bits of each point.
  private static func packed(_ group: UInt8, _ variation: UInt8) -> Int? {
    variation != 1 ? nil : group == 1 || group == 10 ? 1 : group == 3 ? 2 : nil
  }

  private static func time(_ out: inout ConversationBuilder) -> [UInt8] {
    Array(le(1_700_000_000_000 + UInt64(out.turn) * 1000 + out.number(0..<1000)).prefix(6))
  }

  /// A random value in the format of a variation.
  private static func value(_ group: UInt8, _ variation: UInt8, _ out: inout ConversationBuilder) -> [UInt8] {
    var bytes = [UInt8]()
    for part in formats[group]![Int(variation) - 1] {
      switch part {
      case "B": bytes.append(out.pick([0x01, 0x81]))
      case "D": bytes.append(out.pick([0x41, 0x81]))
      case "F": bytes.append(1)
      case "C": bytes.append(0)
      case "2": bytes += out.rng.bytes(2)
      case "4": bytes += out.rng.bytes(4)
      case "S": bytes += le((Float(out.number(0..<100_000)) / 100).bitPattern)
      case "L": bytes += le((Double(out.number(0..<100_000)) / 100).bitPattern)
      case "T": bytes += time(&out)
      default: bytes += le(UInt16(out.number(0..<60_000)))
      }
    }
    return bytes
  }

  /// Points that follow each other, as in the answer with all values.
  private static func points(
    _ group: UInt8, _ variation: UInt8, from first: Int = 0, _ count: Int, _ out: inout ConversationBuilder
  ) -> Object {
    guard let bits = packed(group, variation) else {
      return .range(group, variation, first, count, (0..<count).flatMap { _ in value(group, variation, &out) })
    }
    var data = out.rng.bytes((count * bits + 7) / 8)
    // Unused bits at the end are zero.
    if count * bits % 8 > 0 { data[data.count - 1] &= 1 << UInt8(count * bits % 8) - 1 }
    return .range(group, variation, first, count, data)
  }

  /// Events of single points.
  private static func events(_ group: UInt8, _ variation: UInt8, _ out: inout ConversationBuilder) -> Object {
    let limit: UInt64 = out.number(0..<4) == 0 ? 2000 : 100
    return .indexed(
      group, variation,
      (0..<out.number(1..<8)).map { _ in (Int(out.number(0..<limit)), value(group, variation, &out)) })
  }

  /// A command to a relay. The code can select one of the two relays of a breaker.
  private static func relay(_ index: Int, _ code: UInt8, status: UInt8 = 0) -> Object {
    let operation = ["NUL", "PULSE_ON", "PULSE_OFF", "LATCH_ON", "LATCH_OFF"][Int(code & 15)]
    var object = Object.indexed(
      12, 1, [(index, [code, 1] + le(UInt32(code & 15 == 1 ? 250 : 0)) + le(UInt32(0)) + [status])])
    object.commands = [["", "CLOSE_", "TRIP_"][Int(code >> 6)] + operation]
    object.problem = commandStatus[Int(status)]
    return object
  }

  // MARK: Messages

  private struct Message {
    var function: UInt8
    var sequence: UInt8
    var objects: [Object] = []
    /// Only in what a device sends.
    var indications: [String]?
    var isFirst = true
    var isLast = true
    var wantsConfirmation = false
    var isUnsolicited = false

    var bytes: [UInt8] {
      let marks: [(Bool, UInt8)] = [
        (isFirst, 0x80), (isLast, 0x40), (wantsConfirmation, 0x20), (isUnsolicited, 0x10),
      ]
      var bytes = [marks.reduce(sequence) { $1.0 ? $0 | $1.1 : $0 }, function]
      if let indications {
        let bits = indications.reduce(UInt16(0)) { $0 | 1 << UInt16(DNP3Model.indications.firstIndex(of: $1)!) }
        bytes += le(bits)
      }
      return bytes + objects.flatMap(\.bytes)
    }
  }

  /// The checksum of a block (clause 9.2.5), with its low byte first.
  private static func sealed(_ block: [UInt8]) -> [UInt8] {
    var sum: UInt16 = 0
    for byte in block {
      sum ^= UInt16(byte)
      for _ in 0..<8 { sum = sum & 1 == 1 ? sum >> 1 ^ 0xa6bc : sum >> 1 }
    }
    return block + le(~sum)
  }

  /// A frame of the link layer. `control` lacks the bit that tells the direction.
  private static func frame(
    _ control: UInt8, _ data: [UInt8] = [], station: UInt16, fromStation: Bool
  ) -> [UInt8] {
    let (source, destination) = fromStation ? (station, master) : (master, station)
    let header = [5, 0x64, UInt8(data.count + 5), control | (fromStation ? 0 : 0x80)] + le(destination) + le(source)
    return sealed(header)
      + stride(from: 0, to: data.count, by: 16).flatMap { sealed(Array(data[$0..<min($0 + 16, data.count)])) }
  }

  private static let master: UInt16 = 1
  /// The address of the device at the server of this connection.
  private static func station(_ out: ConversationBuilder) -> UInt16 {
    out.server.utf8.reduce(0) { ($0 * 31 + UInt16($1)) % 1000 } + 10
  }

  private static func send(
    _ bytes: [UInt8], fromStation: Bool, pause: UInt64 = 0, _ out: inout ConversationBuilder
  ) {
    if fromStation { out.server(Content(bytes), pause: pause) } else { out.client(Content(bytes), pause: pause) }
  }

  /// The frames of a message. Each holds a byte of the transport layer and up to 249 bytes of the message.
  private static func frames(
    _ message: Message, station: UInt16, fromStation: Bool, control: UInt8 = 0x44, _ out: inout ConversationBuilder
  ) -> [[UInt8]] {
    let known = Int(message.function) < functions.count ? functions[Int(message.function)] : nil
    switch message.function {
    case 129: break
    case 130: out.cover("function.UNSOLICITED_RESPONSE")
    case 131: out.cover("function.AUTHENTICATE_RESP")
    default: out.cover("function.\(known ?? "unknown")")
    }
    out.cover((message.indications ?? []).map { "indication.\($0)" })
    for object in message.objects {
      out.cover("object.\(object.group):\(object.variation)")
      out.cover("qualifier." + (object.qualifier < 16 ? "0" : "") + String(object.qualifier, radix: 16, uppercase: true))
      out.cover(object.commands.map { "command.\($0)" })
    }
    let bytes = message.bytes
    let starts = Array(stride(from: 0, to: bytes.count, by: 249))
    if starts.count > 1 { out.cover("message.several-frames") }
    let number = UInt8(out.number(0..<64))
    return starts.enumerated().map { index, start in
      let marks: UInt8 = (index == 0 ? 0x40 : 0) | (index == starts.count - 1 ? 0x80 : 0)
      let part = [marks | (number &+ UInt8(index)) & 63] + bytes[start..<min(start + 249, bytes.count)]
      return frame(control, part, station: station, fromStation: fromStation)
    }
  }

  private static func send(
    _ message: Message, station: UInt16, fromStation: Bool, pause: UInt64 = 0, _ out: inout ConversationBuilder
  ) {
    let frames = frames(message, station: station, fromStation: fromStation, &out)
    if out.conversation.transport == .tcp {
      send(frames.flatMap { $0 }, fromStation: fromStation, pause: pause, &out)
    } else {
      for (index, frame) in frames.enumerated() {
        send(frame, fromStation: fromStation, pause: index == 0 ? pause : 20, &out)
      }
    }
  }

  /// The number for the next request. Those that devices send by themselves have their own.
  private static func next(_ out: ConversationBuilder, unsolicited: Bool = false) -> UInt8 {
    let reports = out.conversation.transactions.filter { $0.request?.hasPrefix("UNSOLICITED") == true }.count
    return UInt8((unsolicited ? reports : out.conversation.transactions.count - reports) & 15)
  }

  private static func note(
    _ function: String, station: UInt16, problems: [String]?, answers: Bool = true, _ out: inout ConversationBuilder
  ) {
    let text = "\(function) outstation \(station)"
    let fields = ["function": function, "master": String(master), "outstation": String(station)]
    guard let problems else {
      return out.expect(ExpectedTransaction("dnp3", request: text, answers ? .unanswered : .ok, fields: fields))
    }
    out.cover(problems.filter { !refusals.contains($0) }.map { "status.\($0)" })
    out.expect(
      ExpectedTransaction(
        "dnp3", request: text, response: problems.isEmpty ? "OK" : problems.joined(separator: ", "),
        problems.isEmpty ? .ok : .error, fields: fields))
  }

  private static func name(_ function: UInt8) -> String {
    Int(function) < functions.count ? functions[Int(function)] : "FUNCTION_\(function)"
  }

  /// A request and its answer, which has several fragments if `answers` does.
  private static func run(
    _ function: UInt8, _ objects: [Object] = [], answers: [[Object]], indications: [String] = [],
    confirm: Bool = false, station: UInt16? = nil, pause: UInt64 = 0, _ out: inout ConversationBuilder
  ) {
    let station = station ?? Self.station(out)
    let sequence = next(out)
    let request = Message(function: function, sequence: sequence, objects: objects)
    send(request, station: station, fromStation: false, pause: pause, &out)
    for (index, objects) in answers.enumerated() {
      let message = Message(
        function: 129, sequence: (sequence + UInt8(index)) & 15, objects: objects, indications: indications,
        isFirst: index == 0, isLast: index == answers.count - 1, wantsConfirmation: confirm)
      send(message, station: station, fromStation: true, pause: out.number(500..<40_000), &out)
      if confirm { send(Message(function: 0, sequence: message.sequence), station: station, fromStation: false, &out) }
    }
    if answers.count > 1 { out.cover("message.several-fragments") }
    let problems = indications.filter(refusals.contains) + answers.joined().map(\.problem).filter { $0 != "" }
    note(name(function), station: station, problems: answers.isEmpty ? nil : problems, answers: !silent.contains(function), &out)
  }
  private static func run(
    _ function: UInt8, _ objects: [Object] = [], answer: [Object] = [], indications: [String] = [],
    confirm: Bool = false, station: UInt16? = nil, pause: UInt64 = 0, _ out: inout ConversationBuilder
  ) {
    run(
      function, objects, answers: [answer], indications: indications, confirm: confirm, station: station, pause: pause,
      &out)
  }
  /// A request that no device answers.
  private static func tell(
    _ function: UInt8, _ objects: [Object], station: UInt16? = nil, _ out: inout ConversationBuilder
  ) { run(function, objects, answers: [], station: station, &out) }

  /// A report that nobody asked for.
  private static func report(
    _ objects: [Object], indications: [String] = [], sequence: UInt8? = nil, pause: UInt64 = 0, confirmed: Bool = true,
    _ out: inout ConversationBuilder
  ) {
    // Over UDP, the one who sends first would count as the client.
    if out.conversation.messages.isEmpty, out.conversation.transport == .udp { linkStatus(&out) }
    let number = sequence ?? next(out, unsolicited: true)
    let station = station(out)
    let message = Message(
      function: 130, sequence: number, objects: objects, indications: indications, wantsConfirmation: true,
      isUnsolicited: true)
    send(message, station: station, fromStation: true, pause: pause, &out)
    note("UNSOLICITED_RESPONSE", station: station, problems: nil, answers: false, &out)
    guard confirmed else { return }
    send(Message(function: 0, sequence: number, isUnsolicited: true), station: station, fromStation: false, &out)
  }

  /// A frame without a message, and the answer of the other link layer.
  private static func link(
    _ request: (UInt8, String), _ answer: (UInt8, String), _ out: inout ConversationBuilder
  ) {
    let station = station(out)
    send(frame(request.0, station: station, fromStation: false), fromStation: false, &out)
    send(frame(answer.0, station: station, fromStation: true), fromStation: true, pause: 300, &out)
    out.cover("link.\(request.1)", "link.\(answer.1)")
  }
  private static func linkStatus(_ out: inout ConversationBuilder) {
    link((0x49, "REQUEST_LINK_STATUS"), (0x0b, "LINK_STATUS"), &out)
  }

  // MARK: Cases

  private static let classes = [Object.all(60, 2), .all(60, 3), .all(60, 4)]

  /// A poll for all values, which most other cases end with.
  private static func poll(saying indications: [String] = [], station: UInt16? = nil, _ out: inout ConversationBuilder) {
    let answer = [
      points(1, 2, Int(out.number(4..<40)), &out), points(20, 1, Int(out.number(1..<8)), &out),
      points(30, 2, Int(out.number(4..<60)), &out),
    ]
    run(1, [.all(60, 1)], answer: answer, indications: indications, station: station, &out)
  }

  /// A request for each variation of a kind of point.
  private static func read(_ name: String, _ weight: UInt64, _ group: UInt8, _ variations: [UInt8]) -> Recipe {
    Recipe("read.\(name)", weight, ends: false) { out in
      for variation in variations {
        let first = Int(out.number(0..<300))
        let count = Int(out.number(1..<30))
        run(1, [.range(group, variation, first, count)], answer: [points(group, variation, from: first, count, &out)], &out)
      }
    }
  }
  private static func readEvents(_ name: String, _ weight: UInt64, _ group: UInt8, _ variations: [UInt8]) -> Recipe {
    Recipe("events.\(name)", weight, ends: false) { out in
      for variation in variations {
        var answer = [events(group, variation, &out)]
        // A time of two bytes counts from the time in front.
        if group < 5, variation == 3 {
          // The devices with double-bit points have not got the time of the master yet.
          answer.insert(.count(51, group == 2 ? 1 : 2, time(&out)), at: 0)
        }
        run(1, [.all(group, variation)], answer: answer, confirm: true, &out)
      }
    }
  }

  /// A command whose status says why the device did nothing.
  private static func refusal(_ status: UInt8, _ function: UInt8 = 5) -> Recipe {
    Recipe("command.refused-\(commandStatus[Int(status)])", 3, ends: false) { out in
      let index = Int(out.number(0..<16))
      run(function, [relay(index, 0x41)], answer: [relay(index, 0x41, status: status)], &out)
    }
  }
  private static func setPoint(_ variation: UInt8, _ index: Int, _ value: Int, status: UInt8 = 0) -> Object {
    let bytes = [le(Int32(value)), le(Int16(value)), le(Float(value).bitPattern), le(Double(value).bitPattern)]
    var object = Object.indexed(41, variation, [(index, bytes[Int(variation) - 1] + [status])])
    object.problem = commandStatus[Int(status)]
    return object
  }

  /// A request with an answer that only has indications.
  private static func simple(
    _ name: String, _ weight: UInt64, _ function: UInt8, _ objects: [Object] = [], answer: [Object] = [],
    indications: [String] = []
  ) -> Recipe {
    Recipe(name, weight, ends: false) {
      run(function, objects, answer: answer, indications: indications, &$0)
    }
  }
  private static func state(_ indication: String, _ weight: UInt64 = 3) -> Recipe {
    Recipe("state.\(indication)", weight, ends: false) { poll(saying: [indication], &$0) }
  }

  // MARK: Files

  private static let fileNames = ["/logs/events.csv", "/config/relay-7.xml", "/records/fault-0192.dat"]

  /// A command about a file (group 70, variation 3).
  private static func fileCommand(_ name: String, mode: UInt16, size: Int, key: UInt32 = 0, _ request: UInt16) -> Object {
    let text = Array(name.utf8)
    return .sized(
      70, 3,
      le(UInt16(26)) + le(UInt16(text.count)) + [UInt8](repeating: 0, count: 6) + le(UInt16(0o644)) + le(key)
        + le(UInt32(size)) + le(mode) + le(UInt16(1024)) + le(request) + text)
  }
  private static func fileStatus(_ handle: UInt32, size: Int = 0, _ request: UInt16, status: UInt8 = 0) -> Object {
    var object = Object.sized(
      70, 4, le(handle) + le(UInt32(size)) + le(UInt16(1024)) + le(request) + [status])
    object.problem = fileStatus[Int(status)]
    return object
  }
  /// A whole file, in blocks that the master reads or writes.
  private static func transfer(writes: Bool, _ out: inout ConversationBuilder) {
    let name = out.pick(fileNames)
    let size = Int(out.number(300..<3000))
    let handle = UInt32(out.number(1..<1000))
    let request = UInt16(out.number(1..<1000))
    run(
      25, [fileCommand(name, mode: writes ? 2 : 1, size: writes ? size : 0, request)],
      answer: [fileStatus(handle, size: size, request)], &out)
    let blocks = (size + 1023) / 1024
    for block in 0..<blocks {
      let data = Array("\(name) \(block);".utf8) + out.rng.bytes(min(1024, size - block * 1024))
      let head = le(handle) + le(UInt32(block) | (block == blocks - 1 ? 1 << 31 : 0))
      if writes {
        run(2, [.sized(70, 5, head + data)], answer: [.sized(70, 6, head + [0])], &out)
      } else {
        run(1, [.sized(70, 5, le(handle) + le(UInt32(block)))], answer: [.sized(70, 5, head + data)], confirm: true, &out)
      }
    }
    run(26, [fileStatus(handle, request)], answer: [fileStatus(handle, request)], &out)
  }
  private static func missing(_ name: String, _ function: UInt8, mode: UInt16, _ status: UInt8) -> Recipe {
    Recipe("file.\(name)", 2, ends: false) { out in
      run(
        function, [fileCommand("/config/old.xml", mode: mode, size: 0, 7)], answer: [fileStatus(0, 7, status: status)],
        &out)
    }
  }

  // MARK: Security

  /// A device asks the master for a proof before it does something critical.
  private static func challenge(accepts: Bool, _ out: inout ConversationBuilder) {
    let (station, sequence) = (station(out), next(out))
    let count = le(UInt32(out.number(1..<100_000)))
    let user = le(UInt16(1))
    func ask(_ function: UInt8, _ objects: [Object], _ out: inout ConversationBuilder) {
      send(Message(function: function, sequence: sequence, objects: objects), station: station, fromStation: false, &out)
    }
    func answer(_ function: UInt8, _ objects: [Object], _ out: inout ConversationBuilder) {
      let message = Message(function: function, sequence: sequence, objects: objects, indications: [])
      send(message, station: station, fromStation: true, pause: 2000, &out)
    }
    ask(5, [relay(3, 3)], &out)
    answer(131, [.sized(120, 1, count + user + [4, 1] + out.rng.bytes(4))], &out)
    ask(32, [.sized(120, 2, count + user + out.rng.bytes(16))], &out)
    if accepts {
      answer(129, [relay(3, 3)], &out)
    } else {
      answer(131, [.sized(120, 7, count + user + le(UInt16(0)) + [1] + time(&out))], &out)
    }
    note("DIRECT_OPERATE", station: station, problems: accepts ? [] : ["AUTHENTICATION_FAILED"], &out)
  }

  private static func keyStatus(_ isValid: Bool, _ number: UInt32, _ out: inout ConversationBuilder) -> Object {
    .sized(
      120, 5,
      le(number) + le(UInt16(1)) + [2, isValid ? 1 : 2, isValid ? 4 : 0] + le(UInt16(8)) + out.rng.bytes(8)
        + (isValid ? out.rng.bytes(16) : []))
  }

  private static let attributes: [(UInt8, String)] = [
    (242, "4.2.1"), (243, "B"), (246, "RTU-7"), (247, "Pump station north"), (248, "A1-20931"), (250, "RTU-7000"),
    (252, "Example Controls"),
  ]

  private static let recipes: [Recipe] = [
    Recipe("poll.integrity", 200, ends: false) { out in
      let answer = [
        points(1, 2, Int(out.number(8..<40)), &out), points(10, 2, Int(out.number(2..<12)), &out),
        points(20, 1, Int(out.number(1..<8)), &out), points(30, 1, Int(out.number(4..<30)), &out),
        points(40, 2, Int(out.number(1..<8)), &out),
      ]
      run(1, classes + [.all(60, 1)], answer: answer, &out)
    },
    Recipe("poll.events", 400, ends: false) { out in
      // Most of the time nothing has changed.
      guard out.number(0..<3) == 0 else { return run(1, classes, &out) }
      let more = out.pick([[], ["CLASS_1_EVENTS"], ["CLASS_2_EVENTS"], ["CLASS_3_EVENTS"]])
      run(1, classes, answer: [events(2, 2, &out), events(32, 3, &out)], indications: more, confirm: true, &out)
    },
    Recipe("poll.limited", 10, ends: false) { out in
      // No more events than the master has room for.
      run(
        1, [.count(60, 2, [], Int(out.number(256..<1000)))], answer: [events(2, 1, &out)], indications: ["CLASS_1_EVENTS"],
        confirm: true, &out)
    },
    Recipe("poll.long", 15, ends: false) { out in
      // 2048 bytes are the usual limit of a fragment.
      let parts = (0..<Int(out.number(2..<5))).map { [points(30, 1, from: $0 * 400, 400, &out)] }
      run(1, [.all(30, 1)], answers: parts, confirm: true, &out)
    },
    read("binary", 30, 1, [1, 2]), read("double-bit", 10, 3, [1, 2]), read("binary-output", 15, 10, [1, 2]),
    read("counter", 20, 20, [1, 2, 5, 6]), read("frozen-counter", 10, 21, [1, 2, 5, 6, 9, 10]),
    read("analog", 40, 30, [1, 2, 3, 4, 5, 6]), read("frozen-analog", 5, 31, [1, 2, 3, 4, 5, 6, 7, 8]),
    read("deadband", 3, 34, [1, 2, 3]), read("analog-output", 10, 40, [1, 2, 3, 4]), read("bcd", 2, 101, [1, 2, 3]),
    read("security-statistics", 2, 121, [1]),
    readEvents("binary", 30, 2, [1, 2, 3]), readEvents("double-bit", 10, 4, [1, 2, 3]),
    readEvents("binary-output", 8, 11, [1, 2]), readEvents("binary-command", 4, 13, [1, 2]),
    readEvents("counter", 10, 22, [1, 2, 5, 6]), readEvents("frozen-counter", 5, 23, [1, 2, 5, 6]),
    readEvents("analog", 30, 32, [1, 2, 3, 4, 5, 6, 7, 8]), readEvents("frozen-analog", 3, 33, [1, 2, 3, 4, 5, 6, 7, 8]),
    readEvents("analog-output", 5, 42, [1, 2, 3, 4, 5, 6, 7, 8]),
    readEvents("analog-command", 3, 43, [1, 2, 3, 4, 5, 6, 7, 8]), readEvents("security-statistics", 2, 122, [1, 2]),
    Recipe("read.default", 20, ends: false) { out in
      // The device chooses the variation.
      for group: UInt8 in [1, 3, 10, 20, 21, 30, 31, 34, 40] {
        run(1, [.all(group, 0)], answer: [points(group, group == 34 ? 1 : 2, Int(out.number(1..<9)), &out)], &out)
      }
      for group: UInt8 in [2, 4, 11, 22, 23, 32, 33, 42] {
        run(1, [.all(group, 0)], answer: [events(group, 1, &out)], confirm: true, &out)
      }
    },
    Recipe("read.text", 4, ends: false) { out in
      let text = Array("VALVE 3 OPEN".utf8)
      run(1, [.range(110, 12, 0, 2)], answer: [.range(110, 12, 0, 2, text + text)], &out)
      run(1, [.all(111, 12)], answer: [.indexed(111, 12, [(4, text)])], confirm: true, &out)
    },
    Recipe("read.octets", 2, ends: false) { out in
      let count = Int(out.number(1..<20))
      run(1, [.range(102, 1, 0, count)], answer: [.range(102, 1, 0, count, out.rng.bytes(count))], &out)
    },
    Recipe("read.attributes", 5, ends: false) { out in
      // Each is a text with its type and its length in front.
      let answer = attributes.map { Object.range(0, $0.0, 0, 1, [1] + vector8(Array($0.1.utf8))) }
      run(1, [.range(0, 254, 0, 1)], answer: answer, &out)
    },
    Recipe("read.time", 4, ends: false) { out in
      run(1, [.count(50, 1, [])], answer: [.count(50, 1, time(&out))], &out)
      // The next time of something that happens every 15 minutes.
      run(1, [.range(50, 4, 0, 1)], answer: [.range(50, 4, 0, 1, time(&out) + le(UInt32(15)) + [3])], &out)
    },
    Recipe("terminal", 2, ends: false) { out in
      run(2, [.indexed(112, 6, [(1, Array("status".utf8))])], &out)
      run(1, [.all(113, 0)], answer: [.indexed(113, 8, [(1, Array("RUNNING\n".utf8))])], confirm: true, &out)
    },

    Recipe("time.serial", 15, ends: false) { out in
      run(23, answer: [.count(52, 2, le(UInt16(out.number(1..<50))))], indications: ["NEED_TIME"], &out)
      run(2, [.count(50, 1, time(&out))], &out)
    },
    Recipe("time.network", 15, ends: false) { out in
      run(24, indications: ["NEED_TIME"], &out)
      run(2, [.count(50, 3, time(&out))], &out)
    },
    Recipe("restart.cleared", 12, ends: false) { out in
      poll(saying: ["DEVICE_RESTART"], &out)
      // Bit 7 of the indications.
      run(2, [.range(80, 1, 7, 1, [0])], &out)
    },
    simple("restart.cold", 3, 13, answer: [.count(52, 1, le(UInt16(30)))]),
    simple("restart.warm", 3, 14, answer: [.count(52, 2, le(UInt16(2500)))]),
    simple("restart.unsupported", 2, 14, indications: ["NO_FUNC_CODE_SUPPORT"]),
    simple("restart.busy", 2, 13, indications: ["ALREADY_EXECUTING"]),

    Recipe("command.select", 30, ends: false) { out in
      let index = Int(out.number(0..<400))
      let object = relay(index, out.pick([0x41, 0x81]))
      run(3, [object], answer: [object], &out)
      run(4, [object], answer: [object], &out)
    },
    Recipe("command.direct", 30, ends: false) { out in
      let index = Int(out.number(0..<32))
      for code: UInt8 in [3, 4, 1, 2, 0x41, 0x81] { run(5, [relay(index, code)], answer: [relay(index, code)], &out) }
    },
    Recipe("command.cancel", 2, ends: false) { out in run(5, [relay(4, 0)], answer: [relay(4, 0)], &out) },
    Recipe("command.silent", 6, ends: false) { out in
      tell(6, [relay(Int(out.number(0..<32)), 3)], &out)
      run(1, [.range(10, 2, 0, 8)], answer: [points(10, 2, 8, &out)], &out)
    },
    Recipe("command.pattern", 2, ends: false) { out in
      // Two objects together: what to do, and with which relays.
      let objects = [
        Object.count(12, 2, [1, 1] + le(UInt32(250)) + le(UInt32(0)) + [0]), .range(12, 3, 0, 12, [0x25, 0x08]),
      ]
      for function: UInt8 in [3, 4] { run(function, objects, answer: objects, &out) }
    },
    Recipe("command.analog", 25, ends: false) { out in
      for variation: UInt8 in 1...4 {
        let object = setPoint(variation, Int(out.number(0..<300)), Int(out.number(0..<30_000)))
        run(variation % 2 == 0 ? 5 : 3, [object], answer: [object], &out)
        if variation % 2 == 1 { run(4, [object], answer: [object], &out) }
      }
    },
    Recipe("command.analog-refused", 3, ends: false) { out in
      run(5, [setPoint(2, 1, 32_000)], answer: [setPoint(2, 1, 32_000, status: 12)], &out)
    },
    Recipe("command.partly", 3, ends: false) { out in
      // The device does the first, but not the second.
      run(5, [relay(1, 3), relay(99, 3)], answer: [relay(1, 3), relay(99, 3, status: 4)], &out)
    },
    Recipe("command.refused-TIMEOUT", 3, ends: false) { out in
      // The device forgets what it selected after some seconds.
      run(3, [relay(5, 0x41)], answer: [relay(5, 0x41)], &out)
      run(4, [relay(5, 0x41)], answer: [relay(5, 0x41, status: 1)], pause: 12_000_000, &out)
    },
    refusal(2, 4), refusal(3), refusal(4, 3), refusal(5), refusal(6), refusal(7), refusal(8, 3),
    refusal(9), refusal(10), refusal(11), refusal(12),

    Recipe("freeze", 8, ends: false) { out in
      run(7, [.all(20, 0)], &out)
      run(1, [.all(21, 0)], answer: [points(21, 1, 4, &out)], &out)
    },
    simple("freeze.clear", 5, 9, [.all(20, 0)]),
    Recipe("freeze.time", 3, ends: false) { out in
      // Every hour from some time on.
      let plan = Object.count(50, 2, time(&out) + le(UInt32(3_600_000)))
      run(11, [plan, .all(20, 0)], &out)
      tell(12, [plan, .all(30, 0)], &out)
    },
    Recipe("freeze.silent", 3, ends: false) { out in
      tell(8, [.all(20, 0)], &out)
      tell(10, [.range(20, 0, 0, 4)], &out)
      run(1, [.all(21, 0)], answer: [points(21, 2, 4, &out)], &out)
    },

    simple("unsolicited.enable", 10, 20, classes), simple("unsolicited.disable", 8, 21, classes),
    simple("unsolicited.unsupported", 2, 20, classes, indications: ["NO_FUNC_CODE_SUPPORT"]),
    Recipe("unsolicited.start", 8, ends: false) { out in
      // A device that has started reports that first, without values.
      report([], indications: ["DEVICE_RESTART", "NEED_TIME"], &out)
      run(20, classes, indications: ["DEVICE_RESTART"], &out)
    },
    Recipe("unsolicited.events", 60, ends: false) { out in
      for _ in 0..<out.number(1..<4) { report([events(2, 2, &out)], pause: out.number(1000..<900_000), &out) }
    },
    Recipe("unsolicited.retry", 5, ends: false) { out in
      let (objects, number) = ([events(32, 1, &out)], next(out, unsolicited: true))
      report(objects, sequence: number, confirmed: false, &out)
      report(objects, sequence: number, pause: 5_000_000, &out)
      out.cover("session.unsolicited-retry")
    },
    Recipe("unsolicited.crossing", 5, ends: false) { out in
      let (station, sequence) = (station(out), next(out))
      send(Message(function: 1, sequence: sequence, objects: classes), station: station, fromStation: false, &out)
      report([events(2, 1, &out)], pause: 100, &out)
      let answer = Message(function: 129, sequence: sequence, indications: [])
      send(answer, station: station, fromStation: true, pause: 3000, &out)
      note("READ", station: station, problems: [], &out)
      out.cover("session.crossing")
    },
    simple("classes.assign", 5, 22, [.all(60, 2), .all(1, 0), .all(60, 3), .range(30, 0, 0, 8), .all(60, 1), .all(20, 0)]),
    Recipe("deadband.write", 3, ends: false) { out in
      run(2, [.indexed(34, 1, [(2, le(UInt16(out.number(1..<500))))])], &out)
    },

    simple("config.data", 2, 15, indications: ["NO_FUNC_CODE_SUPPORT"]),
    Recipe("config.application", 2, ends: false) { out in
      let application = [Object.sized(90, 1, Array("pumps".utf8))]
      for function: UInt8 in [18, 16, 17] { run(function, application, &out) }
    },
    simple("config.save", 2, 19, answer: [.count(52, 1, le(UInt16(5)))]),
    simple(
      "config.activate", 2, 31, [.sized(70, 8, Array("/config/relay-7.xml".utf8))],
      answer: [.sized(91, 1, le(UInt32(4000)) + [0])]),

    Recipe("file.read", 8, ends: false) { transfer(writes: false, &$0) },
    Recipe("file.write", 5, ends: false) { transfer(writes: true, &$0) },
    Recipe("file.login", 3, ends: false) { out in
      // The user and the password in clear text, for a key that the next request has to show.
      let (user, password) = (Array("operator".utf8), Array("bench-password".utf8))
      let login = [12, user.count, 12 + user.count, password.count].flatMap { le(UInt16($0)) }
      let key = UInt32(out.number(1..<1 << 30))
      run(
        29, [.sized(70, 2, login + le(UInt32(0)) + user + password)],
        answer: [.sized(70, 2, [12, 0, 12, 0].flatMap { le(UInt16($0)) } + le(key))], &out)
      run(
        27, [fileCommand("/logs/old.csv", mode: 0, size: 0, key: key, 9)], answer: [fileStatus(0, 9)], &out)
    },
    Recipe("file.info", 3, ends: false) { out in
      let name = out.pick(fileNames)
      let text = Array(name.utf8)
      let size = UInt32(out.number(100..<90_000))
      let answer = le(UInt16(20)) + le(UInt16(text.count)) + le(UInt16(1)) + le(size) + time(&out)
      run(
        28, [fileCommand(name, mode: 0, size: 0, 11)],
        answer: [.sized(70, 7, answer + le(UInt16(0o644)) + le(UInt16(11)) + text)], &out)
    },
    Recipe("file.abort", 2, ends: false) { out in
      run(25, [fileCommand(fileNames[0], mode: 1, size: 0, 5)], answer: [fileStatus(77, size: 9000, 5)], &out)
      run(30, [fileStatus(77, 5)], answer: [fileStatus(77, 5)], &out)
    },
    missing("missing", 25, mode: 1, 3), missing("locked", 25, mode: 2, 4), missing("denied", 27, mode: 0, 1),

    Recipe("security.challenge", 6, ends: false) { challenge(accepts: true, &$0) },
    Recipe("security.failed", 3, ends: false) { challenge(accepts: false, &$0) },
    Recipe("security.aggressive", 3, ends: false) { out in
      // The proof comes with the request, which saves a round trip.
      let head = Object.count(120, 3, le(UInt32(out.number(1..<100_000))) + le(UInt16(1)))
      run(
        5, [head, relay(6, 4), .sized(120, 9, out.rng.bytes(16))], answer: [relay(6, 4)], &out)
    },
    Recipe("security.keys", 3, ends: false) { out in
      let number = UInt32(out.number(1..<1000))
      for (request, isValid) in [
        (Object.count(120, 4, le(UInt16(1))), false),
        (.sized(120, 6, le(number) + le(UInt16(1)) + out.rng.bytes(48)), true),
      ] {
        let (station, sequence) = (station(out), next(out))
        send(Message(function: 32, sequence: sequence, objects: [request]), station: station, fromStation: false, &out)
        let status = keyStatus(isValid, number, &out)
        let answer = Message(function: 131, sequence: sequence, objects: [status], indications: [])
        send(answer, station: station, fromStation: true, pause: 3000, &out)
        note("AUTHENTICATE_REQ", station: station, problems: [], &out)
      }
    },
    Recipe("security.error", 2, ends: false) { out in
      let head = le(UInt32(out.number(1..<1000))) + le(UInt16(1)) + le(UInt16(0)) + [5]
      tell(33, [.sized(120, 7, head + time(&out))], &out)
      poll(&out)
    },

    Recipe("refused.function", 3, ends: false) { run(70, indications: ["NO_FUNC_CODE_SUPPORT"], &$0) },
    simple("refused.object", 5, 1, [.all(87, 0)], indications: ["OBJECT_UNKNOWN"]),
    simple("refused.range", 5, 1, [.range(30, 1, 5000, 9)], indications: ["PARAMETER_ERROR"]),
    state("LOCAL_CONTROL"), state("DEVICE_TROUBLE"), state("EVENT_BUFFER_OVERFLOW"), state("CONFIG_CORRUPT", 1),
    state("CLASS_1_EVENTS"), state("CLASS_2_EVENTS"), state("CLASS_3_EVENTS"),

    Recipe("link.reset", 4, ends: false) { out in
      link((0x40, "RESET_LINK_STATES"), (0, "ACK"), &out)
      link((0x72, "TEST_LINK_STATES"), (0, "ACK"), &out)
      poll(&out)
    },
    Recipe("link.status", 20, ends: false) { out in
      linkStatus(&out)
      poll(&out)
    },
    Recipe("link.unsupported", 2, ends: false) { out in
      link((0x52, "TEST_LINK_STATES"), (0x0f, "NOT_SUPPORTED"), &out)
      poll(&out)
    },
    Recipe("link.confirmed", 4, ends: false) { out in
      // The link layer confirms the frame of the request, as on serial lines.
      link((0x40, "RESET_LINK_STATES"), (0, "ACK"), &out)
      let (station, sequence) = (station(out), next(out))
      let request = Message(function: 1, sequence: sequence, objects: [.all(1, 0)])
      for frame in frames(request, station: station, fromStation: false, control: 0x73, &out) {
        send(frame, fromStation: false, &out)
        send(Self.frame(0, station: station, fromStation: true), fromStation: true, pause: 200, &out)
      }
      let answer = Message(function: 129, sequence: sequence, objects: [points(1, 1, 30, &out)], indications: [])
      send(answer, station: station, fromStation: true, pause: 2000, &out)
      note("READ", station: station, problems: [], &out)
      out.cover("link.CONFIRMED_USER_DATA")
    },
    Recipe("broadcast", 4, ends: false) { out in
      // No device answers a request to all. Each tells later that it came.
      tell(8, [.all(20, 0)], station: out.pick([0xfffd, 0xfffe, 0xffff]), &out)
      poll(saying: ["BROADCAST"], &out)
      out.cover("session.broadcast")
    },
    Recipe("stations", 12, ends: false) { out in
      // The server is a gateway to several devices, each with its own pace.
      let (first, sequence) = (station(out), next(out))
      let stations = (1..<UInt16(out.number(3..<6))).map { first + $0 }
      for station in stations {
        send(
          Message(function: 1, sequence: sequence, objects: classes), station: station, fromStation: false, pause: 50,
          &out)
      }
      for station in stations.reversed() {
        let answer = Message(function: 129, sequence: sequence, objects: [points(1, 2, 8, &out)], indications: [])
        send(answer, station: station, fromStation: true, pause: out.number(500..<9000), &out)
      }
      for station in stations { note("READ", station: station, problems: [], &out) }
      out.cover("session.several-stations")
    },
    Recipe("repeated", 5, ends: false) { out in
      let (station, sequence) = (station(out), next(out))
      let request = Message(function: 1, sequence: sequence, objects: classes)
      send(request, station: station, fromStation: false, &out)
      send(request, station: station, fromStation: false, pause: 5_000_000, &out)
      let answer = Message(function: 129, sequence: sequence, indications: [])
      send(answer, station: station, fromStation: true, pause: 2000, &out)
      note("READ", station: station, problems: [], &out)
      out.cover("session.repeated")
    },
    Recipe("unanswered", 5, ends: false) { out in
      let station = station(out)
      send(Message(function: 1, sequence: next(out), objects: classes), station: station, fromStation: false, &out)
      note("READ", station: station, problems: nil, &out)
      out.cover("session.unanswered")
    },
  ]

  private static let streamRecipes: [Recipe] = [
    Recipe("split", 5, ends: false) { out in
      // A serial server sends what it has, without regard to frames.
      let (station, sequence) = (station(out), next(out))
      send(Message(function: 1, sequence: sequence, objects: [.all(60, 1)]), station: station, fromStation: false, &out)
      let answer = Message(
        function: 129, sequence: sequence, objects: [points(30, 1, 120, &out)], indications: [])
      let bytes = frames(answer, station: station, fromStation: true, &out).flatMap { $0 }
      let place = Int(out.number(1..<280))
      send(Array(bytes[..<place]), fromStation: true, pause: 2000, &out)
      send(Array(bytes[place...]), fromStation: true, pause: 9000, &out)
      note("READ", station: station, problems: [], &out)
      out.cover("message.split")
    },
  ]
}
