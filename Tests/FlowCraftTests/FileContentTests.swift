import Foundation
import PacketCraft
import Testing

@testable import FlowCraft

@Test func timesOfAnswers() {
  let format = DateFormatter()
  format.locale = Locale(identifier: "en_US_POSIX")
  format.timeZone = TimeZone(secondsFromGMT: 0)
  format.dateFormat = "yyyyMMddHHmmss'Z'"
  // The leap day of 2000, the end of 2023 and of February 2024, and the days around them.
  for seconds in [0, 951_782_399, 951_782_400, 951_868_800, 1_704_067_199, 1_704_067_200, 1_709_164_800, 1_709_251_200, 4_107_542_400] {
    let text = format.string(from: Date(timeIntervalSince1970: TimeInterval(seconds)))
    #expect(OCSP.time(UInt64(seconds)) == [0x18, 15] + Array(text.utf8))
  }
}

@Test func programsHaveTheirSize() throws {
  for isWide in [true, false] {
    var rng = FixtureRandom(seed: 1)
    var program = WindowsProgram()
    (program.isWide, program.tables) = (isWide, [.certificates])
    let bytes = program.content(5000, &rng).bytes
    #expect(bytes.count == 5000)
    // The PE signature, the size of the optional header and its kind.
    #expect(bytes[0xf0..<0xf4] == [0x50, 0x45, 0, 0])
    #expect(bytes[0xf0 + 20] == (isWide ? 240 : 224))
    #expect(bytes[0xf0 + 24..<0xf0 + 26] == [0x0b, isWide ? 2 : 1])
    // The first section follows the headers, and begins at a multiple of 512 bytes.
    #expect(bytes[(0xf0 + 24 + (isWide ? 240 : 224))...].starts(with: ".text".utf8))
    // A program is never smaller than its headers and its first section.
    #expect(program.content(1, &rng).bytes.count == 1536)
  }
  var program = WindowsProgram()
  #expect(program.truth?.hasPrefix("AMD64 1690000000 6.0 WINDOWS_GUI exe,64bit,aslr,dep,seh imports,debug .text,") == true)
  program.damage = .noOptional
  #expect(program.truth == "AMD64 1690000000 - - - - .text,.rdata,.data,.pdata,.rsrc,.reloc")
  program.damage = .far
  #expect(program.truth == nil)
}

@Test func staplesAreAboutTheirCertificate() throws {
  var rng = FixtureRandom(seed: 3)
  let leaf = Certificate(subject: "www.example.test", issuer: "Bench Issuing CA 1").encoded(&rng)
  let (bytes, truth) = Certificate.staple([leaf], issuer: "Bench Issuing CA 1", &rng)
  let words = truth.components(separatedBy: " ")
  #expect(words.count == 13 && words[0] == "stapled" && words[6] == "good")
  // The number and both hashes are in the answer, and the number in the certificate.
  for (word, place) in [(words[5], leaf), (words[3], bytes), (words[4], bytes), (words[5], bytes)] {
    #expect(hex(place).contains(word))
  }
}
