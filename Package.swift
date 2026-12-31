// swift-tools-version: 6.0
import PackageDescription

let package = Package(
  name: "SwiftPacketBench",
  platforms: [.macOS(.v13)],
  products: [
    .executable(name: "packet-bench", targets: ["PacketMicro"]),
    .executable(name: "stage-bench", targets: ["StageBenchCLI"]),
    .library(name: "PacketCraft", targets: ["PacketCraft"]),
    .library(name: "FlowCraft", targets: ["FlowCraft"]),
    .library(name: "BenchScenarios", targets: ["BenchScenarios"]),
    .executable(name: "swift-packet-bench", targets: ["ReplayCLI"]),
  ],
  dependencies: [
    .package(path: "../SwiftPacket"),
    .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0"),
  ],
  targets: [
    .executableTarget(
      name: "PacketMicro", dependencies: [.product(name: "SwiftPacket", package: "SwiftPacket")]),
    .executableTarget(name: "StageBenchCLI", dependencies: ["StageProfiles"]),
    .target(
      name: "StageProfiles", dependencies: [.product(name: "SwiftPacket", package: "SwiftPacket")]),
    .target(
      name: "PacketCraft",
      dependencies: [
        .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux]))
      ]),
    .target(
      name: "FlowCraft",
      dependencies: [
        "PacketCraft",
        .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
      ]),
    .testTarget(name: "FlowCraftTests", dependencies: ["FlowCraft", "PacketCraft"]),
    .executableTarget(name: "ReplayCLI", dependencies: ["PacketBench"]),
    .target(
      name: "PacketBench",
      dependencies: [
        "BenchScenarios", "FlowCraft", .product(name: "SwiftPacket", package: "SwiftPacket"),
        .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
      ]),
    .testTarget(
      name: "StageProfilesTests",
      dependencies: [
        "StageProfiles", .product(name: "SwiftPacket", package: "SwiftPacket"),
        .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
      ]),
    .testTarget(
      name: "PacketBenchTests",
      dependencies: [
        "PacketBench", "BenchScenarios", "FlowCraft", .product(name: "SwiftPacket", package: "SwiftPacket"),
      ]),
    .target(
      name: "BenchScenarios",
      dependencies: [
        "PacketCraft", .product(name: "SwiftPacket", package: "SwiftPacket"),
      ]),
    .testTarget(
      name: "PacketCraftTests",
      dependencies: [
        "BenchScenarios", "PacketCraft",
        .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
        .product(name: "SwiftPacket", package: "SwiftPacket"),
      ]),
  ]
)
