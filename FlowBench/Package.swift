// swift-tools-version: 6.0
import PackageDescription

let package = Package(
  name: "FlowBench", platforms: [.macOS(.v13)],
  products: [
    .executable(name: "flow-replay", targets: ["FlowReplay"]),
    .executable(name: "flow-check", targets: ["FlowCheck"]),
  ],
  dependencies: [
    .package(name: "SwiftPacketBench", path: ".."),
    .package(path: "../../SwiftFlow"),
    .package(path: "../../SwiftPacket"),
    .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0"),
  ],
  targets: [
    .executableTarget(
      name: "FlowReplay",
      dependencies: [
        .product(name: "SwiftFlowCore", package: "SwiftFlow"),
        .product(name: "SwiftPacketCore", package: "SwiftPacket"),
        .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
      ]),
    .executableTarget(
      name: "FlowCheck",
      dependencies: [
        .product(name: "FlowCraft", package: "SwiftPacketBench"),
        .product(name: "SwiftFlowCore", package: "SwiftFlow"),
        .product(name: "SwiftPacketCapture", package: "SwiftPacket"),
        .product(name: "SwiftPacketCore", package: "SwiftPacket"),
      ]),
  ])
