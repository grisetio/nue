// swift-tools-version: 5.10
import PackageDescription

let package = Package(
  name: "nue-vz",
  platforms: [.macOS("15.0")],
  products: [
    .executable(name: "nue-vz", targets: ["nue-vz"])
  ],
  targets: [
    .target(name: "NueVzCore"),
    .executableTarget(name: "nue-vz", dependencies: ["NueVzCore"]),
    .testTarget(name: "NueVzCoreTests", dependencies: ["NueVzCore"]),
  ]
)
