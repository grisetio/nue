import Foundation
import XCTest

@testable import NueVzCore

final class LaunchConfigTests: XCTestCase {
  func testLinuxConfigIsParsed() throws {
    let config = try ConfigFixture.parse(ConfigFixture.linux())
    XCTAssertEqual(config.guest.kind, .linux)
    XCTAssertEqual(config.vcpus, 4)
    XCTAssertEqual(config.memoryMiB, 8192)
    XCTAssertEqual(config.memoryBytes, 8_589_934_592)
    XCTAssertEqual(config.disk.value, "/vm/vm.raw")
    XCTAssertFalse(config.diskReadOnly)
    XCTAssertTrue(config.vsockEnabled)
    XCTAssertEqual(config.network, .nat(try MACAddress("52:54:00:12:34:56")))
    XCTAssertEqual(
      config.guest,
      .linux(
        LinuxGuest(
          kernel: try AbsolutePath("/vm/Image", field: "kernel"),
          initrd: try AbsolutePath("/vm/initrd.img", field: "initrd"),
          commandLine: "console=hvc0 root=LABEL=nue-root rw")))
  }

  func testMacConfigIsParsed() throws {
    let config = try ConfigFixture.parse(ConfigFixture.macos())
    XCTAssertEqual(
      config.guest,
      .macos(
        MacGuest(
          hardwareModel: try AbsolutePath("/vm/hardware-model.bin", field: "model"),
          machineIdentifier: try AbsolutePath("/vm/machine-id.bin", field: "identifier"),
          auxiliaryStorage: try AbsolutePath("/vm/aux-storage.img", field: "storage"))))
  }

  func testOptionalFieldsMayBeNullOrAbsent() throws {
    let document = ConfigFixture.linux()
      .setting("macos", to: NSNull())
      .setting("linux.initrd_path", to: NSNull())
      .setting("network.mac_address", to: nil)
      .setting("network.socket_path", to: NSNull())
    let config = try ConfigFixture.parse(document)
    XCTAssertEqual(config.network, .nat(nil))
  }

  func testInvalidFieldsAreRejected() {
    let cases: [(String, Any?, String)] = [
      ("schema_version", 2, "unsupported schema_version 2"),
      ("schema_version", nil, "missing required field 'schema_version'"),
      ("guest_kind", "bsd", "field 'guest_kind' is invalid"),
      ("vcpus", 0, "vcpus must be at least 1"),
      ("vcpus", "4", "field 'vcpus' must be of type Int"),
      ("memory_mib", 511, "memory_mib must be at least 512"),
      ("memory_mib", Int.max, "memory_mib is too large"),
      ("disk_path", "vm.raw", "disk_path must be an absolute path"),
      ("disk_path", "/vm/../vm.raw", "disk_path must be normalized"),
      ("disk_path", "/vm//vm.raw", "disk_path must be normalized"),
      ("disk_path", "/vm/..", "disk_path must be normalized"),
      ("disk_path", "/vm/../\u{301}vm.raw", "disk_path must be normalized"),
      ("disk_path", "/vm/a\u{0}b", "disk_path must not contain NUL or newline"),
      ("disk_path", "/vm/a\nb", "disk_path must not contain NUL or newline"),
      ("disk_path", "/vm/a\r\nb", "disk_path must not contain NUL or newline"),
      ("disk_readonly", true, "unknown field 'disk_readonly'"),
      ("serial_log_path", "/vm/vm.raw", "disk_path and serial_log_path must be different"),
      ("linux", nil, "guest_kind 'linux' requires a linux section"),
      ("linux.kernel", "/vm/Image", "unknown field 'linux.kernel'"),
      ("linux.kernel_path", nil, "missing required field 'linux.kernel_path'"),
      ("linux.initrd_path", "/vm/Image", "linux.kernel_path and linux.initrd_path must be"),
      ("linux.cmdline", "a\nb", "linux.cmdline must be one line"),
      ("linux.cmdline", String(repeating: "a", count: 2048), "linux.cmdline must be one line"),
      ("macos", ConfigFixture.macos()["macos"], "must not have a macos section"),
      ("network.mode", "bridged", "field 'network.mode' is invalid"),
      ("network.socket_path", "/vm/net.sock", "network.socket_path requires network.mode"),
      ("network.mac_address", "52-54-00-12-34-56", "must have the form xx:xx:xx:xx:xx:xx"),
      ("network.mac_address", "52:54:00:12:34", "must have the form xx:xx:xx:xx:xx:xx"),
      ("network.mac_address", "52:54:00:12:34:5g", "must have the form xx:xx:xx:xx:xx:xx"),
      ("network.mac_address", "52:54:00:12:34:+5", "must have the form xx:xx:xx:xx:xx:xx"),
      ("network.mac_address", "53:54:00:12:34:56", "must be a unicast address"),
      ("network.mac_address", "00:00:00:00:00:00", "must be a unicast address"),
    ]
    for (field, value, message) in cases {
      assertFailure(containing: message) {
        try ConfigFixture.parse(ConfigFixture.linux().setting(field, to: value))
      }
    }
  }

  func testInvalidMacFieldsAreRejected() {
    let cases: [(String, Any?, String)] = [
      ("macos", nil, "guest_kind 'macos' requires a macos section"),
      ("linux", ConfigFixture.linux()["linux"], "must not have a linux section"),
      ("macos.on_demand", false, "macos.on_demand must be true"),
      ("macos.on_demand", nil, "missing required field 'macos.on_demand'"),
      ("macos.hardware_model_path", "model.bin", "must be an absolute path"),
      (
        "macos.machine_identifier_path", "/vm/hardware-model.bin",
        "macos.hardware_model_path and macos.machine_identifier_path must be different"
      ),
      (
        "macos.auxiliary_storage_path", "/vm/machine-id.bin",
        "macos.machine_identifier_path and macos.auxiliary_storage_path must be different"
      ),
      (
        "macos.auxiliary_storage_path", "/vm/vm.raw",
        "disk_path and macos.auxiliary_storage_path must be different"
      ),
    ]
    for (field, value, message) in cases {
      assertFailure(containing: message) {
        try ConfigFixture.parse(ConfigFixture.macos().setting(field, to: value))
      }
    }
  }

  func testNetworkModes() throws {
    func network(_ section: [String: Any]) throws -> Network {
      try ConfigFixture.parse(ConfigFixture.linux().setting("network", to: section)).network
    }
    XCTAssertEqual(try network(["mode": "none"]), Network.none)
    XCTAssertEqual(try network(["mode": "vz-nat"]), .nat(nil))
    XCTAssertEqual(
      try network(["mode": "vz-file-handle", "socket_path": "/vm/net.sock"]),
      .fileHandle(socket: try AbsolutePath("/vm/net.sock", field: "socket"), nil))
    XCTAssertEqual(
      try network(["mode": "vz-nat", "mac_address": "52:54:00:AB:CD:EF"]),
      .nat(try MACAddress("52:54:00:ab:cd:ef")))
    assertFailure(containing: "requires network.socket_path") {
      try network(["mode": "vz-file-handle"])
    }
    assertFailure(containing: "network.socket_path must be an absolute path") {
      try network(["mode": "vz-file-handle", "socket_path": "net.sock"])
    }
    assertFailure(containing: "network.socket_path requires network.mode") {
      try network(["mode": "none", "socket_path": "/vm/net.sock"])
    }
    assertFailure(containing: "is longer than") {
      try network([
        "mode": "vz-file-handle", "socket_path": "/" + String(repeating: "a", count: 200),
      ])
    }
  }

  func testMalformedJSONIsRejected() {
    assertFailure(containing: "malformed JSON") { try LaunchConfig(json: Data("{".utf8)) }
  }

  func testLoadChecksEveryFile() throws {
    let workspace = try Workspace()
    func load(_ document: [String: Any]) throws -> LaunchConfig {
      try JSONSerialization.data(withJSONObject: document)
        .write(to: URL(fileURLWithPath: workspace.path("launch.json")))
      return try LaunchConfig.load(path: workspace.path("launch.json"))
    }
    let linux = ConfigFixture.linux(root: workspace.root)
    let macos = ConfigFixture.macos(root: workspace.root)

    assertFailure(containing: "cannot open disk") { try load(linux) }
    try workspace.write("vm.raw", [UInt8](repeating: 0, count: 4096))
    assertFailure(containing: "cannot open kernel") { try load(linux) }
    try workspace.write("Image", KernelFixture.image(flags: 0b100))
    assertFailure(containing: "kernel page size is 16 KiB") { try load(linux) }
    try workspace.write("Image", KernelFixture.image())
    assertFailure(containing: "cannot open initrd") { try load(linux) }
    try workspace.write("initrd.img", [1])
    XCTAssertEqual(try load(linux).guest.kind, .linux)

    assertFailure(containing: "cannot open hardware model") { try load(macos) }
    try workspace.write("hardware-model.bin", [1])
    assertFailure(containing: "cannot open machine identifier") { try load(macos) }
    try workspace.write("machine-id.bin", [1])
    assertFailure(containing: "cannot open auxiliary storage") { try load(macos) }
    try workspace.write("aux-storage.img", [])
    assertFailure(containing: "is empty") { try load(macos) }
    try workspace.write("aux-storage.img", [1])
    XCTAssertEqual(try load(macos).guest.kind, .macos)
  }
}
