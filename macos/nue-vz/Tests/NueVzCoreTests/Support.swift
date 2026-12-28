import Foundation
import XCTest

@testable import NueVzCore

func assertFailure<Value>(
  containing expected: String,
  file: StaticString = #filePath,
  line: UInt = #line,
  _ body: () throws -> Value
) {
  XCTAssertThrowsError(try body(), file: file, line: line) { error in
    let message = String(describing: error)
    XCTAssertTrue(
      message.contains(expected), "'\(message)' does not contain '\(expected)'",
      file: file, line: line)
  }
}

final class Workspace {
  let root: String

  init() throws {
    var template = Array("/tmp/nue-vz.XXXXXX".utf8CString)
    root = String(cString: try XCTUnwrap(mkdtemp(&template)))
  }

  deinit {
    try? FileManager.default.removeItem(atPath: root)
  }

  func path(_ name: String) -> String {
    "\(root)/\(name)"
  }

  func absolute(_ name: String) throws -> AbsolutePath {
    try AbsolutePath(path(name), field: name)
  }

  @discardableResult
  func write(_ name: String, _ bytes: [UInt8]) throws -> String {
    try Data(bytes).write(to: URL(fileURLWithPath: path(name)))
    return path(name)
  }

  func mode(_ name: String) throws -> Int {
    let attributes = try FileManager.default.attributesOfItem(atPath: path(name))
    return try XCTUnwrap(attributes[.posixPermissions] as? NSNumber).intValue
  }

  func exists(_ name: String) -> Bool {
    var info = stat()
    return lstat(path(name), &info) == 0
  }
}

enum KernelFixture {
  static let fourKiBFlags: UInt64 = 0b010

  static func image(flags: UInt64 = fourKiBFlags, size: Int = 4096) -> [UInt8] {
    var bytes = [UInt8](repeating: 0, count: size)
    bytes.replaceSubrange(0..<2, with: Array("MZ".utf8))
    for index in 0..<8 {
      bytes[0x18 + index] = UInt8(truncatingIfNeeded: flags >> UInt64(8 * index))
    }
    bytes.replaceSubrange(0x38..<0x3c, with: Array("ARMd".utf8))
    return bytes
  }
}

enum ConfigFixture {
  static func linux(root: String = "/vm") -> [String: Any] {
    [
      "schema_version": 1,
      "guest_kind": "linux",
      "vcpus": 4,
      "memory_mib": 8192,
      "disk_path": "\(root)/vm.raw",
      "disk_read_only": false,
      "serial_log_path": "\(root)/serial.log",
      "vsock_enabled": true,
      "network": ["mode": "vz-nat", "mac_address": "52:54:00:12:34:56"],
      "linux": [
        "kernel_path": "\(root)/Image",
        "initrd_path": "\(root)/initrd.img",
        "cmdline": "console=hvc0 root=LABEL=nue-root rw",
      ],
    ]
  }

  static func macos(root: String = "/vm") -> [String: Any] {
    var document = linux(root: root)
    document["guest_kind"] = "macos"
    document["linux"] = nil
    document["macos"] = [
      "hardware_model_path": "\(root)/hardware-model.bin",
      "machine_identifier_path": "\(root)/machine-id.bin",
      "auxiliary_storage_path": "\(root)/aux-storage.img",
      "on_demand": true,
    ]
    return document
  }

  static func parse(_ document: [String: Any]) throws -> LaunchConfig {
    try LaunchConfig(json: try JSONSerialization.data(withJSONObject: document))
  }
}

extension [String: Any] {
  func setting(_ path: String, to value: Any?) -> [String: Any] {
    var copy = self
    let keys = path.split(separator: ".", maxSplits: 1).map(String.init)
    if keys.count == 2 {
      copy[keys[0]] = (copy[keys[0]] as? [String: Any] ?? [:]).setting(keys[1], to: value)
    } else {
      copy[path] = value
    }
    return copy
  }
}

final class FakeController: VirtualMachineController, @unchecked Sendable {
  let lifecycle = MachineLifecycle()
  private let lock = NSLock()
  private var recorded: [String] = []
  private let failure: Failure?
  private let stopGate: DispatchSemaphore?

  init(state: MachineState, failure: Failure? = nil, stopGate: DispatchSemaphore? = nil) {
    self.failure = failure
    self.stopGate = stopGate
    lifecycle.observe(state)
  }

  var calls: [String] {
    lock.withLock { recorded }
  }

  func pause() throws {
    try record("pause")
    lifecycle.observe(.paused)
  }

  func resume() throws {
    try record("resume")
    lifecycle.observe(.running)
  }

  func pressPowerButton() throws {
    try record("power-button")
  }

  func stop() throws {
    lifecycle.observe(.stopping)
    stopGate?.wait()
    try record("stop")
    lifecycle.finish(.stopped)
  }

  private func record(_ name: String) throws {
    lock.withLock { recorded.append(name) }
    if let failure {
      throw failure
    }
  }
}

extension ControlDispatcher {
  static func fixture(_ controller: FakeController) throws -> ControlDispatcher {
    ControlDispatcher(
      controller: controller, config: try ConfigFixture.parse(ConfigFixture.linux()), pid: 12345)
  }

  func send(_ line: String) -> ControlResponse {
    respond(to: Data(line.utf8))
  }

  func send(_ command: ControlCommand, id: UInt64 = 7) -> ControlResponse {
    send(#"{"id": \#(id), "command": "\#(command.rawValue)"}"#)
  }
}
