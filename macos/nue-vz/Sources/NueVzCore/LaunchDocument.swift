import Foundation

struct SchemaProbe: Decodable {
  let schemaVersion: Int

  enum CodingKeys: String, CodingKey {
    case schemaVersion = "schema_version"
  }
}

struct LaunchDocument: ClosedSchema {
  let schemaVersion: Int
  let guestKind: GuestKind
  let vcpus: Int
  let memoryMiB: Int
  let diskPath: String
  let diskReadOnly: Bool
  let serialLogPath: String
  let vsockEnabled: Bool
  let network: Strict<NetworkSection>
  let linux: Strict<LinuxSection>?
  let macos: Strict<MacSection>?

  enum CodingKeys: String, CodingKey, CaseIterable {
    case schemaVersion = "schema_version"
    case guestKind = "guest_kind"
    case vcpus
    case memoryMiB = "memory_mib"
    case diskPath = "disk_path"
    case diskReadOnly = "disk_read_only"
    case serialLogPath = "serial_log_path"
    case vsockEnabled = "vsock_enabled"
    case network
    case linux
    case macos
  }
}

struct NetworkSection: ClosedSchema {
  enum Mode: String, Decodable {
    case none
    case nat = "vz-nat"
    case fileHandle = "vz-file-handle"
  }

  let mode: Mode
  let macAddress: String?
  let socketPath: String?

  enum CodingKeys: String, CodingKey, CaseIterable {
    case mode
    case macAddress = "mac_address"
    case socketPath = "socket_path"
  }
}

struct LinuxSection: ClosedSchema {
  let kernelPath: String
  let initrdPath: String?
  let cmdline: String

  enum CodingKeys: String, CodingKey, CaseIterable {
    case kernelPath = "kernel_path"
    case initrdPath = "initrd_path"
    case cmdline
  }
}

struct MacSection: ClosedSchema {
  let hardwareModelPath: String
  let machineIdentifierPath: String
  let auxiliaryStoragePath: String
  let onDemand: Bool

  enum CodingKeys: String, CodingKey, CaseIterable {
    case hardwareModelPath = "hardware_model_path"
    case machineIdentifierPath = "machine_identifier_path"
    case auxiliaryStoragePath = "auxiliary_storage_path"
    case onDemand = "on_demand"
  }
}
