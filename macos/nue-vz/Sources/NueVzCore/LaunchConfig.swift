import Foundation

public enum GuestKind: String, Codable, Sendable {
  case linux
  case macos
}

public struct LinuxGuest: Equatable, Sendable {
  static let maximumCommandLineBytes = 2047

  public let kernel: AbsolutePath
  public let initrd: AbsolutePath?
  public let commandLine: String
}

public struct MacGuest: Equatable, Sendable {
  public let hardwareModel: AbsolutePath
  public let machineIdentifier: AbsolutePath
  public let auxiliaryStorage: AbsolutePath
}

public enum Guest: Equatable, Sendable {
  case linux(LinuxGuest)
  case macos(MacGuest)

  public var kind: GuestKind {
    switch self {
    case .linux: .linux
    case .macos: .macos
    }
  }
}

public enum Network: Equatable, Sendable {
  case none
  case nat(MACAddress?)
  case fileHandle(socket: AbsolutePath, MACAddress?)
}

public struct LaunchConfig: Equatable, Sendable {
  public static let schemaVersion = 1
  static let minimumMemoryMiB = 512
  static let maximumDocumentBytes = 1024 * 1024
  static let bytesPerMiB: UInt64 = 1024 * 1024

  public let guest: Guest
  public let vcpus: Int
  public let memoryMiB: Int
  public let memoryBytes: UInt64
  public let disk: AbsolutePath
  public let diskReadOnly: Bool
  public let serialLog: AbsolutePath
  public let vsockEnabled: Bool
  public let network: Network

  public static func load(path: String) throws -> LaunchConfig {
    let file = try RegularFile(path: path, label: "config")
    let config = try LaunchConfig(json: try file.readAll(limit: maximumDocumentBytes))
    try config.verifyFiles()
    return config
  }

  public init(json: Data) throws {
    let version = try StrictJSON.decode(SchemaProbe.self, from: json).schemaVersion
    try require(
      version == Self.schemaVersion,
      "unsupported schema_version \(version); expected \(Self.schemaVersion)"
    )
    try self.init(document: try StrictJSON.decode(Strict<LaunchDocument>.self, from: json).value)
  }

  private init(document: LaunchDocument) throws {
    try require(document.vcpus >= 1, "vcpus must be at least 1")
    try require(
      document.memoryMiB >= Self.minimumMemoryMiB,
      "memory_mib must be at least \(Self.minimumMemoryMiB)"
    )
    let (bytes, overflowed) = UInt64(document.memoryMiB)
      .multipliedReportingOverflow(by: Self.bytesPerMiB)
    try require(!overflowed, "memory_mib is too large")

    vcpus = document.vcpus
    memoryMiB = document.memoryMiB
    memoryBytes = bytes
    disk = try AbsolutePath(document.diskPath, field: "disk_path")
    diskReadOnly = document.diskReadOnly
    serialLog = try AbsolutePath(document.serialLogPath, field: "serial_log_path")
    vsockEnabled = document.vsockEnabled
    network = try Network(section: document.network.value)
    guest = try Guest(document: document)
    try requireDistinctPaths()
  }

  public func verifyFiles() throws {
    try DiskInspector.verify(path: disk)
    switch guest {
    case .linux(let linux):
      try KernelImage.verify(path: linux.kernel)
      if let initrd = linux.initrd {
        _ = try RegularFile(path: initrd.value, label: "initrd")
      }
    case .macos(let mac):
      _ = try RegularFile(path: mac.hardwareModel.value, label: "hardware model")
      _ = try RegularFile(path: mac.machineIdentifier.value, label: "machine identifier")
      _ = try RegularFile(path: mac.auxiliaryStorage.value, label: "auxiliary storage")
    }
  }

  private func requireDistinctPaths() throws {
    var owners: [AbsolutePath: String] = [:]
    for (field, path) in namedPaths {
      if let owner = owners.updateValue(field, forKey: path) {
        throw Failure("\(owner) and \(field) must be different paths")
      }
    }
  }

  private var namedPaths: [(String, AbsolutePath)] {
    var paths = [("disk_path", disk), ("serial_log_path", serialLog)]
    if case .fileHandle(let socket, _) = network {
      paths.append(("network.socket_path", socket))
    }
    switch guest {
    case .linux(let linux):
      paths.append(("linux.kernel_path", linux.kernel))
      if let initrd = linux.initrd {
        paths.append(("linux.initrd_path", initrd))
      }
    case .macos(let mac):
      paths.append(("macos.hardware_model_path", mac.hardwareModel))
      paths.append(("macos.machine_identifier_path", mac.machineIdentifier))
      paths.append(("macos.auxiliary_storage_path", mac.auxiliaryStorage))
    }
    return paths
  }
}

extension Network {
  init(section: NetworkSection) throws {
    let mac = try section.macAddress.map { try MACAddress($0) }
    switch section.mode {
    case .none, .nat:
      try require(
        section.socketPath == nil,
        "network.socket_path requires network.mode '\(NetworkSection.Mode.fileHandle.rawValue)'"
      )
      self = section.mode == .nat ? .nat(mac) : .none
    case .fileHandle:
      let raw = try requireValue(
        section.socketPath,
        "network.mode '\(section.mode.rawValue)' requires network.socket_path"
      )
      let socket = try AbsolutePath(raw, field: "network.socket_path")
      _ = try UnixSocketAddress(path: socket.value)
      self = .fileHandle(socket: socket, mac)
    }
  }
}

extension Guest {
  init(document: LaunchDocument) throws {
    switch document.guestKind {
    case .linux:
      try require(document.macos == nil, "guest_kind 'linux' must not have a macos section")
      let section = try requireValue(
        document.linux, "guest_kind 'linux' requires a linux section"
      ).value
      try require(
        section.cmdline.utf8.count <= LinuxGuest.maximumCommandLineBytes
          && !section.cmdline.unicodeScalars.contains { $0 == "\0" || $0 == "\n" || $0 == "\r" },
        "linux.cmdline must be one line of at most \(LinuxGuest.maximumCommandLineBytes) bytes"
      )
      self = .linux(
        LinuxGuest(
          kernel: try AbsolutePath(section.kernelPath, field: "linux.kernel_path"),
          initrd: try section.initrdPath.map { try AbsolutePath($0, field: "linux.initrd_path") },
          commandLine: section.cmdline
        ))
    case .macos:
      try require(document.linux == nil, "guest_kind 'macos' must not have a linux section")
      let section = try requireValue(
        document.macos, "guest_kind 'macos' requires a macos section"
      ).value
      try require(section.onDemand, "macos.on_demand must be true")
      self = .macos(
        MacGuest(
          hardwareModel: try AbsolutePath(
            section.hardwareModelPath, field: "macos.hardware_model_path"),
          machineIdentifier: try AbsolutePath(
            section.machineIdentifierPath, field: "macos.machine_identifier_path"),
          auxiliaryStorage: try AbsolutePath(
            section.auxiliaryStoragePath, field: "macos.auxiliary_storage_path")
        ))
    }
  }
}
