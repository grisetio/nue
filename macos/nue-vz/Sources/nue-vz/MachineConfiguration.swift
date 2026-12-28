#if os(macOS)
  import Foundation
  import NueVzCore
  import Virtualization

  enum MachineConfiguration {
    static func make(
      _ config: LaunchConfig,
      networkLink: DatagramLink?
    ) throws -> VZVirtualMachineConfiguration {
      let configuration = VZVirtualMachineConfiguration()
      configuration.cpuCount = config.vcpus
      configuration.memorySize = config.memoryBytes
      configuration.storageDevices = [
        VZVirtioBlockDeviceConfiguration(
          attachment: try VZDiskImageStorageDeviceAttachment(
            url: config.disk.url,
            readOnly: config.diskReadOnly,
            cachingMode: .cached,
            synchronizationMode: .full))
      ]
      configuration.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
      configuration.memoryBalloonDevices = [VZVirtioTraditionalMemoryBalloonDeviceConfiguration()]
      configuration.serialPorts = [try serialPort(log: config.serialLog)]
      configuration.networkDevices = try networkDevices(config.network, link: networkLink)
      if config.vsockEnabled {
        configuration.socketDevices = [VZVirtioSocketDeviceConfiguration()]
      }
      switch config.guest {
      case .linux(let guest):
        configure(configuration, linux: guest)
      case .macos(let guest):
        try configure(configuration, macos: guest)
      }
      try configuration.validate()
      return configuration
    }

    private static func configure(
      _ configuration: VZVirtualMachineConfiguration,
      linux guest: LinuxGuest
    ) {
      let bootLoader = VZLinuxBootLoader(kernelURL: guest.kernel.url)
      bootLoader.initialRamdiskURL = guest.initrd?.url
      bootLoader.commandLine = guest.commandLine
      configuration.bootLoader = bootLoader
      configuration.platform = VZGenericPlatformConfiguration()
    }

    private static func configure(
      _ configuration: VZVirtualMachineConfiguration,
      macos guest: MacGuest
    ) throws {
      #if arch(arm64)
        let hardwareModel = try requireValue(
          VZMacHardwareModel(dataRepresentation: try Data(contentsOf: guest.hardwareModel.url)),
          "macos.hardware_model_path does not hold a Mac hardware model")
        try require(
          hardwareModel.isSupported, "this host does not support the configured Mac hardware model")
        let platform = VZMacPlatformConfiguration()
        platform.hardwareModel = hardwareModel
        platform.machineIdentifier = try requireValue(
          VZMacMachineIdentifier(
            dataRepresentation: try Data(contentsOf: guest.machineIdentifier.url)),
          "macos.machine_identifier_path does not hold a Mac machine identifier")
        platform.auxiliaryStorage = VZMacAuxiliaryStorage(url: guest.auxiliaryStorage.url)
        configuration.platform = platform
        configuration.bootLoader = VZMacOSBootLoader()
        configuration.graphicsDevices = [headlessDisplay()]
        configuration.keyboards = [VZUSBKeyboardConfiguration()]
        configuration.pointingDevices = [VZUSBScreenCoordinatePointingDeviceConfiguration()]
      #else
        throw Failure("macOS guests need an Apple silicon host")
      #endif
    }

    #if arch(arm64)
      private static func headlessDisplay() -> VZMacGraphicsDeviceConfiguration {
        let graphics = VZMacGraphicsDeviceConfiguration()
        graphics.displays = [
          VZMacGraphicsDisplayConfiguration(
            widthInPixels: 1920, heightInPixels: 1200, pixelsPerInch: 80)
        ]
        return graphics
      }
    #endif

    private static func serialPort(log: AbsolutePath) throws -> VZSerialPortConfiguration {
      let port = VZVirtioConsoleDeviceSerialPortConfiguration()
      port.attachment = VZFileHandleSerialPortAttachment(
        fileHandleForReading: nil,
        fileHandleForWriting: try SerialLog.open(path: log))
      return port
    }

    private static func networkDevices(
      _ network: Network,
      link: DatagramLink?
    ) throws -> [VZNetworkDeviceConfiguration] {
      let attachment: VZNetworkDeviceAttachment
      let macAddress: MACAddress?
      switch network {
      case .none:
        return []
      case .nat(let mac):
        attachment = VZNATNetworkDeviceAttachment()
        macAddress = mac
      case .fileHandle(let socket, let mac):
        let link = try requireValue(link, "network socket \(socket) is not connected")
        attachment = VZFileHandleNetworkDeviceAttachment(fileHandle: try link.makeFileHandle())
        macAddress = mac
      }
      let device = VZVirtioNetworkDeviceConfiguration()
      device.attachment = attachment
      if let macAddress {
        device.macAddress = try requireValue(
          VZMACAddress(string: macAddress.description),
          "network.mac_address \(macAddress) was rejected by Virtualization.framework")
      }
      return [device]
    }
  }
#endif
