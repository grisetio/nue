import Foundation

public enum DiskInspector {
  static let sampleBytes = 512
  static let forbiddenExtensions: Set<String> = [
    "qcow2", "qcow", "vmdk", "vhdx", "vhd", "vdi", "qed", "asif", "dmg",
  ]

  private enum Region {
    case head
    case tail
  }

  private struct Signature {
    let format: String
    let region: Region
    let offset: Int
    let bytes: [UInt8]

    init(_ format: String, _ region: Region, at offset: Int = 0, _ bytes: [UInt8]) {
      self.format = format
      self.region = region
      self.offset = offset
      self.bytes = bytes
    }

    func matches(head: [UInt8], tail: [UInt8]) -> Bool {
      let sample = region == .head ? head : tail
      return sample.dropFirst(offset).starts(with: bytes)
    }
  }

  private static let signatures = [
    Signature("QCOW2", .head, Array("QFI".utf8) + [0xfb]),
    Signature("QED", .head, Array("QED\0".utf8)),
    Signature("VMDK", .head, Array("KDMV".utf8)),
    Signature("VMDK", .head, Array("COWD".utf8)),
    Signature("VMDK", .head, Array("# Disk DescriptorFile".utf8)),
    Signature("VHDX", .head, Array("vhdxfile".utf8)),
    Signature("VDI", .head, Array("<<< ".utf8)),
    Signature("VDI", .head, at: 0x40, [0x7f, 0x10, 0xda, 0xbe]),
    Signature("VHD", .head, Array("conectix".utf8)),
    Signature("VHD", .tail, Array("conectix".utf8)),
    Signature("ASIF", .head, Array("shdw".utf8)),
    Signature("DMG", .tail, Array("koly".utf8)),
  ]

  public static func verify(path: AbsolutePath) throws {
    try require(
      !forbiddenExtensions.contains(path.fileExtension),
      "disk \(path) has forbidden extension '.\(path.fileExtension)'; only raw images are supported"
    )
    let file = try RegularFile(path: path.value, label: "disk")
    let count = min(file.size, sampleBytes)
    let head = try file.read(offset: 0, count: count)
    let tail = try file.read(offset: file.size - count, count: count)
    if let match = signatures.first(where: { $0.matches(head: head, tail: tail) }) {
      throw Failure("disk \(path) is a \(match.format) image; only raw images are supported")
    }
  }
}
