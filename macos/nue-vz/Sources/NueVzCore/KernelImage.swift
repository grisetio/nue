import Foundation

public enum KernelImage {
  public static let headerBytes = 64
  public static let maximumBytes = 512 * 1024 * 1024

  private static let zbootMagicOffset = 0x04
  private static let zbootMagic = Array("zimg".utf8)
  private static let flagsOffset = 0x18
  private static let flagsBytes = 8
  private static let magicOffset = 0x38
  private static let magic = Array("ARMd".utf8)
  private static let bigEndianFlag: UInt64 = 1
  private static let pageSizeShift: UInt64 = 1
  private static let pageSizeMask: UInt64 = 3

  private enum PageSize: UInt64 {
    case unspecified = 0
    case fourKiB = 1
    case sixteenKiB = 2
    case sixtyFourKiB = 3

    var name: String {
      switch self {
      case .unspecified: "unspecified"
      case .fourKiB: "4 KiB"
      case .sixteenKiB: "16 KiB"
      case .sixtyFourKiB: "64 KiB"
      }
    }
  }

  public static func verify(path: AbsolutePath) throws {
    let file = try RegularFile(path: path.value, label: "kernel")
    try verify(
      header: try file.read(offset: 0, count: min(file.size, headerBytes)),
      size: file.size
    )
  }

  static func verify(header: [UInt8], size: Int) throws {
    try require(
      size >= headerBytes && header.count >= headerBytes,
      "kernel is \(size) bytes, shorter than the \(headerBytes)-byte ARM64 Image header"
    )
    try require(size <= maximumBytes, "kernel is larger than \(maximumBytes) bytes")
    try require(
      !header.dropFirst(zbootMagicOffset).starts(with: zbootMagic),
      "kernel is a compressed EFI zboot image; unwrap it to a raw ARM64 Image first"
    )
    try require(
      header.dropFirst(magicOffset).starts(with: magic),
      "kernel has no ARMd magic at offset 0x38; a raw ARM64 Image is required"
    )
    let flags = header[flagsOffset..<flagsOffset + flagsBytes].reversed().reduce(UInt64(0)) {
      $0 << 8 | UInt64($1)
    }
    try require(flags & bigEndianFlag == 0, "kernel is big-endian; little-endian is required")
    let pageSize = PageSize(rawValue: (flags >> pageSizeShift) & pageSizeMask)
    try require(
      pageSize == .fourKiB,
      "kernel page size is \(pageSize?.name ?? "unknown"); an explicit 4 KiB page size is required"
    )
  }
}
