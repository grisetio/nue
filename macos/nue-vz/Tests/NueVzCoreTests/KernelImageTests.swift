import Foundation
import XCTest

@testable import NueVzCore

final class KernelImageTests: XCTestCase {
  private func verify(_ image: [UInt8], size: Int? = nil) throws {
    try KernelImage.verify(header: image, size: size ?? image.count)
  }

  func testFourKiBLittleEndianImageIsAccepted() throws {
    try verify(KernelFixture.image(flags: 0b0010))
    try verify(KernelFixture.image(flags: 0b1010))
    try verify(KernelFixture.image(size: KernelImage.headerBytes))
    try verify(KernelFixture.image(), size: KernelImage.maximumBytes)
  }

  func testOtherPageSizesAreRejected() {
    for (flags, name): (UInt64, String) in [
      (0b000, "unspecified"), (0b100, "16 KiB"), (0b110, "64 KiB"),
    ] {
      assertFailure(containing: "kernel page size is \(name)") {
        try verify(KernelFixture.image(flags: flags))
      }
    }
  }

  func testBigEndianImageIsRejected() {
    assertFailure(containing: "big-endian") { try verify(KernelFixture.image(flags: 0b011)) }
  }

  func testZbootImageIsRejectedByName() {
    var image = KernelFixture.image()
    image.replaceSubrange(0x04..<0x08, with: Array("zimg".utf8))
    assertFailure(containing: "EFI zboot") { try verify(image) }
  }

  func testMissingMagicIsRejected() {
    assertFailure(containing: "no ARMd magic") {
      try verify([UInt8](repeating: 0, count: 4096))
    }
  }

  func testSizeLimitsAreEnforced() {
    assertFailure(containing: "shorter than the 64-byte") {
      try verify(Array(KernelFixture.image().prefix(63)))
    }
    assertFailure(containing: "larger than") {
      try verify(KernelFixture.image(), size: KernelImage.maximumBytes + 1)
    }
  }

  func testFilesAreVerified() throws {
    let workspace = try Workspace()
    try workspace.write("Image", KernelFixture.image())
    try KernelImage.verify(path: try workspace.absolute("Image"))
    try workspace.write("short", Array(KernelFixture.image().prefix(10)))
    assertFailure(containing: "kernel is 10 bytes") {
      try KernelImage.verify(path: try workspace.absolute("short"))
    }
  }
}
