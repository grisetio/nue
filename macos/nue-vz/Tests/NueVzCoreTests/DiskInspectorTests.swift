import Foundation
import XCTest

@testable import NueVzCore

final class DiskInspectorTests: XCTestCase {
  private func disk(head: [UInt8] = [], tail: [UInt8] = [], size: Int = 8192) -> [UInt8] {
    var bytes = [UInt8](repeating: 0, count: size)
    bytes.replaceSubrange(0..<head.count, with: head)
    let trailer = size - DiskInspector.sampleBytes
    if trailer >= 0 {
      bytes.replaceSubrange(trailer..<trailer + tail.count, with: tail)
    }
    return bytes
  }

  func testSparseRawDiskIsAccepted() throws {
    let workspace = try Workspace()
    let path = try workspace.write("vm.raw", [])
    XCTAssertEqual(truncate(path, 1 << 34), 0)
    try DiskInspector.verify(path: try workspace.absolute("vm.raw"))
  }

  func testDiskSmallerThanOneSampleIsAccepted() throws {
    let workspace = try Workspace()
    try workspace.write("vm.raw", [1])
    try DiskInspector.verify(path: try workspace.absolute("vm.raw"))
  }

  func testForbiddenExtensionsAreRejected() throws {
    let workspace = try Workspace()
    for name in ["qcow2", "qcow", "vmdk", "vhdx", "vhd", "vdi", "qed", "asif", "dmg", "ASIF"] {
      try workspace.write("vm.\(name)", disk())
      assertFailure(containing: "forbidden extension '.\(name.lowercased())'") {
        try DiskInspector.verify(path: try workspace.absolute("vm.\(name)"))
      }
    }
  }

  func testContainerSignaturesAreRejected() throws {
    let vdiPreamble = Array("<<< Sun VirtualBox Disk Image >>>\n".utf8)
    let vdiSignature = [UInt8](repeating: 0, count: 0x40) + [0x7f, 0x10, 0xda, 0xbe]
    let cases: [(String, [UInt8])] = [
      ("QCOW2", disk(head: Array("QFI".utf8) + [0xfb, 0, 0, 0, 3])),
      ("QED", disk(head: Array("QED\0".utf8))),
      ("VMDK", disk(head: Array("KDMV".utf8))),
      ("VMDK", disk(head: Array("COWD".utf8))),
      ("VMDK", disk(head: Array("# Disk DescriptorFile\nversion=1\n".utf8))),
      ("VHDX", disk(head: Array("vhdxfile".utf8))),
      ("VDI", disk(head: vdiPreamble)),
      ("VDI", disk(head: vdiSignature)),
      ("VHD", disk(head: Array("conectix".utf8))),
      ("VHD", disk(tail: Array("conectix".utf8))),
      ("ASIF", disk(head: Array("shdw".utf8))),
      ("DMG", disk(tail: Array("koly".utf8))),
      ("QCOW2", Array("QFI".utf8) + [0xfb]),
    ]
    let workspace = try Workspace()
    for (format, bytes) in cases {
      try workspace.write("vm.raw", bytes)
      assertFailure(containing: "is a \(format) image") {
        try DiskInspector.verify(path: try workspace.absolute("vm.raw"))
      }
    }
  }

  func testLinkedContainerIsRejected() throws {
    let workspace = try Workspace()
    let target = try workspace.write("vm.asif", disk(head: Array("shdw".utf8)))
    XCTAssertEqual(symlink(target, workspace.path("vm.raw")), 0)
    assertFailure(containing: "is a ASIF image") {
      try DiskInspector.verify(path: try workspace.absolute("vm.raw"))
    }
  }

  func testNonRegularAndEmptyFilesAreRejected() throws {
    let workspace = try Workspace()
    XCTAssertEqual(mkfifo(workspace.path("fifo"), 0o600), 0)
    XCTAssertEqual(mkdir(workspace.path("directory"), 0o700), 0)
    try workspace.write("empty", [])
    for (name, message) in [
      ("fifo", "must be a regular file"),
      ("directory", "must be a regular file"),
      ("empty", "is empty"),
      ("absent", "cannot open disk"),
    ] {
      assertFailure(containing: message) {
        try DiskInspector.verify(path: try workspace.absolute(name))
      }
    }
  }
}
