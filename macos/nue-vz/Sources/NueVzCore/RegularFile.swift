import Foundation

final class OwnedDescriptor: Sendable {
  let raw: Int32

  init(_ raw: Int32) {
    self.raw = raw
  }

  deinit {
    close(raw)
  }
}

final class RegularFile {
  let size: Int
  private let descriptor: OwnedDescriptor
  private let label: String

  init(path: String, label: String) throws {
    let raw = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
    if raw < 0 {
      throw Failure.posix("cannot open \(label) \(path)")
    }
    descriptor = OwnedDescriptor(raw)
    var info = stat()
    if fstat(raw, &info) != 0 {
      throw Failure.posix("cannot inspect \(label) \(path)")
    }
    try require(info.st_mode & S_IFMT == S_IFREG, "\(label) \(path) must be a regular file")
    try require(info.st_size > 0, "\(label) \(path) is empty")
    size = Int(info.st_size)
    self.label = "\(label) \(path)"
  }

  func read(offset: Int, count: Int) throws -> [UInt8] {
    var bytes = [UInt8](repeating: 0, count: count)
    var filled = 0
    while filled < count {
      let received = bytes.withUnsafeMutableBytes { buffer in
        pread(descriptor.raw, buffer.baseAddress! + filled, count - filled, off_t(offset + filled))
      }
      if received < 0 && errno == EINTR {
        continue
      }
      if received < 0 {
        throw Failure.posix("cannot read \(label)")
      }
      try require(received > 0, "\(label) shrank while it was being read")
      filled += received
    }
    return bytes
  }

  func readAll(limit: Int) throws -> Data {
    try require(size <= limit, "\(label) is larger than \(limit) bytes")
    return Data(try read(offset: 0, count: size))
  }
}
