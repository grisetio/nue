import Foundation

struct UnixSocketAddress {
  static let maximumPathBytes = MemoryLayout.size(ofValue: sockaddr_un().sun_path) - 1

  private let storage: sockaddr_un

  init(path: String) throws {
    let bytes = Array(path.utf8)
    try require(!bytes.isEmpty && !bytes.contains(0), "socket path must not be empty or hold NUL")
    try require(
      bytes.count <= Self.maximumPathBytes,
      "socket path \(path) is longer than \(Self.maximumPathBytes) bytes"
    )
    var address = sockaddr_un()
    address.sun_family = sa_family_t(AF_UNIX)
    #if canImport(Darwin)
      address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    #endif
    withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
    storage = address
  }

  func withPointer<Output>(
    _ body: (UnsafePointer<sockaddr>, socklen_t) throws -> Output
  ) rethrows -> Output {
    try withUnsafePointer(to: storage) { pointer in
      try pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        try body($0, socklen_t(MemoryLayout<sockaddr_un>.size))
      }
    }
  }
}

enum UnixSocket {
  enum Kind {
    case stream
    case datagram

    var rawValue: Int32 {
      #if canImport(Darwin)
        self == .stream ? SOCK_STREAM : SOCK_DGRAM
      #else
        Int32(self == .stream ? SOCK_STREAM.rawValue : SOCK_DGRAM.rawValue)
      #endif
    }
  }

  static func open(_ kind: Kind) throws -> OwnedDescriptor {
    let raw = socket(AF_UNIX, kind.rawValue, 0)
    if raw < 0 {
      throw Failure.posix("cannot create a Unix socket")
    }
    let descriptor = OwnedDescriptor(raw)
    if fcntl(raw, F_SETFD, FD_CLOEXEC) != 0 {
      throw Failure.posix("cannot configure a Unix socket")
    }
    return descriptor
  }

  static func bind(_ descriptor: OwnedDescriptor, to path: String) throws {
    let address = try UnixSocketAddress(path: path)
    if address.withPointer({ Foundation.bind(descriptor.raw, $0, $1) }) != 0 {
      throw Failure.posix("cannot bind socket \(path)")
    }
  }

  static func connect(_ descriptor: OwnedDescriptor, to path: String) throws {
    let address = try UnixSocketAddress(path: path)
    if address.withPointer({ Foundation.connect(descriptor.raw, $0, $1) }) != 0 {
      throw Failure.posix("cannot connect to socket \(path)")
    }
  }

  static func setOption(_ descriptor: OwnedDescriptor, _ option: Int32, to value: Int32) throws {
    var value = value
    let size = socklen_t(MemoryLayout<Int32>.size)
    if setsockopt(descriptor.raw, SOL_SOCKET, option, &value, size) != 0 {
      throw Failure.posix("cannot set socket option \(option)")
    }
  }

  static func makeNonBlocking(_ descriptor: OwnedDescriptor) throws {
    let flags = fcntl(descriptor.raw, F_GETFL)
    if flags < 0 || fcntl(descriptor.raw, F_SETFL, flags | O_NONBLOCK) != 0 {
      throw Failure.posix("cannot make a socket non-blocking")
    }
  }
}

struct SocketFile: Equatable, Sendable {
  let path: String
  private let device: UInt64
  private let inode: UInt64

  init?(path: String) throws {
    var info = stat()
    if lstat(path, &info) != 0 {
      if errno == ENOENT {
        return nil
      }
      throw Failure.posix("cannot inspect \(path)")
    }
    try require(info.st_mode & S_IFMT == S_IFSOCK, "\(path) exists and is not a socket")
    self.path = path
    device = UInt64(truncatingIfNeeded: info.st_dev)
    inode = UInt64(info.st_ino)
  }

  func remove() throws {
    if try SocketFile(path: path) == self && unlink(path) != 0 && errno != ENOENT {
      throw Failure.posix("cannot remove socket \(path)")
    }
  }

  func isServed() throws -> Bool {
    let probe = try UnixSocket.open(.stream)
    let address = try UnixSocketAddress(path: path)
    if address.withPointer({ Foundation.connect(probe.raw, $0, $1) }) == 0 {
      return true
    }
    if errno == ECONNREFUSED || errno == ENOENT {
      return false
    }
    throw Failure.posix("cannot tell whether socket \(path) is in use")
  }
}

public final class DatagramLink: Sendable {
  private static let sendBufferBytes: Int32 = 1024 * 1024
  private static let receiveBufferBytes: Int32 = 4 * sendBufferBytes

  private let descriptor: OwnedDescriptor
  private let localSocket: SocketFile

  public init(remotePath: String, localPath: String) throws {
    descriptor = try UnixSocket.open(.datagram)
    try SocketFile(path: localPath)?.remove()
    try UnixSocket.bind(descriptor, to: localPath)
    localSocket = try requireValue(
      try SocketFile(path: localPath), "socket \(localPath) disappeared after it was bound")
    do {
      if chmod(localPath, S_IRUSR | S_IWUSR) != 0 {
        throw Failure.posix("cannot restrict socket \(localPath)")
      }
      try UnixSocket.setOption(descriptor, SO_SNDBUF, to: Self.sendBufferBytes)
      try UnixSocket.setOption(descriptor, SO_RCVBUF, to: Self.receiveBufferBytes)
      try UnixSocket.connect(descriptor, to: remotePath)
    } catch {
      try? localSocket.remove()
      throw error
    }
  }

  public func makeFileHandle() throws -> FileHandle {
    let copy = fcntl(descriptor.raw, F_DUPFD_CLOEXEC, 0)
    if copy < 0 {
      throw Failure.posix("cannot duplicate the network socket")
    }
    return FileHandle(fileDescriptor: copy, closeOnDealloc: true)
  }

  public func close() throws {
    try localSocket.remove()
  }
}
