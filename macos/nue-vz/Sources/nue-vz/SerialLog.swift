#if os(macOS)
  import Foundation
  import NueVzCore

  enum SerialLog {
    static func open(path: AbsolutePath) throws -> FileHandle {
      let descriptor = Darwin.open(
        path.value,
        O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
        S_IRUSR | S_IWUSR)
      if descriptor < 0 {
        throw Failure("cannot open serial log \(path): \(String(cString: strerror(errno)))")
      }
      let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
      var info = stat()
      try require(
        fstat(descriptor, &info) == 0 && info.st_mode & S_IFMT == S_IFREG,
        "serial log \(path) must be a regular file")
      return handle
    }
  }
#endif
