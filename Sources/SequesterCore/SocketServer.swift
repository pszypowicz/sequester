import Foundation
import Darwin
import OSLog

public enum SocketServerError: LocalizedError {
    case socketFailed(String)

    public var errorDescription: String? {
        switch self {
        case .socketFailed(let detail):
            "Could not open the socket: \(detail)"
        }
    }
}

/// A protocol served over a Unix domain socket: one session per connection,
/// one response per framed message. Framing is a big-endian uint32 length
/// followed by the payload.
public protocol MessageService: Sendable {
    associatedtype Session: Sendable
    /// Short name used in log lines and the accept queue label.
    var logLabel: String { get }
    func makeSession(socket fd: Int32) -> Session
    func handle(message: Data, session: Session) async -> Data
}

/// Serves a MessageService on a Unix domain socket using plain blocking I/O
/// on GCD queues: an accept loop, then one handling loop per connection.
public final class MessageServer<Service: MessageService>: @unchecked Sendable {

    private static var maxMessageSize: UInt32 { 1 << 20 }

    private static var maxConcurrentConnections: Int { 64 }

    /// How long a connection may sit between messages. ssh closes its
    /// agent connection once it has authenticated, so only a stuck or
    /// hostile peer waits this long.
    private static var idleTimeout: TimeInterval { 300 }

    /// How long one message may take to arrive once its first byte has,
    /// and how long a response may take to write.
    private static var frameTimeout: TimeInterval { 10 }

    private let socketPath: String
    private let service: Service
    private let acceptQueue: DispatchQueue
    // Bounds how many connections are handled at once. Each connection holds
    // a blocking GCD thread for its lifetime, so without this a local process
    // opening many sockets could exhaust the thread pool and fd table.
    private let connectionLimit = DispatchSemaphore(value: maxConcurrentConnections)
    private var listenFD: Int32 = -1

    public init(socketPath: String, service: Service) {
        self.socketPath = socketPath
        self.service = service
        self.acceptQueue = DispatchQueue(label: "cz.szypowi.sequester.\(service.logLabel).accept")
    }

    public func start() throws {
        // A write to a peer that hung up must surface as an error, not
        // kill the process.
        signal(SIGPIPE, SIG_IGN)

        try SequesterPaths.ensureDirectory()
        unlink(socketPath)

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw SocketServerError.socketFailed(Self.errnoString()) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8)
        guard pathBytes.count < MemoryLayout.size(ofValue: addr.sun_path) else {
            close(fd)
            throw SocketServerError.socketFailed("socket path too long")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.copyBytes(from: pathBytes)
        }

        let size = socklen_t(MemoryLayout<sockaddr_un>.size)
        let bindResult = withUnsafePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(fd, sa, size)
            }
        }
        guard bindResult == 0 else {
            close(fd)
            throw SocketServerError.socketFailed("bind: \(Self.errnoString())")
        }
        chmod(socketPath, 0o600)
        guard listen(fd, 128) == 0 else {
            close(fd)
            throw SocketServerError.socketFailed("listen: \(Self.errnoString())")
        }

        listenFD = fd
        acceptQueue.async { [weak self] in self?.acceptLoop(listenFD: fd) }
        Log.server.log("\(self.service.logLabel, privacy: .public) listening at \(self.socketPath, privacy: .public)")
    }

    public func stop() {
        if listenFD >= 0 {
            // shutdown wakes the blocked accept; close alone does not on Darwin.
            shutdown(listenFD, SHUT_RDWR)
            close(listenFD)
            listenFD = -1
        }
        unlink(socketPath)
        Log.server.log("\(self.service.logLabel, privacy: .public) stopped")
    }

    private func acceptLoop(listenFD: Int32) {
        while true {
            let fd = accept(listenFD, nil, nil)
            guard fd >= 0 else {
                if errno == EINTR { continue }
                Log.server.log("\(self.service.logLabel, privacy: .public) accept loop ending: \(Self.errnoString(), privacy: .public)")
                return
            }
            var noSigpipe: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigpipe, socklen_t(MemoryLayout<Int32>.size))
            let service = service
            let connectionLimit = connectionLimit
            connectionLimit.wait()
            DispatchQueue.global(qos: .userInitiated).async {
                Self.handleConnection(fd: fd, service: service,
                                      idleTimeout: Self.idleTimeout, frameTimeout: Self.frameTimeout)
                connectionLimit.signal()
            }
        }
    }

    /// Serves one connection until the peer hangs up, sends a bad frame, or
    /// goes quiet. The connection may wait `idleTimeout` for the first byte
    /// of a message. From that byte on, the whole message must arrive
    /// within `frameTimeout`, and the response must be written within
    /// `frameTimeout`. Time spent in the handler, such as waiting for an
    /// approval, counts against neither.
    static func handleConnection(fd: Int32, service: Service,
                                 idleTimeout: TimeInterval, frameTimeout: TimeInterval) {
        let session = service.makeSession(socket: fd)
        defer { close(fd) }
        while true {
            guard let first = readExactly(fd: fd, count: 1, deadline: now() + idleTimeout) else { return }
            let deadline = now() + frameTimeout
            guard let rest = readExactly(fd: fd, count: 3, deadline: deadline) else { return }
            let header = first + rest
            let length = header.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self).bigEndian }
            guard length > 0, length <= maxMessageSize else { return }
            guard let message = readExactly(fd: fd, count: Int(length), deadline: deadline) else { return }

            let response = awaitBlocking { await service.handle(message: message, session: session) }
            guard writeFully(fd: fd, data: SSHWire.lengthPrefixed(response),
                             deadline: now() + frameTimeout) else { return }
        }
    }

    /// Seconds on the monotonic clock.
    private static func now() -> TimeInterval {
        TimeInterval(clock_gettime_nsec_np(CLOCK_MONOTONIC)) / 1_000_000_000
    }

    /// Limits the next blocking read or write to the time left before
    /// `deadline`. Returns false once the deadline has passed. A zero
    /// timeval means no limit at all, so the shortest limit set is one
    /// millisecond.
    private static func limit(fd: Int32, option: Int32, deadline: TimeInterval) -> Bool {
        let remaining = deadline - now()
        guard remaining > 0 else { return false }
        let seconds = max(remaining, 0.001)
        let whole = seconds.rounded(.down)
        var value = timeval(tv_sec: Int(whole), tv_usec: Int32((seconds - whole) * 1_000_000))
        setsockopt(fd, SOL_SOCKET, option, &value, socklen_t(MemoryLayout<timeval>.size))
        return true
    }

    private static func readExactly(fd: Int32, count: Int, deadline: TimeInterval) -> Data? {
        var buffer = [UInt8](repeating: 0, count: count)
        var total = 0
        while total < count {
            guard limit(fd: fd, option: SO_RCVTIMEO, deadline: deadline) else { return nil }
            let n = buffer.withUnsafeMutableBytes { raw in
                read(fd, raw.baseAddress!.advanced(by: total), count - total)
            }
            if n == 0 { return nil }
            if n < 0 {
                if errno == EINTR { continue }
                return nil
            }
            total += n
        }
        return Data(buffer)
    }

    private static func writeFully(fd: Int32, data: Data, deadline: TimeInterval) -> Bool {
        let remaining = [UInt8](data)
        var offset = 0
        while offset < remaining.count {
            guard limit(fd: fd, option: SO_SNDTIMEO, deadline: deadline) else { return false }
            let n = remaining.withUnsafeBytes { raw in
                write(fd, raw.baseAddress!.advanced(by: offset), remaining.count - offset)
            }
            if n < 0 {
                if errno == EINTR { continue }
                return false
            }
            offset += n
        }
        return true
    }

    /// Bridges the async handler into the blocking per-connection loop. The
    /// GCD thread parks on a semaphore while the handler (and any approval
    /// dialog on the main actor) runs on the concurrency pool.
    private static func awaitBlocking(_ operation: @escaping @Sendable () async -> Data) -> Data {
        let semaphore = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var result = Data()
        Task.detached {
            result = await operation()
            semaphore.signal()
        }
        semaphore.wait()
        return result
    }

    private static func errnoString() -> String {
        String(cString: strerror(errno))
    }
}
