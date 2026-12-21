import Testing
import Foundation
import Darwin
@testable import SequesterCore

/// A connection that stops talking gives its slot back, so idle or
/// half-written connections cannot hold every slot.
@Suite struct ConnectionTimeoutTests {

    struct Answer: MessageService {
        var logLabel: String { "test" }
        func makeSession(socket fd: Int32) {}
        func handle(message: Data, session: Void) async -> Data { Data([6]) }
    }

    private func socketPair() -> (server: Int32, client: Int32) {
        var fds: [Int32] = [-1, -1]
        socketpair(AF_UNIX, SOCK_STREAM, 0, &fds)
        return (fds[0], fds[1])
    }

    private func serve(_ fd: Int32, idle: TimeInterval, frame: TimeInterval) {
        Thread.detachNewThread {
            MessageServer<Answer>.handleConnection(fd: fd, service: Answer(),
                                                   idleTimeout: idle, frameTimeout: frame)
        }
    }

    /// Reads from the client end with a 3 second limit of its own. Zero
    /// means the server closed the connection.
    private func readByte(_ fd: Int32) -> Int {
        var limit = timeval(tv_sec: 3, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, socklen_t(MemoryLayout<timeval>.size))
        var byte: UInt8 = 0
        return read(fd, &byte, 1)
    }

    private func send(_ fd: Int32, _ bytes: [UInt8]) {
        _ = bytes.withUnsafeBytes { write(fd, $0.baseAddress!, bytes.count) }
    }

    @Test func anIdleConnectionIsClosed() {
        let (server, client) = socketPair()
        defer { close(client) }
        serve(server, idle: 0.2, frame: 60)
        #expect(readByte(client) == 0)
    }

    @Test func aStalledMessageIsClosed() {
        let (server, client) = socketPair()
        defer { close(client) }
        serve(server, idle: 60, frame: 0.2)
        send(client, [0, 0, 0, 100] + [UInt8](repeating: 1, count: 10))
        #expect(readByte(client) == 0)
    }

    @Test func aTrickledMessageIsClosedAtItsDeadline() {
        let (server, client) = socketPair()
        var noSigpipe: Int32 = 1
        setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &noSigpipe, socklen_t(MemoryLayout<Int32>.size))
        serve(server, idle: 60, frame: 0.3)
        send(client, [0, 0, 0, 100])
        // One byte every 0.1 seconds stays inside any single read's limit.
        let writerDone = DispatchSemaphore(value: 0)
        Thread.detachNewThread {
            defer { writerDone.signal() }
            for _ in 0..<30 {
                usleep(100_000)
                var byte: UInt8 = 1
                if write(client, &byte, 1) < 0 { return }
            }
        }
        let start = Date()
        #expect(readByte(client) == 0)
        #expect(Date().timeIntervalSince(start) < 1.5)
        writerDone.wait()
        close(client)
    }

    @Test func aCompleteMessageIsAnswered() {
        let (server, client) = socketPair()
        defer { close(client) }
        serve(server, idle: 60, frame: 60)
        send(client, [0, 0, 0, 1, 11])
        var response = [UInt8](repeating: 0, count: 5)
        var limit = timeval(tv_sec: 3, tv_usec: 0)
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &limit, socklen_t(MemoryLayout<timeval>.size))
        let n = response.withUnsafeMutableBytes { read(client, $0.baseAddress!, 5) }
        #expect(n == 5)
        #expect(response == [0, 0, 0, 1, 6])
    }
}
