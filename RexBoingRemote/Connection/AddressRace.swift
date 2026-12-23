import Foundation
import Network

/// Finds which of a server's addresses answers from the network the Mac is
/// on now. A pairing code lists several — the LAN, Tailscale, a public name —
/// and all but one of them may lead nowhere: trying each in turn with ssh
/// would cost its whole connect timeout every time.
enum AddressRace {
    /// The first address that accepts a TCP connection, or nil if none does
    /// in time. They start in order, `stagger` apart, so the one that worked
    /// last wins when it still works and the others are never bothered.
    static func winner(among addresses: [String], port: Int, stagger: Double = 0.3, timeout: Double = 4) async -> String? {
        guard let port = NWEndpoint.Port(rawValue: UInt16(clamping: port)) else { return nil }
        return await withTaskGroup(of: String?.self) { group in
            for (index, address) in addresses.enumerated() {
                group.addTask {
                    if index > 0 { try? await Task.sleep(for: .seconds(Double(index) * stagger)) }
                    guard !Task.isCancelled else { return nil }
                    return await accepts(address, port: port, timeout: timeout) ? address : nil
                }
            }
            for await result in group {
                if let result {
                    group.cancelAll()
                    return result
                }
            }
            return nil
        }
    }

    private static func accepts(_ address: String, port: NWEndpoint.Port, timeout: Double) async -> Bool {
        var host = address
        if host.hasPrefix("["), host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        let connection = NWConnection(host: NWEndpoint.Host(host), port: port, using: .tcp)
        let answer = Answer()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                answer.set(continuation)
                connection.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        answer.give(true)
                        connection.cancel()
                    case .failed, .cancelled:
                        answer.give(false)
                    default:
                        // `.waiting` too: a route may still come up in time.
                        break
                    }
                }
                connection.start(queue: .global(qos: .userInitiated))
                DispatchQueue.global().asyncAfter(deadline: .now() + timeout) {
                    answer.give(false)
                    connection.cancel()
                }
            }
        } onCancel: {
            answer.give(false)
            connection.cancel()
        }
    }

    /// Resumes a continuation once, whichever of the answer, the timeout and
    /// a cancellation comes first, even before the continuation is there.
    private final class Answer: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<Bool, Never>?
        private var given: Bool?

        func set(_ continuation: CheckedContinuation<Bool, Never>) {
            lock.lock()
            let given = self.given
            if given == nil { self.continuation = continuation }
            lock.unlock()
            if let given { continuation.resume(returning: given) }
        }

        func give(_ value: Bool) {
            lock.lock()
            let waiting = given == nil ? continuation : nil
            if given == nil { given = value }
            continuation = nil
            lock.unlock()
            waiting?.resume(returning: value)
        }
    }
}
