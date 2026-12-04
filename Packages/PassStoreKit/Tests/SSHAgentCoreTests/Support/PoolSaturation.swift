import Dispatch
import Foundation
import Synchronization

/// Occupies every thread of Swift's cooperative pool with blocked tasks, the state a loaded CI
/// runner reaches when CPU-bound or blocking tests hold all of its (few) pool threads.
///
/// `saturate()` returns once a probe task can no longer start; `release()` lets everything go.
/// Use it only around code that must keep working without the pool, and release it promptly:
/// other tests in the process stall while it holds the pool.
final class PoolSaturation: Sendable {
    private let gate = DispatchSemaphore(value: 0)
    private let blockerCount = ProcessInfo.processInfo.activeProcessorCount * 2
    private let released = Mutex(false)

    /// Blocks the calling thread. A plain (non-async) function, so it can hold a pool thread.
    private static func block(on semaphore: DispatchSemaphore) {
        semaphore.wait()
    }

    /// Starts more blocking tasks than the pool has threads, then probes until a new task
    /// cannot start within `probeTimeout`. Returns false if the pool never filled up.
    func saturate(within deadline: Duration = .seconds(10), probeTimeout: DispatchTimeInterval = .milliseconds(300)) -> Bool {
        for _ in 0..<blockerCount {
            Task.detached { [gate] in Self.block(on: gate) }
        }
        let clock = ContinuousClock()
        let end = clock.now + deadline
        while clock.now < end {
            let probe = DispatchSemaphore(value: 0)
            Task.detached { probe.signal() }
            if probe.wait(timeout: .now() + probeTimeout) == .timedOut { return true }
        }
        return false
    }

    func release() {
        let first = released.withLock { released in
            defer { released = true }
            return !released
        }
        guard first else { return }
        for _ in 0..<blockerCount { gate.signal() }
    }

    deinit { release() }
}
