import Dispatch

/// Runs work that blocks its thread on GCD worker threads, outside Swift's cooperative pool.
///
/// The pool has one thread per core (three on the CI runner) and everything async in the app
/// shares it. Work that waits on something else (the Keychain while the Touch ID sheet is up,
/// a describer that reads on the main thread, a socket peer) must not hold one of those
/// threads: when every pool thread waits like that, nothing async can run any more, including
/// whatever they are waiting for, and the process stops for good. GCD starts more worker
/// threads when these block, but only up to a limit (about 64 per process), and every other
/// GCD queue in the app shares those threads. Callers must therefore keep the number of
/// blocking waits in flight at once bounded (as `XPCTerminalServer` does for descriptions);
/// work that a remote peer can start at will must never reach this unbounded.
nonisolated enum BlockingWork {
    private static let queue = DispatchQueue(
        label: "app.makio.PassStore.blocking-work", qos: .userInitiated, attributes: .concurrent
    )

    /// Runs `body` off the pool and returns its result. Cancelling the caller does not stop
    /// `body`, as with `Task.detached(...).value`.
    static func run<Value: Sendable>(_ body: @escaping @Sendable () throws -> Value) async throws -> Value {
        try await withCheckedThrowingContinuation { continuation in
            queue.async { continuation.resume(with: Result { try body() }) }
        }
    }

    /// Runs `body` off the pool and returns its result.
    static func run<Value: Sendable>(_ body: @escaping @Sendable () -> Value) async -> Value {
        await withCheckedContinuation { continuation in
            queue.async { continuation.resume(returning: body()) }
        }
    }

    /// Runs `body` off the pool without waiting for it.
    static func start(_ body: @escaping @Sendable () -> Void) {
        queue.async(execute: body)
    }
}
