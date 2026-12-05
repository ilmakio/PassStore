import Foundation
import Testing
@testable import PassStore

/// `BlockingWork` hands blocking work to GCD so that it never holds a thread of Swift's
/// cooperative pool, and hands back what the work returned or threw.
struct BlockingWorkTests {
    private struct Marker: Error, Equatable {
        let id: Int
    }

    @Test func theValueComesBack() async throws {
        #expect(await BlockingWork.run { 42 } == 42)
        let throwing: @Sendable () throws -> String = { "value" }
        #expect(try await BlockingWork.run(throwing) == "value")
    }

    @Test func anErrorReachesTheCallerUnchanged() async {
        let throwing: @Sendable () throws -> Int = { throw Marker(id: 7) }
        await #expect(throws: Marker(id: 7)) {
            try await BlockingWork.run(throwing)
        }
    }

    @Test func theBodyRunsOffTheCooperativePool() async throws {
        // The probe sees a detached task as on the pool, so the answers below are not vacuous.
        #expect(await Task.detached { isOnCooperativePool() }.value)

        #expect(await Task.detached { await BlockingWork.run { isOnCooperativePool() } }.value == false)
        let throwing: @Sendable () throws -> Bool = { isOnCooperativePool() }
        #expect(try await Task.detached { try await BlockingWork.run(throwing) }.value == false)
        let started = await withCheckedContinuation { continuation in
            BlockingWork.start { continuation.resume(returning: isOnCooperativePool()) }
        }
        #expect(started == false)
    }
}
