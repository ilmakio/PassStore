import Foundation
@testable import PassStoreAgentCore
import Testing

@Suite("Agent rendezvous")
struct AgentRendezvousTests {
    typealias Rendezvous = AgentRendezvous<String, Int>

    /// A readable form of the actions, so tests compare plain values.
    enum Step: Equatable {
        case give(Int, String)
        case starting(Int)
        case unavailable(Int, AgentAppUnavailable)
        case open(UInt64)
        case wake(Date)
        case end(UInt64)
    }

    static func steps(_ actions: [Rendezvous.Action]) -> [Step] {
        actions.map {
            switch $0 {
            case let .giveEndpoint(tool, endpoint): .give(tool, endpoint)
            case let .tellStarting(tool): .starting(tool)
            case let .tellUnavailable(tool, reason): .unavailable(tool, reason)
            case let .openApp(attempt): .open(attempt)
            case let .wake(date): .wake(date)
            case let .endRegistration(id): .end(id)
            }
        }
    }

    let t0 = Date(timeIntervalSinceReferenceDate: 1_000)

    @Test func aRegisteredAppAnswersAtOnce() {
        var rendezvous = Rendezvous()
        #expect(rendezvous.isIdle)
        #expect(Self.steps(rendezvous.appRegistered(id: 1, endpoint: "e1")).isEmpty)
        #expect(!rendezvous.isIdle)
        #expect(Self.steps(rendezvous.toolRequested(7, now: t0)) == [.give(7, "e1")])
        #expect(rendezvous.waitingToolCount == 0)
    }

    @Test func toolsWaitingTogetherOpenTheAppOnce() {
        var rendezvous = Rendezvous(configuration: .init(launchTimeout: 10))
        #expect(Self.steps(rendezvous.toolRequested(1, now: t0)) == [.starting(1), .open(1), .wake(t0 + 10)])
        #expect(Self.steps(rendezvous.toolRequested(2, now: t0 + 1)) == [.starting(2), .wake(t0 + 11)])
        // Asking twice changes nothing.
        #expect(Self.steps(rendezvous.toolRequested(2, now: t0 + 2)).isEmpty)
        #expect(Self.steps(rendezvous.launchFinished(attempt: 1, succeeded: true)).isEmpty)
        #expect(Self.steps(rendezvous.appRegistered(id: 4, endpoint: "e")) == [.give(1, "e"), .give(2, "e")])
        #expect(rendezvous.waitingToolCount == 0)
    }

    @Test func waitersTimeOutOneByOneAndALaterRequestOpensTheAppAgain() {
        var rendezvous = Rendezvous(configuration: .init(launchTimeout: 10))
        _ = rendezvous.toolRequested(1, now: t0)
        _ = rendezvous.toolRequested(2, now: t0 + 5)
        #expect(Self.steps(rendezvous.deadlinePassed(now: t0 + 9.9)).isEmpty)
        #expect(Self.steps(rendezvous.deadlinePassed(now: t0 + 10)) == [.unavailable(1, .timedOut)])
        #expect(Self.steps(rendezvous.deadlinePassed(now: t0 + 15)) == [.unavailable(2, .timedOut)])
        #expect(rendezvous.isIdle)
        // A late success of the first attempt changes nothing; a new request opens again.
        #expect(Self.steps(rendezvous.launchFinished(attempt: 1, succeeded: false)).isEmpty)
        #expect(Self.steps(rendezvous.toolRequested(3, now: t0 + 20)) == [.starting(3), .open(2), .wake(t0 + 30)])
        // The failure of a stale attempt does not fail the current one.
        #expect(Self.steps(rendezvous.launchFinished(attempt: 1, succeeded: false)).isEmpty)
        #expect(Self.steps(rendezvous.launchFinished(attempt: 2, succeeded: false)) == [.unavailable(3, .launchFailed)])
        #expect(rendezvous.isIdle)
    }

    @Test func aToolThatLeavesIsForgotten() {
        var rendezvous = Rendezvous()
        _ = rendezvous.toolRequested(1, now: t0)
        rendezvous.toolGone(1)
        #expect(rendezvous.waitingToolCount == 0)
        #expect(Self.steps(rendezvous.appRegistered(id: 1, endpoint: "e")).isEmpty)
    }

    @Test func waitersAreBounded() {
        var rendezvous = Rendezvous(configuration: .init(maximumWaiters: 2))
        _ = rendezvous.toolRequested(1, now: t0)
        _ = rendezvous.toolRequested(2, now: t0)
        #expect(Self.steps(rendezvous.toolRequested(3, now: t0)) == [.unavailable(3, .busy)])
        #expect(rendezvous.waitingToolCount == 2)
    }

    @Test func aNewRegistrationReplacesTheOldOne() {
        var rendezvous = Rendezvous()
        _ = rendezvous.appRegistered(id: 1, endpoint: "old")
        #expect(Self.steps(rendezvous.appRegistered(id: 2, endpoint: "new")) == [.end(1)])
        // The old connection's end is stale and keeps the new registration.
        rendezvous.appConnectionEnded(id: 1)
        #expect(rendezvous.registrationID == 2)
        #expect(Self.steps(rendezvous.toolRequested(5, now: t0)) == [.give(5, "new")])
        rendezvous.appConnectionEnded(id: 2)
        #expect(!rendezvous.isAppRegistered)
        #expect(Self.steps(rendezvous.toolRequested(6, now: t0)).first == .starting(6))
    }
}
