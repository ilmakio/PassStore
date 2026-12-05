import CoreServices
import Foundation
@testable import PassStoreAgentCore
import Testing

@Suite("Background request event")
struct BackgroundRequestEventTests {
    @Test func theAgentsEventIsABackgroundRequest() {
        let event = BackgroundRequestEvent.make()
        #expect(event.eventClass == AEEventClass(kCoreEventClass))
        #expect(event.eventID == AEEventID(kAEOpenApplication))
        #expect(BackgroundRequestEvent.isBackgroundRequest(event))
    }

    /// A plain launch (Finder, the Dock, `open`) opens the window as usual.
    @Test func aPlainOpenEventIsNot() {
        #expect(!BackgroundRequestEvent.isBackgroundRequest(Self.event(class: kCoreEventClass, id: kAEOpenApplication)))
    }

    @Test func onlyTheOpenApplicationEventCounts() {
        let reopen = Self.event(class: kCoreEventClass, id: kAEReopenApplication)
        reopen.setParam(NSAppleEventDescriptor(boolean: true), forKeyword: BackgroundRequestEvent.keyword)
        #expect(!BackgroundRequestEvent.isBackgroundRequest(reopen))
        let other = Self.event(class: 0x5053_5453, id: kAEOpenApplication)
        other.setParam(NSAppleEventDescriptor(boolean: true), forKeyword: BackgroundRequestEvent.keyword)
        #expect(!BackgroundRequestEvent.isBackgroundRequest(other))
    }

    @Test func theMarkerMustBeTrue() {
        let marked = Self.event(class: kCoreEventClass, id: kAEOpenApplication)
        marked.setParam(NSAppleEventDescriptor(boolean: false), forKeyword: BackgroundRequestEvent.keyword)
        #expect(!BackgroundRequestEvent.isBackgroundRequest(marked))
    }

    private static func event(class eventClass: UInt32, id: UInt32) -> NSAppleEventDescriptor {
        NSAppleEventDescriptor(
            eventClass: AEEventClass(eventClass), eventID: AEEventID(id), targetDescriptor: nil,
            returnID: AEReturnID(kAutoGenerateReturnID), transactionID: AETransactionID(kAnyTransactionID)
        )
    }
}
