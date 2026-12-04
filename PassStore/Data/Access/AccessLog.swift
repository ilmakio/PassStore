import Foundation
import PassStorePolicy

/// Where access-log entries go. Entries hold IDs, field keys, the requester as the kernel
/// described it and argv digests, never a value (`AccessLogEntry`).
@MainActor
protocol AccessLogRecording: AnyObject {
    /// A decision the person saw or a window served: approvals, denials at a prompt, timeouts,
    /// cancellations, locked waits.
    func record(_ entry: AccessLogEntry)
    /// A refusal no person saw (at connect, by policy before any prompt, a changed peer).
    /// Aggregated per requester and reason, so a flood of them cannot push real decisions out.
    func recordRefusal(_ entry: AccessLogEntry)
}

/// The access log in memory only. Persisting it in the encrypted vault comes with the vault
/// format change that can carry it (D6).
///
/// Two stores, so refusals never evict approvals:
/// - `entries`: the newest `capacity` decisions.
/// - `refusals`: one summary per requester path and reason — count, first and last time, the
///   latest entry — at most `refusalCapacity` of them (the least recently seen goes first).
@MainActor
final class InMemoryAccessLog: AccessLogRecording {
    struct RefusalSummary {
        var latest: AccessLogEntry
        var count: Int
        var first: Date
        var last: Date
        /// Order among everything recorded, for `timeline`.
        fileprivate(set) var sequence: Int
    }

    let capacity: Int
    let refusalCapacity: Int
    private(set) var entries: [AccessLogEntry] = []
    private var entrySequences: [Int] = []
    private var refusalsByKey: [String: RefusalSummary] = [:]
    private var sequence = 0

    init(capacity: Int = 500, refusalCapacity: Int = 200) {
        self.capacity = max(1, capacity)
        self.refusalCapacity = max(1, refusalCapacity)
    }

    var refusals: [RefusalSummary] {
        refusalsByKey.values.sorted { $0.sequence < $1.sequence }
    }

    /// Decisions and the latest entry of each refusal summary, in the order they happened.
    var timeline: [AccessLogEntry] {
        let decisions = zip(entrySequences, entries).map { ($0, $1) }
        let refused = refusalsByKey.values.map { ($0.sequence, $0.latest) }
        return (decisions + refused).sorted { $0.0 < $1.0 }.map(\.1)
    }

    func record(_ entry: AccessLogEntry) {
        sequence += 1
        entries.append(entry)
        entrySequences.append(sequence)
        if entries.count > capacity {
            entries.removeFirst(entries.count - capacity)
            entrySequences.removeFirst(entrySequences.count - capacity)
        }
    }

    func recordRefusal(_ entry: AccessLogEntry) {
        sequence += 1
        let key = (entry.requester.path ?? "pid \(entry.requester.pid)") + "|" + (entry.reason ?? entry.outcome.rawValue)
        if var summary = refusalsByKey[key] {
            summary.latest = entry
            summary.count += 1
            summary.last = entry.time
            summary.sequence = sequence
            refusalsByKey[key] = summary
            return
        }
        if refusalsByKey.count >= refusalCapacity,
           let stalest = refusalsByKey.min(by: { $0.value.sequence < $1.value.sequence })?.key {
            refusalsByKey[stalest] = nil
        }
        refusalsByKey[key] = RefusalSummary(latest: entry, count: 1, first: entry.time, last: entry.time, sequence: sequence)
    }
}
