import Foundation
import PassStorePolicy

/// Where access-log entries go. Entries hold IDs, field keys, the requester as the kernel
/// described it and argv digests, never a value (`AccessLogEntry`).
@MainActor
protocol AccessLogRecording: AnyObject {
    func record(_ entry: AccessLogEntry)
}

/// The newest `capacity` entries, in memory only. Persisting them in the encrypted vault comes
/// with the vault format change that can carry them (D6).
@MainActor
final class InMemoryAccessLog: AccessLogRecording {
    let capacity: Int
    private(set) var entries: [AccessLogEntry] = []

    init(capacity: Int = 500) {
        self.capacity = max(1, capacity)
    }

    func record(_ entry: AccessLogEntry) {
        entries.append(entry)
        if entries.count > capacity {
            entries.removeFirst(entries.count - capacity)
        }
    }
}
