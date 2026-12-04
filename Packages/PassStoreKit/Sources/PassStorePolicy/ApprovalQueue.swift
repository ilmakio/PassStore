/// One prompt at a time, first in first out (§3.6).
///
/// The server enqueues each `needsApproval` decision with a ticket for its connection. By
/// default every request gets its own prompt: a prompt describes exactly one requester and one
/// request, and one approval serves only that requester. Coalescing (a request identical to one
/// already queued, by `PromptCoalescingKey`, joins it and receives the same answer) is opt-in,
/// and only for callers whose answer releases nothing to the requester: the key names the
/// session, not the process, so a second process in the same terminal would otherwise receive
/// what was approved for the first.
public struct ApprovalQueue<Ticket: Hashable & Sendable>: Sendable {
    public enum Admission: Hashable, Sendable {
        /// Show this prompt now.
        case present
        /// Wait; `position` 1 is next after the one on screen.
        case queued(position: Int)
        /// Identical to a prompt already shown or queued; it will be answered with it.
        case joined(PromptID)
    }

    private struct Entry: Sendable {
        var prompt: ApprovalPrompt
        var tickets: [Ticket]
    }

    private var entries: [Entry] = []
    /// Bounds memory if a client floods (the engine's rate limits apply first).
    public let capacity: Int

    public let coalescesIdenticalRequests: Bool

    public init(capacity: Int = 64, coalescesIdenticalRequests: Bool = false) {
        self.capacity = max(1, capacity)
        self.coalescesIdenticalRequests = coalescesIdenticalRequests
    }

    public var isEmpty: Bool { entries.isEmpty }
    public var count: Int { entries.count }
    /// The prompt on screen.
    public var current: ApprovalPrompt? { entries.first?.prompt }

    /// `nil` when the queue is full: deny the request.
    public mutating func enqueue(_ prompt: ApprovalPrompt, ticket: Ticket) -> Admission? {
        if coalescesIdenticalRequests, let index = entries.firstIndex(where: { $0.prompt.coalescingKey == prompt.coalescingKey }) {
            entries[index].tickets.append(ticket)
            return .joined(entries[index].prompt.id)
        }
        guard entries.count < capacity else { return nil }
        entries.append(Entry(prompt: prompt, tickets: [ticket]))
        return entries.count == 1 ? .present : .queued(position: entries.count - 1)
    }

    /// Removes the prompt on screen. Returns its tickets (all answered with the same outcome)
    /// and the next prompt to show.
    public mutating func completeCurrent() -> (answered: [Ticket], next: ApprovalPrompt?) {
        guard !entries.isEmpty else { return ([], nil) }
        let done = entries.removeFirst()
        return (done.tickets, entries.first?.prompt)
    }

    /// A client went away. Its prompt is withdrawn when no other ticket waits on it; returns
    /// whether the prompt on screen was withdrawn (show `current` next).
    @discardableResult
    public mutating func withdraw(_ ticket: Ticket) -> Bool {
        guard let index = entries.firstIndex(where: { $0.tickets.contains(ticket) }) else { return false }
        entries[index].tickets.removeAll { $0 == ticket }
        guard entries[index].tickets.isEmpty else { return false }
        entries.remove(at: index)
        return index == 0
    }

    /// Every waiting ticket, for a lock or sleep that voids all prompts.
    public mutating func removeAll() -> [Ticket] {
        defer { entries.removeAll() }
        return entries.flatMap(\.tickets)
    }
}
