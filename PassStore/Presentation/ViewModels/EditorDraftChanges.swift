import Foundation

/// Whether an editor sheet holds work that closing it would throw away.
///
/// Cancel and Esc used to close an editor on the spot, edits and all. The sheets now ask first,
/// but only when there is something to lose, and "something" is judged the way saving would
/// judge it: a draft compared after the same clean-up the save path applies, so a space typed
/// after a name and deleted again, or a blank tag, does not count as an edit.
enum EditorDraftChanges {
    /// True when saving `draft` would store something different from `original`.
    ///
    /// Both sides go through `SecretItemRepository.normalized`, the clean-up saving applies.
    /// Field ids are left out: fields are matched by key when saving, so a field removed and
    /// added back exactly as it was is not a change, and neither is switching the type away and
    /// back again, which rebuilds the fields with new ids.
    static func hasChanges(_ draft: SecretItemDraft, comparedTo original: SecretItemDraft) -> Bool {
        comparable(draft) != comparable(original)
    }

    /// True when saving `draft` would store something different from `original`. Environments
    /// are compared as saving keeps them, after `WorkspaceEnvironment.sanitizedList`.
    static func hasChanges(_ draft: WorkspaceDraft, comparedTo original: WorkspaceDraft) -> Bool {
        comparable(draft) != comparable(original)
    }

    /// True when a bulk edit would do something, or a tag has been typed but not yet added.
    static func hasChanges(_ draft: BulkEditDraft, pendingTag: String) -> Bool {
        draft.hasChanges || hasPendingText(pendingTag)
    }

    /// True for text typed into a box but not yet turned into part of the draft — a tag before
    /// Return, an `.env` pasted for Save to parse. Whitespace on its own is nothing.
    static func hasPendingText(_ text: String) -> Bool {
        !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private static let placeholderFieldID = UUID(uuidString: "00000000-0000-0000-0000-000000000000")!

    private static func comparable(_ draft: SecretItemDraft) -> SecretItemDraft {
        var normalized = SecretItemRepository.normalized(draft)
        normalized.fieldDrafts = normalized.fieldDrafts.map { field in
            var field = field
            field.id = placeholderFieldID
            return field
        }
        return normalized
    }

    private static func comparable(_ draft: WorkspaceDraft) -> WorkspaceDraft {
        var normalized = draft
        normalized.environments = WorkspaceEnvironment.sanitizedList(draft.environments)
        return normalized
    }
}
