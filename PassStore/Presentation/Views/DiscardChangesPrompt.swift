import SwiftUI

/// "Discard changes?" for an editor sheet that holds typed work.
///
/// Cancel and Esc used to close the sheet on the spot, so one slip cost every edit made in it —
/// forty keys of an `.env` group included. A sheet nobody has changed still closes at once; one
/// with changes asks first, and Esc on the question means Keep Editing.
///
/// Locking does not come through here. It clears the presented sheet from the view model, which
/// closes it without asking and drops the draft with it — the right outcome for something that
/// can hold plaintext.
private struct DiscardChangesPrompt: ViewModifier {
    let hasChanges: Bool
    @Binding var isPresented: Bool
    let onDiscard: () -> Void

    func body(content: Content) -> some View {
        content
            .interactiveDismissDisabled(hasChanges)
            .confirmationDialog("Discard changes?", isPresented: $isPresented, titleVisibility: .visible) {
                Button("Discard Changes", role: .destructive, action: onDiscard)
                    .accessibilityIdentifier("discard-changes-confirm")
                Button("Keep Editing", role: .cancel) {}
                    .accessibilityIdentifier("discard-changes-keep-editing")
            } message: {
                Text("What you changed here has not been saved.")
            }
    }
}

extension View {
    /// Asks before `onDiscard` runs while `hasChanges` is true, and keeps the sheet from being
    /// closed any other way meanwhile. Pair it with a Cancel action that sets `isPresented`
    /// when there are changes and closes straight away when there are none.
    func discardChangesPrompt(
        hasChanges: Bool,
        isPresented: Binding<Bool>,
        onDiscard: @escaping () -> Void
    ) -> some View {
        modifier(DiscardChangesPrompt(hasChanges: hasChanges, isPresented: isPresented, onDiscard: onDiscard))
    }
}
