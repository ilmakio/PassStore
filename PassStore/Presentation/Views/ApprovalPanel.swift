import AppKit
import PassStoreIPC
import PassStorePolicy
import SwiftUI

// MARK: - Presenter

/// Shows terminal-access prompts in a floating panel that does not activate PassStore.
///
/// A non-activating `NSPanel` without `MainWindowPresenter.windowIdentifier`: showing it neither
/// takes focus from the terminal nor flips a menu-bar-only PassStore to `.regular`. It takes
/// key status only when a button is clicked. The Touch ID sheet that follows an Allow is the
/// system's, raised by LocalAuthentication.
@MainActor
final class ApprovalPanelPresenter: ApprovalPresenting {
    private var panel: NSPanel?

    func present(_ content: ApprovalPanelContent?) {
        guard let content else {
            panel?.orderOut(nil)
            return
        }
        let panel = self.panel ?? makePanel()
        self.panel = panel
        panel.contentView = NSHostingView(rootView: ApprovalPanelView(content: content))
        panel.setContentSize(panel.contentView?.fittingSize ?? NSSize(width: 440, height: 280))
        if !panel.isVisible { position(panel) }
        panel.orderFrontRegardless()
    }

    private func makePanel() -> NSPanel {
        let panel = ApprovalNSPanel(
            contentRect: NSRect(x: 0, y: 0, width: 440, height: 280),
            styleMask: [.titled, .nonactivatingPanel, .fullSizeContentView],
            backing: .buffered,
            defer: true
        )
        panel.title = "PassStore"
        panel.titleVisibility = .hidden
        panel.titlebarAppearsTransparent = true
        panel.isFloatingPanel = true
        panel.level = .floating
        panel.hidesOnDeactivate = false
        panel.becomesKeyOnlyIfNeeded = true
        panel.isReleasedWhenClosed = false
        panel.isMovableByWindowBackground = true
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.identifier = NSUserInterfaceItemIdentifier("app.makio.PassStore.approval-panel")
        return panel
    }

    /// Top right of the screen with the mouse, below the menu bar, out of the way of a terminal.
    private func position(_ panel: NSPanel) {
        let mouse = NSEvent.mouseLocation
        let screen = NSScreen.screens.first { $0.frame.contains(mouse) } ?? NSScreen.main
        guard let visible = screen?.visibleFrame else { return }
        let size = panel.frame.size
        panel.setFrameOrigin(NSPoint(
            x: visible.maxX - size.width - VaultSpacing.xl,
            y: visible.maxY - size.height - VaultSpacing.xl
        ))
    }
}

private final class ApprovalNSPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }
}

// MARK: - Views

struct ApprovalPanelView: View {
    let content: ApprovalPanelContent

    var body: some View {
        Group {
            switch content {
            case let .approval(model): ApprovalRequestView(model: model)
            case let .unlock(model): UnlockRequestView(model: model)
            }
        }
        .frame(width: 440)
        .background(.windowBackground)
    }
}

private struct ApprovalRequestView: View {
    @Bindable var model: ApprovalRequestModel

    private var prompt: ApprovalPrompt { model.prompt }
    private var isAuthenticating: Bool { model.phase == .authenticating }

    var body: some View {
        VStack(alignment: .leading, spacing: VaultSpacing.m) {
            HStack(alignment: .top, spacing: VaultSpacing.m) {
                VaultGlyphTile(systemImage: "terminal", size: 36, cornerRadius: VaultRadius.value, glyphSize: 15, castsShadow: false)
                VStack(alignment: .leading, spacing: VaultSpacing.xs) {
                    Text(prompt.headline)
                        .font(.vaultRowTitle)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(ApprovalText.clean(prompt.requester.requesterLine))
                        .font(.vaultRowSubtitle)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            let lines = ApprovalText.subjectLines(prompt.subject)
            if !lines.isEmpty {
                VStack(alignment: .leading, spacing: VaultSpacing.hair) {
                    ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(.vaultValueSmall)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }

            VStack(alignment: .leading, spacing: VaultSpacing.hair) {
                Text(ApprovalText.clean(prompt.requester.identityLine))
                ForEach(Array(prompt.requester.details.enumerated()), id: \.offset) { _, line in
                    Text(ApprovalText.clean(line))
                }
            }
            .font(.vaultFootnote)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)

            ForEach(prompt.notes, id: \.self) { note in
                VaultNote(text: ApprovalText.note(note), tone: note == .requesterNotAttested ? .warning : .neutral)
            }

            if prompt.requiresUnlock {
                VaultNote(text: "PassStore is locked. Unlock it to answer this request.", tone: .warning)
            }
            if case let .failed(message) = model.phase {
                VaultNote(text: message, tone: .danger)
            }
            if model.queuedBehind > 0 {
                Text(model.queuedBehind == 1 ? "1 more request is waiting." : "\(model.queuedBehind) more requests are waiting.")
                    .font(.vaultFootnote)
                    .foregroundStyle(.secondary)
            }

            HStack(spacing: VaultSpacing.s) {
                Button("Deny") { model.choose(.deny) }
                    .buttonStyle(VaultButtonStyle(.secondary))
                    .keyboardShortcut(.cancelAction)
                Spacer(minLength: 0)
                if let offer = prompt.windowOffer {
                    Button(offer.label) { model.choose(.allowForWindow) }
                        .buttonStyle(VaultButtonStyle(.secondary))
                }
                Button("Allow Once") { model.choose(.allowOnce) }
                    .buttonStyle(VaultButtonStyle(.primary))
                    .keyboardShortcut(.defaultAction)
            }
            .disabled(isAuthenticating)
        }
        .padding(VaultSpacing.xl)
        .padding(.top, VaultSpacing.s)
    }
}

private struct UnlockRequestView: View {
    @Bindable var model: UnlockRequestModel

    var body: some View {
        VStack(alignment: .leading, spacing: VaultSpacing.m) {
            HStack(alignment: .top, spacing: VaultSpacing.m) {
                VaultGlyphTile(systemImage: "lock.fill", size: 36, cornerRadius: VaultRadius.value, glyphSize: 15, castsShadow: false)
                VStack(alignment: .leading, spacing: VaultSpacing.xs) {
                    Text("A terminal is waiting for PassStore to be unlocked")
                        .font(.vaultRowTitle)
                    Text(ApprovalText.clean(model.requester.requesterLine))
                        .font(.vaultRowSubtitle)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Text(ApprovalText.clean(model.summary))
                .font(.vaultValueSmall)
                .fixedSize(horizontal: false, vertical: true)
            VaultNote(text: "Unlock PassStore, then approve the request. Nothing is shared until you do.")
            if model.othersWaiting > 0 {
                Text(model.othersWaiting == 1 ? "1 more request is waiting." : "\(model.othersWaiting) more requests are waiting.")
                    .font(.vaultFootnote)
                    .foregroundStyle(.secondary)
            }
            HStack(spacing: VaultSpacing.s) {
                Button("Deny") { model.deny() }
                    .buttonStyle(VaultButtonStyle(.secondary))
                    .keyboardShortcut(.cancelAction)
                Spacer(minLength: 0)
                Button("Open PassStore") { model.openPassStore() }
                    .buttonStyle(VaultButtonStyle(.primary))
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(VaultSpacing.xl)
        .padding(.top, VaultSpacing.s)
    }
}

// MARK: - Text

/// The panel's wording. Requester-supplied text (argv, paths, references) is cleaned of control
/// and bidirectional-formatting characters, so it cannot make the panel read differently from
/// what is asked.
enum ApprovalText {
    static func subjectLines(_ subject: PromptSubject) -> [String] {
        switch subject {
        case let .value(access, _):
            return ["Item: \(clean(access.itemTitle))", "Field: \(clean(access.fieldLabel))"]
        case let .run(run):
            var lines = [
                "Command: \(clean(run.executablePath))",
                "In: \(clean(run.workingDirectory))"
            ]
            let names = run.variables.map(\.name).sorted()
            if !names.isEmpty { lines.append("Variables: \(clean(names.joined(separator: ", ")))") }
            return lines
        case .metadata, .pathScan, .sshSign:
            return []
        case let .stagedScan(repository):
            return ["Repository: \(clean(repository))"]
        }
    }

    static func note(_ note: PromptNote) -> String {
        switch note {
        case .environmentReadableBySameUser:
            "Other programs running as you can read the variables this command receives."
        case .forwardingUnknown:
            "The client did not say whether this connection is forwarded from another machine."
        case .unrecognizedData:
            "PassStore does not recognise what is being signed."
        case .terminalWithoutApplication:
            "The terminal has no app above it (for example a tmux or screen session)."
        case .requesterNotAttested:
            "The requester's code signature is not vouched for by Apple or a developer team."
        }
    }

    static func clean(_ text: String) -> String {
        String(String.UnicodeScalarView(text.unicodeScalars.map { scalar in
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator: "\u{FFFD}"
            default: scalar
            }
        }))
    }
}
