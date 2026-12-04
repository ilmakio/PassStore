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
                }
            }

            // The app the request is attributed to, verified by its signature and as a running
            // app: apart from, and above, anything the requester named.
            if let app = prompt.requester.application {
                HStack(alignment: .top, spacing: VaultSpacing.s) {
                    Image(nsImage: ApprovalText.icon(forBundleAt: app.bundlePath))
                        .resizable()
                        .frame(width: 20, height: 20)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: VaultSpacing.hair) {
                        Text("From \(app.name)").font(.vaultRowTitle)
                        Text(app.bundlePath).font(.vaultValueSmall).foregroundStyle(.secondary)
                        Text(app.signer).font(.vaultFootnote).foregroundStyle(.secondary)
                    }
                }
                .padding(VaultSpacing.s)
                .background(VaultChrome.mutedFill, in: RoundedRectangle(cornerRadius: VaultRadius.control, style: .continuous))
            } else {
                VaultNote(text: "No verified app is above this request.", tone: .warning)
            }

            // Every process, full path, requester first; a long middle folded behind a
            // disclosure, never cut.
            VStack(alignment: .leading, spacing: VaultSpacing.hair) {
                ForEach(Array(prompt.requester.processes.enumerated()), id: \.offset) { index, process in
                    if index == prompt.requester.processes.count - 1, !prompt.requester.collapsedProcesses.isEmpty {
                        DisclosureGroup("\(prompt.requester.collapsedProcesses.count) more processes") {
                            ForEach(Array(prompt.requester.collapsedProcesses.enumerated()), id: \.offset) { _, hidden in
                                ApprovalText.isolatedLine("\(hidden.path) (pid \(hidden.pid))")
                            }
                        }
                        .font(.vaultFootnote)
                    }
                    ApprovalText.isolatedLine("\(index == 0 ? "Requester" : "Parent"): \(process.path) (pid \(process.pid))")
                }
            }
            .font(.vaultValueSmall)
            .foregroundStyle(.secondary)

            let lines = ApprovalText.subjectLines(prompt.subject) + model.extraLines.map(ApprovalText.clean)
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

            // The whole command, one argument per line: the headline above is shortened, and
            // a window binds to exactly this.
            if case let .run(run) = prompt.subject {
                let command = ApprovalText.commandLines(run)
                ScrollView {
                    VStack(alignment: .leading, spacing: VaultSpacing.hair) {
                        ForEach(Array(command.lines.enumerated()), id: \.offset) { _, line in
                            ApprovalText.isolatedLine(line)
                                .font(.vaultValueSmall)
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        // Allow is enabled once this has been scrolled into view.
                        Color.clear
                            .frame(height: 1)
                            .onScrollVisibilityChange { visible in
                                if visible { model.hasSeenEndOfCommand = true }
                            }
                    }
                }
                .frame(maxHeight: ApprovalText.commandViewportHeight)
                .environment(\.layoutDirection, .leftToRight)
                if model.requiresScrollingToEnd {
                    VaultNote(text: "Scroll to see the whole command. It can only be allowed once, after its end has been on screen.", tone: .warning)
                }
                if command.withholdsWindow {
                    VaultNote(
                        text: command.isTruncated
                            ? "The command is too long to show in full, so it can only be allowed once."
                            : "The command contains characters PassStore had to spell out, so it can only be allowed once.",
                        tone: .warning
                    )
                }
            }

            VStack(alignment: .leading, spacing: VaultSpacing.hair) {
                Text("Requester's signature: " + ApprovalText.clean(prompt.requester.identityLine))
                ForEach(Array(prompt.requester.details.filter { !$0.hasPrefix("Requester:") && !$0.hasPrefix("Parent:") && !$0.hasPrefix("App:") }.enumerated()), id: \.offset) { _, line in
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
                if let offer = model.windowOffer {
                    Button(offer.label) { model.choose(.allowForWindow) }
                        .buttonStyle(VaultButtonStyle(.secondary))
                        .help(ApprovalText.windowScopeNote(prompt.subject))
                        .disabled(!model.canAllow)
                }
                Button("Allow Once") { model.choose(.allowOnce) }
                    .buttonStyle(VaultButtonStyle(.primary))
                    .keyboardShortcut(.defaultAction)
                    .disabled(!model.canAllow)
            }
            .disabled(isAuthenticating)
            if model.windowOffer != nil, case .run = prompt.subject {
                Text(ApprovalText.windowScopeNote(prompt.subject))
                    .font(.vaultFootnote)
                    .foregroundStyle(.secondary)
            }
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
nonisolated enum ApprovalText {
    static func subjectLines(_ subject: PromptSubject) -> [String] {
        switch subject {
        case let .value(access, _):
            return ["Item: \(clean(access.itemTitle))", "Field: \(clean(access.fieldLabel))"]
        case let .run(run):
            var lines = [
                "Program: \(visible(run.executablePath))",
                "In: \(visible(run.workingDirectory))"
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

    // MARK: Showing a command exactly

    /// Arguments shown before the list is cut.
    static let maximumShownArguments = 100
    /// Characters of one argument's visible form shown before it is cut.
    static let maximumShownArgumentLength = 1_000
    /// The command as the panel shows it: every argument on its own line (`[0] npm`), each as
    /// `visibleArgument` renders it.
    struct CommandLines: Equatable {
        var lines: [String]
        /// Something was left out (too many arguments, an argument too long).
        var isTruncated: Bool
        /// Something had to be spelled out that a person would not type (an invisible or
        /// blank-looking character, a long run of one character).
        var isSuspicious: Bool
        /// Either: the panel says so, and no window is offered.
        var withholdsWindow: Bool { isTruncated || isSuspicious }
    }

    static func commandLines(_ run: RunAccess) -> CommandLines {
        var result = CommandLines(lines: [], isTruncated: false, isSuspicious: false)
        for text in [run.executablePath, run.workingDirectory] where visibleArgument(text).isSuspicious {
            result.isSuspicious = true
        }
        for (index, argument) in run.arguments.prefix(maximumShownArguments).enumerated() {
            let rendered = visibleArgument(argument)
            var shown = rendered.text
            if rendered.isSuspicious { result.isSuspicious = true }
            if shown.count > maximumShownArgumentLength {
                shown = String(shown.prefix(maximumShownArgumentLength)) + " … (cut)"
                result.isTruncated = true
            }
            result.lines.append("[\(index)] \(shown)")
        }
        if run.arguments.count > maximumShownArguments {
            let hidden = run.arguments.count - maximumShownArguments
            result.lines.append("… \(hidden) more argument\(hidden == 1 ? "" : "s") not shown")
            result.isTruncated = true
        }
        return result
    }

    /// Whether the prompt for `subject` must not offer a window.
    // MARK: The scroll rule

    /// The height of the command list in the panel.
    static let commandViewportHeight: CGFloat = 180
    /// Lines of `vaultValueSmall` that fit in it, and characters per line at the panel's width
    /// (monospaced caption, ~7 pt a character, ~14 pt a line, 400 pt of text).
    static let visibleCommandLines = 12
    static let charactersPerCommandLine = 56

    /// Whether `lines` fit the command list without scrolling, counting wrapped lines. A pure
    /// layout estimate on the conservative side: what does not fit gets no window, a warning,
    /// and Allow only after its end has been on screen.
    static func commandFits(_ lines: [String]) -> Bool {
        var used = 0
        for line in lines {
            used += max(1, (line.count + charactersPerCommandLine - 1) / charactersPerCommandLine)
            if used > visibleCommandLines { return false }
        }
        return true
    }

    /// What an "Allow for N min" window covers for `run`.
    static func windowScopeNote(_ subject: PromptSubject) -> String {
        guard case .run = subject else { return "" }
        return "The window covers only this exact command, environment and program file, in this terminal. Files the program reads (a Makefile, package.json, sources) are not covered."
    }

    /// A line forced left to right and isolated, so text inside it cannot reorder what is
    /// around it (right-to-left letters are spelled out anyway: `VisibleText`).
    static func isolatedLine(_ text: String) -> some View {
        Text("\u{2066}" + text + "\u{2069}")
            .environment(\.layoutDirection, .leftToRight)
    }

    /// The app's icon, from the workspace (cheap; a blank image if it cannot be read).
    @MainActor
    static func icon(forBundleAt path: String) -> NSImage {
        let unquoted = path.hasPrefix("'") && path.hasSuffix("'") ? String(path.dropFirst().dropLast()) : path
        let expanded = (unquoted as NSString).expandingTildeInPath
        return NSWorkspace.shared.icon(forFile: expanded)
    }

    static func withholdsWindow(_ subject: PromptSubject) -> Bool {
        guard case let .run(run) = subject else { return false }
        return commandLines(run).withholdsWindow
    }

    static func visible(_ argument: String) -> String {
        visibleArgument(argument).text
    }

    /// The shared default-deny rendering (`VisibleText` in PassStoreIPC), used for argv,
    /// paths and every process name in the requester chain.
    static func visibleArgument(_ argument: String) -> (text: String, isSuspicious: Bool) {
        let rendering = VisibleText.render(argument)
        return (rendering.text, rendering.isSuspicious)
    }

    static func isShownAsItself(_ scalar: Unicode.Scalar) -> Bool {
        VisibleText.isShownAsItself(scalar)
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
