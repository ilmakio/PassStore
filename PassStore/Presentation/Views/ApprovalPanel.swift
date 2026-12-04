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
                            Text(line)
                                .font(.vaultValueSmall)
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                .frame(maxHeight: 180)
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
                if let offer = model.windowOffer {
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
    /// A run of one character longer than this is shown counted (`⟨900 × U+2800⟩`).
    static let collapsedRunLength = 4
    /// A collapsed run at least this long is suspicious: no window.
    static let suspiciousRunLength = 16
    /// Combining marks shown on one base character; more are spelled out.
    static let maximumCombiningMarks = 2

    /// Characters that draw nothing although their category is "printable": braille blank,
    /// Hangul fillers, and the like. Spelled out, and suspicious.
    static let blankLookingScalars: Set<UInt32> = [0x2800, 0x3164, 0x115F, 0x1160, 0xFFA0, 0x1D159, 0x17B4, 0x17B5]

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
    static func withholdsWindow(_ subject: PromptSubject) -> Bool {
        guard case let .run(run) = subject else { return false }
        return commandLines(run).withholdsWindow
    }

    static func visible(_ argument: String) -> String {
        visibleArgument(argument).text
    }

    /// One argument as it can be read unambiguously, nothing drawing blank. A pure function.
    ///
    /// - Bare when it is only ASCII letters, digits and `-_./:=@%+,`; otherwise in single
    ///   quotes (`'\''` for a quote).
    /// - Default-deny: a character outside printable ASCII is shown as itself only if it is a
    ///   letter, digit, punctuation or symbol (Unicode general categories L, N, P, S), is not a
    ///   default-ignorable code point and is not known to draw blank (`blankLookingScalars`).
    ///   Anything else — control, format (bidirectional), non-ASCII space, private use,
    ///   unassigned, default-ignorable, blank-looking — reads `⟨U+XXXX⟩`. Combining marks are
    ///   shown up to `maximumCombiningMarks` per base, then spelled out.
    /// - A tab reads `⟨tab⟩`, a line break `⟨newline⟩`, a run of spaces `⟨N spaces⟩`, and any
    ///   other run of one character longer than `collapsedRunLength` `⟨N × c⟩`.
    /// - `⟨`, `⟩` and `×` are themselves spelled out, so the notation cannot be forged.
    ///
    /// `isSuspicious` is set by anything spelled out as a code point and by any run of
    /// `suspiciousRunLength` or more. Look-alike letters from other scripts cannot be caught
    /// this way and are not: they draw as themselves, never as blank.
    static func visibleArgument(_ argument: String) -> (text: String, isSuspicious: Bool) {
        let plain = !argument.isEmpty && argument.unicodeScalars.allSatisfy { scalar in
            scalar.isASCII && (CharacterSet.alphanumerics.contains(scalar) || "-_./:=@%+,".unicodeScalars.contains(scalar))
        }
        var suspicious = false
        // Tokens: each scalar's rendering, with runs of one scalar counted.
        var runs: [(scalar: Unicode.Scalar, count: Int)] = []
        for scalar in argument.unicodeScalars {
            if let last = runs.last, last.scalar == scalar {
                runs[runs.count - 1].count += 1
            } else {
                runs.append((scalar, 1))
            }
        }
        if plain, runs.allSatisfy({ $0.count <= collapsedRunLength }) { return (argument, false) }

        var body = ""
        var marksOnBase = 0
        for run in runs {
            let scalar = run.scalar
            let category = scalar.properties.generalCategory
            let isMark = category == .nonspacingMark || category == .enclosingMark || category == .spacingMark
            let token: String
            var tokenIsSuspicious = false
            switch scalar {
            case " ": token = " "
            case "\t": token = "⟨tab⟩"
            case "\n": token = "⟨newline⟩"
            case "'": token = "'\\''"
            case "⟨", "⟩", "×": token = codePoint(scalar)
            default:
                if scalar.isASCII {
                    if scalar.value < 0x20 || scalar.value == 0x7F {
                        token = codePoint(scalar)
                        tokenIsSuspicious = true
                    } else {
                        token = String(Character(scalar))
                    }
                } else if isShownAsItself(scalar) {
                    token = String(Character(scalar))
                } else {
                    token = codePoint(scalar)
                    tokenIsSuspicious = true
                }
            }

            if isMark, !tokenIsSuspicious {
                // Marks stack on the base before them: cap them.
                let allowed = max(0, maximumCombiningMarks - marksOnBase)
                let shown = min(allowed, run.count)
                body += String(repeating: token, count: shown)
                marksOnBase += shown
                if run.count > shown {
                    body += "⟨\(run.count - shown) × \(codePoint(scalar))⟩"
                    suspicious = true
                }
                continue
            }
            marksOnBase = 0
            if tokenIsSuspicious { suspicious = true }

            if scalar == " " {
                body += run.count == 1 ? " " : "⟨\(run.count) spaces⟩"
            } else if run.count > collapsedRunLength {
                body += "⟨\(run.count) × \(token)⟩"
            } else {
                body += String(repeating: token, count: run.count)
            }
            if run.count >= suspiciousRunLength { suspicious = true }
        }
        return ("'" + body + "'", suspicious)
    }

    /// Default-deny allow-list for non-ASCII characters.
    static func isShownAsItself(_ scalar: Unicode.Scalar) -> Bool {
        let properties = scalar.properties
        guard !properties.isDefaultIgnorableCodePoint, !blankLookingScalars.contains(scalar.value),
              !properties.isWhitespace
        else { return false }
        switch properties.generalCategory {
        case .uppercaseLetter, .lowercaseLetter, .titlecaseLetter, .modifierLetter, .otherLetter,
             .decimalNumber, .letterNumber, .otherNumber,
             .connectorPunctuation, .dashPunctuation, .openPunctuation, .closePunctuation,
             .initialPunctuation, .finalPunctuation, .otherPunctuation,
             .mathSymbol, .currencySymbol, .modifierSymbol, .otherSymbol,
             .nonspacingMark, .enclosingMark, .spacingMark:
            return true
        default:
            return false
        }
    }

    private static func codePoint(_ scalar: Unicode.Scalar) -> String {
        "⟨U+" + String(format: "%04X", scalar.value) + "⟩"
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
