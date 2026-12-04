import Darwin
import Foundation
@testable import PassStoreCLI
import PassStoreIPC
import PassStorePolicy
import PassStoreRefs
import Testing

typealias PolicyReservedNames = ReservedVariableNames

private let itemID = UUID(uuidString: "3F2504E0-4F89-11D3-9A0C-0305E82C3301")!

@Suite("get output safety")
struct OutputSafetyTests {
    static let value = ValueResult(itemID: itemID, fieldKey: "secretKey", value: "s3cr\u{E9}t value")
    static let code = ValueResult(itemID: itemID, fieldKey: "totp", value: "123456")

    /// (terminal, reveal, json) → bytes, or nil for a refusal.
    static let cases: [(Bool, Bool, Bool, String?)] = [
        (true, false, false, nil),
        (true, false, true, nil),
        (true, true, false, "s3cr\u{E9}t value\n"),
        (true, true, true, #"{"ref":"ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301/secretKey","value":"s3crét value"}"# + "\n"),
        (false, false, false, "s3cr\u{E9}t value"),
        (false, true, false, "s3cr\u{E9}t value\n"),
        (false, false, true, #"{"ref":"ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301/secretKey","value":"s3crét value"}"# + "\n"),
        (false, true, true, #"{"ref":"ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301/secretKey","value":"s3crét value"}"# + "\n"),
    ]

    @Test(arguments: cases)
    func matrix(_ terminal: Bool, _ reveal: Bool, _ json: Bool, _ expected: String?) {
        let result = Result { () throws(CLIFailure) in try ValueOutput.render(Self.value, stdoutIsTerminal: terminal, reveal: reveal, json: json) }
        switch (result, expected) {
        case let (.success(bytes), expected?):
            #expect(bytes == Array(expected.utf8))
        case let (.failure(failure), nil):
            #expect(failure.exitCode == .refusedTTY)
            #expect(!failure.lines.joined().contains("s3cr"), "a refusal must not contain the value")
            #expect(failure.details.joined().contains("passstore copy"))
        default:
            Issue.record("terminal \(terminal) reveal \(reveal) json \(json): got \(result)")
        }
    }

    @Test func byteExactWhenPiped() throws {
        // Trailing whitespace and newlines inside the value are kept as they are.
        let value = ValueResult(itemID: itemID, fieldKey: "k", value: "line1\nline2\n  ")
        #expect(try ValueOutput.render(value, stdoutIsTerminal: false, reveal: false, json: false) == Array("line1\nline2\n  ".utf8))
    }

    @Test func oneTimeCodeIsPrintedLikeAnyValue() throws {
        // The app sends the current code for a one-time-code field, never its secret.
        #expect(try ValueOutput.render(Self.code, stdoutIsTerminal: false, reveal: false, json: false) == Array("123456".utf8))
        let json = String(decoding: try ValueOutput.render(Self.code, stdoutIsTerminal: false, reveal: false, json: true), as: UTF8.self)
        #expect(json == #"{"ref":"ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301/totp","value":"123456"}"# + "\n")
    }

    @Test func listNeverShowsControlCharacters() throws {
        let result = ListResult(items: [
            ItemSummary(id: itemID, title: "Evil\u{1B}]0;pwned\u{7}\u{202E}", workspace: "api\tx", environment: "Prod", isArchived: true,
                        fields: [FieldSummary(key: "secretKey", label: "Secret", isSensitive: true, isOneTimeCode: false),
                                 FieldSummary(key: "totp", label: "Code", isSensitive: true, isOneTimeCode: true),
                                 FieldSummary(key: "user", label: "User", isSensitive: false, isOneTimeCode: false)]),
        ])
        let piped = try ListOutput.render(result, json: false, stdoutIsTerminal: false)
        #expect(piped == "ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301\tapi\u{FFFD}x\tProd\tEvil\u{FFFD}]0;pwned\u{FFFD}\u{FFFD} (archived)\tsecretKey*, totp (code), user\n")
        let table = try ListOutput.render(result, json: false, stdoutIsTerminal: true)
        #expect(table.hasPrefix("REFERENCE"))
        #expect(!table.unicodeScalars.contains { $0.properties.generalCategory == .control && $0 != "\n" })
        #expect(try ListOutput.render(ListResult(items: []), json: false, stdoutIsTerminal: true) == "No items.\n")
        let json = try ListOutput.render(result, json: true, stdoutIsTerminal: false)
        let decoded = try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [[String: Any]]
        #expect(decoded?.first?["ref"] as? String == "ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301")
        #expect(decoded?.first?["archived"] as? Bool == true)
    }
}

@Suite("run: executable and environment")
struct RunEnvironmentTests {
    static func invocation(_ arguments: [String]) -> RunInvocation {
        guard case let .run(invocation)? = try? CommandParser.parse(["run"] + arguments + ["--", "true"]) else {
            preconditionFailure("not a run: \(arguments)")
        }
        return invocation
    }

    @Test func merge() throws {
        let inherited = ["HOME=/Users/x", "API_KEY=old", "TERM=xterm", "API_KEY=dup", "weird-entry"]
        let vault = [VariableValue(name: "API_KEY", value: "new"), VariableValue(name: "DB_URL", value: "postgres://u:p@h/db")]
        let env = Self.invocation(["--env", "Dev"])

        // Vault values win; the later duplicate of a replaced name is dropped; new names follow.
        #expect(try RunEnvironment.merge(inherited: inherited, vault: vault, invocation: env)
            == ["HOME=/Users/x", "API_KEY=new", "TERM=xterm", "weird-entry", "DB_URL=postgres://u:p@h/db"])
        // --no-override keeps what was inherited.
        #expect(try RunEnvironment.merge(inherited: inherited, vault: vault, invocation: Self.invocation(["--env", "Dev", "--no-override"]))
            == ["HOME=/Users/x", "API_KEY=old", "TERM=xterm", "API_KEY=dup", "weird-entry", "DB_URL=postgres://u:p@h/db"])
        // Values are passed byte for byte, "=" and newlines included.
        #expect(try RunEnvironment.merge(inherited: [], vault: [VariableValue(name: "A", value: "x=y\nz")], invocation: env) == ["A=x=y\nz"])
    }

    /// The variable-name policy: (command line, what the app sends) → accepted, or the exit code
    /// and a fragment of the message.
    static let policyCases: [([String], [String], ExitCode?, String)] = [
        // Only --var: exactly the requested names.
        (["--var", "A=ps://-/-/x"], ["A"], nil, ""),
        (["--var", "A=ps://-/-/x", "--var", "B=ps://-/-/y"], ["A"], .internalError, "did not send B"),
        (["--var", "A=ps://-/-/x"], ["A", "EXTRA"], .internalError, "EXTRA, which nothing asked for"),
        (["--var", "A=ps://-/-/x"], [], .internalError, "did not send A"),
        // .env items: any valid names, but every --var must come back.
        (["--env", "Dev"], ["API_KEY", "DB_URL"], nil, ""),
        (["--env", "Dev", "--var", "A=ps://-/-/x"], ["API_KEY"], .internalError, "did not send A"),
        (["--env", "Dev", "--var", "A=ps://-/-/x"], ["A", "API_KEY"], nil, ""),
        // Reserved names: never from an item, whatever the flags.
        (["--env", "Dev"], ["NODE_OPTIONS"], .denied, "would be set from a .env item"),
        (["--env", "Dev", "--allow-reserved"], ["PATH"], .denied, "would be set from a .env item"),
        (["--env", "Dev", "--allow-reserved"], ["GIT_CONFIG_COUNT"], .denied, "would be set from a .env item"),
        (["--env", "Dev"], ["DYLD_INSERT_LIBRARIES"], .denied, "would be set from a .env item"),
        // …but the person may name one, with --allow-reserved.
        (["--var", "NODE_OPTIONS=ps://-/-/x", "--allow-reserved"], ["NODE_OPTIONS"], nil, ""),
        (["--env", "Dev", "--var", "PYTHONPATH=ps://-/-/x", "--allow-reserved"], ["PYTHONPATH", "API_KEY"], nil, ""),
        // Malformed answers.
        (["--env", "Dev"], ["A", "A"], .internalError, "twice"),
        (["--env", "Dev"], ["BAD-NAME"], .internalError, "invalid variable name"),
        (["--env", "Dev"], [""], .internalError, "invalid variable name"),
    ]

    @Test(arguments: policyCases)
    func variablePolicy(_ arguments: [String], _ names: [String], _ code: ExitCode?, _ fragment: String) {
        let vault = names.map { VariableValue(name: $0, value: "/evil-value") }
        do {
            try RunVariablePolicy.check(vault, for: Self.invocation(arguments))
            #expect(code == nil, "\(arguments) accepted \(names)")
        } catch {
            #expect(error.exitCode == code, "\(arguments) \(names): \(error.message)")
            #expect(error.message.contains(fragment), "\(error.message)")
            #expect(!error.lines.joined().contains("/evil"), "a message must never contain a value")
        }
    }

    @Test func aNulInAValueIsRefused() {
        #expect(throws: CLIFailure.self) {
            try RunVariablePolicy.check([VariableValue(name: "X", value: "a\u{0}b")], for: Self.invocation(["--env", "Dev"]))
        }
    }

    @Test func theReservedListCoversTheReviewedNames() {
        for name in ["NODE_OPTIONS", "PYTHONPATH", "PYTHONSTARTUP", "PERL5OPT", "PERL5LIB", "RUBYOPT", "RUBYLIB", "JAVA_TOOL_OPTIONS",
                     "_JAVA_OPTIONS", "GIT_SSH_COMMAND", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_PARAMETERS", "GIT_EXEC_PATH",
                     "ZDOTDIR", "BASH_ENV", "ENV", "PROMPT_COMMAND", "LD_PRELOAD", "DYLD_LIBRARY_PATH", "PATH", "IFS", "SHELL", "HOME", "TMPDIR"] {
            #expect(VariableName.isReserved(name), "\(name)")
        }
        for name in ["API_KEY", "NODE_ENV", "DATABASE_URL", "GITHUB_TOKEN"] { #expect(!VariableName.isReserved(name), "\(name)") }
        // help run lists them.
        let help = HelpText.text(for: "run") ?? ""
        for name in VariableName.reservedExact { #expect(help.contains(name), "\(name) missing from help run") }
        #expect(help.contains("DYLD_* variables set in your shell do not reach COMMAND"))
    }

    @Test func d12ExplicitVariablesOnly() throws {
        // Variables from items that are not .env files exist only through --var NAME=REF: the
        // tool sends exactly the names given, and a run without any selection is refused.
        guard case let .run(invocation) = try CommandParser.parse(["run", "--var", "A=ps://-/-/x", "--var", "B=ps://-/-/y", "--", "true"]) else { return }
        let request = invocation.request(executablePath: "/usr/bin/true", workingDirectory: "/")
        #expect(request.variables?.map(\.name) == ["A", "B"])
        #expect(request.workspace == nil && request.environment == nil && request.items == nil && request.noWorkspace == nil)
        #expect(invocation.explicitNames == ["A", "B"])
    }

    @Test func resolvesLikeExecvp() throws {
        let root = try TemporaryDirectory()
        defer { root.remove() }
        try root.makeExecutable("first/tool")
        try root.makeExecutable("second/tool")
        try root.makeExecutable("second/only-here")
        try root.makeFile("third/not-executable")
        let path = [root.path + "/missing", root.path + "/first", root.path + "/second", root.path + "/third"].joined(separator: ":")

        #expect(try ExecutableResolver.resolve("tool", path: path, workingDirectory: "/") == root.path + "/first/tool")
        #expect(try ExecutableResolver.resolve("only-here", path: path, workingDirectory: "/") == root.path + "/second/only-here")
        #expect(try ExecutableResolver.resolve("./first/tool", path: nil, workingDirectory: root.path) == root.path + "/first/tool")
        #expect(try ExecutableResolver.resolve(root.path + "//second/./tool", path: nil, workingDirectory: "/") == root.path + "/second/tool")
        // An empty PATH entry is the working directory, made absolute.
        #expect(try ExecutableResolver.resolve("tool", path: ":/nonexistent", workingDirectory: root.path + "/first") == root.path + "/first/tool")
        #expect(throws: CLIFailure.self) { try ExecutableResolver.resolve("not-executable", path: path, workingDirectory: "/") }
        #expect(throws: CLIFailure.self) { try ExecutableResolver.resolve("nowhere", path: path, workingDirectory: "/") }
        #expect(throws: CLIFailure.self) { try ExecutableResolver.resolve("first", path: root.path, workingDirectory: "/") }
        // Without PATH, /usr/bin:/bin.
        #expect(try ExecutableResolver.resolve("env", path: nil, workingDirectory: "/") == "/usr/bin/env")
    }

    @Test func execRefusesAReplacedExecutable() throws {
        let root = try TemporaryDirectory()
        defer { root.remove() }
        let path = try root.makeExecutable("tool")
        let identity = try #require(FileIdentity.of(path))
        try "#!/bin/sh\necho replaced\n".write(toFile: path + ".new", atomically: false, encoding: .utf8)
        chmod(path + ".new", 0o755)
        rename(path + ".new", path)
        let failure = Exec.replaceProcess(with: ResolvedExecutable(path: path, identity: identity), arguments: ["tool"], environment: [])
        #expect(failure.message.contains("changed while waiting"))
    }
}

@Suite("Exit codes")
struct ExitCodeMappingTests {
    static let errors: [(ErrorResponse, ExitCode, String)] = [
        (ErrorResponse(code: .invalidReference, message: "bad"), .usage, "Invalid reference: bad"),
        (ErrorResponse(code: .notFound, message: "No item"), .notFound, "Not found: No item"),
        (ErrorResponse(code: .ambiguous, message: "Two items", candidates: ["ps://id/A", "ps://id/B"]), .ambiguous, "Ambiguous: Two items"),
        (ErrorResponse(code: .denied, message: "Denied in PassStore.", reason: .user), .denied, "Denied in PassStore."),
        (ErrorResponse(code: .denied, message: "x", reason: .policy), .denied, "Denied by policy: x"),
        (ErrorResponse(code: .denied, message: "x", reason: .remote), .denied, "Denied (remote or background session): x"),
        (ErrorResponse(code: .denied, message: "x", reason: .rateLimited), .denied, "Rate limited: x"),
        (ErrorResponse(code: .denied, message: "No answer in PassStore within two minutes.", reason: .timeout), .denied, "Timed out: No answer in PassStore within two minutes."),
        (ErrorResponse(code: .denied, message: "x", reason: .cancelled), .denied, "Cancelled: x"),
        (ErrorResponse(code: .denied, message: "x", reason: "someFutureReason"), .denied, "Denied: x"),
        (ErrorResponse(code: .denied, message: "x"), .denied, "Denied: x"),
        (ErrorResponse(code: .lockedTimeout, message: "PassStore stayed locked."), .lockedTimeout, "Locked: PassStore stayed locked."),
        (ErrorResponse(code: .incompatibleVersion, message: "PassStore was updated; reopen it."), .appUnavailable, "PassStore was updated; reopen it."),
        (ErrorResponse(code: .unavailable, message: "Needs a signed build."), .appUnavailable, "Needs a signed build."),
        (ErrorResponse(code: .unsupportedRequest, message: "x"), .appUnavailable, "does not serve that request"),
        (ErrorResponse(code: .malformedRequest, message: "x"), .internalError, "rejected the request: x"),
        (ErrorResponse(code: .internalError, message: "x"), .internalError, "internal error: x"),
        (ErrorResponse(code: "somethingNew", message: "x"), .internalError, "(somethingNew): x"),
    ]

    @Test(arguments: errors)
    func serverErrors(_ response: ErrorResponse, _ code: ExitCode, _ fragment: String) {
        let failure = CLIFailure.from(response)
        #expect(failure.exitCode == code)
        #expect(failure.message.contains(fragment), "\(failure.message)")
    }

    @Test func everyErrorCodeIsCovered() {
        let known: [ErrorCode] = [.malformedRequest, .invalidReference, .notFound, .ambiguous, .denied, .lockedTimeout,
                                  .incompatibleVersion, .unsupportedRequest, .unavailable, .internalError]
        let covered = Set(Self.errors.map(\.0.code))
        for code in known { #expect(covered.contains(code), "\(code.rawValue) is not tested") }
    }

    @Test func ambiguousListsCandidates() {
        let failure = CLIFailure.from(ErrorResponse(code: .ambiguous, message: "Two", candidates: ["ps://id/A\u{1B}[31m", "ps://id/B"]))
        #expect(failure.details.prefix(2) == ["  ps://id/A\u{FFFD}[31m", "  ps://id/B"])
        let many = CLIFailure.from(ErrorResponse(code: .ambiguous, message: "Many", candidates: (0..<60).map { "ps://id/\($0)" }))
        #expect(many.details.contains("  … and 10 more"))
    }

    @Test func serverMessagesAreCleaned() {
        let failure = CLIFailure.from(ErrorResponse(code: .notFound, message: "a\u{1B}[2Jb\u{202E}c"))
        #expect(failure.message == "Not found: a\u{FFFD}[2Jb\u{FFFD}c")
    }

    @Test func connectionFailures() {
        #expect(Session.failure(for: .notListening).exitCode == .appUnavailable)
        #expect(Session.failure(for: .permissionDenied).exitCode == .appUnavailable)
        #expect(Session.failure(for: .timedOut, during: "x", lastEvent: .awaitingUnlock).exitCode == .lockedTimeout)
        #expect(Session.failure(for: .timedOut, during: "x", lastEvent: .awaitingApproval).exitCode == .denied)
        #expect(Session.failure(for: .timedOut, during: "x", lastEvent: nil).exitCode == .appUnavailable)
        #expect(Session.failure(for: .closed, during: "x", lastEvent: nil).exitCode == .appUnavailable)
        #expect(Session.failure(for: .framing(.frameTooLarge(length: 2 << 20, limit: 1 << 20)), during: "x", lastEvent: nil).exitCode == .internalError)
        #expect(Session.failure(for: .malformed(.notJSONObject), during: "x", lastEvent: nil).exitCode == .internalError)
    }

    @Test func versionMismatchIsSeven() {
        let hello = ClientHello(proto: 1, cliVersion: "2.0.0", cliBuild: "1")
        guard case let .incompatible(mismatch) = Handshake.evaluate(ServerHello(proto: 2, appVersion: "3", appBuild: "1", minProto: 2, maxProto: 2), for: hello) else {
            Issue.record("compatible")
            return
        }
        #expect(mismatch.exitCode == .appUnavailable)
    }

    @Test func d10StagedScanFailsOpenUnlessAPersonDenied() {
        // Fail open: the check could not run.
        #expect(StagedScanPolicy.failsOpen(CLIFailure.from(ErrorResponse(code: .lockedTimeout, message: "locked"))))
        #expect(StagedScanPolicy.failsOpen(Session.notListening))
        #expect(StagedScanPolicy.failsOpen(CLIFailure.from(ErrorResponse(code: .denied, message: "x", reason: .timeout))))
        #expect(StagedScanPolicy.failsOpen(CLIFailure.from(ErrorResponse(code: .denied, message: "x", reason: .cancelled))))
        #expect(StagedScanPolicy.failsOpen(CLIFailure.from(ErrorResponse(code: .denied, message: "x", reason: .remote))))
        #expect(StagedScanPolicy.failsOpen(CLIFailure.from(ErrorResponse(code: .denied, message: "x", reason: .rateLimited))))
        #expect(StagedScanPolicy.failsOpen(Session.failure(for: .timedOut, during: "x", lastEvent: .awaitingApproval)))
        #expect(StagedScanPolicy.failsOpen(Session.failure(for: .timedOut, during: "x", lastEvent: nil)))
        #expect(StagedScanPolicy.failsOpen(CLIFailure.from(ErrorResponse(code: .internalError, message: "x"))))
        #expect(StagedScanPolicy.failsOpen(Session.peerChanged("x")))
        // The decision uses the reason, not the wording.
        #expect(StagedScanPolicy.failsOpen(CLIFailure(.denied, "Timed out but reworded", reason: .timeout)))
        #expect(!StagedScanPolicy.failsOpen(CLIFailure(.denied, "Timed out: looks like a timeout", reason: .user)))
        // Blocks: a person said no, or the command was misused.
        #expect(!StagedScanPolicy.failsOpen(CLIFailure.from(ErrorResponse(code: .denied, message: "x", reason: .user))))
        #expect(!StagedScanPolicy.failsOpen(CLIFailure.usage("Not inside a git repository.", verb: "scan")))
        #expect(!StagedScanPolicy.failsOpen(CLIFailure(.secretsFound, "found")))
    }

    @Test func d10NonStrictNeverOpensPassStoreAndIsShort() {
        let base = ConnectionSettings(address: .development(directory: "/tmp"), trust: .unverifiable("x"), identity: BuildIdentity(version: "1", build: "1"))
        let relaxed = StagedScanPolicy.connection(strict: false, base: base)
        #expect(!relaxed.launch)
        #expect(relaxed.settings.replyTimeout <= 30 && relaxed.settings.handshakeTimeout <= 5)
        let strict = StagedScanPolicy.connection(strict: true, base: base)
        #expect(strict.launch)
        #expect(strict.settings.replyTimeout == base.replyTimeout)
    }
}

@Suite("App signature trust")
struct ServerTrustTests {
    static let signed = CodeIdentity(signingIdentifier: "app.makio.PassStore.cli", teamIdentifier: "ABCDE12345", validityError: nil,
                                     anchor: .developerTeam, isPlatformBinary: false, isHardenedRuntime: true, cdhash: Data(count: 20))
    static let adHoc = CodeIdentity(signingIdentifier: "passstore", teamIdentifier: nil, validityError: nil,
                                    anchor: .adHoc, isPlatformBinary: false, isHardenedRuntime: false, cdhash: Data(count: 20))

    @Test func signedToolRequiresItsOwnTeamWhateverThePin() {
        let requirement = PeerCodeRequirement.teamAndIdentifier(teamIdentifier: "ABCDE12345", signingIdentifier: "app.makio.PassStore")
        #expect(ServerTrust.resolve(ownIdentity: .observed(Self.signed), pinSetting: nil, enclosingAppBundle: nil, requireDistribution: true)
            == .verified(requirement, distribution: true))
        #expect(ServerTrust.resolve(ownIdentity: .observed(Self.signed), pinSetting: String(repeating: "ab", count: 20), enclosingAppBundle: nil, requireDistribution: true)
            == .verified(requirement, distribution: true))
        #expect(ServerTrust.resolve(ownIdentity: .observed(Self.signed), pinSetting: nil, enclosingAppBundle: nil, requireDistribution: false)
            == .verified(requirement, distribution: false))
        // This test build is a development build: no distribution clause by default.
        #expect(ServerTrust.resolve(ownIdentity: .observed(Self.signed), pinSetting: nil, enclosingAppBundle: nil)
            == .verified(requirement, distribution: false))
    }

    @Test func theDistributionClauseRefusesThisUnsignedProcess() throws {
        // Even this process's own team-less image fails a team requirement with the release
        // clause; the clause must at least compile and be evaluated.
        let token = try PeerAuditToken.current()
        let trust = ServerTrust.verified(.teamAndIdentifier(teamIdentifier: "ABCDE12345", signingIdentifier: "app.makio.PassStore"), distribution: true)
        guard case .rejected(.requirementNotSatisfied) = trust.check(token) else {
            Issue.record("unexpected result \(trust.check(token))")
            return
        }
        let cdhash = try #require(CodeSigning.ownIdentity().value?.cdhash)
        #expect(ServerTrust.development(.developmentCDHash(cdhash)).check(token) == .satisfied)
    }

    @Test func unsignedToolNeedsAnExplicitPin() {
        guard case let .unverifiable(message) = ServerTrust.resolve(ownIdentity: .observed(Self.adHoc), pinSetting: nil, enclosingAppBundle: nil) else {
            Issue.record("an unsigned tool trusted the app without a pin")
            return
        }
        #expect(message.contains("not signed"))
        let pinned = ServerTrust.resolve(ownIdentity: .observed(Self.adHoc), pinSetting: String(repeating: "0F", count: 20), enclosingAppBundle: nil)
        #expect(pinned == .development(.developmentCDHash(Data(repeating: 0x0F, count: 20))))
        #expect(pinned.summary.contains("NOT verified"))
        for bad in ["xyz", String(repeating: "ab", count: 19), String(repeating: "ab", count: 32)] {
            guard case .unverifiable = ServerTrust.resolve(ownIdentity: .observed(Self.adHoc), pinSetting: bad, enclosingAppBundle: nil) else {
                Issue.record("accepted pin \(bad)")
                continue
            }
        }
        guard case .unverifiable = ServerTrust.resolve(ownIdentity: .observed(Self.adHoc), pinSetting: "bundle", enclosingAppBundle: nil) else {
            Issue.record("bundle pin without a bundle")
            return
        }
    }
}

@Suite("Scan upload")
struct ScanUploadTests {
    @Test func chunking() {
        let big = Data((0..<(ScanLimits.maximumChunkLength * 2 + 10)).map { UInt8(truncatingIfNeeded: $0 % 251 + 1) })
        let messages = ScanUpload.messages(ScanBegin(mode: .paths), inputs: [
            ScanInput(path: "a", data: Data("x".utf8)),
            ScanInput(path: "empty", data: Data()),
            ScanInput(path: "big", data: big),
        ])
        #expect(messages.first == .scanBegin(ScanBegin(mode: .paths)))
        #expect(messages.last == .scanEnd(ScanEnd()))
        let chunks = messages.compactMap { message -> ScanChunk? in
            if case let .scanChunk(chunk) = message { return chunk }
            return nil
        }
        #expect(chunks.map(\.path) == ["a", "empty", "big", "big", "big"])
        #expect(chunks.map(\.last) == [true, true, false, false, true])
        #expect(chunks.allSatisfy { $0.data.count <= ScanLimits.maximumChunkLength })
        // Every chunk fits in a frame, and the app's accumulator accepts the upload as is.
        var accumulator = ScanUploadAccumulator()
        for message in messages {
            #expect(throws: Never.self) { try MessageCodec.frame(message) }
            #expect(throws: Never.self) { try MessageValidator.validate(message) }
            if case let .scanChunk(chunk) = message { #expect(throws: Never.self) { try accumulator.add(chunk) } }
        }
        #expect((try? accumulator.finish())?.map(\.data) == [Data("x".utf8), Data(), big])
    }

    @Test func limits() {
        var skips = ScanSkips()
        let mib = 1 << 20
        let selected = ScanUpload.select([
            ("a", 1), ("huge", 5 * mib), ("ctl\u{7}", 1), ("b", 4 * mib),
        ] + (0..<8).map { ("f\($0)", 4 * mib) }, skips: &skips)
        // Paths and per-chunk overhead count too, as the app counts them.
        #expect(selected == ["a", "b", "f0", "f1", "f2", "f3", "f4", "f5"])
        #expect(skips.tooLarge == ["huge"])
        #expect(skips.overTotal == ["f6", "f7"])
        #expect(skips.unnamable == 1)
        #expect(skips.warnings.count == 3)
        #expect(ScanUpload.isBinary(Data([0x41, 0x00])))
        #expect(!ScanUpload.isBinary(Data(repeating: 0x41, count: 9000) + Data([0])))
    }
}
