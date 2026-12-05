import Foundation
@testable import PassStoreCLI
import PassStoreIPC
import PassStoreRefs
import Testing

private let uuid = UUID(uuidString: "3F2504E0-4F89-11D3-9A0C-0305E82C3301")!

private func parse(_ line: [String]) -> Result<Command, CLIFailure> {
    Result { () throws(CLIFailure) in try CommandParser.parse(line) }
}

@Suite("Argument parsing")
struct ArgumentParsingTests {
    // MARK: Accepted

    static let accepted: [([String], Command)] = [
        ([], .overview),
        (["--version"], .version),
        (["--help"], .help(topic: nil)),
        (["-h"], .help(topic: nil)),
        (["help"], .help(topic: nil)),
        (["help", "run"], .help(topic: "run")),
        (["help", "exit-codes"], .help(topic: "exit-codes")),
        (["help", "references"], .help(topic: "references")),
        (["--help", "get"], .help(topic: "get")),
        (["get", "--help"], .help(topic: "get")),
        (["run", "-h", "--", "ls"], .help(topic: "run")),
        (["status"], .status),
        (["list"], .list(ListRequest(), json: false)),
        (["list", "--json"], .list(ListRequest(), json: true)),
        (["list", "--workspace", "api", "--env=Prod", "--include-archived"],
         .list(ListRequest(workspace: "api", environment: "Prod", includeArchived: true), json: false)),
        (["list", "--workspace", "-"], .list(ListRequest(noWorkspace: true), json: false)),
        (["list", "--env", "-"], .list(ListRequest(), json: false)),
        (["get", "ps://api/Prod/Stripe/secretKey"],
         .get(ValueRequest(reference: WireReference(workspace: "api", environment: "Prod", item: "Stripe", field: "secretKey")), reveal: false, json: false)),
        (["get", "ps://-/-/GitHub", "--reveal", "--json"],
         .get(ValueRequest(reference: WireReference(noWorkspace: true, item: "GitHub")), reveal: true, json: true)),
        (["get", "ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301/totp", "--include-archived"],
         .get(ValueRequest(reference: WireReference(id: uuid, field: "totp"), includeArchived: true), reveal: false, json: false)),
        (["get", "--item", "Stripe", "--workspace", "api", "--env", "Prod", "--field", "secret key"],
         .get(ValueRequest(reference: WireReference(workspace: "api", environment: "Prod", item: "Stripe", field: "secret key")), reveal: false, json: false)),
        // Flags are literal: no percent-decoding, "/" allowed.
        (["get", "--item", "a/b%2F"], .get(ValueRequest(reference: WireReference(item: "a/b%2F")), reveal: false, json: false)),
        (["get", "--workspace", "-", "--item", "x"], .get(ValueRequest(reference: WireReference(noWorkspace: true, item: "x")), reveal: false, json: false)),
        (["get", "ps://a%2Fb/Prod/x%25y"], .get(ValueRequest(reference: WireReference(workspace: "a/b", environment: "Prod", item: "x%y")), reveal: false, json: false)),
        (["copy", "ps://-/-/GitHub/password"], .copy(ValueRequest(reference: WireReference(noWorkspace: true, item: "GitHub", field: "password")))),
        (["scan", "--staged"], .scanStaged(strict: false)),
        (["scan", "--staged", "--strict"], .scanStaged(strict: true)),
        (["scan", ".env", "config/"], .scanPaths([".env", "config/"])),
        (["scan", "--", "--weird-name"], .scanPaths(["--weird-name"])),
        (["install"], .install(directory: nil, force: false)),
        (["install", "--force"], .install(directory: nil, force: true)),
        (["install", "--dir", "/tmp/x"], .install(directory: "/tmp/x", force: false)),
        (["uninstall", "--dir=/tmp/x"], .uninstall(directory: "/tmp/x")),
        (["completions", "zsh"], .completions(.zsh)),
        (["completions", "bash"], .completions(.bash)),
        (["completions", "fish"], .completions(.fish)),
    ]

    @Test(arguments: accepted)
    func accepts(_ line: [String], _ expected: Command) {
        #expect(parse(line) == .success(expected), "\(line)")
    }

    @Test func runForms() throws {
        func run(_ line: [String]) throws -> RunInvocation {
            guard case let .run(invocation) = try CommandParser.parse(line) else { throw CLIFailure(.internalError, "not run") }
            return invocation
        }
        // Options end at "--" or at the first non-option argument; what follows is the command.
        let a = try run(["run", "--workspace", "api", "--env", "Dev", "--", "npm", "start", "--port", "3000"])
        #expect(a.workspace == "api")
        #expect(a.environment == "Dev")
        #expect(a.command == ["npm", "start", "--port", "3000"])

        let b = try run(["run", "--env", "Dev", "npm", "start", "--workspace", "x"])
        #expect(b.command == ["npm", "start", "--workspace", "x"])
        #expect(b.workspace == nil)

        let c = try run([
            "run", "--item", "api.env", "--item", "db.env", "--var", "STRIPE_KEY=ps://api/Prod/Stripe/secretKey",
            "--var=OTP=ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301/totp", "--no-override", "--include-archived", "--", "./deploy.sh",
        ])
        #expect(c.items == ["api.env", "db.env"])
        #expect(c.variables == [
            VariableRequest(name: "STRIPE_KEY", reference: WireReference(workspace: "api", environment: "Prod", item: "Stripe", field: "secretKey")),
            VariableRequest(name: "OTP", reference: WireReference(id: uuid, field: "totp")),
        ])
        #expect(c.noOverride && c.includeArchived && !c.allowReserved)

        let d = try run(["run", "--allow-reserved", "--var", "PATH=ps://-/-/p", "--", "x"])
        #expect(d.allowReserved)
        #expect(d.variables.map(\.name) == ["PATH"])

        // A value is the next argument even when it looks like an option.
        let e = try run(["run", "--workspace", "-", "--", "x"])
        #expect(e.noWorkspace == true && e.workspace == nil)
        // A "--" after the command belongs to the command.
        let f = try run(["run", "--env", "Dev", "--", "a", "--", "b"])
        #expect(f.command == ["a", "--", "b"])
    }

    // MARK: Rejected

    static let rejected: [([String], String)] = [
        (["frobnicate"], "Unknown command"),
        (["--version", "x"], "--version takes no arguments"),
        (["help", "nope"], "No help for"),
        (["help", "run", "get"], "at most one topic"),
        (["status", "extra"], "takes no arguments"),
        (["status", "--json"], "Unknown option --json"),
        (["list", "--workspace"], "--workspace needs a value"),
        (["list", "--workspace", "a", "--workspace", "b"], "more than once"),
        (["list", "--json=yes"], "takes no value"),
        (["list", "-x"], "Unknown option -x"),
        (["list", "--workspace", "   "], "only whitespace"),
        (["list", "--env", "a\u{7}"], "control character"),
        (["get"], "Name a value"),
        (["get", "ps://a/b"], "no item segment"),
        (["get", "https://x"], "start with ps://"),
        (["get", "ps://id/not-a-uuid"], "not a UUID"),
        (["get", "ps://a/b/c", "ps://a/b/d"], "takes one reference"),
        (["get", "ps://a/b/c", "--field", "x"], "not both"),
        (["get", "--workspace", "a"], "Name the item with --item"),
        (["get", "--item", ""], "is empty"),
        (["copy", "--reveal", "ps://a/b/c"], "Unknown option --reveal"),
        (["run"], "Name the command to run"),
        (["run", "--env", "Dev"], "Name the command to run"),
        (["run", "--env", "Dev", "--"], "Name the command to run"),
        (["run", "--", "ls"], "Say which variables to set"),
        (["run", "--var", "X", "--", "ls"], "takes NAME=REF"),
        (["run", "--var", "1X=ps://a/b/c", "--", "ls"], "not a valid variable name"),
        (["run", "--var", "A-B=ps://a/b/c", "--", "ls"], "not a valid variable name"),
        (["run", "--var", "=ps://a/b/c", "--", "ls"], "not a valid variable name"),
        (["run", "--var", "X=ps://a/b/c", "--var", "X=ps://a/b/d", "--", "ls"], "more than once"),
        (["run", "--var", "X=a/b/c", "--", "ls"], "start with ps://"),
        (["run", "--var", "DYLD_INSERT_LIBRARIES=ps://a/b/c", "--", "ls"], "reserved"),
        (["run", "--var", "PASSSTORE_X=ps://a/b/c", "--", "ls"], "reserved"),
        (["run", "--item", "  ", "--", "ls"], "only whitespace"),
        (["scan"], "Name the files"),
        (["scan", "--strict"], "--strict applies only to --staged"),
        (["scan", "--staged", "file"], "not both"),
        (["scan", ""], "empty path"),
        (["install", "--dir"], "needs a value"),
        (["install", "--dir", ""], "needs a directory"),
        (["install", "x"], "takes no arguments"),
        (["completions"], "Name one shell"),
        (["completions", "powershell"], "Name one shell"),
        (["completions", "zsh", "bash"], "Name one shell"),
    ]

    @Test(arguments: rejected)
    func rejects(_ line: [String], _ fragment: String) {
        switch parse(line) {
        case let .success(command):
            Issue.record("\(line) parsed as \(command)")
        case let .failure(failure):
            #expect(failure.exitCode == .usage, "\(line)")
            #expect(failure.message.contains(fragment), "\(line): \(failure.message)")
            #expect(failure.details.last?.hasPrefix("Run 'passstore help") == true)
        }
    }

    @Test func everyVerbHasHelpAndParsesHelpFlag() {
        for verb in Verbs.all {
            #expect(HelpText.text(for: verb.name)?.contains(verb.summary) == true)
            #expect(parse([verb.name, "--help"]) == .success(.help(topic: verb.name)))
        }
        for topic in Verbs.topics {
            #expect(HelpText.text(for: topic) != nil)
        }
    }

    @Test func overviewNamesEveryVerb() {
        let overview = HelpText.overview()
        for verb in Verbs.all { #expect(overview.contains("  \(verb.name) ")) }
    }

    @Test func exitCodeHelpListsEveryCode() {
        let text = HelpText.text(for: "exit-codes") ?? ""
        for code in ExitCode.allCases {
            #expect(text.contains("  \(code.rawValue) "), "exit code \(code.rawValue) is not documented")
        }
    }

    @Test func messagesNeverEchoControlCharacters() {
        guard case let .failure(failure) = parse(["list", "--\u{1B}[2J"]) else {
            Issue.record("accepted")
            return
        }
        #expect(!failure.message.unicodeScalars.contains("\u{1B}"))
    }
}

@Suite("Requests built from the command line")
struct RequestMappingTests {
    @Test func referenceAndFlagFormsMeanTheSame() throws {
        let pairs: [([String], [String])] = [
            (["get", "ps://api/Prod/Stripe/secretKey"], ["get", "--workspace", "api", "--env", "Prod", "--item", "Stripe", "--field", "secretKey"]),
            (["get", "ps://-/-/GitHub"], ["get", "--workspace", "-", "--env", "-", "--item", "GitHub"]),
            (["get", "ps://-/Dev/GitHub"], ["get", "--workspace", "-", "--env", "Dev", "--item", "GitHub"]),
            (["get", "ps://a%2Fb/Prod/x%25y/f%20g"], ["get", "--workspace", "a/b", "--env", "Prod", "--item", "x%y", "--field", "f g"]),
        ]
        for (uri, flags) in pairs {
            #expect(try CommandParser.parse(uri) == CommandParser.parse(flags), "\(uri) vs \(flags)")
        }
    }

    @Test func flagsWithoutWorkspaceMeanAnyWorkspace() throws {
        // Only the flag form can say "any workspace"; it travels as an absent workspace.
        guard case let .get(request, _, _) = try CommandParser.parse(["get", "--item", "Stripe"]) else {
            Issue.record("not get")
            return
        }
        #expect(request.reference == WireReference(item: "Stripe"))
        #expect(try request.reference.itemReference() == .path(workspace: .any, environment: .any, item: "Stripe"))
    }

    @Test func requestsPassTheAppsValidation() throws {
        let lines: [[String]] = [
            ["list", "--workspace", "api", "--env", "Prod", "--include-archived"],
            ["list", "--workspace", "-"],
            ["get", "ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301/totp"],
            ["copy", "--item", "GitHub", "--field", "password"],
        ]
        for line in lines {
            let message: ClientMessage
            switch try CommandParser.parse(line) {
            case let .list(request, _): message = .list(request)
            case let .get(request, _, _): message = .get(request)
            case let .copy(request): message = .copy(request)
            default: Issue.record("unexpected"); continue
            }
            #expect(throws: Never.self) { try MessageValidator.validate(message) }
        }
    }

    @Test func runRequest() throws {
        guard case let .run(invocation) = try CommandParser.parse([
            "run", "--workspace", "-", "--env", "Prod", "--item", "api.env",
            "--var", "STRIPE_KEY=ps://api/Prod/Stripe/secretKey", "--allow-reserved", "--", "npm", "start",
        ]) else {
            Issue.record("not run")
            return
        }
        let request = invocation.request(executablePath: "/opt/homebrew/bin/npm", workingDirectory: "/Users/x/code/api")
        #expect(request == RunRequest(
            noWorkspace: true,
            environment: "Prod",
            items: ["api.env"],
            variables: [VariableRequest(name: "STRIPE_KEY", reference: WireReference(workspace: "api", environment: "Prod", item: "Stripe", field: "secretKey"))],
            executablePath: "/opt/homebrew/bin/npm",
            arguments: ["npm", "start"],
            workingDirectory: "/Users/x/code/api",
            allowReserved: true
        ))
        #expect(throws: Never.self) { try MessageValidator.validate(.run(request)) }

        // Absent options stay absent on the wire.
        guard case let .run(minimal) = try CommandParser.parse(["run", "--env", "Dev", "--", "make"]) else { return }
        let encoded = String(decoding: try MessageCodec.encode(.run(minimal.request(executablePath: "/usr/bin/make", workingDirectory: "/tmp"))), as: UTF8.self)
        #expect(encoded == #"{"arguments":["make"],"environment":"Dev","executablePath":"/usr/bin/make","type":"run","workingDirectory":"/tmp"}"#)
    }

    @Test func toolReservedNamesAreTheApps() {
        // One list (`ReservedVariableNames`), used by the app and by the tool.
        for name in ReservedVariableNames.exact { #expect(VariableName.isReserved(name)) }
        for prefix in ReservedVariableNames.prefixes { #expect(VariableName.isReserved(prefix + "X")) }
        #expect(!VariableName.isReserved("API_KEY"))
    }

    @Test func runRequestBindsTheEnvironmentAndTheFile() throws {
        guard case let .run(invocation) = try CommandParser.parse(["run", "--env", "Dev", "--", "/bin/ls"]) else {
            Issue.record("not a run")
            return
        }
        let identity = try #require(FileIdentity.of("/bin/ls"))
        let executable = ExecutableIdentity.of("/bin/ls", identity: identity)
        let digest = EnvironmentDigest.digest(of: ["A=1", "B=2"])
        let request = invocation.request(executablePath: "/bin/ls", workingDirectory: "/tmp", environmentDigest: digest, executable: executable)
        #expect(request.environmentDigest == digest)
        #expect(request.executable == executable)
        #expect(executable.inode == identity.inode && executable.size == identity.size)
        // /bin/ls is a signed Mach-O: its cdhash is reported; it is not a script.
        #expect(executable.cdhash?.count == 20 || executable.cdhash?.count == 32)
        #expect(!executable.isScript)
        #expect(throws: Never.self) { try MessageValidator.validate(.run(request)) }

        let directory = try TemporaryDirectory()
        defer { directory.remove() }
        let script = directory.path + "/script"
        try Data("#!/bin/sh\nexit 0\n".utf8).write(to: URL(fileURLWithPath: script))
        let scriptIdentity = ExecutableIdentity.of(script, identity: try #require(FileIdentity.of(script)))
        #expect(scriptIdentity.isScript && scriptIdentity.cdhash == nil)
    }
}
