import PassStoreIPC
import PassStoreRefs

public enum Shell: String, CaseIterable, Hashable, Sendable {
    case zsh, bash, fish
}

/// `run`, as given on the command line. The executable is resolved later, against the PATH.
public struct RunInvocation: Hashable, Sendable {
    public var workspace: String?
    public var noWorkspace: Bool?
    public var environment: String?
    public var items: [String] = []
    public var variables: [VariableRequest] = []
    public var noOverride = false
    public var allowReserved = false
    public var includeArchived = false
    /// The command and its arguments, as typed. Never empty.
    public var command: [String]

    public init(command: [String]) {
        self.command = command
    }

    /// The request for the app, once `command[0]` has been resolved to `executablePath`.
    public func request(executablePath: String, workingDirectory: String) -> RunRequest {
        RunRequest(
            workspace: workspace,
            noWorkspace: noWorkspace,
            environment: environment,
            items: items.isEmpty ? nil : items,
            variables: variables.isEmpty ? nil : variables,
            executablePath: executablePath,
            arguments: command,
            workingDirectory: workingDirectory,
            includeArchived: includeArchived ? true : nil,
            allowReserved: allowReserved ? true : nil
        )
    }

    /// The names `--var` asked for.
    public var explicitNames: Set<String> { Set(variables.map(\.name)) }

    /// Whether `.env` items are selected (`--workspace`, `--env`, `--item`). Without them, the
    /// app may send exactly the `--var` names and nothing else.
    public var selectsEnvItems: Bool {
        workspace != nil || noWorkspace == true || environment != nil || !items.isEmpty
    }
}

/// A fully parsed and checked invocation.
public enum Command: Hashable, Sendable {
    /// No arguments at all: the overview on stderr, exit 2.
    case overview
    case help(topic: String?)
    case version
    case status
    case list(ListRequest, json: Bool)
    case get(ValueRequest, reveal: Bool, json: Bool)
    case copy(ValueRequest)
    case run(RunInvocation)
    case scanStaged(strict: Bool)
    case scanPaths([String])
    case install(directory: String?, force: Bool)
    case uninstall(directory: String?)
    case completions(Shell)
}

public enum CommandParser {
    /// Parses `arguments` (without `argv[0]`).
    public static func parse(_ arguments: [String]) throws(CLIFailure) -> Command {
        guard let first = arguments.first else { return .overview }
        let rest = Array(arguments.dropFirst())
        switch first {
        case "--version":
            guard rest.isEmpty else { throw .usage("--version takes no arguments.") }
            return .version
        case "-h", "--help":
            return try help(rest)
        default:
            break
        }
        guard let verb = Verbs.named(first) else {
            throw .usage("Unknown command '\(TerminalText.clean(first, limit: 60))'.")
        }
        if verb.name == "help" { return try help(rest) }

        let parsed = try ArgumentParser.parse(rest, for: verb)
        if parsed.helpRequested { return .help(topic: verb.name) }

        switch verb.name {
        case "status":
            return .status
        case "list":
            let selection = try selection(parsed, verb: verb)
            return .list(
                ListRequest(
                    workspace: selection.workspace,
                    noWorkspace: selection.noWorkspace,
                    environment: selection.environment,
                    includeArchived: parsed.has("include-archived") ? true : nil
                ),
                json: parsed.has("json")
            )
        case "get":
            return .get(try valueRequest(parsed, verb: verb), reveal: parsed.has("reveal"), json: parsed.has("json"))
        case "copy":
            return .copy(try valueRequest(parsed, verb: verb))
        case "run":
            return .run(try runInvocation(parsed, verb: verb))
        case "scan":
            return try scan(parsed, verb: verb)
        case "install":
            return .install(directory: try directory(parsed, verb: verb), force: parsed.has("force"))
        case "uninstall":
            return .uninstall(directory: try directory(parsed, verb: verb))
        case "completions":
            guard parsed.positionals.count == 1, let shell = Shell(rawValue: parsed.positionals[0]) else {
                throw .usage("Name one shell: zsh, bash or fish.", verb: verb.name)
            }
            return .completions(shell)
        default:
            throw CLIFailure(.internalError, "Unhandled command \(verb.name).")
        }
    }

    private static func help(_ rest: [String]) throws(CLIFailure) -> Command {
        guard rest.count <= 1 else { throw .usage("help takes at most one topic.", verb: "help") }
        guard let topic = rest.first else { return .help(topic: nil) }
        if topic == "-h" || topic == "--help" { return .help(topic: "help") }
        guard Verbs.named(topic) != nil || Verbs.topics.contains(topic) else {
            throw .usage("No help for '\(TerminalText.clean(topic, limit: 60))'.", verb: "help")
        }
        return .help(topic: topic)
    }

    // MARK: Pieces

    struct Selection: Hashable {
        var workspace: String?
        var noWorkspace: Bool?
        var environment: String?
    }

    /// `--workspace` and `--env`: `-` is "no workspace" and "any environment".
    static func selection(_ parsed: ParsedArguments, verb: VerbSpec) throws(CLIFailure) -> Selection {
        var selection = Selection()
        if let workspace = parsed.value("workspace") {
            if workspace == ReferenceParser.sentinel {
                selection.noWorkspace = true
            } else {
                selection.workspace = try checked(workspace, as: .workspace, option: "workspace", verb: verb)
            }
        }
        if let environment = parsed.value("env"), environment != ReferenceParser.sentinel {
            selection.environment = try checked(environment, as: .environment, option: "env", verb: verb)
        }
        return selection
    }

    static func checked(_ value: String, as segment: ReferenceSegment, option: String, verb: VerbSpec) throws(CLIFailure) -> String {
        do {
            return try ReferenceParser.validatedFlag(value, as: segment)
        } catch {
            throw .usage("--\(option): \(error.description)", verb: verb.name)
        }
    }

    /// `get`/`copy`: a `ps://` reference, or `--item` with optional `--workspace`, `--env`,
    /// `--field`, but not both.
    static func valueRequest(_ parsed: ParsedArguments, verb: VerbSpec) throws(CLIFailure) -> ValueRequest {
        let usesFlags = ["workspace", "env", "item", "field"].contains { parsed.values[$0] != nil }
        let reference: ItemReference
        switch (parsed.positionals.count, usesFlags) {
        case (1, false):
            reference = try parseReference(parsed.positionals[0], verb: verb)
        case (0, true):
            guard let item = parsed.value("item") else {
                throw .usage("Name the item with --item, or give a ps:// reference.", verb: verb.name)
            }
            do {
                reference = try ReferenceParser.reference(
                    workspace: parsed.value("workspace"),
                    environment: parsed.value("env"),
                    item: item,
                    field: parsed.value("field")
                )
            } catch {
                throw .usage(error.description, verb: verb.name)
            }
        case (0, false):
            throw .usage("Name a value: a ps:// reference, or --item with --workspace, --env and --field.", verb: verb.name)
        case (_, true):
            throw .usage("Give either a ps:// reference or the --workspace/--env/--item/--field flags, not both.", verb: verb.name)
        default:
            throw .usage("'\(verb.name)' takes one reference.", verb: verb.name)
        }
        return ValueRequest(reference: WireReference(reference), includeArchived: parsed.has("include-archived") ? true : nil)
    }

    static func parseReference(_ text: String, verb: VerbSpec) throws(CLIFailure) -> ItemReference {
        do {
            return try ReferenceParser.parse(text)
        } catch {
            throw .usage("Invalid reference: \(error.description)", verb: verb.name)
        }
    }

    static func runInvocation(_ parsed: ParsedArguments, verb: VerbSpec) throws(CLIFailure) -> RunInvocation {
        guard let command = parsed.command, let program = command.first, !program.isEmpty else {
            throw .usage("Name the command to run, after --.", verb: verb.name)
        }
        var invocation = RunInvocation(command: command)
        let selection = try selection(parsed, verb: verb)
        invocation.workspace = selection.workspace
        invocation.noWorkspace = selection.noWorkspace
        invocation.environment = selection.environment
        for item in parsed.all("item") {
            invocation.items.append(try checked(item, as: .item, option: "item", verb: verb))
        }
        invocation.noOverride = parsed.has("no-override")
        invocation.allowReserved = parsed.has("allow-reserved")
        invocation.includeArchived = parsed.has("include-archived")

        var names: Set<String> = []
        for assignment in parsed.all("var") {
            guard let equals = assignment.firstIndex(of: "=") else {
                throw .usage("--var takes NAME=REF (got no =).", verb: verb.name)
            }
            let name = String(assignment[..<equals])
            let referenceText = String(assignment[assignment.index(after: equals)...])
            guard VariableName.isValid(name) else {
                throw .usage("--var: '\(TerminalText.clean(name, limit: 60))' is not a valid variable name (letters, digits and _, not starting with a digit).", verb: verb.name)
            }
            guard names.insert(name).inserted else {
                throw .usage("--var \(name) is given more than once.", verb: verb.name)
            }
            if !invocation.allowReserved, VariableName.isReserved(name) {
                throw .usage("\(name) is a reserved variable name; add --allow-reserved to set it.", verb: verb.name)
            }
            let reference = try parseReference(referenceText, verb: verb)
            invocation.variables.append(VariableRequest(name: name, reference: WireReference(reference)))
        }

        guard invocation.selectsEnvItems || !invocation.variables.isEmpty else {
            throw .usage("Say which variables to set: --workspace, --env or --item for .env items, or --var NAME=REF.", verb: verb.name)
        }
        return invocation
    }

    static func scan(_ parsed: ParsedArguments, verb: VerbSpec) throws(CLIFailure) -> Command {
        let staged = parsed.has("staged")
        if parsed.has("strict"), !staged {
            throw .usage("--strict applies only to --staged.", verb: verb.name)
        }
        switch (staged, parsed.positionals.isEmpty) {
        case (true, true): return .scanStaged(strict: parsed.has("strict"))
        case (true, false): throw .usage("Give either --staged or paths, not both.", verb: verb.name)
        case (false, true): throw .usage("Name the files or folders to check, or use --staged.", verb: verb.name)
        case (false, false):
            if parsed.positionals.contains(where: \.isEmpty) { throw .usage("An empty path was given.", verb: verb.name) }
            return .scanPaths(parsed.positionals)
        }
    }

    static func directory(_ parsed: ParsedArguments, verb: VerbSpec) throws(CLIFailure) -> String? {
        guard let directory = parsed.value("dir") else { return nil }
        guard !directory.isEmpty else { throw .usage("--dir needs a directory.", verb: verb.name) }
        return directory
    }
}

/// Environment variable names.
public enum VariableName {
    /// POSIX portable names: a letter or `_`, then letters, digits and `_`.
    public static func isValid(_ name: String) -> Bool {
        guard let first = name.utf8.first, name.utf8.count <= 255 else { return false }
        let isLetter = { (byte: UInt8) in (0x41...0x5A).contains(byte) || (0x61...0x7A).contains(byte) || byte == 0x5F }
        return isLetter(first) && name.utf8.allSatisfy { isLetter($0) || (0x30...0x39).contains($0) }
    }

    /// Names `run` will not set from the vault unless the person names them with
    /// `--var NAME=REF --allow-reserved`. Each one changes how a program, a shell or a loader
    /// starts, or where it looks for code: setting it from an item would let whoever controls
    /// the item run code in the command.
    ///
    /// The app's own list (`ReservedVariableNames` in PassStorePolicy) is a subset; the tool,
    /// which sets the environment, enforces this one.
    public static let reservedExact: Set<String> = [
        // Search paths and the shell.
        "PATH", "IFS", "SHELL", "HOME", "TMPDIR", "ZDOTDIR", "BASH_ENV", "ENV", "PS4", "SHELLOPTS", "BASHOPTS", "PROMPT_COMMAND",
        // Language runtimes that load code named in a variable.
        "NODE_OPTIONS", "NODE_PATH", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PERL5OPT", "PERL5LIB", "PERLLIB",
        "RUBYOPT", "RUBYLIB", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS",
        // git and ssh, which start other programs.
        "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "GIT_ASKPASS", "SSH_ASKPASS", "GIT_EDITOR", "GIT_PAGER", "GIT_EXTERNAL_DIFF",
        "GIT_PROXY_COMMAND", "GIT_CONFIG",
    ]
    public static let reservedPrefixes: [String] = ["DYLD_", "LD_", "GIT_CONFIG_", "PASSSTORE_"]

    public static func isReserved(_ name: String) -> Bool {
        reservedExact.contains(name) || reservedPrefixes.contains { name.hasPrefix($0) }
    }
}
