/// A command-line option, always spelled `--name`. Values are given as `--name value` or
/// `--name=value`.
public struct OptionSpec: Hashable, Sendable {
    public enum Kind: Hashable, Sendable {
        /// Takes no value.
        case flag
        /// Takes one value; giving it twice is an error.
        case value
        /// Takes one value each time; may be given any number of times.
        case repeatable
    }

    /// What a shell should offer as the option's value.
    public enum ValueCompletion: Hashable, Sendable {
        case none
        case directory
    }

    public var name: String
    public var kind: Kind
    /// Shown in help, e.g. `NAME=REF`.
    public var placeholder: String
    public var summary: String
    public var completion: ValueCompletion

    public init(_ name: String, _ kind: Kind, placeholder: String = "", _ summary: String, completion: ValueCompletion = .none) {
        self.name = name
        self.kind = kind
        self.placeholder = placeholder
        self.summary = summary
        self.completion = completion
    }

    /// `--name` or `--name PLACEHOLDER`.
    public var synopsis: String {
        kind == .flag ? "--\(name)" : "--\(name) \(placeholder)"
    }
}

/// What a verb accepts besides options.
public enum PositionalKind: Hashable, Sendable {
    case none
    /// At most one `ps://` reference.
    case reference
    /// Files and directories.
    case paths
    /// `zsh`, `bash` or `fish`.
    case shell
    /// A verb or help topic.
    case topic
    /// A command and its arguments: everything from the first non-option argument, or after
    /// `--`, belongs to the command.
    case command
}

/// The result of parsing one verb's arguments. Only shape is checked here (known options,
/// values present, no repeats); what the values mean is checked when the command is built.
public struct ParsedArguments: Hashable, Sendable {
    public var flags: Set<String> = []
    public var values: [String: [String]] = [:]
    public var positionals: [String] = []
    /// For `.command` verbs: the command to run, if one was given.
    public var command: [String]?
    public var helpRequested = false

    public init() {}

    public func has(_ name: String) -> Bool { flags.contains(name) }
    public func value(_ name: String) -> String? { values[name]?.last }
    public func all(_ name: String) -> [String] { values[name] ?? [] }
}

/// A small, strict parser for one verb's arguments.
///
/// - Options are long only (`--name`); `-h` is the one short option.
/// - `--` ends options. For a `.command` verb, so does the first non-option argument.
/// - A value is always the next argument, even if it starts with `-` (`--workspace -`).
/// - Unknown options, missing values, a value on a flag and a repeated single-value option are
///   usage errors (exit 2). Nothing is guessed.
public enum ArgumentParser {
    public static func parse(_ arguments: [String], for verb: VerbSpec) throws(CLIFailure) -> ParsedArguments {
        var result = ParsedArguments()
        let options = Dictionary(verb.options.map { ($0.name, $0) }, uniquingKeysWith: { first, _ in first })
        var index = 0
        while index < arguments.count {
            let argument = arguments[index]
            index += 1

            if argument == "--" {
                let rest = Array(arguments[index...])
                if verb.positional == .command {
                    result.command = rest
                } else {
                    result.positionals += rest
                }
                break
            }
            if argument == "-h" || argument == "--help" {
                result.helpRequested = true
                continue
            }
            if argument.hasPrefix("--") {
                let body = argument.dropFirst(2)
                let name: String
                var inlineValue: String?
                if let equals = body.firstIndex(of: "=") {
                    name = String(body[..<equals])
                    inlineValue = String(body[body.index(after: equals)...])
                } else {
                    name = String(body)
                }
                guard let spec = options[name] else {
                    throw .usage("Unknown option --\(TerminalText.clean(name, limit: 60)) for '\(verb.name)'.", verb: verb.name)
                }
                switch spec.kind {
                case .flag:
                    guard inlineValue == nil else { throw .usage("--\(name) takes no value.", verb: verb.name) }
                    result.flags.insert(name)
                case .value, .repeatable:
                    let value: String
                    if let inlineValue {
                        value = inlineValue
                    } else {
                        guard index < arguments.count else {
                            throw .usage("--\(name) needs a value (\(spec.placeholder)).", verb: verb.name)
                        }
                        value = arguments[index]
                        index += 1
                    }
                    if spec.kind == .value, result.values[name] != nil {
                        throw .usage("--\(name) is given more than once.", verb: verb.name)
                    }
                    result.values[name, default: []].append(value)
                }
                continue
            }
            if argument.hasPrefix("-"), argument != "-" {
                throw .usage("Unknown option \(TerminalText.clean(argument, limit: 60)) for '\(verb.name)'.", verb: verb.name)
            }
            switch verb.positional {
            case .command:
                result.command = Array(arguments[(index - 1)...])
                index = arguments.count
            case .none:
                throw .usage("'\(verb.name)' takes no arguments (got \"\(TerminalText.clean(argument, limit: 60))\").", verb: verb.name)
            case .reference, .paths, .shell, .topic:
                result.positionals.append(argument)
            }
        }
        return result
    }
}
