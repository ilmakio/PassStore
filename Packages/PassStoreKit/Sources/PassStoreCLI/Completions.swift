/// Shell completion scripts, generated from `Verbs.all`.
///
/// They complete commands, options, shells, help topics, directories for `--dir`, files for
/// `scan`, and commands after `run --`. They never ask PassStore for workspace or item names:
/// that would need an approval on every Tab.
public enum Completions {
    public static func script(for shell: Shell) -> String {
        switch shell {
        case .zsh: zsh()
        case .bash: bash()
        case .fish: fish()
        }
    }

    // MARK: zsh

    static func zsh() -> String {
        var lines = [
            "#compdef passstore",
            "# zsh completion for passstore. Install with:",
            "#   passstore completions zsh > \"${fpath[1]}/_passstore\"",
            "",
            "_passstore() {",
            "  local curcontext=\"$curcontext\" state line",
            "  local -a commands",
            "  commands=(",
        ]
        for verb in Verbs.all {
            lines.append("    \(zshQuote(verb.name + ":" + verb.summary))")
        }
        lines += [
            "  )",
            "  _arguments -C \\",
            "    '(- *)--version[print the version]' \\",
            "    '(- *)'{-h,--help}'[show help]' \\",
            "    '1: :->command' \\",
            "    '*:: :->arguments' && return",
            "  case $state in",
            "    command)",
            "      _describe -t commands 'passstore command' commands",
            "      ;;",
            "    arguments)",
            "      curcontext=\"${curcontext%:*:*}:passstore-$words[1]:\"",
            "      case $words[1] in",
        ]
        for verb in Verbs.all {
            var specs = ["'(- *)'{-h,--help}'[show help]'"]
            for option in verb.options {
                let repeats = option.kind == .repeatable ? "*" : ""
                let summary = zshDescription(option.summary)
                switch option.kind {
                case .flag:
                    specs.append("'\(repeats)--\(option.name)[\(summary)]'")
                case .value, .repeatable:
                    let action = option.completion == .directory ? "_directories" : ""
                    specs.append("'\(repeats)--\(option.name)=[\(summary)]:\(zshDescription(option.placeholder.lowercased())):\(action)'")
                }
            }
            switch verb.positional {
            case .none:
                break
            case .reference:
                specs.append("'1:reference:'")
            case .paths:
                specs.append("'*:file:_files'")
            case .shell:
                specs.append("'1:shell:(\(Shell.allCases.map(\.rawValue).joined(separator: " ")))'")
            case .topic:
                specs.append("'1:topic:(\((Verbs.all.map(\.name) + Verbs.topics).joined(separator: " ")))'")
            case .command:
                specs.append("'(-)1:command:_command_names -e'")
                specs.append("'(-)*::arguments:_normal'")
            }
            lines.append("        \(verb.name))")
            lines.append("          _arguments -s \\")
            for (index, spec) in specs.enumerated() {
                lines.append("            " + spec + (index == specs.count - 1 ? "" : " \\"))
            }
            lines.append("          ;;")
        }
        lines += [
            "      esac",
            "      ;;",
            "  esac",
            "}",
            "",
            "if [[ $zsh_eval_context[-1] == loadautofunc ]]; then",
            "  _passstore \"$@\"",
            "else",
            "  compdef _passstore passstore",
            "fi",
        ]
        return lines.joined(separator: "\n") + "\n"
    }

    /// Single-quoted for zsh.
    static func zshQuote(_ text: String) -> String {
        "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// Text inside `[...]` or between `:` in an `_arguments` spec, which is itself inside single
    /// quotes: no brackets, colons or quotes.
    static func zshDescription(_ text: String) -> String {
        var result = text
        if result.hasSuffix(".") { result.removeLast() }
        for (character, replacement) in [("[", "("), ("]", ")"), (":", " -"), ("'", ""), ("\\", "")] {
            result = result.replacingOccurrences(of: character, with: replacement)
        }
        return result
    }

    // MARK: bash

    static func bash() -> String {
        var lines = [
            "# bash completion for passstore. Install with:",
            "#   passstore completions bash > ~/.local/share/bash-completion/completions/passstore",
            "# or source it from ~/.bashrc.",
            "",
            "_passstore() {",
            "  local cur prev verb opts i",
            "  COMPREPLY=()",
            "  cur=\"${COMP_WORDS[COMP_CWORD]}\"",
            "  prev=\"${COMP_WORDS[COMP_CWORD-1]}\"",
            "  if [[ $COMP_CWORD -eq 1 ]]; then",
            "    COMPREPLY=( $(compgen -W \"\(Verbs.all.map(\.name).joined(separator: " ")) --version --help\" -- \"$cur\") )",
            "    return 0",
            "  fi",
            "  verb=\"${COMP_WORDS[1]}\"",
            "  if [[ $verb == run ]]; then",
            "    for (( i = 2; i < COMP_CWORD; i++ )); do",
            "      if [[ ${COMP_WORDS[i]} == -- ]]; then",
            "        if [[ $i -eq $(( COMP_CWORD - 1 )) ]]; then",
            "          COMPREPLY=( $(compgen -c -- \"$cur\") )",
            "        else",
            "          COMPREPLY=( $(compgen -f -- \"$cur\") )",
            "        fi",
            "        return 0",
            "      fi",
            "    done",
            "  fi",
            "  case \"$prev\" in",
        ]
        let directoryOptions = Set(Verbs.all.flatMap(\.options).filter { $0.completion == .directory }.map { "--" + $0.name })
        let valueOptions = Set(Verbs.all.flatMap(\.options).filter { $0.kind != .flag && $0.completion != .directory }.map { "--" + $0.name })
        if !directoryOptions.isEmpty {
            lines += [
                "    \(directoryOptions.sorted().joined(separator: "|")))",
                "      COMPREPLY=( $(compgen -d -- \"$cur\") )",
                "      return 0",
                "      ;;",
            ]
        }
        if !valueOptions.isEmpty {
            lines += [
                "    \(valueOptions.sorted().joined(separator: "|")))",
                "      return 0",
                "      ;;",
            ]
        }
        lines += [
            "  esac",
            "  case \"$verb\" in",
        ]
        for verb in Verbs.all {
            let options = (verb.options.map { "--" + $0.name } + ["--help"]).joined(separator: " ")
            let positional: String
            switch verb.positional {
            case .none, .reference: positional = ""
            case .paths: positional = "COMPREPLY=( $(compgen -f -- \"$cur\") )"
            case .shell: positional = "COMPREPLY=( $(compgen -W \"\(Shell.allCases.map(\.rawValue).joined(separator: " "))\" -- \"$cur\") )"
            case .topic: positional = "COMPREPLY=( $(compgen -W \"\((Verbs.all.map(\.name) + Verbs.topics).joined(separator: " "))\" -- \"$cur\") )"
            case .command: positional = "COMPREPLY=( $(compgen -c -- \"$cur\") )"
            }
            lines += [
                "    \(verb.name))",
                "      opts=\"\(options)\"",
                "      if [[ $cur == -* ]]; then",
                "        COMPREPLY=( $(compgen -W \"$opts\" -- \"$cur\") )",
            ]
            if !positional.isEmpty {
                lines += ["      else", "        \(positional)"]
            }
            lines += ["      fi", "      ;;"]
        }
        lines += [
            "  esac",
            "  return 0",
            "}",
            "complete -o default -F _passstore passstore",
        ]
        return lines.joined(separator: "\n") + "\n"
    }

    // MARK: fish

    static func fish() -> String {
        var lines = [
            "# fish completion for passstore. Install with:",
            "#   passstore completions fish > ~/.config/fish/completions/passstore.fish",
            "",
            "complete -c passstore -f",
            "complete -c passstore -n __fish_use_subcommand -l version -d \(fishQuote("Print the version"))",
            "complete -c passstore -n __fish_use_subcommand -s h -l help -d \(fishQuote("Show help"))",
        ]
        for verb in Verbs.all {
            lines.append("complete -c passstore -n __fish_use_subcommand -a \(verb.name) -d \(fishQuote(verb.summary))")
        }
        for verb in Verbs.all {
            let condition = fishQuote("__fish_seen_subcommand_from \(verb.name)")
            for option in verb.options {
                var line = "complete -c passstore -n \(condition) -l \(option.name)"
                if option.kind != .flag { line += " -r" }
                if option.completion == .directory { line += " -a '(__fish_complete_directories)'" }
                line += " -d \(fishQuote(option.summary))"
                lines.append(line)
            }
            switch verb.positional {
            case .none, .reference: break
            case .paths: lines.append("complete -c passstore -n \(condition) -F")
            case .shell: lines.append("complete -c passstore -n \(condition) -a \(fishQuote(Shell.allCases.map(\.rawValue).joined(separator: " ")))")
            case .topic: lines.append("complete -c passstore -n \(condition) -a \(fishQuote((Verbs.all.map(\.name) + Verbs.topics).joined(separator: " ")))")
            case .command: lines.append("complete -c passstore -n \(condition) -a '(__fish_complete_command)'")
            }
        }
        return lines.joined(separator: "\n") + "\n"
    }

    static func fishQuote(_ text: String) -> String {
        "'" + text.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "'", with: "\\'") + "'"
    }
}
