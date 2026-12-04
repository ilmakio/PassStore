import Foundation

/// The rendering of requester-supplied text that cannot be read two ways: argv, paths, and
/// the name of every process in the requester chain. Shared by the policy prompt model and the
/// app's approval panel, so there is one rule.
public struct VisibleRendering: Hashable, Sendable {
    public var text: String
    /// Something had to be spelled out that a person would not type.
    public var isSuspicious: Bool

    public init(text: String, isSuspicious: Bool) {
        self.text = text
        self.isSuspicious = isSuspicious
    }
}

public enum VisibleText {
    /// A run of one character longer than this is shown counted (`⟨900 × U+2800⟩`).
    public static let collapsedRunLength = 4
    /// A collapsed run at least this long is suspicious: no window.
    public static let suspiciousRunLength = 16
    /// Combining marks shown on one base character; more are spelled out.
    public static let maximumCombiningMarks = 2

    /// Characters that draw nothing although their category is "printable": braille blank,
    /// Hangul fillers, and the like. Spelled out, and suspicious.
    public static let blankLookingScalars: Set<UInt32> = [0x2800, 0x3164, 0x115F, 0x1160, 0xFFA0, 0x1D159, 0x17B4, 0x17B5]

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
    public static func render(_ argument: String) -> VisibleRendering {
        let plain = !argument.isEmpty && argument.unicodeScalars.allSatisfy { scalar in
            scalar.isASCII && (CharacterSet.alphanumerics.contains(scalar) || "-_./:=@%+,~".unicodeScalars.contains(scalar))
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
        if plain, runs.allSatisfy({ $0.count <= collapsedRunLength }) { return VisibleRendering(text: argument, isSuspicious: false) }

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
        return VisibleRendering(text: "'" + body + "'", isSuspicious: suspicious)
    }

    /// Default-deny allow-list for non-ASCII characters.
    public static func isShownAsItself(_ scalar: Unicode.Scalar) -> Bool {
        let properties = scalar.properties
        guard !properties.isDefaultIgnorableCodePoint, !blankLookingScalars.contains(scalar.value),
              !properties.isWhitespace, !isRightToLeft(scalar)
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


    /// Letters of right-to-left scripts (Hebrew, Arabic, Syriac, Thaana, N'Ko and their
    /// extensions and presentation forms). Shown as code points: drawn as themselves they
    /// reorder the punctuation around them, so `a/b` could read as `b/a`.
    public static func isRightToLeft(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.value {
        case 0x0590...0x08FF, 0xFB1D...0xFDFF, 0xFE70...0xFEFF, 0x10800...0x10FFF, 0x1E800...0x1EFFF: true
        default: false
        }
    }
}
