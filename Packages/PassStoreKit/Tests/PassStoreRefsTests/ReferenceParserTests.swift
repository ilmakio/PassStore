import Foundation
import PassStoreRefs
import Testing

private let uuid = UUID(uuidString: "3F2504E0-4F89-11D3-9A0C-0305E82C3301")!

struct ValidCase: CustomTestStringConvertible, Sendable {
    let input: String
    let expected: ItemReference
    let note: String
    var testDescription: String { note }
}

struct InvalidCase: CustomTestStringConvertible, Sendable {
    let input: String
    let expected: ReferenceSyntaxError
    let note: String
    var testDescription: String { note }
}

private func path(_ workspace: WorkspaceSelector, _ environment: EnvironmentSelector, _ item: String, _ field: String? = nil) -> ItemReference {
    .path(workspace: workspace, environment: environment, item: item, field: field)
}

private let validCases: [ValidCase] = [
    ValidCase(input: "ps://Work/Prod/Stripe", expected: path(.named("Work"), .named("Prod"), "Stripe"), note: "workspace/env/item"),
    ValidCase(input: "ps://Work/Prod/Stripe/secret key", expected: path(.named("Work"), .named("Prod"), "Stripe", "secret key"), note: "with field, raw space"),
    ValidCase(input: "ps://-/-/Stripe", expected: path(.none, .any, "Stripe"), note: "- workspace is none, - env is any"),
    ValidCase(input: "ps://-/Prod/Stripe/password", expected: path(.none, .named("Prod"), "Stripe", "password"), note: "no workspace, named env"),
    ValidCase(input: "ps://Work/-/Stripe", expected: path(.named("Work"), .any, "Stripe"), note: "any env"),
    ValidCase(input: "ps://Work/QA%20eu/Stripe", expected: path(.named("Work"), .named("QA eu"), "Stripe"), note: "custom env, encoded space"),
    ValidCase(input: "ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301", expected: .id(uuid), note: "id form"),
    ValidCase(input: "ps://id/3f2504e0-4f89-11d3-9a0c-0305e82c3301", expected: .id(uuid), note: "id form, lowercase UUID"),
    ValidCase(input: "ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301/password", expected: .id(uuid, field: "password"), note: "id form with field"),
    ValidCase(input: "ps://ID/3F2504E0-4F89-11D3-9A0C-0305E82C3301", expected: .id(uuid), note: "id keyword is case-insensitive"),
    ValidCase(input: "ps://Id/3F2504E0-4F89-11D3-9A0C-0305E82C3301/one%2Ftime", expected: .id(uuid, field: "one/time"), note: "id form, encoded field"),
    ValidCase(input: "ps://%69d/Prod/Item", expected: path(.named("id"), .named("Prod"), "Item"), note: "workspace named id, encoded"),
    ValidCase(input: "ps://i%64/Prod/Item", expected: path(.named("id"), .named("Prod"), "Item"), note: "workspace named id, other letter encoded"),
    ValidCase(input: "ps://idx/Prod/Item", expected: path(.named("idx"), .named("Prod"), "Item"), note: "idx is not the keyword"),
    ValidCase(input: "ps://%2D/Prod/Item", expected: path(.named("-"), .named("Prod"), "Item"), note: "workspace literally named -"),
    ValidCase(input: "ps://Work/%2d/Item", expected: path(.named("Work"), .named("-"), "Item"), note: "env literally named -, lowercase hex"),
    ValidCase(input: "ps://-x/Prod/Item", expected: path(.named("-x"), .named("Prod"), "Item"), note: "only a lone - is the sentinel"),
    ValidCase(input: "ps://Work/Prod/-", expected: path(.named("Work"), .named("Prod"), "-"), note: "item has no sentinel"),
    ValidCase(input: "ps://Work/Prod/Item/-", expected: path(.named("Work"), .named("Prod"), "Item", "-"), note: "field has no sentinel"),
    ValidCase(input: "ps://Work/Prod/a%2Fb", expected: path(.named("Work"), .named("Prod"), "a/b"), note: "encoded slash"),
    ValidCase(input: "ps://Work/Prod/a%2fb", expected: path(.named("Work"), .named("Prod"), "a/b"), note: "lowercase hex"),
    ValidCase(input: "ps://Work/Prod/100%25", expected: path(.named("Work"), .named("Prod"), "100%"), note: "encoded percent"),
    ValidCase(input: "ps://A%2FB/Prod/x", expected: path(.named("A/B"), .named("Prod"), "x"), note: "workspace segment is decoded too"),
    ValidCase(input: "ps://Work/Prod/%53tripe", expected: path(.named("Work"), .named("Prod"), "Stripe"), note: "over-encoding is allowed"),
    ValidCase(input: "ps://Café/Prod/Clé API", expected: path(.named("Café"), .named("Prod"), "Clé API"), note: "raw Unicode"),
    ValidCase(input: "ps://Caf%C3%A9/Prod/x", expected: path(.named("Café"), .named("Prod"), "x"), note: "encoded UTF-8"),
    ValidCase(input: "ps://Cafe\u{301}/Prod/x", expected: path(.named("Café"), .named("Prod"), "x"), note: "decomposed equals precomposed"),
    ValidCase(input: "ps://🚀/Prod/🔑", expected: path(.named("🚀"), .named("Prod"), "🔑"), note: "astral-plane characters"),
    ValidCase(input: "ps://Work/Prod/ My Item ", expected: path(.named("Work"), .named("Prod"), " My Item "), note: "edge whitespace is kept for matching to trim"),
    ValidCase(input: "ps://Work/Prod/a?b#c", expected: path(.named("Work"), .named("Prod"), "a?b#c"), note: "? and # are ordinary"),
    ValidCase(input: "ps://Work/Prod/GitHub/One-time code", expected: path(.named("Work"), .named("Prod"), "GitHub", "One-time code"), note: "one-time-code field by label"),
    ValidCase(input: "ps://Work/Prod/GitHub/totp", expected: path(.named("Work"), .named("Prod"), "GitHub", "totp"), note: "one-time-code field by key"),
]

private let longReference = "ps://W/P/" + String(repeating: "a", count: ReferenceParser.maximumByteCount)

private let invalidCases: [InvalidCase] = [
    InvalidCase(input: "", expected: .empty, note: "empty"),
    InvalidCase(input: longReference, expected: .tooLong(byteCount: longReference.utf8.count, maximum: 4096), note: "too long"),
    InvalidCase(input: "Work/Prod/Item", expected: .missingScheme, note: "no scheme"),
    InvalidCase(input: "PS://Work/Prod/Item", expected: .missingScheme, note: "uppercase scheme"),
    InvalidCase(input: "ps:/Work/Prod/Item", expected: .missingScheme, note: "one slash"),
    InvalidCase(input: " ps://Work/Prod/Item", expected: .missingScheme, note: "leading whitespace"),
    InvalidCase(input: "op://Work/Prod/Item", expected: .missingScheme, note: "other scheme"),
    InvalidCase(input: "ps://", expected: .missingSegment(.workspace), note: "scheme only"),
    InvalidCase(input: "ps://Work", expected: .missingSegment(.environment), note: "workspace only"),
    InvalidCase(input: "ps://Work/Prod", expected: .missingSegment(.item), note: "no item"),
    InvalidCase(input: "ps://Work/Prod/Item/field/extra", expected: .tooManySegments(found: 5, maximum: 4), note: "five segments"),
    InvalidCase(input: "ps://Work/Prod/a/b/c/d", expected: .tooManySegments(found: 6, maximum: 4), note: "unencoded slashes"),
    InvalidCase(input: "ps:///Prod/Item", expected: .emptySegment(.workspace), note: "empty workspace"),
    InvalidCase(input: "ps://Work//Item", expected: .emptySegment(.environment), note: "empty environment"),
    InvalidCase(input: "ps://Work/Prod/", expected: .emptySegment(.item), note: "empty item"),
    InvalidCase(input: "ps://Work/Prod/Item/", expected: .emptySegment(.field), note: "trailing slash"),
    InvalidCase(input: "ps://Work/Prod/   ", expected: .blankSegment(.item), note: "blank item"),
    InvalidCase(input: "ps://Work/Prod/%20%20", expected: .blankSegment(.item), note: "blank after decoding"),
    InvalidCase(input: "ps://%20/Prod/Item", expected: .blankSegment(.workspace), note: "blank workspace"),
    InvalidCase(input: "ps://Work/Prod/Item/ ", expected: .blankSegment(.field), note: "blank field"),
    InvalidCase(input: "ps://Work/Prod/a%2", expected: .invalidPercentEncoding(.item, byteOffset: 16), note: "truncated escape"),
    InvalidCase(input: "ps://Work/Prod/a%zz", expected: .invalidPercentEncoding(.item, byteOffset: 16), note: "non-hex escape"),
    InvalidCase(input: "ps://Work/Prod/100%", expected: .invalidPercentEncoding(.item, byteOffset: 18), note: "bare % at the end"),
    InvalidCase(input: "ps://W%ork/Prod/x", expected: .invalidPercentEncoding(.workspace, byteOffset: 6), note: "bare % in workspace"),
    InvalidCase(input: "ps://é%/Prod/x", expected: .invalidPercentEncoding(.workspace, byteOffset: 7), note: "offset counts UTF-8 bytes"),
    InvalidCase(input: "ps://Work/Prod/%FF", expected: .invalidUTF8(.item), note: "invalid UTF-8 byte"),
    InvalidCase(input: "ps://Work/Prod/%C3", expected: .invalidUTF8(.item), note: "truncated UTF-8 sequence"),
    InvalidCase(input: "ps://Work/Prod/%C0%AF", expected: .invalidUTF8(.item), note: "overlong encoding of /"),
    InvalidCase(input: "ps://Work/Prod/a%0Ab", expected: .controlCharacter(.item), note: "encoded newline"),
    InvalidCase(input: "ps://Work/Prod/a\tb", expected: .controlCharacter(.item), note: "raw tab"),
    InvalidCase(input: "ps://Work/Prod/a%00", expected: .controlCharacter(.item), note: "encoded NUL"),
    InvalidCase(input: "ps://Work/Prod/a%C2%85", expected: .controlCharacter(.item), note: "C1 control (NEL)"),
    InvalidCase(input: "ps://Work/Prod/\u{7F}", expected: .controlCharacter(.item), note: "DEL"),
    InvalidCase(input: "ps://Work/\u{1B}[31m/Item", expected: .controlCharacter(.environment), note: "terminal escape"),
    InvalidCase(input: "ps://id", expected: .missingSegment(.id), note: "id without UUID"),
    InvalidCase(input: "ps://id/", expected: .emptySegment(.id), note: "id with empty UUID"),
    InvalidCase(input: "ps://id/not-a-uuid", expected: .invalidUUID, note: "id with a non-UUID"),
    InvalidCase(input: "ps://id/{3F2504E0-4F89-11D3-9A0C-0305E82C3301}", expected: .invalidUUID, note: "braced UUID"),
    InvalidCase(input: "ps://id/3F2504E04F8911D39A0C0305E82C3301", expected: .invalidUUID, note: "UUID without dashes"),
    InvalidCase(input: "ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301/", expected: .emptySegment(.field), note: "id form, trailing slash"),
    InvalidCase(input: "ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301/a/b", expected: .tooManySegments(found: 4, maximum: 3), note: "id form, too many"),
    InvalidCase(input: "ps://id/Prod/Item", expected: .invalidUUID, note: "a workspace called id must be encoded"),
]

@Suite("Reference parser")
struct ReferenceParserTests {
    @Test(arguments: validCases)
    func parsesValidReference(_ testCase: ValidCase) throws {
        #expect(try ReferenceParser.parse(testCase.input) == testCase.expected)
    }

    @Test(arguments: invalidCases)
    func rejectsInvalidReference(_ testCase: InvalidCase) {
        #expect(throws: testCase.expected) { try ReferenceParser.parse(testCase.input) }
    }

    @Test(arguments: validCases)
    func formattingAValidReferenceParsesBack(_ testCase: ValidCase) throws {
        let parsed = try ReferenceParser.parse(testCase.input)
        let formatted = try #require(ReferenceParser.format(parsed))
        #expect(try ReferenceParser.parse(formatted) == parsed)
    }

    @Test func everyErrorHasADescriptionWithoutTheInput() {
        let secretish = "ps://Work/Prod/hunter2%zz"
        for testCase in invalidCases + [InvalidCase(input: secretish, expected: .invalidPercentEncoding(.item, byteOffset: 22), note: "")] {
            do {
                _ = try ReferenceParser.parse(testCase.input)
                Issue.record("expected an error for \(testCase.note)")
            } catch {
                #expect(!error.description.isEmpty)
                #expect(!error.description.contains("hunter2"))
            }
        }
    }

    @Test func exactLengthLimitIsAccepted() throws {
        let prefix = "ps://W/P/"
        let input = prefix + String(repeating: "a", count: ReferenceParser.maximumByteCount - prefix.utf8.count)
        #expect(input.utf8.count == ReferenceParser.maximumByteCount)
        _ = try ReferenceParser.parse(input)
    }

    @Test func lengthLimitCountsBytesNotCharacters() {
        let prefix = "ps://W/P/"
        let characters = (ReferenceParser.maximumByteCount - prefix.utf8.count) / 2 + 1
        let input = prefix + String(repeating: "é", count: characters)
        #expect(input.count < ReferenceParser.maximumByteCount)
        #expect(throws: ReferenceSyntaxError.tooLong(byteCount: input.utf8.count, maximum: 4096)) {
            try ReferenceParser.parse(input)
        }
    }
}

@Suite("Flag references")
struct FlagReferenceTests {
    @Test func itemAloneMeansAnyWorkspaceAndEnvironment() throws {
        #expect(try ReferenceParser.reference(item: "Stripe") == path(.any, .any, "Stripe"))
    }

    @Test func dashKeepsItsMeaning() throws {
        #expect(try ReferenceParser.reference(workspace: "-", environment: "-", item: "Stripe") == path(.none, .any, "Stripe"))
    }

    @Test func valuesAreLiteralAndNeedNoEscaping() throws {
        let reference = try ReferenceParser.reference(workspace: "A/B", environment: "100%", item: "a%2Fb", field: "x/y")
        #expect(reference == path(.named("A/B"), .named("100%"), "a%2Fb", "x/y"))
    }

    @Test func flagAndURIFormsAreEquivalent() throws {
        let fromFlags = try ReferenceParser.reference(workspace: "Work", environment: "Prod", item: "a/b", field: "key")
        #expect(fromFlags == (try ReferenceParser.parse("ps://Work/Prod/a%2Fb/key")))
    }

    @Test func idKeywordIsNotSpecialInFlags() throws {
        #expect(try ReferenceParser.reference(workspace: "id", item: "x") == path(.named("id"), .any, "x"))
    }

    @Test(arguments: [
        ("", ReferenceSyntaxError.emptySegment(.item)),
        ("   ", .blankSegment(.item)),
        ("a\nb", .controlCharacter(.item)),
        ("\u{9B}", .controlCharacter(.item)),
    ])
    func rejectsBadItem(_ item: String, _ error: ReferenceSyntaxError) {
        #expect(throws: error) { try ReferenceParser.reference(item: item) }
    }

    @Test func rejectsBadOptionalSegments() {
        #expect(throws: ReferenceSyntaxError.emptySegment(.workspace)) { try ReferenceParser.reference(workspace: "", item: "x") }
        #expect(throws: ReferenceSyntaxError.blankSegment(.environment)) { try ReferenceParser.reference(environment: " ", item: "x") }
        #expect(throws: ReferenceSyntaxError.emptySegment(.field)) { try ReferenceParser.reference(item: "x", field: "") }
        let long = String(repeating: "x", count: ReferenceParser.maximumByteCount + 1)
        #expect(throws: ReferenceSyntaxError.tooLong(byteCount: long.utf8.count, maximum: 4096)) {
            try ReferenceParser.reference(item: long)
        }
    }
}

@Suite("Reference formatting")
struct ReferenceFormattingTests {
    @Test func formatsCanonically() {
        #expect(ReferenceParser.format(path(.named("Work"), .named("Prod"), "a/b", "100%")) == "ps://Work/Prod/a%2Fb/100%25")
        #expect(ReferenceParser.format(path(.none, .any, "Stripe")) == "ps://-/-/Stripe")
        #expect(ReferenceParser.format(path(.named("-"), .named("-"), "-", "-")) == "ps://%2D/%2D/-/-")
        #expect(ReferenceParser.format(path(.named("id"), .any, "x")) == "ps://%69d/-/x")
        #expect(ReferenceParser.format(path(.named("ID"), .any, "x")) == "ps://%49D/-/x")
        #expect(ReferenceParser.format(path(.named("Work"), .named("id"), "id", "id")) == "ps://Work/id/id/id")
        #expect(ReferenceParser.format(path(.named("Café 🚀"), .any, "a?b#c")) == "ps://Café 🚀/-/a?b#c")
        #expect(ReferenceParser.format(.id(uuid, field: "password")) == "ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301/password")
    }

    @Test func anyWorkspaceHasNoURISpelling() {
        #expect(ReferenceParser.format(path(.any, .named("Prod"), "Stripe")) == nil)
        #expect(path(.any, .named("Prod"), "Stripe").description == "--env Prod --item Stripe")
    }

    @Test func controlCharactersAreNeverPrintedRaw() {
        let formatted = ReferenceParser.format(path(.named("a\u{1B}b"), .any, "x\ny"))
        #expect(formatted == "ps://a%1Bb/-/x%0Ay")
    }

    /// Random names over an alphabet heavy in syntax characters, with a fixed seed.
    @Test func randomReferencesRoundTrip() throws {
        var generator = SplitMix64(seed: 0x5EED_0001)
        let alphabet: [String] = ["a", "Z", "/", "%", "-", "id", "ID", " ", "é", "e\u{301}", "🚀", "?", "#", "%2F", "ß", "İ", "\u{200B}", "."]
        func name() -> String {
            var result = ""
            for _ in 0..<Int.random(in: 1...6, using: &generator) {
                result += alphabet.randomElement(using: &generator)!
            }
            return result
        }
        func usable(_ value: String) -> Bool {
            !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        var checked = 0
        for _ in 0..<2_000 {
            let workspaceName = name()
            let environmentName = name()
            let item = name()
            let field: String? = Bool.random(using: &generator) ? name() : nil
            guard usable(workspaceName), usable(environmentName), usable(item), field.map(usable) ?? true else { continue }
            let workspace: WorkspaceSelector = Bool.random(using: &generator) ? .named(workspaceName) : .none
            let environment: EnvironmentSelector = Bool.random(using: &generator) ? .named(environmentName) : .any
            let reference = path(workspace, environment, item, field)
            let formatted = try #require(ReferenceParser.format(reference))
            #expect(try ReferenceParser.parse(formatted) == reference, "\(formatted)")
            checked += 1
        }
        #expect(checked > 1_000)
    }
}
