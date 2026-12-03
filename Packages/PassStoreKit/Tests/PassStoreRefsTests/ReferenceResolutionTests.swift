import Foundation
import PassStoreRefs
import Testing

/// A fixture catalog covering every resolution rule.
private enum Fixture {
    static func id(_ n: Int) -> UUID {
        UUID(uuidString: String(format: "00000000-0000-0000-0000-%012d", n))!
    }

    static let prod = CatalogEnvironment(title: "Prod", isPreset: true)
    static let staging = CatalogEnvironment(title: "Staging", isPreset: true)

    static let stripeProd = CatalogItem(
        id: id(1), title: "Stripe", workspace: "Work", environment: prod,
        fields: [
            CatalogField(key: "secretKey", label: "Secret key", isSensitive: true),
            CatalogField(key: "publishableKey", label: "Publishable key", isSensitive: false),
        ]
    )
    static let stripeStaging = CatalogItem(
        id: id(2), title: "Stripe", workspace: "Work", environment: staging,
        fields: [CatalogField(key: "secretKey", label: "Secret key", isSensitive: true)]
    )
    static let githubWork = CatalogItem(
        id: id(3), title: "GitHub", workspace: "Work",
        fields: [
            CatalogField(key: "username", label: "Username", isSensitive: false),
            CatalogField(key: "password", label: "Password", isSensitive: true),
            CatalogField(key: "totp", label: "One-time code", isSensitive: true, isOneTimeCode: true),
        ]
    )
    static let githubPersonal = CatalogItem(
        id: id(4), title: "GitHub",
        fields: [CatalogField(key: "token", label: "Token", isSensitive: true)]
    )
    static let archived = CatalogItem(
        id: id(5), title: "Old", workspace: "Work", environment: prod, isArchived: true,
        fields: [CatalogField(key: "secret", label: "Secret", isSensitive: true)]
    )
    static let trashed = CatalogItem(
        id: id(6), title: "Trashed", workspace: "Work", environment: prod, isArchived: true, isTrashed: true,
        fields: [CatalogField(key: "secret", label: "Secret", isSensitive: true)]
    )
    static let dbCustomProd = CatalogItem(
        id: id(7), title: "DB", workspace: "Client", environment: CatalogEnvironment(title: "prod ", isPreset: false),
        fields: [CatalogField(key: "password", label: "Password", isSensitive: true)]
    )
    static let dbPresetProd = CatalogItem(
        id: id(8), title: "DB", workspace: "Client", environment: prod,
        fields: [CatalogField(key: "password", label: "Password", isSensitive: true)]
    )
    static let dbQA = CatalogItem(
        id: id(9), title: "DB", workspace: "Client", environment: CatalogEnvironment(title: "QA", isPreset: false),
        fields: [CatalogField(key: "password", label: "Password", isSensitive: true)]
    )
    static let labels = CatalogItem(
        id: id(10), title: "Labels", workspace: "Work",
        fields: [
            CatalogField(key: "token", label: "API", isSensitive: true),
            CatalogField(key: "api", label: "Token", isSensitive: false),
            CatalogField(key: "x1", label: "Shared", isSensitive: false),
            CatalogField(key: "x2", label: "Shared", isSensitive: false),
        ]
    )
    static let noSecrets = CatalogItem(
        id: id(11), title: "Notes", workspace: "Work",
        fields: [CatalogField(key: "note", label: "Note", isSensitive: false)]
    )
    static let cafe = CatalogItem(
        id: id(12), title: "Café", workspace: "Work",
        fields: [CatalogField(key: "clé", label: "Clé", isSensitive: true)]
    )
    static let customOnly = CatalogItem(
        id: id(13), title: "Legacy", workspace: "Client", environment: CatalogEnvironment(title: "Prod", isPreset: false),
        fields: [CatalogField(key: "password", label: "Password", isSensitive: true)]
    )

    static let resolver = CatalogResolver(items: [
        stripeProd, stripeStaging, githubWork, githubPersonal, archived, trashed,
        dbCustomProd, dbPresetProd, dbQA, labels, noSecrets, cafe, customOnly,
    ])
}

struct ResolutionCase: CustomTestStringConvertible, Sendable {
    enum Expected: Sendable {
        case field(UUID, String, oneTimeCode: Bool = false)
        case failure(ResolutionError)
    }

    let reference: String
    let includeArchived: Bool
    let expected: Expected
    let note: String
    var testDescription: String { note }

    init(_ reference: String, archived: Bool = false, _ expected: Expected, _ note: String) {
        self.reference = reference
        includeArchived = archived
        self.expected = expected
        self.note = note
    }
}

private func candidates(_ ids: [UUID]) -> [ResolutionCandidate] {
    ids.map { ResolutionCandidate(itemID: $0) }
}

private func fieldCandidates(_ id: UUID, _ keys: [String]) -> [ResolutionCandidate] {
    keys.map { ResolutionCandidate(itemID: id, fieldKey: $0) }
}

private let resolutionCases: [ResolutionCase] = {
    let f = Fixture.self
    let i = f.id
    return [
        ResolutionCase("ps://Work/Prod/Stripe", .field(i(1), "secretKey"), "full path, field omitted, single sensitive field"),
        ResolutionCase("ps://work/PROD/stripe", .field(i(1), "secretKey"), "case-insensitive"),
        ResolutionCase("ps://%20Work%20/%20Prod/Stripe%20", .field(i(1), "secretKey"), "trimmed"),
        ResolutionCase("ps://Work/-/Stripe", .failure(.ambiguous(.item, candidates: candidates([i(1), i(2)]))), "any env, two matches"),
        ResolutionCase("ps://Work/Staging/Stripe", .field(i(2), "secretKey"), "named env disambiguates"),
        ResolutionCase("ps://Work/Prod/Stripe/publishableKey", .field(i(1), "publishableKey"), "field by key"),
        ResolutionCase("ps://Work/Prod/Stripe/PUBLISHABLEKEY", .field(i(1), "publishableKey"), "field key case-insensitive"),
        ResolutionCase("ps://Work/Prod/Stripe/Publishable key", .field(i(1), "publishableKey"), "field by label"),
        ResolutionCase("ps://Work/Prod/Stripe/nope", .failure(.notFound(.field)), "unknown field"),
        ResolutionCase("ps://Work/Prod/Strip", .failure(.notFound(.item)), "no prefix matching"),
        ResolutionCase("ps://Nowhere/Prod/Stripe", .failure(.notFound(.workspace)), "unknown workspace"),
        ResolutionCase("ps://Work/Dev/Stripe", .failure(.notFound(.environment)), "unknown environment in workspace"),
        ResolutionCase("ps://Work/Prod/Nope", .failure(.notFound(.item)), "unknown item"),
        ResolutionCase("ps://-/-/GitHub", .field(i(4), "token"), "- workspace is no workspace"),
        ResolutionCase("ps://Work/-/GitHub", .failure(.ambiguous(.field, candidates: fieldCandidates(i(3), ["password", "totp"]))), "omitted field with two sensitive fields"),
        ResolutionCase("ps://Work/-/GitHub/totp", .field(i(3), "totp", oneTimeCode: true), "one-time code by key"),
        ResolutionCase("ps://Work/-/GitHub/one-time CODE", .field(i(3), "totp", oneTimeCode: true), "one-time code by label"),
        ResolutionCase("ps://Work/-/GitHub/password", .field(i(3), "password"), "named field among several sensitive"),
        ResolutionCase("ps://Work/Prod/Old", .failure(.notFound(.item)), "archived excluded"),
        ResolutionCase("ps://Work/Prod/Old", archived: true, .field(i(5), "secret"), "archived included on request"),
        ResolutionCase("ps://Work/Prod/Trashed", .failure(.notFound(.item)), "trashed excluded"),
        ResolutionCase("ps://Work/Prod/Trashed", archived: true, .failure(.notFound(.item)), "trashed excluded even with --include-archived"),
        ResolutionCase("ps://id/00000000-0000-0000-0000-000000000005", .failure(.notFound(.id)), "archived by id excluded"),
        ResolutionCase("ps://id/00000000-0000-0000-0000-000000000005", archived: true, .field(i(5), "secret"), "archived by id included"),
        ResolutionCase("ps://id/00000000-0000-0000-0000-000000000006", archived: true, .failure(.notFound(.id)), "trashed by id"),
        ResolutionCase("ps://id/00000000-0000-0000-0000-000000000099", .failure(.notFound(.id)), "unknown id"),
        ResolutionCase("ps://id/00000000-0000-0000-0000-000000000003/totp", .field(i(3), "totp", oneTimeCode: true), "id form with field"),
        ResolutionCase("ps://id/00000000-0000-0000-0000-000000000003", .failure(.ambiguous(.field, candidates: fieldCandidates(i(3), ["password", "totp"]))), "id form, omitted field still needs a single sensitive field"),
        ResolutionCase("ps://Client/PROD/DB", .field(i(8), "password"), "presets win over a custom env with the same title"),
        ResolutionCase("ps://Client/prod/Legacy", .field(i(13), "password"), "a custom env still matches when no preset does"),
        ResolutionCase("ps://Client/qa/DB", .field(i(9), "password"), "custom env"),
        ResolutionCase("ps://Client/-/DB", .failure(.ambiguous(.item, candidates: candidates([i(7), i(8), i(9)]))), "any env: presets do not win"),
        ResolutionCase("ps://Work/-/Labels/token", .field(i(10), "token"), "key wins over another field's label"),
        ResolutionCase("ps://Work/-/Labels/API", .field(i(10), "api"), "key wins over another field's label (reverse)"),
        ResolutionCase("ps://Work/-/Labels/shared", .failure(.ambiguous(.field, candidates: fieldCandidates(i(10), ["x1", "x2"]))), "two fields share a label"),
        ResolutionCase("ps://Work/-/Labels", .field(i(10), "token"), "single sensitive field"),
        ResolutionCase("ps://Work/-/Notes", .failure(.notFound(.field)), "no sensitive field"),
        ResolutionCase("ps://Work/-/Cafe\u{301}", .field(i(12), "clé"), "decomposed matches precomposed"),
        ResolutionCase("ps://WORK/-/ CAFÉ /CLE%CC%81", .field(i(12), "clé"), "Unicode case folding, trimming, encoded combining mark"),
    ]
}()

@Suite("Reference resolution")
struct ReferenceResolutionTests {
    @Test(arguments: resolutionCases)
    func resolves(_ testCase: ResolutionCase) throws {
        let reference = try ReferenceParser.parse(testCase.reference)
        let options = ResolutionOptions(includeArchived: testCase.includeArchived)
        switch testCase.expected {
        case let .field(id, key, oneTimeCode):
            let resolved = try Fixture.resolver.resolve(reference, options: options)
            #expect(resolved == ResolvedField(itemID: id, fieldKey: key, isOneTimeCode: oneTimeCode))
        case let .failure(error):
            #expect(throws: error) { try Fixture.resolver.resolve(reference, options: options) }
        }
    }

    @Test func flagFormWithAnyWorkspace() throws {
        let github = try ReferenceParser.reference(item: "GitHub")
        #expect(throws: ResolutionError.ambiguous(.item, candidates: candidates([Fixture.id(3), Fixture.id(4)]))) {
            try Fixture.resolver.resolve(github, options: ResolutionOptions())
        }
        let stripe = try ReferenceParser.reference(environment: "staging", item: "stripe")
        #expect(try Fixture.resolver.resolve(stripe, options: ResolutionOptions()).itemID == Fixture.id(2))
    }

    @Test func candidatesPrintAsIDReferences() {
        let candidate = ResolutionCandidate(itemID: Fixture.id(3), fieldKey: "totp")
        #expect(candidate.uri == "ps://id/00000000-0000-0000-0000-000000000003/totp")
        #expect(ResolutionCandidate(itemID: Fixture.id(1)).uri == "ps://id/00000000-0000-0000-0000-000000000001")
    }

    @Test func resolvedFieldReferenceIsTheIDForm() {
        let resolved = ResolvedField(itemID: Fixture.id(1), fieldKey: "a/b", isOneTimeCode: false)
        #expect(ReferenceParser.format(resolved.reference) == "ps://id/00000000-0000-0000-0000-000000000001/a%2Fb")
    }

    @Test func selectionByWorkspaceAndEnvironment() {
        let resolver = Fixture.resolver
        let workProd = resolver.candidates(workspace: .named("work"), environment: .named("prod"), options: ResolutionOptions())
        #expect(workProd.map(\.id) == [Fixture.id(1)])
        let withArchived = resolver.candidates(workspace: .named("Work"), environment: .named("Prod"), options: ResolutionOptions(includeArchived: true))
        #expect(withArchived.map(\.id) == [Fixture.id(1), Fixture.id(5)])
        let noWorkspace = resolver.candidates(workspace: .none, environment: .any, options: ResolutionOptions())
        #expect(noWorkspace.map(\.id) == [Fixture.id(4)])
        #expect(resolver.candidates(workspace: .named("Nowhere"), environment: .any, options: ResolutionOptions()).isEmpty)
    }

    @Test func errorsDescribeThemselves() {
        #expect(ResolutionError.notFound(.workspace).description.contains("workspace"))
        let ambiguous = ResolutionError.ambiguous(.item, candidates: candidates([Fixture.id(1), Fixture.id(2)]))
        #expect(ambiguous.description.contains("2 items"))
    }

    @Test func matchKeyMirrorsTheAppRule() {
        #expect(CatalogResolver.matchKey("  Prod\n") == "prod")
        #expect(CatalogResolver.matchKey("CAFÉ") == CatalogResolver.matchKey("cafe\u{301}"))
    }
}
