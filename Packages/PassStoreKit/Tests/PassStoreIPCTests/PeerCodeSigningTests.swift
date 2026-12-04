import Darwin
import Foundation
import PassStoreIPC
import Testing

@Suite("Code-signing checks against real processes", .serialized, .timeLimit(.minutes(1)))
struct PeerCodeSigningSystemTests {
    static let team = try! PeerCodeRequirement.team("ABCDE12345", signingIdentifier: PassStoreSigningIdentifier.cli)

    @Test func thisTestProcess() throws {
        let token = try PeerAuditToken.current()
        let identity = try #require(CodeSigning.identity(of: token).value)
        #expect(identity.isSignatureValid)
        let cdhash = try #require(identity.cdhash)
        #expect(cdhash.count == 20)
        #expect(CodeSigning.ownIdentity().value == identity)

        // Pinning its own cdhash is satisfied; any other hash, a team requirement and another
        // uid are not.
        #expect(CodeSigning.check(token, satisfies: .developmentCDHash(cdhash)) == .satisfied)
        var other = cdhash
        other[0] ^= 0xFF
        guard case .rejected(.requirementNotSatisfied) = CodeSigning.check(token, satisfies: .developmentCDHash(other)) else {
            Issue.record("a different cdhash was accepted")
            return
        }
        guard case .rejected(.requirementNotSatisfied) = CodeSigning.check(token, satisfies: Self.team) else {
            Issue.record("a team requirement was accepted")
            return
        }
        #expect(CodeSigning.check(token, satisfies: .developmentCDHash(cdhash), expectedUID: getuid() + 1) == .rejected(.wrongUser(euid: geteuid())))
    }

    @Test func aPlatformBinary() throws {
        let socket = try TemporarySocket()
        defer { socket.close() }
        let child = try Child("/usr/bin/nc", ["-U", socket.path])
        defer { child.stop() }
        let connection = try socket.accept()
        defer { close(connection) }
        let token = try PeerAuditToken.ofPeer(socket: connection)

        let identity = try #require(CodeSigning.identity(of: token).value)
        #expect(identity.signingIdentifier == "com.apple.nc")
        #expect(identity.teamIdentifier == nil)
        #expect(identity.anchor == .apple)
        #expect(identity.isPlatformBinary)
        #expect(identity.isHardenedRuntime)
        #expect(identity.isAttested)
        #expect(PeerDescriptionFormatter().identityLine(.observed(identity)) == "Apple-signed, part of macOS (com.apple.nc).")

        guard case .rejected(.requirementNotSatisfied) = CodeSigning.check(token, satisfies: Self.team) else {
            Issue.record("nc satisfied our team requirement")
            return
        }
        let running = try #require(identity.cdhash)
        #expect(CodeSigning.check(token, satisfies: .developmentCDHash(running)) == .satisfied)
    }

    /// An ad-hoc build, like an unsigned CI or local build of the tool: its identifier is only a
    /// claim, and only an explicit cdhash pin accepts it.
    @Test func anAdHocBinary() throws {
        let socket = try TemporarySocket()
        defer { socket.close() }
        let copy = socket.directory + "/probe"
        defer { unlink(copy) }
        // One architecture, like a local build: the pin is the cdhash of the slice that runs.
        #if arch(arm64)
        let architecture = "arm64e"
        #else
        let architecture = "x86_64"
        #endif
        try #require(run("/usr/bin/lipo", ["/usr/bin/nc", "-thin", architecture, "-output", copy]) == 0)
        try #require(run("/usr/bin/codesign", ["--sign", "-", "--force", "--identifier", "dev.example.passstore-probe", copy]) == 0)

        let child = try Child(copy, ["-U", socket.path])
        defer { child.stop() }
        let connection = try socket.accept()
        defer { close(connection) }
        let token = try PeerAuditToken.ofPeer(socket: connection)

        let identity = try #require(CodeSigning.identity(of: token).value)
        #expect(identity.signingIdentifier == "dev.example.passstore-probe")
        #expect(identity.anchor == .adHoc)
        #expect(!identity.isPlatformBinary)
        #expect(!identity.isAttested)
        #expect(PeerDescriptionFormatter().identityLine(.observed(identity))
            == "Ad-hoc signed (no developer identity); claims to be “dev.example.passstore-probe”.")

        let pin = try DevelopmentPin.ofCode(atPath: copy)
        #expect(identity.cdhash == pin.cdhash)
        #expect(CodeSigning.check(token, satisfies: .developmentCDHash(pin.cdhash)) == .satisfied)
        #expect(CodeSigning.check(token, satisfies: .developmentCDHash(Data(repeating: 0xA5, count: 20))) != .satisfied)
        #expect(CodeSigning.check(token, satisfies: Self.team) != .satisfied)
        let claimed = try PeerCodeRequirement.team("ABCDE12345", signingIdentifier: "dev.example.passstore-probe")
        #expect(CodeSigning.check(token, satisfies: claimed) != .satisfied)
    }
}

extension PeerCodeSigningSystemTests {
    /// Release builds add `releaseDistributionClause`: a debuggable (`get-task-allow`) or
    /// non-Developer-ID build of the tool is refused even if the rest matches.
    @Test func theReleaseClauseRefusesDebuggableAndNonDeveloperIDBuilds() throws {
        let socket = try TemporarySocket()
        defer { socket.close() }
        #if arch(arm64)
        let architecture = "arm64e"
        #else
        let architecture = "x86_64"
        #endif
        let entitlements = socket.directory + "/e.plist"
        try Data("""
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>
        """.utf8).write(to: URL(fileURLWithPath: entitlements))
        defer { unlink(entitlements) }

        for debuggable in [false, true] {
            let copy = socket.directory + "/probe-\(debuggable)"
            defer { unlink(copy) }
            try #require(run("/usr/bin/lipo", ["/usr/bin/nc", "-thin", architecture, "-output", copy]) == 0)
            let sign = ["--sign", "-", "--force", "--identifier", "dev.example.passstore-probe"]
                + (debuggable ? ["--entitlements", entitlements] : []) + [copy]
            try #require(run("/usr/bin/codesign", sign) == 0)

            let child = try Child(copy, ["-U", socket.path])
            defer { child.stop() }
            let connection = try socket.accept()
            defer { close(connection) }
            let token = try PeerAuditToken.ofPeer(socket: connection)
            let pin = try DevelopmentPin.ofCode(atPath: copy)
            let pinned = PeerCodeRequirement.developmentCDHash(pin.cdhash).requirementText
            let noTaskAllow = pinned + " and !(entitlement[\"com.apple.security.get-task-allow\"] exists)"

            #expect(CodeSigning.check(token, satisfiesRequirementText: pinned) == .satisfied)
            #expect((CodeSigning.check(token, satisfiesRequirementText: noTaskAllow) == .satisfied) == !debuggable)
            // Ad-hoc is not Developer ID, whatever else matches.
            #expect(CodeSigning.check(token, satisfiesRequirementText: pinned + " and " + PeerCodeRequirement.releaseDistributionClause) != .satisfied)
        }
    }
}

private func run(_ executable: String, _ arguments: [String]) throws -> Int32 {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: executable)
    process.arguments = arguments
    process.standardOutput = FileHandle.nullDevice
    process.standardError = FileHandle.nullDevice
    try process.run()
    process.waitUntilExit()
    return process.terminationStatus
}

@Suite("Code requirements")
struct PeerCodeRequirementTests {
    @Test func requirementText() throws {
        let team = try PeerCodeRequirement.team("ABCDE12345", signingIdentifier: "app.makio.PassStore.cli")
        #expect(team.requirementText
            == #"identifier "app.makio.PassStore.cli" and anchor apple generic and certificate leaf[subject.OU] = "ABCDE12345""#)
        #expect(!team.isDevelopment)
        let pin = PeerCodeRequirement.developmentCDHash(Data([0x01, 0xAB] + Array(repeating: 0, count: 18)))
        #expect(pin.requirementText == #"cdhash H"01ab000000000000000000000000000000000000""#)
        #expect(pin.isDevelopment)
    }

    @Test(arguments: ["", "abcde12345", "ABCDE1234", "ABCDE123456", "ABCDE1234\"", "ABCDE 2345"])
    func invalidTeamsAreRefused(_ team: String) {
        #expect(throws: PeerRequirementError.invalidTeamIdentifier) { try PeerCodeRequirement.team(team, signingIdentifier: "a.b") }
    }

    @Test(arguments: ["", "a\" or anchor apple", "a b", "é.example"])
    func invalidIdentifiersAreRefused(_ identifier: String) {
        #expect(throws: PeerRequirementError.invalidSigningIdentifier) { try PeerCodeRequirement.team("ABCDE12345", signingIdentifier: identifier) }
    }

    @Test func pinsMustBeCDHashes() {
        #expect(throws: PeerRequirementError.invalidCDHash) { try DevelopmentPin(cdhash: Data(count: 32)) }
    }

    static func identity(anchor: CodeAnchor, team: String?, valid: Bool = true) -> Observed<CodeIdentity> {
        .observed(CodeIdentity(signingIdentifier: "app.makio.PassStore", teamIdentifier: team, validityError: valid ? nil : -67050,
                               anchor: anchor, isPlatformBinary: false, isHardenedRuntime: true, cdhash: Data(count: 20)))
    }

    @Test func aSignedBuildRequiresItsOwnTeamEvenWithAPin() throws {
        let pin = try DevelopmentPin(cdhash: Data(count: 20))
        let own = Self.identity(anchor: .developerTeam, team: "ZYXWV98765")
        let expected = PeerCodeRequirement.teamAndIdentifier(teamIdentifier: "ZYXWV98765", signingIdentifier: PassStoreSigningIdentifier.cli)
        #expect(PeerRequirementPolicy.requirement(forPeer: PassStoreSigningIdentifier.cli, ownIdentity: own, developmentPin: nil) == .success(expected))
        #expect(PeerRequirementPolicy.requirement(forPeer: PassStoreSigningIdentifier.cli, ownIdentity: own, developmentPin: pin) == .success(expected))
    }

    @Test func anUnsignedBuildNeedsAnExplicitPin() throws {
        let pin = try DevelopmentPin(cdhash: Data(repeating: 7, count: 20))
        let unsignedCases: [Observed<CodeIdentity>] = [
            Self.identity(anchor: .adHoc, team: nil),
            // A team that is only claimed, or a broken signature, is not a team.
            Self.identity(anchor: .unverified, team: "ZYXWV98765"),
            Self.identity(anchor: .developerTeam, team: "ZYXWV98765", valid: false),
            .notDetermined(.securityError(status: -1)),
        ]
        for own in unsignedCases {
            #expect(PeerRequirementPolicy.requirement(forPeer: "x.y", ownIdentity: own, developmentPin: nil) == .failure(.needsSignedBuild))
            #expect(PeerRequirementPolicy.requirement(forPeer: "x.y", ownIdentity: own, developmentPin: pin) == .success(.developmentCDHash(pin.cdhash)))
        }
    }
}
