import Foundation
@testable import PassStoreAgentCore
import PassStoreIPC
import Testing

@Suite("Agent host app and requirements")
struct AgentHostTests {
    /// A fake `PassStore.app` with the agent's executable at its place.
    final class FakeBundle {
        let root: URL
        let app: URL
        let executable: URL

        init(name: String = "PassStore.app", identifier: String = "app.makio.PassStore", build: String? = "42") throws {
            root = FileManager.default.temporaryDirectory.appendingPathComponent("AgentHostTests-\(UUID().uuidString)")
            app = root.appendingPathComponent(name)
            executable = app.appendingPathComponent("Contents/Helpers/PassStoreAgent")
            try FileManager.default.createDirectory(at: executable.deletingLastPathComponent(), withIntermediateDirectories: true)
            try Data().write(to: executable)
            var plist: [String: Any] = ["CFBundleIdentifier": identifier]
            if let build { plist["CFBundleVersion"] = build }
            try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
                .write(to: app.appendingPathComponent("Contents/Info.plist"))
        }

        deinit { try? FileManager.default.removeItem(at: root) }
    }

    @Test func theAgentFindsTheAppItLivesIn() throws {
        let bundle = try FakeBundle()
        let host = try AgentHostApp.locate(executablePath: bundle.executable.path).get()
        #expect(host.bundleURL.resolvingSymlinksInPath().path == bundle.app.resolvingSymlinksInPath().path)
        #expect(host.build == "42")
    }

    /// N2: the agent tells an update of its own bundle from an app of another build by reading
    /// the bundle again.
    @Test func theInstalledBuildIsReadAgainFromDisk() throws {
        let bundle = try FakeBundle()
        let host = try AgentHostApp.locate(executablePath: bundle.executable.path).get()
        #expect(host.installedBuild() == "42")
        try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": "app.makio.PassStore", "CFBundleVersion": "43"], format: .xml, options: 0)
            .write(to: bundle.app.appendingPathComponent("Contents/Info.plist"))
        #expect(host.build == "42")
        #expect(host.installedBuild() == "43")
        try FileManager.default.removeItem(at: bundle.app)
        #expect(host.installedBuild() == nil)
    }

    @Test func aLinkIsResolvedToWhereItPoints() throws {
        let bundle = try FakeBundle()
        let link = bundle.root.appendingPathComponent("Other.app/Contents/Helpers/PassStoreAgent")
        try FileManager.default.createDirectory(at: link.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: bundle.executable)
        let host = try AgentHostApp.locate(executablePath: link.path).get()
        #expect(host.bundleURL.lastPathComponent == "PassStore.app")
    }

    @Test func anythingElseIsRefused() throws {
        #expect(AgentHostApp.locate(executablePath: "/usr/local/bin/PassStoreAgent") == .failure(.notInAppBundle))
        #expect(AgentHostApp.locate(executablePath: "/tmp/PassStore/Contents/Helpers/PassStoreAgent") == .failure(.notInAppBundle))
        let other = try FakeBundle(identifier: "com.example.Other")
        #expect(AgentHostApp.locate(executablePath: other.executable.path) == .failure(.notPassStore))
        let noBuild = try FakeBundle(build: nil)
        #expect(AgentHostApp.locate(executablePath: noBuild.executable.path) == .failure(.invalidBuild))
        let badBuild = try FakeBundle(build: "1 2")
        #expect(AgentHostApp.locate(executablePath: badBuild.executable.path) == .failure(.invalidBuild))
    }

    // MARK: Requirements (X7)

    static func identity(anchor: CodeAnchor, team: String?) -> Observed<CodeIdentity> {
        .observed(CodeIdentity(
            signingIdentifier: PassStoreSigningIdentifier.agent, teamIdentifier: team, validityError: nil,
            anchor: anchor, isPlatformBinary: false, isHardenedRuntime: true, cdhash: nil
        ))
    }

    @Test func aTeamSignedAgentHoldsBothPeersToItsTeam() throws {
        let requirements = try AgentPeerRequirements.resolve(ownIdentity: Self.identity(anchor: .developerTeam, team: "ABCDE12345")).get()
        #expect(requirements.app.code == .teamAndIdentifier(teamIdentifier: "ABCDE12345", signingIdentifier: "app.makio.PassStore"))
        #expect(requirements.tool.code == .teamAndIdentifier(teamIdentifier: "ABCDE12345", signingIdentifier: "app.makio.PassStore.cli"))
    }

    @Test(arguments: [CodeAnchor.adHoc, .unverified, .apple])
    func anUnsignedAgentServesNothing(_ anchor: CodeAnchor) {
        #expect(AgentPeerRequirements.resolve(ownIdentity: Self.identity(anchor: anchor, team: nil)) == .failure(.needsSignedBuild))
    }

    @Test func thisTestProcessCannotServe() {
        // The test runner is not signed by a team: the agent's own check refuses it.
        #expect(AgentPeerRequirements.resolve(ownIdentity: CodeSigning.ownIdentity()) == .failure(.needsSignedBuild))
    }
}
