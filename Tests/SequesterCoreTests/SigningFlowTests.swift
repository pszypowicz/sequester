import Testing
import Foundation
@testable import SequesterCore

/// A signature is silent when nobody saw anything: no app dialog, and on a
/// Touch ID key, a reused tap rather than a fresh Enclave prompt.
@Suite struct SilentSignatureTests {

    @Test func keyWithoutTouchIDAndNoDialogIsSilent() {
        #expect(SigningInteraction.silent(dialogShown: false, authRequired: false, reusedAuthorization: false))
    }

    @Test func aDialogIsNeverSilent() {
        #expect(!SigningInteraction.silent(dialogShown: true, authRequired: false, reusedAuthorization: false))
        #expect(!SigningInteraction.silent(dialogShown: true, authRequired: true, reusedAuthorization: true))
    }

    @Test func aRememberedTapWithNoDialogIsSilent() {
        #expect(SigningInteraction.silent(dialogShown: false, authRequired: true, reusedAuthorization: true))
    }

    @Test func aFreshTouchIDPromptIsNotSilent() {
        #expect(!SigningInteraction.silent(dialogShown: false, authRequired: true, reusedAuthorization: false))
    }
}

/// The destinations list records what a key signed for, plus the standings
/// the user chose. A refused or failed request leaves it alone.
@Suite struct DestinationBookkeepingTests {

    private let github = BindingHop(fingerprint: "SHA256:gh", algorithm: "ssh-ed25519", forwarding: false)
    private let vm1 = BindingHop(fingerprint: "SHA256:vm1", algorithm: "ssh-ed25519", forwarding: true)
    private let now = Date(timeIntervalSince1970: 1_000)

    private func makeKey(destinations: [DestinationRecord] = []) -> KeyMetadata {
        KeyMetadata(
            name: "test", keyDescription: "", authRequired: false,
            destinations: destinations,
            publicKey: Data(count: 65), createdAt: Date(timeIntervalSince1970: 0)
        )
    }

    @Test func aSignatureForANewChainAddsIt() {
        var key = makeKey()
        #expect(key.recordSignature(hops: [github], at: now) == .added)
        #expect(key.destinations.map(\.hops) == [[github]])
        #expect(key.destinations.first?.count == 1)
        #expect(key.destinations.first?.state == .neutral)
    }

    @Test func aSignatureForAKnownChainBumpsIt() {
        var key = makeKey()
        key.recordSignature(hops: [github], at: Date(timeIntervalSince1970: 0))
        #expect(key.recordSignature(hops: [github], at: now) == .updated)
        #expect(key.destinations.count == 1)
        #expect(key.destinations.first?.count == 2)
        #expect(key.destinations.first?.lastUsed == now)
    }

    @Test func rememberingAStandingForANewChainAddsItUnused() {
        var key = makeKey()
        key.setStanding(.blocked, forChain: [vm1, github], at: now)
        #expect(key.destinations.count == 1)
        #expect(key.destinations.first?.state == .blocked)
        #expect(key.destinations.first?.count == 0)
    }

    @Test func rememberingAStandingForAKnownChainKeepsItsUsage() {
        var key = makeKey()
        key.recordSignature(hops: [github], at: now)
        key.setStanding(.approved, forChain: [github], at: now)
        #expect(key.destinations.count == 1)
        #expect(key.destinations.first?.state == .approved)
        #expect(key.destinations.first?.count == 1)
    }
}

/// A signature counts as bound to its destination only when the signed
/// data carries the session identifier of a binding made for
/// authentication.
@Suite struct DestinationBindingTests {

    private func binding(_ sessionID: Data, forwarding: Bool) -> SessionBinding {
        SessionBinding(hostKeyAlgorithm: "ssh-ed25519", hostKeyFingerprint: "SHA256:h",
                       isForwarding: forwarding, sessionID: sessionID)
    }

    private func userauth(_ sessionID: Data) -> Data {
        SSHWire.lengthPrefixed(sessionID) + Data([50])
    }

    @Test func matchingAuthenticationBindingIsBound() {
        let sid = Data(repeating: 1, count: 32)
        #expect(Agent.isDestinationBound(bindings: [binding(sid, forwarding: false)], dataToSign: userauth(sid)))
    }

    @Test func aChainEndingOnAForwardingHopIsNotBound() {
        let sid = Data(repeating: 2, count: 32)
        #expect(!Agent.isDestinationBound(bindings: [binding(sid, forwarding: true)], dataToSign: userauth(sid)))
    }

    @Test func anotherSessionIsNotBound() {
        #expect(!Agent.isDestinationBound(bindings: [binding(Data(repeating: 3, count: 32), forwarding: false)],
                                          dataToSign: userauth(Data(repeating: 4, count: 32))))
    }
}

/// First use is decided where the record is written, so two concurrent
/// signatures cannot both claim it, and a chain remembered from a dialog
/// still announces its first signature.
@Suite struct FirstUseTests {

    private let github = BindingHop(fingerprint: "SHA256:gh", algorithm: "ssh-ed25519", forwarding: false)
    private let now = Date(timeIntervalSince1970: 1_000)

    private func makeKey(locked: Bool = false) -> KeyMetadata {
        KeyMetadata(name: "test", keyDescription: "", authRequired: false, locked: locked,
                    publicKey: Data(count: 65), createdAt: Date(timeIntervalSince1970: 0))
    }

    @Test func theFirstSignatureForARememberedChainIsItsFirstUse() {
        var key = makeKey()
        key.setStanding(.approved, forChain: [github], at: now)
        #expect(key.recordSignature(hops: [github], at: now) == .added)
        #expect(key.recordSignature(hops: [github], at: now) == .updated)
    }

    @Test func aLockedKeyGainsNoNewDestination() {
        var key = makeKey(locked: true)
        #expect(key.recordSignature(hops: [github], at: now) == .skipped)
        #expect(key.destinations.isEmpty)
    }
}
