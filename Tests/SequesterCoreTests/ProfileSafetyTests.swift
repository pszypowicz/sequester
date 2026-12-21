import Foundation
import Security
import Testing
import SecretsWire
@testable import SequesterCore

@Suite struct ProfileSafetyTests {
    private let profile = ProfileMetadata(name: "sample", tier: .confirmEveryRead, variableNames: [],
                                          publicKey: Data([1]), createdAt: .distantPast, updatedAt: .distantPast)

    @Test func graceRequiresRememberingAndUnlockedScreen() {
        let windows = SecretsGraceWindows()
        windows.grant(profile: profile.name, seconds: 60)
        #expect(!windows.canReuse(profile, locked: false))
        var enabled = profile
        enabled.rememberSeconds = 60
        #expect(!windows.canReuse(enabled, locked: true))
        #expect(windows.canReuse(enabled, locked: false))
    }

    @Test func replacementPreservesPolicyAndRejectsStaleValues() throws {
        var fresh = profile
        fresh.exportDisabled = true
        fresh.rememberSeconds = 60
        let value = StoredProfileValue(keyData: Data(), sealed: Data([1]))
        let result = try ProfileStorage.updatedMetadata(fresh, value: value, expected: value, variables: ["A"])
        #expect(result.exportDisabled)
        #expect(result.rememberSeconds == 60)
        #expect(result.variableNames == ["A"])
        #expect(result.updatedAt > fresh.updatedAt)
        var stale = value
        stale.sealed = Data([2])
        #expect(throws: KeychainError.self) {
            try ProfileStorage.updatedMetadata(fresh, value: value, expected: stale, variables: [])
        }
    }

    @Test func approvalRequiresSameKeyRevisionAndPolicy() {
        #expect(profile.matchesApproval(profile))
        var edited = profile
        edited.updatedAt = .now
        #expect(!edited.matchesApproval(profile))
        edited = profile
        edited.exportDisabled = true
        #expect(!edited.matchesApproval(profile))
        let replacement = ProfileMetadata(name: profile.name, tier: profile.tier, variableNames: [],
                                          publicKey: Data([2]), createdAt: .distantPast, updatedAt: .distantPast)
        #expect(!replacement.matchesApproval(profile))
    }

    @Test func authorizationReadFailuresAreDistinctFromMissingItems() throws {
        #expect(try AppAuthorizationStore.decode(status: errSecItemNotFound, data: nil).isEmpty)
        #expect(throws: KeychainError.self) {
            try AppAuthorizationStore.decode(status: errSecInteractionNotAllowed, data: nil)
        }
        #expect(throws: KeychainError.self) {
            try AppAuthorizationStore.decode(status: errSecSuccess, data: Data())
        }
    }
}

@Test func embeddedNulIsInvalid() {
    #expect(throws: (any Error).self) {
        try EnclaveProfileStore.validate(values: ["A": "a\0b"])
    }
}

@Test func creationErrorsDistinguishSizeAuthenticationAndStorage() {
    #expect(SecretsBroker.creationFailure(ProfileStoreError.enclaveUnavailable).error == .internalError)
    for error in [ProfileStoreError.profileTooLarge, .valueTooLarge("A"), .tooManyVariables] {
        #expect(SecretsBroker.creationFailure(error).error == .tooLarge)
    }
    for code in [errSecUserCanceled, errSecAuthFailed] {
        let error = NSError(domain: NSOSStatusErrorDomain, code: Int(code))
        #expect(SecretsBroker.creationFailure(error).error == .authFailed)
    }
    #expect(SecretsBroker.creationFailure(KeychainError.corruptItem).error == .internalError)
}

@Test func diagnosticCleanupRequiresMatchingMarkers() {
    var key = KeyMetadata(name: "sample", keyDescription: "selftest", authRequired: false,
                          publicKey: Data(), createdAt: .now)
    #expect(!Selftest.canDelete(key))
    key.keyDescription = "created by --selftest-create-key"
    #expect(Selftest.canDelete(key))

    var profile = ProfileMetadata(name: "sample", tier: .noPrompt, variableNames: ["SEQ_TEST_A", "SEQ_TEST_B"],
                                  publicKey: Data(), createdAt: .now, updatedAt: .now)
    #expect(!Selftest.canDelete(profile))
    profile.selftestName = profile.name
    #expect(Selftest.canDelete(profile))
    profile.name = "other"
    #expect(!Selftest.canDelete(profile))
}
