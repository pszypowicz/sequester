import Foundation
import Testing
@testable import SequesterCore

@Suite struct StorageFormatTests {
    @Test func keyMetadata() throws {
        let json = #"""
        {"name":"sample","keyDescription":"","authRequired":true,"blockForwarded":false,
         "approveAll":false,"autoApprove":false,"locked":true,
         "destinations":[{"hops":[{"fingerprint":"SHA256:vm1","algorithm":"ssh-ed25519","forwarding":true},
                                  {"fingerprint":"SHA256:gh","algorithm":"ssh-ed25519","forwarding":false}],
                          "state":"approved","firstSeen":0,"lastUsed":1,"count":2}],
         "branchRules":[{"hops":[{"fingerprint":"SHA256:vm1","algorithm":"ssh-ed25519","forwarding":true}],
                         "state":"blocked"}],
         "appRules":[],"rememberSeconds":0,"publicKey":"AQ==","createdAt":0}
        """#
        let key = try JSONDecoder().decode(KeyMetadata.self, from: Data(json.utf8))
        #expect(key.publicKey == Data([1]))
        #expect(key.locked)
        #expect(key.destinations.first?.hops.map(\.fingerprint) == ["SHA256:vm1", "SHA256:gh"])
        #expect(key.destinations.first?.state == .approved)
        #expect(key.destinations.first?.count == 2)
        #expect(key.branchRules.first?.state == .blocked)
    }

    @Test func profileMetadata() throws {
        let json = #"""
        {"name":"sample","tier":"confirmEveryRead","variableNames":["A"],"exportDisabled":false,
         "rememberSeconds":0,"publicKey":"AQ==","createdAt":0,"updatedAt":1}
        """#
        let profile = try JSONDecoder().decode(ProfileMetadata.self, from: Data(json.utf8))
        #expect(profile.updatedAt == Date(timeIntervalSinceReferenceDate: 1))
    }

    @Test func profileEnvelope() throws {
        let json = #"{"v":1,"keyData":"AQ==","sealed":"Ag=="}"#
        let value = try JSONDecoder().decode(StoredProfileValue.self, from: Data(json.utf8))
        #expect(value.keyData == Data([1]))
        #expect(value.sealed == Data([2]))
        let unsupported = #"{"v":2,"keyData":"AQ==","sealed":"Ag=="}"#
        #expect(throws: DecodingError.self) {
            try JSONDecoder().decode(StoredProfileValue.self, from: Data(unsupported.utf8))
        }
    }

    @Test func appAuthorizations() throws {
        let json = #"[{"identity":"sample","displayName":"Example","state":"blocked","firstSeen":0,"lastUsed":1}]"#
        let items = try JSONDecoder().decode([AppAuthorization].self, from: Data(json.utf8))
        #expect(items.first?.state == .blocked)
    }
}
