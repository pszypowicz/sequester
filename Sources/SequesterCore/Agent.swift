import Foundation
import OSLog

/// One verified session-bind@openssh.com record. OpenSSH 8.9+ clients bind
/// every agent connection to the SSH session it serves, flagging
/// connections opened on behalf of a forwarded agent. A forwarded
/// connection accumulates one binding per hop. Only bindings whose
/// signature verified against the host key are ever stored.
public struct SessionBinding: Sendable, Hashable {
    public let hostKeyAlgorithm: String
    public let hostKeyFingerprint: String
    public let isForwarding: Bool
    /// The session identifier the binding is for; a signature is only
    /// issued silently when the request's own session identifier matches
    /// the destination binding.
    public let sessionID: Data
}

/// Per-connection state. A connection's messages are handled strictly
/// serially by one loop, so mutation is single-threaded despite the
/// unchecked conformance.
public final class AgentSession: @unchecked Sendable {
    public let provenance: Provenance
    /// Instance id of the responsible process (the terminal/IDE), for scoping
    /// "allow for this session" grants. Resolved once at connection time.
    public let responsibleInstanceID: String?
    public var bindings: [SessionBinding] = []

    public init(provenance: Provenance) {
        self.provenance = provenance
        self.responsibleInstanceID = ProvenanceTracer.responsibleInstanceID(forPid: provenance.pid)
    }

    public var bindingChain: [BindingHop] {
        bindings.map {
            BindingHop(fingerprint: $0.hostKeyFingerprint, algorithm: $0.hostKeyAlgorithm, forwarding: $0.isForwarding)
        }
    }
}

/// Classifies how the user took part in a signature.
enum SigningInteraction {
    /// True when the signature happened with no user interaction at all:
    /// no app dialog, and on a Touch ID key, a reused tap in place of a
    /// fresh Enclave prompt.
    static func silent(dialogShown: Bool, authRequired: Bool, reusedAuthorization: Bool) -> Bool {
        !dialogShown && (!authRequired || reusedAuthorization)
    }
}

/// The facts of a signature request presented for confirmation.
public struct ApprovalRequest: Sendable {
    public let keyName: String
    public let provenance: Provenance
    public let bindingChain: [BindingHop]
    /// Whether "don't ask again" is offered; false for unbound requests,
    /// which have no destination to remember.
    public let canRemember: Bool
    /// The requesting app's current standing, so the dialog can show whether
    /// an authorization decision is being asked for.
    public let appStanding: AppStanding

    public init(keyName: String, provenance: Provenance, bindingChain: [BindingHop],
                canRemember: Bool, appStanding: AppStanding) {
        self.keyName = keyName
        self.provenance = provenance
        self.bindingChain = bindingChain
        self.canRemember = canRemember
        self.appStanding = appStanding
    }
}

public struct ApprovalDecision: Sendable {
    public var allowed: Bool
    /// Approve the destination so future requests on this exact path sign
    /// without asking.
    public var remember: Bool
    /// A name the user gave the destination host while answering.
    public var destinationName: String?
    /// What to remember about the requesting app beyond this signature.
    public var appScope: AppScope

    public init(allowed: Bool, remember: Bool = false, destinationName: String? = nil,
                appScope: AppScope = .once) {
        self.allowed = allowed
        self.remember = remember
        self.destinationName = destinationName
        self.appScope = appScope
    }

    public static let deny = ApprovalDecision(allowed: false)
}

/// Presented with the facts of a signature request, returns the user's
/// decision. The app implements this with a dialog.
public protocol SigningApprover: Sendable {
    func approve(_ request: ApprovalRequest) async -> ApprovalDecision
}

/// Notified after every successful signature so unexpected use surfaces.
/// `silent` is true when the signature happened with no user interaction
/// at all (no dialog and no Touch ID prompt), which is the case worth
/// noticing.
public protocol SigningNotifier: Sendable {
    /// `firstUse` marks the key's first signature for this binding chain,
    /// which the user may want to hear about even when routine signatures
    /// are silenced. `overrides` carries the key's own notification
    /// settings, since only the agent has its metadata at hand.
    func signed(keyName: String, authRequired: Bool, bindingChain: [BindingHop],
                silent: Bool, reusedAuthorization: Bool, firstUse: Bool,
                overrides: KeyNotificationOverride?)
    /// A request refused by policy before any prompt, so the user learns why
    /// a signature the terminal only reports as "agent refused operation" was
    /// turned down.
    func denied(keyName: String, authRequired: Bool, requester: String,
                bindingChain: [BindingHop], reason: PolicyEngine.DenialReason,
                overrides: KeyNotificationOverride?)
}

/// The SSH agent protocol handler: parses one client message, produces one
/// response. Only the read-side of the protocol is implemented; add/remove
/// operations are the app's job, so ssh-add mutations report failure.
public struct Agent: Sendable {

    private enum MessageType: UInt8 {
        case requestIdentities = 11
        case signRequest = 13
        case protocolExtension = 27
    }

    private enum Response {
        static let failure = Data([5])
        static let success = Data([6])
        static let identitiesAnswer: UInt8 = 12
        static let signResponse: UInt8 = 14
    }

    private let approver: any SigningApprover
    private let notifier: (any SigningNotifier)?

    public init(approver: any SigningApprover, notifier: (any SigningNotifier)? = nil) {
        self.approver = approver
        self.notifier = notifier
    }

    public func handle(message: Data, session: AgentSession) async -> Data {
        var reader = SSHWireReader(message)
        guard let rawType = try? reader.readByte() else { return Response.failure }
        switch MessageType(rawValue: rawType) {
        case .requestIdentities:
            return identitiesAnswer()
        case .signRequest:
            return await signResponse(reader: &reader, session: session)
        case .protocolExtension:
            return handleExtension(reader: &reader, session: session)
        case nil:
            Log.agent.log("Unhandled agent message type \(rawType, privacy: .public)")
            return Response.failure
        }
    }

    private func identitiesAnswer() -> Data {
        let keys = EnclaveKeyStore.list()
        Log.agent.debug("Listing \(keys.count, privacy: .public) identities")
        var payload = Data([Response.identitiesAnswer])
        payload.append(SSHWire.uint32(UInt32(keys.count)))
        for key in keys {
            payload.append(SSHWire.lengthPrefixed(key.publicKeyBlob))
            payload.append(SSHWire.lengthPrefixed(key.effectiveComment))
        }
        return payload
    }

    private func signResponse(reader: inout SSHWireReader, session: AgentSession) async -> Data {
        guard let keyBlob = try? reader.readString(),
              let dataToSign = try? reader.readString() else {
            return Response.failure
        }
        guard let key = EnclaveKeyStore.find(publicKeyBlob: keyBlob) else {
            Log.agent.log("Sign request for unknown key from \(session.provenance.displayName, privacy: .public)")
            return Response.failure
        }

        let bindingChain = session.bindingChain
        let appStanding = resolveAppStanding(key: key, session: session)
        let outcome = PolicyEngine.outcome(key: key, bindingChain: bindingChain,
                                           appStanding: appStanding, trust: session.provenance.trust)
        var decision = outcome.decision
        // A silent allow, and a remembered tap, are only trustworthy when
        // the signature is tied to the destination that was actually bound.
        // Without that tie a verified binding for one session could be
        // reused to authorize a signature for another, so downgrade to
        // asking, and keep the request out of any window.
        let bound = destinationBound(session: session, dataToSign: dataToSign)
        if decision == .allow && !bound {
            Log.agent.log("Downgrading allow to ask for \(key.name, privacy: .public): request not bound to the destination session")
            decision = .ask
        }

        // The destinations list grows only after a signature succeeds, so a
        // refused or canceled probe cannot add to it. The refusal lives in
        // the log instead.
        let known = key.destinations.contains { $0.hops == bindingChain }
        Log.agent.log("Sign request: key \(key.name, privacy: .public), requester \(session.provenance.displayName, privacy: .public) (pid \(session.provenance.pid, privacy: .public)), trust \(String(describing: session.provenance.trust), privacy: .public), app \(String(describing: appStanding), privacy: .public), chain \(DestinationRecord.bindingChainID(bindingChain), privacy: .public), decision \(String(describing: decision), privacy: .public)")

        var dialogShown = false
        var rememberApproval = false
        switch decision {
        case .deny:
            if !known, let destination = bindingChain.last {
                Log.agent.log("Refused signature for \(destination.fingerprint, privacy: .public) with \(key.name, privacy: .public); denied by policy, not added to destinations")
            }
            if let reason = outcome.denialReason {
                notifier?.denied(keyName: key.name, authRequired: key.authRequired,
                                 requester: session.provenance.displayName,
                                 bindingChain: bindingChain, reason: reason,
                                 overrides: key.notifications)
            }
            return Response.failure
        case .allow:
            break
        case .ask:
            // Non-Touch-ID keys always show the app dialog. Touch ID keys show
            // it only when an app-authorization decision is needed (an unknown
            // app), since the Enclave prompt cannot capture allow/block; once
            // the app is authorized they go straight to the Enclave prompt,
            // which carries the request context in its reason string.
            if !key.authRequired || appStanding == .unknown {
                dialogShown = true
                let approval = await approver.approve(ApprovalRequest(
                    keyName: key.name,
                    provenance: session.provenance,
                    bindingChain: bindingChain,
                    canRemember: !bindingChain.isEmpty && !key.authRequired,
                    appStanding: appStanding
                ))
                applyAppDecision(approval.appScope, session: session)
                if let destination = bindingChain.last, let name = approval.destinationName {
                    HostNames.shared.setName(name, for: destination.fingerprint)
                }
                // "Don't ask again" applies to either choice: allow remembers
                // as approved, deny remembers as blocked, which lets one
                // dialog end a stream of requests.
                // A remembered block applies at once. A remembered approval
                // waits for the signature to succeed, so a failed signature
                // leaves no approved destination behind.
                if approval.remember, !bindingChain.isEmpty {
                    if approval.allowed {
                        rememberApproval = true
                    } else {
                        EnclaveKeyStore.setDestinationState(name: key.name, hops: bindingChain, state: .blocked)
                    }
                }
                guard approval.allowed else {
                    Log.agent.log("Denied signature with \(key.name, privacy: .public) for \(session.provenance.displayName, privacy: .public)")
                    return Response.failure
                }
            }
        }

        do {
            let signed = try EnclaveKeyStore.sign(
                name: key.name,
                data: dataToSign,
                reason: signReason(key: key, session: session, bindingChain: bindingChain),
                windowScope: AuthorizationScope.key(key.name, bindingChain: bindingChain,
                                                    destinationBound: bound)
            )
            let raw = signed.signature
            Log.agent.log("Signed with \(key.name, privacy: .public) for \(session.provenance.displayName, privacy: .public)")
            if rememberApproval {
                EnclaveKeyStore.setDestinationState(name: key.name, hops: bindingChain, state: .approved)
            }
            let firstUse = !bindingChain.isEmpty
                && EnclaveKeyStore.recordObservation(name: key.name, hops: bindingChain, createIfNew: true) == .added
            let silent = SigningInteraction.silent(dialogShown: dialogShown, authRequired: key.authRequired,
                                                   reusedAuthorization: signed.reusedAuthorization)
            notifier?.signed(keyName: key.name, authRequired: key.authRequired,
                             bindingChain: bindingChain, silent: silent,
                             reusedAuthorization: signed.reusedAuthorization,
                             firstUse: firstUse, overrides: key.notifications)
            var payload = Data([Response.signResponse])
            payload.append(SSHWire.lengthPrefixed(OpenSSH.p256SignatureBlob(rawSignature: raw)))
            return payload
        } catch {
            // Touch ID cancellation lands here too; a failure response makes
            // the client report a clean "agent refused operation".
            Log.agent.error("Signing with \(key.name, privacy: .public) failed: \(error.localizedDescription, privacy: .public)")
            return Response.failure
        }
    }

    /// The signed userauth blob begins with the session identifier. A
    /// silent signature requires it to match the destination binding, so a
    /// binding captured for one session cannot authorize another.
    private func destinationBound(session: AgentSession, dataToSign: Data) -> Bool {
        Self.isDestinationBound(bindings: session.bindings, dataToSign: dataToSign)
    }

    /// True when the last binding was made for authentication and the
    /// signed data begins with that binding's session identifier. A chain
    /// that ends on a forwarding hop has no destination to bind to.
    static func isDestinationBound(bindings: [SessionBinding], dataToSign: Data) -> Bool {
        guard let destination = bindings.last, !destination.isForwarding else { return false }
        var reader = SSHWireReader(dataToSign)
        guard let signedSessionID = try? reader.readString() else { return false }
        return signedSessionID == destination.sessionID
    }

    /// Resolves the requesting app's effective standing from the per-key
    /// override, the global authorization store, and the in-memory session
    /// grants.
    private func resolveAppStanding(key: KeyMetadata, session: AgentSession) -> AppStanding {
        AppPolicy.standing(
            identityKey: session.provenance.identityKey,
            instance: session.responsibleInstanceID,
            perKeyRules: key.appRules,
            globalLookup: { AppAuthorizationStore.state(for: $0) },
            sessionAllowed: { AppSessionGrants.shared.isAllowed(identity: $0, instance: $1) },
            sessionBlocked: { AppSessionGrants.shared.isBlocked(instance: $0) }
        )
    }

    private func applyAppDecision(_ scope: AppScope, session: AgentSession) {
        AppDecisionRecorder.apply(scope, provenance: session.provenance,
                                  instanceID: session.responsibleInstanceID)
    }

    private func signReason(key: KeyMetadata, session: AgentSession, bindingChain: [BindingHop]) -> String {
        var reason = "sign an SSH request with key \"\(key.name)\""
        if let destination = bindingChain.last {
            reason += " for \(HostNames.shared.label(for: destination.fingerprint))"
        }
        if bindingChain.contains(where: { $0.forwarding }) {
            reason += " (FORWARDED)"
        }
        // The requester name is attacker-controlled, so it comes last, after
        // the authoritative key and destination that it must not be able to
        // forge, and it is sanitized in Provenance.displayName.
        reason += ", requested by \(session.provenance.displayName)"
        return reason
    }

    /// Records the binding only if its signature verifies against the host
    /// key. A forged binding (a host key the sender does not control)
    /// fails verification and is rejected, so it never enters the binding chain the
    /// policy sees.
    private func handleExtension(reader: inout SSHWireReader, session: AgentSession) -> Data {
        guard let name = try? reader.readUTF8String() else { return Response.failure }
        guard name == "session-bind@openssh.com" else {
            Log.agent.log("Unsupported agent extension \(name, privacy: .public)")
            return Response.failure
        }
        guard let hostKeyBlob = try? reader.readString(),
              let sessionID = try? reader.readString(),
              let signature = try? reader.readString(),
              let forwardingByte = try? reader.readByte() else {
            return Response.failure
        }
        // Bound the chain: a client could otherwise append host keys it
        // controls without limit, and the policy re-scans the chain on every
        // sign. Real forwarding chains are short.
        guard session.bindings.count < 32 else {
            Log.agent.log("Rejected session-bind: chain length limit reached, requester \(session.provenance.displayName, privacy: .public)")
            return Response.failure
        }
        let fingerprint = OpenSSH.fingerprintSHA256(blob: hostKeyBlob)
        guard HostKeyVerifier.verify(hostKey: hostKeyBlob, signature: signature, over: sessionID) else {
            Log.agent.log("Rejected session-bind with an invalid signature for \(fingerprint, privacy: .public), requester \(session.provenance.displayName, privacy: .public)")
            return Response.failure
        }
        let binding = SessionBinding(
            hostKeyAlgorithm: OpenSSH.blobAlgorithm(hostKeyBlob) ?? "unknown",
            hostKeyFingerprint: fingerprint,
            isForwarding: forwardingByte != 0,
            sessionID: sessionID
        )
        // The ordering rules ssh-agent enforces. A connection bound for
        // authentication is complete, so any later bind on it is refused.
        // A session identifier binds once: repeating the same binding is a
        // no-op, and binding it to another host key or direction is refused.
        if let last = session.bindings.last, !last.isForwarding {
            Log.agent.log("Rejected session-bind after an authentication binding, requester \(session.provenance.displayName, privacy: .public)")
            return Response.failure
        }
        if let earlier = session.bindings.first(where: { $0.sessionID == sessionID }) {
            if earlier == binding { return Response.success }
            Log.agent.log("Rejected session-bind reusing a session identifier for \(fingerprint, privacy: .public), requester \(session.provenance.displayName, privacy: .public)")
            return Response.failure
        }
        session.bindings.append(binding)
        Log.agent.log("Session bound to \(binding.hostKeyFingerprint, privacy: .public) (\(binding.hostKeyAlgorithm, privacy: .public)), forwarding \(binding.isForwarding, privacy: .public), requester \(session.provenance.displayName, privacy: .public)")
        return Response.success
    }
}
