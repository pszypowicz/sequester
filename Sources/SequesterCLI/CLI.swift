import ArgumentParser

@main
struct SequesterCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "sequester",
        abstract: "Enclave-gated secrets profiles served by the Sequester app.",
        discussion: """
        Profiles are encrypted under a Secure Enclave key and decrypted by \
        the Sequester app after its policy check, so commands may wait for \
        an approval dialog or a Touch ID prompt.

        Exit codes
          0   Success
          1   Local failure
          2   Refused by policy or authentication
          3   Sequester is not running
          64  Command usage error

        env exec returns the command's own exit status, which can overlap \
        with these codes. It returns 127 if it cannot execute the command.
        """,
        version: "\(BuildMetadata.version) (\(BuildMetadata.gitHash))",
        subcommands: [Secret.self, Env.self, InstallCLI.self]
    )
}
