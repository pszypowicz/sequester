# Sequester

A macOS menu bar app that keeps SSH keys in the Secure Enclave and serves them to ssh through the standard agent protocol. Private keys are generated inside the Enclave and cannot be exported, so there is no key file on disk to steal. Sequester writes the public half of each key to disk, so `~/.ssh/config` can reference it with a per-host `IdentityFile` entry.

Sequester adds a per-key signing policy aimed at agent-forwarding abuse. If you forward your agent to a remote host, a compromised host can request signatures with any of your keys. It can then hop onward to other servers. For each key, you set how Sequester answers such requests.

## Features

- ECDSA P-256 key generation in the Secure Enclave, with an optional Touch ID requirement enforced by the Enclave itself.
- SSH agent over a Unix socket (identity listing and signing).
- Public key files on disk, one per key.
- Per-key approval policy: per-destination standings plus block-forwarded, approve-local, approve-all, and lock, editable at any time.
- Secrets profiles: Enclave-encrypted KEY=value sets with a per-profile confirmation setting and a bundled CLI that loads them into a command's environment.
- Optional remembered-tap windows on keys and profiles, off by default, closed by a screen lock.
- Start at login via the system login items mechanism, with no separate daemon.

## Install

```
brew install pszypowicz/tap/sequester
```

Or download the notarized `Sequester.dmg` from the [latest release](https://github.com/pszypowicz/sequester/releases/latest) and drag Sequester into Applications. Requires macOS 27 or later.

## Compatibility

Sequester follows semantic versioning, so a breaking change raises the major version. Every 1.x release reads the keychain items and files that an earlier 1.x release wrote. The `sequester` CLI keeps its commands, flags, and exit codes across 1.x. [docs/storage.md](docs/storage.md) lists the older items that 1.0 reads.

## Keys

A key is created with four settings:

| Setting              | Changeable later                                                          |
| -------------------- | ------------------------------------------------------------------------- |
| Name                 | Yes                                                                       |
| Touch ID requirement | No. The Enclave fixes it in the key's access control at creation.          |
| Description          | Yes                                                                       |
| Approval settings    | Yes                                                                       |

`~/.ssh/config` references the `.pub` file, and the name is only a display label. Deleting a key destroys it permanently, and there is nothing to export.

## Approval

This is OpenSSH's destination constraints (`ssh-add -h`) made visual and interactive. Sequester describes the use of a key with the vocabulary of OpenSSH. A **host** is identified by its **host key**, which the app shows as a fingerprint. Each connection has a **session identifier**. Each agent connection is **bound** to its session with a `session-bind@openssh.com` record. The ordered list of those bindings is the **binding chain**, the same thing OpenSSH writes as `vm1>github.com`.

The `session-bind` record carries the host key, the session identifier, a signature, and an `is_forwarding` byte. That byte marks whether the connection forwards the agent onward: a **forwarding hop** has `is_forwarding = 1`, and the endpoint the key authenticates to (the **destination host**) has `is_forwarding = 0`. The binding chain of a request is a run of forwarding hops that ends in a destination host. If any hop in a chain forwards, Sequester shows the chain as forwarded.

Each key records the destination hosts it is asked to sign for, keyed by the exact binding chain: github reached directly, github reached through vm1, and github reached through vm2 are three separate records. Each record has a standing you set on the key's page:

- **Neutral** (default): ask before signing.
- **Approved**: sign without asking. For a key without the Touch ID requirement, the approval dialog offers this standing as an option. Approval covers exactly the observed chain. Trust in github reached directly says nothing about forwarded use, and trust through vm1 says nothing about vm2. A standing set on a hop covers every chain through it, so it governs a whole branch at once.
- **Blocked**: deny without any prompt, including the Touch ID prompt. Use it to silence noise and to defeat prompt-fatigue attacks, where a compromised host sends prompts until you approve one.

Per-key settings shape the defaults for chains without an explicit standing. **Approve all requests without asking** signs everything except blocked destinations. **Approve local requests without asking** signs only non-forwarded chains. **Block forwarded requests** denies anything that arrives through a forwarding hop. **Lock to current destinations** keeps each destination on the list working as before. It denies any destination that is not on the list, without asking. With it, you limit a key to exactly the hosts that it is for. The approve settings are offered only for keys without Touch ID, because nothing can skip the Enclave prompt. Blocks always win over approvals.

A key with the Touch ID requirement can keep a tap valid for a window of up to an hour. Several git operations in a row then cost one tap. This is off by default and has a tight scope. A window covers one key that reaches one destination over one exact path. A tap for a host therefore says nothing about the same host reached another way. No window ever opens for a request that arrived through a forwarding hop, because there the Touch ID prompt is the last human gate. Locking the screen closes every open window.

Sequester verifies the signature of each binding against its host key. A silent signature also requires that the session identifier of the request matches the destination binding. Unknown and unbound chains always ask. If you deny a request for a host that the key never signed for, Sequester logs it and does not add it to the destinations. A probe therefore cannot grow the list.

Every signature posts a notification identifying the key and destination host, so unexpected use is visible.

## Secrets profiles

Sequester also stores API tokens, such as PATs and service-principal secrets, as secrets profiles. A secrets profile is a named set of KEY=value pairs. Sequester encrypts the set as one blob under a Secure Enclave key, and a bundled CLI loads it into the environment of a command. The app applies the policy, shows the prompt, and decrypts the values. A profile decrypts as one blob, so loading several variables costs one Touch ID tap.

Each profile chooses at creation how its reads are confirmed, and the choice is permanent:

| Confirmation                     | Behavior                                                                    | Enforced by       |
| -------------------------------- | --------------------------------------------------------------------------- | ----------------- |
| Touch ID on every read (default) | The Enclave refuses to decrypt without Touch ID, so every read costs a tap. | Secure Enclave    |
| Confirm every read               | Sequester asks in a dialog, which can waive the chosen window.              | Sequester         |
| No prompt                        | Reads proceed unattended, for automation that cannot answer a prompt.       | Notification only |

Any profile can also remember a confirmation for a window of up to an hour, so a burst of commands costs one tap. This is off by default. Locking the screen closes any open window, and a change to the profile closes it too.

Only the first is enforced by hardware. The second is an app-level gate in front of a key that the app can use without the gate. The third is no gate at all. Whichever you pick, every read posts a notification. If nothing asked first, the notification wording stands out, so unattended use stays visible. Creating, updating, or deleting a profile always asks for confirmation in the app.

Sequester offers no per-app permissions for secrets, by design. Any program that you run can execute the CLI. macOS attributes each command to a terminal or IDE, but that attribution does not bind an attacker. An allowlist of approved apps therefore promises a boundary that the app cannot hold. Prompts and notifications name where a request came from because that is useful context, and nothing decides access on it. The authorization is yours, per read, or waived by the confirmation setting you chose. SSH keys are different and keep their per-app rules. There, Sequester verifies the requester from the connection itself, and it verifies each destination against a host key that the remote proved it holds.

With the lid closed, every Touch ID prompt routes to a paired Apple Watch instead (a double press of the side button approves). To use the Watch, turn on "Use your Apple Watch to unlock your applications and your Mac" in System Settings. Without it, the prompts fall back to a password.

The `sequester` CLI ships inside the app bundle. Put it on PATH once:

```
"/Applications/Sequester.app/Contents/MacOS/sequester-cli" install-cli
```

Then:

```
sequester secret set deploy GITHUB_TOKEN NPM_TOKEN   # values are prompted, never on argv
sequester secret list
sequester env exec deploy -- terraform apply         # recommended: values exist only in the child env
eval "$(sequester env export deploy)"                # posix shells
sequester env export deploy --format fish | source   # fish
sequester secret rm deploy
```

`env exec` is the recommended path because values go straight into the child process. `env export` prints plaintext to stdout, where a terminal transcript or the context of an AI coding agent can capture it. A profile created with `--no-export` refuses `env export`. The other creation flag is `--prompt touch-id|confirm|none`.

One limitation is accepted by design: variables in a child's environment are readable by other processes of the same user for the child's lifetime, which envchain and the password-manager CLIs share.

## Setup

The socket and the public key files live in the app's sandbox container. Copy the exact paths from the app. The socket path is on the General page, and each key shows its file path on its own page. Then point ssh at them in `~/.ssh/config`:

```
Host *
    IdentityAgent ~/Library/Containers/cz.szypowi.sequester/Data/.sequester/agent.sock

Host myserver
    HostName myserver.example.com
    IdentityFile ~/Library/Containers/cz.szypowi.sequester/Data/.sequester/<key file>.pub
    IdentitiesOnly yes
```

## Claude Code

The repository ships a Claude Code plugin with a skill for working on a Mac where Sequester holds the SSH keys and API tokens. Claude loads secrets profiles through `sequester env exec` and keeps their values out of the session. If an SSH signature or a secrets read waits for your approval while you are away, Claude makes one attempt. It then gives you the exact command to run later.

```
/plugin install sequester --marketplace pszypowicz/sequester
```

On Claude Code older than 2.1.275, add the marketplace first with `claude plugin marketplace add pszypowicz/sequester`, then run `claude plugin install sequester@sequester`.

## Security model

- Private keys live in the Secure Enclave. The app and the agent only ever hold an encrypted key handle that is useless on any other machine, and signing happens inside the Enclave.
- The Touch ID requirement is enforced by the Enclave's access control, independently of any app-level dialog.
- Approval dialogs are an app-level policy layer enforced for every signature the agent performs.
- The app runs in the App Sandbox with no network entitlement. Its file access is limited to the container, and the agent process cannot open network connections.
- Key handles and metadata are stored in the login keychain. [docs/storage.md](docs/storage.md) documents the exact layout and how to inspect or remove items from the CLI.
- Secrets profile values are encrypted to a Secure Enclave key-agreement key. The ciphertext and the key handle share one keychain item, so another process of the same user can neither read nor swap it. The secrets protocol runs on its own socket, never on the agent socket that `ssh -A` forwards to remote hosts.

## Building

Requires macOS 27 or later, the Xcode 27.3 command line tools, and a Developer ID certificate.

```
make build      # signed bundle in .build/Sequester.app
make install    # copy to /Applications
make dev        # build and (re)launch
make test       # unit tests
```

`scripts/bundle.sh --identity adhoc` produces an unsigned local build. `scripts/build-icon.sh` regenerates `Resources/Sequester.icns` from `scripts/generate-icon.swift`. `scripts/agent-e2e.py` tests the running agent end to end over the socket. `scripts/secrets-e2e.py` does the same for the secrets socket. The app binary also accepts a hidden `--selftest` flag that tests Enclave and keychain access without a UI.

## Debugging

The app logs to the unified logging system under the subsystem `cz.szypowi.sequester`. It uses these categories:

- `agent`: protocol events and sign decisions.
- `server`: socket lifecycle and connection provenance.
- `store`: key CRUD and Enclave operations.
- `secrets`: profile operations and read decisions.
- `app`: launch, approval dialogs, and the login item.

Some shells ship a `log` builtin that shadows the system tool, so call it by its absolute path. Stream it live with this command:

```
/usr/bin/log stream --predicate 'subsystem == "cz.szypowi.sequester"' --level debug --style compact
```

For past events, use `/usr/bin/log show --last 1h --predicate 'subsystem == "cz.szypowi.sequester"'`, or filter for the subsystem in Console.app. Key names, fingerprints, and the names of requesting processes are logged with public privacy, so the log stays readable. No secret material passes through any log line.

## Acknowledgements

The idea and several implementation patterns come from [Secretive](https://github.com/maxgoedjen/secretive) (MIT).

## License

MIT. See LICENSE.
