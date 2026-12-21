# Storage

Sequester keeps its state in two places: credentials live in the login keychain, and the files ssh needs live in a flat directory inside the app container. Both are inspectable with standard command line tools. This page describes the exact layout, so anything the app does can also be inspected or done by hand.

## Keychain layout

Every credential is one generic-password item in the login keychain. Each item uses these fields:

- The account attribute holds the name that you see in the app.
- The service attribute identifies the kind of item.
- The label is the text that Keychain Access shows.
- The value holds the secret material.
- The generic attribute holds the metadata JSON that the UI shows.

| Kind               | Service                         | Account                          |
| ------------------ | ------------------------------- | -------------------------------- |
| SSH keys           | `cz.szypowi.sequester.keys`     | key name                         |
| Secrets profiles   | `cz.szypowi.sequester.profiles` | profile name                     |
| App authorizations | `cz.szypowi.sequester.apps`     | `authorizations` (a single item) |

What the value of each kind holds:

- A key item's value is the `dataRepresentation` of the Secure Enclave key. It is an encrypted handle that only the Enclave of the Mac that created it can use. The private key never leaves the Enclave, and this handle is the only reference to it. If you delete the item, the key is gone permanently.
- A profile item's value is a JSON envelope. It holds the Enclave key handle of the profile and the sealed values blob. The envelope versions the two together, so the ciphertext and its key can only change as a pair.
- The app authorizations value is a JSON array with every app's standing, kept in one item.

Credentials are keychain items rather than files in the container because the keychain restricts writes to the app's code signature. Another process of the same user can edit a file that the user owns. But it cannot swap a sealed blob or add itself to the app allowlist stored this way.

## Inspecting items

List every item of one kind by name (substitute the service string for the other kinds):

```sh
security dump-keychain ~/Library/Keychains/login.keychain-db \
  | grep -B 20 '"svce"<blob>="cz.szypowi.sequester.keys"' \
  | grep '"acct"<blob>'
```

Show the attributes of a single item:

```sh
security find-generic-password -s cz.szypowi.sequester.keys -a <name>
```

Attributes and metadata are readable without any prompt. Reading an item's value with `-w` asks for authorization, because the items belong to the app's code signature. A key handle read that way is of little use anyway, since it only works inside the Enclave that created it.

## Removing items

```sh
security delete-generic-password -s cz.szypowi.sequester.keys -a <name>
```

Each invocation removes one matching item and prints its attributes as it goes. Deleting a key item permanently discards the Enclave private key behind it. The next time the app becomes active, it picks up changes made this way.

## Files on disk

Everything outside the keychain lives in one flat directory:

```
~/Library/Containers/cz.szypowi.sequester/Data/.sequester/
├── agent.sock     # the SSH agent socket (SSH_AUTH_SOCK points here)
├── secrets.sock   # the secrets protocol socket, never forwarded with the agent
└── <stem>.pub     # one public key file per key
```

The path sits inside the app container because the sandboxed app resolves its home directory there. The ssh client and other processes outside the sandbox can follow the path without restriction. The stem of each `.pub` filename is the first 16 hex characters of the SHA-256 of the public key blob. A key rename therefore never moves the file that your ssh configuration references. The files carry mode 0600 because ssh refuses an `IdentityFile` that a group or other users can read.

On every launch, the app rewrites each `.pub` file whose content drifted from its key. It also deletes each `.pub` file that no key claims. The app skips this deletion while an unreadable key item exists. The filename of such an item lives in the metadata that did not decode, so its file must not be mistaken for a stale one.

## Items from other versions

Sequester 1.0 reads the items that version 0.2.1 or later wrote, and every later 1.x release reads them too. There are no migrations. A 1.x release adds only fields that older items can omit.

An item from 0.2.0 or earlier, or from a later major version, does not decode. It still reserves its name, and a key item can still hold an Enclave key. The sidebar therefore shows it as a grayed-out unreadable entry, and the item does not disappear. To delete the entry, right-click it and type its name to confirm. When you remove the last unreadable key item, the file sync prunes the `.pub` files left behind.

The CLI commands above reach the same items, so the UI is a convenience rather than a requirement. A recreated key is a new key pair, and its public half must replace the old one on every host and service that used it.
