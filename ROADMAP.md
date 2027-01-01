# Roadmap

## Goal

A standalone, open-source, offline-capable application for encrypting, signing, decrypting and verifying messages and files. Users hold their own keys, and the encrypted result can travel over any service that delivers it intact: email, chat, cloud storage or a USB drive.

Gmail was this project's starting point. It becomes the first optional integration.

**The app will not have** accounts, a hosted server, telemetry, its own cryptographic algorithms, or its own encryption format. It uses standard OpenPGP, so people can reply from GnuPG, Thunderbird or Proton Mail.

**It does not try to** hide who is talking to whom, protect a computer that is already compromised, or recover a forgotten passphrase without a recovery code that its owner set up in advance.

## Where the project stands

| Capability | State |
| --- | --- |
| Identity, encrypted vault, rotation, backup, key export and import | Implemented |
| Optional recovery code for a forgotten passphrase | Implemented, not yet tried in real use |
| Contacts, fingerprint verification, key-change detection, revocation | Implemented |
| Encrypting, signing, decrypting and verifying text for several recipients | Implemented |
| Copying and pasting encrypted text without Gmail | Implemented in the key manager page, with a demo-style interface |
| Gmail extension | Implemented. The latest security changes are partly checked in real Gmail; see the [remediation report](docs/SECURITY-REMEDIATION.md#check-in-real-gmail) |
| Installable desktop app | Planned |
| Files | Planned |

Nothing here has been independently audited.

## Phases

Later phases are proposals. Technologies and features are open until each phase is approved.

| Phase | Outcome | Finished when |
| --- | --- | --- |
| 5. Security hardening | Findings from both security reviews are fixed and tested | The [remediation report](docs/SECURITY-REMEDIATION.md) is reviewed and approved |
| 6. Platform-independent core | Encryption, identity and trust rules no longer depend on a browser | The core is tested on its own, the extension works as before, and existing vaults and backups still open. See the [proposal](docs/PHASE-6-PROPOSAL.md) |
| 7. Desktop app | A Windows app for messages, contacts and identity | Two people on separate offline computers can complete the exchange below |
| 8. Files | Encrypting and signing files, including large ones | Large files are processed with bounded memory, and nothing is overwritten without asking |
| 9. Optional integrations | Gmail on the shared core, then others by demand | Each integration uses the same encryption and trust code |

### Phase 7 acceptance test

Two users on separate computers create identities, exchange public keys, compare fingerprints and save each other as contacts. One encrypts and signs a message and sends the result over any service. The other decrypts it and sees who signed it. A tampered message and a changed key are both detected. No encryption step needs an internet connection.

### Candidates for Phase 9

File Explorer menus, a tray icon, keyboard shortcuts, key exchange by QR code, other email services, macOS and Linux.
