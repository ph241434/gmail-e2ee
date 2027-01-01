# Phase 6 Proposal: Platform-Independent Core

Status: **proposal, waiting for approval.** No files have been moved.

## Recommendation

Keep the TypeScript and OpenPGP.js code and separate it in small steps, in this repository. About 1,400 lines of encryption, identity and trust code already have no dependency on a page, on Chrome or on a database. The real work is in two places: contact rules that are mixed into database code, and an 850-line page script.

## What can be reused

| Part | Lines | Depends on | Plan |
| --- | --- | --- | --- |
| `src/pgp/*`, `src/crypto`, `src/trust` | 960 | OpenPGP.js and Web Crypto | Move as is |
| `src/contacts/*` | 440 | OpenPGP.js | Move as is |
| `src/ui/keySession.ts`, `sessionBridge.ts` | 150 | nothing platform-specific | Move as is |
| `src/storage/identityVaultStorage.ts` | 140 | IndexedDB | Keep as the browser adapter |
| `src/storage/contactStorage.ts` | 290 | IndexedDB, **mixed with trust rules** | Split: rules to the core, storage to an adapter |
| `src/ui/contactController.ts`, `src/main.ts` | 1,250 | the page | Keep for the extension; the desktop app gets a new interface |
| `extension/*` | 1,240 | Chrome and Gmail | Keep, on top of the shared core |
| Unit tests | 11 files | almost only the core | Move with the code they test |

Revocation, key changes and verification are decided inside `contactStorage.ts` today. A second storage backend would have to copy those rules, and copies drift apart. That is why this split comes first.

## Target structure

```text
apps/
  gmail-extension/     Chrome and Gmail code only
  desktop/             added in Phase 7
packages/
  core/                pgp, identity, contacts, trust, backup
  storage-indexeddb/   browser storage
tests/   e2e/   docs/
```

There is no shared `ui` package yet. The extension and the desktop app need different interfaces, and it is easier to share parts once both exist.

### Boundaries

- `core` imports only OpenPGP.js. It uses no page, Chrome, network, file or database API. An automated test enforces this.
- `core` defines small interfaces that each platform implements:
  - **Vault storage:** load, save in place of a named vault, delete a named vault.
  - **Contact storage:** list, get, and replace a record at a known revision.
  - **Session:** hold, share and expire the unlocked identity.
- Trust decisions are made only in `core`. Storage stores, and interfaces display.
- Plaintext and private keys never enter the Gmail page, as today.

## Migration steps

Each step is its own reviewable change with all tests passing.

1. **Protect existing data.** Save test copies of today's vault, backup and contact formats, made from disposable identities, and test that they always open. Fix the extension's ID (see the first risk below).
2. **Split contact rules from storage**, behind the contact storage interface.
3. **Put vault storage and sessions behind interfaces.**
4. **Move the core**, and add the test that keeps platform code out of it.
5. **Move the extension.** Repeat the Gmail check by hand.
6. **Move the contact backup with the core.** It was added before Phase 6: backups now hold contacts too, as [version 2](SECURITY-REMEDIATION.md#contacts-in-backups), and version 1 files still restore.

Database names, the vault format and the backup format stay unchanged throughout. If a format must change later, the old one stays readable and nothing is converted without asking.

### Risks

| Risk | Handling |
| --- | --- |
| **Moving folders could hide your vault.** Chrome derives the ID of an extension loaded from a folder from that folder's path, and saved data belongs to the ID. Moving `dist-extension` or renaming the repository folder would make the extension look empty | Download a backup before Phase 6. Then either keep the folder in place or fix the ID in the manifest. Fixing it changes the ID once, so it needs a restore |
| **A desktop app cannot read the extension's storage** | The identity and contacts move by backup file. The record of verified messages does not |
| **Trust rules change by accident while moving** | The tests move first, and moves are separate from changes in behaviour |
| **Open pull requests conflict with moved files** | Merge #4 to #9 and the hardening branch before step 4 |

## Desktop technology

A preliminary view for Phase 7. It should be confirmed with a small trial before committing.

| Option | For | Against |
| --- | --- | --- |
| **Tauri with the current core (preferred)** | Reuses the tested code; small app; uses the web view already in Windows; file and system access is off unless allowed | Needs Rust and Microsoft's C++ build tools installed; keys are still in JavaScript memory |
| Electron with the current core | Reuses the code; no Rust | Ships a whole browser that must be updated often; wider access by default |
| Rust core, for example Sequoia or rPGP | Better control of keys in memory; suits large files | Rewrites and re-verifies working security code; the extension would need its own copy or WebAssembly |

Start with Tauri and the current core, and keep the Rust side to files, windows and the clipboard. Revisit a Rust core at Phase 8 if large files need it. Rust is not installed on this computer, and nothing will be installed without your approval.

The trial should answer three questions: does Web Crypto work in Tauri's page on Windows, can all network access be blocked, and can large files be processed in pieces?

## Updated threat model

**Protected:** message and file contents, private keys at rest, and the link between a person and their key.

| Threat | Extension today | Standalone app |
| --- | --- | --- |
| The service carrying the message reads or changes it | Encryption and signatures | Same |
| Someone substitutes a public key | Fingerprint comparison, key-change warnings | Same |
| Old or stolen contact keys | Revocations are honoured. New mail signed with a replaced key is refused | Same |
| The web page around the app is hostile | Separate frames and checked messages | Does not apply |
| The computer is lost or its files are copied | Vault sealed with the passphrase. **Contacts are readable** | Consider sealing contacts too |
| Contact records are altered on disk | **Not detected** if the change is consistent | Consider authenticating contacts with the vault key |
| Hostile messages or files | Size and reader limits | Also: file names, paths, overwriting, temporary files |
| Clipboard | Only encrypted text is copied | Other apps can read the clipboard, so warn before copying plaintext |
| A tampered download or update | Loaded by hand | New: signed releases and published checksums are needed |
| Malware on the computer | Not protected | Not protected |

**Not protected in either case:** who talks to whom and when, message size, email subjects, and passphrases forgotten without a recovery code.

## Decisions needed

1. **Licence.** The repository has no licence file, so legally it is not open source yet. MIT and Apache-2.0 are the usual permissive choices; GPL-3.0 requires that modified versions people distribute stay open. OpenPGP.js is LGPL-3.0, whose terms apply when it is bundled with the app.
2. **Replaced keys.** Decided on 24 December 2026: new mail signed only with one is refused, and mail verified before the replacement stays readable.
3. **Contacts at rest.** Whether to seal or authenticate contacts, and at which step.
4. **Passphrase protection.** The vault uses PBKDF2 with SHA-256 at 600,000 rounds, a widely recommended setting. A security check on this computer suggests SHA-384 or stronger. Changing it needs a new vault version that still opens old vaults, so nothing was changed. If a new version is made, Argon2id is worth considering because it resists guessing on graphics cards better than either.
5. **Workspaces.** npm workspaces make the package boundaries explicit but need `npm install` to be run and the lock file changed. TypeScript path aliases avoid that but enforce less.
6. **Name.** `gmail-e2ee` no longer describes the goal. Renaming can wait until Phase 7.
