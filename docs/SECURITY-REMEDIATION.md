# Security Remediation Report (Phase 5)

Date: 23 December 2026. Branch: `feature/security-hardening`, based on `ef9cdbc`.

This report covers the external Astra review of commit `264a56a`, plus gaps found while checking the code against the Phase 5 requirements. The review was used as a list of leads: each finding was reproduced against the code before anything was changed.

**Result:** all 6 high, 10 medium and 1 low findings were real and are fixed. So are the review's additional notes, except one policy question that needs a decision (see [Remaining risks](#remaining-risks)). Checking the code against the Phase 5 list, and then trying it in real Gmail, turned up 9 further problems, also fixed.

This work was done and tested by the same assistant. It has not been independently reviewed.

## Findings from the review

Severity is the review's own rating. Tests marked (browser) are in `e2e/security.e2e.ts`, and those marked (timing) in `e2e/races.e2e.ts`; the others are in `tests/securityRegressions.test.ts` unless another file is named.

### Identity and trust

| ID | Severity | Finding | Root cause | Fix | Files | Test |
| --- | --- | --- | --- | --- | --- | --- |
| H1 | High | An expired key locked its owner out: unlock, restore and rotation all failed | The vault required the stored key to be valid for new mail before opening | Reading a key and judging whether it may be used are now separate. An expired identity opens, reads old mail and rotates, but cannot send | `keys.ts`, `identityVault.ts`, `message.ts`, `session.ts`, `main.ts` | an expired identity still opens... |
| H2 | High | A stale key-manager tab could overwrite a newer identity | Vault writes had no check of what they replaced | Every write names the vault it replaces and is refused, in one transaction, if another window changed it | `identityVaultStorage.ts`, `main.ts` | a key manager tab left open... (browser); two tests in `identityVaultStorage.test.ts` |
| H3 | High | A contact's own revocation was rejected, so the old key stayed trusted | Revoked keys were refused as invalid input | An authenticated revocation is saved as a new `revoked` status. It ends encryption to the key and trust in its signatures, and an older copy cannot undo it | `contact.ts`, `contactStorage.ts`, `signers.ts`, `recipients.ts` | a contact's revocation is recorded...; a revocation for a key the contact has already replaced... |
| H4 | High | A withdrawn verification came back through key history | Any past verification of a key counted | Only a key's latest history entry counts | `contact.ts` | a withdrawn verification does not return... |
| H5 | High | Editing a contact's address re-attributed older signatures to the new address | History did not record whom a key was saved for | Each entry keeps the name and address it was verified under. Older entries fall back to the key's own user ID | `contact.ts`, `contactStorage.ts`, `signers.ts` | editing a contact's address... |
| H6 | High | One expired contact blocked reading all mail and could not be removed | Listing contacts required every key to be valid | Expired keys can be listed, replaced and deleted. They still vouch for mail signed while valid, but nothing is encrypted to them | `contact.ts`, `contactStorage.ts`, `contactController.ts` | one expired contact blocks nobody else... |
| M4 | Medium | A verification withdrawn during encryption was not noticed | Recipients were checked only before encrypting | Recipients are checked again before the result is released | `recipients.ts`, `compose.ts`, `main.ts` | a verification withdrawn during encryption... |

### Application and extension

| ID | Severity | Finding | Root cause | Fix | Files | Test |
| --- | --- | --- | --- | --- | --- | --- |
| M5 | Medium | `Alice <a@x> Bob <b@y>` silently dropped Alice | The parser kept only the last bracketed address | The whole entry must be a single address | `recipients.ts` | a missing separator is refused... |
| M6 | Medium | A draft stayed on screen after switching to another identity | The draft was not tied to an identity | A draft survives a lock or a rotation of the same identity, and is cleared for a different one | `compose.ts` | a draft is kept across a lock... (browser) |
| M7 | Medium | Encryption finished and was inserted after a lock; typing during encryption was lost | No check after encrypting; fields stayed editable | The identity is checked again before the result is released, and fields are read-only meanwhile | `compose.ts`, `main.ts` | locking while a message is being encrypted... (browser) |
| M8 | Medium | Any address in the compose window could become a recipient, including BCC | Every element carrying an address was collected | Recognised To and CC fields are preferred and BCC is always excluded | `gmailDom.ts` | only To and CC addresses... (browser) |
| M9 | Medium | The draft was destroyed before insertion was confirmed, and "copied" was claimed even if copying failed | The frame was removed first; the clipboard error was ignored | The draft is kept until the page confirms. Otherwise the encrypted text is offered with a copy button that reports what really happened | `compose.ts`, `compose.html`, `gmail.ts`, `protocol.ts` | if Gmail alters the encrypted text... (browser) |
| M10 | Medium | Plain text left beside the ciphertext went unnoticed | Only the encrypted block was compared | The message body must hold the encrypted text and nothing else | `gmailDom.ts` | same test as M9 (browser) |

### Recovery

| ID | Severity | Finding | Root cause | Fix | Files | Test |
| --- | --- | --- | --- | --- | --- | --- |
| M1 | Medium | Rotation past 20 retired keys silently discarded the oldest | The list was cut to length without notice | Rotation is refused unless the user agrees to a warning that names the consequence | `identityVault.ts`, `main.ts` | rotation past the retired-key limit... |
| M2 | Medium | A crafted backup could place a private key in the public-key field | The restored vault was stored as received | Private keys are refused there, unknown fields are dropped, and the public key is rewritten from its parsed form | `identityVault.ts`, `identityBackup.ts` | a backup with a private key...; restoring drops fields... |
| M3 | Medium | A backup could be too large to restore | The limit applied only when restoring | The same limit applies when creating. It is now 5 million characters, and imported keys are limited to 1 million | `identityBackup.ts` | a backup too large to restore... |
| L1 | Low | An imported identity without a name could not rotate | Rotation required a name | The email address stands in for a missing name | `identityVault.ts`, `identityBackup.ts` | an imported identity without a name... |

### Additional notes in the review

| Note | Outcome |
| --- | --- |
| Spell checking on plaintext fields | Fixed: turned off, along with browser writing suggestions. Chrome's enhanced spell check sends text to Google. Tested (timing) |
| Auto-lock relied only on Chrome's alarm | Fixed: the limit is applied whenever a key is loaded, and every open extension page checks it every 30 seconds. Tested |
| No limit on decompressed message size | Fixed: 32 MiB. Tested with a message that expands beyond it |
| Slow lock checks could overwrite newer ones in the compose frame | Fixed in the compose frame and the popup. Testing this showed that the key manager had the same problem, see below. Tested on every page (timing) |
| Several messages in one block of text got one reader | Fixed. Tested (browser) |
| A replaced, previously verified key can sign new mail | **Open:** needs a policy decision, see below |

## Found while checking the Phase 5 list

| Problem | Fix | Test |
| --- | --- | --- |
| A damaged contact, not only an expired one, blocked reading all mail | Damaged records are set apart, trusted for nothing, and can be deleted from the key manager | a damaged contact is set apart... |
| A revoked key could become current again if an older copy was imported | What is already known about a key in the history is merged in first | a revocation for a key the contact has already replaced... |
| A decrypted message could stay on screen past the time limit if the alarm was late | Open pages apply the limit themselves | an unlock older than the time limit... |
| Unlocking while another window replaced the vault could bring the old identity back | The saved vault is compared again after unlocking | unlocking in the popup / key manager while another window... (timing) |
| A result could appear in the key manager after another window locked it | Results are discarded if the identity was locked or changed meanwhile | locking from another window discards... (timing) |
| After locking, a slow lock check could finish late and unlock the key manager again, key included | Only the newest check counts | an outdated lock check cannot unlock... (timing) |
| The first fix for M8 left out a CC address that Gmail had not yet turned into a chip, without saying so. Found in real Gmail | Typed addresses and Gmail's collapsed summary line are read too, still without BCC | addresses still being typed... (browser) |
| An email with thousands of encrypted blocks could open unlimited readers | At most 50 readers per page | an email full of encrypted blocks... (browser) |
| Origin and source-window checks had no test | The checks were already correct; a test now covers them | forged messages from the page... (browser) |

## Validation

Run on 23 December 2026 on Windows 11. The final counts are for the finished code.

| Check | Command | Result |
| --- | --- | --- |
| Type checking | `npm run typecheck` | Passed |
| Unit and integration tests | `npm test` | 153 passed, none failed or skipped |
| OpenPGP interoperability (GnuPG 2.4.7) | included in `npm test` | 6 passed, in every run |
| Browser tests in Chromium | `npm run test:e2e` | 30 passed |
| Web build | `vite build` | Succeeded |
| Extension build | `npm run build:extension` | Succeeded. It contains no test-page address |
| Dependency audit | `npm audit` | 0 known vulnerabilities |
| Sensitive material | pattern search over the changes | No private keys, tokens or real addresses found |

The new tests were also run against the code before the fixes. All of them failed there except two that guard behaviour which was already correct: forged revocations are ignored, and forged page messages are ignored. Two of the unit tests fail there partly because they call functions that did not exist yet; the underlying problems had been reproduced separately first.

The timing tests hold one step at a known point, so they do not depend on the computer's speed. With the guards they cover removed, all six fail. The key manager's late unlock failed its test before the fix.

**One unexplained failure.** In one full run, with several browsers working at once, "if Gmail alters the encrypted text..." found the message box empty. It passed in 6 direct repeats, and the text was kept in 100 instrumented attempts, 60 of them under heavier load, in which the extension never cleared it. The likeliest cause is that the simulated typing did not arrive, but that is not proven. The test now checks the text before encrypting as well, so a repeat would show which it was.

Three existing test files were adjusted because vault writes now say what they replace, and one because the backup limit changed. No test was removed or weakened.

These checks ran with the uncommitted `vite` and `vitest` updates that were already in the working copy. They are not part of this branch.

## Check in real Gmail

Done on 23 December 2026 in Chrome, with an unsent draft that was then discarded. No email was sent.

| Check | Result |
| --- | --- |
| Update notice after the extension is reloaded | Pass: it appeared on screen by itself |
| Vault and contacts after the update | Before the update the identity and its verified contact were listed. After it, the identity unlocked and encrypted. Contacts not yet looked at again |
| Opening the panel while locked | Pass: it asked to unlock |
| Encrypting and inserting | Pass: the email held one complete encrypted block and nothing else, encrypted to one key, and the panel closed |
| Plaintext kept from the page | Pass: the typed text was never in the Gmail page or in any message sent to it |
| How Gmail marks To, CC and BCC | Read from the page. The old code picked up the BCC address; on the same draft the new rules found To and CC only |

**Waiting for the project owner.** These steps happen inside the extension's panels, or need the vault passphrase:

1. Reload the extension at `chrome://extensions` in each Chrome profile, because it was rebuilt after this check, then reload Gmail.
2. The key manager still lists the contacts.
3. With To, an unfinished CC and a BCC filled in, the panel lists To and CC but not BCC.
4. An address that is not a contact is refused, and the typed text stays.
5. An existing encrypted email opens, disappears on locking, and returns on unlocking without reloading Gmail.
6. An open email from a contact follows that contact being verified and unverified.

**Not checked:** CI has not run, because nothing has been pushed.

## Remaining risks

1. **Policy decision: new mail signed with a replaced key.** A key that was verified and later replaced is still accepted, labelled "with a previous key". Someone who steals the old key could sign new mail with it. Dates cannot settle this, because the signer chooses them. Importing the owner's revocation now ends it. The stricter choice is to ask for confirmation, or to accept previous keys only for mail already read.
2. **GnuPG import is unreliable.** GnuPG 2.4.8 with libgcrypt 1.12.0, seen on Linux, sometimes rejects private keys exported by this app. The test skips itself there. It passes with the 2.4.7 used for this report.
3. **Downgrading.** Contacts saved with the new `revoked` status are not understood by older builds. Do not go back to an older build after recording a revocation.
4. **Rotation publishes no revocation** for the user's own old key, so contacts learn of it only by hand.
5. **Contacts are not in backups,** and are stored without encryption or tamper protection.
6. **Keys are bytes in JavaScript memory while unlocked.** Code running on the extension's origin could copy them.
7. **Recipient detection depends on Gmail's markup,** as seen on 23 December 2026. Google can change it. The recipient list is shown for checking before anything is encrypted.
8. **History is limited.** Only the latest 20 key changes of each contact are kept.
