# Security Remediation Report (Phase 5)

Date: 23 December 2026, updated 24 to 26 December and on 1 January 2027. Branch: `feature/security-hardening`, based on `ef9cdbc`.

This report covers two reviews, a follow-up, and part of an adversarial review. The first is the external Astra review of commit `264a56a`, plus gaps found while checking the code against the Phase 5 requirements. The second is an independent review of those fixes, at commit `aa7bdfc`. All were used as lists of leads: each finding was checked against the code before anything was changed.

**First review:** all 6 high, 10 medium and 1 low findings were real and are fixed. So are the review's additional notes. One of them needed a policy decision, which the project owner has made (see [Policy for replaced keys](#policy-for-replaced-keys)). Checking the code against the Phase 5 list, and then trying it in real Gmail, turned up 9 further problems, also fixed.

**Second review:** it recommended keeping Phase 5 open, because several of those fixes were incomplete. All 6 high and 8 medium findings were real and are fixed; see [Findings from the independent review](#findings-from-the-independent-review).

**Follow-up review:** on 25 December, at commit `e9c076a`, it confirmed those fixes and the replaced-key policy in the cases that the tests cover. It says itself that it did not try to get around them, so it does not replace such a review. Its 2 medium and 1 low findings were real and are fixed; see [Findings from the follow-up review](#findings-from-the-follow-up-review).

**Adversarial review:** also at commit `e9c076a`, it tried to get around the protections. It found one high problem, which is fixed: a gap in the replaced-key policy, see [Backdated messages](#backdated-messages). It also reported 4 medium and 11 low findings. The medium ones are fixed, see [Hidden recipients and the unlock window](#hidden-recipients-and-the-unlock-window), [Altered copies of a contact's key](#altered-copies-of-a-contacts-key) and [What a panel's height gives away](#what-a-panels-height-gives-away). The low ones are fixed too, apart from two small gaps that are listed there, see [The low findings of the adversarial review](#the-low-findings-of-the-adversarial-review).

## Findings from the first review

Severity is the review's own rating. Tests marked (browser) are in `e2e/security.e2e.ts`, and those marked (timing) in `e2e/races.e2e.ts`; the others are in `tests/securityRegressions.test.ts` unless another file is named.

### Identity and trust

| ID | Severity | Finding | Root cause | Fix | Files | Test |
| --- | --- | --- | --- | --- | --- | --- |
| H1 | High | An expired key locked its owner out: unlock, restore and rotation all failed | The vault required the stored key to be valid for new mail before opening | Reading a key and judging whether it may be used are now separate. An expired identity opens, reads old mail and rotates, but cannot send | `keys.ts`, `identityVault.ts`, `message.ts`, `session.ts`, `main.ts` | an expired identity still opens... |
| H2 | High | A stale key-manager tab could overwrite a newer identity | Vault writes had no check of what they replaced | Every write names the vault it replaces and is refused, in one transaction, if another window changed it | `identityVaultStorage.ts`, `main.ts` | a key manager tab left open... (browser); two tests in `identityVaultStorage.test.ts` |
| H3 | High | A contact's own revocation was rejected, so the old key stayed trusted | Revoked keys were refused as invalid input | An authenticated revocation is saved as a new `revoked` status. It ends encryption to the key and trust in its signatures, and an older copy cannot undo it | `contact.ts`, `contactStorage.ts`, `signers.ts`, `recipients.ts` | a contact's revocation is recorded...; a revocation for a key the contact has already replaced... |
| H4 | High | A withdrawn verification came back through key history | Any past verification of a key counted | Only a key's latest history entry counts | `contact.ts` | a withdrawn verification does not return... |
| H5 | High | Editing a contact's address re-attributed older signatures to the new address | History did not record whom a key was saved for | Each entry keeps the name and address it was verified under. Older entries fall back to the key's own user ID | `contact.ts`, `contactStorage.ts`, `signers.ts` | editing a contact's address... |
| H6 | High | One expired contact blocked reading all mail and could not be removed | Listing contacts required every key to be valid | Expired keys can be listed, replaced and deleted. Nothing is encrypted to them. At first they still vouched for mail dated while they were valid; that was [a mistake](#backdated-messages), and now they vouch only for mail on record | `contact.ts`, `contactStorage.ts`, `contactController.ts` | one expired contact blocks nobody else... |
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
| A replaced, previously verified key can sign new mail | Fixed: refused, see [Policy for replaced keys](#policy-for-replaced-keys) |

## Findings from the independent review

Unit tests are in `tests/reviewRegressions.test.ts` and browser tests in `e2e/review.e2e.ts`. Each test title starts with the finding's number.

| No. | Severity | Finding | Fix | Files |
| --- | --- | --- | --- | --- |
| 1 | High | The key manager could miss a lock, and keep a usable identity, while it was starting, busy, or unable to read the saved vault | It listens for locks before reading anything, and a lock clears it at once, even in the middle of an operation. A session that cannot be read counts as locked. Encrypting, decrypting and exporting check the shared session before and after | `main.ts` |
| 2 | High | An unlock or rotation that began before a lock could unlock everything again | Every lock leaves a random mark. An unlock is shared only if the mark is the one it started from, and locks and unlocks run one at a time. A key created or rotated meanwhile is saved but stays locked | `session.ts`, `sessionBridge.ts`, `popup.ts`, `main.ts` |
| 3 | High | A revocation applied to one contact only, not to the same key saved elsewhere or loaded without saving | Revocations are kept by fingerprint, in their own store, and apply everywhere. They outlast the contact and its history | `contactStorage.ts`, `contact.ts`, `keys.ts`, `contactController.ts` |
| 4 | High | An address its owner withdrew from a key could stay verified | Withdrawing an address ends trust for that address, for new and older mail. The key's other addresses are not affected | `contactStorage.ts`, `contact.ts`, `keys.ts` |
| 5 | High | The last recipient check could approve a key that had just changed | It compares the exact saved version of every recipient in one read, and the key manager's own recipient card is included. In the compose panel this is the last read before the handover, so it does not depend on another window's notice arriving in time | `recipients.ts`, `contactController.ts`, `main.ts` |
| 6 | High | The Gmail page could add a recipient after the user submitted | Recipients are read when the user submits. The page may suggest them once, before the user edits or submits | `compose.ts` |
| 7 | Medium | The compose panel could hand over a message after showing the lock screen | A lock, another identity or a changed contact ends the work at once. The last check and the handover cannot be interrupted | `compose.ts` |
| 8 | Medium | The key manager's draft and signer details survived a switch of identity | The draft, the extra recipients and their labels belong to whoever wrote them, and are cleared for anyone else | `main.ts`, `identityVault.ts` |
| 9 | Medium | A signer revoked during decryption was shown as verified | The signer is looked up again after decrypting. A message on screen is hidden if contacts change in another window | `main.ts`, `contactController.ts` |
| 10 | Medium | Unrelated addresses, some BCC addresses and another compose window's recipients could be picked up | Only the To and CC fields, and Gmail's summary of them, are read. If they cannot be told apart from another message's, the list is left empty for the user | `gmailDom.ts` |
| 11 | Medium | Older history could credit a guessed address, and one unreadable entry blocked all mail | An address is named only if the key has exactly one. Otherwise the signer is shown as unknown. A bad entry is skipped | `signers.ts`, `viewer.ts` |
| 12 | Medium | Changing the recipients left the earlier encrypted text ready to copy | Any change to the text, recipients, identity or contacts withdraws it | `compose.ts` |
| 13 | Medium | If Gmail replaced its editor, insertion looked successful and the draft was lost | The editor must still be on the page. Each answer from the page is tied to its own attempt | `gmailDom.ts`, `gmail.ts`, `protocol.ts` |
| 14 | Medium | Importing a file with several private keys silently used the first | The import is refused, and says why | `identityBackup.ts` |

The review also asked for stronger tests. Done: the draft test now really locks and unlocks, the BCC test no longer expects an unrelated address, and rotation past the limit checks exactly which key is lost. Its remaining suggestions are not done: a valid backup close to the size limit, a valid smaller compressed message, separate tests for each of the two forged-message checks, the browser wiring of the 30-second lock check, and the limit on how many message starts are scanned.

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

## Policy for replaced keys

Decided by the project owner on 24 December 2026, as the independent review recommended: fail closed. Extended on 26 December to keys that are [no longer valid](#backdated-messages): a key that has expired, or a signing subkey that has expired or been withdrawn by its owner.

| Message | Result |
| --- | --- |
| Signed with a current, verified key that is valid today, alone or along with others | Shown, credited to that key |
| Signed only with a replaced or no longer valid key, and on record as verified before that | Shown as "Earlier message", without the look of a verified one |
| Signed only with such a key, with no such record | Refused, with a security warning that says what to ask the sender for |
| Any of these once the key is revoked, or if its verification was withdrawn | Refused |

**What makes a record reliable.** It holds the SHA-256 hash of the exact encrypted message, never its text. It is tied to the reader's identity, the contact, the key, and the moment the user verified that key. It is written only for a signature by a key that is valid at that moment, and only while that key is still the contact's current, verified and unrevoked one. The second part is checked in the same database transaction. The lookup checks the contact and revocations again in the same way. Withdrawing a verification, changing the address or deleting the contact ends its records for good, even if the same key is verified again later. If the record cannot be read, the message is refused.

**A date never makes a message acceptable.** Whoever holds the key chooses the date in a signature, and Gmail's date is only what the page shows. A date can only count against a message: OpenPGP.js rejects a signature dated when its key was not valid.

**Limits, accepted as the cost of failing closed.** Older mail that was not opened in this browser with this version before the key was replaced or stopped being valid is refused, including mail read with earlier versions. If a contact extends an expired key, loading the updated key makes that mail readable again. The user's own earlier keys follow the same rule: what they wrote or opened here before rotating stays readable, and other mail they signed with such a key does not. A replaced key can be used again only by loading it for the contact and verifying it again. In the key manager, loading it as an unsaved key does not get around the refusal.

Unit tests are in `tests/replacedKeys.test.ts` and `tests/outdatedKeys.test.ts`, and browser tests in `e2e/replacedKeys.e2e.ts`. Ten safeguards of the first version were taken out one at a time, and each time at least one unit test failed.

## Compose panel blocked by another extension

A test in real Gmail on 24 December 2026 found the compose panel blank, with Gmail's editor hidden and no explanation.

**Cause.** While ChatGPT's browser extension (version 1.26.1217) controls a tab, it gives every other extension's frame an empty `srcdoc`, which replaces the frame's content. This project's code never sets `srcdoc`. Running that extension's own script on the local test page gave the reported result exactly: a 60-pixel blank frame at `about:srcdoc`. It was not watched happening in real Gmail. Claude's browser extension removes such frames instead, which was seen there. With neither interfering, the panel opened correctly in real Gmail.

**What was wrong here.** The panel was lost safely, since no text left it. But Gmail's editor stayed hidden, and nothing said why.

**Fix.** The editor now comes back, with a notice that text typed there is not encrypted. The same happens if the panel does not start within 10 seconds. The block itself is not worked around, because it also keeps an AI assistant from reading the panel. Details are in the [extension design](EXTENSION-DESIGN.md#writing-a-message).

The tests are in `e2e/blockedPanel.e2e.ts`. Eight parts of the fix were taken out one at a time, and each time a test failed. One of the tests had to be made stricter first: it had missed the part that keeps the focus out of Gmail's editor. The notice was later [seen in real Gmail](#check-in-real-gmail).

## Findings from the live test

The project owner's test in real Gmail on 24 December 2026 passed all five checks (see [below](#check-in-real-gmail)) and noted two problems. Two more were already known. All four are fixed. Three of the fixes, for the formatting bar, the short passphrase and the blocked reader, were later [seen in live use](#check-in-real-gmail).

| Problem | Cause | Fix |
| --- | --- | --- |
| An older key manager tab said "Unable to open local contact storage." A new tab showed the contact | Most likely, the tab was still running the code from before the contact database changed. An IndexedDB database cannot be opened by code that expects an older version. Two earlier builds, with their files replaced while the tab was open, gave the same message. No contact was lost | The page now says that the contacts were saved by a newer version, that they are safe, and to reload. The message stays next to the empty contact list. If another tab holds up an upgrade, the page waits up to 3 seconds for it, then names that as the reason |
| After an unknown recipient was refused, Cancel had to be scrolled clear of Gmail's formatting bar | Measured in real Gmail: that bar is pinned over the bottom of the compose window. With the CC and BCC rows open, up to 78 pixels of the message area lie underneath it, and the panel counted them as free | The panel ends at the bar, and is measured again when a row is added. The reason for a refusal now stays in view with the buttons. In a panel that small it would otherwise have been hidden behind them |
| The warning about a short passphrase changed with every character typed | It was the browser's own message | One message per attempt, tied to the field for screen readers, which goes away when typing starts. The minimum of 12 characters is unchanged |
| A blocked reader panel left a gap with no explanation | Only the compose panel was watched | A notice takes its place. The encrypted text can still be shown. A reader that has not started after 30 seconds is treated the same way |

A tab that is already running older code keeps the old, unclear message until it is reloaded. That cannot be changed afterwards.

**Upgrading the contact database** was checked in three ways. Unit tests open databases as versions 1 and 2 saved them, also while another tab is using them. Browser tests do the same in Chromium. And, once by hand, browser profiles made with a real build of each version were reopened with the current code: the contact, its fingerprint and its verification were all still there.

**The tests.** 12 unit tests and 16 browser tests are new. Of the unit tests, 4 fail on the code before the fixes; the other 8 guard upgrades that already worked. The browser tests were compared with the old code before the last one was added: 12 of 15 failed there, and the other 3 also guard behaviour that was already right. Of 30 parts of the fixes taken out one at a time, 29 made a test fail. The last one turned out to do nothing, and was removed.

## A lock that could be lost

Found on 24 December 2026 through a failed browser test on CI, and fixed in `a4b01c9`. After **Lock** was clicked, the page said "Vault locked" at once, but the lock itself first waited for its turn among the extension's pages and then took two steps. If the page was closed or reloaded before that, the lock was lost, and the identity stayed unlocked until the time limit. The toolbar popup closes on any click outside it. Leaving it in the same instant as the click lost the lock in 4 of 4 attempts. The gap normally lasts a few milliseconds, and longer on a slow computer or while another window is busy.

The lock is now sent the moment it is asked for, without waiting for anything. An unlock that is being saved at that moment checks once more afterwards and gives way. Two browser tests and one unit test cover this; both browser tests fail on the code before the fix.

## Changing the vault passphrase

Added on 24 December 2026 at the project owner's request, after an account was locked out. It is in the key manager under **Advanced key options**, only while the vault is unlocked. The project owner approved it on 25 December 2026, after the type check, its 21 unit tests and 25 related browser tests had also passed in an independent run on a separate copy.

| Requirement | How it is met |
| --- | --- |
| Current passphrase, new one confirmed | The current passphrase must open the saved vault, even though the identity is already unlocked. The new one is typed twice, follows the usual policy and must differ |
| Same identity | The same current and retired keys are sealed again with a fresh salt and IV. Contacts and their verification are in another database, which is not touched |
| Checked before saving | The new vault is opened with the new passphrase, and every key is compared in full. A fingerprint alone would miss a lost encryption subkey |
| Another window changed the vault | The save names the vault it replaces, in one transaction. Otherwise nothing is written |
| A lock while it is running | A lock that comes before the save stops it. In the few milliseconds of the save itself it no longer does, but it still locks every window |
| Old sessions | Once the new vault is saved, every window is told to lock. An unlock that began earlier with the old passphrase is refused when it finishes |
| A failed write | The old vault and the old passphrase stay in force, and nothing is locked |
| Saved, but the lock fails | The new passphrase applies. The page says that other windows could not be locked, and to close them or lock them with the toolbar button |
| A wrong current passphrase | Nothing changes and nothing is locked. The page says so next to the field, and in the status line at the top. The message by the field was added on 25 December 2026, after the status line alone had been missed in live use |
| Secrets on screen | All passphrase fields are emptied after every attempt that was started. After a typing mistake that is refused at once, they stay, so that it can be corrected |

**Limits.** Saving and locking are two steps, because the vault and the shared unlock are kept in different places. If the key manager page stops working in the instant between them, the new passphrase applies, but nothing is locked and nothing says so. The identity then stays unlocked until it is locked, the time limit of 60 minutes passes, or the browser closes. This was simulated by holding back the lock and closing the page. Leaving the page at that moment in the ordinary way still locked everything.

Backups made earlier keep the passphrase they were made with, and restoring one brings that passphrase back. An old copy of the vault still opens with the old passphrase, so if someone may have both, the key should be rotated as well. On the plain web page, which shares nothing between tabs, only the tab that made the change locks. Another tab that is already unlocked stays so until it is locked or closed, but it cannot overwrite the new vault.

When this was added, a forgotten passphrase could not be recovered. An optional [recovery code](../README.md#recovery-code) was added later. It has not been independently reviewed.

**The tests.** 21 unit tests are in `tests/changePassphrase.test.ts`. Of 10 browser tests, 4 are in `e2e/changePassphrase.e2e.ts` and 6 in `e2e/races.e2e.ts`. 24 parts of the feature were taken out one at a time, and 23 times a test failed. The other one is the first of two lock checks; the second, at the moment of saving, still stopped the change. The plain web page was tried once by script, also with two tabs.

## Findings from the follow-up review

The review of 25 December 2026 ran all tests again and tried some steps by hand. Each finding was checked against the code first.

| Finding | Severity | What was wrong | Fix |
| --- | --- | --- | --- |
| The popup could show "Locked" and "Unlocked." at the same time | Medium | The badge followed the shared lock, but the line below it kept the result of the last click. The toolbar popup closes by itself, but the **Unlock** button inside Gmail opens the same page as a window that stays open. There, the line became wrong after an automatic lock, a lock or unlock in another window, or a passphrase change. The lock itself was never affected | The line is cleared as soon as the lock state it goes with has changed. An error, such as a vault replaced in another window, stays until then |
| This report promised that every window locks after a passphrase change | Medium | The app reports a lock that fails, and a test covers it, but the report and two code comments left that case out | The wording is corrected [above](#changing-the-vault-passphrase), and a limit found while checking this is added |
| Some timing tests could pass although the protection was missing | Low | They let the outdated step continue, waited 1.5 seconds and then looked at the result. On a slow enough computer the damage would come later | They now wait until everything that step set off has finished, however long that takes |

**The tests.** One browser test is new and two are extended. The new one and the extended passphrase test fail with the old popup. For the timing tests, protections were removed from the code and the outdated step was slowed down to 3 seconds. The old tests for an outdated lock check in the reader, and for a lock during the handover to Gmail, then still passed. Their new versions fail, as do the other three that were tried this way.

The review also noted that it had not checked the removals described in this report again, and that the test called "the auto-lock alarm locks every page" looks at the key manager only.

## Backdated messages

Found by the adversarial review and fixed on 26 December 2026. Severity: high.

**What was wrong.** The policy above covered a key that was swapped for another one. It did not cover a key that had expired, or a signing subkey that its owner had replaced *within* the same key. For those, OpenPGP.js checks whether the key was valid on the date in the signature. Someone holding the old private key could sign a new message, date it back, and have it shown as from a "verified contact". It was also put on record as verified. This report and the design document said that dates were never used, which was not true here.

**Who was affected.** Contacts whose key expires, and contacts whose OpenPGP program signs with a subkey. Keys made by this app never expire and have no signing subkey. A subkey withdrawn as compromised, or without a reason, was already refused.

**Fix.** Once a signature is verified, the key or subkey that made it must also be valid today. If it is not, the message is treated like one signed with a replaced key. The reader says "Not shown: signed with a key that is no longer valid", with a warning that says whose key it is and what to ask for. Mail already on record still opens as an "Earlier message".

**Refuse, not warn.** For a short time, mail signed with an expired key and not on record was shown with a caution instead. The project owner decided on 26 December 2026 that it is refused, like mail signed with a replaced key. The reason is that a forged message would otherwise be readable, and the warning beside it is easy to pass over.

**Tests.** Of the 17 new unit tests, 16 fail on the old code; the other one covers the compromised subkey, which was already refused. Backdated messages were accepted there from an expired key, from an expired signing subkey, and after both subkeys were replaced. If only the signing subkey was replaced, the old code refused them by accident, and refused mail already read as well, saying that the signature did not match. That mail now opens as an earlier message. Seven safeguards were taken out one at a time, and in the end each removal made at least one unit test fail. The first round showed that one of them had no test; it was added. The new browser test fails without the check, and also without the warning in the reader.

**What cannot be repaired.** If an earlier build already accepted a backdated message, its record looks like any other, so that message still opens as an earlier one. Withdrawing the contact's verification, or loading the owner's revocation of the whole key, ends all such records.

## Hidden recipients and the unlock window

Two medium findings of the adversarial review, fixed on 26 December 2026. Both need a hostile script in the Gmail page, and both were reproduced before anything was changed.

**A recipient the user could not see.** The page may suggest recipients once, and the panel put that suggestion into its one-line field as it came. An address followed by 280 blanks and a second address looked like one address, and the second person could read the message. That person must be a verified contact, so a hostile page and a dishonest contact have to work together. Rejecting such text alone would not have been enough: the page can also suggest many proper addresses, or place them in Gmail's own To field, until the last ones no longer fit in the field.

- A suggestion is used only if every entry is exactly one plain address. Otherwise the whole list is dropped, the field stays empty, and the page gets no second try.
- The panel lists every address the message will go to, as the app understands the field, however many there are. The list follows every edit. A long one scrolls, and the number of recipients stands beside the buttons, where it cannot scroll away. In real Gmail, whose compose window is narrower than the test page, that number at first took a line of its own and left little of the message box in view. This was fixed on 27 December, and two browser tests now use the sizes measured there.

**The unlock window could be taken over.** The frames opened it with `window.open` under a fixed name. The page could find it by that name and send it to an address of its own, just when the user was about to type the vault passphrase. Now Chrome opens the window through the extension's own API. It has no name to be found by and no link to the frame. Clicking **Unlock** again brings the open window forward.

**Tests.** Three browser tests for this are new, in `e2e/hostilePage.e2e.ts`. One of them also goes through unlocking in that window from start to end, which no test did before. All three fail on the old code. Eight parts of the change were then taken out one at a time, and each time one of the new tests failed.

**What remains.** A hostile page can still draw over the panel, and so cover the list or show a false one. It can also open an imitation of the unlock window, under the page's own address. See [Remaining risks](#remaining-risks).

## Altered copies of a contact's key

A medium finding of the adversarial review, fixed on 26 December 2026.

**What was wrong.** Loading a newer copy of a saved key merges the two. For the signature that ties a subkey to its key, OpenPGP.js takes the one with the later date, without checking it. So anyone could write a later date into a copy of a contact's public key, without their private key, and get it loaded. If the contact had an older encryption subkey as well, messages then went to that one. If not, they could no longer be encrypted. In both cases the contact still counted as verified, and loading the correct copy again did not repair it.

**Fix.** Whenever a contact's key is read, every subkey and every signature on a subkey that its owner did not make is left out, before anything is merged. Expired and revoked subkeys stay, because older mail may need them. An altered copy therefore changes nothing, and a contact damaged by an earlier version works again once the correct copy is loaded.

**A related low finding, also fixed.** A verified contact could add someone else's *public* key to their own key. That person's mail then became unreadable, because only the first key that fits a signature was tried. Now every key that fits is tried. Nothing false was ever shown as verified.

**Tests.** `tests/alteredKeys.test.ts` has 8 tests, 7 for altered copies and 1 for the related finding. 5 of the 7 fail without the fix. The other two passed before as well: an altered signing subkey, and a real renewal by the owner after an altered copy was loaded. The eighth fails if only the first key is tried.

## What a panel's height gives away

A medium finding of the adversarial review, fixed on 26 December 2026.

**What was wrong.** A panel tells the Gmail page how high it wants to be, and the page decides how wide it is. By trying many widths and noting each height, a hostile page could see where the text of a message wraps. From a list of 400 possible sentences, the review was left with about ten.

**Fix in the reader.** Its height is now one of a few fixed steps, chosen from the number of characters alone. It does not depend on the width or on the words. Longer text scrolls.

**The same in the compose panel.** The new list of recipients would have opened this gap again: when typed addresses were tried at three widths, the page received eight different heights. The panel's height now always leaves room for two lines, however long the list is. The number of recipients has a fixed place too. A panel also stays silent when its height has not changed, because the message alone would show that something had happened.

**Tests.** One browser test types different addresses at six widths and expects no report. One browser test and one unit test cover the reader. Each of the four parts was taken out once, and each time a test failed.

**What remains.** The page still learns roughly how long a message is, and that an attempt to encrypt was refused.

## The low findings of the adversarial review

Checked again on 1 January 2027 against the code as it was then. Two were fixed by earlier work: a contact who makes another contact's mail unreadable (see [Altered copies of a contact's key](#altered-copies-of-a-contacts-key)), and a withdrawn address that was forgotten with its contact (see [Contacts in backups](#contacts-in-backups)). The rest were still there, in whole or in part, and were fixed that day.

| Finding | Fix | Where |
| --- | --- | --- |
| The reader kept showing "verified contact" if the notice of a withdrawn verification was lost | It compares the saved contacts right before it shows a text, and every 30 seconds after that. If anything changed, it starts over | `viewer.ts` |
| The page could send a panel to another address through the frame's window, and nothing noticed | The panel's last act is to say that it is being replaced. It is then given up like any other blocked panel | `frame.ts`, `gmail.ts` |
| A tab of the plain web page that missed a key rotation went on using the replaced key, and recorded mail signed with it | The key manager compares its key with the saved vault before and after each use. If they differ, it locks and discards the result | `main.ts` |
| A recorded revocation did not count for the user's own key | That key no longer vouches for any message, and nothing is sent until it is rotated. Both are explained | `signers.ts`, `recipients.ts`, `readMessage.ts` |
| A revocation dated slightly in the future was not recorded | A revocation of a whole key counts whatever its date, if the key's owner signed it | `keys.ts` |
| If the window that changed the passphrase closed between saving and locking, other windows stayed unlocked | The background worker stands by during those two steps, and locks if the window goes away | `background.ts`, `session.ts` |
| The design said that the page cannot read keystrokes, but it can take the focus and catch some | The [design](EXTENSION-DESIGN.md#known-limits) now says so | |
| One misled click made the user sign an empty message | The compose panel refuses to encrypt a message without text | `compose.ts` |
| Six protections had no test | Each has one | `tests/extensionBoundary.test.ts`, `tests/extensionSession.test.ts` |

**What remains.** Two small gaps, as numbers 11 and 12 under [Remaining risks](#remaining-risks).

**Tests.** 11 unit tests and 8 browser tests are new. The browser tests were run against the old code: 6 in full, and all failed. The other two, for a compose panel and a reader sent elsewhere through the window, failed while the page ignored the new message. 14 parts of the fixes and protections were taken out one at a time, and each time a unit test failed. The full browser suite is left to CI.

## Contacts in backups

Added on 26 December 2026. Until then a backup held only the vault, so losing the browser profile lost every contact, verification and recorded revocation.

**The file.** Backup version 2 seals the vault, the contacts and the fingerprints of all revoked keys as one block, with AES-256-GCM and a key derived from the vault passphrase as for the vault itself (PBKDF2, 600,000 iterations, a fresh salt and IV). Sealing them separately would have let someone cut the contacts out and pass the file off as version 1. Making a backup now asks for the passphrase, which must open the vault first.

| Situation when restoring | Result |
| --- | --- |
| The contact is not here | Added with its verification and history, after the user is shown its name |
| The contact is here, by ID, address or key | Kept as it is. The page names it if the backup differs |
| The backup has a copy of the same key in which the owner cancelled a subkey, or shortened its lifetime | The saved key is updated from that copy, after asking. The verification stays, because the fingerprint is the same |
| The key is revoked, here or in the backup | Revoked, for current and replaced keys, even if the contact was deleted here |
| The owner withdrew the address from the key, in either copy | Trust for that address ends |
| The owner cancelled a subkey or withdrew an address, and the contact was deleted here since | Remembered, and applied to the contact the backup brings back |
| Verification was withdrawn here | Stays withdrawn |
| The backup shows that trust in the same contact changed after its verification here, with that key no longer verified | The verification here is withdrawn. A new name alone does not count. A contact last changed by a version that did not record this separately counts by its last change of any kind |
| The key was replaced here, and the backup has it as verified for another contact | Added without verification |
| The same key or address belongs to a damaged record here | Not added. The damaged record stays, to be deleted by the user |
| A contact changed in another window after the user agreed | No contact is saved, and the page says so. The identity is already restored by then |
| Wrong passphrase, or a changed file | Refused. Nothing is saved |
| A version 1 backup | The vault is restored, and contacts are left alone |

**What is remembered after a deletion.** For a key with a cancelled subkey or a withdrawn address, the key without its names and addresses, and a hash of each withdrawn address. Someone who already suspects an address could confirm it from the hash. Nothing is kept for other keys, apart from the fingerprint of a fully revoked one. These records are part of a backup, and also apply when an older copy of the key is saved by hand, or loaded without saving it. So does what a copy in any contact's key history shows. A shortened lifetime is not remembered this way. The contact database is version 4 because of this.

**Checked before success.** A finished backup is opened with the passphrase and read as in a restore. If anything would be lost, no file is offered.

**Why contacts here win.** Taking whichever version is newer would rest on the clocks of two computers, and could replace a key without the user comparing it. The one use of dates above can only take trust away.

**Limits.** A verification withdrawn by deleting the contact leaves no trace here, so a restore can bring it back. The page therefore names every contact that will be trusted in a list of its own, however many there are, and asks first. An older backup of the user's own cannot be told from the latest one, except by the date shown. The record of verified messages is not included, so after a lost profile, mail signed only with a replaced key, or with a key that has expired since, is refused, as described under [Policy for replaced keys](#policy-for-replaced-keys) and [Backdated messages](#backdated-messages). What owners cancelled before this version, in contacts already deleted then, is not known. Builds from before this change cannot open version 2 files. The size limit is now 50 million characters.

**The tests.** Unit tests are in `tests/contactBackup.test.ts` and `tests/identityBackup.test.ts`, and browser tests in `e2e/contactBackup.e2e.ts`. The version 1 file they restore was made by the earlier code, with a disposable identity. 15 safeguards of the first version were taken out one at a time, and later 24 of those added since. Two and three were missed at first; each now has a test that fails without it. This feature has not been tried by hand.

## Validation

Run on 24 to 29 December 2026 on Windows 11. The final counts are for the finished code, together with the [contacts in backups](#contacts-in-backups).

| Check | Command | Result |
| --- | --- | --- |
| Type checking | `npm run typecheck` | Passed |
| Unit and integration tests | `npm test` | 303 passed, none failed or skipped |
| OpenPGP interoperability (GnuPG 2.4.7) | included in `npm test` | 6 passed, in every run |
| Browser tests in Chromium | `npm run test:e2e` | 109 passed |
| Web build | `vite build` | Succeeded |
| Extension build | `npm run build:extension` | Succeeded. It contains no test-page address |
| Dependency audit | `npm audit` | 0 known vulnerabilities |
| Sensitive material | pattern search over the changes | No private keys, tokens or real addresses found |

The new tests were also run against the code before the fixes. All of them failed there except two that guard behaviour which was already correct: forged revocations are ignored, and forged page messages are ignored. Three of the unit tests fail there because they call functions that did not exist yet, so for those the failure alone proves little; the underlying problems had been reproduced separately first. (An earlier version of this report said two. The independent review corrected it.)

The tests for the independent review were run against the code before its fixes too. All 12 unit tests written by then failed, and so did 17 of the 18 browser tests; the other one checks that an ordinary message still goes through. With a set of the new checks removed from the finished code, 16 of those 17 failed. The one about a lock while the key manager is starting still passed, so it is proven only against the old code.

**A CI failure exposed one more gap in finding 5.** The first CI run of these fixes failed the test for a verification withdrawn just before the handover. The most likely reason is the test itself: it waited for the "Unverified" label, which appears before the decision is saved, so on a slow machine the message could leave first. Slowing the save down gave the same failure in 6 of 6 attempts. But the code had a real gap too. If the withdrawal was already saved and only the notice of it was late, the message was still handed over, also in 6 of 6 attempts. That notice normally takes 0 to 2 milliseconds. The compose panel now reads the saved contacts last. The test waits for the save, and there are two of them: one where the notice never arrives, and one where the change happens during that last read. The first fails with the old code. The second fails if the panel ignores notices.

The timing tests hold one step at a known point and let it finish before looking at the result, so they do not depend on the computer's speed. With the guards they cover removed, all six fail. The key manager's late unlock failed its test before the fix.

**The earlier unexplained failure probably has a cause now.** "If Gmail alters the encrypted text..." had once found the message box empty, for no known reason. Whether that was the same thing cannot be proven afterwards. Another test did the same during this work, and it could be recorded. In 14 of 864 attempts, text typed by the test never arrived. It was lost only when typed within a fraction of a second of a new panel appearing, before the panel had its real size. It did not reach the Gmail page either. A person cannot type that early, and the extension's code never cleared the text. Exactly what Chromium does in that moment is not known. The tests now wait until the panel has its size, and then no text was lost in 384 attempts. A layout test that sometimes measured the panel too early was corrected in the same way.

Three existing test files were adjusted because vault writes now say what they replace, and one because the backup limit changed. For the independent review, tests were adjusted where the contact database has a new version, where locking now leaves a mark that holds no key, and where messages to the page now carry a number. For the replaced-key policy, one test changed with the rule it checks: a key shared by two contacts, one of whom has replaced it, is now credited to the other alone. For the rule on expired keys, two tests changed with it: they had expected old mail from an expired key to open without a record, and now expect it to be refused unless it is on record. A third had expected such mail with a caution, and now expects the refusal. One test of the lock was corrected: it imitated a closed page in a way that kept a browser lock for good, so with Node 24 it and five tests after it timed out. GitHub uses Node 22, which has no such locks. It still fails if its safeguard is removed. One more names a new field in a result. For recipient suggestions, one test changed with the rule: a list with a bad entry is now dropped as a whole, not only that entry. No test was removed or weakened.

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

**Reported by the project owner on 24 December 2026,** from live Chrome sessions with two accounts. No email was sent. The test used the extension that was already loaded, so exactly which build it covers is not known.

| Check | Result |
| --- | --- |
| Contacts | Pass: each of the two profiles lists the other person |
| Recipients read from Gmail | Pass: the panel listed To and an unfinished CC, but not BCC |
| Unknown address | Pass: refused, and the typed text stayed |
| Lock and unlock | Pass: the open message disappeared on locking, and returned after unlocking without reloading Gmail |
| Verification | Pass: withdrawing it hid the text, and verifying the same fingerprint again brought it back |

**Late on 24 December 2026,** with the extension built from `a4b01c9`, in one account. The compose windows were left empty, so no draft was saved, and no email was sent. The panel was measured from the Gmail page, and looked at in screenshots, in a 1504 by 688 pixel page.

| Check | Result |
| --- | --- |
| CC and BCC opened before the panel | Pass: the panel ended 31 pixels above the Bold button of the formatting bar, nothing covered it, and both buttons were in view |
| CC and BCC opened after the panel | Pass: the panel shrank from 196 to 155 pixels, with the same result |
| Gmail's full-screen button, and back | Pass: the panel had its full height both times |
| Blocked compose panel | Pass: the notice appeared, and Gmail's editor was back. An AI browser tool had removed the panel |
| Blocked reader panel | Pass: the notice appeared, with the button that shows the encrypted text. In a window without that tool the same message was decrypted |

**Reported by the project owner on 25 December 2026,** from a live Chrome session with the extension built from `a4b01c9`, in one account. The window was 1536 by 816 pixels, with Gmail at 100% zoom. Both drafts were discarded, and no email was sent. Positions were read from screenshots and are approximate.

| Check | Result |
| --- | --- |
| Clicking **Lock** in the toolbar popup, then outside it at once | Pass, in one try, with about 138 ms between the clicks: the open message was hidden without reloading Gmail, and the popup said "Locked" when opened again |
| Unknown address in To, with CC and BCC opened before the panel | Pass: refused, with the whole reason readable and the typed text kept. Both buttons were in view without scrolling. The panel ended at 676 pixels, above the formatting bar at 696 |
| Unknown address in To, with CC and BCC opened after the panel | Pass, with the same positions |

The first result shows that the lock works in normal use. It does not test the fix for [a lock that could be lost](#a-lock-that-could-be-lost), because the old code normally lost one only when the popup closed within a few milliseconds.

**Later on 25 December 2026,** with the extension built from `5169d1f`, in both accounts. The project owner did these checks and sent screenshots. No email was sent.

| Check | Result |
| --- | --- |
| New passphrase too short | Pass: refused, with one message under each of the two short fields |
| Wrong current passphrase | Pass: refused, and the vault stayed unlocked. But only the status line at the top said why, and it was missed. The message next to the field was added because of this, in `090ce99` |
| Changing the passphrase, in the second account | Pass: the page said that everything was locked. The new passphrase then opened the vault, with the same fingerprint |
| Unlocking the second account and reading a message there | Pass: a message from 23 December was decrypted, signed by a verified contact |

The screenshots do not show the old passphrase being refused after the change, or an open message in Gmail being hidden by it. The browser tests cover both. They were also checked once by script, on a copy of the same build in a separate browser without a network connection, with a disposable identity.

**Last, on the same day,** with the extension built from `090ce99` and reloaded in both accounts. The files in use were compared with a fresh build of that commit and are the same, apart from line endings.

| Check | Result |
| --- | --- |
| Reloading the extension | Pass: the toolbar popup said "Locked" in both accounts, and both vaults opened again |
| The message next to the field when the current passphrase is wrong | Pass: it was shown under the field, in a narrow window scrolled so far that the status line was out of view |

**Not yet seen in live use:**

1. From [Findings from the live test](#findings-from-the-live-test), the message in a key manager tab that runs older code. It can appear only after an update that changes the contact database.
2. A lock with the popup closed within a few milliseconds, which is hard to do by hand. The browser tests cover it.
3. The warning for a new message signed with a replaced key. This needs a contact whose key can be replaced, so it is optional; the browser tests cover it.

**CI** passed for the first set of fixes, up to `aa7bdfc`. It failed one browser test at `0eaf101`, the first run with the fixes from the independent review; see [Validation](#validation) for the cause and the fix. For later commits, see the checks on the pull request.

## Remaining risks

1. **A stolen key that was used before it was replaced.** A message forged at that time was accepted then, is on record, and still opens as an earlier message. Importing the owner's revocation ends that.
2. **GnuPG import is unreliable.** GnuPG 2.4.8 with libgcrypt 1.12.0, seen on Linux, sometimes rejects private keys exported by this app. The test skips itself there. It passes with the 2.4.7 used for this report.
3. **Downgrading.** The contact database is now version 4, and older builds cannot open it. Once this build has run, do not go back to an older one.
4. **Rotation publishes no revocation** for the user's own old key, so contacts learn of it only by hand.
5. **Contacts, recorded revocations and the record of verified messages are stored in the browser without encryption or tamper protection.** Backups protect the first two, and do not hold the third.
6. **Keys are bytes in JavaScript memory while unlocked.** Code running on the extension's origin could copy them.
7. **Recipient detection depends on Gmail's markup,** as seen on 23 December 2026. Google can change it. The panel lists every recipient for checking before anything is encrypted.
8. **History is limited.** Only the latest 20 key changes of each contact are kept.
9. **The key manager still relies on the notice for the last few milliseconds.** A verification withdrawn in another window in that moment may not stop encrypted text from appearing in the key manager. It is not placed in an email from there; the user would have to copy it.
10. **A hostile Gmail page can cover or imitate what the user sees.** It cannot read the panels, but it can draw over them, including over the list of recipients, and it can open a window that looks like the unlock window. A real unlock window never shows a `mail.google.com` address.
11. **A withdrawn address can still count in another contact's history.** If one key was used by two contacts, and its owner withdraws an address, that is applied to the contact it was loaded for. Mail from the other contact that was already read under the withdrawn address still opens as an earlier message. New mail does not.
12. **A revoked subkey or withdrawn address counts only from its own date.** If its owner's clock is ahead, that can be some minutes late. A revocation of the whole key counts at once.
