# Gmail E2EE Crypto Proof of Concept

[![CI](https://github.com/ph241434/gmail-e2ee/actions/workflows/ci.yml/badge.svg)](https://github.com/ph241434/gmail-e2ee/actions/workflows/ci.yml)

**Want to use it?** The [installation guide](docs/INSTALL.md) needs no programming tools. It also says what the extension does not protect. The [privacy policy](docs/PRIVACY.md) says what it stores.

## Direction

This project is becoming a standalone, offline-capable encryption app for messages and files, with Gmail as an optional integration. That app does not exist yet: today this is a key manager page and a Gmail extension on a shared OpenPGP core. See the [roadmap](ROADMAP.md), the [security remediation report](docs/SECURITY-REMEDIATION.md), and the [proposal for the next phase](docs/PHASE-6-PROPOSAL.md).

## Status

**This branch (`feature/openpgp-prototype`) replaces the custom RSA message format with standard OpenPGP.** The earlier branches built a custom format with RSA-OAEP, RSA-PSS and AES-GCM; this prototype keeps that project's vault, contacts and trust model but speaks OpenPGP, so messages interoperate with GnuPG, Thunderbird, Proton Mail, Mailvelope and FlowCrypt.

Implemented:
- one local identity: an OpenPGP v4 key (Ed25519 signing primary key, Cv25519 encryption subkey) with a self-signed name and email
- passphrase-protected identity persistence in IndexedDB (PBKDF2-HMAC-SHA-256, 600,000 iterations, AES-256-GCM)
- sign-then-encrypt messages via [OpenPGP.js](https://openpgpjs.org/) 6.3.2 (RFC 9580), always encrypted to the sender as well as the recipients
- several recipients per message, looked up by email among verified contacts
- key rotation that keeps retired keys, so earlier mail stays readable
- backup and restore of the identity and contacts in one sealed file, plus private-key export to and import from other OpenPGP software
- armored public-key import/export, OpenPGP fingerprints
- persistent contacts with one public key each, verification, key-change detection and history
- the contact email must be one of the key's self-signed user IDs
- mail signed only with a replaced key is refused, unless this browser verified that exact message before the key was replaced
- tested round trips with a real GnuPG in both directions
- a key manager that says what to do next, from the first identity to the first verified contact
- a Chrome extension with a key manager page, a toolbar popup for unlock and lock, shared lock state, and auto-lock
- Gmail integration in the extension: an Encrypt button on compose windows, and encrypted messages decrypted in place, with plaintext kept out of the Gmail page, checked by hand in the real Gmail website
- 337 unit tests, plus 126 browser tests that load the built extension into Chromium

Not yet implemented:
- PGP/MIME (subjects, attachments), key discovery (WKD)

This is an educational end-to-end encryption project. It deliberately stays local: no Google APIs, OAuth flow, or key server.

```text
plaintext -> sign (inside) -> encrypt to recipient + self -> armored PGP message -> decrypt -> verify expected signer -> plaintext
```

## Why OpenPGP

The custom RSA format had six structural problems for email: the signature sat outside the encryption and could be swapped, messages had one recipient and no copy for the sender, packages carried no key IDs, the payload was a bare string, rotation and old keys were unhandled, and a person was two separate PEM keys. OpenPGP solves the first four and most of the last two by design, and lets you write to people who have never installed this tool.

The costs: the private key lives as bytes in JavaScript memory instead of a non-extractable Web Crypto key, the bundle grows from about 43 KB to about 416 KB (139 KB gzipped), and the project depends on a large third-party parser that must be kept patched.

## Architecture

The app runs in the browser with TypeScript, Vite and OpenPGP.js. Each user has one identity key that both signs and decrypts. Two choices, under **Write without Gmail**, set which public keys are in use:

- **Encrypt to** (recipient): the key a new message is encrypted for.
- **Expected signer** (sender): the key a message being read must be signed by.

After unlock, both are set to your own key, so you can try a full round trip immediately. Your own key is trusted automatically because it came out of your own vault.

### Sending

1. The chosen recipient's key must be verified (or be your own).
2. For a saved contact, the stored record is re-read and must still be verified for this exact fingerprint.
3. OpenPGP.js creates a literal data packet, signs it with your Ed25519 key, then encrypts the signed message with a fresh AES-256 session key.
4. The session key is wrapped separately for the recipient's Cv25519 subkey and for your own, so your sent copy stays readable.
5. The result is a standard armored `-----BEGIN PGP MESSAGE-----` block.

### Reading

1. The sender card's key must be verified, with the same saved-contact recheck.
2. OpenPGP.js decrypts with your private key and checks the integrity protection (MDC). Unauthenticated messages are refused.
3. Decryption requires a valid signature from the expected signer (`expectSigned`). Unsigned messages, messages signed by anyone else, and tampered messages produce an error and no plaintext.

## Algorithms and Settings

All OpenPGP settings are pinned in `OPENPGP_CONFIG` in `src/pgp/keys.ts`:

- v4 keys (`v6Keys: false`). GnuPG follows LibrePGP and does not support RFC 9580's v6 keys; v4 keys work with every major client.
- Ed25519 (EdDSA) signing primary key, Cv25519 (ECDH) encryption subkey.
- AES-256 session keys with SEIPDv1 integrity protection (`aeadProtect: false`, again for GnuPG compatibility).
- `allowUnauthenticatedMessages: false` and `allowUnauthenticatedStream: false`.

## Identity Vault

The vault is stored in the `gmail-e2ee-openpgp` IndexedDB database. It never stores the passphrase.

1. OpenPGP.js generates the identity key.
2. PBKDF2-HMAC-SHA-256 (600,000 iterations, fresh 128-bit salt) derives an AES-256-GCM key from the passphrase.
3. The unencrypted OpenPGP secret-key packets are sealed with that key and a fresh 96-bit IV. The additional authenticated data binds the vault version, format and fingerprint.
4. Only the sealed key, armored public key, fingerprint, salt, IV and KDF metadata are stored.

The vault deliberately uses this Web Crypto layer rather than OpenPGP's own passphrase protection (S2K), so the reviewed at-rest design from the RSA prototype carries over. Unlock verifies that the decrypted key matches the stored public key and fingerprint. A wrong passphrase, altered ciphertext or substituted public key all produce the same generic failure.

Lock zeroes the private key's secret parameters through OpenPGP.js and drops every reference. This is best effort; JavaScript cannot guarantee memory erasure.

**Rotate key** (in Settings, while unlocked) generates a new key for the same name and email and re-seals the vault with the old key kept as a retired key. Retired keys are tried when decrypting and are never used to sign. Contacts must import and verify the new public key. **Replace vault**, by contrast, starts a new identity and discards the old keys.

**Change passphrase** (in the same place, also while unlocked) asks for the current passphrase and twice for the new one. It seals the same current and retired keys again with a fresh salt and IV, opens the result and compares every key before saving it, and then locks every window that shares the unlocked identity. If that lock fails, the page says so: the new passphrase applies, but the other windows have to be closed, or locked with the toolbar button. The fingerprint, the public key, contacts and their verification do not change, and earlier mail stays readable. Nothing is saved if the vault was changed or the identity was locked in another window meanwhile, or if the write fails; the old passphrase then stays valid. Two things it cannot do:

- **Backups made earlier keep the passphrase they were made with.** Download a new backup afterwards. Restoring an earlier one brings its old passphrase back.
- **It does not make an old copy safe.** Whoever has an earlier copy of the vault and its old passphrase can still open that copy. If that may have happened, rotate the key too.

The passphrase policy requires 12 to 1,024 characters. A forgotten passphrase can be replaced only with a recovery code that was set up beforehand.

### Recovery code

Recovery is optional and off until you turn it on (`src/pgp/recovery.ts`). While the vault is unlocked, **Recovery code** in Settings asks for the vault passphrase and shows a random code of 32 letters and digits, once. Write it on paper and type it back. Only then is a **recovery copy** saved beside the vault: the same current and retired keys, sealed by the same routine with the code in place of the passphrase. The vault and backup formats do not change.

- **The code** holds 150 random bits, without the letters I, L, O and U. Two of its characters catch typing mistakes. Capitals, spaces and dashes do not matter. The code itself is never saved, and neither is a hint or a fingerprint of it.
- **If you forget the passphrase,** choose **Forgot your passphrase? Use your recovery code** on the locked key manager page. The code opens the copy, the page shows whose identity it is, and you set a new passphrase. Your keys, contacts and mail are as before. Nothing is saved if another window has unlocked or replaced the vault meanwhile. Create a new code afterwards, because the old one has been typed into a computer.
- **For a lost computer or browser profile,** download the recovery file and keep it apart from the code. **Recover from a recovery file** in Settings opens it in another browser. It holds no contacts; a backup does.
- **Changing the passphrase** does not affect the code. **Rotating the key** does, because the copy lacks the new key: enter the code while rotating to renew the copy, or replace the code later. Until then the page says that recovery is out of date. Recovering from such a copy would lose the newer key, so the page names it first and offers to download the locked vault, which can be restored if you remember its passphrase.
- **Replacing or restoring** another identity, or deleting the vault, removes the recovery copy.

It does not help a vault that was locked before a code was set up. Whoever has the code and this browser's data, or the code and the recovery file, can read everything. Replacing the code or turning recovery off does not stop an older recovery file from opening with the code it was made for; if both may have leaked, rotate the key too.

### Backup, restore, export and import

Everything is under **Settings** (`src/pgp/identityBackup.ts`):

- **Download backup** asks for the vault passphrase and saves one JSON file. It holds the vault with its retired keys, and your contacts with their verification, key history and every recorded revocation. All of it is sealed together with AES-256-GCM under a key derived from the vault passphrase, so the file shows no name, address or key, and a change to it is noticed. It opens only with the passphrase the vault has at that moment, and is as strong as that passphrase. Changing the vault passphrase later does not change files you already have.
- **Restore backup** opens the file with its passphrase first and saves it only if that succeeds, so a damaged file or wrong passphrase can never replace a working vault. If the backup adds contacts or ends trust in one, it first lists every one of them, and which will be trusted as verified. **Cancel** there restores nothing.
- **Contacts already in this browser win.** A backup adds contacts that are missing here. One that is already here, by address, key or origin, stays as it is, and the page names it if the backup differs. The one exception is a key whose owner has cancelled part of it, such as a subkey or an address: that is taken over from the backup, after asking. A backup can take trust away but never give it back: a revocation counts whichever side knows of it, and so does a verification that the backup shows was withdrawn after the key was verified here. A new name alone does not count as one. For a contact last changed by a version that did not record this separately, any later change does.
- **Every backup is checked.** Before it is offered for download, the file is opened and read as in a restore.
- **Older backups** (version 1) hold only the vault. They still restore, and leave the contacts here unchanged. Versions of this app from before contacts were included cannot open the new files.
- **Export private key** writes the current key as a standard armored private key protected by a passphrase you choose, for `gpg --import` or another OpenPGP app. Retired keys are not included. The export avoids salt and IV values that look like text, which GnuPG 2.4.8 was seen to mishandle after a batch import. This removes one cause of failure; see the known issue under Interoperability for another.
- **Import key** takes an existing armored private key, for example from `gpg --export-secret-keys --armor`, unlocks it with its own passphrase if it has one, and seals it in a new vault. Only version 4 keys with valid signing and encryption keys are accepted.

Restoring or importing replaces the saved vault after a confirmation. Passphrase fields and a pasted private key are cleared after every operation.

## Contacts and Trust

Contacts live in the separate `gmail-e2ee-openpgp-contacts` database. Each contact has a display name, an email, and one armored OpenPGP public key, plus its trust state and change history.

- Importing a key prefills the name and email from its primary user ID.
- The contact email must appear in one of the key's self-signed user IDs. Changing the email requires another of the key's addresses and clears verification.
- One key cannot be saved under two contacts, and one email cannot belong to two contacts.
- Private keys are rejected on import. So are revoked or expired keys, and keys without valid encryption and signing capability, when they would become a contact's key.
- New contacts start unverified. Compare the fingerprint through a separate trusted channel, then tick the checkbox.
- Re-importing the same primary key keeps its trust and merges in what is new, so added user IDs or subkeys are not lost.
- Importing a copy that its owner has revoked marks the contact **Key revoked**. The key is no longer encrypted to and no longer vouches for any message, and an older copy cannot undo that. This holds wherever the same key turns up, even after the contact is deleted. Cancelled subkeys and withdrawn addresses are remembered after a deletion too, without the contact's name or address: the key's own packets and a hash of the address are kept. The same goes for what a copy in another contact's key history shows, and for a key you load without saving it.
- If the owner withdraws only one address from a key, trust ends for that address alone.
- A contact whose key has expired stays in the list and can be given a new key or deleted. The expired key vouches only for mail this browser verified before it expired. If the owner extends the key, load the updated copy.
- A damaged record is set apart and used for nothing. The key manager offers to delete it.
- A different fingerprint marks the contact **Key changed**, clears verification, and records the old and new fingerprints. Returning to an older key also needs fresh verification.
- **A replaced key is not trusted for new mail.** A message signed only with one is refused with a security warning that asks you to have it sent again with the current, verified key. The same goes for a key that has expired, and for a signing subkey that its owner has replaced. The date on a message never makes it acceptable, because whoever holds the key chooses it.
- **Mail you already read stays readable.** When a message is verified while its signer's key is current, the browser records which exact encrypted message that was (a SHA-256 hash of it, no text). After the key is replaced or stops being valid, that message still opens, marked "Earlier message", under the name and address the key was verified for. The record stops counting if the key is revoked, its verification was ever withdrawn, or the contact is deleted.
- This has a cost: older mail you never opened in this browser with this version is refused once the sender's key is replaced or stops being valid. These records are not in backups, although contacts and their key history are, so a new browser starts without any.
- The same applies to your own earlier keys. Mail you wrote or opened here before rotating stays readable. Mail others sent *to* your earlier key is not affected.
- To trust a replaced key again, load it for the contact and verify its fingerprint again. Nothing does that by itself.
- User IDs that do not carry a valid self-signature from the key owner are ignored, since anyone can append one to someone else's key.
- Writes use revision checks, so a stale tab cannot overwrite a newer decision. The app re-reads a saved contact before every encrypt or decrypt.

Fingerprints are OpenPGP fingerprints (40 hex digits for v4 keys), shown in the same grouped style as GnuPG so they can be compared directly with `gpg --fingerprint`.

## Recipients

`resolveRecipients` in `src/contacts/recipients.ts` turns a list of addresses into keys. An address is ready only if it is your own or a saved contact whose current key is verified. If any address is unknown, unverified, or has a changed, expired or revoked key, nothing is encrypted and each problem is listed. Sending to some recipients while silently leaving one out would be worse than stopping.

In the key manager, under **Write without Gmail**, the **Encrypt to** list supplies the main recipient and **Also send to** takes more addresses.

## Interoperability

`tests/gpgInterop.test.ts` drives a real `gpg` binary: GnuPG generates a key, decrypts a message from this app and validates its signature, and encrypts a signed message that this app decrypts and verifies. It also imports a private key exported by this app, and this app imports one exported by GnuPG. The test skips itself when `gpg` is not on PATH. GitHub's Ubuntu runners include it, and on Windows the copy in Git for Windows works.

To try it by hand, copy your public key with **Copy my public key**, import it with `gpg --import`, and paste a message made under **Encrypt or decrypt without Gmail** into `gpg --decrypt`.

**Known issue: exported private keys and GnuPG 2.4.8 on Ubuntu 26.04.** That build (GnuPG 2.4.8 with libgcrypt 1.12.0, also what the CI runner has) does not reliably accept a private key exported by this app. The same key file is accepted or rejected, with "Bad passphrase" or with "Bad secret key" for the encryption subkey, depending on things that have nothing to do with the key, such as the length of the path to GnuPG's home folder. That points to a defect on the GnuPG side, but the cause has not been found, and the same GnuPG handles keys it exported itself. GnuPG 2.4.7 with libgcrypt 1.9.4 (the copy in Git for Windows) accepts this app's keys. Messages, public keys, and importing a GnuPG key into this app are not affected. The test for exported keys is skipped on the affected build.

## Chrome Extension

The `extension/` folder packages the same code as a Manifest V3 Chrome extension. [docs/EXTENSION-DESIGN.md](docs/EXTENSION-DESIGN.md) describes the full design and its trust boundaries. It contains:

- **Key manager** (`options.html`): this app, opened automatically when the extension is installed.
- **Popup** (`popup.html`): shows whether the identity is locked, and unlocks or locks it. Chrome draws the popup itself, so it is the place to type the vault passphrase.
- **Shared lock state** (`extension/session.ts`): the unlocked identity is kept in `chrome.storage.session`, which Chrome holds in memory only, clears when the browser closes, and hides from content scripts. Locking in one place locks everywhere.
- **Background worker** (`background.ts`): never handles keys or plaintext. It locks the identity 60 minutes after it was unlocked.

- **Content script** (`content/gmail.ts`): runs in the Gmail page with no keys and no plaintext. It finds armored messages and compose boxes, places the two frames below, and inserts finished armored text.
- **Reader frame** (`viewer.html`): replaces each encrypted message. It decrypts with your current and retired keys and requires a signature made with your current key or a verified contact's current key. A message signed only with a replaced key is refused with a warning, unless it was verified here before. It says who signed, and warns if that is not the sender Gmail displays. Unsigned, unverified, tampered or misaddressed messages show an explanation and no text.
- **Compose frame** (`compose.html`): opened by the **Encrypt with Gmail E2EE** button, in place of Gmail's own editor. You type the message there; recipients are pre-filled from To and CC and must all be verified contacts. The panel lists everyone the message will go to, so check that list before encrypting. Only the armored result is handed to the page, and you send it with Gmail's Send button.

The Gmail page is treated as untrusted: it autosaves whatever is typed into it, so the message is typed only in a frame on the extension's own origin, which page scripts cannot read. The frames never ask for the vault passphrase; they offer a button that opens the extension's own unlock window.

It requests only the `storage` and `alarms` permissions, and runs only on `https://mail.google.com`. Its pages allow no inline or remote scripts and can be framed only by Gmail.

**AI browser assistants block the panels.** While an assistant such as ChatGPT or Claude controls the Gmail tab, its extension blanks or removes other extensions' frames, including these. That also keeps the assistant from reading them, so it is not worked around. If it happens to the compose panel, Gmail's own editor comes back with a notice that text typed there is not encrypted. If it happens to a message, a notice takes its place. Use Gmail E2EE in a tab that no assistant controls.

### What has and has not been tested

The browser tests run the real extension code in Chromium against `e2e/fake-gmail.html`, a local page that copies the parts of Gmail's markup the content script relies on and also records everything a hostile page could observe. They cover writing, sending, reading as recipient and as sender, locking, unknown and unverified recipients, a mismatched sender, an unverified signer, several message layouts, a clipped message, and a tampered message, and they check that the plaintext never appears in anything the page can see.

**Real Gmail, checked by hand on December 20, 2026.** In Chrome with a real Gmail account, all of these worked: the Encrypt button on a new message and on a reply, recipients pre-filled from To, an unknown recipient refused with nothing inserted, only ciphertext placed in the message body (checked in the page), the sent message decrypting in place as "Signed by you", showing and hiding the encrypted text, and the reader clearing on lock and filling again on unlock without a reload.

That check found three layout bugs, since fixed and covered by browser tests: the compose panel's buttons were cut off by Gmail's fixed-height compose window, the Encrypt button in a reply sat under Gmail's "Help me write" hint, and the reader panel did not shrink after locking. All three were rechecked in real Gmail and pass. The recheck found that the compose panel jumped briefly on first open, that it was too tall for Gmail's normal compose window, and that Gmail silently lost the extension after an extension update until the page was reloaded. These are fixed too: the first two rechecked in real Gmail, the third now shows a notice asking for a reload. Gmail's markup is not a stable interface, so a future Gmail change can break the integration again; everything that depends on it is in `extension/content/gmailDom.ts`.

**Between two real Gmail accounts, reported December 23, 2026.** Two accounts in separate Chrome profiles swapped and verified keys and exchanged mail in both directions. Mail from a contact not yet verified was refused with no text shown, and appeared after the contact was verified and Gmail reloaded. (The reload is no longer needed: open messages now recheck the signer when a contact is verified, unverified or deleted. That change is covered by a browser test but has not been tried in real Gmail.) The same person controlled both accounts, so this was not a usability test.

To use it without building anything, follow the [installation guide](docs/INSTALL.md). `npm run package:extension` makes the ZIP file it refers to, with a fixed extension ID, and the one for the [Chrome Web Store](docs/CHROME-WEB-STORE.md).

To try it from the code:

```bash
npm run build:extension
```

1. Open `chrome://extensions`, turn on **Developer mode**, choose **Load unpacked**, and select the `dist-extension` folder. The key manager opens. After any later reload or update of the extension, reload Gmail too.
2. Create your identity, then import and verify the public key of someone to write to. They need an OpenPGP key too, from this extension or from GnuPG, Thunderbird, Proton or similar, and they need your public key.
3. Open Gmail (reload it if it was already open) and start a message to them. Select **Encrypt with Gmail E2EE**, type the message in the frame, and select **Encrypt and insert**. Send as usual.
   - If Gmail offers to improve the message ("Tab to improve"), press **Esc**. Letting Gmail's writing assistant rewrite the encrypted text ruins it.
   - Create your identity with the address of the Gmail account you send from. Otherwise the reader warns that Gmail's sender and the signer differ, which is correct but noisy.
4. An encrypted message you open in Gmail is replaced by the decrypted text and the name of who signed it.

## Threat Model

The intended system protects message content from the transport provider. In a Gmail version, plaintext would be encrypted before it enters Gmail and decrypted only on the recipient's device.

This does not hide sender and recipient addresses, timestamps, message size, routing metadata, or subject lines (until PGP/MIME protected headers are added).

## Security Limitations

- This is an educational project, not audited production software.
- The private key exists as bytes in JavaScript memory while unlocked. Code running in this origin can use or copy it, and capture the passphrase.
- **Surreptitious forwarding:** OpenPGP.js 6.3.2 does not write the "intended recipient" signature data, so a recipient can decrypt your signed message and re-encrypt it, signature intact, to someone else. The signature proves you wrote it, not who you wrote it to.
- Fingerprint verification depends on a separate trusted channel; importing a key proves nothing about who owns it.
- Contacts, trust records, history and the list of verified messages are stored unencrypted and are not signed or tamper-proof against code running in this origin.
- Without a recovery code set up in advance, a forgotten passphrase cannot be recovered. There is no automatic sync between devices. A backup file or exported key must be moved by hand, and each is only as strong as its passphrase. Replacing or deleting the vault without a backup makes every message encrypted to it unreadable. Rotating the key does not.
- A backup shows trust as it was when it was made. If you deleted a contact since, nothing here remembers why, so restoring can bring it back as verified. The page names such contacts before anything is saved. What the owner cancelled is remembered and still counts: the key, a subkey or an address.
- Nothing can show that a backup file is the latest one. Someone who can swap your file for an older one of yours can hide later changes.
- The record of messages verified before a key was replaced shows only that this browser saw them in time. If someone was already using a stolen key back then, their message is on record too. Import the owner's revocation to end that.
- Rotation does not publish a revocation for the old key, and contacts learn about the new key only when you send it to them.
- Messages are plain text. Subjects, attachments and HTML bodies are not handled yet. In Gmail, the subject line and every other header stay visible to Google.
- The Gmail page decides where the extension's frames appear and can cover or imitate them, though it cannot read them.
- In Gmail, only To and CC recipients are read. BCC recipients are not encrypted to.
- Gmail's writing assistant offers to rewrite the message body, including inserted ciphertext. Accepting it corrupts the message, and the extension cannot prevent it.
- Replies do not quote the decrypted text.
- The OpenPGP.js dependency must be kept up to date. Version 6.1.1, for example, fixed a signature-spoofing flaw (CVE-2025-47934).
- Storage is tied to the browser profile and exact origin, including the port.

## Local Demo

```bash
npm install
npm run typecheck
npm test
npm run dev
```

Browser tests need Playwright's Chromium once (`npx playwright install chromium`), then:

```bash
npm run test:e2e
```

1. Enter your name, email and a passphrase, then select **Create identity**. On a later visit, enter the passphrase and select **Unlock**.
2. Open **Write without Gmail**, write a message, and select **Sign and encrypt**, then **Decrypt and verify**, to try a round trip to yourself.
3. To write to someone else, select **Add a contact**, paste their armored public key, select **Import public key**, then **Save as contact**. Compare the fingerprint with them and tick the checkbox. To include more people, list the emails of other verified contacts in **Also send to**.
4. To read their reply, open **Write without Gmail**, choose them under **Expected signer**, paste their message, and select **Decrypt and verify**.

Under **Settings** you can download or restore a backup, set up a recovery code, change your passphrase, rotate your key, export it for other OpenPGP apps, import a key you already have, use a temporary identity that is never saved, or replace or delete the saved vault.

The old RSA prototype's data (`gmail-e2ee` and `gmail-e2ee-contacts` databases) is left untouched and is not read by this branch.

## Project Structure

```text
extension/
  manifest.json                 permissions, pages, content security policy
  background.ts                 auto-lock timer; keeps session storage closed to content scripts; finishes an interrupted lock
  session.ts                    unlocked identity shared through chrome.storage.session
  options.html, options.ts      key manager (this app)
  popup.html, popup.ts          lock state, unlock, lock
  protocol.ts                   messages between the Gmail page and the frames
  frame.ts                      plumbing shared by the two frames
  viewer.html, viewer.ts        reader frame
  compose.html, compose.ts      compose frame
  content/gmail.ts              content script for the Gmail page
  content/gmailDom.ts           everything that depends on Gmail's markup
  public/icons/                 icons, drawn from icon.svg
scripts/build-extension.mjs     builds dist-extension/ (and the browser-test variant)
scripts/package-extension.mjs   makes the ZIP files for download and for the Chrome Web Store
e2e/                            browser tests, and the stand-in Gmail page they use
src/
  contacts/
    contact.ts                  contact model, validation, key/email binding
    contactBackup.ts            contacts in a backup, and the rules for restoring them
    withdrawals.ts              what is remembered of a deleted contact's key
    recipients.ts               address parsing and recipient lookup
    signers.ts                  which keys may vouch for a message
  crypto/encoding.ts            Base64 and text helpers
  pgp/
    keys.ts                     pinned OpenPGP config, key generation, public-key parsing, fingerprints
    identityBackup.ts           backup, restore, private-key export and import
    recovery.ts                 recovery code, and the copy of the keys it opens
    identityVault.ts            passphrase-sealed identity key, passphrase change, rotation, retired keys
    message.ts                  sign-then-encrypt and decrypt-and-verify
  storage/
    contactStorage.ts           IndexedDB contacts with revision checks
    identityVaultStorage.ts     IndexedDB identity vault
  trust/publicKeyTrust.ts       session-only verification state
  ui/
    contactController.ts        contact pickers, editors and history
    setupGuide.ts               what to do next, and what the page remembers about it
    keySession.ts               active identity and card bindings
    recoveryPanel.ts            setting up, using and turning off the recovery code
    sessionBridge.ts            hook for sharing the unlocked identity between pages
  main.ts                       page layout and workflow
  keyManager.css                styles of the key manager page alone
tests/
  contactBackup.test.ts
  contacts.test.ts
  extensionBoundary.test.ts
  extensionProtocol.test.ts
  extensionSession.test.ts
  gpgInterop.test.ts
  identityBackup.test.ts
  identityVault.test.ts
  identityVaultStorage.test.ts
  keySession.test.ts
  ownRevocations.test.ts
  pgp.test.ts
  recipientsAndSigners.test.ts
  securityRegressions.test.ts
```

## Next Milestones

The [roadmap](ROADMAP.md) sets the order. These smaller items are not scheduled yet:

- PGP/MIME (RFC 3156) with protected headers, so subjects and attachments are covered.
- Key discovery through WKD.
- A usability test with a second person.
- Attachments as separate encrypted files.
