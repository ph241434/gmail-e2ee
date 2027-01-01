# Chrome Extension Design

How the OpenPGP core becomes a Chrome extension that encrypts and decrypts inside the Gmail website, and where the trust boundaries are.

## Goals and non-goals

Goals:

- Write a message, encrypt it to verified contacts, and send it through the normal Gmail website.
- Read encrypted messages in Gmail, with the signer checked against verified contacts.
- Keep private keys and plaintext out of the Gmail page.

Non-goals for this version:

- No Gmail API, OAuth, or Google Cloud project. The extension only touches the Gmail page the user already has open.
- No PGP/MIME. Bodies are sent as inline armored text. Subject lines are not encrypted, and attachments are not handled.
- No key server or automatic key discovery.

## The Gmail page is untrusted

Everything on `mail.google.com` is treated as hostile input. That page is controlled by the mail provider the tool is meant to protect message content from, and it autosaves whatever is typed into its compose box to Google's servers as a draft. Three rules follow:

1. Plaintext is never typed into, or rendered in, the Gmail page. It lives only in pages served from the extension's own origin.
2. Private keys never leave the extension's origin.
3. Anything read from the Gmail page (recipient addresses, the claimed sender, the armored text) is a hint or an input to check, never a decision.

## Contexts

| Context | Origin | Sees keys | Sees plaintext | Job |
| --- | --- | --- | --- | --- |
| Key manager (`options.html`) | extension | yes | yes | Create, unlock, back up and rotate the identity; manage and verify contacts |
| Popup (`popup.html`) | extension | yes | no | Show lock state; unlock and lock |
| Reader frame (`viewer.html`) | extension, framed by Gmail | yes | yes | Decrypt one message and show it |
| Compose frame (`compose.html`) | extension, framed by Gmail | yes | yes | Take the message text, encrypt it, hand back armored text |
| Background worker (`background.js`) | extension | no | no | Auto-lock timer; restricts session storage to extension pages; finishes a lock for a page that closed in the middle of one |
| Content script (`content.js`) | runs in the Gmail page | no | no | Find armored blocks and compose boxes; place the frames; insert armored text |

The two frames are cross-origin to Gmail, so the page cannot read their contents, or what is typed in them. It can take the focus away, and then receives what is typed until the user notices; see [Known limits](#known-limits). The content script shares the page's DOM, which is why it is given neither keys nor plaintext.

## Storage

- **Identity vault, contacts and the record of verified messages**: IndexedDB under the extension origin, unchanged from the web app. Extension pages share it; the Gmail page and content script cannot reach it.
- **Recovery copy**: optional, in the same store as the vault. It is a second sealed copy of the keys that opens with a recovery code instead of the passphrase. The code is typed only in the key manager, never in the popup or in a frame on the Gmail page, and it is never saved.
- **Backups**: one file, made only in the key manager, that seals the vault and the contacts together under the vault passphrase. The record of verified messages is left out. The finished file is opened and read before it is offered. Restoring checks everything first, then saves the vault, and then the contacts in one transaction that is refused if they changed since the user was asked. Subkeys and addresses that owners cancelled are remembered after a contact is deleted, without names or addresses, so an older backup cannot undo that.
- **Unlocked identity**: `chrome.storage.session`. Chrome keeps this area in memory only, clears it when the browser closes, and with the `TRUSTED_CONTEXTS` access level (set explicitly by the background worker) hides it from content scripts. Manifest V3 background workers are stopped after a short idle time, so the unlocked key cannot simply live in a worker variable.
- **Auto-lock**: when an identity is unlocked the background worker sets an alarm; when it fires, the session entry is removed and every open frame and page drops its key and clears any plaintext on screen. Alarms can be late, so the time limit is also applied whenever the key is loaded, and every open extension page checks it every 30 seconds. That check also notices a lock the page was not told about, and an open page keeps counting if the computer's clock is set back.

Unlocking with the vault passphrase happens only in the popup or the key manager, which Chrome draws itself. The frames inside Gmail never ask for the passphrase: a page can position a frame misleadingly, so the frames only offer a button that opens the popup page as a window. Chrome opens that window through the extension's API, not with `window.open`: the page could find a window opened from a frame, and send it to another address. Changing the passphrase is possible only in the key manager. A lock that comes before the newly sealed vault is saved stops the save. Afterwards every page is told to lock, and an unlock begun with the old passphrase cannot finish. If the key manager is closed between those two steps, the background worker locks instead. If that lock fails, the new passphrase applies all the same, and the key manager says that other windows must be closed or locked by hand.

## Reading a message

1. The content script scans the page for text between `-----BEGIN PGP MESSAGE-----` and `-----END PGP MESSAGE-----`, skipping anything inside an editable compose box.
2. It hides that text and inserts a `viewer.html` frame in its place, then posts the armored text and the sender address Gmail displays.
3. The frame accepts messages only from its parent window at `https://mail.google.com`.
4. The frame decrypts with the identity's current and retired keys and requires a signature by a key in use now: the user's own, or a verified contact's. It records the hash of each message verified this way. A message signed only with a replaced key, or with a key or subkey that is no longer valid today, is refused with a security warning, unless that record shows this exact message was verified while the key was still in use. It is then shown as an earlier message, not as a verified one. The date in a signature never makes a message acceptable. The rules are in `src/contacts/readMessage.ts`.
5. It shows the text with `textContent` only, plus who signed it. If the signer's address differs from the address Gmail displayed, it says so.
6. The frame reports only its height back to the page. For a decrypted message or a reason not to show one, that height is one of a few fixed steps chosen from the length of the text alone, and longer text scrolls inside the frame.
7. It repeats steps 4 and 5 when the identity is locked or unlocked, and when the key manager saves, verifies, unverifies or deletes a contact. The key manager signals that by writing a random marker, never contact data, to session storage. The frame does not rely on that signal alone: it compares the saved contacts before it shows a text, and every 30 seconds while it does.

Unsigned messages, messages from unverified keys, tampered messages, and messages not addressed to the user show an explanation and no plaintext.

## Writing a message

1. The content script adds an **Encrypt** button to each Gmail compose box.
2. Clicking it opens a `compose.html` frame over the compose box and posts the addresses it found in the To and CC fields.
3. The user checks or edits the recipients and types the message in the frame. The field shows only what fits on one line, so the frame also lists every address the message will go to, and shows their number beside the buttons. The page cannot tell the length of that list from the panel's height, which always leaves room for two lines. Addresses from the page are used only if each entry is one plain address.
4. The frame resolves every address to a verified contact key. If any address cannot be resolved, if there is no text, or if the user's own key is recorded as revoked, it encrypts nothing and says why.
5. It signs and encrypts to all recipients and to the user. It records the hash of the result, so the user's own copy stays readable after a key rotation. It then checks that the same identity is still unlocked and every recipient is still verified with the same key, and only then posts the armored text back. A lock, another identity or a contact changed in another window ends the work at once.
6. The content script replaces the compose body with the armored text and checks that nothing else is left in it. Only then is the frame, with the typed message, removed. The user sends with Gmail's own Send button.
7. If the text could not be placed, the frame keeps the message and offers the encrypted text for copying.

**If something else takes the frame away.** Other extensions can blank or remove a foreign frame, and some AI assistants do so in every tab they control. The content script notices a frame that is removed, given a `srcdoc`, or pointed at another page, by its address or through its window, and one that has not started within 10 seconds. It then closes the panel, shows Gmail's editor again, and says next to the Encrypt button that text typed there is not encrypted. It does not reopen the frame, and it does not move the cursor into Gmail's editor, so someone still typing does not carry on in plaintext. Text typed in the lost panel cannot be recovered: it never left the frame.

A reader frame is given up the same way, but gets 30 seconds to start, because one email can open many at once. A notice takes its place, and the button for the encrypted text stays.

**Room for the buttons.** Gmail's compose window has a fixed height, and its formatting and Send bar is pinned over the bottom of it. With the CC and BCC rows open, the message area runs on underneath that bar. The content script ends the frame at the bar, and measures again when a row is added. A frame too tall for the space left scrolls inside itself. Its buttons stay in view, and so does the reason if a message is refused.

A draft survives a lock and a key rotation, and is cleared if a different identity is unlocked. Spell checking and writing suggestions are off, because some browsers send that text to a server.

## Messages between the page and the frames

All messages are plain objects with a `type` starting `gmail-e2ee:` and a random `frameId` chosen by the content script.

| Direction | Type | Carries |
| --- | --- | --- |
| frame to page | `ready` | nothing; asks for input |
| page to reader | `show` | armored text, displayed sender address |
| page to compose | `compose` | addresses from To and CC |
| page to compose | `insert-failed` | nothing; the text could not be placed |
| reader or compose to page | `resize` | frame height |
| compose to page | `encrypted` | armored text |
| compose to page | `cancel` | nothing |
| reader or compose to page | `leaving` | nothing; something has sent the frame to another page |

Both sides check `event.origin` and `event.source`. The one exception is `leaving`: the frame is gone when it arrives, so it has no source, and all it can do is close that panel. Frames post with an explicit target origin. Plaintext never crosses this channel.

## Manifest

- Manifest V3, minimum permissions: `storage`, `alarms`. No host permissions beyond the content script match for `https://mail.google.com/*`.
- `viewer.html` and `compose.html` are web-accessible only to `https://mail.google.com`.
- Extension pages use `script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors https://mail.google.com`, so no inline or remote script can run and no other site can frame the pages.

## Testing

`npm run test:e2e` builds a test variant of the extension (`dist-extension-e2e/`) and loads it into Chromium with Playwright. The variant differs from the real build in one way: it also accepts `http://localhost:4173`, where `e2e/fake-gmail.html` stands in for Gmail. That page copies the markup the content script relies on and records every window message and every change to its compose box, so tests can assert that plaintext never reaches the page. The real build contains no trace of the test origin.

The stand-in page is not Gmail. Everything in `extension/content/gmailDom.ts` encodes an assumption about Gmail's markup and needs a manual check against the real site.

## Known limits

- **Gmail's page structure is not a stable interface.** Finding compose boxes and recipient fields relies on attributes Gmail has used for years, but Google can change them. Reading relies only on the armored text itself. When a lookup fails, the compose frame still works with recipients typed by hand, and the armored text can be copied.
- **Redressing.** The page controls where frames sit and can cover or imitate them, including the list of recipients. It can also open a window that imitates the unlock window, but only under its own address. It cannot read them. The frames never accept the passphrase for this reason.
- **Focus.** The page can move the focus out of a panel while the user types. The letters typed then go to the page, and are missing in the panel, which is usually noticed.
- **Metadata.** Sender, recipients, subject, timing and size remain visible to Gmail. Recipient key IDs are visible in every encrypted message.
- **At most 50 readers** are opened on a page. Further encrypted messages stay as text.
- **BCC.** Only To and CC are read, as far as Gmail's markup identifies them, so check the list. A BCC recipient is not encrypted to unless added by hand, and would then be visible to the others by key ID.
- **Clipped messages.** Gmail truncates very long messages in the thread view; a truncated armored block is not detected until the full message is opened.
- **Replies do not quote** the decrypted text, because the compose frame never receives it.
- **A page left open across an update** runs the old code until it is reloaded. If the update also changed the contact database, that page cannot open it. It says so and changes nothing.
- **A compromised browser or a malicious extension with broader permissions** can defeat all of this.
