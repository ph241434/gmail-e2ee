# Privacy policy for Gmail E2EE

Last updated: January 1, 2027

**Gmail E2EE sends no data to its developer or to anyone else.** It has no server, no account, no analytics, no advertising and no error reporting. Everything it handles stays in your browser, except what you yourself send, copy or download.

## What it handles, and why

| Data | Why | Where it is kept |
| --- | --- | --- |
| Your name and email address | To label your key, so others know whose it is | In this browser, unencrypted, as part of your public key |
| Your private keys, including earlier ones | To decrypt and sign | In this browser, encrypted with your passphrase. While unlocked, also unencrypted in Chrome's memory-only session storage, until you lock it, 60 minutes pass or Chrome closes |
| Your passphrase | To unlock your keys | Never stored |
| A second encrypted copy of your private keys, only if you turn on the recovery code | To let you set a new passphrase if you forget yours | In this browser, with your public key and the date. It opens only with the recovery code, and is deleted when you turn recovery off or delete your identity |
| Your recovery code | To open that copy | Never stored. It is shown once, for you to write down |
| Your contacts' names, email addresses and public keys, with their verification and history | To encrypt to the right person and check who signed a message | In this browser, unencrypted |
| Fingerprints (hashes) of encrypted messages you have read | To recognize them if the sender's key is later replaced or expires | In this browser. They contain no message text |
| Text you write or decrypt | To encrypt it, or to show it to you | Only in memory, while it is on screen |

Someone who can use your computer account may be able to read what is stored unencrypted, including your list of contacts.

## What it reads in Gmail

The extension runs only on `https://mail.google.com`. There it looks for encrypted messages, the sender shown for them, the compose window, and the To and CC addresses of the message you are encrypting. It uses these only to decrypt, to warn about a sender who does not match, and to choose the right keys. It does not use Google's account or Gmail programming interfaces, and it does not ask for your Google password.

## What leaves your browser

- **Mail you send.** Gmail receives the encrypted text you insert. Google and the mail services involved can still see the sender, the recipients, the time, the size, the **subject line** and any **attachments**, none of which this extension encrypts. Google's own privacy policy covers those.
- **Files you download**, such as a backup, an exported key or a recovery file. The private keys in them are encrypted with a passphrase, or with your recovery code. A recovery file, and a copy of a locked vault, show your name, email address and public key to anyone who has the file. You decide where they go.
- **What you copy**, such as your public key, goes to the clipboard.

## Sharing and use

The developer receives none of this data and so cannot sell, share or use it. The use of information received by this extension complies with the [Chrome Web Store User Data Policy](https://developer.chrome.com/docs/webstore/program-policies/user-data-faq), including the Limited Use requirements.

## Deleting your data

You can delete contacts and your identity in the key manager. Removing the extension from Chrome deletes everything it stored. Files you downloaded stay where you saved them.

Deleting a contact leaves a small record if its owner had cancelled a key, a subkey or an address, so that an old copy cannot bring it back. That record holds key data and hashes, not the contact's name or address.

## Changes and questions

Changes to this policy appear on this page, and its [history](https://github.com/ph241434/gmail-e2ee/commits/main/docs/PRIVACY.md) is public. If a later version handled data differently, the extension itself would tell you before doing so. For questions, [open an issue](https://github.com/ph241434/gmail-e2ee/issues). Issues are public, so leave out anything private.
