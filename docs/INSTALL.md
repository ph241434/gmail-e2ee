# Install Gmail E2EE

Gmail E2EE is a Chrome extension that encrypts the text of an email before Gmail sees it. You do not need any programming tools.

The pictures follow a made-up user, John Pork, writing to a contact, Sam Reyes. Arrow numbers in the text refer to the picture that follows. Chrome might look slightly different on your computer.

## Before you rely on it

- **No independent audit.** This is an educational project. Nobody independent has checked it for security flaws. Do not use it for messages that could put someone at risk.
- **Only the message text is encrypted.** Attachments are **not** encrypted. Subject lines are **not** encrypted. Google can also see who writes to whom, and when.
- **Both people need a key.** The other person needs this extension or another OpenPGP app, such as Thunderbird, Proton Mail, or GnuPG.
- **Keep your passphrase and a backup.** Nobody can look up or reset your passphrase, including the developer. An optional recovery code, set up in advance, lets you choose a new one yourself.

## Install

You need Google Chrome 120 or later on a computer. Other browsers have not been tested.

1. From the [Releases page](https://github.com/ph241434/gmail-e2ee/releases), download `gmail-e2ee-<version>.zip`. The files called "Source code" are not the extension. If nothing is listed there, no version has been released yet.
2. Unzip the file. On Windows, right-click it and select **Extract All**.
3. Move the `gmail-e2ee` folder somewhere it can stay, such as Documents. Chrome runs the extension from that folder, so do not delete it.
4. In Chrome's address bar, type `chrome://extensions` and press <kbd>Enter</kbd>.
5. Turn on **Developer mode** (arrow 1), and leave it on. Chrome requires it for extensions that do not come from the Chrome Web Store.
6. Click **Load unpacked** (arrow 2).

   <img src="images/install/load-unpacked.png" alt="Chrome's Extensions page. Arrow 1: the Developer mode toggle. Arrow 2: the Load unpacked button." width="640">

7. Select the `gmail-e2ee` folder, the one that contains `manifest.json`. The key manager opens.
8. If Gmail is already open, reload it.
9. Optional: To keep the extension's button in view, click the puzzle piece in Chrome's toolbar, and then pin Gmail E2EE.

What you do next depends on whether you have used Gmail E2EE before:

- If you are new, [create your identity](#create-your-identity) (arrow 1).
- If you have a backup, [move from another copy](#move-from-another-copy) (arrow 2).

<img src="images/install/first-visit.png" alt="The key manager when it opens for the first time. Arrow 1: Create identity. Arrow 2: Restore a backup." width="440">

## Create your identity

Your identity is the key that lets others send you mail that only you can read.

1. In the key manager, enter your name.
2. Enter the address of the Gmail account you send from.
3. Enter a passphrase of at least 12 characters.
4. Click **Create identity**.

## Download a backup

If this browser loses its data and you have no backup, you can no longer read your encrypted mail.

1. In the key manager, click **Settings**.
2. Click **Download backup**.
3. Enter your passphrase (arrow 1).
4. Click the **Download backup** button (arrow 2).

   <img src="images/install/download-backup.png" alt="The Download backup setting. Arrow 1: the passphrase field. Arrow 2: the Download backup button." width="440">

5. Keep the file somewhere other than this computer. It opens only with your passphrase.

## Set up a recovery code (optional)

A recovery code lets you choose a new passphrase if you forget yours. You cannot set it up once you are locked out.

1. In the key manager, click **Settings**.
2. Click **Recovery code**.
3. Enter your passphrase.
4. Click **Create recovery code**.
5. Write the code on paper.
6. Type the code from your paper.
7. Click **Turn on recovery**.
8. Keep the paper away from this computer. The code and this browser's data together open your messages.

## Add a contact

You and the other person each need the other's public key. A public key is not secret, so you can email it.

1. In the key manager, click **Copy my public key**.
2. Send the key to the person you want to write to, and ask for theirs.
3. When you have their key, click **Add a contact**.
4. Paste the key (arrow 1).
5. Click **Import public key** (arrow 2).

   <img src="images/install/add-contact.png" alt="The Add a contact page. Arrow 1: the field that holds the pasted public key. Arrow 2: the Import public key button." width="440">

6. Click **Save as contact**.

## Compare fingerprints

This check is what stops someone from swapping in their own key. You can write to a contact only after it.

1. In the key manager, click the contact's name.
2. Call or meet the person, and ask them to read out their fingerprint. Do not ask by email, where the answer could be faked.
3. Compare every character with the fingerprint on your screen (arrow 1).
4. If every character matches, select the checkbox (arrow 2). If anything differs, do not use the key.

   <img src="images/install/compare-fingerprints.png" alt="Sam Reyes's key, not verified yet. Arrow 1: the fingerprint to compare. Arrow 2: the checkbox to select if it matches." width="440">

## Write an encrypted message

Do not put anything private in the subject line or in an attachment. They are not encrypted.

1. In Gmail, start a message and add the recipients.
2. Click **Encrypt with Gmail E2EE**.

   <img src="images/install/encrypt-button.png" alt="A new message. The arrow points at the Encrypt with Gmail E2EE button." width="480">

3. In the panel that opens, type your message (arrow 1). Do not type it in Gmail's own message field.
4. Click **Encrypt and insert** (arrow 2).

   <img src="images/install/write-message.png" alt="The encryption panel. Arrow 1: the field for the message. Arrow 2: the Encrypt and insert button." width="480">

5. Send the message as usual.

The mail window in these pictures is a simplified stand-in. Gmail itself looks different.

## Read an encrypted message

In Gmail, open the message. The decrypted text appears in its place, with the name of who signed it:

<img src="images/install/read-message.png" alt="A decrypted message that says it was signed by Sam Reyes, a verified contact." width="480">

If the extension is locked, it asks you to unlock it first. It locks itself 60 minutes after you unlock it, and when you close Chrome.

## Update

Updates are not automatic when you install this way. Your identity and contacts stay when you follow these steps. **Do not click Remove**, because that deletes them from Chrome.

1. [Download a new backup](#download-a-backup).
2. Download and unzip the new version.
3. Put the new `gmail-e2ee` folder in place of the old one.
4. In Chrome, go to `chrome://extensions`.
5. On the Gmail E2EE card, click the reload icon (arrow 2).

   <img src="images/install/extension-card.png" alt="The Gmail E2EE card. Arrow 1: the toggle that turns the extension on or off. Arrow 2: the reload icon." width="400">

6. Reload Gmail.

## Move from another copy

Chrome gives each copy of an extension its own separate storage. A copy you built from the code, the download on the Releases page, and a possible Chrome Web Store version can each count as a different extension. A new copy then starts empty, so you move your identity and contacts with a backup.

### Turn off the old copy

1. In the old copy, [download a backup](#download-a-backup).
2. In Chrome, go to `chrome://extensions`.
3. On the old copy's card, turn off the extension (arrow 1). Do not remove it yet. Turned off, it keeps its data. Two active copies would both try to change the same Gmail page.

   <img src="images/install/extension-card.png" alt="The Gmail E2EE card. Arrow 1: the toggle that turns the extension on or off. Arrow 2: the reload icon." width="400">

### Restore the backup in the new copy

You do not need to create an identity first.

1. [Install the new copy](#install).
2. In its key manager, click **Restore a backup**.
3. Choose the backup file (arrow 1).
4. Enter the passphrase of that backup (arrow 2).
5. Click **Restore backup** (arrow 3).

   <img src="images/install/restore-backup.png" alt="The Restore backup setting. Arrow 1: the file. Arrow 2: the passphrase field. Arrow 3: the Restore backup button." width="440">

6. If you are asked whether to restore contacts too, check the list, and then click **Restore**.

### Check the new copy

1. In the key manager, check your name and address (arrow 1).
2. Click **Show fingerprint**, and compare it with the old fingerprint if you noted it (arrow 2).
3. Check your contacts (arrow 3).

   <img src="images/install/restored.png" alt="The key manager after restoring. Arrow 1: the name and address. Arrow 2: the fingerprint. Arrow 3: the verified contact." width="440">

4. In Gmail, open an encrypted message that you received earlier.
5. If everything is there, remove the old copy.

Two things do not move:

- **Your recovery code.** If you use one, [create a new code](#set-up-a-recovery-code-optional) in the new copy.
- **The record of which messages you have already read.** It matters only for mail signed with a key that has since been replaced or is no longer valid. The new copy refuses such messages, even if the old one still opened them.

## Uninstall

This deletes the identity and contacts stored in Chrome. Without a backup or an exported key, you can no longer read mail encrypted to you.

1. If you might ever want to read your encrypted mail again, [download a backup](#download-a-backup).
2. In Chrome, go to `chrome://extensions`.
3. On the Gmail E2EE card, click **Remove**.
4. Delete the `gmail-e2ee` folder.

## Something is wrong

- **No Encrypt button in Gmail:** reload the Gmail tab.
- **The panel is blank or closes:** an AI browser assistant may be controlling the tab. Use Gmail in a tab that no assistant controls.
- **The key manager is empty after an update:** Chrome is probably running a different copy. Look for a second Gmail E2EE card on `chrome://extensions`, and do not remove either until you have found your identity.
- **You forgot your passphrase:** if you set up a recovery code, open the key manager and click **Forgot your passphrase? Use your recovery code**. Without a code, only the passphrase opens your identity.
- **Anything else:** [open an issue](https://github.com/ph241434/gmail-e2ee/issues). Issues are public, so never include a passphrase, recovery code, private key, backup file, or private message.

See also the [privacy policy](PRIVACY.md).
