# Install Gmail E2EE

Gmail E2EE is a Chrome extension that encrypts the text of an email before Gmail sees it. You do not need any programming tools.

The pictures follow a made-up user, John Pork, who writes to his contact Sam Reyes. The numbered arrows show what the text refers to. Chrome may look slightly different on your computer.

## Before you rely on it

- **No independent audit.** This is an educational project. Nobody independent has checked it for security flaws. Do not use it for messages that could put someone at risk.
- **Only the message text is encrypted.** Attachments are **not** encrypted. Subject lines are **not** encrypted. Google can also see who writes to whom, and when.
- **Both people need a key.** The other person needs this extension or another OpenPGP app, such as Thunderbird, Proton Mail or GnuPG.
- **Keep your passphrase and a backup.** Nobody can look up or reset your passphrase, including the developer. An optional recovery code, set up in advance, lets you choose a new one yourself.

## Install

You need Google Chrome 120 or newer on a computer. Other browsers have not been tested.

1. Download `gmail-e2ee-<version>.zip` from the [Releases page](https://github.com/ph241434/gmail-e2ee/releases). The files called "Source code" are not the extension. If nothing is listed there, no version has been released yet.
2. Unzip it. On Windows, right-click the file and choose **Extract All**. Move the `gmail-e2ee` folder somewhere it can stay, such as Documents. Chrome runs the extension from that folder, so do not delete it.
3. In Chrome, type `chrome://extensions` in the address bar and press Enter.
4. Turn on **Developer mode** at the top right, and leave it on. Chrome requires it for extensions that do not come from the Chrome Web Store.
5. Select **Load unpacked** and choose the `gmail-e2ee` folder, the one that contains `manifest.json`.

   <img src="images/install/load-unpacked.png" alt="Chrome's Extensions page. 1: the Developer mode switch, top right. 2: the Load unpacked button, top left." width="640">
6. The key manager opens. If Gmail is already open, reload it. If this is your first time, follow [Set up](#set-up) and use **Create identity** (1). If you have a backup, follow [Move from another copy](#move-from-another-copy) and use **Restore a backup** (2).

   <img src="images/install/first-visit.png" alt="The key manager on first opening. 1: the Create identity button. 2: the Restore a backup link beside it." width="440">

To keep the extension's button in view, select the puzzle piece in Chrome's toolbar and pin Gmail E2EE.

## Set up

1. In the key manager, enter your name, the address of the Gmail account you send from, and a passphrase of at least 12 characters. Select **Create identity**.
2. Open **Settings**, then **Download backup**, and enter your passphrase to download the file. Keep the file somewhere other than this computer. It opens only with your passphrase.

   <img src="images/install/download-backup.png" alt="The Download backup setting. 1: the passphrase field. 2: the Download backup button." width="440">
3. Optional, in case you forget your passphrase: open **Settings**, then **Recovery code**, enter your passphrase and select **Create recovery code**. Write the code on paper, then type it back to turn recovery on. It cannot be set up once you are locked out. Keep the paper away from this computer, because the code and this browser's data together open your messages.
4. Select **Copy my public key** and send it to the person you want to write to. A public key is not secret.
5. When you have their public key, select **Add a contact**, paste the key, select **Import public key**, then **Save as contact**.

   <img src="images/install/add-contact.png" alt="The Add a contact page. 1: the box with the pasted public key. 2: the Import public key button." width="440">
6. **Compare fingerprints** with them in a call or in person, not by email. If every character matches, tick the box that marks the key as verified. This step is what stops someone from swapping in their own key.

   <img src="images/install/compare-fingerprints.png" alt="A contact that is not verified yet. 1: the fingerprint to compare. 2: the box to tick once it matches." width="440">

## Write and read

- **Write:** start a message in Gmail, add the recipients, and select **Encrypt with Gmail E2EE**. Type the message in the panel that opens, not in Gmail's own box. Select **Encrypt and insert**, then send as usual. Do not put anything private in the subject line or in an attachment.

  <img src="images/install/encrypt-button.png" alt="A new message with the Encrypt with Gmail E2EE button above the message area." width="480">

  <img src="images/install/write-message.png" alt="The panel in place of the message area. 1: the box to type the message in. 2: the Encrypt and insert button." width="480">

- **Read:** open the message in Gmail. The decrypted text appears in its place, with the name of who signed it. If the extension is locked, it asks you to unlock it first.

  <img src="images/install/read-message.png" alt="A decrypted message. Above the text it says who signed it, and that they are a verified contact." width="480">

In these three pictures, the mail window around the extension is a simplified stand-in. Gmail itself looks different.

It locks itself 60 minutes after you unlock it, and when you close Chrome.

## Update

Updates are not automatic when you install this way.

1. Download a new backup first.
2. Download and unzip the new version. Put it in place of the old `gmail-e2ee` folder.
3. On `chrome://extensions`, select the reload arrow on the Gmail E2EE card. Then reload Gmail.

Your identity and contacts stay. **Do not select Remove**: that deletes them from Chrome.

## Move from another copy

Chrome gives each copy of an extension its own separate storage. A copy you built from the code, the download on the Releases page and a possible Chrome Web Store version can each count as a different extension. A new copy then starts empty, and your identity and contacts have to be moved with a backup:

1. In the **old** copy, open the key manager, then **Settings**, and use **Download backup**.
2. On `chrome://extensions`, **turn the old copy off** with its switch. Do not remove it yet. Turned off, it keeps its data, and two active copies would both try to change the same Gmail page.

   <img src="images/install/extension-card.png" alt="The Gmail E2EE card on the Extensions page. 1: the switch that turns it off. 2: the reload arrow beside it, for updates." width="400">
3. Install the new copy. In its key manager, select **Restore a backup**, choose the backup file, enter its passphrase and select **Restore backup**. You do not need to create an identity first.

   <img src="images/install/restore-backup.png" alt="The Restore backup setting. 1: the backup file. 2: the passphrase of that backup. 3: the Restore backup button." width="440">
4. Check that your name, your fingerprint and your contacts are there, and that Gmail opens an encrypted message you received earlier. To see the fingerprint, select **Show fingerprint**.

   <img src="images/install/restored.png" alt="The key manager after restoring. 1: your name and address. 2: your fingerprint. 3: your contacts, with who is verified." width="440">
5. Only then remove the old copy.

Your recovery code does not move either. If you use one, create a new code in the new copy.

The last thing that stays behind is the record of which messages you have already read. It matters only for mail signed with a key that has since been replaced or is no longer valid. The new copy refuses such messages, even if the old one still opened them.

## Uninstall

Download a backup first if you may ever want to read your encrypted mail again. Then select **Remove** on the Gmail E2EE card at `chrome://extensions`, and delete the folder. This deletes the identity and contacts stored in Chrome. Without a backup or an exported key, mail encrypted to you can no longer be read.

## Something is wrong

- **No Encrypt button in Gmail:** reload the Gmail tab.
- **The panel is blank or closes:** an AI browser assistant may be controlling the tab. Use Gmail in a tab that no assistant controls.
- **The key manager is empty after an update:** Chrome is probably running a different copy. Look for a second Gmail E2EE card on `chrome://extensions`, and do not remove either until you have found your identity.
- **You forgot your passphrase:** if you set up a recovery code, open the key manager and choose **Forgot your passphrase? Use your recovery code**. Without a code, only the passphrase opens your identity.
- **Anything else:** [open an issue](https://github.com/ph241434/gmail-e2ee/issues). Issues are public, so never include a passphrase, recovery code, private key, backup file or private message.

See also the [privacy policy](PRIVACY.md).
