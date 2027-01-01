# Chrome Web Store: what a listing needs

A preparation sheet. Nothing has been submitted, and publishing is the project owner's decision. Requirements were checked on December 31, 2026.

## Still missing

| Needed | State |
| --- | --- |
| Developer account | Owner only. A one-time fee (reported as US$5), [a contact email that cannot be changed later](https://developer.chrome.com/docs/webstore/register), and [2-Step Verification](https://developer.chrome.com/docs/webstore/program-policies/policies) |
| Trader or non-trader declaration | Owner only. [EU consumer rules](https://developer.chrome.com/docs/webstore/program-policies/trader-disclosure). A trader's verified details are shown publicly |
| Final name | "Gmail E2EE" starts with a Google trademark. Google's [branding rules](https://developers.google.com/workspace/marketplace/terms/branding), written for its Workspace Marketplace, allow "for Gmail™" after a name of one's own. Suggested: **E2EE for Gmail™** |
| Data notice inside the extension | [Required even for data that stays on the device](https://developer.chrome.com/docs/webstore/program-policies/user-data-faq). It must be seen and actively agreed to in the extension itself. The privacy policy and the listing do not count |
| Screenshots | [At least one](https://developer.chrome.com/docs/webstore/images), 1280x800, up to five. To be taken once the new key manager interface is in place, with made-up names |
| Package | Ready: `npm run package:extension` writes `dist-package/chrome-web-store-<version>.zip` |
| Icon | Ready: 128x128 with the 16-pixel margin the store asks for, in the package |
| Privacy policy | Ready: [PRIVACY.md](PRIVACY.md) |
| Small promo tile, 440x280 | Optional. Extensions without one are listed after those with one |

**One review risk.** Google's user-data FAQ says user data at rest should be stored "using a strong encryption method". Private keys are, but contacts are stored unencrypted. The FAQ does not say whether that covers a local contact list, so a reviewer might ask.

## Extension ID

The ID decides which saved identity and contacts Chrome shows.

| Copy | ID |
| --- | --- |
| Built from the code (`dist-extension`) | Depends on the folder's location. Moving the folder changes it |
| Download from Releases | Always `gbjkpmfjikbnegmdakipcgabgijjplia`, from the key in `scripts/package-extension.mjs` |
| Chrome Web Store | Assigned at the first upload |

Google's [documented way](https://developer.chrome.com/docs/extensions/reference/manifest/key) to have one ID everywhere is to upload to the store first, without publishing, and copy the store's public key into other builds. If a store listing is planned **before** the first download is handed out, do that and replace `PACKAGE_KEY`.

After a download has been handed out, `PACKAGE_KEY` must not change. Developers report that adding the matching private key to the first store upload, as `key.pem` in the top folder of the ZIP, makes the store use the same ID. Google does not document this today, so check the ID in the dashboard before publishing. The project owner holds that key; it does not belong in this repository.

If the IDs differ, people move with a backup, as described under [Move from another copy](INSTALL.md#move-from-another-copy).

## Visibility

Public, [unlisted or private](https://developer.chrome.com/docs/webstore/cws-dashboard-distribution). All three go through the same review. Unlisted suits a first round: anyone with the link can install it and gets automatic updates, but it does not appear in the store.

## Text for the listing

**Summary** (the manifest's `description`, at most 132 characters)

> Encrypts the text of your Gmail messages with OpenPGP, using keys that only you hold. Educational prototype, not audited.

**Description**

> Encrypt the text of an email before Gmail sees it. Only the people you write to can read it.
>
> • Write in a separate panel that Gmail cannot read, then send with Gmail as usual.
> • Encrypted messages you receive are decrypted in place, with the name of who signed them.
> • Compare fingerprints once to be sure a key belongs to the right person. You are warned if it changes.
> • Works with other OpenPGP apps, such as Thunderbird, Proton Mail and GnuPG.
> • Your keys stay in your browser, protected by your passphrase. There is no account and no server, and nothing is sent to the developer.
>
> PLEASE READ BEFORE USE
> • This is an educational project and has not been independently audited. Do not rely on it where a failure could put someone at risk.
> • Attachments and subject lines are NOT encrypted. Google can also see who writes to whom, and when.
> • The people you write to need an OpenPGP key too.
> • Keep your passphrase and a backup. The developer cannot recover them. An optional recovery code on paper lets you set a new passphrase yourself.
>
> The source code is public: https://github.com/ph241434/gmail-e2ee
>
> Gmail is a trademark of Google LLC. This extension is not made or endorsed by Google.

**Category:** a productivity or privacy category. **Language:** English. **Homepage:** the repository. **Support:** its issues page.

## Answers for the Privacy tab

- **Single purpose:** Encrypt and decrypt the text of email messages on the Gmail website with OpenPGP.
- **`storage`:** Shares the locked or unlocked state between the extension's own pages, in session storage that Chrome keeps in memory only.
- **`alarms`:** Locks the user's key 60 minutes after it was unlocked.
- **Access to `https://mail.google.com`:** Adds the Encrypt button to compose windows, reads the To and CC addresses to choose keys, and replaces encrypted messages with a panel that shows the decrypted text.
- **Remote code:** No. All code is in the package.
- **Data types:** The dashboard's list decides the exact wording. What applies is personally identifiable information (names and email addresses), personal communications (message text) and authentication information (the passphrase and the optional recovery code, in memory only). All of it stays on the device.
- **Certifications:** Data is not sold, not used for anything unrelated to the single purpose, and not used for credit decisions. All three are true.
- **Privacy policy:** https://github.com/ph241434/gmail-e2ee/blob/main/docs/PRIVACY.md

## Releasing the download

1. Raise `version` in `extension/manifest.json`.
2. On GitHub, open **Actions**, **Prepare release**, **Run workflow**. It tests, packages and creates a draft release that only the owner can see.
3. Try the draft's ZIP in Chrome, then select **Publish release**.
