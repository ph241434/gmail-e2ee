// Packages the Chrome extension so that nobody has to build it to use it.
//
//   node scripts/package-extension.mjs  ->
//     dist-package/gmail-e2ee/                 the extension, ready for "Load unpacked"
//     dist-package/gmail-e2ee-<version>.zip    the same folder, to download and unzip
//     dist-package/chrome-web-store-<version>.zip  for the Chrome Web Store, which assigns its own ID
import { execFileSync } from "node:child_process";
import { copyFile, mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { crc32, deflateRawSync } from "node:zlib";

// Chrome derives an extension's ID from this public key. Without it, the ID of an unpacked
// extension depends on where its folder is, and moving the folder would leave the saved
// identity and contacts behind. NEVER change it once a package has been handed out.
// The matching ID is gbjkpmfjikbnegmdakipcgabgijjplia. The project owner keeps the private half,
// which only matters for claiming this ID in the Chrome Web Store (docs/CHROME-WEB-STORE.md).
// This is an identifier, not proof of who made the package.
const PACKAGE_KEY = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA8PGNExAAO+JuUt3CN3aGmLVLtrDH5QiSRpRCxbztpRgkY1afpYPZvjezB2R1KPqN//eseLHIsnuTWR5dn8f+kx/FUB17P5h98hHplasfVJmJnOG13bcgbbwBwzx1XOImAPdTG+bHlSZgHXZ5iqNex08MyiRpi8Oin1T41NQf5oUSy1nmKF0Vt8UmEjDQ+zrhNbUylmrwsJ2B7fRC5Hpo/3EG08Bteb9WKbr5jRh3GQJFqmTvIsi/ACGvYEcTdT2ZPZR4a9W+pHhFqi9ZJav6GpHwEEWHX9GVvMwNHn+AuTc8T42nVMQVe0r4+fmVPVUm5fiarJ1BoKuk07fiN/afEwIDAQAB";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const outDir = resolve(root, "dist-package");
const folder = join(outDir, "gmail-e2ee");

await rm(outDir, { recursive: true, force: true });
execFileSync(process.execPath, [resolve(root, "scripts/build-extension.mjs"), "--out", folder], { stdio: "inherit" });

// OpenPGP.js is under the LGPL, which asks for its license to travel with every copy.
await mkdir(join(folder, "licenses"));
await copyFile(resolve(root, "node_modules/openpgp/LICENSE"), join(folder, "licenses", "LGPL-3.0.txt"));
await copyFile(resolve(root, "extension/licenses/GPL-3.0.txt"), join(folder, "licenses", "GPL-3.0.txt"));
const { version: openpgpVersion } = JSON.parse(await readFile(resolve(root, "node_modules/openpgp/package.json"), "utf8"));
await writeFile(join(folder, "licenses", "NOTICE.txt"),
  `This extension includes OpenPGP.js ${openpgpVersion}, unmodified, under the GNU Lesser General Public License,\n` +
  "version 3 or later (LGPL-3.0.txt, which builds on GPL-3.0.txt).\n" +
  "OpenPGP.js source: https://github.com/openpgpjs/openpgpjs\n" +
  "This extension's source and build steps: https://github.com/ph241434/gmail-e2ee\n");

const manifestPath = join(folder, "manifest.json");
const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
const files = await readFiles(folder);

const storeZip = join(outDir, `chrome-web-store-${manifest.version}.zip`);
await writeFile(storeZip, zip(files));

const keyed = Buffer.from(`${JSON.stringify({ ...manifest, key: PACKAGE_KEY }, null, 2)}\n`);
await writeFile(manifestPath, keyed);
const downloadZip = join(outDir, `gmail-e2ee-${manifest.version}.zip`);
await writeFile(downloadZip, zip(files.map(({ name, data }) =>
  ({ name: `gmail-e2ee/${name}`, data: name === "manifest.json" ? keyed : data }))));
console.log(`Packages written:\n  ${downloadZip}\n  ${storeZip}`);

/** Every file under `directory`, with forward slashes in the names, in a fixed order. */
async function readFiles(directory, prefix = "") {
  const found = [];
  const entries = await readdir(directory, { withFileTypes: true });
  for (const entry of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) found.push(...await readFiles(path, `${prefix}${entry.name}/`));
    else found.push({ name: `${prefix}${entry.name}`, data: await readFile(path) });
  }
  return found;
}

/** A plain ZIP archive. Dates are fixed, so the same files always give the same archive. */
function zip(entries) {
  const DATE = 0x21; // 1 January 1980, the earliest a ZIP can hold
  const bodies = [];
  const directory = [];
  let offset = 0;
  for (const { name, data } of entries) {
    const path = Buffer.from(name);
    const packed = deflateRawSync(data, { level: 9 });
    // Shared by both headers: version, flags (UTF-8 names), deflate, time, date, checksum, sizes, name length, no extra field.
    const common = Buffer.alloc(26);
    common.writeUInt16LE(20, 0);
    common.writeUInt16LE(0x800, 2);
    common.writeUInt16LE(8, 4);
    common.writeUInt16LE(DATE, 8);
    common.writeUInt32LE(crc32(data), 10);
    common.writeUInt32LE(packed.length, 14);
    common.writeUInt32LE(data.length, 18);
    common.writeUInt16LE(path.length, 22);
    const local = Buffer.concat([Buffer.from("PK\x03\x04", "latin1"), common, path, packed]);
    const tail = Buffer.alloc(14);
    tail.writeUInt32LE(offset, 10);
    directory.push(Buffer.concat([Buffer.from("PK\x01\x02\x14\x00", "latin1"), common, tail, path]));
    bodies.push(local);
    offset += local.length;
  }
  const central = Buffer.concat(directory);
  const end = Buffer.alloc(22);
  end.write("PK\x05\x06", 0, "latin1");
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(central.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...bodies, central, end]);
}
