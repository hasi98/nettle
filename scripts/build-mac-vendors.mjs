// SPDX-License-Identifier: GPL-3.0-or-later
// Build the offline vendor index from IEEE's public CSV registries.
import fs from "node:fs";
import path from "node:path";

const urls = {
  "oui.csv": "https://standards-oui.ieee.org/oui/oui.csv",
  "mam.csv": "https://standards-oui.ieee.org/oui28/mam.csv",
  "oui36.csv": "https://standards-oui.ieee.org/oui36/oui36.csv",
};
const bits = { "MA-L": 24, "MA-M": 28, "MA-S": 36 };
const args = process.argv.slice(2);
const source = args[0], output = args[1];
if (!source || !output) throw Error("Usage: node build-mac-vendors.mjs SOURCE_DIR OUTPUT [--download]");
fs.mkdirSync(source, { recursive: true });

function csv(text) {
  const rows = [];
  let row = [], field = "", quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') { field += '"'; i++; }
      else if (c === '"') quoted = false;
      else field += c;
    } else if (c === '"' && !field) quoted = true;
    else if (c === ",") { row.push(field); field = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      row.push(field); field = "";
      if (row.some(Boolean)) rows.push(row);
      row = [];
    } else field += c;
  }
  if (quoted) throw Error("Unclosed CSV field");
  if (field || row.length) rows.push([...row, field]);
  return rows;
}
const entries = new Map();
for (const [file, url] of Object.entries(urls)) {
  const p = path.join(source, file);
  if (args.includes("--download")) {
    const response = await fetch(url);
    if (!response.ok) throw Error("IEEE download failed: " + response.status);
    fs.writeFileSync(p, Buffer.from(await response.arrayBuffer()));
  }
  const rows = csv(fs.readFileSync(p, "utf8").replace(/^\uFEFF/, ""));
  const header = rows.shift();
  const columns = ["Registry", "Assignment", "Organization Name"].map(x => header.indexOf(x));
  if (columns.some(x => x < 0)) throw Error("Unexpected IEEE CSV header");
  for (const row of rows) {
    const [registry, assignment, organization] = columns.map(i => row[i] || "");
    const size = bits[registry], prefix = assignment.trim().toUpperCase();
    const name = organization.trim().replace(/\s+/g, " ");
    if (!size || prefix.length !== size / 4 || !/^[0-9A-F]+$/.test(prefix) ||
        !name || /^(private|ieee registration authority)$/i.test(name)) continue;
    const key = (BigInt(size) << 48n) | (BigInt("0x" + prefix) << BigInt(48 - size));
    entries.set(key, name);
  }
}
if (entries.size < 10000) throw Error("Unexpectedly small IEEE registry");
const sorted = [...entries].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0);
const index = Buffer.alloc(4 + 14 * sorted.length);
index.writeUInt32LE(sorted.length);
const offsets = new Map(), strings = [];
let offset = 0;
sorted.forEach(([key, name], i) => {
  const bytes = Buffer.from(name);
  if (bytes.length > 65535) throw Error("Organization name too long");
  if (!offsets.has(name)) { offsets.set(name, offset); strings.push(bytes); offset += bytes.length; }
  const pos = 4 + i * 14;
  index.writeBigUInt64LE(key, pos);
  index.writeUInt32LE(offsets.get(name), pos + 8);
  index.writeUInt16LE(bytes.length, pos + 12);
});
fs.mkdirSync(path.dirname(output), { recursive: true });
fs.writeFileSync(output, Buffer.concat([index, ...strings]));
console.log("Wrote " + sorted.length + " IEEE assignments to " + output);
