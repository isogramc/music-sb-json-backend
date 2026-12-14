// One-off: convert every stored password in db.json to a bcrypt hash.
// Usage: node scripts/hash-passwords.js
const fs = require("fs");
const path = require("path");
const bcrypt = require("bcryptjs");

const LEGACY_SALT = "1994ilovechocolate";
const file = path.join(__dirname, "..", "db.json");
const data = JSON.parse(fs.readFileSync(file, "utf8"));

const isBcrypt = (s) => /^\$2[aby]\$\d{2}\$/.test(s);
const saltHex = Buffer.from(LEGACY_SALT, "latin1").toString("hex");

let changed = 0;
for (const user of data.users || []) {
  const stored = user.password;
  if (!stored || isBcrypt(stored)) continue;
  let plain = stored;
  if (/^[0-9a-f]+$/.test(stored) && stored.endsWith(saltHex)) {
    plain = Buffer.from(stored, "hex").toString("latin1").slice(0, -LEGACY_SALT.length);
  }
  user.password = bcrypt.hashSync(plain, 10);
  changed++;
}

fs.writeFileSync(file, JSON.stringify(data, null, 2) + "\n");
console.log(`Hashed ${changed} password(s).`);
