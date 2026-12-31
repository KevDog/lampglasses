// Turns a Studio password into the value for the STUDIO_PASSWORD_HASH secret.
//   node scripts/hash-password.mjs            -> invents a strong password and prints it once
//   node scripts/hash-password.mjs "my pass"  -> hashes the password you give (12+ characters)
import { pbkdf2Sync, randomBytes, randomInt } from "node:crypto";

const ITERATIONS = 100000; // the most Cloudflare Workers will run
let password = process.argv[2];
if (password === undefined) {
  const abc = "abcdefghjkmnpqrstuvwxyz23456789"; // no look-alike characters
  const group = () => Array.from({ length: 5 }, () => abc[randomInt(abc.length)]).join("");
  password = [group(), group(), group(), group()].join("-");
  console.log("Password (shown once, give it to Clara):\n  " + password + "\n");
} else if (password.length < 12) {
  console.error("Use at least 12 characters.");
  process.exit(1);
}
const salt = randomBytes(16);
const hash = pbkdf2Sync(password, salt, ITERATIONS, 32, "sha256");
console.log("STUDIO_PASSWORD_HASH (store as a secret):\n  " +
  ["pbkdf2-sha256", ITERATIONS, salt.toString("base64"), hash.toString("base64")].join("$"));
