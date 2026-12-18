#!/usr/bin/env node
// Re-encrypts the marks in index.html under a new password.
// Both passwords are typed here, hidden, and are never written to disk.
import fs from 'node:fs';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const FILE = path.join(path.dirname(fileURLToPath(import.meta.url)), 'index.html');
const ITER = 600000, LINE = /^const ENCRYPTED_DATA = (\{.*\});$/m;
const b = s => Buffer.from(s, 'base64'), s64 = x => x.toString('base64');
const kdf = (user, pw, salt, iter) => crypto.pbkdf2Sync(`${user}:${pw}`, salt, iter, 32, 'sha256');
function seal(key, iv, data) { const c = crypto.createCipheriv('aes-256-gcm', key, iv); return Buffer.concat([c.update(data), c.final(), c.getAuthTag()]); }
function open(key, iv, box) { const d = crypto.createDecipheriv('aes-256-gcm', key, iv); d.setAuthTag(box.subarray(-16)); return Buffer.concat([d.update(box.subarray(0, -16)), d.final()]); }
function decrypt(E, user, pw) {
  if (E.v < 5) return open(kdf(user, pw, b(E.salt), E.iter), b(E.iv), b(E.ct));
  const k = Object.hasOwn(E.keys, user) ? E.keys[user] : null; if (!k) throw new Error('user');
  return open(open(kdf(user, pw, b(k.salt), k.iter), b(k.iv), b(k.wk)), b(E.iv), b(E.ct));
}
function ask(label, hidden) {
  return new Promise(done => {
    const i = process.stdin; let v = ''; process.stdout.write(label);
    i.setRawMode(true); i.resume(); i.setEncoding('utf8');
    const on = chunk => {
      for (const c of chunk) {
        if (c === '\u0003') { process.stdout.write('\nCancelled. Nothing was changed.\n'); process.exit(1); }
        if (c === '\r' || c === '\n') { i.off('data', on); i.setRawMode(false); i.pause(); process.stdout.write('\n'); return done(v.trim()); }
        if (c === '\u007f' || c === '\b') { if (v) { v = v.slice(0, -1); if (!hidden) process.stdout.write('\b \b'); } }
        else if (c >= ' ') { v += c; if (!hidden) process.stdout.write(c); }
      }
    };
    i.on('data', on);
  });
}
function generate() {
  const A = 'abcdefghjkmnpqrstuvwxyz23456789'; let o = '';
  for (let i = 0; i < 20; i++) o += (i && i % 5 === 0 ? '-' : '') + A[crypto.randomInt(A.length)];
  return o;
}

if (!process.stdin.isTTY) { console.error('Run this in a Terminal window.'); process.exit(1); }
const html = fs.readFileSync(FILE, 'utf8'), m = html.match(LINE);
if (!m) { console.error('No encrypted data found in index.html.'); process.exit(1); }
const E = JSON.parse(m[1]);
const user = (await ask('Username [A4Ashish]: ')) || 'A4Ashish';
let gz, old;
for (let n = 0; !gz; n++) {
  if (n === 3) { console.error('Three wrong tries. Nothing was changed.'); process.exit(1); }
  old = await ask('Current password (hidden): ', true);
  try { gz = decrypt(E, user, old); } catch { console.log('That username and password don\u2019t open the data.'); }
}
const count = z => Object.values(JSON.parse(zlib.gunzipSync(z))).reduce((a, s) => a + (s.students?.length || 0), 0);
const students = count(gz);
console.log(`Opened: ${students} students.\n\nAnyone can download the encrypted file and guess passwords offline,\nso a long password is what keeps it safe.\n`);
let pw;
while (!pw) {
  const a = await ask('New password, 14+ characters (or press Enter to generate one): ', true);
  if (!a) {
    const g = generate(); console.log(`\n  ${g}\n\nSave it in your password manager now. It can\u2019t be recovered.`);
    if ((await ask('Type it once to confirm: ', true)) === g) pw = g; else console.log('That didn\u2019t match. Starting again.');
  } else if (a.length < 14) console.log('Too short. Use at least 14 characters.');
  else if (a.toLowerCase().includes(old.toLowerCase()) || a.toLowerCase().includes(user.toLowerCase())) console.log('Don\u2019t reuse the old password or your username.');
  else if (a !== await ask('Type it again: ', true)) console.log('Those didn\u2019t match.');
  else pw = a;
}
// One random data key encrypts the data; the password only wraps that key.
const dek = crypto.randomBytes(32), iv = crypto.randomBytes(12), salt = crypto.randomBytes(16), kiv = crypto.randomBytes(12);
const next = { v: 5, gz: true, iv: s64(iv), keys: { [user]: { iter: ITER, salt: s64(salt), iv: s64(kiv), wk: s64(seal(kdf(user, pw, salt, ITER), kiv, dek)) } }, ct: s64(seal(dek, iv, gz)) };
if (!decrypt(next, user, pw).equals(gz)) { console.error('Self-check failed. Nothing was changed.'); process.exit(1); }
const tmp = FILE + '.tmp';
fs.writeFileSync(tmp, html.replace(LINE, () => `const ENCRYPTED_DATA = ${JSON.stringify(next)};`));
fs.renameSync(tmp, FILE);
if (E.keys && Object.keys(E.keys).length > 1) console.log('Other teachers\u2019 access was removed because the data key changed.');
console.log(`\nDone. ${students} students re-encrypted and checked. The old password no longer opens index.html.`);
