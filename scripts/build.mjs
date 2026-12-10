import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function readPasscode() {
  if (process.env.STUDIO_PASSCODE && process.env.STUDIO_PASSCODE.trim()) {
    return process.env.STUDIO_PASSCODE.trim();
  }
  const envPath = path.join(ROOT, '.env.local');
  if (fs.existsSync(envPath)) {
    const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
    for (const line of lines) {
      const m = line.match(/^\s*STUDIO_PASSCODE\s*=\s*(.+?)\s*$/);
      if (m) {
        return m[1].replace(/^['"]|['"]$/g, '').trim();
      }
    }
  }
  return '';
}

const passcode = readPasscode();
if (!passcode) {
  console.error('Error: STUDIO_PASSCODE is missing in environment or .env.local');
  process.exit(1);
}

const readSrc = (rel) => fs.readFileSync(path.join(ROOT, 'src', rel), 'utf8');
const metaPath = path.join(ROOT, 'src', 'meta.json');
const meta = fs.existsSync(metaPath) ? JSON.parse(fs.readFileSync(metaPath, 'utf8')) : {};

const bundle = {
  title: meta.title || 'Studio Workspace',
  html: readSrc('shell.html'),
  css: readSrc('styles.css'),
  js: [
    readSrc('icons.js'),
    readSrc('storage.js'),
    readSrc('app.js'),
  ],
};

const plainBuf = Buffer.from(JSON.stringify(bundle), 'utf8');
const salt = crypto.randomBytes(16);
const iv = crypto.randomBytes(12);
const iter = 310000;
const key = crypto.pbkdf2Sync(passcode, salt, iter, 32, 'sha256');

const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
const encrypted = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
const tag = cipher.getAuthTag();
const ct = Buffer.concat([encrypted, tag]);

const payload = {
  v: 1,
  kdf: 'PBKDF2-SHA256',
  iter,
  salt: salt.toString('base64'),
  iv: iv.toString('base64'),
  ct: ct.toString('base64'),
};

fs.writeFileSync(path.join(ROOT, 'payload.enc.json'), `${JSON.stringify(payload)}\n`, 'utf8');
console.log(`Built payload.enc.json (${Buffer.byteLength(JSON.stringify(payload))} bytes)`);
