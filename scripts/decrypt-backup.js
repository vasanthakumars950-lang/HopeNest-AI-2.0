'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const input = process.argv[2];
if (!input) {
  console.error('Usage: BACKUP_ENCRYPTION_KEY=<base64-key> node scripts/decrypt-backup.js <backup.xlsx.enc>');
  process.exit(2);
}
const key = Buffer.from(process.env.BACKUP_ENCRYPTION_KEY || '', 'base64');
if (key.length !== 32) throw new Error('BACKUP_ENCRYPTION_KEY must be a base64-encoded 32-byte key.');
const encrypted = fs.readFileSync(input);
if (encrypted.length < 29) throw new Error('Backup file is invalid or incomplete.');

const iv = encrypted.subarray(0, 12);
const tag = encrypted.subarray(12, 28);
const payload = encrypted.subarray(28);
const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
decipher.setAuthTag(tag);
const output = Buffer.concat([decipher.update(payload), decipher.final()]);
const destination = input.endsWith('.enc') ? input.slice(0, -4) : input + '.xlsx';
fs.writeFileSync(destination, output, { flag: 'wx', mode: 0o600 });
console.log('Decrypted workbook written to ' + path.resolve(destination));
