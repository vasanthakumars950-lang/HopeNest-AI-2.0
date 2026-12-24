'use strict';

const crypto = require('node:crypto');
const { PassThrough } = require('node:stream');
const ExcelJS = require('exceljs');
const { google } = require('googleapis');
const { Pool } = require('pg');

function required(name) {
  const value = process.env[name];
  if (!value) throw new Error('Missing required environment variable: ' + name);
  return value;
}
function encryptionKey() {
  const key = Buffer.from(required('BACKUP_ENCRYPTION_KEY'), 'base64');
  if (key.length !== 32) throw new Error('BACKUP_ENCRYPTION_KEY must be a base64-encoded 32-byte key.');
  return key;
}
function encrypt(buffer, key) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(buffer), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), encrypted]);
}

async function main() {
  const credentials = JSON.parse(required('GOOGLE_SERVICE_ACCOUNT_JSON'));
  const folderId = required('GOOGLE_DRIVE_FOLDER_ID');
  const key = encryptionKey();
  const pool = new Pool({
    connectionString: required('DATABASE_URL'),
    ssl: process.env.DATABASE_SSL === 'false' ? false : { rejectUnauthorized: false },
    max: 2,
    connectionTimeoutMillis: 10000
  });

  try {
    const [usersResult, applicationsResult] = await Promise.all([
      pool.query('SELECT id, name, contact, created_at FROM users ORDER BY created_at ASC'),
      pool.query('SELECT id, user_id, scheme_name, status, created_at, updated_at FROM applications ORDER BY created_at ASC')
    ]);

    const workbook = new ExcelJS.Workbook();
    workbook.creator = 'HopeNest secure backup';
    workbook.created = new Date();

    const users = workbook.addWorksheet('Users');
    users.columns = [
      { header: 'User ID', key: 'id', width: 38 },
      { header: 'Name', key: 'name', width: 28 },
      { header: 'Email or phone', key: 'contact', width: 34 },
      { header: 'Created at (UTC)', key: 'created_at', width: 26 }
    ];
    users.addRows(usersResult.rows.map(row => ({
      ...row,
      created_at: row.created_at ? new Date(row.created_at).toISOString() : ''
    })));
    users.views = [{ state: 'frozen', ySplit: 1 }];
    users.autoFilter = 'A1:D1';

    const applications = workbook.addWorksheet('Applications');
    applications.columns = [
      { header: 'Application ID', key: 'id', width: 38 },
      { header: 'User ID', key: 'user_id', width: 38 },
      { header: 'Scheme name', key: 'scheme_name', width: 34 },
      { header: 'Status', key: 'status', width: 18 },
      { header: 'Created at (UTC)', key: 'created_at', width: 26 },
      { header: 'Updated at (UTC)', key: 'updated_at', width: 26 }
    ];
    applications.addRows(applicationsResult.rows.map(row => ({
      ...row,
      created_at: row.created_at ? new Date(row.created_at).toISOString() : '',
      updated_at: row.updated_at ? new Date(row.updated_at).toISOString() : ''
    })));
    applications.views = [{ state: 'frozen', ySplit: 1 }];
    applications.autoFilter = 'A1:F1';

    const info = workbook.addWorksheet('Backup Info');
    info.addRows([
      ['Backup created (UTC)', new Date().toISOString()],
      ['Users included', usersResult.rowCount],
      ['Applications included', applicationsResult.rowCount],
      ['Format', 'Excel workbook encrypted with AES-256-GCM'],
      ['Excluded', 'PINs, password hashes, session tokens, application notes']
    ]);
    info.getColumn(1).width = 34;
    info.getColumn(2).width = 82;

    const xlsx = Buffer.from(await workbook.xlsx.writeBuffer());
    const encrypted = encrypt(xlsx, key);
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
    const filename = 'hopenest-backup-' + timestamp + '.xlsx.enc';

    const auth = new google.auth.GoogleAuth({
      credentials,
      scopes: ['https://www.googleapis.com/auth/drive.file']
    });
    const drive = google.drive({ version: 'v3', auth });
    const stream = new PassThrough();
    stream.end(encrypted);
    const uploaded = await drive.files.create({
      requestBody: {
        name: filename,
        mimeType: 'application/octet-stream',
        parents: [folderId],
        description: 'Encrypted HopeNest weekly database backup. AES-256-GCM.'
      },
      media: { mimeType: 'application/octet-stream', body: stream },
      fields: 'id,name,createdTime'
    });

    const listing = await drive.files.list({
      q: "'" + folderId.replace(/'/g, "\\'") + "' in parents and trashed = false",
      orderBy: 'createdTime desc',
      pageSize: 100,
      fields: 'files(id,name,createdTime)'
    });
    const oldBackups = (listing.data.files || [])
      .filter(file => file.name && file.name.startsWith('hopenest-backup-'))
      .slice(12);
    for (const file of oldBackups) {
      await drive.files.delete({ fileId: file.id });
    }

    console.log(JSON.stringify({
      ok: true,
      fileName: uploaded.data.name,
      users: usersResult.rowCount,
      applications: applicationsResult.rowCount,
      retainedBackups: Math.min(12, (listing.data.files || []).filter(f => f.name && f.name.startsWith('hopenest-backup-')).length)
    }));
  } finally {
    await pool.end();
  }
}

main().catch(error => {
  console.error('HopeNest Drive backup failed:', error.message);
  process.exitCode = 1;
});
