# HopeNest encrypted Google Drive backups

The application database remains the live source of truth. This workflow creates a weekly encrypted Excel backup in a private Google Drive folder. It does not write user data to GitHub.

## Data included

- Users: UUID, display name, email/phone contact, account creation date.
- Applications: application ID, owning user ID, scheme name, status, creation/update dates.
- Backup metadata and row counts.

PINs, password hashes, session tokens, and application notes are deliberately excluded.

## One-time Google Cloud and Drive setup

1. Create a Google Cloud project and enable the Google Drive API.
2. Create a service account and generate a JSON key. Keep the key private.
3. Create a dedicated folder in your Google Drive and share that folder with the service-account email as **Editor**. Do not share the folder publicly.
4. Copy the folder ID from the folder URL.
5. In GitHub, open **Settings → Secrets and variables → Actions → New repository secret** and add:
   - `BACKUP_DATABASE_URL`: the production PostgreSQL connection string.
   - `GOOGLE_SERVICE_ACCOUNT_JSON`: the complete service-account JSON key.
   - `GOOGLE_DRIVE_FOLDER_ID`: the private Drive folder ID.
   - `BACKUP_ENCRYPTION_KEY`: a base64-encoded 32-byte random key. Generate one with `openssl rand -base64 32` on a trusted computer. Store a separate secure copy; losing it makes backups unrecoverable.
6. Keep these secrets out of source code, issues, logs, and chat messages.

## Schedule and retention

GitHub Actions runs every Monday at 02:00 UTC (07:30 India time). A manual run is also available from **Actions → HopeNest weekly encrypted Drive backup → Run workflow**. The workflow retains the newest 12 HopeNest backup files in the folder.

GitHub scheduled workflows can be delayed during high load. Check the Actions run history; the schedule is weekly, not a guaranteed exact-time service.

## Encryption and restore

Each workbook is encrypted with AES-256-GCM before upload. The Drive file therefore has the `.xlsx.enc` extension and must be decrypted before opening in Excel. Download the encrypted file and, on a trusted computer with Node.js, run:

```bash
BACKUP_ENCRYPTION_KEY='<your-base64-key>' node scripts/decrypt-backup.js hopenest-backup-YYYY-MM-DD.xlsx.enc
```

The resulting `.xlsx` file contains personal contact information. Keep it private, do not email or publicly share it, and delete temporary plaintext copies after use.

## Validation

After adding all four GitHub Actions secrets, run the workflow manually once. Confirm that it succeeds and that a new encrypted file appears in the private Drive folder. Until this succeeds, backups are not active.
