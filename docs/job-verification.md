# HopeNest job-source verification

## Publishing rule

The public `GET /api/jobs` feed returns only records whose `verification_status` is `verified` and whose closing date has not passed. New or edited jobs are pending by default. A human reviewer must inspect the official recruitment notice and record concise evidence before marking a listing verified.

A successful HTTP request, search-engine result, or working application URL is not proof that vacancy details are accurate.

## Official source directory

Use the recruiting body's own notice as the primary source:

- National Career Service: https://www.ncs.gov.in/
- Tamil Nadu Public Service Commission: https://tnpscexams.in/
- Tamil Nadu Employment and Training: https://employmentexchange.tn.gov.in/
- NLC India: https://www.nlcindia.in/
- Apprenticeship India: https://www.apprenticeshipindia.gov.in/
- UPSC: https://upsc.gov.in/
- Staff Selection Commission: https://ssc.gov.in/

The API validates HTTPS links against an allowlist of government and named recruiting domains. If an official organisation uses a new domain, review it and update `OFFICIAL_JOB_HOSTS` in `server.js` before publishing.

## Configure the admin token

In Render Dashboard, open the `hopenest-ai-api` web service → Environment and add:

- Key: `ADMIN_REVIEW_TOKEN`
- Value: a long random secret generated locally (for example, with `openssl rand -hex 32`)

Do not put this token in source control, a browser page, or a public message. The API accepts it only in the `X-HopeNest-Admin-Token` request header. Also add the same value as a GitHub Actions repository secret named `HOPENEST_ADMIN_REVIEW_TOKEN` to enable the weekly review-queue report.

## Review workflow

1. Open `GET /api/admin/jobs/review-due` with the admin header. It lists pending jobs and verified jobs whose last check is older than seven days.
2. Open the official notice and confirm the vacancy title, recruiting body, qualification, age limits, pay, opening/closing dates, documents and application URL.
3. Create or update a record with `POST /api/admin/jobs`. Use `verifyNow: false` to save it as pending, or `verifyNow: true` with a concise `sourceEvidence` note only after completing the check.
4. For an existing record, `POST /api/admin/jobs/:id/verify` with a fresh `sourceEvidence` note to update its review timestamp.
5. Use `POST /api/admin/jobs/:id/expire` when a notice closes, is withdrawn or is no longer valid.

Example request body for `POST /api/admin/jobs`:

```json
{
  "slug": "sample-tn-recruitment-2027",
  "title": "Recruitment title exactly as notified",
  "provider": "Recruiting organisation",
  "region": "tn",
  "category": "government",
  "vacancies": "As stated in the notification",
  "whoCanApply": "Post-wise applicant group",
  "eligibility": "Exact qualifications from the official notice",
  "ageRequirements": "Exact minimum/maximum age and relaxations",
  "salaryBenefits": "Pay scale as stated in the notice",
  "openingDate": "2027-01-01",
  "closingDate": "2027-01-31",
  "documents": "Documents stated by the recruiting body",
  "officialSourceUrl": "https://tnpscexams.in/",
  "applicationUrl": "https://tnpscexams.in/",
  "sourceEvidence": "Notification number and date; eligibility and deadline checked.",
  "verifyNow": false
}
```

Use the actual notification-specific URLs rather than the homepage wherever possible. Dates use `YYYY-MM-DD`. The source and application URLs must both be HTTPS and on the allowlist.

## Weekly review report

The workflow `.github/workflows/weekly-job-review.yml` runs each Monday at 02:00 UTC (07:30 India time). It calls the review-due endpoint and writes the due count and job IDs to the GitHub Actions run summary. It does not scrape sites or automatically mark jobs verified. A person must inspect the source and update the record.

## API endpoints

- Public: `GET /api/jobs`
- Source directory: `GET /api/job-sources`
- Admin: `GET /api/admin/jobs`
- Admin: `GET /api/admin/jobs/review-due`
- Admin: `POST /api/admin/jobs`
- Admin: `POST /api/admin/jobs/:id/verify`
- Admin: `POST /api/admin/jobs/:id/expire`

All admin endpoints require `X-HopeNest-Admin-Token`. The API returns no public records until verified job data is entered. This is intentional: an empty verified feed is safer than publishing stale or unconfirmed vacancies.
