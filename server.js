'use strict';
const express = require('express');
const helmet = require('helmet');
const session = require('express-session');
const PgSession = require('connect-pg-simple')(session);
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const { rateLimit } = require('express-rate-limit');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const pool = process.env.DATABASE_URL ? new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === 'false' ? false : { rejectUnauthorized: false },
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 5000
}) : null;

app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '32kb' }));
app.use(express.urlencoded({ extended: false, limit: '16kb' }));

// The dashboard is hosted as a separate Render static site. Allow only that
// known origin and credentialed requests; do not use a wildcard with cookies.
const DASHBOARD_ORIGIN = process.env.DASHBOARD_ORIGIN || 'https://hopenest-ai-2-preview.onrender.com';
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin === DASHBOARD_ORIGIN) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-HopeNest-Admin-Token');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, OPTIONS');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(origin === DASHBOARD_ORIGIN ? 204 : 403);
  next();
});

if (pool) {
  app.use(session({
    store: new PgSession({ pool, tableName: 'user_sessions', createTableIfMissing: true }),
    name: 'hopenest.sid',
    secret: process.env.SESSION_SECRET || 'development-only-change-this-secret',
    resave: false,
    saveUninitialized: false,
    rolling: true,
    cookie: { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax', maxAge: 7 * 24 * 60 * 60 * 1000 }
  }));
} else {
  app.use(session({ secret: 'local-only-no-database', resave: false, saveUninitialized: false, cookie: { httpOnly: true, sameSite: 'lax' } }));
}

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many attempts. Please wait and try again.' } });
const apiLimiter = rateLimit({ windowMs: 60 * 1000, limit: 100, standardHeaders: 'draft-7', legacyHeaders: false });
app.use('/api', apiLimiter);

function requireDb(req, res, next) {
  if (!pool) return res.status(503).json({ error: 'Database is not configured yet.' });
  next();
}
function requireAuth(req, res, next) {
  if (!req.session || !req.session.userId) return res.status(401).json({ error: 'Please sign in.' });
  next();
}
function cleanContact(value) { return String(value || '').trim().toLowerCase(); }
const crypto = require('crypto');
const OFFICIAL_JOB_HOSTS = [
  'ncs.gov.in','tnpscexams.in','nlcindia.in','employmentexchange.tn.gov.in',
  'apprenticeshipindia.gov.in','upsc.gov.in','ssc.gov.in','ibps.in',
  'indianrailways.gov.in','rrbcdg.gov.in','indianpost.gov.in','joinindianarmy.nic.in',
  'joinindiannavy.gov.in','afcat.cdac.in','tn.gov.in','gov.in','nic.in'
];
function isOfficialUrl(value) {
  try {
    const u = new URL(String(value || ''));
    if (u.protocol !== 'https:' || u.username || u.password) return false;
    const host = u.hostname.toLowerCase();
    return OFFICIAL_JOB_HOSTS.some(domain => host === domain || host.endsWith('.' + domain));
  } catch (_) { return false; }
}
function requireAdminReview(req, res, next) {
  const expected = process.env.ADMIN_REVIEW_TOKEN || '';
  const supplied = String(req.get('X-HopeNest-Admin-Token') || '');
  if (!expected) return res.status(503).json({ error: 'Job review administration is not configured. Set ADMIN_REVIEW_TOKEN on the API service.' });
  const a = Buffer.from(expected), b = Buffer.from(supplied);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.status(403).json({ error: 'Admin review access denied.' });
  next();
}
function jobPayload(body) {
  const text = key => String(body[key] || '').trim();
  const job = {
    slug: text('slug').toLowerCase(), title: text('title'), provider: text('provider'),
    region: text('region'), category: text('category'), vacancies: text('vacancies'),
    who_can_apply: text('whoCanApply'), eligibility: text('eligibility'), age_requirements: text('ageRequirements'),
    salary_benefits: text('salaryBenefits'), opening_date: text('openingDate') || null,
    closing_date: text('closingDate') || null, documents: text('documents'),
    official_source_url: text('officialSourceUrl'), application_url: text('applicationUrl'),
    source_evidence: text('sourceEvidence')
  };
  if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(job.slug) || job.slug.length > 100) throw new Error('Use a lowercase job ID with letters, numbers and hyphens.');
  if (!job.title || job.title.length > 180 || !job.provider || job.provider.length > 180) throw new Error('Job title and provider are required.');
  if (!['tn','india'].includes(job.region) || !['government','public','private','internship'].includes(job.category)) throw new Error('Choose a valid region and category.');
  if (!isOfficialUrl(job.official_source_url) || !isOfficialUrl(job.application_url)) throw new Error('Both source and application links must use an allowlisted official HTTPS domain.');
  for (const key of ['opening_date','closing_date']) if (job[key] && !/^\\d{4}-\\d{2}-\\d{2}$/.test(job[key])) throw new Error('Dates must use YYYY-MM-DD.');
  if (job.opening_date && job.closing_date && job.closing_date < job.opening_date) throw new Error('Closing date cannot be before opening date.');
  if (job.source_evidence.length > 2000) throw new Error('Source evidence is too long.');
  return job;
}
function validContact(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value) || /^\+?[0-9]{8,15}$/.test(value);
}
function publicUser(row) { return { id: row.id, name: row.name, contact: row.contact, createdAt: row.created_at }; }

app.get('/healthz', async (_req, res) => {
  let database = 'not_configured';
  if (pool) {
    try { await pool.query('SELECT 1'); database = 'connected'; }
    catch (_e) { database = 'unavailable'; }
  }
  res.status(200).json({ ok: true, service: 'hopenest-api', database });
});
app.get('/api/status', (_req, res) => res.json({ api: 'ready', databaseConfigured: Boolean(pool), aiConfigured: Boolean(process.env.OPENAI_API_KEY) }));

app.post('/api/auth/signup', requireDb, authLimiter, async (req, res, next) => {
  try {
    const name = String(req.body.name || '').trim();
    const contact = cleanContact(req.body.contact);
    const pin = String(req.body.pin || '');
    if (name.length < 2 || name.length > 80) return res.status(400).json({ error: 'Enter a name between 2 and 80 characters.' });
    if (!validContact(contact)) return res.status(400).json({ error: 'Enter a valid email address or phone number.' });
    if (!/^\d{6}$/.test(pin)) return res.status(400).json({ error: 'Passcode must contain exactly six digits.' });
    const hash = await bcrypt.hash(pin, 12);
    const result = await pool.query(
      'INSERT INTO users (name, contact, pin_hash) VALUES ($1,$2,$3) RETURNING id,name,contact,created_at',
      [name, contact, hash]
    );
    req.session.userId = result.rows[0].id;
    req.session.regenerate(err => {
      if (err) return next(err);
      req.session.userId = result.rows[0].id;
      req.session.save(saveErr => saveErr ? next(saveErr) : res.status(201).json({ user: publicUser(result.rows[0]) }));
    });
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'An account with that email or phone already exists.' });
    next(err);
  }
});

app.post('/api/auth/login', requireDb, authLimiter, async (req, res, next) => {
  try {
    const contact = cleanContact(req.body.contact);
    const pin = String(req.body.pin || '');
    if (!validContact(contact) || !/^\d{6}$/.test(pin)) return res.status(400).json({ error: 'Enter your registered contact and six-digit passcode.' });
    const result = await pool.query('SELECT id,name,contact,pin_hash,created_at FROM users WHERE contact=$1', [contact]);
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(pin, user.pin_hash))) return res.status(401).json({ error: 'Incorrect contact or passcode.' });
    req.session.regenerate(err => {
      if (err) return next(err);
      req.session.userId = user.id;
      req.session.save(saveErr => saveErr ? next(saveErr) : res.json({ user: publicUser(user) }));
    });
  } catch (err) { next(err); }
});
app.post('/api/auth/logout', (req, res, next) => {
  if (!req.session) return res.json({ ok: true });
  req.session.destroy(err => err ? next(err) : res.clearCookie('hopenest.sid', { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production' }).json({ ok: true }));
});
app.get('/api/auth/me', requireDb, requireAuth, async (req, res, next) => {
  try {
    const result = await pool.query('SELECT id,name,contact,created_at FROM users WHERE id=$1', [req.session.userId]);
    if (!result.rowCount) return res.status(401).json({ error: 'Account not found.' });
    res.json({ user: publicUser(result.rows[0]) });
  } catch (err) { next(err); }
});

app.get('/api/planner', requireDb, requireAuth, async (req, res, next) => {
  try {
    const r = await pool.query('SELECT id,title,completed,due_date,created_at FROM planner_items WHERE user_id=$1 ORDER BY created_at DESC', [req.session.userId]);
    res.json({ items: r.rows });
  } catch (err) { next(err); }
});
app.post('/api/planner', requireDb, requireAuth, async (req, res, next) => {
  try {
    const title = String(req.body.title || '').trim();
    if (!title || title.length > 180) return res.status(400).json({ error: 'Task must be between 1 and 180 characters.' });
    const r = await pool.query('INSERT INTO planner_items(user_id,title,due_date) VALUES($1,$2,$3) RETURNING id,title,completed,due_date,created_at', [req.session.userId, title, req.body.dueDate || null]);
    res.status(201).json({ item: r.rows[0] });
  } catch (err) { next(err); }
});
app.patch('/api/planner/:id', requireDb, requireAuth, async (req, res, next) => {
  try {
    const r = await pool.query('UPDATE planner_items SET completed=$1 WHERE id=$2 AND user_id=$3 RETURNING id,title,completed,due_date,created_at', [Boolean(req.body.completed), req.params.id, req.session.userId]);
    if (!r.rowCount) return res.status(404).json({ error: 'Task not found.' });
    res.json({ item: r.rows[0] });
  } catch (err) { next(err); }
});
app.delete('/api/planner/:id', requireDb, requireAuth, async (req, res, next) => {
  try {
    const r = await pool.query('DELETE FROM planner_items WHERE id=$1 AND user_id=$2', [req.params.id, req.session.userId]);
    res.status(r.rowCount ? 204 : 404).end();
  } catch (err) { next(err); }
});

app.get('/api/applications', requireDb, requireAuth, async (req, res, next) => {
  try {
    const r = await pool.query('SELECT id,scheme_name,status,notes,created_at,updated_at FROM applications WHERE user_id=$1 ORDER BY created_at DESC', [req.session.userId]);
    res.json({ applications: r.rows });
  } catch (err) { next(err); }
});
app.post('/api/applications', requireDb, requireAuth, async (req, res, next) => {
  try {
    const scheme = String(req.body.schemeName || '').trim();
    const notes = String(req.body.notes || '').trim();
    if (!scheme || scheme.length > 160 || notes.length > 2000) return res.status(400).json({ error: 'Provide a scheme name (up to 160 characters) and notes (up to 2,000 characters).' });
    const r = await pool.query('INSERT INTO applications(user_id,scheme_name,notes) VALUES($1,$2,$3) RETURNING id,scheme_name,status,notes,created_at,updated_at', [req.session.userId, scheme, notes]);
    res.status(201).json({ application: r.rows[0] });
  } catch (err) { next(err); }
});

// Public opportunity feed: only manually verified and still-open notices are returned.
app.get('/api/jobs', async (_req, res, next) => {
  if (!pool) return res.status(503).json({ error: 'Job listings are temporarily unavailable.' });
  try {
    const r = await pool.query(`
      SELECT id,slug,title,provider,region,category,vacancies,who_can_apply AS "whoCanApply",
        eligibility,age_requirements AS "ageRequirements",salary_benefits AS "salaryBenefits",
        opening_date AS "openingDate",closing_date AS "closingDate",documents,
        official_source_url AS "officialSourceUrl",application_url AS "applicationUrl",
        last_verified_at AS "lastVerifiedAt", verification_status AS "verificationStatus"
      FROM job_opportunities
      WHERE verification_status='verified'
        AND (closing_date IS NULL OR closing_date >= CURRENT_DATE)
      ORDER BY closing_date NULLS LAST, last_verified_at DESC
    `);
    res.json({ jobs: r.rows });
  } catch (err) { next(err); }
});
app.get('/api/job-sources', (_req, res) => res.json({ sources: [
  { name:'National Career Service', region:'India', url:'https://www.ncs.gov.in/', note:'Government of India job and career portal' },
  { name:'Tamil Nadu Public Service Commission', region:'Tamil Nadu', url:'https://tnpscexams.in/', note:'TNPSC recruitment and examination portal' },
  { name:'Tamil Nadu Employment and Training', region:'Tamil Nadu', url:'https://employmentexchange.tn.gov.in/', note:'State employment services' },
  { name:'NLC India', region:'Tamil Nadu / India', url:'https://www.nlcindia.in/', note:'Public-sector recruitment notices' },
  { name:'Apprenticeship India', region:'India', url:'https://www.apprenticeshipindia.gov.in/', note:'Apprenticeship opportunities' },
  { name:'UPSC', region:'India', url:'https://upsc.gov.in/', note:'Union Public Service Commission notices' },
  { name:'Staff Selection Commission', region:'India', url:'https://ssc.gov.in/', note:'Central recruitment notices' }
] }));
// Admin-only review queue. The token is stored only as an API environment secret.
app.get('/api/admin/jobs/review-due', requireAdminReview, requireDb, async (_req, res, next) => {
  try {
    const r = await pool.query(`SELECT id,slug,title,provider,verification_status AS "verificationStatus",
      last_verified_at AS "lastVerifiedAt",official_source_url AS "officialSourceUrl"
      FROM job_opportunities
      WHERE verification_status <> 'verified' OR last_verified_at IS NULL OR last_verified_at < NOW() - INTERVAL '7 days'
      ORDER BY last_verified_at NULLS FIRST, title`);
    res.json({ jobs: r.rows, reviewIntervalDays: 7 });
  } catch (err) { next(err); }
});
app.get('/api/admin/jobs', requireAdminReview, requireDb, async (_req, res, next) => {
  try { const r = await pool.query('SELECT * FROM job_opportunities ORDER BY updated_at DESC'); res.json({ jobs: r.rows }); }
  catch (err) { next(err); }
});
app.post('/api/admin/jobs', requireAdminReview, requireDb, async (req, res, next) => {
  try {
    const j = jobPayload(req.body);
    const verifyNow = req.body.verifyNow === true;
    if (verifyNow && j.source_evidence.length < 10) return res.status(400).json({ error: 'Add a short note identifying the official notification or page checked before verifying.' });
    const status = verifyNow ? 'verified' : 'pending';
    const verifiedAt = verifyNow ? new Date() : null;
    const r = await pool.query(`
      INSERT INTO job_opportunities (slug,title,provider,region,category,vacancies,who_can_apply,eligibility,age_requirements,salary_benefits,opening_date,closing_date,documents,official_source_url,application_url,source_evidence,verification_status,last_verified_at)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
      ON CONFLICT (slug) DO UPDATE SET title=EXCLUDED.title,provider=EXCLUDED.provider,region=EXCLUDED.region,category=EXCLUDED.category,
      vacancies=EXCLUDED.vacancies,who_can_apply=EXCLUDED.who_can_apply,eligibility=EXCLUDED.eligibility,age_requirements=EXCLUDED.age_requirements,
      salary_benefits=EXCLUDED.salary_benefits,opening_date=EXCLUDED.opening_date,closing_date=EXCLUDED.closing_date,documents=EXCLUDED.documents,
      official_source_url=EXCLUDED.official_source_url,application_url=EXCLUDED.application_url,source_evidence=EXCLUDED.source_evidence,
      verification_status=EXCLUDED.verification_status,last_verified_at=EXCLUDED.last_verified_at,updated_at=NOW()
      RETURNING id,slug,verification_status,last_verified_at
    `,[j.slug,j.title,j.provider,j.region,j.category,j.vacancies,j.who_can_apply,j.eligibility,j.age_requirements,j.salary_benefits,j.opening_date,j.closing_date,j.documents,j.official_source_url,j.application_url,j.source_evidence,status,verifiedAt]);
    await pool.query('INSERT INTO job_verification_events(job_id,event_type,evidence,actor) VALUES($1,$2,$3,$4)',[r.rows[0].id,verifyNow?'verified':'saved_pending',j.source_evidence,'admin-token']);
    res.status(201).json({ job:r.rows[0] });
  } catch (err) { if (err.message && !err.code) return res.status(400).json({ error:err.message }); next(err); }
});
app.post('/api/admin/jobs/:id/verify', requireAdminReview, requireDb, async (req, res, next) => {
  try {
    const evidence = String(req.body.sourceEvidence || '').trim();
    if (evidence.length < 10 || evidence.length > 2000) return res.status(400).json({ error:'Provide a concise note describing the official source checked.' });
    const r = await pool.query(`UPDATE job_opportunities SET verification_status='verified',last_verified_at=NOW(),source_evidence=$1,updated_at=NOW() WHERE id=$2 RETURNING id,slug,verification_status,last_verified_at`,[evidence,req.params.id]);
    if (!r.rowCount) return res.status(404).json({ error:'Job not found.' });
    await pool.query('INSERT INTO job_verification_events(job_id,event_type,evidence,actor) VALUES($1,$2,$3,$4)',[req.params.id,'verified',evidence,'admin-token']);
    res.json({ job:r.rows[0] });
  } catch (err) { next(err); }
});
app.post('/api/admin/jobs/:id/expire', requireAdminReview, requireDb, async (req, res, next) => {
  try {
    const r=await pool.query(`UPDATE job_opportunities SET verification_status='expired',updated_at=NOW() WHERE id=$1 RETURNING id,slug,verification_status`,[req.params.id]);
    if(!r.rowCount)return res.status(404).json({error:'Job not found.'});
    await pool.query('INSERT INTO job_verification_events(job_id,event_type,evidence,actor) VALUES($1,$2,$3,$4)',[req.params.id,'expired',String(req.body.reason||'Marked expired during review'),'admin-token']);
    res.json({job:r.rows[0]});
  } catch(err){next(err);}
});

app.post('/api/ai/chat', requireAuth, async (req, res) => {
  if (!process.env.OPENAI_API_KEY) return res.status(503).json({ error: 'HopeNest AI is not configured yet. The server-side AI key is missing.' });
  const message = String(req.body.message || '').trim();
  if (!message || message.length > 4000) return res.status(400).json({ error: 'Message must be between 1 and 4,000 characters.' });
  try {
    const upstream = await fetch('https://api.openai.com/v1/responses', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + process.env.OPENAI_API_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: process.env.OPENAI_MODEL || 'gpt-4.1-mini', input: message, instructions: 'You are HopeNest AI. Give clear, supportive, practical information. Do not claim to submit applications or access private records unless an authenticated API explicitly provides them. For financial topics, provide general information, not personalized investment instructions.' })
    });
    const data = await upstream.json();
    if (!upstream.ok) return res.status(502).json({ error: 'The AI service could not complete the request.' });
    const answer = (data.output || []).flatMap(x => x.content || []).filter(x => x.type === 'output_text').map(x => x.text).join('\n');
    res.json({ answer });
  } catch (_err) { res.status(502).json({ error: 'Unable to reach the AI service right now.' }); }
});

// Never expose server-side source, dependency manifests, or infrastructure files.
app.use(['/server.js', '/package.json', '/render.yaml', '/database', '/node_modules'], (_req, res) => {
  res.status(404).json({ error: 'Not found.' });
});
app.use(express.static(__dirname, { index: 'index.html' }));
app.use((err, _req, res, _next) => {
  console.error('Request failed:', err.message);
  res.status(500).json({ error: 'Something went wrong. Please try again.' });
});
async function initializeDatabase() {
  if (!pool) return;
  await pool.query(`
    CREATE EXTENSION IF NOT EXISTS pgcrypto;
    CREATE TABLE IF NOT EXISTS users (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      name VARCHAR(80) NOT NULL,
      contact VARCHAR(254) NOT NULL UNIQUE,
      pin_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS planner_items (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title VARCHAR(180) NOT NULL,
      completed BOOLEAN NOT NULL DEFAULT FALSE,
      due_date DATE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS planner_items_user_created_idx ON planner_items(user_id, created_at DESC);
    CREATE TABLE IF NOT EXISTS applications (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      scheme_name VARCHAR(160) NOT NULL,
      status VARCHAR(40) NOT NULL DEFAULT 'draft',
      notes VARCHAR(2000) NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS applications_user_created_idx ON applications(user_id, created_at DESC);
    CREATE TABLE IF NOT EXISTS job_opportunities (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      slug VARCHAR(100) NOT NULL UNIQUE,
      title VARCHAR(180) NOT NULL,
      provider VARCHAR(180) NOT NULL,
      region VARCHAR(12) NOT NULL CHECK (region IN ('tn','india')),
      category VARCHAR(20) NOT NULL CHECK (category IN ('government','public','private','internship')),
      vacancies VARCHAR(100) NOT NULL DEFAULT '',
      who_can_apply TEXT NOT NULL DEFAULT '',
      eligibility TEXT NOT NULL DEFAULT '',
      age_requirements TEXT NOT NULL DEFAULT '',
      salary_benefits TEXT NOT NULL DEFAULT '',
      opening_date DATE,
      closing_date DATE,
      documents TEXT NOT NULL DEFAULT '',
      official_source_url TEXT NOT NULL,
      application_url TEXT NOT NULL,
      source_evidence TEXT NOT NULL DEFAULT '',
      verification_status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK (verification_status IN ('pending','verified','expired','rejected')),
      last_verified_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS job_opportunities_public_idx ON job_opportunities(verification_status, closing_date);
    CREATE TABLE IF NOT EXISTS job_verification_events (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      job_id UUID NOT NULL REFERENCES job_opportunities(id) ON DELETE CASCADE,
      event_type VARCHAR(30) NOT NULL,
      evidence TEXT NOT NULL DEFAULT '',
      actor VARCHAR(80) NOT NULL DEFAULT 'admin',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS job_verification_events_job_idx ON job_verification_events(job_id, created_at DESC);
  `);
}
app.listen(PORT, '0.0.0.0', async () => {
  console.log('HopeNest server listening on ' + PORT);
  try { await initializeDatabase(); console.log('HopeNest database schema ready'); }
  catch (err) { console.error('Database initialization failed:', err.message); }
});
