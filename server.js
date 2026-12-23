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
  `);
}
app.listen(PORT, '0.0.0.0', async () => {
  console.log('HopeNest server listening on ' + PORT);
  try { await initializeDatabase(); console.log('HopeNest database schema ready'); }
  catch (err) { console.error('Database initialization failed:', err.message); }
});
