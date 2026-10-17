const crypto = require('node:crypto');
const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');

const required = ['DATABASE_URL', 'ADMIN_TOKEN', 'ALLOWED_ORIGIN'];
const missing = required.filter((name) => !process.env[name]);
if (missing.length) {
  console.error(`Missing required environment variables: ${missing.join(', ')}`);
  process.exit(1);
}

const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const allowedOrigin = process.env.ALLOWED_ORIGIN.replace(/\/$/, '');

app.disable('x-powered-by');
app.use(cors({
  origin(origin, callback) {
    // Permit command-line admin calls without an Origin header; browsers must match the configured site.
    if (!origin || origin.replace(/\/$/, '') === allowedOrigin) return callback(null, true);
    return callback(new Error('Origin not allowed'));
  },
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
}));
app.use(express.json({ limit: '8kb' }));

function hashKey(key) {
  return crypto.createHash('sha256').update(key, 'utf8').digest('hex');
}

function isAdmin(req) {
  const header = req.get('authorization') || '';
  const supplied = header.startsWith('Bearer ') ? header.slice(7) : '';
  const expectedBuffer = Buffer.from(process.env.ADMIN_TOKEN, 'utf8');
  const suppliedBuffer = Buffer.from(supplied, 'utf8');
  return suppliedBuffer.length === expectedBuffer.length &&
    crypto.timingSafeEqual(suppliedBuffer, expectedBuffer);
}

function requireAdmin(req, res, next) {
  if (!isAdmin(req)) return res.status(401).json({ error: 'Unauthorized' });
  next();
}

async function initialize() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS license_keys (
      id BIGSERIAL PRIMARY KEY,
      key_hash CHAR(64) NOT NULL UNIQUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NULL,
      revoked_at TIMESTAMPTZ NULL
    )
  `);
}

app.get('/health', (_req, res) => res.json({ ok: true }));

app.post('/api/validate', async (req, res, next) => {
  try {
    const key = typeof req.body?.key === 'string' ? req.body.key.trim() : '';
    if (key.length < 12 || key.length > 200) {
      return res.status(400).json({ authorized: false, error: 'Invalid key format' });
    }
    const { rows } = await pool.query(
      `SELECT 1 FROM license_keys
       WHERE key_hash = $1 AND revoked_at IS NULL
         AND (expires_at IS NULL OR expires_at > NOW())
       LIMIT 1`,
      [hashKey(key)]
    );
    return res.json({ authorized: rows.length === 1 });
  } catch (error) {
    next(error);
  }
});

// Admin endpoint: returns the raw key only once. Store it securely.
app.post('/api/admin/keys', requireAdmin, async (req, res, next) => {
  try {
    const rawExpiry = req.body?.expiresAt;
    let expiresAt = null;
    if (rawExpiry !== undefined && rawExpiry !== null && rawExpiry !== '') {
      expiresAt = new Date(rawExpiry);
      if (!Number.isFinite(expiresAt.getTime()) || expiresAt <= new Date()) {
        return res.status(400).json({ error: 'expiresAt must be a future date in ISO 8601 format' });
      }
    }
    const key = `NS-${crypto.randomBytes(24).toString('base64url').toUpperCase()}`;
    const { rows } = await pool.query(
      'INSERT INTO license_keys (key_hash, expires_at) VALUES ($1, $2) RETURNING id, created_at, expires_at',
      [hashKey(key), expiresAt]
    );
    return res.status(201).json({ ...rows[0], key });
  } catch (error) {
    next(error);
  }
});

app.post('/api/admin/keys/:id/revoke', requireAdmin, async (req, res, next) => {
  try {
    if (!/^\d+$/.test(req.params.id)) return res.status(400).json({ error: 'Invalid key id' });
    const { rowCount } = await pool.query(
      'UPDATE license_keys SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL',
      [req.params.id]
    );
    if (!rowCount) return res.status(404).json({ error: 'Active key not found' });
    return res.json({ revoked: true });
  } catch (error) {
    next(error);
  }
});

app.use((error, _req, res, _next) => {
  console.error(error.message);
  if (error.message === 'Origin not allowed') return res.status(403).json({ error: 'Origin not allowed' });
  return res.status(500).json({ error: 'Server error' });
});

const port = Number(process.env.PORT || 3000);
initialize().then(() => {
  app.listen(port, '0.0.0.0', () => console.log(`License API listening on ${port}`));
}).catch((error) => {
  console.error('Database initialization failed:', error.message);
  process.exit(1);
});
