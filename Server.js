const express = require('express');
const crypto = require('crypto');
const path = require('path');
const { Pool } = require('pg');

const {
  PAYSTACK_SECRET_KEY, DATABASE_URL, DOWNLOAD_SECRET, APP_BASE_URL,
  CURRENCY = 'NGN', RESEND_API_KEY, EMAIL_FROM, ALLOW_LIVE
} = process.env;

if (!PAYSTACK_SECRET_KEY || !DATABASE_URL || !DOWNLOAD_SECRET || !APP_BASE_URL) {
  console.error('Missing environment variables. See .env.example');
  process.exit(1);
}
// Safety lock: live keys are refused until you deliberately set ALLOW_LIVE=yes
if (PAYSTACK_SECRET_KEY.startsWith('sk_live') && ALLOW_LIVE !== 'yes') {
  console.error('Live key detected but ALLOW_LIVE is not "yes". Use test keys.');
  process.exit(1);
}

const catalog = require('./catalog.json');
const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});
const app = express();

async function paystack(method, endpoint, body) {
  const res = await fetch('https://api.paystack.co' + endpoint, {
    method,
    headers: { Authorization: `Bearer ${PAYSTACK_SECRET_KEY}`, 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined
  });
  return res.json();
}

// Verifies with Paystack, then marks paid exactly once and delivers.
async function confirmPayment(reference) {
  const { rows } = await pool.query('SELECT * FROM orders WHERE reference=$1', [reference]);
  const order = rows[0];
  if (!order) return null;
  if (order.status === 'paid') return order;

  const result = await paystack('GET', `/transaction/verify/${encodeURIComponent(reference)}`);
  const d = result.data;
  const ok = result.status === true && d && d.status === 'success' &&
    d.reference === reference && Number(d.amount) === Number(order.amount) && d.currency === order.currency;
  if (!ok) return order;

  const upd = await pool.query(
    "UPDATE orders SET status='paid', paid_at=now() WHERE reference=$1 AND status='pending' RETURNING *",
    [reference]);
  if (upd.rows[0]) await sendEmail(upd.rows[0]).catch(e => console.error('Email failed:', e.message));
  return (await pool.query('SELECT * FROM orders WHERE reference=$1', [reference])).rows[0];
}

function makeToken(reference) {
  const payload = Buffer.from(`${reference}.${Date.now() + 24 * 3600 * 1000}`).toString('base64url');
  const sig = crypto.createHmac('sha256', DOWNLOAD_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}
function readToken(token) {
  const [payload, sig] = String(token).split('.');
  if (!payload || !sig) return null;
  const good = crypto.createHmac('sha256', DOWNLOAD_SECRET).update(payload).digest('base64url');
  if (sig.length !== good.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good))) return null;
  const [reference, exp] = Buffer.from(payload, 'base64url').toString().split('.');
  return Date.now() < Number(exp) ? reference : null;
}

async function sendEmail(order) {
  if (!RESEND_API_KEY || !EMAIL_FROM) return;
  const book = catalog.find(b => b.id === order.book_id);
  await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: `Bearer ${RESEND_API_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      from: EMAIL_FROM, to: order.email, subject: `Your download: ${book.title}`,
      html: `<p>Thank you for your purchase from Zumah Store.</p><p><a href="${APP_BASE_URL}/download/${makeToken(order.reference)}">Download ${book.title}</a> (link valid for 24 hours; open the success page again for a fresh link).</p>`
    })
  });
}

// Paystack webhook: needs the RAW body, so it is registered before express.json()
app.post('/webhooks/paystack', express.raw({ type: '*/*' }), async (req, res) => {
  const expected = crypto.createHmac('sha512', PAYSTACK_SECRET_KEY).update(req.body).digest('hex');
  const got = String(req.get('x-paystack-signature') || '');
  if (got.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(got), Buffer.from(expected))) {
    return res.sendStatus(401);
  }
  try {
    const event = JSON.parse(req.body.toString('utf8'));
    if (event.event === 'charge.success') await confirmPayment(event.data.reference);
    res.sendStatus(200);
  } catch (e) {
    console.error('Webhook error:', e.message);
    res.sendStatus(500); // Paystack will retry
  }
});

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

app.get('/api/books', (req, res) =>
  res.json(catalog.map(({ file, ...b }) => ({ ...b, currency: CURRENCY }))));

app.post('/api/checkout/initialize', async (req, res) => {
  try {
    const { bookId, email } = req.body || {};
    const book = catalog.find(b => b.id === bookId);
    if (!book) return res.status(400).json({ error: 'Unknown book.' });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email))) return res.status(400).json({ error: 'Enter a valid email.' });

    const amount = Math.round(book.price * 100); // price comes from the SERVER, never the browser
    const reference = 'zs_' + crypto.randomBytes(16).toString('hex');
    await pool.query('INSERT INTO orders(reference,book_id,email,amount,currency) VALUES($1,$2,$3,$4,$5)',
      [reference, book.id, email, amount, CURRENCY]);

    const r = await paystack('POST', '/transaction/initialize', {
      email, amount, currency: CURRENCY, reference,
      callback_url: `${APP_BASE_URL}/success.html`, metadata: { book_id: book.id }
    });
    if (!r.status) return res.status(502).json({ error: 'Could not start payment.' });
    res.json({ authorization_url: r.data.authorization_url });
  } catch (e) {
    console.error(e.message);
    res.status(500).json({ error: 'Something went wrong.' });
  }
});

app.get('/api/checkout/verify', async (req, res) => {
  try {
    const order = await confirmPayment(String(req.query.reference || ''));
    if (!order) return res.status(404).json({ paid: false });
    if (order.status !== 'paid') return res.json({ paid: false });
    const book = catalog.find(b => b.id === order.book_id);
    res.json({ paid: true, title: book.title, downloadUrl: `/download/${makeToken(order.reference)}` });
  } catch (e) {
    console.error(e.message);
    res.status(500).json({ paid: false });
  }
});

app.get('/download/:token', async (req, res) => {
  const reference = readToken(req.params.token);
  if (!reference) return res.status(403).send('This link is invalid or has expired.');
  const { rows } = await pool.query("SELECT * FROM orders WHERE reference=$1 AND status='paid'", [reference]);
  if (!rows[0]) return res.status(403).send('Payment not confirmed.');
  const book = catalog.find(b => b.id === rows[0].book_id);
  res.download(path.join(__dirname, 'private-books', path.basename(book.file)));
});

pool.query(`CREATE TABLE IF NOT EXISTS orders(
  reference text PRIMARY KEY, book_id text NOT NULL, email text NOT NULL,
  amount bigint NOT NULL, currency text NOT NULL, status text NOT NULL DEFAULT 'pending',
  created_at timestamptz DEFAULT now(), paid_at timestamptz)`)
  .then(() => app.listen(process.env.PORT || 3000, () => console.log('Zumah Store running')))
  .catch(e => { console.error('Database error:', e.message); process.exit(1); });
