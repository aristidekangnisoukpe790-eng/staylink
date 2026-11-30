// =====================================================================
// StayLink API : Node.js + Express (ES modules) + Supabase (PostgreSQL)
// Fichier unique, prêt pour Render. Voir README / variables d'environnement
// en bas de la réponse : SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, JWT_SECRET...
// =====================================================================
import 'dotenv/config';
import http from 'node:http';
import crypto from 'node:crypto';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { z } from 'zod';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import PDFDocument from 'pdfkit';
import { Server as IOServer } from 'socket.io';
import { Redis } from 'ioredis';
import { Queue, Worker } from 'bullmq';
import { createClient } from '@supabase/supabase-js';

// ---------------------------------------------------------------- config
const {
  SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, JWT_SECRET,
  PORT = 3000, NODE_ENV = 'development',
  PUBLIC_URL = `http://localhost:${process.env.PORT || 3000}`,
  REDIS_URL,                            // Redis externe (Upstash) : rediss://default:TOKEN@xxx.upstash.io:6379
  QUEUE_MODE = 'auto',                  // 'auto' = BullMQ si Redis disponible ; 'memory' = tâches en mémoire (Supabase fait foi)
  BULL_DRAIN_DELAY = '30',              // secondes entre deux lectures de file : économise les commandes Upstash
  PAYMENT_CURRENCY, PAYMENT_EMAIL_DOMAIN, FLUTTERWAVE_MOBILE_OPTION, PAYSTACK_AMOUNT_MULTIPLIER,
  FLUTTERWAVE_SECRET_KEY, FLUTTERWAVE_WEBHOOK_HASH,
  PAYSTACK_SECRET_KEY,
  PAYDUNYA_MASTER_KEY, PAYDUNYA_PRIVATE_KEY, PAYDUNYA_TOKEN,
  PAYDUNYA_MODE = NODE_ENV === 'production' ? 'live' : 'test',   // 'live' | 'test' (sandbox)
  PAYMENT_MOCK = NODE_ENV === 'production' ? 'false' : 'true',   // page de paiement factice (démo)
  NOTIFY_WEBHOOK_URL,                   // relais SMS / e-mail / FCM (optionnel)
  EMAIL_USER, EMAIL_PASSWORD,           // e-mails via Gmail (mot de passe d'application) : confirmations de réservation, etc.
  EMAIL_FROM_NAME = 'StayLink',
  PLATFORM_ADMIN_EMAIL, PLATFORM_ADMIN_PASSWORD,
  CORS_ORIGINS,
} = process.env;

if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY || !JWT_SECRET) {
  console.error('Variables manquantes : SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, JWT_SECRET');
  process.exit(1);
}
const sb = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
  auth: { persistSession: false, autoRefreshToken: false },
});
const ENC_KEY = crypto.createHash('sha256').update(process.env.ENCRYPTION_KEY || JWT_SECRET).digest();
const log = (...a) => console.log(new Date().toISOString(), ...a);

// ── Groq multi-clés (rotation comme DIFA, remplace Claude) ─────────────────
function loadGroqKeys() {
  const keys = [];
  if (process.env.GROQ_API_KEYS) {
    process.env.GROQ_API_KEYS.split(/[,;\s]+/).map((k) => k.trim()).filter(Boolean).forEach((k) => keys.push(k));
  }
  for (const name of ['GROQ_API_KEY', 'GROQ_API_KEY_1', 'GROQ_API_KEY_2', 'GROQ_API_KEY_3', 'GROQ_API_KEY_4', 'GROQ_API_KEY_5', 'GROQ_API_KEY_6', 'GROQ_API_KEY_7', 'GROQ_API_KEY_8', 'GROQ_API_KEY_9', 'GROQ_API_KEY_10']) {
    const v = process.env[name];
    if (v && v.trim() && !keys.includes(v.trim())) keys.push(v.trim());
  }
  return keys;
}
const GROQ_API_KEYS = loadGroqKeys();
const GROQ_MODEL = process.env.GROQ_MODEL || 'openai/gpt-oss-120b';
let groqKeyIndex = 0;
if (GROQ_API_KEYS.length) console.log(new Date().toISOString(), `[Groq] ${GROQ_API_KEYS.length} clé(s) chargée(s), modèle ${GROQ_MODEL}`);

// OTP / Google env
const VONAGE_API_KEY = process.env.VONAGE_API_KEY || '';
const VONAGE_API_SECRET = process.env.VONAGE_API_SECRET || '';
const VONAGE_FROM = process.env.VONAGE_FROM || 'StayLink';
const OTP_DEBUG = process.env.OTP_DEBUG === 'true';
const GOOGLE_CLIENT_IDS = [process.env.GOOGLE_CLIENT_ID, ...(process.env.GOOGLE_CLIENT_IDS || '').split(/[,;\s]+/)]
  .map((s) => (s || '').trim()).filter(Boolean);

const memoryOtpStore = new Map();
const otpAttempts = new Map();
const OTP_TTL_SECONDS = 300;
const OTP_MAX_ATTEMPTS = 5;
function normalizePhone(phone) { return String(phone || '').replace(/\s+/g, '').replace(/^\+/, ''); }
function generateOtpCode() { return String(Math.floor(100000 + Math.random() * 900000)); }
function otpAttemptsExceeded(key) {
  const e = otpAttempts.get(key);
  if (!e) return false;
  if (Date.now() > e.resetAt) { otpAttempts.delete(key); return false; }
  return e.count >= OTP_MAX_ATTEMPTS;
}
function otpRegisterFailure(key) {
  const e = otpAttempts.get(key);
  if (!e || Date.now() > e.resetAt) otpAttempts.set(key, { count: 1, resetAt: Date.now() + OTP_TTL_SECONDS * 1000 });
  else e.count += 1;
}
async function storeOtp(phone, code) {
  const key = normalizePhone(phone);
  otpAttempts.delete(key);
  memoryOtpStore.set(key, { code, expiresAt: Date.now() + OTP_TTL_SECONDS * 1000 });
}
async function verifyAndConsumeOtp(phone, code) {
  const key = normalizePhone(phone);
  if (otpAttemptsExceeded(key)) {
    memoryOtpStore.delete(key);
    return false;
  }
  const entry = memoryOtpStore.get(key);
  if (!entry || entry.expiresAt < Date.now() || entry.code !== String(code).trim()) {
    otpRegisterFailure(key);
    return false;
  }
  memoryOtpStore.delete(key);
  otpAttempts.delete(key);
  return true;
}
async function sendOtpSms(phone, code) {
  const text = `StayLink : votre code est ${code}. Valide 5 minutes.`;
  if (!VONAGE_API_KEY || !VONAGE_API_SECRET) {
    console.warn('[OTP] Vonage non configuré — SMS non envoyé');
    return false;
  }
  try {
    const to = normalizePhone(phone).replace(/[^\d]/g, '');
    const auth = Buffer.from(`${VONAGE_API_KEY}:${VONAGE_API_SECRET}`).toString('base64');
    const resp = await fetch('https://rest.nexmo.com/sms/json', {
      method: 'POST',
      headers: { Authorization: `Basic ${auth}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: VONAGE_FROM, to, text, type: 'text' }),
    });
    const data = await resp.json();
    const m = data?.messages?.[0];
    if (m && String(m.status) === '0') {
      console.log(`[OTP] SMS envoyé à ${phone}`);
      return true;
    }
    console.error('[OTP] Vonage', m?.['error-text'] || data);
    return false;
  } catch (e) {
    console.error('[OTP] envoi', e.message);
    return false;
  }
}

async function callGroqWithRotation(messages) {
  if (!GROQ_API_KEYS.length) {
    const err = new Error('NO_GROQ_KEYS');
    err.code = 'NO_GROQ_KEYS';
    throw err;
  }
  let lastError = null;
  const attempts = GROQ_API_KEYS.length;
  for (let attempt = 0; attempt < attempts; attempt++) {
    const apiKey = GROQ_API_KEYS[groqKeyIndex];
    groqKeyIndex = (groqKeyIndex + 1) % GROQ_API_KEYS.length;
    try {
      const response = await fetch('https://api.groq.com/openai/v1/chat/completions', {
        method: 'POST',
        headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ model: GROQ_MODEL, messages, temperature: 0.7, max_tokens: 600 }),
      });
      if (!response.ok) {
        const detail = await response.text();
        console.error(`[Groq] clé #${attempt + 1}/${attempts} HTTP ${response.status}:`, detail.slice(0, 200));
        lastError = new Error(`HTTP ${response.status}`);
        continue;
      }
      const data = await response.json();
      const replyText = data?.choices?.[0]?.message?.content || "Désolé, je n'ai pas pu générer de réponse.";
      console.log(`[Groq] OK modèle=${GROQ_MODEL} clé #${attempt + 1}/${attempts}`);
      return replyText.trim();
    } catch (err) {
      lastError = err;
      console.error(`[Groq] clé #${attempt + 1}/${attempts}:`, err.message);
      continue;
    }
  }
  const e = new Error('ALL_GROQ_KEYS_FAILED');
  e.code = 'ALL_GROQ_KEYS_FAILED';
  e.cause = lastError;
  throw e;
}

// ---------------------------------------------------------------- utilitaires
class HttpError extends Error { constructor(status, message) { super(message); this.status = status; } }
const bad = (status, message) => new HttpError(status, message);
const ah = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
// Déballe une requête Supabase ; .single() sans résultat => 404.
async function q(builder) {
  const { data, error } = await builder;
  if (error) {
    if (error.code === 'PGRST116') throw bad(404, 'Introuvable');
    log('supabase', error.code, error.message);
    if (error.code === '23505') throw bad(409, 'Déjà existant');
    if (error.code === 'P0001') throw bad(409, error.message);
    throw bad(500, 'Erreur base de données');
  }
  return data;
}
const one = (r) => (Array.isArray(r) ? r[0] : r);
const sha = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
const b64 = (s) => Buffer.from(String(s).replace(/^data:[^;]+;base64,/, ''), 'base64');
// AES-256-GCM : iv(12) | tag(16) | données
function encrypt(buf) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', ENC_KEY, iv);
  const enc = Buffer.concat([c.update(buf), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), enc]);
}
function decrypt(buf) {
  const d = crypto.createDecipheriv('aes-256-gcm', ENC_KEY, buf.subarray(0, 12));
  d.setAuthTag(buf.subarray(12, 28));
  return Buffer.concat([d.update(buf.subarray(28)), d.final()]);
}
const today = () => new Date().toISOString().slice(0, 10);
const addDays = (d, n) => { const x = new Date(`${d}T00:00:00Z`); x.setUTCDate(x.getUTCDate() + n); return x.toISOString().slice(0, 10); };
const diffDays = (a, b) => Math.round((Date.parse(`${b}T00:00:00Z`) - Date.parse(`${a}T00:00:00Z`)) / 864e5);
const dateS = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'Date invalide (AAAA-MM-JJ)');
function v(schema, data) {
  const r = schema.safeParse(data ?? {});
  if (!r.success) throw bad(400, r.error.issues.map((i) => `${i.path.join('.') || 'donnée'} : ${i.message}`).join(' ; '));
  return r.data;
}
async function audit(userId, action, entity, entityId, meta = {}) {
  try {
    await sb.from('audit_logs').insert({ hotel_id: meta.hotel_id || null, user_id: userId || null, action, entity, entity_id: entityId ? String(entityId) : null, meta });
  } catch (e) { log('audit', e.message); }
}

// ---------------------------------------------------------------- Redis externe (Upstash) : cache + tâches planifiées
// Même principe que l'appli Patisserie : REDIS_URL=rediss://default:TOKEN@xxx.upstash.io:6379.
// RÈGLE : Supabase reste la source de vérité. Redis ne garde que des copies (cache) et des tâches
// planifiées RECONSTRUITES depuis Supabase au démarrage (rehydrate). Sans Redis, ou s'il tombe, on
// bascule en mémoire : rien n'est perdu et rien ne bloque.
let redis = null;
if (REDIS_URL) {
  redis = new Redis(REDIS_URL, { maxRetriesPerRequest: 2, enableOfflineQueue: false });
  redis.on('error', (e) => log('[Redis]', e.message));
}
const memKv = new Map();
const redisReady = () => redis && redis.status === 'ready';
async function kvGet(key) {
  try {
    if (redisReady()) { const v = await redis.get(key); return v ? JSON.parse(v) : null; }
  } catch { /* repli mémoire */ }
  const m = memKv.get(key);
  return m && m.exp > Date.now() ? m.value : null;
}
async function kvSet(key, value, ttlSec) {
  try {
    if (redisReady()) { await redis.set(key, JSON.stringify(value), 'EX', ttlSec); return; }
  } catch { /* repli mémoire */ }
  memKv.set(key, { value, exp: Date.now() + ttlSec * 1000 });
}
async function cached(key, ttl, fn) {
  const hit = await kvGet(key);
  if (hit !== null) return hit;
  const val = await fn();
  await kvSet(key, val, ttl);
  return val;
}
const bumpAvail = (roomTypeId) => kvSet(`avail_v:${roomTypeId}`, Date.now(), 86400);

// Files de tâches : BullMQ (connexion dédiée, sans limite de reprises) si Redis est disponible,
// sinon minuteries en mémoire. Les mêmes `handlers` servent dans les deux cas.
let queue = null;
let worker = null;
const memJobs = new Map();
function memEnqueue(name, data, { jobId, delay = 0 } = {}, attempt = 1) {
  const id = jobId || `${name}_${Date.now()}_${Math.random()}`;
  if (memJobs.has(id) && attempt === 1) return;
  const timer = setTimeout(async () => {
    memJobs.delete(id);
    try { await handlers[name](data); } catch (e) {
      log('job failed', name, e.message);
      if (attempt < 4) memEnqueue(name, data, { jobId: id, delay: 10_000 * attempt }, attempt + 1);
    }
  }, Math.min(delay, 2 ** 31 - 1));
  timer.unref?.();
  memJobs.set(id, timer);
}
async function enqueue(name, data, opts = {}) {
  if (queue) {
    try {
      await Promise.race([queue.add(name, data, opts), new Promise((_, rej) => setTimeout(() => rej(new Error('délai dépassé')), 2000))]);
      return;
    } catch (e) { log('file BullMQ indisponible -> repli mémoire :', e.message); }
  }
  memEnqueue(name, data, opts);
}
const delayUntil = (iso, offsetMs = 0) => Math.max(0, Date.parse(iso) - Date.now() + offsetMs);
// jobId déterministe => on peut replanifier sans doublon (':' interdit dans un jobId BullMQ)
const scheduleExpire = (b) => enqueue('expire-booking', { id: b.id }, { jobId: `expire_${b.id}`, delay: delayUntil(b.expires_at) });
const scheduleReminder = (x) => enqueue('reminder', { id: x.id }, { jobId: `rem_${x.id}`, delay: delayUntil(x.scheduled_at, -30 * 60_000) });
const schedulePaymentCheck = (p) => enqueue('check-payment', { id: p.id }, { jobId: `pay_${p.id}`, delay: 15 * 60_000 });

async function ensureBuckets() {
  try {
    await sb.storage.createBucket('private', { public: false });
    await sb.storage.createBucket('photos', { public: true });
  } catch (e) { /* existent déjà */ }
}
async function uploadPhoto(hotelId, base64) {
  const buf = b64(base64);
  if (buf.length > 6 * 1024 * 1024) throw bad(413, 'Image trop volumineuse');
  const path = `${hotelId}/${crypto.randomUUID()}.jpg`;
  const { error } = await sb.storage.from('photos').upload(path, buf, { contentType: 'image/jpeg' });
  if (error) throw bad(500, 'Échec de l\'envoi de la photo');
  return sb.storage.from('photos').getPublicUrl(path).data.publicUrl;
}

// Notifications : brancher ici FCM / fournisseur SMS / SMTP
let _mailer;
async function getMailer() {
  if (_mailer !== undefined) return _mailer;
  try {
    const nm = await import('nodemailer');
    _mailer = nm.default.createTransport({ service: 'gmail', auth: { user: EMAIL_USER, pass: String(EMAIL_PASSWORD).replace(/\s+/g, '') } });
  } catch (e) { log('nodemailer indisponible, e-mails désactivés :', e.message); _mailer = null; }
  return _mailer;
}
async function notify(to, subject, text) {
  await enqueue('notify', { to, subject, text });   // livré par le worker, avec reprises automatiques
}

// ---------------------------------------------------------------- temps réel
const app = express();
const server = http.createServer(app);
const io = new IOServer(server, { cors: { origin: '*' } });
io.use((socket, next) => {
  try {
    const d = jwt.verify(socket.handshake.auth?.token || '', JWT_SECRET);
    socket.data.user = d; next();
  } catch { next(new Error('unauthorized')); }
});
io.on('connection', (s) => {
  const u = s.data.user;
  s.join(`user:${u.sub}`);
  if (u.hid && u.role !== 'guest') s.join(`hotel:${u.hid}`);
});
const emitHotel = (hid, ev, data) => io.to(`hotel:${hid}`).emit(ev, data);
const emitUser = (uid, ev, data) => uid && io.to(`user:${uid}`).emit(ev, data);

// ---------------------------------------------------------------- middleware
app.set('trust proxy', 1);
app.use(helmet());
app.use(cors({ origin: CORS_ORIGINS ? CORS_ORIGINS.split(',') : true }));
app.use(rateLimit({ windowMs: 60_000, limit: 300, standardHeaders: true, legacyHeaders: false }));

const auth = (...roles) => (req, res, next) => {
  const h = req.headers.authorization || '';
  if (!h.startsWith('Bearer ')) return next(bad(401, 'Authentification requise'));
  try {
    const d = jwt.verify(h.slice(7), JWT_SECRET);
    if (d.purpose) throw new Error('bad token');
    req.user = { id: d.sub, hid: d.hid, role: d.role };
  } catch { return next(bad(401, 'Session expirée')); }
  if (roles.length && !roles.includes(req.user.role)) return next(bad(403, 'Accès refusé'));
  next();
};
const optAuth = (req, res, next) => (req.headers.authorization ? auth()(req, res, next) : next());
const STAFF = ['receptionist', 'housekeeping', 'kitchen', 'maintenance', 'manager'];
const FRONT = ['receptionist', 'manager'];
const MGR = ['manager'];

// Webhooks de paiement : corps brut pour vérifier les signatures.
// On ne fait JAMAIS confiance au contenu : on re-vérifie la transaction auprès de la passerelle.
const safeEq = (a, b) => { const x = Buffer.from(String(a)); const y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
app.post('/api/v1/payments/webhook/flutterwave', express.raw({ type: '*/*', limit: '200kb' }), ah(async (req, res) => {
  if (!FLUTTERWAVE_WEBHOOK_HASH || !safeEq(req.headers['verif-hash'] || '', FLUTTERWAVE_WEBHOOK_HASH)) throw bad(401, 'Signature invalide');
  const ref = JSON.parse(req.body.toString('utf8'))?.data?.tx_ref;
  if (UUID.test(ref || '')) await reconcilePayment(ref);
  res.json({ ok: true });
}));
app.post('/api/v1/payments/webhook/paystack', express.raw({ type: '*/*', limit: '200kb' }), ah(async (req, res) => {
  const expected = crypto.createHmac('sha512', PAYSTACK_SECRET_KEY || '-').update(req.body).digest('hex');
  if (!PAYSTACK_SECRET_KEY || !safeEq(req.headers['x-paystack-signature'] || '', expected)) throw bad(401, 'Signature invalide');
  const ref = JSON.parse(req.body.toString('utf8'))?.data?.reference;
  if (UUID.test(ref || '')) await reconcilePayment(ref);
  res.json({ ok: true });
}));

// PayDunya : IPN en x-www-form-urlencoded (data[hash], data[invoice][token]...) ou JSON.
// Le hash (SHA-512 de la clé maître) sert de premier filtre ; la vérité reste l'appel « confirm » ci-dessous.
app.post('/api/v1/payments/webhook/paydunya', express.raw({ type: '*/*', limit: '200kb' }), ah(async (req, res) => {
  const raw = req.body.toString('utf8');
  let hash, token;
  try {
    const j = JSON.parse(raw);
    hash = j?.data?.hash; token = j?.data?.invoice?.token || j?.data?.token;
  } catch {
    const f = new URLSearchParams(raw);
    hash = f.get('data[hash]'); token = f.get('data[invoice][token]') || f.get('data[token]');
  }
  if (!PAYDUNYA_MASTER_KEY) throw bad(401, 'Signature invalide');
  const expected = crypto.createHash('sha512').update(PAYDUNYA_MASTER_KEY).digest('hex');
  if (hash && !safeEq(hash, expected)) throw bad(401, 'Signature invalide');
  if (token && /^[\w-]{6,64}$/.test(token)) {
    const p = await q(sb.from('payments').select('id').eq('provider', 'paydunya').eq('provider_ref', token).maybeSingle());
    if (p) await reconcilePayment(p.id);
  }
  res.json({ ok: true });
}));

app.use(express.json({ limit: '14mb' }));

// ---------------------------------------------------------------- données de base
async function hotelBySlug(slug) {
  return q(sb.from('hotels').select('*').eq('slug', String(slug).toLowerCase()).single());
}
const hotelById = (id) => q(sb.from('hotels').select('*').eq('id', id).single());

function issueAccess(u) {
  return jwt.sign({ sub: u.id, hid: u.hotel_id, role: u.role }, JWT_SECRET, { expiresIn: '15m' });
}
async function issueSession(u) {
  const refresh = crypto.randomBytes(48).toString('hex');
  await q(sb.from('refresh_tokens').insert({
    user_id: u.id, token_hash: sha(refresh), expires_at: new Date(Date.now() + 30 * 864e5).toISOString(),
  }));
  const { password_hash, fcm_token, ...safe } = u;
  return { access: issueAccess(u), refresh, user: safe };
}

// ---------------------------------------------------------------- tarification
function priceQuote(hotel, rt, rates, promo, ci, co, adults, optionIds = []) {
  const nights = diffDays(ci, co);
  if (nights < 1) throw bad(400, 'Dates invalides');
  const nightly = [];
  let room = 0;
  for (let i = 0; i < nights; i++) {
    const d = addDays(ci, i);
    const cand = rates
      .filter((r) => (!r.room_type_id || r.room_type_id === rt.id) && r.start_date <= d && r.end_date >= d && nights >= (r.min_nights || 1))
      .sort((a, b) => (b.room_type_id ? 1 : 0) - (a.room_type_id ? 1 : 0) || (a.start_date < b.start_date ? 1 : -1));
    let p = Number(cand.length ? cand[0].price : rt.base_price);
    const dow = new Date(Date.parse(d)).getUTCDay();
    if ((dow === 5 || dow === 6) && Number(hotel.weekend_pct) > 0) p *= 1 + Number(hotel.weekend_pct) / 100;
    p = round(p);
    nightly.push({ date: d, price: p });
    room += p;
  }
  const opts = [];
  let optTotal = 0;
  for (const o of hotel.options || []) {
    if (!optionIds.includes(o.id)) continue;
    const amt = o.per === 'person_night' ? o.price * nights * adults : o.price;
    opts.push({ id: o.id, name: o.name, amount: amt });
    optTotal += amt;
  }
  const gross = room + optTotal;
  const discount = promo ? round(gross * Number(promo.percent) / 100) : 0;
  const subtotal = gross - discount;
  const vat = round(subtotal * Number(hotel.tax_pct) / 100);
  const tourist = round(Number(hotel.tourist_tax) * nights * adults);
  const total = subtotal + vat + tourist;
  return {
    nights, nightly, room, options: opts, discount, subtotal, vat, tourist_tax: tourist, total,
    avg: round(room / nights), deposit: round(total * Number(hotel.deposit_pct) / 100),
  };
}
const ratesFor = (hid, ci, co) => q(sb.from('rates').select('*').eq('hotel_id', hid).lte('start_date', co).gte('end_date', ci));
async function findPromo(hid, code, ci) {
  if (!code) return null;
  const p = await q(sb.from('promos').select('*').eq('hotel_id', hid).ilike('code', code.trim()).eq('active', true).maybeSingle());
  const okDate = p && (!p.start_date || p.start_date <= ci) && (!p.end_date || p.end_date >= ci);
  if (!p || !okDate || (p.max_uses && p.uses >= p.max_uses)) throw bad(400, 'Code promotionnel invalide');
  return p;
}

// ---------------------------------------------------------------- paiement / folio
async function paidTotal(hid, { booking_id, stay_id }) {
  const conds = [];
  if (stay_id) conds.push(`stay_id.eq.${stay_id}`);
  if (booking_id) conds.push(`booking_id.eq.${booking_id}`);
  if (!conds.length) return 0;
  const rows = await q(sb.from('payments').select('amount,kind').eq('hotel_id', hid).eq('status', 'succeeded').or(conds.join(',')));
  return rows.reduce((s, x) => s + (x.kind === 'refund' ? -Number(x.amount) : Number(x.amount)), 0);
}
async function folio(stay) {
  const items = await q(sb.from('folio_items').select('*').eq('stay_id', stay.id).order('created_at'));
  const total = items.reduce((s, i) => s + Number(i.amount), 0);
  const paid = await paidTotal(stay.hotel_id, { booking_id: stay.booking_id, stay_id: stay.id });
  return { items, total, paid, balance: total - paid };
}
// Appelé quand un paiement est confirmé (webhook, démo, comptoir). Idempotent.
async function settlePayment(paymentId, success) {
  const upd = await q(sb.from('payments').update({ status: success ? 'succeeded' : 'failed' })
    .eq('id', paymentId).in('status', success ? ['pending', 'failed'] : ['pending']).select());
  if (!upd.length) return;
  const p = upd[0];
  if (!success) return;
  if (p.booking_id) {
    const b = await q(sb.from('bookings').select('*').eq('id', p.booking_id).single());
    const hotel = await hotelById(b.hotel_id);
    if (b.status === 'pending') {
      const paid = await paidTotal(b.hotel_id, { booking_id: b.id });
      if (paid >= round(Number(b.total) * Number(hotel.deposit_pct) / 100)) {
        await q(sb.from('bookings').update({ status: 'confirmed', expires_at: null }).eq('id', b.id));
        await notify({ email: b.guest_email, phone: b.guest_phone }, 'Réservation confirmée', `Code ${b.code}`);
      }
    } else if (b.status === 'cancelled') {
      await audit(null, 'payment_on_cancelled_booking', 'payment', p.id, { hotel_id: b.hotel_id });
    }
  }
  emitHotel(p.hotel_id, 'payment:update', { id: p.id, status: 'succeeded' });
  emitUser(p.user_id, 'payment:update', { id: p.id, status: 'succeeded' });
}

// ---------------------------------------------------------------- passerelles : Flutterwave + Paystack
const PROVIDERS = {
  flutterwave: () => !!FLUTTERWAVE_SECRET_KEY,
  paystack: () => !!PAYSTACK_SECRET_KEY,
  paydunya: () => !!(PAYDUNYA_MASTER_KEY && PAYDUNYA_PRIVATE_KEY && PAYDUNYA_TOKEN),
  mock: () => PAYMENT_MOCK === 'true',
};
const enabledProviders = () => Object.keys(PROVIDERS).filter((k) => PROVIDERS[k]());
// Paystack compte en sous-unités (x100). Pour le XOF, sa documentation indique « aucune sous-unité » : x1 par défaut.
// Forçable avec PAYSTACK_AMOUNT_MULTIPLIER (testez un petit paiement dans votre compte pour confirmer).
const paystackFactor = (cur) => (PAYSTACK_AMOUNT_MULTIPLIER ? Math.max(1, Number(PAYSTACK_AMOUNT_MULTIPLIER)) : (cur === 'XOF' ? 1 : 100));
const payCur = (hotel) => String(PAYMENT_CURRENCY || hotel.currency || ROUTES[String(hotel.country || '').toUpperCase()]?.cur || 'XOF').toUpperCase();
// Table pays -> devise + passerelles + moyens (d'après la documentation de chaque passerelle, nov. 2026).
//  - PayDunya : Bénin, Burkina Faso, Côte d'Ivoire, Mali, Sénégal, Togo (T-Money, Flooz, Orange Money, MTN, Moov, Wave, Free Money, cartes Visa/Mastercard).
//  - Flutterwave : Mobile Money documenté au Burkina, en Côte d'Ivoire, au Sénégal, au Cameroun (XAF), Ghana, Kenya, Rwanda, Ouganda, Tanzanie, Zambie. Pas de Togo/Bénin/Mali dans sa liste.
//  - Paystack : Nigeria (NGN), Ghana (GHS), Kenya (KES), Afrique du Sud (ZAR), Côte d'Ivoire (XOF) ; Mobile Money à Ghana, Kenya, Côte d'Ivoire.
// Modifiable sans toucher au code : variable PAYMENT_ROUTES (JSON au même format), qui complète/remplace cette table.
const MM = 'mobile_money', CARD = 'card';
const DEFAULT_ROUTES = {
  TG: { cur: 'XOF', paydunya: [MM, CARD] },
  BJ: { cur: 'XOF', paydunya: [MM, CARD] },
  ML: { cur: 'XOF', paydunya: [MM, CARD] },
  BF: { cur: 'XOF', paydunya: [MM, CARD], flutterwave: [MM, CARD] },
  SN: { cur: 'XOF', paydunya: [MM, CARD], flutterwave: [MM, CARD] },
  CI: { cur: 'XOF', paydunya: [MM, CARD], flutterwave: [MM, CARD], paystack: [MM, CARD] },
  CM: { cur: 'XAF', flutterwave: [MM, CARD] },
  GH: { cur: 'GHS', flutterwave: [MM, CARD], paystack: [MM, CARD] },
  KE: { cur: 'KES', flutterwave: [MM, CARD], paystack: [MM, CARD] },
  NG: { cur: 'NGN', flutterwave: [CARD], paystack: [CARD] },
  ZA: { cur: 'ZAR', flutterwave: [CARD], paystack: [CARD] },
  RW: { cur: 'RWF', flutterwave: [MM, CARD] },
  UG: { cur: 'UGX', flutterwave: [MM, CARD] },
  TZ: { cur: 'TZS', flutterwave: [MM, CARD] },
  ZM: { cur: 'ZMW', flutterwave: [MM, CARD] },
};
let ROUTES = DEFAULT_ROUTES;
try { if (process.env.PAYMENT_ROUTES) ROUTES = { ...DEFAULT_ROUTES, ...JSON.parse(process.env.PAYMENT_ROUTES) }; } catch { log('PAYMENT_ROUTES illisible : table par défaut utilisée'); }
const countryOf = (hotel) => String(hotel.country || '').toUpperCase();
// { passerelle: [moyens] } réellement proposés pour cet hôtel : pays + clés configurées + moyens activés par l'hôtel
function routesFor(hotel) {
  const out = {};
  const row = ROUTES[countryOf(hotel)];
  for (const prov of Object.keys(PROVIDERS)) {
    if (prov === 'mock' || !PROVIDERS[prov]()) continue;
    // pays inconnu : comportement d'origine (toutes les passerelles configurées, carte + Mobile Money)
    const chans = row ? row[prov] : [MM, CARD];
    const ok = (chans || []).filter((c) => channelAllowed(c, hotel));
    if (ok.length) out[prov] = ok;
  }
  return out;
}
const FLW_MM = { XOF: 'mobilemoneyxof', XAF: 'mobilemoneyxaf', GHS: 'mobilemoneyghana', RWF: 'mobilemoneyrwanda', UGX: 'mobilemoneyuganda', ZMW: 'mobilemoneyzambia', TZS: 'mobilemoneytanzania', KES: 'mpesa' };
const flwOptions = (channel, cur) => (channel === 'card' ? 'card' : channel === 'mobile_money' ? (FLUTTERWAVE_MOBILE_OPTION || FLW_MM[cur] || 'mobilemoneyxof') : undefined);
const pskChannels = (channel) => (channel === 'card' ? ['card'] : channel === 'mobile_money' ? ['mobile_money'] : undefined);
const channelAllowed = (c, hotel) => (c === 'card' && !!hotel.allow_card) || (c === 'mobile_money' && !!hotel.allow_mobile_money);
const PDY_BASE = () => (PAYDUNYA_MODE === 'live' ? 'https://app.paydunya.com/api/v1' : 'https://app.paydunya.com/sandbox-api/v1');
const pdyHeaders = () => ({ 'Content-Type': 'application/json', 'PAYDUNYA-MASTER-KEY': PAYDUNYA_MASTER_KEY, 'PAYDUNYA-PRIVATE-KEY': PAYDUNYA_PRIVATE_KEY, 'PAYDUNYA-TOKEN': PAYDUNYA_TOKEN });
async function pjson(url, opts = {}) {
  const r = await fetch(url, { ...opts, signal: AbortSignal.timeout(20_000) });
  return { ok: r.ok, j: await r.json().catch(() => ({})) };
}

async function createCheckout(p, payer, hotel) {
  const back = `${PUBLIC_URL}/pay/return?ref=${p.id}`;
  if (p.provider === 'mock') return `${PUBLIC_URL}/pay/mock/${p.id}`;
  if (p.provider === 'flutterwave') {
    // Page hébergée : les moyens affichés (cartes, Mobile Money...) dépendent de votre compte Flutterwave
    const { ok, j } = await pjson('https://api.flutterwave.com/v3/payments', {
      method: 'POST',
      headers: { Authorization: `Bearer ${FLUTTERWAVE_SECRET_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        tx_ref: p.id, amount: Number(p.amount), currency: payCur(hotel), redirect_url: back,
        payment_options: flwOptions(p.channel, payCur(hotel)),
        customer: { email: payer.email, name: payer.name || 'Client', phonenumber: payer.phone || undefined },
        customizations: { title: hotel.name, logo: hotel.logo_url || undefined },
      }),
    });
    if (!ok || j.status !== 'success') { log('flutterwave init', JSON.stringify(j)); throw bad(502, 'Flutterwave indisponible'); }
    return j.data.link;
  }
  if (p.provider === 'paystack') {
    const { ok, j } = await pjson('https://api.paystack.co/transaction/initialize', {
      method: 'POST',
      headers: { Authorization: `Bearer ${PAYSTACK_SECRET_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: payer.email, amount: round(Number(p.amount) * paystackFactor(payCur(hotel))), currency: payCur(hotel),
        reference: p.id, callback_url: back, channels: pskChannels(p.channel), metadata: { payment_id: p.id, hotel: hotel.slug },
      }),
    });
    if (!ok || j.status !== true) { log('paystack init', JSON.stringify(j)); throw bad(502, 'Paystack indisponible'); }
    return j.data.authorization_url;
  }
  if (p.provider === 'paydunya') {
    // Page hébergée PayDunya : Orange Money, Wave, T-Money, Flooz, Moov, MTN, cartes... selon votre compte et votre pays
    const { ok, j } = await pjson(`${PDY_BASE()}/checkout-invoice/create`, {
      method: 'POST', headers: pdyHeaders(),
      body: JSON.stringify({
        invoice: { total_amount: Number(p.amount), description: `Séjour - ${hotel.name}`.slice(0, 200) },
        store: { name: String(hotel.name).slice(0, 60), logo_url: hotel.logo_url || undefined },
        actions: { return_url: back, cancel_url: back, callback_url: `${PUBLIC_URL}/api/v1/payments/webhook/paydunya` },
        custom_data: { payment_id: p.id },
      }),
    });
    if (!ok || j.response_code !== '00' || !j.token) { log('paydunya init', JSON.stringify(j)); throw bad(502, 'PayDunya indisponible'); }
    await sb.from('payments').update({ provider_ref: j.token }).eq('id', p.id);
    return j.response_text;
  }
  throw bad(400, 'Moyen de paiement inconnu');
}

// 'success' | 'failed' | 'pending' : interroge la passerelle (source de vérité du paiement)
async function verifyWithProvider(p) {
  if (!p.provider || p.provider === 'mock') return 'pending';
  const cur = payCur(await hotelById(p.hotel_id));
  if (p.provider === 'flutterwave') {
    const { j } = await pjson(`https://api.flutterwave.com/v3/transactions/verify_by_reference?tx_ref=${encodeURIComponent(p.id)}`,
      { headers: { Authorization: `Bearer ${FLUTTERWAVE_SECRET_KEY}` } });
    const d = j?.data;
    if (!d) return 'pending';
    if (d.status === 'successful') {
      if (Number(d.amount) >= Number(p.amount) && d.currency === cur) return 'success';
      await audit(null, 'payment_amount_mismatch', 'payment', p.id, { hotel_id: p.hotel_id, got: d.amount, cur: d.currency });
      return 'failed';
    }
    return d.status === 'failed' ? 'failed' : 'pending';
  }
  if (p.provider === 'paystack') {
    const { j } = await pjson(`https://api.paystack.co/transaction/verify/${encodeURIComponent(p.id)}`,
      { headers: { Authorization: `Bearer ${PAYSTACK_SECRET_KEY}` } });
    const d = j?.data;
    if (!d) return 'pending';
    if (d.status === 'success') {
      if (Number(d.amount) >= round(Number(p.amount) * paystackFactor(cur)) && d.currency === cur) return 'success';
      await audit(null, 'payment_amount_mismatch', 'payment', p.id, { hotel_id: p.hotel_id, got: d.amount, cur: d.currency });
      return 'failed';
    }
    return d.status === 'failed' || d.status === 'reversed' ? 'failed' : 'pending';   // 'abandoned' reste en attente
  }
  if (p.provider === 'paydunya') {
    if (!p.provider_ref) return 'pending';
    const { j } = await pjson(`${PDY_BASE()}/checkout-invoice/confirm/${encodeURIComponent(p.provider_ref)}`, { headers: pdyHeaders() });
    if (j?.response_code !== '00' && !j?.status) return 'pending';
    if (j.status === 'completed') {
      const paid = Number(j.invoice?.total_amount ?? j.invoice?.amount);
      if (j.custom_data?.payment_id === p.id && paid >= Number(p.amount)) return 'success';
      await audit(null, 'payment_amount_mismatch', 'payment', p.id, { hotel_id: p.hotel_id, got: paid });
      return 'failed';
    }
    return j.status === 'cancelled' || j.status === 'canceled' || j.status === 'fail' || j.status === 'failed' ? 'failed' : 'pending';
  }
  return 'pending';
}
async function reconcilePayment(id) {
  const p = await q(sb.from('payments').select('*').eq('id', id).maybeSingle());
  if (!p || p.status === 'succeeded' || p.kind !== 'payment') return p;
  const r = await verifyWithProvider(p);
  if (r === 'success') await settlePayment(p.id, true);
  else if (r === 'failed' && p.status === 'pending') await settlePayment(p.id, false);
  return p;
}

// ---------------------------------------------------------------- routes
const r = express.Router();
app.get('/', (_req, res) => res.json({ name: 'StayLink API', version: 'v1', status: 'ok' }));
app.get('/health', (_req, res) => res.json({ ok: true }));
app.use('/api/v1', r);

// ---- Auth
const authLimiter = rateLimit({ windowMs: 60_000, limit: 20 });
r.post('/auth/register', authLimiter, ah(async (req, res) => {
  const b = v(z.object({
    hotel_slug: z.string(), name: z.string().min(2), email: z.string().email().optional(),
    phone: z.string().min(6).optional(), password: z.string().min(6), nationality: z.string().optional(),
  }).refine((x) => x.email || x.phone, 'email ou téléphone requis'), req.body);
  const hotel = await hotelBySlug(b.hotel_slug);
  const u = await q(sb.from('users').insert({
    hotel_id: hotel.id, role: 'guest', name: b.name, email: b.email?.toLowerCase() ?? null, phone: b.phone ?? null,
    nationality: b.nationality ?? null, password_hash: await bcrypt.hash(b.password, 10),
  }).select().single());
  res.status(201).json(await issueSession(u));
}));

r.post('/auth/login', authLimiter, ah(async (req, res) => {
  const b = v(z.object({ hotel_slug: z.string().optional(), identifier: z.string(), password: z.string() }), req.body);
  let query = sb.from('users').select('*').eq('active', true);
  if (b.hotel_slug) query = query.eq('hotel_id', (await hotelBySlug(b.hotel_slug)).id);
  else query = query.is('hotel_id', null);
  const id = b.identifier.trim().toLowerCase();
  if (/[,()*]/.test(id)) throw bad(401, 'Identifiants incorrects');
  const rows = await q(query.or(`email.eq.${id},phone.eq.${b.identifier.trim()}`).limit(1));
  const u = rows[0];
  if (!u || !u.password_hash || !(await bcrypt.compare(b.password, u.password_hash))) throw bad(401, 'Identifiants incorrects');
  res.json(await issueSession(u));
}));

r.post('/auth/refresh', ah(async (req, res) => {
  const { refresh_token } = v(z.object({ refresh_token: z.string() }), req.body);
  const t = await q(sb.from('refresh_tokens').select('*').eq('token_hash', sha(refresh_token)).maybeSingle());
  if (!t || t.revoked || new Date(t.expires_at) < new Date()) throw bad(401, 'Session expirée');
  await q(sb.from('refresh_tokens').update({ revoked: true }).eq('id', t.id));
  const u = await q(sb.from('users').select('*').eq('id', t.user_id).single());
  res.json(await issueSession(u));
}));
r.post('/auth/logout', ah(async (req, res) => {
  if (req.body?.refresh_token) await sb.from('refresh_tokens').update({ revoked: true }).eq('token_hash', sha(req.body.refresh_token));
  res.json({ ok: true });
}));

// ── OTP SMS (comme DIFA) ───────────────────────────────────────────────────
r.post('/auth/otp/send', authLimiter, ah(async (req, res) => {
  const b = v(z.object({
    phone: z.string().min(8),
    hotel_slug: z.string().optional(),
    purpose: z.enum(['login', 'register']).default('login'),
  }), req.body);
  const phone = b.phone.trim();
  const code = generateOtpCode();
  await storeOtp(phone, code);
  const sent = await sendOtpSms(phone, code);
  const payload = { ok: true, expires_in: OTP_TTL_SECONDS, sms_sent: sent };
  if (OTP_DEBUG || !sent) payload.debug_code = code; // utile si Vonage absent / debug
  res.json(payload);
}));

r.post('/auth/otp/verify', authLimiter, ah(async (req, res) => {
  const b = v(z.object({
    phone: z.string().min(8),
    code: z.string().min(4).max(8),
    hotel_slug: z.string().optional(),
    name: z.string().min(2).optional(),
  }), req.body);
  const phone = b.phone.trim();
  if (!(await verifyAndConsumeOtp(phone, b.code))) throw bad(401, 'Code OTP invalide ou expiré');
  let hotelId = null;
  if (b.hotel_slug) hotelId = (await hotelBySlug(b.hotel_slug)).id;
  let query = sb.from('users').select('*').eq('active', true).eq('phone', phone);
  if (hotelId) query = query.eq('hotel_id', hotelId);
  else query = query.is('hotel_id', null);
  let rows = await q(query.limit(1));
  let u = rows[0];
  if (!u) {
    // Création compte invité à l'hôtel
    if (!hotelId) throw bad(400, 'hôtel requis pour créer un compte');
    u = await q(sb.from('users').insert({
      hotel_id: hotelId, role: 'guest', name: b.name || phone, phone, phone_verified: true,
      password_hash: await bcrypt.hash(crypto.randomBytes(24).toString('hex'), 10),
    }).select().single());
  } else {
    await q(sb.from('users').update({ phone_verified: true }).eq('id', u.id));
    u.phone_verified = true;
  }
  res.json(await issueSession(u));
}));

// ── Google Sign-In (id_token mobile, comme flux YAKA adapté Flutter) ───────
r.post('/auth/google', authLimiter, ah(async (req, res) => {
  const b = v(z.object({
    id_token: z.string().min(20),
    hotel_slug: z.string().optional(),
  }), req.body);
  const infoResp = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(b.id_token)}`);
  if (!infoResp.ok) throw bad(401, 'Jeton Google invalide');
  const g = await infoResp.json();
  if (GOOGLE_CLIENT_IDS.length && !GOOGLE_CLIENT_IDS.includes(g.aud)) {
    throw bad(401, 'Client Google non autorisé');
  }
  if (g.email_verified === 'false' || g.email_verified === false) throw bad(401, 'E-mail Google non vérifié');
  const googleId = String(g.sub || '');
  const email = String(g.email || '').toLowerCase();
  const name = g.name || (email ? email.split('@')[0] : 'Client Google');
  if (!googleId) throw bad(401, 'Profil Google invalide');

  let hotelId = null;
  if (b.hotel_slug) hotelId = (await hotelBySlug(b.hotel_slug)).id;

  // 1) par google_id
  let rows = await q(sb.from('users').select('*').eq('google_id', googleId).limit(1));
  let u = rows[0];
  // 2) par email même hôtel
  if (!u && email) {
    let q2 = sb.from('users').select('*').eq('email', email).eq('active', true);
    if (hotelId) q2 = q2.eq('hotel_id', hotelId);
    rows = await q(q2.limit(1));
    u = rows[0];
    if (u) await q(sb.from('users').update({ google_id: googleId }).eq('id', u.id));
  }
  if (!u) {
    if (!hotelId) throw bad(400, 'Choisissez un hôtel avant de vous connecter avec Google');
    u = await q(sb.from('users').insert({
      hotel_id: hotelId, role: 'guest', name, email: email || null, google_id: googleId,
      password_hash: await bcrypt.hash(crypto.randomBytes(24).toString('hex'), 10),
    }).select().single());
  }
  res.json(await issueSession(u));
}));


r.get('/me', auth(), ah(async (req, res) => {
  const u = await q(sb.from('users').select('id,hotel_id,role,name,email,phone,nationality,preferences').eq('id', req.user.id).single());
  res.json(u);
}));
r.patch('/me', auth(), ah(async (req, res) => {
  const b = v(z.object({
    name: z.string().min(2).optional(), phone: z.string().optional(), nationality: z.string().optional(),
    preferences: z.record(z.any()).optional(), fcm_token: z.string().optional(),
  }), req.body);
  const u = await q(sb.from('users').update(b).eq('id', req.user.id).select('id,hotel_id,role,name,email,phone,nationality,preferences').single());
  res.json(u);
}));

// ---- Hôtels (public)
r.get('/hotels', ah(async (_req, res) => {
  res.json(await q(sb.from('hotels').select('id,slug,name,logo_url,primary_color,currency').order('name')));
}));
r.get('/hotels/:slug', ah(async (req, res) => {
  const hotel = await hotelBySlug(req.params.slug);
  const { id, slug, name, logo_url, primary_color, currency, wifi_password, info, options, deposit_pct, cancel_free_hours, cancel_penalty_pct, allow_pay_at_hotel, payment_timeout_min } = hotel;
  res.json({ id, slug, name, logo_url, primary_color, currency, info, options, deposit_pct, cancel_free_hours, cancel_penalty_pct, allow_pay_at_hotel, payment_timeout_min, allow_card: hotel.allow_card, allow_mobile_money: hotel.allow_mobile_money, providers: enabledProviders(), pay_routes: routesFor(hotel), country: hotel.country ?? null });
}));
r.get('/hotels/:slug/reviews', ah(async (req, res) => {
  const h = await hotelBySlug(req.params.slug);
  const rows = await q(sb.from('reviews').select('rating,comment,created_at,users(name)').eq('hotel_id', h.id).eq('status', 'approved').order('created_at', { ascending: false }).limit(50));
  res.json(rows);
}));

const searchSchema = z.object({
  check_in: dateS, check_out: dateS,
  adults: z.coerce.number().int().min(1).max(10).default(1),
  children: z.coerce.number().int().min(0).max(10).default(0),
  promo: z.string().optional(),
});
r.get('/hotels/:slug/availability', ah(async (req, res) => {
  const p = v(searchSchema, req.query);
  if (p.check_in < today()) throw bad(400, 'Date d\'arrivée passée');
  const hotel = await hotelBySlug(req.params.slug);
  const [types, rates, promo] = await Promise.all([
    q(sb.from('room_types').select('*').eq('hotel_id', hotel.id).eq('active', true).order('base_price')),
    ratesFor(hotel.id, p.check_in, p.check_out), findPromo(hotel.id, p.promo, p.check_in),
  ]);
  const out = [];
  for (const t of types) {
    if (t.capacity_adults < p.adults || t.capacity_children < p.children) continue;
    // Cache Redis 20 s, invalidé à chaque réservation/annulation (compteur de version). La création, elle, revérifie toujours en base.
    const ver = (await kvGet(`avail_v:${t.id}`)) || 0;
    const left = await cached(`avail:${t.id}:${ver}:${p.check_in}:${p.check_out}`, 20,
      () => q(sb.rpc('available_count', { p_room_type: t.id, p_in: p.check_in, p_out: p.check_out })));
    if (left > 0) out.push({ ...t, available: left, quote: priceQuote(hotel, t, rates, promo, p.check_in, p.check_out, p.adults) });
  }
  res.json(out);
}));

const quoteSchema = z.object({
  hotel_slug: z.string(), room_type_id: z.string().uuid(), check_in: dateS, check_out: dateS,
  adults: z.number().int().min(1).default(1), children: z.number().int().min(0).default(0),
  options: z.array(z.string()).default([]), promo_code: z.string().optional(),
});
r.post('/quote', ah(async (req, res) => {
  const b = v(quoteSchema, req.body);
  const hotel = await hotelBySlug(b.hotel_slug);
  const rt = await q(sb.from('room_types').select('*').eq('id', b.room_type_id).eq('hotel_id', hotel.id).single());
  const promo = await findPromo(hotel.id, b.promo_code, b.check_in);
  res.json(priceQuote(hotel, rt, await ratesFor(hotel.id, b.check_in, b.check_out), promo, b.check_in, b.check_out, b.adults, b.options));
}));

// ---- Réservations
const bookingSchema = quoteSchema.extend({
  guest: z.object({ name: z.string().min(2), email: z.string().email().optional(), phone: z.string().optional() }).optional(),
  pay_at_hotel: z.boolean().default(false),
});
r.post('/bookings', optAuth, ah(async (req, res) => {
  const b = v(bookingSchema, req.body);
  const staff = req.user && req.user.role !== 'guest';
  const hotel = req.user?.hid ? await hotelById(req.user.hid) : await hotelBySlug(b.hotel_slug);
  if (req.user?.hid && req.user.hid !== hotel.id) throw bad(403, 'Hôtel incorrect');
  let guest = b.guest;
  if (req.user && !staff) {
    const u = await q(sb.from('users').select('name,email,phone').eq('id', req.user.id).single());
    guest = { name: u.name, email: u.email, phone: u.phone };
  }
  if (!guest || (!guest.email && !guest.phone)) throw bad(400, 'Coordonnées du client requises (e-mail ou téléphone)');
  if (b.check_in < today()) throw bad(400, 'Date d\'arrivée passée');
  const rt = await q(sb.from('room_types').select('*').eq('id', b.room_type_id).eq('hotel_id', hotel.id).single());
  if (rt.capacity_adults < b.adults || rt.capacity_children < b.children) throw bad(400, 'Capacité dépassée');
  const promo = await findPromo(hotel.id, b.promo_code, b.check_in);
  const qt = priceQuote(hotel, rt, await ratesFor(hotel.id, b.check_in, b.check_out), promo, b.check_in, b.check_out, b.adults, b.options);
  const hotelPay = (b.pay_at_hotel && hotel.allow_pay_at_hotel) || staff;
  const booking = one(await q(sb.rpc('create_booking', {
    p: {
      hotel_id: hotel.id, user_id: req.user && !staff ? req.user.id : '', room_type_id: rt.id,
      guest_name: guest.name, guest_email: guest.email?.toLowerCase() ?? null, guest_phone: guest.phone ?? null,
      check_in: b.check_in, check_out: b.check_out, adults: b.adults, children: b.children,
      options: qt.options, nights: qt.nights, subtotal: qt.subtotal, vat: qt.vat, tourist_tax: qt.tourist_tax, total: qt.total,
      promo_code: promo?.code ?? '', source: staff ? 'reception' : 'app',
      status: hotelPay ? 'confirmed' : 'pending',
      expires_at: hotelPay ? '' : new Date(Date.now() + hotel.payment_timeout_min * 60_000).toISOString(),
    },
  })));
  if (promo) await sb.from('promos').update({ uses: promo.uses + 1 }).eq('id', promo.id);
  await bumpAvail(rt.id);
  if (booking.status === 'pending') await scheduleExpire(booking);   // annulation automatique si non payée
  await audit(req, 'booking_create', 'booking', booking.id, { hotel_id: hotel.id });
  emitHotel(hotel.id, 'booking:new', { id: booking.id, code: booking.code });
  await notify(guest, 'Réservation enregistrée', `Code ${booking.code}`);
  res.status(201).json({ ...booking, quote: qt });
}));

r.get('/bookings/mine', auth(), ah(async (req, res) => {
  res.json(await q(sb.from('bookings').select('*, room_types(name,photos)').eq('user_id', req.user.id).order('created_at', { ascending: false })));
}));

// Accès à une réservation : propriétaire, personnel de l'hôtel, ou invité anonyme (e-mail)
async function bookingAccess(req, id, email) {
  const b = await q(sb.from('bookings').select('*').eq('id', id).single());
  const isStaff = req.user && req.user.role !== 'guest' && req.user.hid === b.hotel_id;
  const isOwner = req.user && b.user_id === req.user.id;
  const isAnon = !req.user && email && b.guest_email && b.guest_email === String(email).toLowerCase();
  if (!isStaff && !isOwner && !isAnon) throw bad(403, 'Accès refusé');
  return { b, isStaff };
}
r.get('/bookings/:id', optAuth, ah(async (req, res) => {
  const { b } = await bookingAccess(req, req.params.id, req.query.email);
  res.json(b);
}));

r.post('/bookings/:id/cancel', optAuth, ah(async (req, res) => {
  const { b, isStaff } = await bookingAccess(req, req.params.id, req.body?.email);
  if (!['pending', 'confirmed'].includes(b.status)) throw bad(409, 'Réservation non annulable');
  const hotel = await hotelById(b.hotel_id);
  const hours = (Date.parse(`${b.check_in}T14:00:00Z`) - Date.now()) / 36e5;
  const penalty = isStaff || hours >= hotel.cancel_free_hours ? 0 : round(Number(b.total) * Number(hotel.cancel_penalty_pct) / 100);
  const paid = await paidTotal(b.hotel_id, { booking_id: b.id });
  const refund = Math.max(0, paid - penalty);
  await q(sb.from('bookings').update({ status: 'cancelled', expires_at: null }).eq('id', b.id));
  await bumpAvail(b.room_type_id);
  if (refund > 0) {
    await q(sb.from('payments').insert({ hotel_id: b.hotel_id, booking_id: b.id, user_id: b.user_id, amount: refund, kind: 'refund', status: 'succeeded', method: 'refund' }));
    await audit(req, 'refund', 'booking', b.id, { amount: refund, hotel_id: b.hotel_id });
  }
  emitHotel(b.hotel_id, 'booking:update', { id: b.id, status: 'cancelled' });
  res.json({ status: 'cancelled', penalty, refund });
}));

r.post('/bookings/:id/modify', optAuth, ah(async (req, res) => {
  const body = v(z.object({ check_in: dateS, check_out: dateS, email: z.string().optional() }), req.body);
  const { b } = await bookingAccess(req, req.params.id, body.email);
  if (!['pending', 'confirmed'].includes(b.status)) throw bad(409, 'Réservation non modifiable');
  const hotel = await hotelById(b.hotel_id);
  const rt = await q(sb.from('room_types').select('*').eq('id', b.room_type_id).single());
  const promo = b.promo_code ? await q(sb.from('promos').select('*').eq('hotel_id', b.hotel_id).ilike('code', b.promo_code).maybeSingle()) : null;
  const qt = priceQuote(hotel, rt, await ratesFor(b.hotel_id, body.check_in, body.check_out), promo, body.check_in, body.check_out, b.adults, (b.options || []).map((o) => o.id));
  const nb = one(await q(sb.rpc('modify_booking', {
    p_id: b.id, p_hotel: b.hotel_id, p_in: body.check_in, p_out: body.check_out, p_nights: qt.nights,
    p_subtotal: qt.subtotal, p_vat: qt.vat, p_tourist: qt.tourist_tax, p_total: qt.total,
  })));
  await bumpAvail(b.room_type_id);
  await audit(req, 'booking_modify', 'booking', b.id, { hotel_id: b.hotel_id });
  res.json({ ...nb, quote: qt });
}));

// Pré-enregistrement : pièce d'identité chiffrée (AES-256-GCM) + signature
r.post('/bookings/:id/precheckin', auth('guest'), ah(async (req, res) => {
  const body = v(z.object({ id_doc: z.string().min(50), signature: z.string().min(50), eta: z.string().optional(), full_name: z.string().optional() }), req.body);
  const { b } = await bookingAccess(req, req.params.id);
  if (b.status !== 'confirmed') throw bad(409, 'Réservation non confirmée');
  const base = `${b.hotel_id}/${b.id}`;
  const up = async (name, data) => {
    const { error } = await sb.storage.from('private').upload(`${base}/${name}.bin`, encrypt(b64(data)), { upsert: true, contentType: 'application/octet-stream' });
    if (error) throw bad(500, 'Échec du stockage sécurisé');
  };
  await up('id', body.id_doc); await up('signature', body.signature);
  await q(sb.from('bookings').update({ precheckin: { id_doc_path: `${base}/id.bin`, signature_path: `${base}/signature.bin`, eta: body.eta ?? null, signed_at: new Date().toISOString(), full_name: body.full_name ?? null } }).eq('id', b.id));
  await audit(req, 'precheckin', 'booking', b.id, { hotel_id: b.hotel_id });
  emitHotel(b.hotel_id, 'booking:update', { id: b.id, precheckin: true });
  res.json({ ok: true });
}));

r.get('/staff/bookings', auth(...FRONT), ah(async (req, res) => {
  const p = v(z.object({ scope: z.enum(['arrivals', 'departures', 'upcoming', 'all']).default('arrivals'), date: dateS.default(today()) }), req.query);
  let query = sb.from('bookings').select('*, room_types(name)').eq('hotel_id', req.user.hid);
  if (p.scope === 'arrivals') query = query.eq('check_in', p.date).in('status', ['confirmed', 'pending']);
  else if (p.scope === 'departures') query = query.eq('check_out', p.date).eq('status', 'checked_in');
  else if (p.scope === 'upcoming') query = query.gte('check_in', p.date).in('status', ['confirmed', 'pending']);
  res.json(await q(query.order('check_in').limit(200)));
}));

// ---- Paiements
r.post('/payments/initiate', optAuth, ah(async (req, res) => {
  const b = v(z.object({
    booking_id: z.string().uuid().optional(), stay_id: z.string().uuid().optional(),
    amount: z.number().positive().optional(), provider: z.enum(['flutterwave', 'paystack', 'paydunya', 'mock']),
    channel: z.enum(['card', 'mobile_money']).optional(), email: z.string().optional(),
  }).refine((x) => x.booking_id || x.stay_id, 'booking_id ou stay_id requis'), req.body);
  if (!PROVIDERS[b.provider]()) throw bad(400, 'Moyen de paiement non disponible');
  let hid, userId, due, booking_id = null, stay_id = null, payer;
  if (b.stay_id) {
    const s = await q(sb.from('stays').select('*').eq('id', b.stay_id).single());
    if (!req.user || (s.user_id !== req.user.id && !(req.user.role !== 'guest' && req.user.hid === s.hotel_id))) throw bad(403, 'Accès refusé');
    hid = s.hotel_id; userId = s.user_id; stay_id = s.id; due = (await folio(s)).balance;
    payer = s.user_id ? await q(sb.from('users').select('name,email,phone').eq('id', s.user_id).single()) : {};
  } else {
    const { b: bk } = await bookingAccess(req, b.booking_id, b.email);
    if (!['pending', 'confirmed'].includes(bk.status)) throw bad(409, 'Réservation non payable');
    hid = bk.hotel_id; userId = bk.user_id; booking_id = bk.id;
    due = Number(bk.total) - (await paidTotal(hid, { booking_id }));
    payer = { name: bk.guest_name, email: bk.guest_email, phone: bk.guest_phone };
  }
  if (due <= 0) throw bad(409, 'Rien à payer');
  const amount = b.amount ?? due;
  if (amount > due) throw bad(400, 'Montant supérieur au solde');
  const hotel = await hotelById(hid);
  let channel = null;
  if (b.provider !== 'mock') {
    if (!hotel.allow_card && !hotel.allow_mobile_money) throw bad(400, 'Aucun moyen de paiement en ligne n\'est activé');
    if (b.channel && !channelAllowed(b.channel, hotel)) throw bad(400, b.channel === 'card' ? 'Le paiement par carte bancaire n\'est pas activé' : 'Le paiement par Mobile Money n\'est pas activé');
    // la passerelle et le moyen doivent exister dans le pays de l'hôtel
    const chans = routesFor(hotel)[b.provider];
    if (!chans) throw bad(400, 'Cette passerelle n\'est pas disponible dans le pays de l\'hôtel');
    channel = b.channel ?? chans[0];
    if (!chans.includes(channel)) throw bad(400, 'Ce moyen de paiement n\'est pas disponible avec cette passerelle dans le pays de l\'hôtel');
  }
  const p = await q(sb.from('payments').insert({ hotel_id: hid, booking_id, stay_id, user_id: userId, amount, method: b.provider, provider: b.provider, channel }).select().single());
  payer.email = payer.email || `client-${p.id.slice(0, 8)}@${PAYMENT_EMAIL_DOMAIN || 'example.com'}`;
  payer.hotel = hotel.name;
  try {
    const checkout_url = await createCheckout(p, payer, hotel);
    await schedulePaymentCheck(p);
    res.status(201).json({ payment_id: p.id, checkout_url, amount });
  } catch (e) {
    await sb.from('payments').update({ status: 'failed' }).eq('id', p.id);
    throw e;
  }
}));
r.get('/payments/:id/status', ah(async (req, res) => {
  if (!UUID.test(req.params.id)) throw bad(404, 'Introuvable');
  // Si le webhook tarde, on interroge la passerelle (au plus une fois toutes les 4 s par paiement)
  if (!(await kvGet(`vchk:${req.params.id}`))) { await kvSet(`vchk:${req.params.id}`, 1, 4); await reconcilePayment(req.params.id); }
  res.json(await q(sb.from('payments').select('status,amount').eq('id', req.params.id).single()));
}));
r.post('/payments/counter', auth(...FRONT), ah(async (req, res) => {
  const b = v(z.object({ stay_id: z.string().uuid().optional(), booking_id: z.string().uuid().optional(), amount: z.number().positive() }), req.body);
  const row = { hotel_id: req.user.hid, amount: b.amount, method: 'counter', status: 'pending' };
  if (b.stay_id) { await q(sb.from('stays').select('id').eq('id', b.stay_id).eq('hotel_id', req.user.hid).single()); row.stay_id = b.stay_id; }
  else if (b.booking_id) { await q(sb.from('bookings').select('id').eq('id', b.booking_id).eq('hotel_id', req.user.hid).single()); row.booking_id = b.booking_id; }
  else throw bad(400, 'stay_id ou booking_id requis');
  const p = await q(sb.from('payments').insert(row).select().single());
  await settlePayment(p.id, true);
  await audit(req, 'counter_payment', 'payment', p.id, { amount: b.amount });
  res.status(201).json({ ok: true, payment_id: p.id });
}));
r.post('/payments/:id/refund', auth(...FRONT), ah(async (req, res) => {
  const { amount } = v(z.object({ amount: z.number().positive().optional() }), req.body);
  const p = await q(sb.from('payments').select('*').eq('id', req.params.id).eq('hotel_id', req.user.hid).single());
  if (p.status !== 'succeeded' || p.kind !== 'payment') throw bad(409, 'Paiement non remboursable');
  const amt = amount ?? p.amount;
  if (amt > p.amount) throw bad(400, 'Montant supérieur au paiement');
  await q(sb.from('payments').insert({ hotel_id: p.hotel_id, booking_id: p.booking_id, stay_id: p.stay_id, user_id: p.user_id, amount: amt, kind: 'refund', status: 'succeeded', method: p.method }));
  await audit(req, 'refund', 'payment', p.id, { amount: amt });
  res.json({ ok: true });
}));

// Page de paiement de démonstration (désactivée en mode live)
app.get('/pay/mock/:id', ah(async (req, res) => {
  if (PAYMENT_MOCK !== 'true') return res.status(404).end();
  const p = await q(sb.from('payments').select('id,amount,status').eq('id', req.params.id).single());
  res.type('html').send(`<!doctype html><meta name=viewport content="width=device-width,initial-scale=1"><title>Paiement</title>
<body style="font-family:sans-serif;text-align:center;padding:40px"><h2>Paiement de démonstration</h2>
<p>Montant : <b>${Number(p.amount)}</b></p>
${p.status === 'pending' ? `<form method=post action="/pay/mock/${p.id}/confirm"><button style="font-size:18px;padding:12px 28px">Confirmer le paiement</button></form>` : `<p>Statut : ${p.status}</p>`}</body>`);
}));
app.post('/pay/mock/:id/confirm', ah(async (req, res) => {
  if (PAYMENT_MOCK !== 'true') return res.status(404).end();
  await settlePayment(req.params.id, true);
  res.type('html').send('<!doctype html><meta name=viewport content="width=device-width,initial-scale=1"><body style="font-family:sans-serif;text-align:center;padding:40px"><h2>Paiement confirmé ✔</h2><p>Vous pouvez retourner dans l\'application.</p></body>');
}));

// Page de retour après paiement chez Flutterwave / Paystack (10 langues, selon le navigateur)
const RET = {
  fr: ['Paiement confirmé ✔', 'Paiement échoué', 'Paiement en cours de vérification…', 'Vous pouvez retourner dans l\'application.'],
  en: ['Payment confirmed ✔', 'Payment failed', 'Checking your payment…', 'You can go back to the app.'],
  es: ['Pago confirmado ✔', 'Pago fallido', 'Verificando el pago…', 'Puede volver a la aplicación.'],
  pt: ['Pagamento confirmado ✔', 'Pagamento falhou', 'Verificando o pagamento…', 'Pode voltar ao aplicativo.'],
  ar: ['تم تأكيد الدفع ✔', 'فشلت عملية الدفع', 'جارٍ التحقق من الدفع…', 'يمكنك العودة إلى التطبيق.'],
  zh: ['支付已确认 ✔', '支付失败', '正在验证支付…', '您可以返回应用。'],
  ru: ['Платёж подтверждён ✔', 'Платёж не прошёл', 'Проверяем платёж…', 'Можно вернуться в приложение.'],
  it: ['Pagamento confermato ✔', 'Pagamento non riuscito', 'Verifica del pagamento in corso…', 'Puoi tornare all\'app.'],
  de: ['Zahlung bestätigt ✔', 'Zahlung fehlgeschlagen', 'Zahlung wird geprüft…', 'Sie können zur App zurückkehren.'],
  hi: ['भुगतान की पुष्टि हो गई ✔', 'भुगतान विफल रहा', 'भुगतान की जाँच हो रही है…', 'आप ऐप पर वापस जा सकते हैं।'],
};
app.get('/pay/return', ah(async (req, res) => {
  const ref = String(req.query.ref || '');
  if (!UUID.test(ref)) return res.status(404).end();
  await reconcilePayment(ref);
  const p = await q(sb.from('payments').select('status').eq('id', ref).single());
  const lang = req.acceptsLanguages(Object.keys(RET)) || 'fr';
  const m = RET[lang];
  const msg = p.status === 'succeeded' ? m[0] : p.status === 'failed' ? m[1] : m[2];
  res.type('html').send(`<!doctype html><html lang="${lang}" dir="${lang === 'ar' ? 'rtl' : 'ltr'}"><meta charset="utf-8"><meta name=viewport content="width=device-width,initial-scale=1"><body style="font-family:sans-serif;text-align:center;padding:40px"><h2>${msg}</h2><p>${m[3]}</p></body></html>`);
}));

// ---- Séjours : enregistrement / départ
r.post('/stays/checkin', auth(...FRONT), ah(async (req, res) => {
  const { code, room_id } = v(z.object({ code: z.string(), room_id: z.string().uuid().optional() }), req.body);
  const b = await q(sb.from('bookings').select('*, room_types(name)').eq('hotel_id', req.user.hid).ilike('code', code.trim()).single());
  if (b.status !== 'confirmed') throw bad(409, b.status === 'pending' ? 'Réservation non payée / non confirmée' : 'Réservation non confirmée');
  let query = sb.from('rooms').select('*').eq('hotel_id', b.hotel_id).eq('room_type_id', b.room_type_id).eq('status', 'clean').eq('active', true);
  if (room_id) query = query.eq('id', room_id);
  const rooms = await q(query.order('number').limit(1));
  if (!rooms.length) throw bad(409, 'Aucune chambre propre et prête pour ce type');
  const room = rooms[0];
  const stay = await q(sb.from('stays').insert({
    hotel_id: b.hotel_id, booking_id: b.id, user_id: b.user_id, room_id: room.id, id_doc_path: b.precheckin?.id_doc_path ?? null,
  }).select().single());
  const items = [
    { kind: 'room', description: `Séjour ${b.room_types.name} - ${b.nights} nuit(s) (${b.check_in} → ${b.check_out})`, amount: b.subtotal },
    { kind: 'tax', description: 'TVA', amount: b.vat },
    { kind: 'tourist_tax', description: 'Taxe de séjour', amount: b.tourist_tax },
  ].map((i) => ({ ...i, hotel_id: b.hotel_id, stay_id: stay.id, qty: 1, unit_price: i.amount }));
  await q(sb.from('folio_items').insert(items));
  await q(sb.from('rooms').update({ status: 'occupied' }).eq('id', room.id));
  await q(sb.from('bookings').update({ status: 'checked_in' }).eq('id', b.id));
  await audit(req, 'checkin', 'stay', stay.id);
  emitHotel(b.hotel_id, 'room:update', { id: room.id, status: 'occupied' });
  emitUser(b.user_id, 'stay:update', { id: stay.id });
  res.status(201).json({ stay, room });
}));

r.get('/stays/current', auth('guest'), ah(async (req, res) => {
  const s = (await q(sb.from('stays').select('*, rooms(number,floor), bookings(code,check_in,check_out,total,nights)').eq('user_id', req.user.id).eq('status', 'active').limit(1)))[0];
  if (!s) return res.json(null);
  res.json({ ...s, folio: await folio(s) });
}));
r.get('/stays/active', auth(...FRONT), ah(async (req, res) => {
  const rows = await q(sb.from('stays').select('*, rooms(number), bookings(code,check_out,guest_name), users(name)').eq('hotel_id', req.user.hid).eq('status', 'active').order('check_in_at'));
  const out = [];
  for (const s of rows) out.push({ ...s, balance: (await folio(s)).balance });
  res.json(out);
}));
r.get('/stays/:id/id-doc', auth(...FRONT), ah(async (req, res) => {
  const s = await q(sb.from('stays').select('id_doc_path').eq('id', req.params.id).eq('hotel_id', req.user.hid).single());
  if (!s.id_doc_path) throw bad(404, 'Aucune pièce d\'identité');
  const { data, error } = await sb.storage.from('private').download(s.id_doc_path);
  if (error) throw bad(500, 'Lecture impossible');
  await audit(req, 'id_doc_access', 'stay', req.params.id);
  res.type('image/jpeg').send(decrypt(Buffer.from(await data.arrayBuffer())));
}));

async function stayAccess(req, id) {
  const s = await q(sb.from('stays').select('*').eq('id', id).single());
  const staff = req.user.role !== 'guest' && req.user.hid === s.hotel_id;
  if (!staff && s.user_id !== req.user.id) throw bad(403, 'Accès refusé');
  return { s, staff };
}
r.post('/stays/:id/checkout-request', auth('guest'), ah(async (req, res) => {
  const { s } = await stayAccess(req, req.params.id);
  await q(sb.from('stays').update({ checkout_requested: true }).eq('id', s.id));
  emitHotel(s.hotel_id, 'stay:checkout_requested', { id: s.id });
  res.json({ ok: true });
}));
r.post('/stays/:id/late-checkout', auth('guest'), ah(async (req, res) => {
  const { time } = v(z.object({ time: z.string().max(10) }), req.body);
  const { s } = await stayAccess(req, req.params.id);
  await q(sb.from('stays').update({ late_checkout: { time, status: 'requested' } }).eq('id', s.id));
  emitHotel(s.hotel_id, 'stay:late_checkout', { id: s.id, time });
  res.json({ ok: true });
}));
r.patch('/stays/:id/late-checkout', auth(...FRONT), ah(async (req, res) => {
  const { accept, fee } = v(z.object({ accept: z.boolean(), fee: z.number().min(0).default(0) }), req.body);
  const s = await q(sb.from('stays').select('*').eq('id', req.params.id).eq('hotel_id', req.user.hid).single());
  const lc = { ...(s.late_checkout || {}), status: accept ? 'accepted' : 'refused', fee };
  await q(sb.from('stays').update({ late_checkout: lc }).eq('id', s.id));
  if (accept && fee > 0) await q(sb.from('folio_items').insert({ hotel_id: s.hotel_id, stay_id: s.id, kind: 'late_checkout', description: `Départ tardif (${lc.time})`, amount: fee, unit_price: fee }));
  emitUser(s.user_id, 'stay:update', { id: s.id });
  res.json(lc);
}));

// Départ : le client (solde nul) ou la réception (avec encaissement possible)
r.post('/stays/:id/checkout', auth(), ah(async (req, res) => {
  const { settle } = v(z.object({ settle: z.enum(['counter']).optional() }), req.body || {});
  const { s, staff } = await stayAccess(req, req.params.id);
  if (s.status !== 'active') throw bad(409, 'Séjour déjà clôturé');
  let f = await folio(s);
  if (f.balance > 0) {
    if (staff && settle === 'counter') {
      const p = await q(sb.from('payments').insert({ hotel_id: s.hotel_id, stay_id: s.id, user_id: s.user_id, amount: f.balance, method: 'counter' }).select().single());
      await settlePayment(p.id, true);
      f = await folio(s);
    } else throw bad(402, 'Solde à régler');
  }
  const hotel = await hotelById(s.hotel_id);
  const number = await q(sb.rpc('next_invoice_number', { p_prefix: 'INV' }));
  const inv = await q(sb.from('invoices').insert({
    hotel_id: s.hotel_id, stay_id: s.id, number, type: 'invoice', total: f.total,
    items: f.items.map((i) => ({ description: i.description, amount: Number(i.amount), kind: i.kind })),
  }).select().single());
  await q(sb.from('stays').update({ status: 'closed', check_out_at: new Date().toISOString(), checkout_requested: false }).eq('id', s.id));
  await q(sb.from('bookings').update({ status: 'checked_out' }).eq('id', s.booking_id));
  await q(sb.from('rooms').update({ status: 'dirty' }).eq('id', s.room_id));
  await createCleaningTask(s.hotel_id, s.room_id, 'Nettoyage après départ');
  if (s.user_id) {
    const pts = Math.floor((f.total / 1000) * Number(hotel.points_per_1000));
    if (pts > 0) await q(sb.from('loyalty_transactions').insert({ hotel_id: s.hotel_id, user_id: s.user_id, points: pts, reason: 'Séjour' }));
  }
  await audit(req, 'checkout', 'stay', s.id);
  emitHotel(s.hotel_id, 'room:update', { id: s.room_id, status: 'dirty' });
  res.json({ ok: true, invoice: inv });
}));

async function createCleaningTask(hid, roomId, title, requestId = null, kind = 'cleaning', photo = null) {
  const role = kind === 'cleaning' ? 'housekeeping' : 'maintenance';
  const staff = await q(sb.from('users').select('id').eq('hotel_id', hid).eq('role', role).eq('active', true));
  let assigned = null;
  if (staff.length) {
    const open = await q(sb.from('tasks').select('assigned_to').eq('hotel_id', hid).neq('status', 'done').in('assigned_to', staff.map((x) => x.id)));
    const count = Object.fromEntries(staff.map((x) => [x.id, 0]));
    open.forEach((t) => { count[t.assigned_to]++; });
    assigned = Object.entries(count).sort((a, b) => a[1] - b[1])[0][0];
  }
  const t = await q(sb.from('tasks').insert({ hotel_id: hid, room_id: roomId, kind, title, request_id: requestId, assigned_to: assigned, photo_before: photo }).select().single());
  emitHotel(hid, 'task:new', { id: t.id });
  return t;
}

// ---- Factures
r.get('/invoices/mine', auth('guest'), ah(async (req, res) => {
  const stays = await q(sb.from('stays').select('id').eq('user_id', req.user.id));
  if (!stays.length) return res.json([]);
  res.json(await q(sb.from('invoices').select('id,number,type,total,created_at').in('stay_id', stays.map((s) => s.id)).order('created_at', { ascending: false })));
}));
r.get('/invoices/:id/link', auth(), ah(async (req, res) => {
  const inv = await q(sb.from('invoices').select('id,stay_id,hotel_id').eq('id', req.params.id).single());
  await stayAccess(req, inv.stay_id);
  const t = jwt.sign({ purpose: 'invoice', inv: inv.id }, JWT_SECRET, { expiresIn: '10m' });
  res.json({ url: `${PUBLIC_URL}/api/v1/invoices/${inv.id}/pdf?t=${t}` });
}));
r.get('/invoices/:id/pdf', ah(async (req, res) => {
  try {
    const d = jwt.verify(String(req.query.t || ''), JWT_SECRET);
    if (d.purpose !== 'invoice' || d.inv !== req.params.id) throw new Error();
  } catch { throw bad(401, 'Lien expiré'); }
  const inv = await q(sb.from('invoices').select('*, stays(bookings(guest_name,code))').eq('id', req.params.id).single());
  const hotel = await hotelById(inv.hotel_id);
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `inline; filename="${inv.number}.pdf"`);
  const doc = new PDFDocument({ margin: 50 });
  doc.pipe(res);
  doc.fontSize(22).text(hotel.name);
  doc.moveDown(0.3).fontSize(12).text(inv.type === 'credit_note' ? 'AVOIR' : 'FACTURE', { continued: true }).text(`  ${inv.number}`);
  doc.text(`Date : ${new Date(inv.created_at).toLocaleDateString('fr-FR')}`);
  const bk = inv.stays?.bookings;
  if (bk) doc.text(`Client : ${bk.guest_name ?? ''}   Réservation : ${bk.code}`);
  doc.moveDown();
  inv.items.forEach((i) => doc.text(`${i.description}`, { continued: true }).text(`   ${Number(i.amount).toLocaleString('fr-FR')} ${hotel.currency}`, { align: 'right' }));
  doc.moveDown().fontSize(14).text(`TOTAL : ${Number(inv.total).toLocaleString('fr-FR')} ${hotel.currency}`, { align: 'right' });
  doc.end();
}));
// Une facture émise n'est jamais modifiée : correction par avoir
r.post('/invoices/:id/credit-note', auth(...MGR), ah(async (req, res) => {
  const { reason } = v(z.object({ reason: z.string().min(3) }), req.body);
  const inv = await q(sb.from('invoices').select('*').eq('id', req.params.id).eq('hotel_id', req.user.hid).single());
  if (inv.type !== 'invoice') throw bad(409, 'Avoir impossible sur ce document');
  const number = await q(sb.rpc('next_invoice_number', { p_prefix: 'CN' }));
  const cn = await q(sb.from('invoices').insert({
    hotel_id: inv.hotel_id, stay_id: inv.stay_id, number, type: 'credit_note', ref_invoice_id: inv.id, total: -inv.total,
    items: inv.items.map((i) => ({ ...i, amount: -i.amount, description: `Avoir : ${i.description}` })),
  }).select().single());
  await audit(req, 'credit_note', 'invoice', inv.id, { reason });
  res.status(201).json(cn);
}));

// ---- Room service, demandes, chat
r.get('/menu', auth(), ah(async (req, res) => {
  res.json(await q(sb.from('menu_items').select('*').eq('hotel_id', req.user.hid).eq('available', true).order('category').order('name')));
}));
async function activeStay(req) {
  const s = (await q(sb.from('stays').select('*, rooms(number)').eq('user_id', req.user.id).eq('status', 'active').limit(1)))[0];
  if (!s) throw bad(409, 'Aucun séjour en cours');
  return s;
}
r.post('/orders', auth('guest'), ah(async (req, res) => {
  const b = v(z.object({ items: z.array(z.object({ id: z.string().uuid(), qty: z.number().int().min(1).max(20) })).min(1), notes: z.string().max(300).optional() }), req.body);
  const s = await activeStay(req);
  const menu = await q(sb.from('menu_items').select('*').eq('hotel_id', s.hotel_id).eq('available', true).in('id', b.items.map((i) => i.id)));
  const lines = b.items.map((i) => {
    const m = menu.find((x) => x.id === i.id);
    if (!m) throw bad(400, 'Article indisponible');
    return { id: m.id, name: m.name, qty: i.qty, price: Number(m.price) };
  });
  const total = lines.reduce((t, l) => t + l.qty * l.price, 0);
  const o = await q(sb.from('orders').insert({ hotel_id: s.hotel_id, stay_id: s.id, user_id: req.user.id, room_number: s.rooms.number, items: lines, total, notes: b.notes ?? null }).select().single());
  await q(sb.from('folio_items').insert({ hotel_id: s.hotel_id, stay_id: s.id, kind: 'room_service', description: `Room service #${o.id.slice(0, 6)}`, amount: total, unit_price: total, ref_id: o.id }));
  emitHotel(s.hotel_id, 'order:new', o);
  res.status(201).json(o);
}));
r.get('/orders/mine', auth('guest'), ah(async (req, res) => {
  res.json(await q(sb.from('orders').select('*').eq('user_id', req.user.id).order('created_at', { ascending: false }).limit(30)));
}));
r.get('/orders/active', auth('kitchen', ...FRONT), ah(async (req, res) => {
  res.json(await q(sb.from('orders').select('*').eq('hotel_id', req.user.hid).in('status', ['received', 'preparing', 'on_the_way']).order('created_at')));
}));
r.patch('/orders/:id/status', auth('kitchen', ...FRONT), ah(async (req, res) => {
  const { status } = v(z.object({ status: z.enum(['preparing', 'on_the_way', 'delivered', 'cancelled']) }), req.body);
  const o = await q(sb.from('orders').update({ status }).eq('id', req.params.id).eq('hotel_id', req.user.hid).select().single());
  if (status === 'cancelled') await sb.from('folio_items').delete().eq('ref_id', o.id);
  emitUser(o.user_id, 'order:update', o);
  res.json(o);
}));

const REQ_TYPES = ['housekeeping', 'towels', 'pillow', 'maintenance', 'spa', 'restaurant', 'shuttle'];
r.post('/requests', auth('guest'), ah(async (req, res) => {
  const b = v(z.object({ type: z.enum(REQ_TYPES), note: z.string().max(500).optional(), photo: z.string().optional(), scheduled_at: z.string().datetime().optional() }), req.body);
  const s = await activeStay(req);
  const photo_url = b.photo ? await uploadPhoto(s.hotel_id, b.photo) : null;
  const rq = await q(sb.from('service_requests').insert({ hotel_id: s.hotel_id, stay_id: s.id, user_id: req.user.id, room_number: s.rooms.number, type: b.type, note: b.note ?? null, photo_url, scheduled_at: b.scheduled_at ?? null }).select().single());
  if (rq.scheduled_at) await scheduleReminder(rq);   // rappel 30 min avant (spa, restaurant, navette)
  if (['housekeeping', 'towels', 'pillow'].includes(b.type)) await createCleaningTask(s.hotel_id, s.room_id, `Chambre ${s.rooms.number} : ${b.type} ${b.note ?? ''}`.trim(), rq.id);
  if (b.type === 'maintenance') await createCleaningTask(s.hotel_id, s.room_id, `Chambre ${s.rooms.number} : panne ${b.note ?? ''}`.trim(), rq.id, 'maintenance', photo_url);
  emitHotel(s.hotel_id, 'request:new', rq);
  res.status(201).json(rq);
}));
r.get('/requests/mine', auth('guest'), ah(async (req, res) => {
  res.json(await q(sb.from('service_requests').select('*').eq('user_id', req.user.id).order('created_at', { ascending: false }).limit(30)));
}));
r.get('/requests/active', auth(...FRONT), ah(async (req, res) => {
  res.json(await q(sb.from('service_requests').select('*').eq('hotel_id', req.user.hid).in('status', ['open', 'in_progress']).order('created_at')));
}));
r.patch('/requests/:id', auth(...FRONT), ah(async (req, res) => {
  const { status } = v(z.object({ status: z.enum(['in_progress', 'done', 'cancelled']) }), req.body);
  const rq = await q(sb.from('service_requests').update({ status }).eq('id', req.params.id).eq('hotel_id', req.user.hid).select().single());
  emitUser(rq.user_id, 'request:update', rq);
  res.json(rq);
}));

// Chat + assistant IA
async function assistantReply(hotel, text) {
  const info = hotel.info || {};
  if (!GROQ_API_KEYS.length) {
    return 'Un réceptionniste vous répondra sous peu.';
  }
  try {
    const system = `Tu es l'assistant de l'hôtel ${hotel.name}. Réponds brièvement dans la langue du client. Infos : Wi-Fi ${hotel.wifi_password ?? 'demander à la réception'}, petit-déjeuner ${info.breakfast ?? 'à la réception'}, restaurant ${info.restaurant ?? 'à la réception'}, arrivée ${info.checkin ?? ''}, départ ${info.checkout ?? ''}. Tu peux recommander des lieux à proximité. Si la demande exige un humain (réclamation, paiement, problème précis), réponds exactement HANDOFF.`;
    const reply = await callGroqWithRotation([
      { role: 'system', content: system },
      { role: 'user', content: String(text || '').slice(0, 2000) },
    ]);
    return reply.includes('HANDOFF') ? null : reply;
  } catch (e) {
    log('assistant error', e.message);
    return 'Un réceptionniste vous répondra sous peu.';
  }
}
r.get('/chat', auth('guest'), ah(async (req, res) => {
  res.json(await q(sb.from('chat_messages').select('*').eq('guest_id', req.user.id).order('created_at').limit(200)));
}));
r.post('/chat', auth('guest'), ah(async (req, res) => {
  const { body } = v(z.object({ body: z.string().min(1).max(1000) }), req.body);
  const hid = req.user.hid;
  await q(sb.from('chat_messages').insert({ hotel_id: hid, guest_id: req.user.id, sender: 'guest', body }));
  emitHotel(hid, 'chat:new', { guest_id: req.user.id });
  const reply = await assistantReply(await hotelById(hid), body);
  const msgs = reply
    ? await q(sb.from('chat_messages').insert({ hotel_id: hid, guest_id: req.user.id, sender: 'assistant', body: reply }).select())
    : [];
  res.status(201).json({ handoff: !reply, reply: msgs[0] ?? null });
}));
r.get('/chat/threads', auth(...FRONT), ah(async (req, res) => {
  const rows = await q(sb.from('chat_messages').select('*, users:guest_id(name)').eq('hotel_id', req.user.hid).order('created_at', { ascending: false }).limit(300));
  const seen = new Map();
  rows.forEach((m) => { if (!seen.has(m.guest_id)) seen.set(m.guest_id, m); });
  res.json([...seen.values()]);
}));
r.get('/chat/:guestId', auth(...FRONT), ah(async (req, res) => {
  res.json(await q(sb.from('chat_messages').select('*').eq('hotel_id', req.user.hid).eq('guest_id', req.params.guestId).order('created_at').limit(200)));
}));
r.post('/chat/:guestId', auth(...FRONT), ah(async (req, res) => {
  const { body } = v(z.object({ body: z.string().min(1).max(1000) }), req.body);
  const m = await q(sb.from('chat_messages').insert({ hotel_id: req.user.hid, guest_id: req.params.guestId, sender: 'staff', body }).select().single());
  emitUser(req.params.guestId, 'chat:new', m);
  res.status(201).json(m);
}));

// ---- Chambres & tâches du personnel
r.get('/rooms', auth(...STAFF), ah(async (req, res) => {
  res.json(await q(sb.from('rooms').select('*, room_types(name)').eq('hotel_id', req.user.hid).order('number')));
}));
r.patch('/rooms/:id/status', auth('housekeeping', ...FRONT), ah(async (req, res) => {
  const { status } = v(z.object({ status: z.enum(['clean', 'dirty', 'maintenance', 'occupied', 'departure']) }), req.body);
  const room = await q(sb.from('rooms').update({ status }).eq('id', req.params.id).eq('hotel_id', req.user.hid).select().single());
  emitHotel(req.user.hid, 'room:update', { id: room.id, status });
  res.json(room);
}));
r.get('/tasks/mine', auth('housekeeping', 'maintenance', ...FRONT), ah(async (req, res) => {
  let query = sb.from('tasks').select('*, rooms(number)').eq('hotel_id', req.user.hid).neq('status', 'done');
  if (!FRONT.includes(req.user.role)) query = query.eq('assigned_to', req.user.id);
  res.json(await q(query.order('created_at')));
}));
r.patch('/tasks/:id', auth('housekeeping', 'maintenance', ...FRONT), ah(async (req, res) => {
  const b = v(z.object({ status: z.enum(['doing', 'done']), photo_after: z.string().optional() }), req.body);
  const t = await q(sb.from('tasks').select('*').eq('id', req.params.id).eq('hotel_id', req.user.hid).single());
  if (!FRONT.includes(req.user.role) && t.assigned_to !== req.user.id) throw bad(403, 'Tâche non assignée');
  const patch = { status: b.status };
  if (b.photo_after) patch.photo_after = await uploadPhoto(t.hotel_id, b.photo_after);
  if (b.status === 'done') patch.done_at = new Date().toISOString();
  await q(sb.from('tasks').update(patch).eq('id', t.id));
  if (b.status === 'done') {
    if (t.room_id) {
      const room = await q(sb.from('rooms').select('status').eq('id', t.room_id).single());
      if (['dirty', 'maintenance'].includes(room.status)) {
        await q(sb.from('rooms').update({ status: 'clean' }).eq('id', t.room_id));
        emitHotel(t.hotel_id, 'room:update', { id: t.room_id, status: 'clean' });
      }
    }
    if (t.request_id) {
      const rq = await q(sb.from('service_requests').update({ status: 'done' }).eq('id', t.request_id).select().single());
      emitUser(rq.user_id, 'request:update', rq);
    }
  } else if (t.request_id) await sb.from('service_requests').update({ status: 'in_progress' }).eq('id', t.request_id);
  res.json({ ok: true });
}));

// ---- Avis & fidélité
r.post('/reviews', auth('guest'), ah(async (req, res) => {
  const b = v(z.object({ stay_id: z.string().uuid(), rating: z.number().int().min(1).max(5), comment: z.string().max(1000).optional() }), req.body);
  const { s } = await stayAccess(req, b.stay_id);
  if (s.status !== 'closed') throw bad(409, 'Séjour non terminé');
  const row = await q(sb.from('reviews').insert({ hotel_id: s.hotel_id, stay_id: s.id, user_id: req.user.id, rating: b.rating, comment: b.comment ?? null }).select().single());
  res.status(201).json(row);
}));
r.get('/reviews/pending', auth(...MGR), ah(async (req, res) => {
  res.json(await q(sb.from('reviews').select('*, users(name)').eq('hotel_id', req.user.hid).eq('status', 'pending').order('created_at')));
}));
r.patch('/reviews/:id', auth(...MGR), ah(async (req, res) => {
  const { status } = v(z.object({ status: z.enum(['approved', 'rejected']) }), req.body);
  res.json(await q(sb.from('reviews').update({ status }).eq('id', req.params.id).eq('hotel_id', req.user.hid).select().single()));
}));
r.get('/loyalty', auth('guest'), ah(async (req, res) => {
  const tx = await q(sb.from('loyalty_transactions').select('*').eq('user_id', req.user.id).order('created_at', { ascending: false }));
  const hotel = await hotelById(req.user.hid);
  res.json({ points: tx.reduce((s, t) => s + t.points, 0), point_value: hotel.point_value, history: tx.slice(0, 20) });
}));
r.post('/loyalty/redeem', auth('guest'), ah(async (req, res) => {
  const { points } = v(z.object({ points: z.number().int().min(1) }), req.body);
  const s = await activeStay(req);
  const hotel = await hotelById(s.hotel_id);
  const tx = await q(sb.from('loyalty_transactions').select('points').eq('user_id', req.user.id));
  if (tx.reduce((a, t) => a + t.points, 0) < points) throw bad(409, 'Points insuffisants');
  const credit = points * Number(hotel.point_value);
  const f = await folio(s);
  if (credit > Math.max(0, f.balance)) throw bad(409, 'Crédit supérieur au solde du séjour');
  await q(sb.from('loyalty_transactions').insert({ hotel_id: s.hotel_id, user_id: req.user.id, points: -points, reason: 'Échange sur la note' }));
  await q(sb.from('folio_items').insert({ hotel_id: s.hotel_id, stay_id: s.id, kind: 'loyalty', description: `Points fidélité (${points})`, amount: -credit, unit_price: -credit }));
  res.json({ ok: true, credit });
}));

// ---- Gestion (manager)
r.patch('/hotel', auth(...MGR), ah(async (req, res) => {
  const b = v(z.object({
    name: z.string().optional(), logo_url: z.string().url().optional(), primary_color: z.string().regex(/^#[0-9a-fA-F]{6}$/).optional(),
    tax_pct: z.number().min(0).optional(), tourist_tax: z.number().min(0).optional(), weekend_pct: z.number().min(0).optional(),
    deposit_pct: z.number().min(0).max(100).optional(), cancel_free_hours: z.number().int().min(0).optional(),
    cancel_penalty_pct: z.number().min(0).max(100).optional(), payment_timeout_min: z.number().int().min(5).optional(),
    wifi_password: z.string().optional(), info: z.record(z.any()).optional(), options: z.array(z.any()).optional(),
    points_per_1000: z.number().min(0).optional(), point_value: z.number().min(0).optional(), allow_pay_at_hotel: z.boolean().optional(),
    allow_card: z.boolean().optional(), allow_mobile_money: z.boolean().optional(),
    country: z.string().length(2).transform((x) => x.toUpperCase()).optional(),
  }), req.body);
  await audit(req, 'hotel_settings', 'hotel', req.user.hid, b);
  res.json(await q(sb.from('hotels').update(b).eq('id', req.user.hid).select().single()));
}));
r.get('/room-types', auth(...STAFF), ah(async (req, res) => {
  res.json(await q(sb.from('room_types').select('*').eq('hotel_id', req.user.hid).order('base_price')));
}));
r.post('/room-types', auth(...MGR), ah(async (req, res) => {
  const b = v(z.object({ name: z.string(), description: z.string().optional(), photos: z.array(z.string().url()).default([]), amenities: z.array(z.string()).default([]), capacity_adults: z.number().int().min(1).default(2), capacity_children: z.number().int().min(0).default(1), base_price: z.number().positive() }), req.body);
  res.status(201).json(await q(sb.from('room_types').insert({ ...b, hotel_id: req.user.hid }).select().single()));
}));
r.patch('/room-types/:id', auth(...MGR), ah(async (req, res) => {
  const b = v(z.object({ name: z.string().optional(), description: z.string().optional(), photos: z.array(z.string().url()).optional(), amenities: z.array(z.string()).optional(), capacity_adults: z.number().int().optional(), capacity_children: z.number().int().optional(), base_price: z.number().positive().optional(), active: z.boolean().optional() }), req.body);
  await audit(req, 'rate_change', 'room_type', req.params.id, b);
  res.json(await q(sb.from('room_types').update(b).eq('id', req.params.id).eq('hotel_id', req.user.hid).select().single()));
}));
r.post('/rooms', auth(...MGR), ah(async (req, res) => {
  const b = v(z.object({ room_type_id: z.string().uuid(), number: z.string(), floor: z.number().int().default(0) }), req.body);
  await q(sb.from('room_types').select('id').eq('id', b.room_type_id).eq('hotel_id', req.user.hid).single());
  res.status(201).json(await q(sb.from('rooms').insert({ ...b, hotel_id: req.user.hid }).select().single()));
}));
r.get('/rates', auth(...MGR), ah(async (req, res) => {
  res.json(await q(sb.from('rates').select('*').eq('hotel_id', req.user.hid).order('start_date')));
}));
r.post('/rates', auth(...MGR), ah(async (req, res) => {
  const b = v(z.object({ room_type_id: z.string().uuid().nullable().optional(), name: z.string().optional(), start_date: dateS, end_date: dateS, price: z.number().positive(), min_nights: z.number().int().min(1).default(1) }), req.body);
  await audit(req, 'rate_change', 'rate', null, b);
  res.status(201).json(await q(sb.from('rates').insert({ ...b, hotel_id: req.user.hid }).select().single()));
}));
r.delete('/rates/:id', auth(...MGR), ah(async (req, res) => {
  await q(sb.from('rates').delete().eq('id', req.params.id).eq('hotel_id', req.user.hid));
  res.json({ ok: true });
}));
r.get('/promos', auth(...MGR), ah(async (req, res) => {
  res.json(await q(sb.from('promos').select('*').eq('hotel_id', req.user.hid).order('code')));
}));
r.post('/promos', auth(...MGR), ah(async (req, res) => {
  const b = v(z.object({ code: z.string().min(3), percent: z.number().min(1).max(100), start_date: dateS.optional(), end_date: dateS.optional(), max_uses: z.number().int().positive().optional() }), req.body);
  res.status(201).json(await q(sb.from('promos').insert({ ...b, code: b.code.trim().toUpperCase(), hotel_id: req.user.hid }).select().single()));
}));
r.post('/menu', auth(...MGR), ah(async (req, res) => {
  const b = v(z.object({ category: z.string().default('Plats'), name: z.string(), description: z.string().optional(), price: z.number().min(0), allergens: z.array(z.string()).default([]) }), req.body);
  res.status(201).json(await q(sb.from('menu_items').insert({ ...b, hotel_id: req.user.hid }).select().single()));
}));
r.patch('/menu/:id', auth(...MGR), ah(async (req, res) => {
  const b = v(z.object({ name: z.string().optional(), price: z.number().min(0).optional(), available: z.boolean().optional(), allergens: z.array(z.string()).optional(), description: z.string().optional() }), req.body);
  res.json(await q(sb.from('menu_items').update(b).eq('id', req.params.id).eq('hotel_id', req.user.hid).select().single()));
}));
r.post('/staff', auth(...MGR), ah(async (req, res) => {
  const b = v(z.object({ name: z.string(), email: z.string().email(), password: z.string().min(6), role: z.enum(['receptionist', 'housekeeping', 'kitchen', 'maintenance', 'manager']) }), req.body);
  const u = await q(sb.from('users').insert({ hotel_id: req.user.hid, role: b.role, name: b.name, email: b.email.toLowerCase(), password_hash: await bcrypt.hash(b.password, 10) }).select('id,name,email,role').single());
  await audit(req, 'staff_create', 'user', u.id);
  res.status(201).json(u);
}));

// Rapports : occupation, ADR, RevPAR, CA par source, satisfaction
r.get('/reports/summary', auth(...MGR), ah(async (req, res) => {
  const p = v(z.object({ from: dateS.default(addDays(today(), -30)), to: dateS.default(today()) }), req.query);
  const days = Math.max(1, diffDays(p.from, p.to) + 1);
  const toExcl = addDays(p.to, 1);
  const [rooms, bookings, items, reviews] = await Promise.all([
    q(sb.from('rooms').select('id').eq('hotel_id', req.user.hid).eq('active', true)),
    q(sb.from('bookings').select('check_in,check_out,nights,subtotal,source,status').eq('hotel_id', req.user.hid).in('status', ['confirmed', 'checked_in', 'checked_out']).lt('check_in', toExcl).gt('check_out', p.from)),
    q(sb.from('folio_items').select('kind,amount').eq('hotel_id', req.user.hid).gte('created_at', p.from).lt('created_at', toExcl)),
    q(sb.from('reviews').select('rating').eq('hotel_id', req.user.hid).eq('status', 'approved')),
  ]);
  let nightsSold = 0, roomRevenue = 0;
  const bySource = {};
  for (const b of bookings) {
    const a = b.check_in > p.from ? b.check_in : p.from;
    const e = b.check_out < toExcl ? b.check_out : toExcl;
    const n = Math.max(0, diffDays(a, e));
    const rev = (Number(b.subtotal) / b.nights) * n;
    nightsSold += n; roomRevenue += rev;
    bySource[b.source] = (bySource[b.source] || 0) + rev;
  }
  const available = rooms.length * days;
  const byService = {};
  items.filter((i) => !['room', 'tax', 'tourist_tax', 'loyalty'].includes(i.kind)).forEach((i) => { byService[i.kind] = (byService[i.kind] || 0) + Number(i.amount); });
  res.json({
    from: p.from, to: p.to, rooms: rooms.length, nights_sold: nightsSold,
    occupancy_pct: available ? +(nightsSold / available * 100).toFixed(1) : 0,
    adr: nightsSold ? round(roomRevenue / nightsSold) : 0,
    revpar: available ? round(roomRevenue / available) : 0,
    room_revenue: round(roomRevenue),
    revenue_by_source: Object.fromEntries(Object.entries(bySource).map(([k, x]) => [k, round(x)])),
    service_revenue: byService,
    avg_rating: reviews.length ? +(reviews.reduce((s, x) => s + x.rating, 0) / reviews.length).toFixed(2) : null,
    reviews_count: reviews.length,
  });
}));

// ---- Administration plateforme
r.get('/admin/hotels', auth('admin'), ah(async (_req, res) => {
  res.json(await q(sb.from('hotels').select('id,slug,name,primary_color,created_at').order('created_at', { ascending: false })));
}));
r.post('/admin/hotels', auth('admin'), ah(async (req, res) => {
  const b = v(z.object({
    name: z.string().min(2), slug: z.string().regex(/^[a-z0-9-]{3,40}$/), primary_color: z.string().regex(/^#[0-9a-fA-F]{6}$/).default('#0E7C86'),
    logo_url: z.string().url().optional(), country: z.string().length(2).transform((x) => x.toUpperCase()).optional(), manager_name: z.string(), manager_email: z.string().email(), manager_password: z.string().min(8),
  }), req.body);
  const hotel = await q(sb.from('hotels').insert({ name: b.name, slug: b.slug, primary_color: b.primary_color, logo_url: b.logo_url ?? null, ...(b.country ? { country: b.country, currency: ROUTES[b.country]?.cur ?? 'XOF' } : {}) }).select().single());
  await q(sb.from('users').insert({ hotel_id: hotel.id, role: 'manager', name: b.manager_name, email: b.manager_email.toLowerCase(), password_hash: await bcrypt.hash(b.manager_password, 10) }));
  await audit(req, 'hotel_create', 'hotel', hotel.id, { hotel_id: hotel.id });
  res.status(201).json(hotel);
}));

// ---------------------------------------------------------------- erreurs
app.use((req, res) => res.status(404).json({ error: 'Route introuvable' }));
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, _next) => {
  const status = err.status || 500;
  if (status >= 500) log('ERROR', err);
  res.status(status).json({ error: status >= 500 && NODE_ENV === 'production' ? 'Erreur interne' : err.message });
});

// ---------------------------------------------------------------- tâches différées (BullMQ + Redis)
// Chaque tâche relit l'état dans Supabase avant d'agir => idempotente, sans danger si rejouée.
const handlers = {
  async 'expire-booking'({ id }) {
    const rows = await q(sb.from('bookings').update({ status: 'cancelled', expires_at: null })
      .eq('id', id).eq('status', 'pending').lt('expires_at', new Date().toISOString()).select('id,hotel_id,room_type_id'));
    for (const b of rows) { await bumpAvail(b.room_type_id); emitHotel(b.hotel_id, 'booking:update', { id: b.id, status: 'cancelled' }); }
  },
  async reminder({ id }) {
    const x = await q(sb.from('service_requests').select('*').eq('id', id).maybeSingle());
    if (!x || x.reminded || x.status === 'cancelled') return;
    emitUser(x.user_id, 'reminder', { type: x.type, at: x.scheduled_at });
    await notify({ user_id: x.user_id }, 'Rappel', `${x.type} à ${x.scheduled_at}`);
    await q(sb.from('service_requests').update({ reminded: true }).eq('id', id));
  },
  async 'check-payment'({ id }) { await reconcilePayment(id); },
  async notify({ to, subject, text }) {
    log(`[notify] ${to?.email || to?.phone || to?.user_id || '?'} | ${subject}: ${text}`);
    if (EMAIL_USER && EMAIL_PASSWORD && to?.email) {
      const mailer = await getMailer();
      if (mailer) await mailer.sendMail({ from: `"${EMAIL_FROM_NAME}" <${EMAIL_USER}>`, to: to.email, subject, text });
    }
    if (NOTIFY_WEBHOOK_URL) {   // relais vers votre fournisseur SMS / e-mail / FCM ; une erreur déclenche une nouvelle tentative
      const r = await fetch(NOTIFY_WEBHOOK_URL, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ to, subject, text }), signal: AbortSignal.timeout(15_000) });
      if (!r.ok) throw new Error(`notify webhook ${r.status}`);
    }
  },
  // Filet de sécurité toutes les 5 min : même si Redis perd des tâches, la base reste cohérente
  async sweep() {
    const now = new Date().toISOString();
    const exp = await q(sb.from('bookings').update({ status: 'cancelled', expires_at: null }).eq('status', 'pending').lt('expires_at', now).select('id,hotel_id,room_type_id'));
    for (const b of exp) { await bumpAvail(b.room_type_id); emitHotel(b.hotel_id, 'booking:update', { id: b.id, status: 'cancelled' }); }
    const rem = await q(sb.from('service_requests').select('id').eq('reminded', false).in('type', ['spa', 'restaurant', 'shuttle'])
      .gt('scheduled_at', now).lt('scheduled_at', new Date(Date.now() + 30 * 60_000).toISOString()));
    for (const x of rem) await handlers.reminder({ id: x.id });
  },
  // Quotidien : rapprochement avec les passerelles ; > 24 h sans confirmation => échec + trace d'audit
  async reconcile() {
    const old = await q(sb.from('payments').select('*').eq('status', 'pending').eq('kind', 'payment').lt('created_at', new Date(Date.now() - 3600_000).toISOString()));
    for (const p of old) {
      await reconcilePayment(p.id);
      if (Date.now() - Date.parse(p.created_at) > 864e5) {
        const done = await q(sb.from('payments').update({ status: 'failed' }).eq('id', p.id).eq('status', 'pending').select('id'));
        if (done.length) await audit(null, 'reconcile_stale_payment', 'payment', p.id, { hotel_id: p.hotel_id });
      }
    }
  },
  // Reconstruit TOUTES les tâches planifiées depuis Supabase (démarrage + toutes les 15 min)
  async rehydrate() {
    const now = new Date().toISOString();
    const bks = await q(sb.from('bookings').select('id,expires_at').eq('status', 'pending').not('expires_at', 'is', null));
    for (const b of bks) await scheduleExpire(b);
    const rq = await q(sb.from('service_requests').select('id,scheduled_at').eq('reminded', false).in('type', ['spa', 'restaurant', 'shuttle']).gt('scheduled_at', now));
    for (const x of rq) await scheduleReminder(x);
    const pays = await q(sb.from('payments').select('id').eq('status', 'pending').gt('created_at', new Date(Date.now() - 864e5).toISOString()));
    for (const p of pays) await schedulePaymentCheck(p);
    log(`rehydrate : ${bks.length} réservation(s), ${rq.length} rappel(s), ${pays.length} paiement(s)`);
  },
};

async function startJobs() {
  const useBull = REDIS_URL && QUEUE_MODE !== 'memory';
  if (useBull) {
    // Connexion dédiée : BullMQ exige maxRetriesPerRequest = null
    const conn = new Redis(REDIS_URL, { maxRetriesPerRequest: null, enableReadyCheck: false });
    conn.on('error', (e) => log('[Redis/BullMQ]', e.message));
    queue = new Queue('staylink', {
      connection: conn,
      defaultJobOptions: { removeOnComplete: 200, removeOnFail: 500, attempts: 5, backoff: { type: 'exponential', delay: 5000 } },
    });
    // Réglages « Upstash » : peu de lectures à vide (drainDelay) et contrôle des tâches bloquées espacé
    worker = new Worker('staylink', async (job) => {
      const h = handlers[job.name];
      if (!h) throw new Error(`tâche inconnue : ${job.name}`);
      return h(job.data);
    }, { connection: conn.duplicate(), concurrency: 2, drainDelay: Math.max(1, Number(BULL_DRAIN_DELAY) || 30), stalledInterval: 300_000, lockDuration: 120_000 });
    worker.on('failed', (job, err) => log('job failed', job?.name, err.message));
    worker.on('error', (e) => log('[worker]', e.message));
    await handlers.rehydrate();
    await queue.upsertJobScheduler('sweep', { every: 5 * 60_000 }, { name: 'sweep' });
    await queue.upsertJobScheduler('rehydrate', { every: 15 * 60_000 }, { name: 'rehydrate' });
    await queue.upsertJobScheduler('reconcile', { every: 24 * 3600_000 }, { name: 'reconcile' });
    log('Tâches : BullMQ sur Redis externe');
  } else {
    await handlers.rehydrate();
    const every = (ms, name) => setInterval(() => handlers[name]().catch((e) => log(name, e.message)), ms).unref?.();
    every(5 * 60_000, 'sweep'); every(5 * 60_000, 'rehydrate'); every(24 * 3600_000, 'reconcile');
    log('Tâches : mode mémoire (reconstruites depuis Supabase toutes les 5 min)');
  }
}

async function seedAdmin() {
  // Identifiants 100 % pilotés par les variables d'environnement (Render).
  // L'admin change email / mot de passe sur Render → redémarrage → compte synchronisé.
  // Aucune valeur n'est codée en dur dans le source.
  if (!PLATFORM_ADMIN_EMAIL || !PLATFORM_ADMIN_PASSWORD) return;
  const email = PLATFORM_ADMIN_EMAIL.toLowerCase().trim();
  const hash = await bcrypt.hash(PLATFORM_ADMIN_PASSWORD, 10);
  // Un seul administrateur plateforme (hotel_id null, role admin)
  const existing = await q(sb.from('users').select('id,email').is('hotel_id', null).eq('role', 'admin').limit(1));
  if (existing.length) {
    await q(sb.from('users').update({ email, password_hash: hash, role: 'admin', name: 'Administrateur' }).eq('id', existing[0].id));
    log('Administrateur plateforme synchronisé depuis les variables d\'environnement');
    return;
  }
  // Si un user existe déjà avec cet email (ancien seed), on le promeut
  const byEmail = await q(sb.from('users').select('id').is('hotel_id', null).eq('email', email).limit(1));
  if (byEmail.length) {
    await q(sb.from('users').update({ password_hash: hash, role: 'admin', name: 'Administrateur' }).eq('id', byEmail[0].id));
    log('Administrateur plateforme mis à jour (email existant)');
    return;
  }
  await q(sb.from('users').insert({ hotel_id: null, role: 'admin', name: 'Administrateur', email, password_hash: hash }));
  log('Administrateur plateforme créé depuis les variables d\'environnement');
}

server.listen(PORT, async () => {
  log(`StayLink API sur le port ${PORT} (${NODE_ENV}) - paiements : ${enabledProviders().join(', ') || 'aucun'}`);
  if (PROVIDERS.mock() && NODE_ENV === 'production') log('ATTENTION : paiement de démonstration activé en production');
  await ensureBuckets();
  await seedAdmin().catch((e) => log('seed admin', e.message));
  try { await startJobs(); }   // au réveil de Render : on relit Supabase et on replanifie tout
  catch (e) { log('démarrage des tâches', e.message); }
});

for (const sig of ['SIGTERM', 'SIGINT']) {
  process.on(sig, async () => { await worker?.close().catch(() => {}); await queue?.close().catch(() => {}); redis?.disconnect(); process.exit(0); });
}
