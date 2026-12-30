'use strict';

const path = require('node:path');
const crypto = require('node:crypto');
const { pipeline } = require('node:stream');
const { promisify } = require('node:util');
const express = require('express');
const session = require('express-session');
const connectPgSimple = require('connect-pg-simple');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const multer = require('multer');
const { S3Client, PutObjectCommand, GetObjectCommand } = require('@aws-sdk/client-s3');

const pipe = promisify(pipeline);
const app = express();
const PORT = Number(process.env.PORT || 3000);
const AVAILABLE_MODELS = new Set(['GPT 6.3 Astra', 'Gemini 4 Neon', 'Claude Opus 5.6']);
const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) throw new Error('DATABASE_URL is required');

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.PGSSLMODE === 'disable' ? false : { rejectUnauthorized: false },
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

const s3Ready = Boolean(
  process.env.S3_ENDPOINT &&
  process.env.S3_BUCKET &&
  process.env.S3_ACCESS_KEY_ID &&
  process.env.S3_SECRET_ACCESS_KEY
);
const s3 = s3Ready ? new S3Client({
  region: process.env.S3_REGION || 'auto',
  endpoint: process.env.S3_ENDPOINT,
  forcePathStyle: true,
  credentials: {
    accessKeyId: process.env.S3_ACCESS_KEY_ID,
    secretAccessKey: process.env.S3_SECRET_ACCESS_KEY
  }
}) : null;

const PgSession = connectPgSimple(session);
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));
app.use(express.json({ limit: '1mb' }));

const LEGACY_NTFY_SECRET = 'GFRT726NEWYEAR2027';
const LEGACY_ALLOWED_ORIGINS = new Set(['https://eldardaur220765-coder.github.io']);
const legacyPublishRates = new Map();
function legacyTopicNick(value) {
  const input = String(value || '');
  let h1 = 0x811c9dc5, h2 = 0x9e3779b9;
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ code, 0x01000193);
    h2 = Math.imul(h2 ^ (code + i), 0x85ebca6b);
  }
  return (h1 >>> 0).toString(16).padStart(8, '0') + (h2 >>> 0).toString(16).padStart(8, '0');
}
app.use('/api/legacy/publish', (req, res, next) => {
  const origin = req.get('Origin') || '';
  if (!LEGACY_ALLOWED_ORIGINS.has(origin)) return res.status(403).json({ error: 'Origin not allowed.' });
  res.setHeader('Access-Control-Allow-Origin', origin);
  res.setHeader('Vary', 'Origin');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

app.use(session({
  store: new PgSession({
    pool,
    tableName: 'user_sessions',
    createTableIfMissing: true,
    pruneSessionInterval: 15 * 60
  }),
  name: 'gptch.sid',
  secret: process.env.SESSION_SECRET || crypto.randomBytes(48).toString('hex'),
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    maxAge: 14 * 24 * 60 * 60 * 1000
  }
}));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 15 * 1024 * 1024, files: 1 }
});

const userStreams = new Map();
const adminStreams = new Set();

function sendSse(res, payload) {
  if (!res.writableEnded) res.write('event: chat\ndata: ' + JSON.stringify(payload) + '\n\n');
}
function addStream(map, key, res) {
  if (!map.has(key)) map.set(key, new Set());
  map.get(key).add(res);
}
function removeStream(map, key, res) {
  const set = map.get(key);
  if (!set) return;
  set.delete(res);
  if (!set.size) map.delete(key);
}
function broadcastUser(userId, payload) {
  for (const res of userStreams.get(userId) || []) sendSse(res, payload);
}
function broadcastAdmins(payload) {
  for (const res of adminStreams) sendSse(res, payload);
}
function openSse(req, res, onClose) {
  res.status(200);
  res.set({
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-cache, no-transform',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no'
  });
  res.flushHeaders();
  res.write('retry: 5000\n\n');
  const heartbeat = setInterval(() => {
    if (!res.writableEnded) res.write(': heartbeat\n\n');
  }, 25000);
  req.on('close', () => {
    clearInterval(heartbeat);
    onClose();
  });
}

function normalizeNickname(value) {
  const nickname = String(value || '').trim().normalize('NFKC');
  if (nickname.length < 3 || nickname.length > 20) {
    throw Object.assign(new Error('Ник должен содержать от 3 до 20 символов.'), { status: 400 });
  }
  if (!/^[\p{L}\p{N}_-]+$/u.test(nickname)) {
    throw Object.assign(new Error('В нике разрешены буквы, цифры, дефис и подчёркивание.'), { status: 400 });
  }
  return { nickname, key: nickname.toLocaleLowerCase('ru-RU') };
}
function safeFileName(name) {
  const base = path.basename(String(name || 'file')).replace(/[^\p{L}\p{N}._ -]/gu, '_').slice(0, 100);
  return base || 'file';
}
function publicAttachment(row) {
  return row ? {
    id: row.id,
    name: row.filename,
    type: row.content_type,
    size: Number(row.size_bytes),
    url: '/api/files/' + row.id
  } : null;
}
function requireAuth(req, res, next) {
  if (!req.session.user || !req.session.user.id) {
    return res.status(401).json({ error: 'Требуется войти в аккаунт.' });
  }
  req.user = req.session.user;
  next();
}
function requireAdmin(req, res, next) {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ error: 'Доступ разрешён только администраторам.' });
  }
  req.user = req.session.user;
  next();
}
function asyncRoute(handler) {
  return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
}
function saveSession(req) {
  return new Promise((resolve, reject) => req.session.save(err => err ? reject(err) : resolve()));
}
function regenerateSession(req) {
  return new Promise((resolve, reject) => req.session.regenerate(err => err ? reject(err) : resolve()));
}

async function ensureSchema() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id UUID PRIMARY KEY,
      nickname TEXT NOT NULL,
      nickname_key TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS conversations (
      id UUID PRIMARY KEY,
      user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title TEXT NOT NULL DEFAULT 'Новый чат',
      selected_model TEXT NOT NULL DEFAULT 'GPT 6.3 Astra',
      pinned BOOLEAN NOT NULL DEFAULT FALSE,
      archived BOOLEAN NOT NULL DEFAULT FALSE,
      locked BOOLEAN NOT NULL DEFAULT FALSE,
      unread_count INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    ALTER TABLE conversations ADD COLUMN IF NOT EXISTS selected_model TEXT NOT NULL DEFAULT 'GPT 6.3 Astra';
    CREATE INDEX IF NOT EXISTS conversations_user_updated_idx
      ON conversations(user_id, pinned DESC, updated_at DESC);
    CREATE TABLE IF NOT EXISTS attachments (
      id UUID PRIMARY KEY,
      conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
      s3_key TEXT NOT NULL UNIQUE,
      filename TEXT NOT NULL,
      content_type TEXT NOT NULL,
      size_bytes BIGINT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS messages (
      id UUID PRIMARY KEY,
      conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
      sender_role TEXT NOT NULL CHECK (sender_role IN ('user','assistant','system')),
      content TEXT NOT NULL DEFAULT '',
      selected_model TEXT,
      attachment_id UUID REFERENCES attachments(id) ON DELETE SET NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    ALTER TABLE messages ADD COLUMN IF NOT EXISTS selected_model TEXT;
    CREATE INDEX IF NOT EXISTS messages_conversation_created_idx
      ON messages(conversation_id, created_at);
  `);

  const adminNick = process.env.ADMIN_NICK || 'admin';
  const adminPassword = process.env.ADMIN_PASSWORD;
  if (!adminPassword || adminPassword.length < 16) {
    throw new Error('ADMIN_PASSWORD must be set to a unique password of at least 16 characters.');
  }
  const normalized = normalizeNickname(adminNick);
  const existing = await pool.query('SELECT id FROM users WHERE nickname_key = $1', [normalized.key]);
  if (!existing.rowCount) {
    const hash = await bcrypt.hash(adminPassword, 12);
    await pool.query(
      'INSERT INTO users (id,nickname,nickname_key,password_hash,role) VALUES ($1,$2,$3,$4,$5)',
      [crypto.randomUUID(), normalized.nickname, normalized.key, hash, 'admin']
    );
    console.log('Initial administrator account created.');
  }
}

async function loadChats(userId, adminMode = false) {
  const chatSql = adminMode
    ? `SELECT c.id,c.user_id,c.title,c.selected_model,c.pinned,c.archived,c.locked,c.unread_count,c.created_at,c.updated_at,u.nickname
       FROM conversations c JOIN users u ON u.id=c.user_id
       ORDER BY u.nickname,c.pinned DESC,c.updated_at DESC`
    : `SELECT id,user_id,title,selected_model,pinned,archived,locked,unread_count,created_at,updated_at
       FROM conversations WHERE user_id=$1 ORDER BY pinned DESC,updated_at DESC`;
  const chatResult = adminMode ? await pool.query(chatSql) : await pool.query(chatSql, [userId]);
  if (!chatResult.rowCount) return [];
  const ids = chatResult.rows.map(row => row.id);
  const messageResult = await pool.query(
    `SELECT m.id,m.conversation_id,m.sender_role,m.content,m.selected_model,m.created_at,
            a.id AS attachment_id,a.filename,a.content_type,a.size_bytes
     FROM messages m LEFT JOIN attachments a ON a.id=m.attachment_id
     WHERE m.conversation_id = ANY($1::uuid[]) ORDER BY m.created_at`,
    [ids]
  );
  const byChat = new Map();
  for (const row of messageResult.rows) {
    if (!byChat.has(row.conversation_id)) byChat.set(row.conversation_id, []);
    byChat.get(row.conversation_id).push({
      id: row.id,
      role: row.sender_role === 'user' ? 'user' : 'ai',
      type: row.sender_role === 'user' ? 'client' : row.sender_role === 'system' ? 'system' : 'admin',
      text: row.content || '',
      selectedModel: row.selected_model || null,
      attachment: row.attachment_id ? publicAttachment({
        id: row.attachment_id, filename: row.filename,
        content_type: row.content_type, size_bytes: row.size_bytes
      }) : null,
      createdAt: new Date(row.created_at).getTime()
    });
  }
  return chatResult.rows.map(row => ({
    id: row.id,
    userId: row.user_id,
    nickname: row.nickname || undefined,
    title: row.title,
    selectedModel: row.selected_model || 'GPT 6.3 Astra',
    pinned: row.pinned,
    archived: row.archived,
    locked: row.locked,
    unread: row.unread_count,
    updatedAt: new Date(row.updated_at).getTime(),
    messages: byChat.get(row.id) || []
  }));
}
async function getOwnedConversation(id, userId) {
  const result = await pool.query(
    'SELECT * FROM conversations WHERE id=$1 AND user_id=$2',
    [id, userId]
  );
  return result.rows[0] || null;
}
async function storeAttachment(file, conversationId) {
  if (!s3Ready) throw Object.assign(new Error('Файловое хранилище ещё не настроено.'), { status: 503 });
  const id = crypto.randomUUID();
  const filename = safeFileName(file.originalname);
  const key = conversationId + '/' + id + '-' + filename;
  const contentType = file.mimetype || 'application/octet-stream';
  await s3.send(new PutObjectCommand({
    Bucket: process.env.S3_BUCKET,
    Key: key,
    Body: file.buffer,
    ContentType: contentType,
    ContentDisposition: 'inline; filename*=UTF-8\'\'' + encodeURIComponent(filename)
  }));
  await pool.query(
    'INSERT INTO attachments (id,conversation_id,s3_key,filename,content_type,size_bytes) VALUES ($1,$2,$3,$4,$5,$6)',
    [id, conversationId, key, filename, contentType, file.size]
  );
  return { id, filename, content_type: contentType, size_bytes: file.size };
}
async function insertMessage(conversationId, senderRole, content, attachmentId = null, selectedModel = null) {
  const result = await pool.query(
    'INSERT INTO messages (id,conversation_id,sender_role,content,attachment_id,selected_model) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id,created_at',
    [crypto.randomUUID(), conversationId, senderRole, content || '', attachmentId, selectedModel]
  );
  return result.rows[0];
}

app.get('/healthz', (req, res) => res.json({ ok: true }));

app.post('/api/legacy/publish', asyncRoute(async (req, res) => {
  const body = req.body || {}, direction = body.direction;
  const nick = String(body.nick || '').trim().slice(0, 20), payload = body.payload;
  if (!nick || !payload || typeof payload !== 'object' || Array.isArray(payload)) return res.status(400).json({ error: 'Invalid message payload.' });
  const now = Date.now(), ip = String(req.ip || 'unknown');
  const rate = legacyPublishRates.get(ip) || { count: 0, resetAt: now + 60000 };
  if (now > rate.resetAt) { rate.count = 0; rate.resetAt = now + 60000; }
  rate.count++; legacyPublishRates.set(ip, rate);
  if (rate.count > 30) return res.status(429).json({ error: 'Слишком много сообщений. Подождите минуту.' });
  let topic, outgoing;
  if (direction === 'in') {
    const text = typeof payload.text === 'string' ? payload.text : '';
    if (text.length > 20000 || !payload.chat_id || (payload.type !== 'stop' && !text.trim())) return res.status(400).json({ error: 'Invalid chat message.' });
    topic = LEGACY_NTFY_SECRET + '-in';
    outgoing = payload.type === 'stop' ? { nick, chat_id: String(payload.chat_id).slice(0, 100), type: 'stop' } :
      { nick, chat_id: String(payload.chat_id).slice(0, 100), text, mode: payload.mode === 'reasoning' ? 'reasoning' : 'default' };
  } else if (direction === 'out') {
    const text = typeof payload.text === 'string' ? payload.text : '';
    if (text.length > 20000 || !payload.chat_id || !text.trim()) return res.status(400).json({ error: 'Invalid admin message.' });
    topic = LEGACY_NTFY_SECRET + '-out-' + legacyTopicNick(nick);
    outgoing = { type: 'msg', chat_id: String(payload.chat_id).slice(0, 100), text };
  } else return res.status(400).json({ error: 'Unknown message direction.' });
  const response = await fetch('https://ntfy.sh/' + topic, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(outgoing), signal: AbortSignal.timeout(12000)
  });
  if (!response.ok) {
    const detail = (await response.text()).slice(0, 180);
    return res.status(502).json({ error: 'ntfy rejected the message (HTTP ' + response.status + ').', detail });
  }
  res.json({ ok: true });
}));


app.post('/api/auth/register', asyncRoute(async (req, res) => {
  const { nickname, key } = normalizeNickname(req.body && req.body.nickname);
  const password = String(req.body && req.body.password || '');
  if (password.length < 8 || password.length > 128) {
    return res.status(400).json({ error: 'Пароль должен содержать от 8 до 128 символов.' });
  }
  const adminKey = String(process.env.ADMIN_NICK || 'admin').toLocaleLowerCase('ru-RU');
  if (key === adminKey) return res.status(409).json({ error: 'Этот ник зарезервирован.' });
  const passwordHash = await bcrypt.hash(password, 12);
  const user = {
    id: crypto.randomUUID(),
    nickname,
    role: 'user'
  };
  try {
    await pool.query(
      'INSERT INTO users (id,nickname,nickname_key,password_hash,role) VALUES ($1,$2,$3,$4,$5)',
      [user.id, nickname, key, passwordHash, user.role]
    );
  } catch (error) {
    if (error.code === '23505') return res.status(409).json({ error: 'Этот ник уже занят.' });
    throw error;
  }
  await regenerateSession(req);
  req.session.user = user;
  await saveSession(req);
  res.status(201).json({ user });
}));

app.post('/api/auth/login', asyncRoute(async (req, res) => {
  const { key } = normalizeNickname(req.body && req.body.nickname);
  const password = String(req.body && req.body.password || '');
  const result = await pool.query(
    'SELECT id,nickname,password_hash,role FROM users WHERE nickname_key=$1',
    [key]
  );
  const user = result.rows[0];
  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: 'Неверный ник или пароль.' });
  }
  const sessionUser = { id: user.id, nickname: user.nickname, role: user.role };
  await regenerateSession(req);
  req.session.user = sessionUser;
  await saveSession(req);
  res.json({ user: sessionUser });
}));

app.get('/api/auth/me', (req, res) => {
  res.json({ user: req.session.user || null });
});
app.post('/api/auth/logout', (req, res, next) => {
  req.session.destroy(err => {
    if (err) return next(err);
    res.clearCookie('gptch.sid', { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production' });
    res.json({ ok: true });
  });
});

app.get('/api/chats', requireAuth, asyncRoute(async (req, res) => {
  res.json({ chats: await loadChats(req.user.id) });
}));
app.post('/api/chats', requireAuth, asyncRoute(async (req, res) => {
  const id = crypto.randomUUID();
  const result = await pool.query(
    'INSERT INTO conversations (id,user_id,title) VALUES ($1,$2,$3) RETURNING id,title,selected_model,pinned,archived,locked,unread_count,updated_at',
    [id, req.user.id, 'Новый чат']
  );
  const row = result.rows[0];
  res.status(201).json({ chat: {
    id: row.id, title: row.title, selectedModel: row.selected_model || 'GPT 6.3 Astra', pinned: row.pinned, archived: row.archived,
    locked: row.locked, unread: row.unread_count, updatedAt: new Date(row.updated_at).getTime(), messages: []
  }});
}));
app.patch('/api/chats/:id', requireAuth, asyncRoute(async (req, res) => {
  const chat = await getOwnedConversation(req.params.id, req.user.id);
  if (!chat) return res.status(404).json({ error: 'Диалог не найден.' });
  const allowed = ['title', 'selectedModel', 'pinned', 'archived', 'locked'];
  const updates = [];
  const values = [req.params.id, req.user.id];
  for (const key of allowed) {
    if (!Object.prototype.hasOwnProperty.call(req.body || {}, key)) continue;
    let value;
    if (key === 'title') value = String(req.body[key] || '').trim().slice(0,80);
    else if (key === 'selectedModel') {
      value = String(req.body[key] || '');
      if (!AVAILABLE_MODELS.has(value)) return res.status(400).json({ error: 'Неизвестная модель.' });
    } else value = Boolean(req.body[key]);
    if (key === 'title' && !value) continue;
    values.push(value);
    updates.push((key === 'selectedModel' ? 'selected_model' : key) + '=
  if (updates.length) {
    updates.push('updated_at=NOW()');
    await pool.query(
      'UPDATE conversations SET ' + updates.join(',') + ' WHERE id=$1 AND user_id=$2',
      values
    );
  }
  if (Object.prototype.hasOwnProperty.call(req.body || {}, 'selectedModel')) {
    broadcastAdmins({ type: 'model_selection', nick: req.user.nickname, chat_id: req.params.id, selectedModel: req.body.selectedModel });
  }
  res.json({ ok: true });
}));
app.delete('/api/chats/:id', requireAuth, asyncRoute(async (req, res) => {
  const result = await pool.query(
    'DELETE FROM conversations WHERE id=$1 AND user_id=$2 RETURNING id',
    [req.params.id, req.user.id]
  );
  if (!result.rowCount) return res.status(404).json({ error: 'Диалог не найден.' });
  res.json({ ok: true });
}));
app.post('/api/chats/:id/messages', requireAuth, asyncRoute(async (req, res) => {
  const chat = await getOwnedConversation(req.params.id, req.user.id);
  if (!chat) return res.status(404).json({ error: 'Диалог не найден.' });
  if (chat.locked) return res.status(423).json({ error: 'Этот чат заблокирован.' });
  const text = String(req.body && req.body.text || '').trim();
  const selectedModel = String(req.body && req.body.selectedModel || chat.selected_model || 'GPT 6.3 Astra');
  if (!text || text.length > 20000) return res.status(400).json({ error: 'Сообщение пустое или слишком длинное.' });
  if (!AVAILABLE_MODELS.has(selectedModel)) return res.status(400).json({ error: 'Неизвестная модель.' });
  const title = chat.title === 'Новый чат' ? text.slice(0,38) + (text.length > 38 ? '…' : '') : chat.title;
  await pool.query(
    'UPDATE conversations SET title=$2,updated_at=NOW(),unread_count=unread_count+1 WHERE id=$1',
    [chat.id, title]
  );
  const message = await insertMessage(chat.id, 'user', text, null, selectedModel);
  const payload = {
    type: 'message',
    nick: req.user.nickname,
    chat_id: chat.id,
    text,
    selectedModel,
    message: { id: message.id, role: 'user', type: 'client', text, selectedModel, createdAt: new Date(message.created_at).getTime() },
    conversation: { id: chat.id, title }
  };
  broadcastAdmins(payload);
  res.status(201).json({ ok: true, message: payload.message, title });
}));
app.post('/api/chats/:id/attachments', requireAuth, upload.single('file'), asyncRoute(async (req, res) => {
  const chat = await getOwnedConversation(req.params.id, req.user.id);
  if (!chat) return res.status(404).json({ error: 'Диалог не найден.' });
  if (chat.locked) return res.status(423).json({ error: 'Этот чат заблокирован.' });
  if (!req.file) return res.status(400).json({ error: 'Файл не получен.' });
  const file = await storeAttachment(req.file, chat.id);
  const selectedModel = String(req.body && req.body.selectedModel || chat.selected_model || 'GPT 6.3 Astra');
  if (!AVAILABLE_MODELS.has(selectedModel)) return res.status(400).json({ error: 'Неизвестная модель.' });
  const message = await insertMessage(chat.id, 'user', '', file.id, selectedModel);
  await pool.query('UPDATE conversations SET updated_at=NOW(),unread_count=unread_count+1 WHERE id=$1', [chat.id]);
  const attachment = publicAttachment(file);
  broadcastAdmins({
    type: 'message', nick: req.user.nickname, chat_id: chat.id, text: '',
    selectedModel, attachment, message: {
      id: message.id, role: 'user', type: 'client', text: '', selectedModel, attachment,
      createdAt: new Date(message.created_at).getTime()
    },
    conversation: { id: chat.id, title: chat.title }
  });
  res.status(201).json({ attachment });
}));

app.get('/api/events', requireAuth, (req, res) => {
  const key = req.user.id;
  addStream(userStreams, key, res);
  openSse(req, res, () => removeStream(userStreams, key, res));
});

app.get('/api/admin/dashboard', requireAdmin, asyncRoute(async (req, res) => {
  const chats = await loadChats(null, true);
  const grouped = new Map();
  for (const chat of chats) {
    if (!grouped.has(chat.nickname)) grouped.set(chat.nickname, { chats: Object.create(null) });
    grouped.get(chat.nickname).chats[chat.id] = {
      id: chat.id, title: chat.title, selectedModel: chat.selectedModel, updatedAt: chat.updatedAt, unread: chat.unread,
      messages: chat.messages.map(message => ({
        type: message.type, text: message.text, selectedModel: message.selectedModel,
        attachment: message.attachment, createdAt: message.createdAt
      }))
    };
  }
  res.json({ users: Array.from(grouped, ([nickname, value]) => ({ nickname, chats: Object.values(value.chats) })) });
}));
app.post('/api/admin/chats/:id/read', requireAdmin, asyncRoute(async (req, res) => {
  await pool.query('UPDATE conversations SET unread_count=0 WHERE id=$1', [req.params.id]);
  res.json({ ok: true });
}));
app.post('/api/admin/chats/:id/messages', requireAdmin, asyncRoute(async (req, res) => {
  const chatResult = await pool.query(
    'SELECT c.id,c.title,u.id AS user_id,u.nickname FROM conversations c JOIN users u ON u.id=c.user_id WHERE c.id=$1',
    [req.params.id]
  );
  const chat = chatResult.rows[0];
  if (!chat) return res.status(404).json({ error: 'Диалог не найден.' });
  const text = String(req.body && req.body.text || '').trim();
  if (!text || text.length > 20000) return res.status(400).json({ error: 'Сообщение пустое или слишком длинное.' });
  const message = await insertMessage(chat.id, 'assistant', text);
  await pool.query('UPDATE conversations SET updated_at=NOW(),unread_count=0 WHERE id=$1', [chat.id]);
  const payload = {
    type: 'message', chat_id: chat.id,
    message: { id: message.id, role: 'ai', type: 'admin', text, createdAt: new Date(message.created_at).getTime() }
  };
  broadcastUser(chat.user_id, payload);
  res.status(201).json({ ok: true, message: payload.message });
}));
app.post('/api/admin/chats/:id/attachments', requireAdmin, upload.single('file'), asyncRoute(async (req, res) => {
  const chatResult = await pool.query('SELECT id,user_id FROM conversations WHERE id=$1', [req.params.id]);
  const chat = chatResult.rows[0];
  if (!chat) return res.status(404).json({ error: 'Диалог не найден.' });
  if (!req.file) return res.status(400).json({ error: 'Файл не получен.' });
  const file = await storeAttachment(req.file, chat.id);
  const message = await insertMessage(chat.id, 'assistant', '', file.id);
  await pool.query('UPDATE conversations SET updated_at=NOW(),unread_count=0 WHERE id=$1', [chat.id]);
  const attachment = publicAttachment(file);
  broadcastUser(chat.user_id, {
    type: 'message', chat_id: chat.id,
    message: { id: message.id, role: 'ai', type: 'admin', text: '', attachment, createdAt: new Date(message.created_at).getTime() }
  });
  res.status(201).json({ attachment });
}));
app.get('/api/admin/events', requireAdmin, (req, res) => {
  adminStreams.add(res);
  openSse(req, res, () => adminStreams.delete(res));
});

app.get('/api/files/:id', requireAuth, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT a.*,c.user_id FROM attachments a JOIN conversations c ON c.id=a.conversation_id WHERE a.id=$1`,
    [req.params.id]
  );
  const file = result.rows[0];
  if (!file || (req.user.role !== 'admin' && file.user_id !== req.user.id)) {
    return res.status(404).json({ error: 'Файл не найден.' });
  }
  const object = await s3.send(new GetObjectCommand({
    Bucket: process.env.S3_BUCKET,
    Key: file.s3_key
  }));
  res.setHeader('Content-Type', file.content_type);
  res.setHeader('Content-Length', String(file.size_bytes));
  res.setHeader('Content-Disposition', 'inline; filename*=UTF-8\'\'' + encodeURIComponent(file.filename));
  await pipe(object.Body, res);
}));

app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'admin.html')));
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'GPT.html')));
app.use(express.static(__dirname, { extensions: ['html'], maxAge: process.env.NODE_ENV === 'production' ? '1h' : 0 }));

app.use((err, req, res, next) => {
  console.error('Request error:', err);
  if (res.headersSent) return next(err);
  const status = Number(err.status) || (err instanceof multer.MulterError ? 400 : 500);
  res.status(status).json({
    error: status >= 500 ? 'Внутренняя ошибка сервера.' : err.message
  });
});

async function start() {
  let lastError;
  for (let attempt = 1; attempt <= 30; attempt++) {
    try {
      await pool.query('SELECT 1');
      await ensureSchema();
      lastError = null;
      break;
    } catch (error) {
      lastError = error;
      console.error('Database not ready (' + attempt + '/30):', error.message);
      await new Promise(resolve => setTimeout(resolve, 2000));
    }
  }
  if (lastError) throw lastError;
  app.listen(PORT, '0.0.0.0', () => console.log('Gpt-chatinger listening on port ' + PORT));
}

start().catch(error => {
  console.error('Startup failed:', error);
  process.exit(1);
});
 + values.length);
  }
  if (updates.length) {
    updates.push('updated_at=NOW()');
    await pool.query(
      'UPDATE conversations SET ' + updates.join(',') + ' WHERE id=$1 AND user_id=$2',
      values
    );
  }
  res.json({ ok: true });
}));
app.delete('/api/chats/:id', requireAuth, asyncRoute(async (req, res) => {
  const result = await pool.query(
    'DELETE FROM conversations WHERE id=$1 AND user_id=$2 RETURNING id',
    [req.params.id, req.user.id]
  );
  if (!result.rowCount) return res.status(404).json({ error: 'Диалог не найден.' });
  res.json({ ok: true });
}));
app.post('/api/chats/:id/messages', requireAuth, asyncRoute(async (req, res) => {
  const chat = await getOwnedConversation(req.params.id, req.user.id);
  if (!chat) return res.status(404).json({ error: 'Диалог не найден.' });
  if (chat.locked) return res.status(423).json({ error: 'Этот чат заблокирован.' });
  const text = String(req.body && req.body.text || '').trim();
  const selectedModel = String(req.body && req.body.selectedModel || 'GPT 6.3 Astra');
  if (!text || text.length > 20000) return res.status(400).json({ error: 'Сообщение пустое или слишком длинное.' });
  if (!AVAILABLE_MODELS.has(selectedModel)) return res.status(400).json({ error: 'Неизвестная модель.' });
  const title = chat.title === 'Новый чат' ? text.slice(0,38) + (text.length > 38 ? '…' : '') : chat.title;
  await pool.query(
    'UPDATE conversations SET title=$2,updated_at=NOW(),unread_count=unread_count+1 WHERE id=$1',
    [chat.id, title]
  );
  const message = await insertMessage(chat.id, 'user', text, null, selectedModel);
  const payload = {
    type: 'message',
    nick: req.user.nickname,
    chat_id: chat.id,
    text,
    selectedModel,
    message: { id: message.id, role: 'user', type: 'client', text, selectedModel, createdAt: new Date(message.created_at).getTime() },
    conversation: { id: chat.id, title }
  };
  broadcastAdmins(payload);
  res.status(201).json({ ok: true, message: payload.message, title });
}));
app.post('/api/chats/:id/attachments', requireAuth, upload.single('file'), asyncRoute(async (req, res) => {
  const chat = await getOwnedConversation(req.params.id, req.user.id);
  if (!chat) return res.status(404).json({ error: 'Диалог не найден.' });
  if (chat.locked) return res.status(423).json({ error: 'Этот чат заблокирован.' });
  if (!req.file) return res.status(400).json({ error: 'Файл не получен.' });
  const file = await storeAttachment(req.file, chat.id);
  const selectedModel = String(req.body && req.body.selectedModel || 'GPT 6.3 Astra');
  if (!AVAILABLE_MODELS.has(selectedModel)) return res.status(400).json({ error: 'Неизвестная модель.' });
  const message = await insertMessage(chat.id, 'user', '', file.id, selectedModel);
  await pool.query('UPDATE conversations SET updated_at=NOW(),unread_count=unread_count+1 WHERE id=$1', [chat.id]);
  const attachment = publicAttachment(file);
  broadcastAdmins({
    type: 'message', nick: req.user.nickname, chat_id: chat.id, text: '',
    selectedModel, attachment, message: {
      id: message.id, role: 'user', type: 'client', text: '', selectedModel, attachment,
      createdAt: new Date(message.created_at).getTime()
    },
    conversation: { id: chat.id, title: chat.title }
  });
  res.status(201).json({ attachment });
}));

app.get('/api/events', requireAuth, (req, res) => {
  const key = req.user.id;
  addStream(userStreams, key, res);
  openSse(req, res, () => removeStream(userStreams, key, res));
});

app.get('/api/admin/dashboard', requireAdmin, asyncRoute(async (req, res) => {
  const chats = await loadChats(null, true);
  const grouped = new Map();
  for (const chat of chats) {
    if (!grouped.has(chat.nickname)) grouped.set(chat.nickname, { chats: Object.create(null) });
    grouped.get(chat.nickname).chats[chat.id] = {
      id: chat.id, title: chat.title, updatedAt: chat.updatedAt, unread: chat.unread,
      messages: chat.messages.map(message => ({
        type: message.type, text: message.text, selectedModel: message.selectedModel,
        attachment: message.attachment, createdAt: message.createdAt
      }))
    };
  }
  res.json({ users: Array.from(grouped, ([nickname, value]) => ({ nickname, chats: Object.values(value.chats) })) });
}));
app.post('/api/admin/chats/:id/read', requireAdmin, asyncRoute(async (req, res) => {
  await pool.query('UPDATE conversations SET unread_count=0 WHERE id=$1', [req.params.id]);
  res.json({ ok: true });
}));
app.post('/api/admin/chats/:id/messages', requireAdmin, asyncRoute(async (req, res) => {
  const chatResult = await pool.query(
    'SELECT c.id,c.title,u.id AS user_id,u.nickname FROM conversations c JOIN users u ON u.id=c.user_id WHERE c.id=$1',
    [req.params.id]
  );
  const chat = chatResult.rows[0];
  if (!chat) return res.status(404).json({ error: 'Диалог не найден.' });
  const text = String(req.body && req.body.text || '').trim();
  if (!text || text.length > 20000) return res.status(400).json({ error: 'Сообщение пустое или слишком длинное.' });
  const message = await insertMessage(chat.id, 'assistant', text);
  await pool.query('UPDATE conversations SET updated_at=NOW(),unread_count=0 WHERE id=$1', [chat.id]);
  const payload = {
    type: 'message', chat_id: chat.id,
    message: { id: message.id, role: 'ai', type: 'admin', text, createdAt: new Date(message.created_at).getTime() }
  };
  broadcastUser(chat.user_id, payload);
  res.status(201).json({ ok: true, message: payload.message });
}));
app.post('/api/admin/chats/:id/attachments', requireAdmin, upload.single('file'), asyncRoute(async (req, res) => {
  const chatResult = await pool.query('SELECT id,user_id FROM conversations WHERE id=$1', [req.params.id]);
  const chat = chatResult.rows[0];
  if (!chat) return res.status(404).json({ error: 'Диалог не найден.' });
  if (!req.file) return res.status(400).json({ error: 'Файл не получен.' });
  const file = await storeAttachment(req.file, chat.id);
  const message = await insertMessage(chat.id, 'assistant', '', file.id);
  await pool.query('UPDATE conversations SET updated_at=NOW(),unread_count=0 WHERE id=$1', [chat.id]);
  const attachment = publicAttachment(file);
  broadcastUser(chat.user_id, {
    type: 'message', chat_id: chat.id,
    message: { id: message.id, role: 'ai', type: 'admin', text: '', attachment, createdAt: new Date(message.created_at).getTime() }
  });
  res.status(201).json({ attachment });
}));
app.get('/api/admin/events', requireAdmin, (req, res) => {
  adminStreams.add(res);
  openSse(req, res, () => adminStreams.delete(res));
});

app.get('/api/files/:id', requireAuth, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT a.*,c.user_id FROM attachments a JOIN conversations c ON c.id=a.conversation_id WHERE a.id=$1`,
    [req.params.id]
  );
  const file = result.rows[0];
  if (!file || (req.user.role !== 'admin' && file.user_id !== req.user.id)) {
    return res.status(404).json({ error: 'Файл не найден.' });
  }
  const object = await s3.send(new GetObjectCommand({
    Bucket: process.env.S3_BUCKET,
    Key: file.s3_key
  }));
  res.setHeader('Content-Type', file.content_type);
  res.setHeader('Content-Length', String(file.size_bytes));
  res.setHeader('Content-Disposition', 'inline; filename*=UTF-8\'\'' + encodeURIComponent(file.filename));
  await pipe(object.Body, res);
}));

app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'admin.html')));
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'GPT.html')));
app.use(express.static(__dirname, { extensions: ['html'], maxAge: process.env.NODE_ENV === 'production' ? '1h' : 0 }));

app.use((err, req, res, next) => {
  console.error('Request error:', err);
  if (res.headersSent) return next(err);
  const status = Number(err.status) || (err instanceof multer.MulterError ? 400 : 500);
  res.status(status).json({
    error: status >= 500 ? 'Внутренняя ошибка сервера.' : err.message
  });
});

async function start() {
  let lastError;
  for (let attempt = 1; attempt <= 30; attempt++) {
    try {
      await pool.query('SELECT 1');
      await ensureSchema();
      lastError = null;
      break;
    } catch (error) {
      lastError = error;
      console.error('Database not ready (' + attempt + '/30):', error.message);
      await new Promise(resolve => setTimeout(resolve, 2000));
    }
  }
  if (lastError) throw lastError;
  app.listen(PORT, '0.0.0.0', () => console.log('Gpt-chatinger listening on port ' + PORT));
}

start().catch(error => {
  console.error('Startup failed:', error);
  process.exit(1);
});
 + values.length);
  }
  if (updates.length) {
    updates.push('updated_at=NOW()');
    await pool.query(
      'UPDATE conversations SET ' + updates.join(',') + ' WHERE id=$1 AND user_id=$2',
      values
    );
  }
  res.json({ ok: true });
  if (Object.prototype.hasOwnProperty.call(req.body || {}, 'selectedModel')) {
    broadcastAdmins({ type: 'model_selection', nick: req.user.nickname, chat_id: req.params.id, selectedModel: req.body.selectedModel });
  }
}));
app.delete('/api/chats/:id', requireAuth, asyncRoute(async (req, res) => {
  const result = await pool.query(
    'DELETE FROM conversations WHERE id=$1 AND user_id=$2 RETURNING id',
    [req.params.id, req.user.id]
  );
  if (!result.rowCount) return res.status(404).json({ error: 'Диалог не найден.' });
  res.json({ ok: true });
}));
app.post('/api/chats/:id/messages', requireAuth, asyncRoute(async (req, res) => {
  const chat = await getOwnedConversation(req.params.id, req.user.id);
  if (!chat) return res.status(404).json({ error: 'Диалог не найден.' });
  if (chat.locked) return res.status(423).json({ error: 'Этот чат заблокирован.' });
  const text = String(req.body && req.body.text || '').trim();
  const selectedModel = String(req.body && req.body.selectedModel || chat.selected_model || 'GPT 6.3 Astra');
  if (!text || text.length > 20000) return res.status(400).json({ error: 'Сообщение пустое или слишком длинное.' });
  if (!AVAILABLE_MODELS.has(selectedModel)) return res.status(400).json({ error: 'Неизвестная модель.' });
  const title = chat.title === 'Новый чат' ? text.slice(0,38) + (text.length > 38 ? '…' : '') : chat.title;
  await pool.query(
    'UPDATE conversations SET title=$2,updated_at=NOW(),unread_count=unread_count+1 WHERE id=$1',
    [chat.id, title]
  );
  const message = await insertMessage(chat.id, 'user', text, null, selectedModel);
  const payload = {
    type: 'message',
    nick: req.user.nickname,
    chat_id: chat.id,
    text,
    selectedModel,
    message: { id: message.id, role: 'user', type: 'client', text, selectedModel, createdAt: new Date(message.created_at).getTime() },
    conversation: { id: chat.id, title }
  };
  broadcastAdmins(payload);
  res.status(201).json({ ok: true, message: payload.message, title });
}));
app.post('/api/chats/:id/attachments', requireAuth, upload.single('file'), asyncRoute(async (req, res) => {
  const chat = await getOwnedConversation(req.params.id, req.user.id);
  if (!chat) return res.status(404).json({ error: 'Диалог не найден.' });
  if (chat.locked) return res.status(423).json({ error: 'Этот чат заблокирован.' });
  if (!req.file) return res.status(400).json({ error: 'Файл не получен.' });
  const file = await storeAttachment(req.file, chat.id);
  const selectedModel = String(req.body && req.body.selectedModel || chat.selected_model || 'GPT 6.3 Astra');
  if (!AVAILABLE_MODELS.has(selectedModel)) return res.status(400).json({ error: 'Неизвестная модель.' });
  const message = await insertMessage(chat.id, 'user', '', file.id, selectedModel);
  await pool.query('UPDATE conversations SET updated_at=NOW(),unread_count=unread_count+1 WHERE id=$1', [chat.id]);
  const attachment = publicAttachment(file);
  broadcastAdmins({
    type: 'message', nick: req.user.nickname, chat_id: chat.id, text: '',
    selectedModel, attachment, message: {
      id: message.id, role: 'user', type: 'client', text: '', selectedModel, attachment,
      createdAt: new Date(message.created_at).getTime()
    },
    conversation: { id: chat.id, title: chat.title }
  });
  res.status(201).json({ attachment });
}));

app.get('/api/events', requireAuth, (req, res) => {
  const key = req.user.id;
  addStream(userStreams, key, res);
  openSse(req, res, () => removeStream(userStreams, key, res));
});

app.get('/api/admin/dashboard', requireAdmin, asyncRoute(async (req, res) => {
  const chats = await loadChats(null, true);
  const grouped = new Map();
  for (const chat of chats) {
    if (!grouped.has(chat.nickname)) grouped.set(chat.nickname, { chats: Object.create(null) });
    grouped.get(chat.nickname).chats[chat.id] = {
      id: chat.id, title: chat.title, selectedModel: chat.selectedModel, updatedAt: chat.updatedAt, unread: chat.unread,
      messages: chat.messages.map(message => ({
        type: message.type, text: message.text, selectedModel: message.selectedModel,
        attachment: message.attachment, createdAt: message.createdAt
      }))
    };
  }
  res.json({ users: Array.from(grouped, ([nickname, value]) => ({ nickname, chats: Object.values(value.chats) })) });
}));
app.post('/api/admin/chats/:id/read', requireAdmin, asyncRoute(async (req, res) => {
  await pool.query('UPDATE conversations SET unread_count=0 WHERE id=$1', [req.params.id]);
  res.json({ ok: true });
}));
app.post('/api/admin/chats/:id/messages', requireAdmin, asyncRoute(async (req, res) => {
  const chatResult = await pool.query(
    'SELECT c.id,c.title,u.id AS user_id,u.nickname FROM conversations c JOIN users u ON u.id=c.user_id WHERE c.id=$1',
    [req.params.id]
  );
  const chat = chatResult.rows[0];
  if (!chat) return res.status(404).json({ error: 'Диалог не найден.' });
  const text = String(req.body && req.body.text || '').trim();
  if (!text || text.length > 20000) return res.status(400).json({ error: 'Сообщение пустое или слишком длинное.' });
  const message = await insertMessage(chat.id, 'assistant', text);
  await pool.query('UPDATE conversations SET updated_at=NOW(),unread_count=0 WHERE id=$1', [chat.id]);
  const payload = {
    type: 'message', chat_id: chat.id,
    message: { id: message.id, role: 'ai', type: 'admin', text, createdAt: new Date(message.created_at).getTime() }
  };
  broadcastUser(chat.user_id, payload);
  res.status(201).json({ ok: true, message: payload.message });
}));
app.post('/api/admin/chats/:id/attachments', requireAdmin, upload.single('file'), asyncRoute(async (req, res) => {
  const chatResult = await pool.query('SELECT id,user_id FROM conversations WHERE id=$1', [req.params.id]);
  const chat = chatResult.rows[0];
  if (!chat) return res.status(404).json({ error: 'Диалог не найден.' });
  if (!req.file) return res.status(400).json({ error: 'Файл не получен.' });
  const file = await storeAttachment(req.file, chat.id);
  const message = await insertMessage(chat.id, 'assistant', '', file.id);
  await pool.query('UPDATE conversations SET updated_at=NOW(),unread_count=0 WHERE id=$1', [chat.id]);
  const attachment = publicAttachment(file);
  broadcastUser(chat.user_id, {
    type: 'message', chat_id: chat.id,
    message: { id: message.id, role: 'ai', type: 'admin', text: '', attachment, createdAt: new Date(message.created_at).getTime() }
  });
  res.status(201).json({ attachment });
}));
app.get('/api/admin/events', requireAdmin, (req, res) => {
  adminStreams.add(res);
  openSse(req, res, () => adminStreams.delete(res));
});

app.get('/api/files/:id', requireAuth, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT a.*,c.user_id FROM attachments a JOIN conversations c ON c.id=a.conversation_id WHERE a.id=$1`,
    [req.params.id]
  );
  const file = result.rows[0];
  if (!file || (req.user.role !== 'admin' && file.user_id !== req.user.id)) {
    return res.status(404).json({ error: 'Файл не найден.' });
  }
  const object = await s3.send(new GetObjectCommand({
    Bucket: process.env.S3_BUCKET,
    Key: file.s3_key
  }));
  res.setHeader('Content-Type', file.content_type);
  res.setHeader('Content-Length', String(file.size_bytes));
  res.setHeader('Content-Disposition', 'inline; filename*=UTF-8\'\'' + encodeURIComponent(file.filename));
  await pipe(object.Body, res);
}));

app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'admin.html')));
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'GPT.html')));
app.use(express.static(__dirname, { extensions: ['html'], maxAge: process.env.NODE_ENV === 'production' ? '1h' : 0 }));

app.use((err, req, res, next) => {
  console.error('Request error:', err);
  if (res.headersSent) return next(err);
  const status = Number(err.status) || (err instanceof multer.MulterError ? 400 : 500);
  res.status(status).json({
    error: status >= 500 ? 'Внутренняя ошибка сервера.' : err.message
  });
});

async function start() {
  let lastError;
  for (let attempt = 1; attempt <= 30; attempt++) {
    try {
      await pool.query('SELECT 1');
      await ensureSchema();
      lastError = null;
      break;
    } catch (error) {
      lastError = error;
      console.error('Database not ready (' + attempt + '/30):', error.message);
      await new Promise(resolve => setTimeout(resolve, 2000));
    }
  }
  if (lastError) throw lastError;
  app.listen(PORT, '0.0.0.0', () => console.log('Gpt-chatinger listening on port ' + PORT));
}

start().catch(error => {
  console.error('Startup failed:', error);
  process.exit(1);
});
 + values.length);
  }
  if (updates.length) {
    updates.push('updated_at=NOW()');
    await pool.query(
      'UPDATE conversations SET ' + updates.join(',') + ' WHERE id=$1 AND user_id=$2',
      values
    );
  }
  res.json({ ok: true });
}));
app.delete('/api/chats/:id', requireAuth, asyncRoute(async (req, res) => {
  const result = await pool.query(
    'DELETE FROM conversations WHERE id=$1 AND user_id=$2 RETURNING id',
    [req.params.id, req.user.id]
  );
  if (!result.rowCount) return res.status(404).json({ error: 'Диалог не найден.' });
  res.json({ ok: true });
}));
app.post('/api/chats/:id/messages', requireAuth, asyncRoute(async (req, res) => {
  const chat = await getOwnedConversation(req.params.id, req.user.id);
  if (!chat) return res.status(404).json({ error: 'Диалог не найден.' });
  if (chat.locked) return res.status(423).json({ error: 'Этот чат заблокирован.' });
  const text = String(req.body && req.body.text || '').trim();
  const selectedModel = String(req.body && req.body.selectedModel || 'GPT 6.3 Astra');
  if (!text || text.length > 20000) return res.status(400).json({ error: 'Сообщение пустое или слишком длинное.' });
  if (!AVAILABLE_MODELS.has(selectedModel)) return res.status(400).json({ error: 'Неизвестная модель.' });
  const title = chat.title === 'Новый чат' ? text.slice(0,38) + (text.length > 38 ? '…' : '') : chat.title;
  await pool.query(
    'UPDATE conversations SET title=$2,updated_at=NOW(),unread_count=unread_count+1 WHERE id=$1',
    [chat.id, title]
  );
  const message = await insertMessage(chat.id, 'user', text, null, selectedModel);
  const payload = {
    type: 'message',
    nick: req.user.nickname,
    chat_id: chat.id,
    text,
    selectedModel,
    message: { id: message.id, role: 'user', type: 'client', text, selectedModel, createdAt: new Date(message.created_at).getTime() },
    conversation: { id: chat.id, title }
  };
  broadcastAdmins(payload);
  res.status(201).json({ ok: true, message: payload.message, title });
}));
app.post('/api/chats/:id/attachments', requireAuth, upload.single('file'), asyncRoute(async (req, res) => {
  const chat = await getOwnedConversation(req.params.id, req.user.id);
  if (!chat) return res.status(404).json({ error: 'Диалог не найден.' });
  if (chat.locked) return res.status(423).json({ error: 'Этот чат заблокирован.' });
  if (!req.file) return res.status(400).json({ error: 'Файл не получен.' });
  const file = await storeAttachment(req.file, chat.id);
  const selectedModel = String(req.body && req.body.selectedModel || 'GPT 6.3 Astra');
  if (!AVAILABLE_MODELS.has(selectedModel)) return res.status(400).json({ error: 'Неизвестная модель.' });
  const message = await insertMessage(chat.id, 'user', '', file.id, selectedModel);
  await pool.query('UPDATE conversations SET updated_at=NOW(),unread_count=unread_count+1 WHERE id=$1', [chat.id]);
  const attachment = publicAttachment(file);
  broadcastAdmins({
    type: 'message', nick: req.user.nickname, chat_id: chat.id, text: '',
    selectedModel, attachment, message: {
      id: message.id, role: 'user', type: 'client', text: '', selectedModel, attachment,
      createdAt: new Date(message.created_at).getTime()
    },
    conversation: { id: chat.id, title: chat.title }
  });
  res.status(201).json({ attachment });
}));

app.get('/api/events', requireAuth, (req, res) => {
  const key = req.user.id;
  addStream(userStreams, key, res);
  openSse(req, res, () => removeStream(userStreams, key, res));
});

app.get('/api/admin/dashboard', requireAdmin, asyncRoute(async (req, res) => {
  const chats = await loadChats(null, true);
  const grouped = new Map();
  for (const chat of chats) {
    if (!grouped.has(chat.nickname)) grouped.set(chat.nickname, { chats: Object.create(null) });
    grouped.get(chat.nickname).chats[chat.id] = {
      id: chat.id, title: chat.title, updatedAt: chat.updatedAt, unread: chat.unread,
      messages: chat.messages.map(message => ({
        type: message.type, text: message.text, selectedModel: message.selectedModel,
        attachment: message.attachment, createdAt: message.createdAt
      }))
    };
  }
  res.json({ users: Array.from(grouped, ([nickname, value]) => ({ nickname, chats: Object.values(value.chats) })) });
}));
app.post('/api/admin/chats/:id/read', requireAdmin, asyncRoute(async (req, res) => {
  await pool.query('UPDATE conversations SET unread_count=0 WHERE id=$1', [req.params.id]);
  res.json({ ok: true });
}));
app.post('/api/admin/chats/:id/messages', requireAdmin, asyncRoute(async (req, res) => {
  const chatResult = await pool.query(
    'SELECT c.id,c.title,u.id AS user_id,u.nickname FROM conversations c JOIN users u ON u.id=c.user_id WHERE c.id=$1',
    [req.params.id]
  );
  const chat = chatResult.rows[0];
  if (!chat) return res.status(404).json({ error: 'Диалог не найден.' });
  const text = String(req.body && req.body.text || '').trim();
  if (!text || text.length > 20000) return res.status(400).json({ error: 'Сообщение пустое или слишком длинное.' });
  const message = await insertMessage(chat.id, 'assistant', text);
  await pool.query('UPDATE conversations SET updated_at=NOW(),unread_count=0 WHERE id=$1', [chat.id]);
  const payload = {
    type: 'message', chat_id: chat.id,
    message: { id: message.id, role: 'ai', type: 'admin', text, createdAt: new Date(message.created_at).getTime() }
  };
  broadcastUser(chat.user_id, payload);
  res.status(201).json({ ok: true, message: payload.message });
}));
app.post('/api/admin/chats/:id/attachments', requireAdmin, upload.single('file'), asyncRoute(async (req, res) => {
  const chatResult = await pool.query('SELECT id,user_id FROM conversations WHERE id=$1', [req.params.id]);
  const chat = chatResult.rows[0];
  if (!chat) return res.status(404).json({ error: 'Диалог не найден.' });
  if (!req.file) return res.status(400).json({ error: 'Файл не получен.' });
  const file = await storeAttachment(req.file, chat.id);
  const message = await insertMessage(chat.id, 'assistant', '', file.id);
  await pool.query('UPDATE conversations SET updated_at=NOW(),unread_count=0 WHERE id=$1', [chat.id]);
  const attachment = publicAttachment(file);
  broadcastUser(chat.user_id, {
    type: 'message', chat_id: chat.id,
    message: { id: message.id, role: 'ai', type: 'admin', text: '', attachment, createdAt: new Date(message.created_at).getTime() }
  });
  res.status(201).json({ attachment });
}));
app.get('/api/admin/events', requireAdmin, (req, res) => {
  adminStreams.add(res);
  openSse(req, res, () => adminStreams.delete(res));
});

app.get('/api/files/:id', requireAuth, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT a.*,c.user_id FROM attachments a JOIN conversations c ON c.id=a.conversation_id WHERE a.id=$1`,
    [req.params.id]
  );
  const file = result.rows[0];
  if (!file || (req.user.role !== 'admin' && file.user_id !== req.user.id)) {
    return res.status(404).json({ error: 'Файл не найден.' });
  }
  const object = await s3.send(new GetObjectCommand({
    Bucket: process.env.S3_BUCKET,
    Key: file.s3_key
  }));
  res.setHeader('Content-Type', file.content_type);
  res.setHeader('Content-Length', String(file.size_bytes));
  res.setHeader('Content-Disposition', 'inline; filename*=UTF-8\'\'' + encodeURIComponent(file.filename));
  await pipe(object.Body, res);
}));

app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'admin.html')));
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'GPT.html')));
app.use(express.static(__dirname, { extensions: ['html'], maxAge: process.env.NODE_ENV === 'production' ? '1h' : 0 }));

app.use((err, req, res, next) => {
  console.error('Request error:', err);
  if (res.headersSent) return next(err);
  const status = Number(err.status) || (err instanceof multer.MulterError ? 400 : 500);
  res.status(status).json({
    error: status >= 500 ? 'Внутренняя ошибка сервера.' : err.message
  });
});

async function start() {
  let lastError;
  for (let attempt = 1; attempt <= 30; attempt++) {
    try {
      await pool.query('SELECT 1');
      await ensureSchema();
      lastError = null;
      break;
    } catch (error) {
      lastError = error;
      console.error('Database not ready (' + attempt + '/30):', error.message);
      await new Promise(resolve => setTimeout(resolve, 2000));
    }
  }
  if (lastError) throw lastError;
  app.listen(PORT, '0.0.0.0', () => console.log('Gpt-chatinger listening on port ' + PORT));
}

start().catch(error => {
  console.error('Startup failed:', error);
  process.exit(1);
});
