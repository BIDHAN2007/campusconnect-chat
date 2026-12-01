/**
 * CampusConnect Chat Service (Socket.IO)
 * Port 3003. Path '/' (gateway forwards based on path '/').
 * Auth: JWT HS256 via handshake auth {token} or cookie `cc_session`.
 * DB: dual-driver (SQLite for development, PostgreSQL for production/Supabase)
 *     via db.ts — CHAT_DATABASE_URL / DATABASE_URL selects the backend.
 * Every operation re-verifies group membership in DB before acting.
 */
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Server, type Socket } from 'socket.io';
import { createDriver, ts, type DbDriver, type SqlParam } from './db';

// ---------------- environment ----------------
// The chat service is an independent process: it loads the project root `.env`
// (two levels up) so it shares the same secrets as the main app, while real
// process env vars always win.
const SERVICE_DIR = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = resolve(SERVICE_DIR, '..', '..');
function loadProjectEnv() {
  const envPath = join(PROJECT_ROOT, '.env');
  if (!existsSync(envPath)) return;
  try {
    for (const line of readFileSync(envPath, 'utf8').split('\n')) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const eq = trimmed.indexOf('=');
      if (eq <= 0) continue;
      const key = trimmed.slice(0, eq).trim();
      const val = trimmed.slice(eq + 1).trim().replace(/^"|"$/g, '');
      if (process.env[key] === undefined) process.env[key] = val;
    }
  } catch { /* env file is optional */ }
}
loadProjectEnv();

// Render (and most PaaS hosts) inject PORT; sandbox/dev uses CHAT_PORT; default 3003.
const PORT = Number(process.env.PORT || process.env.CHAT_PORT || 3003);

// JWT secret must come from the environment. No insecure default in production.
function requiredSecret(name: string): string {
  const value = process.env[name];
  if (value && value.length >= 16) return value;
  if (process.env.NODE_ENV === 'production') {
    throw new Error(`[chat-service] Missing or weak ${name}. Set a strong secret (>= 16 chars) before starting the service.`);
  }
  return value || `${name}-development-only-secret-do-not-use-in-production`;
}
const JWT_SECRET = requiredSecret('JWT_SECRET');

// Database: postgres://… → PostgreSQL (production / Supabase); anything else →
// SQLite file (development). Falls back to the project db folder — never a
// machine-specific absolute path. Production never silently creates an empty
// SQLite database.
const DATABASE_CFG = (
  process.env.CHAT_DATABASE_URL ||
  process.env.DATABASE_URL ||
  join(PROJECT_ROOT, 'db', 'custom.db')
).trim();
const IS_POSTGRES = /^postgres(ql)?:\/\//i.test(DATABASE_CFG);
const IS_PROD = process.env.NODE_ENV === 'production';
if (!IS_POSTGRES) {
  const sqlitePath = DATABASE_CFG.replace(/^file:/, '');
  if (!existsSync(sqlitePath) && IS_PROD) {
    throw new Error(`[chat-service] Database not found at ${sqlitePath}. Configure CHAT_DATABASE_URL.`);
  }
}

const db: DbDriver = createDriver(DATABASE_CFG, !IS_PROD);
db.ping()
  .then((ok) => {
    if (!ok) throw new Error('[chat-service] Database ping failed at startup');
    console.log(`[chat-service] Database ready (${db.kind}: ${IS_POSTGRES ? 'postgres' : DATABASE_CFG.replace(/^file:/, '')})`);
  })
  .catch((err) => {
    console.error('[chat-service] FATAL: database not reachable:', err instanceof Error ? err.message : err);
    process.exit(1);
  });

// ---------------- JWT (HS256, base64url) ----------------

function b64url(input: Buffer | string): string {
  return Buffer.from(input)
    .toString('base64')
    .replace(/=+$/, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function b64urlDecode(str: string): Buffer {
  return Buffer.from(str.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

interface JwtPayload {
  sub: string;
  role?: string;
  exp: number;
  [k: string]: unknown;
}

function verifyJwt(token: string): JwtPayload | null {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [header, payload, signature] = parts;
    const expectedSig = b64url(
      createHmac('sha256', JWT_SECRET).update(`${header}.${payload}`).digest()
    );
    const a = Buffer.from(signature);
    const b = Buffer.from(expectedSig);
    if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
    const parsed = JSON.parse(b64urlDecode(payload).toString('utf8'));
    if (!parsed || typeof parsed !== 'object') return null;
    const exp = (parsed as JwtPayload).exp;
    if (typeof exp !== 'number' || exp <= Date.now() / 1000) return null;
    if (typeof (parsed as JwtPayload).sub !== 'string' || !(parsed as JwtPayload).sub) return null;
    return parsed as JwtPayload;
  } catch {
    return null;
  }
}

// ---------------- SQL statements (quoted identifiers: portable across SQLite/PostgreSQL) ----------------
// The service speaks epoch-milliseconds internally; ts() marks timestamp binds.

interface UserRow {
  id: string;
  email: string;
  name: string;
  role: string;
  status: string;
  avatarEmoji: string;
}

interface MemberRow {
  id: string;
  groupId: string;
  userId: string;
  role: string;
  status: string;
  joinedAt: number;
}

interface MessageRow {
  id: string;
  groupId: string;
  userId: string;
  content: string;
  replyToId: string | null;
  deletedAt: number | null;
  createdAt: number;
}

const SQL = {
  userById:
    'SELECT "id", "email", "name", "role", "status", "avatarEmoji" FROM "User" WHERE "id" = ?',
  member:
    'SELECT "id", "groupId", "userId", "role", "status", "joinedAt" FROM "GroupMember" WHERE "groupId" = ? AND "userId" = ?',
  memberCount:
    `SELECT COUNT(*) AS c FROM "GroupMember" WHERE "groupId" = ? AND "status" = 'ACTIVE'`,
  messageById:
    'SELECT "id", "groupId", "userId", "content", "replyToId", "deletedAt", "createdAt" FROM "GroupMessage" WHERE "id" = ?',
  insertMessage:
    'INSERT INTO "GroupMessage" ("id", "groupId", "userId", "content", "replyToId", "deletedAt", "createdAt") VALUES (?, ?, ?, ?, ?, NULL, ?)',
  softDeleteMessage:
    'UPDATE "GroupMessage" SET "deletedAt" = ? WHERE "id" = ?',
  findReaction:
    'SELECT "id" FROM "MessageReaction" WHERE "messageId" = ? AND "userId" = ? AND "emoji" = ?',
  insertReaction:
    'INSERT INTO "MessageReaction" ("id", "messageId", "userId", "emoji", "createdAt") VALUES (?, ?, ?, ?, ?)',
  deleteReaction:
    'DELETE FROM "MessageReaction" WHERE "id" = ?',
  reactionsForMessage:
    'SELECT "emoji", "userId" FROM "MessageReaction" WHERE "messageId" = ?',

  convById:
    'SELECT "id", "type", "name", "createdAt", "updatedAt" FROM "Conversation" WHERE "id" = ?',
  myConvs:
    `SELECT c."id", c."type", c."name", c."createdAt", c."updatedAt"
     FROM "Conversation" c JOIN "ConversationParticipant" p ON p."conversationId" = c."id"
     WHERE p."userId" = ? ORDER BY c."updatedAt" DESC`,
  convParticipants:
    `SELECT p."userId", p."role", p."lastReadAt", u."name", u."email", u."avatarEmoji", u."status"
     FROM "ConversationParticipant" p JOIN "User" u ON u."id" = p."userId" WHERE p."conversationId" = ?`,
  partOf:
    'SELECT "id", "conversationId", "userId", "role", "lastReadAt", "joinedAt" FROM "ConversationParticipant" WHERE "conversationId" = ? AND "userId" = ?',
  findDirectConv:
    `SELECT c."id" FROM "Conversation" c
     JOIN "ConversationParticipant" a ON a."conversationId" = c."id" AND a."userId" = ?
     JOIN "ConversationParticipant" b ON b."conversationId" = c."id" AND b."userId" = ?
     WHERE c."type" = 'DIRECT' LIMIT 1`,
  insertConv:
    'INSERT INTO "Conversation" ("id", "type", "name", "createdAt", "updatedAt") VALUES (?, ?, NULL, ?, ?)',
  insertPart:
    'INSERT INTO "ConversationParticipant" ("id", "conversationId", "userId", "role", "lastReadAt", "joinedAt") VALUES (?, ?, ?, ?, NULL, ?)',
  insertConvMsg:
    'INSERT INTO "ConversationMessage" ("id", "conversationId", "userId", "content", "deletedAt", "createdAt") VALUES (?, ?, ?, ?, NULL, ?)',
  convMsgsBefore:
    'SELECT "id", "conversationId", "userId", "content", "deletedAt", "createdAt" FROM "ConversationMessage" WHERE "conversationId" = ? AND "createdAt" < ? ORDER BY "createdAt" DESC LIMIT ?',
  convLastMsg:
    'SELECT "id", "conversationId", "userId", "content", "deletedAt", "createdAt" FROM "ConversationMessage" WHERE "conversationId" = ? ORDER BY "createdAt" DESC LIMIT 1',
  unreadCount:
    'SELECT COUNT(*) AS c FROM "ConversationMessage" WHERE "conversationId" = ? AND "userId" != ? AND "createdAt" > ?',
  touchConv:
    'UPDATE "Conversation" SET "updatedAt" = ? WHERE "id" = ?',
  setRead:
    'UPDATE "ConversationParticipant" SET "lastReadAt" = ? WHERE "conversationId" = ? AND "userId" = ?',
} as const;

// ---------------- Direct messages (private conversations) ----------------

interface ConvRow {
  id: string;
  type: string;
  name: string | null;
  createdAt: number;
  updatedAt: number;
}

interface ConvMsgRow {
  id: string;
  conversationId: string;
  userId: string;
  content: string;
  deletedAt: number | null;
  createdAt: number;
}

interface ConvPartRow {
  id: string;
  conversationId: string;
  userId: string;
  role: string;
  lastReadAt: number | null;
  joinedAt: number;
}

interface ConvParticipantViewRow {
  userId: string;
  role: string;
  lastReadAt: number | null;
  name: string;
  email: string;
  avatarEmoji: string;
  status: string;
}

function convRoom(conversationId: string): string {
  return `conv:${conversationId}`;
}

function userRoom(userId: string): string {
  return `user:${userId}`;
}

// userId -> count of live sockets (DM presence across all conversations)
const dmPresence = new Map<string, number>();

function dmPresenceAdd(userId: string): void {
  dmPresence.set(userId, (dmPresence.get(userId) ?? 0) + 1);
}

function dmPresenceRemove(userId: string): boolean {
  const n = (dmPresence.get(userId) ?? 0) - 1;
  if (n > 0) {
    dmPresence.set(userId, n);
    return false;
  }
  dmPresence.delete(userId);
  return true; // user went fully offline
}

function dmOnline(userId: string): boolean {
  return (dmPresence.get(userId) ?? 0) > 0;
}

// emit dm:presence for every conversation the user participates in
async function emitDmPresenceForUser(io: Server, userId: string): Promise<void> {
  const convs = await db.getAll<ConvRow>(SQL.myConvs, [userId]);
  for (const c of convs) {
    const parts = await db.getAll<ConvParticipantViewRow>(SQL.convParticipants, [c.id]);
    const online = parts.filter((p) => dmOnline(p.userId)).map((p) => p.userId);
    io.to(convRoom(c.id)).emit('dm:presence', { conversationId: c.id, online });
  }
}

async function dmMessageView(row: ConvMsgRow) {
  const author = await db.getOne<UserRow>(SQL.userById, [row.userId]);
  return {
    id: row.id,
    conversationId: row.conversationId,
    userId: row.userId,
    content: row.deletedAt ? '' : row.content,
    deleted: !!row.deletedAt,
    deletedAt: row.deletedAt ? new Date(row.deletedAt).toISOString() : null,
    createdAt: new Date(row.createdAt).toISOString(),
    user: author
      ? { id: author.id, name: author.name, email: author.email, avatarEmoji: author.avatarEmoji }
      : null,
  };
}

async function conversationView(conv: ConvRow, forUserId: string) {
  const parts = await db.getAll<ConvParticipantViewRow>(SQL.convParticipants, [conv.id]);
  const myPart = parts.find((p) => p.userId === forUserId) ?? null;
  const others = parts
    .filter((p) => p.userId !== forUserId)
    .map((p) => ({
      userId: p.userId,
      role: p.role,
      lastReadAt: p.lastReadAt ? new Date(p.lastReadAt).toISOString() : null,
      user: { id: p.userId, name: p.name, email: p.email, avatarEmoji: p.avatarEmoji },
    }));
  const last = await db.getOne<ConvMsgRow>(SQL.convLastMsg, [conv.id]);
  const unreadRow = await db.getOne<{ c: number }>(SQL.unreadCount, [
    conv.id,
    forUserId,
    ts(myPart?.lastReadAt ?? 0),
  ]);
  const lastAuthor = last ? await db.getOne<UserRow>(SQL.userById, [last.userId]) : null;
  return {
    id: conv.id,
    type: conv.type,
    name: conv.name ?? null,
    createdAt: new Date(conv.createdAt).toISOString(),
    updatedAt: new Date(conv.updatedAt).toISOString(),
    myLastReadAt: myPart?.lastReadAt ? new Date(myPart.lastReadAt).toISOString() : null,
    other: conv.type === 'DIRECT' ? (others[0] ?? null) : null,
    participants: others,
    lastMessage: last
      ? {
          id: last.id,
          content: last.deletedAt ? '' : last.content,
          deleted: !!last.deletedAt,
          createdAt: new Date(last.createdAt).toISOString(),
          userId: last.userId,
          user: lastAuthor
            ? { id: lastAuthor.id, name: lastAuthor.name, avatarEmoji: lastAuthor.avatarEmoji }
            : null,
        }
      : null,
    unread: unreadRow?.c ?? 0,
  };
}

// ---------------- Presence ----------------
// groupId -> (userId -> count of live sockets)
const presence = new Map<string, Map<string, number>>();
// socket.id -> Set<groupId> the socket has joined
const socketGroups = new Map<string, Set<string>>();

function roomFor(groupId: string): string {
  return `group:${groupId}`;
}

function presenceAdd(groupId: string, userId: string): void {
  let m = presence.get(groupId);
  if (!m) {
    m = new Map();
    presence.set(groupId, m);
  }
  m.set(userId, (m.get(userId) ?? 0) + 1);
}

function presenceRemove(groupId: string, userId: string): boolean {
  const m = presence.get(groupId);
  if (!m) return false;
  const n = (m.get(userId) ?? 0) - 1;
  if (n > 0) {
    m.set(userId, n);
    return false;
  }
  m.delete(userId);
  if (m.size === 0) presence.delete(groupId);
  return true; // user went offline in this group
}

function onlineUsers(groupId: string): string[] {
  const m = presence.get(groupId);
  return m ? [...m.keys()] : [];
}

function emitPresence(io: Server, groupId: string, memberCount?: number): void {
  io.to(roomFor(groupId)).emit('presence:update', {
    groupId,
    online: onlineUsers(groupId),
    ...(memberCount !== undefined ? { memberCount } : {}),
  });
}

// ---------------- Rate limiting (10 msgs / 5s per user) ----------------

const RATE_MAX = 10;
const RATE_WINDOW_MS = 5000;
const rateBuckets = new Map<string, number[]>(); // userId -> timestamps

function rateAllow(userId: string): boolean {
  const now = Date.now();
  const arr = (rateBuckets.get(userId) ?? []).filter((t) => now - t < RATE_WINDOW_MS);
  if (arr.length >= RATE_MAX) {
    rateBuckets.set(userId, arr);
    return false;
  }
  arr.push(now);
  rateBuckets.set(userId, arr);
  return true;
}

// ---------------- Membership helper ----------------

async function activeMembership(groupId: string, userId: string): Promise<MemberRow | null> {
  if (typeof groupId !== 'string' || !groupId) return null;
  const row = await db.getOne<MemberRow>(SQL.member, [groupId, userId]);
  if (!row || row.status !== 'ACTIVE') return null;
  return row;
}

// ---------------- HTTP + Socket.IO server ----------------

const httpServer = createServer((req: IncomingMessage, res: ServerResponse) => {
  // Health check (async DB ping; handles GET/HEAD and query strings for Render probes)
  const pathname = (req.url ?? '/').split('?')[0];
  if ((req.method === 'GET' || req.method === 'HEAD') && (pathname === '/' || pathname === '/health')) {
    db.ping()
      .then((ok) => {
        const body = JSON.stringify({
          ok,
          db: db.kind,
          service: 'chat-service',
          port: PORT,
          corsConfigured: !IS_PROD || Boolean(process.env.CHAT_CORS_ORIGIN?.trim()),
        });
        res.writeHead(ok ? 200 : 503, { 'Content-Type': 'application/json' });
        res.end(req.method === 'HEAD' ? undefined : body);
      })
      .catch(() => {
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end(req.method === 'HEAD' ? undefined : JSON.stringify({ ok: false, db: db.kind, service: 'chat-service' }));
      });
    return;
  }
  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: 'Not found' }));
});

// CORS: in development any origin may connect (sandbox preview proxies vary);
// production pins allowed Vercel/custom origins via comma-separated CHAT_CORS_ORIGIN.
function normalizeOrigin(raw: string): string {
  return raw.trim().replace(/\/+$/, '');
}

function compileOriginMatcher(pattern: string): (origin: string) => boolean {
  const norm = normalizeOrigin(pattern);
  if (!norm.includes('*')) {
    return (origin) => normalizeOrigin(origin) === norm;
  }
  const escaped = norm.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*');
  const re = new RegExp(`^${escaped}$`, 'i');
  return (origin) => re.test(normalizeOrigin(origin));
}

type CorsOriginOption =
  | string
  | boolean
  | ((origin: string | undefined, cb: (err: Error | null, allow?: boolean) => void) => void);

function resolveCorsOrigin(): CorsOriginOption {
  const raw = process.env.CHAT_CORS_ORIGIN?.trim();
  if (!raw) {
    if (IS_PROD) {
      console.warn('[chat-service] CHAT_CORS_ORIGIN is unset in production — cross-origin browser requests will be rejected.');
      return false;
    }
    console.warn('[chat-service] CORS allows all origins — set CHAT_CORS_ORIGIN in production.');
    return '*';
  }
  if (raw === '*') {
    console.warn('[chat-service] CHAT_CORS_ORIGIN=* allows all origins.');
    return '*';
  }
  const matchers = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
    .map(compileOriginMatcher);
  if (matchers.length === 0) return false;
  return (origin, cb) => {
    if (!origin) return cb(null, true);
    const allowed = matchers.some((fn) => fn(origin));
    if (allowed) return cb(null, true);
    console.warn(`[chat-service] Blocked CORS origin: ${origin}`);
    return cb(null, false);
  };
}

const CORS_ORIGIN = resolveCorsOrigin();

const io = new Server(httpServer, {
  // Engine.IO path is the default '/socket.io' (what the browser client uses).
  // It must NOT be '/' — a root path would intercept every URL and shadow the
  // plain-HTTP health endpoints below.
  path: '/socket.io',
  cors: {
    origin: CORS_ORIGIN,
    methods: ['GET', 'POST'],
    allowedHeaders: ['Content-Type', 'Authorization'],
  },
  pingTimeout: 60000,
  pingInterval: 25000,
});

interface AuthedUser {
  id: string;
  email: string;
  name: string;
  role: string;
  status: string;
  avatarEmoji: string;
}

function extractTokenFromCookie(cookieHeader: string | undefined): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const name = part.slice(0, idx).trim();
    if (name === 'cc_session') {
      const val = part.slice(idx + 1).trim();
      if (val) return decodeURIComponent(val);
    }
  }
  return null;
}

io.use((socket, next) => {
  (async () => {
    let token: string | null = null;
    const auth = socket.handshake.auth as Record<string, unknown> | undefined;
    if (auth && typeof auth.token === 'string' && auth.token) {
      token = auth.token;
    }
    if (!token) {
      token = extractTokenFromCookie(socket.handshake.headers.cookie as string | undefined);
    }
    if (!token) {
      return next(new Error('Authentication required'));
    }
    const payload = verifyJwt(token);
    if (!payload) {
      return next(new Error('Invalid or expired token'));
    }
    const user = await db.getOne<UserRow>(SQL.userById, [payload.sub]);
    if (!user || user.status !== 'ACTIVE') {
      return next(new Error('User not found or suspended'));
    }
    socket.data.user = user as AuthedUser;
    socket.data.groups = new Set<string>();
    next();
  })().catch((err) => next(new Error('Authentication check failed')));
});

// Register an async socket handler with a storage-error guard, so a DB failure
// never crashes the process or leaks a stack trace to the client.
type AsyncHandler = (payload: any, ack?: (r: unknown) => void) => Promise<void> | void;
function onAsync(socket: Socket, event: string, handler: AsyncHandler): void {
  socket.on(event, async (payload: any, ack?: (r: unknown) => void) => {
    try {
      await handler(payload, ack);
    } catch (err) {
      console.error(`[chat] ${event} failed:`, err instanceof Error ? err.message : err);
      socket.emit('error', { message: 'Internal storage error' });
    }
  });
}

io.on('connection', (socket: Socket) => {
  const user: AuthedUser = socket.data.user;
  console.log(`[chat] connected user=${user.id} (${user.name}) socket=${socket.id}`);

  const sendError = (message: string): void => {
    socket.emit('error', { message });
  };

  // DM presence: personal room + broadcast to the user's conversations
  socket.join(userRoom(user.id));
  dmPresenceAdd(user.id);
  void emitDmPresenceForUser(io, user.id);

  // ---- dm:open { userId } — get-or-create a DIRECT conversation ----
  onAsync(socket, 'dm:open', async (payload: { userId?: string }, ack?: (r: unknown) => void) => {
    const targetId = payload?.userId;
    if (typeof targetId !== 'string' || !targetId) return sendError('userId is required');
    if (targetId === user.id) return sendError('You cannot message yourself');

    const target = await db.getOne<UserRow>(SQL.userById, [targetId]);
    if (!target || target.status !== 'ACTIVE') return sendError('User not found or not active');

    let convId = (await db.getOne<{ id: string }>(SQL.findDirectConv, [user.id, targetId]))?.id;
    if (!convId) {
      convId = randomUUID();
      const now = Date.now();
      await db.run(SQL.insertConv, [convId, 'DIRECT', ts(now), ts(now)]);
      // NOTE: role is bound explicitly ('MEMBER') — the original code passed
      // only 4 values for 5 placeholders, so SQLite bound the timestamp into
      // "role" and left "joinedAt" unset. PostgreSQL's strict parameter count
      // surfaced this latent bug.
      await db.run(SQL.insertPart, [randomUUID(), convId, user.id, 'MEMBER', ts(now)]);
      await db.run(SQL.insertPart, [randomUUID(), convId, targetId, 'MEMBER', ts(now)]);
      console.log(`[chat] dm conversation ${convId} created between ${user.id} and ${targetId}`);
    }

    const conv = await db.getOne<ConvRow>(SQL.convById, [convId]);
    if (!conv) return sendError('Conversation not found');
    socket.join(convRoom(convId));
    // presence for the freshly joined room
    const parts = await db.getAll<ConvParticipantViewRow>(SQL.convParticipants, [convId]);
    const online = parts.filter((p) => dmOnline(p.userId)).map((p) => p.userId);
    socket.emit('dm:presence', { conversationId: convId, online });
    if (typeof ack === 'function') ack({ conversation: await conversationView(conv, user.id) });
  });

  // ---- dm:join { conversationId } ----
  onAsync(socket, 'dm:join', async (payload: { conversationId?: string }, ack?: (r: unknown) => void) => {
    const convId = payload?.conversationId;
    if (typeof convId !== 'string' || !convId) return sendError('conversationId is required');
    const part = await db.getOne<ConvPartRow>(SQL.partOf, [convId, user.id]);
    if (!part) return sendError('You are not a participant of this conversation');

    const conv = await db.getOne<ConvRow>(SQL.convById, [convId]);
    if (!conv) return sendError('Conversation not found');
    socket.join(convRoom(convId));
    const parts = await db.getAll<ConvParticipantViewRow>(SQL.convParticipants, [convId]);
    const online = parts.filter((p) => dmOnline(p.userId)).map((p) => p.userId);
    socket.emit('dm:joined', { conversationId: convId });
    socket.emit('dm:presence', { conversationId: convId, online });
    if (typeof ack === 'function') ack({ conversationId: convId });
  });

  // ---- dm:history { conversationId, before?, limit? } (ack) ----
  onAsync(
    socket,
    'dm:history',
    async (payload: { conversationId?: string; before?: string; limit?: number }, ack?: (r: unknown) => void) => {
      const convId = payload?.conversationId;
      if (typeof convId !== 'string' || !convId) return sendError('conversationId is required');
      const part = await db.getOne<ConvPartRow>(SQL.partOf, [convId, user.id]);
      if (!part) return sendError('You are not a participant of this conversation');

      const limit = Math.min(100, Math.max(1, typeof payload?.limit === 'number' ? payload.limit : 30));
      let beforeMs = Number.MAX_SAFE_INTEGER;
      if (typeof payload?.before === 'string' && payload.before) {
        const t = Date.parse(payload.before);
        if (!isNaN(t)) beforeMs = t;
      }
      const rows = await db.getAll<ConvMsgRow>(SQL.convMsgsBefore, [convId, ts(beforeMs), limit]);
      const messages = await Promise.all(rows.reverse().map(dmMessageView));
      if (typeof ack === 'function') ack({ conversationId: convId, messages });
      else socket.emit('dm:history', { conversationId: convId, messages });
    }
  );

  // ---- dm:send { conversationId, content } ----
  onAsync(socket, 'dm:send', async (payload: { conversationId?: string; content?: string }) => {
    const convId = payload?.conversationId;
    const rawContent = payload?.content;
    if (typeof convId !== 'string' || !convId) return sendError('conversationId is required');
    if (typeof rawContent !== 'string') return sendError('content must be a string');
    const content = rawContent.trim();
    if (content.length === 0) return sendError('content must not be empty');
    if (content.length > 2000) return sendError('content exceeds 2000 characters');

    const part = await db.getOne<ConvPartRow>(SQL.partOf, [convId, user.id]);
    if (!part) return sendError('You are not a participant of this conversation');
    if (!rateAllow(user.id)) return sendError('Rate limit exceeded');

    const id = randomUUID();
    const createdAtMs = Date.now();
    await db.run(SQL.insertConvMsg, [id, convId, user.id, content, ts(createdAtMs)]);
    await db.run(SQL.touchConv, [ts(createdAtMs), convId]);

    const message = await dmMessageView({
      id,
      conversationId: convId,
      userId: user.id,
      content,
      deletedAt: null,
      createdAt: createdAtMs,
    });

    // to everyone in the conversation room
    io.to(convRoom(convId)).emit('dm:new', { conversationId: convId, message });
    // conversation-list updates for every participant (even outside the room)
    const parts = await db.getAll<ConvParticipantViewRow>(SQL.convParticipants, [convId]);
    const conv = await db.getOne<ConvRow>(SQL.convById, [convId]);
    if (conv) {
      for (const p of parts) {
        io.to(userRoom(p.userId)).emit('dm:activity', {
          conversation: await conversationView(conv, p.userId),
        });
      }
    }
    console.log(`[chat] dm ${id} stored in conv=${convId} by user=${user.id}`);
  });

  // ---- dm:typing:start / dm:typing:stop ----
  const dmTypingHandler = (isTyping: boolean) => {
    return async (payload: { conversationId?: string }) => {
      const convId = payload?.conversationId;
      if (typeof convId !== 'string' || !convId) return sendError('conversationId is required');
      if (!(await db.getOne<ConvPartRow>(SQL.partOf, [convId, user.id]))) {
        return sendError('You are not a participant of this conversation');
      }
      socket.to(convRoom(convId)).emit('dm:typing', {
        conversationId: convId,
        userId: user.id,
        name: user.name,
        isTyping,
      });
    };
  };
  onAsync(socket, 'dm:typing:start', dmTypingHandler(true));
  onAsync(socket, 'dm:typing:stop', dmTypingHandler(false));

  // ---- dm:read { conversationId } ----
  onAsync(socket, 'dm:read', async (payload: { conversationId?: string }) => {
    const convId = payload?.conversationId;
    if (typeof convId !== 'string' || !convId) return sendError('conversationId is required');
    if (!(await db.getOne<ConvPartRow>(SQL.partOf, [convId, user.id]))) {
      return sendError('You are not a participant of this conversation');
    }
    const now = Date.now();
    await db.run(SQL.setRead, [ts(now), convId, user.id]);
    io.to(convRoom(convId)).emit('dm:read', {
      conversationId: convId,
      userId: user.id,
      at: new Date(now).toISOString(),
    });
  });

  // ---- group:join ----
  onAsync(socket, 'group:join', async (payload: { groupId?: string }, ack?: (r: unknown) => void) => {
    const groupId = payload?.groupId;
    if (typeof groupId !== 'string' || !groupId) return sendError('groupId is required');
    const membership = await activeMembership(groupId, user.id);
    if (!membership) return sendError('You are not an active member of this group');

    const room = roomFor(groupId);
    const firstJoin = !socket.data.groups.has(groupId);
    socket.join(room);
    socket.data.groups.add(groupId);
    presenceAdd(groupId, user.id);

    const memberCount = (await db.getOne<{ c: number }>(SQL.memberCount, [groupId]))?.c ?? undefined;
    socket.emit('group:joined', { groupId, memberCount });
    // Presence for everyone (including the joiner, so they get the current list + member count)
    emitPresence(io, groupId, memberCount);
    if (firstJoin) console.log(`[chat] user=${user.id} joined group=${groupId}`);
    if (typeof ack === 'function') ack({ groupId, memberCount });
  });

  // ---- message:send ----
  onAsync(
    socket,
    'message:send',
    async (payload: { groupId?: string; content?: string; replyToId?: string | null }) => {
      const groupId = payload?.groupId;
      const rawContent = payload?.content;
      if (typeof groupId !== 'string' || !groupId) return sendError('groupId is required');
      if (typeof rawContent !== 'string') return sendError('content must be a string');
      const content = rawContent.trim();
      if (content.length === 0) return sendError('content must not be empty');
      if (content.length > 2000) return sendError('content exceeds 2000 characters');

      const membership = await activeMembership(groupId, user.id);
      if (!membership) return sendError('You are not an active member of this group');

      let replyToId: string | null = null;
      let replyTo: { id: string; content: string; user: { name: string } | null } | null = null;
      if (payload?.replyToId !== undefined && payload?.replyToId !== null) {
        if (typeof payload.replyToId !== 'string' || !payload.replyToId) {
          return sendError('Invalid replyToId');
        }
        const parent = await db.getOne<MessageRow>(SQL.messageById, [payload.replyToId]);
        if (!parent || parent.groupId !== groupId) return sendError('replyToId not found in this group');
        replyToId = payload.replyToId;
        const parentAuthor = await db.getOne<UserRow>(SQL.userById, [parent.userId]);
        replyTo = {
          id: parent.id,
          content: parent.deletedAt ? '' : parent.content,
          user: parentAuthor ? { name: parentAuthor.name } : null,
        };
      }

      if (!rateAllow(user.id)) return sendError('Rate limit exceeded');

      const id = randomUUID();
      const createdAtMs = Date.now();
      await db.run(SQL.insertMessage, [id, groupId, user.id, content, replyToId, ts(createdAtMs)]);

      const message = {
        id,
        groupId,
        userId: user.id,
        content,
        replyToId,
        replyTo,
        createdAt: new Date(createdAtMs).toISOString(),
        deletedAt: null,
        user: {
          id: user.id,
          name: user.name,
          avatarEmoji: user.avatarEmoji,
          email: user.email,
        },
      };
      io.to(roomFor(groupId)).emit('message:new', { message });
      console.log(`[chat] message ${id} stored in group=${groupId} by user=${user.id}`);
    }
  );

  // ---- typing:start / typing:stop ----
  const typingHandler = (isTyping: boolean) => {
    return async (payload: { groupId?: string }) => {
      const groupId = payload?.groupId;
      if (typeof groupId !== 'string' || !groupId) return sendError('groupId is required');
      if (!(await activeMembership(groupId, user.id))) {
        return sendError('You are not an active member of this group');
      }
      socket.to(roomFor(groupId)).emit('typing', {
        groupId,
        userId: user.id,
        name: user.name,
        isTyping,
      });
    };
  };
  onAsync(socket, 'typing:start', typingHandler(true));
  onAsync(socket, 'typing:stop', typingHandler(false));

  // ---- message:react (toggle) ----
  onAsync(socket, 'message:react', async (payload: { messageId?: string; emoji?: string }) => {
    const messageId = payload?.messageId;
    const emoji = payload?.emoji;
    if (typeof messageId !== 'string' || !messageId) return sendError('messageId is required');
    if (typeof emoji !== 'string' || !emoji.trim()) return sendError('emoji is required');

    const message = await db.getOne<MessageRow>(SQL.messageById, [messageId]);
    if (!message) return sendError('Message not found');
    if (message.deletedAt) return sendError('Message was deleted');

    // membership check via the message's group
    const membership = await activeMembership(message.groupId, user.id);
    if (!membership) return sendError('You are not an active member of this group');

    const existing = await db.getOne<{ id: string }>(SQL.findReaction, [messageId, user.id, emoji]);
    if (existing) {
      await db.run(SQL.deleteReaction, [existing.id]);
    } else {
      await db.run(SQL.insertReaction, [randomUUID(), messageId, user.id, emoji, ts(Date.now())]);
    }

    const reactions = (await db.getAll<{ emoji: string; userId: string }>(SQL.reactionsForMessage, [messageId])).map((r) => ({
      emoji: r.emoji,
      userId: r.userId,
    }));
    io.to(roomFor(message.groupId)).emit('message:reaction', {
      messageId,
      reactions,
      userId: user.id,
    });
  });

  // ---- message:delete (soft; author or ADMIN/OWNER/MODERATOR) ----
  onAsync(socket, 'message:delete', async (payload: { messageId?: string }) => {
    const messageId = payload?.messageId;
    if (typeof messageId !== 'string' || !messageId) return sendError('messageId is required');

    const message = await db.getOne<MessageRow>(SQL.messageById, [messageId]);
    if (!message) return sendError('Message not found');
    if (message.deletedAt) return sendError('Message already deleted');

    const membership = await activeMembership(message.groupId, user.id);
    if (!membership) return sendError('You are not an active member of this group');

    const isAuthor = message.userId === user.id;
    const isPrivileged = ['ADMIN', 'OWNER', 'MODERATOR'].includes(membership.role);
    if (!isAuthor && !isPrivileged) return sendError('Not authorized to delete this message');

    await db.run(SQL.softDeleteMessage, [ts(Date.now()), messageId]);
    io.to(roomFor(message.groupId)).emit('message:deleted', {
      messageId,
      groupId: message.groupId,
    });
    console.log(`[chat] message ${messageId} deleted by user=${user.id}`);
  });

  // ---- group:refresh (broadcast membership/role changes to room) ----
  onAsync(
    socket,
    'group:refresh',
    async (payload: { groupId?: string; removedUserId?: string }) => {
      const groupId = payload?.groupId;
      if (typeof groupId !== 'string' || !groupId) return sendError('groupId is required');
      const wasInRoom = socket.data.groups.has(groupId);
      const membership = await activeMembership(groupId, user.id);
      if (!membership && !wasInRoom) {
        return sendError('You are not an active member of this group');
      }
      const memberCount = (await db.getOne<{ c: number }>(SQL.memberCount, [groupId]))?.c ?? undefined;
      if (typeof payload?.removedUserId === 'string' && payload.removedUserId) {
        const removedId = payload.removedUserId;
        const m = presence.get(groupId);
        if (m && m.has(removedId)) {
          m.delete(removedId);
          if (m.size === 0) presence.delete(groupId);
        }
        emitPresence(io, groupId, memberCount);
      }
      io.to(roomFor(groupId)).emit('group:updated', {
        groupId,
        memberCount,
        removedUserId: typeof payload?.removedUserId === 'string' ? payload.removedUserId : undefined,
      });
    }
  );

  // ---- group:leave ----
  socket.on('group:leave', (payload: { groupId?: string }) => {
    const groupId = payload?.groupId;
    if (typeof groupId !== 'string' || !groupId) return sendError('groupId is required');
    socket.leave(roomFor(groupId));
    socket.data.groups.delete(groupId);
    presenceRemove(groupId, user.id);
    emitPresence(io, groupId);
  });

  // ---- disconnect ----
  socket.on('disconnect', (reason) => {
    console.log(`[chat] disconnected user=${user.id} socket=${socket.id} reason=${reason}`);
    for (const groupId of socket.data.groups ?? []) {
      if (presenceRemove(groupId, user.id)) {
        emitPresence(io, groupId);
      }
    }
    socketGroups.delete(socket.id);
    rateBuckets.delete(user.id);
    if (dmPresenceRemove(user.id)) {
      void emitDmPresenceForUser(io, user.id);
    }
  });
});

setInterval(() => {
  // Heartbeat: cleanup stale rate buckets
  const now = Date.now();
  for (const [uid, tsList] of rateBuckets) {
    const kept = tsList.filter((t) => now - t < RATE_WINDOW_MS);
    if (kept.length === 0) rateBuckets.delete(uid);
    else rateBuckets.set(uid, kept);
  }
}, 30_000).unref();

httpServer.listen(PORT, () => {
  console.log(`Chat service listening on :${PORT}`);
});

export { io, httpServer, db };
