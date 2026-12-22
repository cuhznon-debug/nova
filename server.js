import express from 'express';
import session from 'express-session';
import bcrypt from 'bcryptjs';
import path from 'node:path';
import crypto from 'node:crypto';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';
import { createVoiceHub } from './voice.js';
import { SQLite3Store } from '@bleed-believer/connect-sqlite3';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3000);
const app = express();
app.set('trust proxy', 1);
const server = http.createServer(app);

const IS_PROD = process.env.NODE_ENV === 'production';
if (IS_PROD && !process.env.SESSION_SECRET) {
  console.error('FATAL: SESSION_SECRET must be set in production.');
  process.exit(1);
}
const DATA_DIR = process.env.NOVA_DATA_DIR || path.join(__dirname, 'data');
const fs = await import('node:fs');
fs.mkdirSync(DATA_DIR, {recursive:true});
// With TURSO_DATABASE_URL set, accounts live in a hosted database that survives restarts.
// Without it, a local SQLite file is used.
const REMOTE_DB = process.env.TURSO_DATABASE_URL;
const { default: Database } = await import(REMOTE_DB ? 'libsql' : 'better-sqlite3');
const db = REMOTE_DB
  ? new Database(REMOTE_DB, { authToken: process.env.TURSO_AUTH_TOKEN })
  : new Database(path.join(DATA_DIR, 'nova.sqlite'));
if (!REMOTE_DB) db.exec('PRAGMA journal_mode = WAL');
db.exec('PRAGMA foreign_keys = ON');

// Logins (sessions) are kept in the hosted database too.
class DbSessionStore extends session.Store {
  constructor() {
    super();
    db.exec('CREATE TABLE IF NOT EXISTS sessions (sid TEXT PRIMARY KEY, data TEXT NOT NULL, expires INTEGER NOT NULL)');
    db.prepare('DELETE FROM sessions WHERE expires < ?').run(Date.now());
  }
  run(cb, fn) { let out; try { out = fn(); } catch (e) { return cb?.(e); } cb?.(null, out); }
  get(sid, cb) { this.run(cb, () => { const r = db.prepare('SELECT data FROM sessions WHERE sid=? AND expires>?').get(sid, Date.now()); return r ? JSON.parse(r.data) : null; }); }
  set(sid, data, cb) { this.run(cb, () => { db.prepare('INSERT OR REPLACE INTO sessions(sid,data,expires) VALUES(?,?,?)').run(sid, JSON.stringify(data), data.cookie?.expires ? new Date(data.cookie.expires).getTime() : Date.now() + 86400000); }); }
  destroy(sid, cb) { this.run(cb, () => { db.prepare('DELETE FROM sessions WHERE sid=?').run(sid); }); }
}

app.disable('x-powered-by');
app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    ...(IS_PROD ? { 'Strict-Transport-Security': 'max-age=15552000; includeSubDomains' } : {})
  });
  next();
});
app.use(express.json({ limit: '4mb' }));

function rateLimit({ windowMs, max, key = req => req.ip }) {
  const hits = new Map();
  setInterval(() => { const n = Date.now(); for (const [k, v] of hits) if (v.reset < n) hits.delete(k); }, windowMs).unref();
  return (req, res, next) => {
    const k = key(req), n = Date.now();
    let h = hits.get(k);
    if (!h || h.reset < n) { h = { count: 0, reset: n + windowMs }; hits.set(k, h); }
    if (++h.count > max) {
      res.set('Retry-After', String(Math.ceil((h.reset - n) / 1000)));
      return res.status(429).json({ error: 'Too many requests. Please slow down and try again shortly.' });
    }
    next();
  };
}
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 20 });
const messageLimiter = rateLimit({ windowMs: 60 * 1000, max: 60, key: req => req.session?.userId || req.ip });
const friendLimiter = rateLimit({ windowMs: 60 * 60 * 1000, max: 40, key: req => req.session?.userId || req.ip });

// ---- input cleaning (also closes stored-XSS through names/bios/images)
const cleanText = (v, max) => String(v ?? '').replace(/[<>]/g, '').replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
const cleanHandle = v => String(v ?? '').replace(/^@/, '').toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 24);
const IMG_RE = /^data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+$/;
function cleanImage(v, max) {
  if (v == null || v === '') return null;
  v = String(v);
  if (v.length > max) throw new Error('That image is too large.');
  if (!IMG_RE.test(v)) throw new Error('Unsupported image format.');
  return v;
}
const cleanAccent = v => /^#[0-9a-fA-F]{6}$/.test(String(v)) ? String(v) : '#8b5cf6';
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MEDIA_URL_RE = /^\/media\/([a-f0-9]{32})\.(png|jpg|webp|gif|mp4|mov)$/;
function cleanMediaUrl(v, uid, current, { posterOnly = false } = {}) {
  if (v == null || v === '') return null;
  v = String(v);
  if (v === current) return v; // unchanged (also keeps any older stored value)
  const m = MEDIA_URL_RE.exec(v);
  if (!m) throw new Error('Unsupported image or video.');
  if (posterOnly && !['png', 'jpg', 'webp'].includes(m[2])) throw new Error('Preview must be a still image.');
  if (!db.prepare('SELECT 1 FROM media WHERE id=? AND owner_id=?').get(m[1], uid)) throw new Error('That upload was not found. Please upload it again.');
  return v;
}
function cleanProfile(current, input = {}, uid) {
  const p = { ...current };
  if ('name' in input) p.name = cleanText(input.name, 40) || current.name || 'Nova User';
  if ('bio' in input) p.bio = cleanText(input.bio, 200);
  if ('tags' in input) p.tags = (Array.isArray(input.tags) ? input.tags : []).map(t => cleanText(t, 24)).filter(Boolean).slice(0, 8);
  if ('accent' in input) p.accent = cleanAccent(input.accent);
  if ('avatar' in input) { p.avatar = cleanMediaUrl(input.avatar, uid, current.avatar); if (p.avatar !== current.avatar) p.avatarPoster = null; }
  if ('avatarPoster' in input) p.avatarPoster = p.avatar ? cleanMediaUrl(input.avatarPoster, uid, current.avatarPoster, { posterOnly: true }) : null;
  if ('banner' in input) { p.banner = cleanMediaUrl(input.banner, uid, current.banner); if (p.banner !== current.banner) p.bannerPoster = null; }
  if ('bannerPoster' in input) p.bannerPoster = p.banner ? cleanMediaUrl(input.bannerPoster, uid, current.bannerPoster, { posterOnly: true }) : null;
  if ('backdrop' in input) { p.backdrop = cleanMediaUrl(input.backdrop, uid, current.backdrop); if (p.backdrop !== (current.backdrop || null)) p.backdropPoster = null; }
  if ('backdropPoster' in input) p.backdropPoster = p.backdrop ? cleanMediaUrl(input.backdropPoster, uid, current.backdropPoster, { posterOnly: true }) : null;
  if ('handle' in input) p.handle = cleanHandle(input.handle) || current.handle;
  return p;
}
const SETTING_KEYS = ['notifications', 'online', 'sounds', 'compact', 'dark'];
const HEX_KEYS = ['appAccent', 'appAccent2', 'appBgColor', 'appLogoColor'];
const LOGO_MODES = ['default', 'color', 'rgb', 'media', 'profile'];
const cleanSettings = (current, input = {}, uid) => {
  const s = { ...current };
  for (const k of SETTING_KEYS) if (k in input) s[k] = !!input[k];
  for (const k of HEX_KEYS) if (k in input) { if (input[k] == null || input[k] === '') delete s[k]; else if (/^#[0-9a-fA-F]{6}$/.test(String(input[k]))) s[k] = String(input[k]).toLowerCase(); else throw new Error('Pick a valid color.'); }
  if ('appDim' in input) s.appDim = Math.max(0, Math.min(80, Math.round(Number(input.appDim) || 0)));
  if ('appSolid' in input) { if (input.appSolid == null) delete s.appSolid; else s.appSolid = Math.max(0, Math.min(100, Math.round(Number(input.appSolid) || 0))); }
  if ('appLogoMode' in input) { if (LOGO_MODES.includes(input.appLogoMode)) s.appLogoMode = input.appLogoMode; else delete s.appLogoMode; }
  if ('appLogo' in input) { const v = cleanMediaUrl(input.appLogo, uid, current.appLogo); if (v) { if (v !== current.appLogo) s.appLogoPoster = null; s.appLogo = v; } else { delete s.appLogo; delete s.appLogoPoster; } }
  if ('appLogoPoster' in input && s.appLogo) { const v = cleanMediaUrl(input.appLogoPoster, uid, current.appLogoPoster, { posterOnly: true }); if (v) s.appLogoPoster = v; else delete s.appLogoPoster; }
  if ('appBg' in input) { const v = cleanMediaUrl(input.appBg, uid, current.appBg); if (v) { if (v !== current.appBg) s.appBgPoster = null; s.appBg = v; } else { delete s.appBg; delete s.appBgPoster; } }
  if ('appBgPoster' in input && s.appBg) { const v = cleanMediaUrl(input.appBgPoster, uid, current.appBgPoster, { posterOnly: true }); if (v) s.appBgPoster = v; else delete s.appBgPoster; }
  return s;
};
const sessionMiddleware = session({
  secret: process.env.SESSION_SECRET || 'nova-dev-change-this-secret',
  store: REMOTE_DB ? new DbSessionStore() : new SQLite3Store(path.join(DATA_DIR, 'sessions.sqlite')),
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 1000 * 60 * 60 * 24 * 30 }
});
app.use(sessionMiddleware);


// Real relational data replaces the old single JSON blob. Profile/settings JSON remains intentionally flexible.
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL,
  profile_json TEXT NOT NULL, settings_json TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS friendships (
  user_id TEXT NOT NULL, friend_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY(user_id, friend_id), FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE, FOREIGN KEY(friend_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS friend_requests (
  id TEXT PRIMARY KEY, from_user TEXT NOT NULL, to_user TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(from_user,to_user), FOREIGN KEY(from_user) REFERENCES users(id) ON DELETE CASCADE, FOREIGN KEY(to_user) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS conversations (
  id TEXT PRIMARY KEY, type TEXT NOT NULL, user_a TEXT, user_b TEXT, group_id TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(user_a,user_b), FOREIGN KEY(user_a) REFERENCES users(id) ON DELETE CASCADE, FOREIGN KEY(user_b) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL, sender_id TEXT NOT NULL, body TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(conversation_id) REFERENCES conversations(id) ON DELETE CASCADE, FOREIGN KEY(sender_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS group_members (
  group_id TEXT NOT NULL, user_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY(group_id,user_id), FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS chat_groups (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, icon TEXT NOT NULL DEFAULT '✦', description TEXT NOT NULL DEFAULT '',
  owner_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(owner_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_messages_conversation ON messages(conversation_id,created_at);
CREATE INDEX IF NOT EXISTS idx_requests_to ON friend_requests(to_user,status);
`);
for (const col of ['avatar','avatar_poster','banner','banner_poster']) {
  if (!db.prepare('PRAGMA table_info(chat_groups)').all().some(c => c.name === col)) db.exec(`ALTER TABLE chat_groups ADD COLUMN ${col} TEXT`);
}
db.exec(`CREATE TABLE IF NOT EXISTS channels (
  id TEXT PRIMARY KEY, group_id TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'text',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(group_id) REFERENCES chat_groups(id) ON DELETE CASCADE);
  CREATE INDEX IF NOT EXISTS idx_channels_group ON channels(group_id);`);
// The old built-in demo groups (anime, gaming, ...) no longer exist: remove their chats and memberships.
db.exec(`
DELETE FROM conversations WHERE type='group' AND group_id NOT IN (SELECT id FROM chat_groups);
DELETE FROM group_members WHERE group_id NOT IN (SELECT id FROM chat_groups);
`);
try { db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_handle ON users(json_extract(profile_json,'$.handle'))"); }
catch (e) { console.warn('Could not create unique handle index (duplicate handles exist?):', e.message); }

const nowTime = () => new Date().toLocaleTimeString([], {hour:'numeric', minute:'2-digit'});
const id = prefix => `${prefix}_${crypto.randomUUID().replaceAll('-','').slice(0,20)}`;
const pairId = (a,b) => [a,b].sort().join('__');
const defaultSettings = () => ({online:true,sounds:true,compact:false,dark:true});
const defaultProfile = key => ({name:'Nova User',handle:key,bio:'New to Nova ✦',tags:['New here'],accent:'#8b5cf6',avatar:null,banner:null});
const json = (v,fallback={}) => { try{return JSON.parse(v)}catch{return fallback} };

if(process.env.NOVA_PURGE_DEMO==='true'){
  const r=db.prepare("DELETE FROM users WHERE email LIKE '%@nova.local'").run();
  console.log(`Purged ${r.changes} demo account(s).`);
}

const presence=new Map();
const voice=createVoiceHub({
  getChannel:cid=>db.prepare('SELECT * FROM channels WHERE id=?').get(cid),
  isMember:(uid,gid)=>!!db.prepare('SELECT 1 FROM group_members WHERE group_id=? AND user_id=?').get(gid,uid),
  newId:()=>id('p'),
  onOccupancy:cid=>{const ch=db.prepare('SELECT group_id FROM channels WHERE id=?').get(cid);if(!ch)return;const payload={type:'voice_state',channelId:cid,users:voice.occupants(cid)};for(const m of db.prepare('SELECT user_id FROM group_members WHERE group_id=?').all(ch.group_id))broadcastToUser(m.user_id,payload);}
});
function publicUser(row){
  const p=json(row.profile_json,defaultProfile(row.id));
  const st=json(row.settings_json,defaultSettings());
  return {id:row.id,name:p.name,handle:'@'+p.handle,bio:p.bio||'',tags:p.tags||[],accent:p.accent||'#8b5cf6',avatar:p.avatar||null,avatarPoster:p.avatarPoster||null,banner:p.banner||null,bannerPoster:p.bannerPoster||null,backdrop:p.backdrop||null,backdropPoster:p.backdropPoster||null,online:presence.has(row.id)&&st.online!==false};
}
function requireAuth(req,res,next){ if(!req.session.userId) return res.status(401).json({error:'Not authenticated'}); next(); }
function getUser(userId){return db.prepare('SELECT * FROM users WHERE id=?').get(userId);}
function conversationAllowed(userId,c){
  if(c.type==='dm') return c.user_a===userId || c.user_b===userId;
  return !!db.prepare('SELECT 1 FROM group_members WHERE group_id=? AND user_id=?').get(c.group_id,userId);
}
function userState(userId){
  const row=getUser(userId); if(!row) return null;
  const profile=json(row.profile_json,defaultProfile(userId));
  const settings=json(row.settings_json,defaultSettings());
  const friends=db.prepare('SELECT friend_id FROM friendships WHERE user_id=?').all(userId).map(x=>x.friend_id);
  const requests=db.prepare("SELECT from_user FROM friend_requests WHERE to_user=? AND status='pending'").all(userId).map(x=>x.from_user);
  const sentRequests=db.prepare("SELECT to_user FROM friend_requests WHERE from_user=? AND status='pending'").all(userId).map(x=>x.to_user);
  const joinedGroups=db.prepare('SELECT group_id FROM group_members WHERE user_id=?').all(userId).map(x=>x.group_id);
  const following=db.prepare('SELECT followee_id FROM follows WHERE follower_id=?').all(userId).map(x=>x.followee_id);
  return {profile,settings,friends,requests,sentRequests,joinedGroups,following,lastConversation:''};
}
function bootstrap(userId){
  const row=getUser(userId); const state=userState(userId);
  const users=db.prepare('SELECT * FROM users ORDER BY created_at').all().map(publicUser);
  const convs=db.prepare('SELECT * FROM conversations ORDER BY created_at').all().filter(c=>conversationAllowed(userId,c)).map(c=>conversationShapeForUser(c,userId));
  const channels=db.prepare('SELECT ch.id,ch.group_id,ch.name,ch.kind FROM channels ch JOIN group_members gm ON gm.group_id=ch.group_id AND gm.user_id=? ORDER BY ch.created_at').all(userId).map(x=>({id:x.id,groupId:x.group_id,name:x.name,kind:x.kind}));
  const voiceUsers=Object.fromEntries(channels.filter(c=>c.kind==='voice').map(c=>[c.id,voice.occupants(c.id)]).filter(x=>x[1].length));
  return {user:{id:row.id,email:row.email},state,users,groups:groupsWithCounts(),channels,voice:voiceUsers,conversations:convs};
}
const getGroup=gid=>db.prepare('SELECT * FROM chat_groups WHERE id=?').get(gid);
function groupShape(g,counts){
  const n=counts?(counts[g.id]||0):db.prepare('SELECT COUNT(*) c FROM group_members WHERE group_id=?').get(g.id).c;
  return {id:g.id,name:g.name,icon:g.icon,desc:g.description,members:n,ownerId:g.owner_id,avatar:g.avatar||null,avatarPoster:g.avatar_poster||null,banner:g.banner||null,bannerPoster:g.banner_poster||null,created:g.created_at};
}
function groupsWithCounts(){
  const counts=Object.fromEntries(db.prepare('SELECT group_id,COUNT(*) c FROM group_members GROUP BY group_id').all().map(r=>[r.group_id,r.c]));
  return db.prepare('SELECT * FROM chat_groups ORDER BY created_at DESC').all().map(g=>groupShape(g,counts));
}
function conversationShapeForUser(c,userId){
  const rows=db.prepare(`SELECT m.id,m.sender_id,m.body,m.created_at FROM messages m WHERE m.conversation_id=? ORDER BY m.created_at,m.id`).all(c.id);
  const atts=Object.fromEntries(db.prepare('SELECT * FROM attachments WHERE message_id IN (SELECT id FROM messages WHERE conversation_id=?)').all(c.id).map(a=>[a.message_id,attachmentShape(a)]));
  const chan=c.id.startsWith('chan_')?db.prepare('SELECT * FROM channels WHERE id=?').get(c.id.slice(5)):null;
  return {id:c.type==='dm'?(c.user_a===userId?c.user_b:c.user_a):(chan?c.id:c.group_id),groupId:c.type==='group'?c.group_id:undefined,channelId:chan?chan.id:undefined,type:c.type,user:c.type==='dm'?(c.user_a===userId?c.user_b:c.user_a):undefined,name:chan?chan.name:(c.type==='group'?getGroup(c.group_id)?.name:undefined),messages:rows.map(r=>[r.sender_id,r.body,r.created_at,r.id,atts[r.id]||null])};
}
function dmConversation(a,b){
  const aa=[a,b].sort()[0],bb=[a,b].sort()[1];
  let c=db.prepare("SELECT * FROM conversations WHERE type='dm' AND user_a=? AND user_b=?").get(aa,bb);
  if(!c){const cid=`dm_${pairId(a,b)}`;db.prepare('INSERT INTO conversations(id,type,user_a,user_b) VALUES(?,?,?,?)').run(cid,'dm',aa,bb);c=db.prepare('SELECT * FROM conversations WHERE id=?').get(cid);}
  return c;
}

app.get('/api/health',(req,res)=>{try{db.prepare('SELECT 1').get();res.json({ok:true,service:'nova',database:'sqlite',realtime:true});}catch(e){res.status(503).json({ok:false});}});
app.get('/api/auth/me',(req,res)=>{if(!req.session.userId)return res.json({authenticated:false});const u=getUser(req.session.userId);if(!u)return res.json({authenticated:false});res.json({authenticated:true,user:{id:u.id,email:u.email},state:userState(u.id)});});
function startSession(req,res,uid,extra={}){
  req.session.regenerate(err=>{
    if(err) return res.status(500).json({error:'Could not start a session.'});
    req.session.userId=uid;
    req.session.save(err2=>{
      if(err2) return res.status(500).json({error:'Could not start a session.'});
      const u=getUser(uid);
      res.json({authenticated:true,user:{id:u.id,email:u.email},state:userState(uid),...extra});
    });
  });
}
app.post('/api/auth/signup',authLimiter,(req,res)=>{
  const name=cleanText(req.body?.name,40), email=String(req.body?.email||'').trim().toLowerCase(), password=String(req.body?.password||''), handle=cleanHandle(req.body?.handle||name);
  if(!name||!email||!handle)return res.status(400).json({error:'Name, email, and handle are required.'});
  if(!EMAIL_RE.test(email)||email.length>254)return res.status(400).json({error:'Please enter a valid email address.'});
  if(password.length<8)return res.status(400).json({error:'Password must be at least 8 characters.'});
  if(password.length>72)return res.status(400).json({error:'Password must be 72 characters or fewer.'});
  if(db.prepare('SELECT id FROM users WHERE email=?').get(email))return res.status(409).json({error:'That email is already registered.'});
  if(db.prepare("SELECT id FROM users WHERE json_extract(profile_json,'$.handle')=?").get(handle))return res.status(409).json({error:'That handle is already taken.'});
  const uid=id('u'); const p={name,handle,bio:'New to Nova ✦',tags:['New here'],accent:'#8b5cf6',avatar:null,banner:null};
  try{db.prepare('INSERT INTO users(id,email,password_hash,profile_json,settings_json) VALUES(?,?,?,?,?)').run(uid,email,bcrypt.hashSync(password,12),JSON.stringify(p),JSON.stringify(defaultSettings()));}
  catch{return res.status(409).json({error:'That email or handle is already taken.'});}
  startSession(req,res,uid);
});
const DUMMY_HASH=bcrypt.hashSync('not-a-real-password',12);
app.post('/api/auth/login',authLimiter,(req,res)=>{
  const email=String(req.body?.email||'').trim().toLowerCase(), row=db.prepare('SELECT * FROM users WHERE email=?').get(email);
  const ok=bcrypt.compareSync(String(req.body?.password||'').slice(0,72),row?row.password_hash:DUMMY_HASH);
  if(!row||!ok)return res.status(401).json({error:'Incorrect email or password.'});
  startSession(req,res,row.id);
});
app.post('/api/auth/logout',(req,res)=>{req.session.destroy(()=>{res.clearCookie('connect.sid');res.json({ok:true});});});
app.get('/api/bootstrap',requireAuth,(req,res)=>res.json(bootstrap(req.session.userId)));
app.get('/api/users',requireAuth,(req,res)=>res.json(db.prepare('SELECT * FROM users ORDER BY created_at').all().map(publicUser)));
app.get('/api/state',requireAuth,(req,res)=>res.json(userState(req.session.userId)));
app.put('/api/state',requireAuth,(req,res)=>{
  const b=req.body||{}; const u=getUser(req.session.userId); const st=userState(u.id);
  db.prepare('UPDATE users SET settings_json=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(JSON.stringify(cleanSettings(st.settings,b.settings)),u.id);
  res.json({ok:true});
});
app.put('/api/profile',requireAuth,(req,res)=>{
  const u=getUser(req.session.userId);const current=userState(u.id).profile;
  let p; try{p=cleanProfile(current,req.body||{},u.id);}catch(e){return res.status(400).json({error:e.message});}
  if(!p.handle)return res.status(400).json({error:'Handle can only use letters, numbers and underscores.'});
  const taken=db.prepare("SELECT id FROM users WHERE json_extract(profile_json,'$.handle')=? AND id<>?").get(p.handle,u.id);
  if(taken)return res.status(409).json({error:'That handle is already taken.'});
  try{db.prepare('UPDATE users SET profile_json=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(JSON.stringify(p),u.id);}
  catch{return res.status(409).json({error:'That handle is already taken.'});}
  gcMedia(u.id,p);
  const pub=publicUser(getUser(u.id));for(const k of new Set([...presence.keys(),u.id]))broadcastToUser(k,{type:'profile_updated',user:pub});
  res.json({profile:p});
});
app.put('/api/settings',requireAuth,(req,res)=>{const u=getUser(req.session.userId);let s;try{s=cleanSettings(userState(u.id).settings,req.body||{},u.id);}catch(e){return res.status(400).json({error:e.message});}db.prepare('UPDATE users SET settings_json=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(JSON.stringify(s),u.id);gcMedia(u.id,userState(u.id).profile);broadcastPresence();res.json({settings:s});});
app.get('/api/friends/requests',requireAuth,(req,res)=>res.json({requests:db.prepare("SELECT id,from_user,to_user,created_at FROM friend_requests WHERE to_user=? AND status='pending' ORDER BY created_at").all(req.session.userId)}));
app.post('/api/friends/request',requireAuth,friendLimiter,(req,res)=>{const from=req.session.userId,to=String(req.body?.userId||'');if(!getUser(to)||to===from)return res.status(400).json({error:'Invalid user.'});if(db.prepare('SELECT 1 FROM friendships WHERE user_id=? AND friend_id=?').get(from,to))return res.status(409).json({error:'Already friends.'});const reverse=db.prepare("SELECT id FROM friend_requests WHERE from_user=? AND to_user=? AND status='pending'").get(to,from);if(reverse){acceptFriend(from,to);return res.json({ok:true,status:'friends'});}try{db.prepare('INSERT INTO friend_requests(id,from_user,to_user,status) VALUES(?,?,?,?)').run(id('req'),from,to,'pending');broadcastToUser(to,{type:'friend_request',from:publicUser(getUser(from))});res.json({ok:true,status:'pending'});}catch{res.status(409).json({error:'Friend request already pending.'});}});
function acceptFriend(a,b){const tx=db.transaction(()=>{db.prepare("UPDATE friend_requests SET status='accepted',updated_at=CURRENT_TIMESTAMP WHERE from_user=? AND to_user=?").run(b,a);db.prepare('INSERT OR IGNORE INTO friendships(user_id,friend_id) VALUES(?,?)').run(a,b);db.prepare('INSERT OR IGNORE INTO friendships(user_id,friend_id) VALUES(?,?)').run(b,a);});tx();}
app.post('/api/friends/request/:id/accept',requireAuth,(req,res)=>{const r=db.prepare("SELECT * FROM friend_requests WHERE id=? AND to_user=? AND status='pending'").get(req.params.id,req.session.userId);if(!r)return res.status(404).json({error:'Request not found.'});acceptFriend(r.from_user,req.session.userId);broadcastToUser(r.from_user,{type:'friend_request_accepted',user:publicUser(getUser(req.session.userId))});res.json({ok:true});});
app.post('/api/friends/request/:id/decline',requireAuth,(req,res)=>{const r=db.prepare("SELECT * FROM friend_requests WHERE id=? AND to_user=? AND status='pending'").get(req.params.id,req.session.userId);if(!r)return res.status(404).json({error:'Request not found.'});db.prepare("UPDATE friend_requests SET status='declined',updated_at=CURRENT_TIMESTAMP WHERE id=?").run(r.id);res.json({ok:true});});
app.post('/api/dms/:userId',requireAuth,(req,res)=>{const other=getUser(req.params.userId);if(!other)return res.status(404).json({error:'User not found.'});const me=req.session.userId;if(other.id===me)return res.status(400).json({error:'You cannot message yourself.'});const exists=db.prepare("SELECT 1 FROM conversations WHERE id=?").get(`dm_${pairId(me,other.id)}`);const friends=db.prepare('SELECT 1 FROM friendships WHERE user_id=? AND friend_id=?').get(me,other.id);if(!exists&&!friends)return res.status(403).json({error:'You can only start a chat with friends. Send a friend request first.'});const c=dmConversation(me,other.id);res.json({conversation:conversationShapeForUser(c,me)});});
app.post('/api/messages',requireAuth,messageLimiter,(req,res)=>{
  const uid=req.session.userId,conversationId=String(req.body?.conversationId||''),body=String(req.body?.body||'').trim(),attId=req.body?.attachmentId?String(req.body.attachmentId):null;
  const c=db.prepare('SELECT * FROM conversations WHERE id=?').get(conversationId);
  if(!c||body.length>4000||(!body&&!attId)||!conversationAllowed(uid,c))return res.status(400).json({error:'Invalid message.'});
  let att=null;
  if(attId){att=db.prepare('SELECT * FROM attachments WHERE id=? AND owner_id=? AND message_id IS NULL').get(attId,uid);if(!att)return res.status(400).json({error:'That attachment is no longer available. Please upload it again.'});}
  const m={id:id('msg'),conversationId,senderId:uid,body,createdAt:new Date().toISOString(),attachment:att?attachmentShape(att):null};
  db.transaction(()=>{db.prepare('INSERT INTO messages(id,conversation_id,sender_id,body,created_at) VALUES(?,?,?,?,?)').run(m.id,m.conversationId,m.senderId,m.body,m.createdAt);if(att)db.prepare('UPDATE attachments SET message_id=? WHERE id=?').run(m.id,att.id);})();
  const payload={type:'message',message:m,conversationId,conversationType:c.type};
  conversationTargets(c).forEach(t=>broadcastToUser(t,payload));
  res.json({message:m});
});
const groupLimiter = rateLimit({ windowMs: 60 * 60 * 1000, max: 10, key: req => req.session?.userId || req.ip });
function cleanIcon(v){ const chars=Array.from(cleanText(v,12)); return chars.slice(0,2).join('')||'✦'; }
function notifyGroup(gid,payload,extra=[]){
  const ids=new Set([...db.prepare('SELECT user_id FROM group_members WHERE group_id=?').all(gid).map(x=>x.user_id),...extra]);
  ids.forEach(u=>broadcastToUser(u,payload));
}
function cleanGroupMedia(cur, input, uid) {
  const o = { avatar: cur.avatar || null, avatarPoster: cur.avatarPoster || null, banner: cur.banner || null, bannerPoster: cur.bannerPoster || null };
  if ('avatar' in input) { o.avatar = cleanMediaUrl(input.avatar, uid, cur.avatar); if (o.avatar !== (cur.avatar || null)) o.avatarPoster = null; }
  if ('avatarPoster' in input) o.avatarPoster = o.avatar ? cleanMediaUrl(input.avatarPoster, uid, cur.avatarPoster, { posterOnly: true }) : null;
  if ('banner' in input) { o.banner = cleanMediaUrl(input.banner, uid, cur.banner); if (o.banner !== (cur.banner || null)) o.bannerPoster = null; }
  if ('bannerPoster' in input) o.bannerPoster = o.banner ? cleanMediaUrl(input.bannerPoster, uid, cur.bannerPoster, { posterOnly: true }) : null;
  return o;
}
app.put('/api/groups/:groupId',requireAuth,(req,res)=>{
  const g=getGroup(req.params.groupId);if(!g)return res.status(404).json({error:'Group not found.'});
  const uid=req.session.userId;
  if(g.owner_id!==uid)return res.status(403).json({error:'Only the group owner can edit this group.'});
  const b=req.body||{};
  const desc='desc' in b?cleanText(b.desc,140):g.description;
  const icon='icon' in b?cleanIcon(b.icon):g.icon;
  let m;try{m=cleanGroupMedia({avatar:g.avatar,avatarPoster:g.avatar_poster,banner:g.banner,bannerPoster:g.banner_poster},b,uid);}catch(e){return res.status(400).json({error:e.message});}
  db.prepare('UPDATE chat_groups SET description=?,icon=?,avatar=?,avatar_poster=?,banner=?,banner_poster=? WHERE id=?').run(desc,icon,m.avatar,m.avatarPoster,m.banner,m.bannerPoster,g.id);
  gcMedia(uid,userState(uid).profile);
  for(const u of new Set([...presence.keys(),uid]))broadcastToUser(u,{type:'groups_changed'});
  res.json({group:groupShape(getGroup(g.id))});
});
app.post('/api/groups',requireAuth,groupLimiter,(req,res)=>{
  const uid=req.session.userId;
  const name=cleanText(req.body?.name,40), desc=cleanText(req.body?.desc,140), icon=cleanIcon(req.body?.icon);
  if(name.length<1)return res.status(400).json({error:'Give your group a name.'});
  if(db.prepare('SELECT 1 FROM chat_groups WHERE lower(name)=lower(?)').get(name))return res.status(409).json({error:'That group name is already taken. Try another.'});
  if(db.prepare('SELECT COUNT(*) c FROM chat_groups WHERE owner_id=?').get(uid).c>=20)return res.status(400).json({error:'You can own up to 20 groups.'});
  let m;try{m=cleanGroupMedia({},req.body||{},uid);}catch(e){return res.status(400).json({error:e.message});}
  const gid=id('g');
  db.transaction(()=>{
    db.prepare('INSERT INTO chat_groups(id,name,icon,description,owner_id,avatar,avatar_poster,banner,banner_poster) VALUES(?,?,?,?,?,?,?,?,?)').run(gid,name,icon,desc,uid,m.avatar,m.avatarPoster,m.banner,m.bannerPoster);
    db.prepare('INSERT INTO group_members(group_id,user_id) VALUES(?,?)').run(gid,uid);
    db.prepare('INSERT INTO conversations(id,type,group_id) VALUES(?,?,?)').run(`group_${gid}`,'group',gid);
    db.prepare('INSERT INTO channels(id,group_id,name,kind) VALUES(?,?,?,?)').run(id('c'),gid,'Voice','voice');
  })();
  for(const u of presence.keys()) broadcastToUser(u,{type:'groups_changed'});
  res.json({group:groupShape(getGroup(gid))});
});
app.get('/api/groups/:groupId/members',requireAuth,(req,res)=>{
  const g=getGroup(req.params.groupId);if(!g)return res.status(404).json({error:'Group not found.'});
  if(!db.prepare('SELECT 1 FROM group_members WHERE group_id=? AND user_id=?').get(g.id,req.session.userId))return res.status(403).json({error:'Join the group to see its members.'});
  const rows=db.prepare('SELECT u.* FROM group_members gm JOIN users u ON u.id=gm.user_id WHERE gm.group_id=? ORDER BY gm.created_at').all(g.id);
  res.json({ownerId:g.owner_id,members:rows.map(publicUser)});
});
app.post('/api/groups/:groupId/join',requireAuth,(req,res)=>{
  const g=getGroup(req.params.groupId);if(!g)return res.status(404).json({error:'Group not found.'});
  db.prepare('INSERT OR IGNORE INTO group_members(group_id,user_id) VALUES(?,?)').run(g.id,req.session.userId);
  res.json({ok:true});
});
app.delete('/api/groups/:groupId/join',requireAuth,(req,res)=>{
  const g=getGroup(req.params.groupId);if(!g)return res.status(404).json({error:'Group not found.'});
  if(g.owner_id===req.session.userId)return res.status(400).json({error:'You own this group. Transfer ownership or delete it before leaving.'});
  db.prepare('DELETE FROM group_members WHERE group_id=? AND user_id=?').run(g.id,req.session.userId);
  voice.evict(req.session.userId,g.id);
  res.json({ok:true});
});
app.get('/api/rtc-config',requireAuth,(req,res)=>{
  let servers=[{urls:['stun:stun.l.google.com:19302','stun:stun1.l.google.com:19302']}];
  try{const extra=JSON.parse(process.env.NOVA_ICE_SERVERS||'null');if(Array.isArray(extra))servers=extra;}catch{}
  res.json({iceServers:servers});
});
const channelLimiter = rateLimit({ windowMs: 60 * 60 * 1000, max: 40, key: req => req.session?.userId || req.ip });
app.post('/api/groups/:groupId/channels',requireAuth,channelLimiter,(req,res)=>{
  const g=getGroup(req.params.groupId);if(!g)return res.status(404).json({error:'Group not found.'});
  if(g.owner_id!==req.session.userId)return res.status(403).json({error:'Only the group owner can add channels.'});
  const name=cleanText(req.body?.name,24),kind=req.body?.kind==='voice'?'voice':'text';
  if(!name)return res.status(400).json({error:'Give the channel a name.'});
  const list=db.prepare('SELECT name FROM channels WHERE group_id=?').all(g.id);
  if(list.length>=15)return res.status(400).json({error:'A group can have up to 15 channels.'});
  if(list.some(x=>x.name.toLowerCase()===name.toLowerCase()))return res.status(409).json({error:'This group already has a channel with that name.'});
  const cid=id('c');
  db.transaction(()=>{
    db.prepare('INSERT INTO channels(id,group_id,name,kind) VALUES(?,?,?,?)').run(cid,g.id,name,kind);
    if(kind==='text')db.prepare('INSERT INTO conversations(id,type,group_id) VALUES(?,?,?)').run(`chan_${cid}`,'group',g.id);
  })();
  notifyGroup(g.id,{type:'groups_changed'});
  res.json({channel:{id:cid,groupId:g.id,name,kind}});
});
app.delete('/api/groups/:groupId/channels/:channelId',requireAuth,channelLimiter,(req,res)=>{
  const g=getGroup(req.params.groupId);if(!g)return res.status(404).json({error:'Group not found.'});
  if(g.owner_id!==req.session.userId)return res.status(403).json({error:'Only the group owner can delete channels.'});
  const ch=db.prepare('SELECT * FROM channels WHERE id=? AND group_id=?').get(req.params.channelId,g.id);
  if(!ch)return res.status(404).json({error:'Channel not found.'});
  voice.closeRoom(ch.id,'This voice channel was deleted.');
  dropAttachmentFiles(db.prepare('SELECT a.id,a.ext FROM attachments a JOIN messages m ON m.id=a.message_id WHERE m.conversation_id=?').all(`chan_${ch.id}`));
  db.transaction(()=>{db.prepare('DELETE FROM conversations WHERE id=?').run(`chan_${ch.id}`);db.prepare('DELETE FROM channels WHERE id=?').run(ch.id);})();
  notifyGroup(g.id,{type:'groups_changed'});
  res.json({ok:true});
});
app.post('/api/groups/:groupId/transfer',requireAuth,(req,res)=>{
  const g=getGroup(req.params.groupId);if(!g)return res.status(404).json({error:'Group not found.'});
  if(g.owner_id!==req.session.userId)return res.status(403).json({error:'Only the group owner can transfer this group.'});
  const to=String(req.body?.userId||'');
  if(to===g.owner_id)return res.status(400).json({error:'You already own this group.'});
  if(!db.prepare('SELECT 1 FROM group_members WHERE group_id=? AND user_id=?').get(g.id,to))return res.status(400).json({error:'That person needs to be a member of the group first.'});
  db.prepare('UPDATE chat_groups SET owner_id=? WHERE id=?').run(to,g.id);
  notifyGroup(g.id,{type:'groups_changed'});
  res.json({group:groupShape(getGroup(g.id))});
});
app.delete('/api/groups/:groupId',requireAuth,(req,res)=>{
  const g=getGroup(req.params.groupId);if(!g)return res.status(404).json({error:'Group not found.'});
  if(g.owner_id!==req.session.userId)return res.status(403).json({error:'Only the group owner can delete this group.'});
  const members=db.prepare('SELECT user_id FROM group_members WHERE group_id=?').all(g.id).map(x=>x.user_id);
  for(const ch of db.prepare('SELECT id FROM channels WHERE group_id=?').all(g.id))voice.closeRoom(ch.id,'This group was deleted.');
  for(const f of db.prepare('SELECT a.id,a.ext FROM attachments a JOIN messages m ON m.id=a.message_id JOIN conversations cv ON cv.id=m.conversation_id WHERE cv.group_id=?').all(g.id))fs.rm(path.join(ATT_DIR,`${f.id}.${f.ext}`),{force:true},()=>{});
  db.transaction(()=>{
    db.prepare('DELETE FROM conversations WHERE group_id=?').run(g.id);
    db.prepare('DELETE FROM channels WHERE group_id=?').run(g.id);
    db.prepare('DELETE FROM group_members WHERE group_id=?').run(g.id);
    db.prepare('DELETE FROM chat_groups WHERE id=?').run(g.id);
  })();
  gcMedia(g.owner_id,userState(g.owner_id).profile);
  for(const u of new Set([...members,...presence.keys()])) broadcastToUser(u,{type:'groups_changed'});
  res.json({ok:true});
});

// Serve ONLY the app shell. Never expose the project folder (source, databases, archives).
// ---------- profile media: images, GIFs and MP4/MOV videos up to 10 minutes ----------
const MEDIA_DIR = path.join(DATA_DIR, 'media');
fs.mkdirSync(MEDIA_DIR, { recursive: true });
for (const f of fs.readdirSync(MEDIA_DIR)) if (f.startsWith('tmp_')) fs.rmSync(path.join(MEDIA_DIR, f), { force: true });
db.exec(`CREATE TABLE IF NOT EXISTS media (
  id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, ext TEXT NOT NULL, kind TEXT NOT NULL, size INTEGER NOT NULL, duration REAL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(owner_id) REFERENCES users(id) ON DELETE CASCADE)`);
const MB = 1024 * 1024;
const MEDIA_MAX_SECONDS = 600;
const MEDIA_LIMITS = { image: 8 * MB, gif: 40 * MB, video: 100 * MB, poster: Math.floor(0.6 * MB) };
const MEDIA_TOTAL_MAX = (Number(process.env.NOVA_MEDIA_MAX_MB) || 2048) * MB;
const mediaLimiter = rateLimit({ windowMs: 60 * 60 * 1000, max: 30, key: req => req.session?.userId || req.ip });
const fmtDuration = sec => `${Math.floor(sec / 60)}:${String(Math.round(sec % 60)).padStart(2, '0')}`;

function sniffMedia(b) {
  if (b.length < 12) return null;
  if (b[0] === 0x89 && b.toString('latin1', 1, 4) === 'PNG') return { ext: 'png', kind: 'image' };
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return { ext: 'jpg', kind: 'image' };
  const h6 = b.toString('latin1', 0, 6);
  if (h6 === 'GIF87a' || h6 === 'GIF89a') return { ext: 'gif', kind: 'gif' };
  if (b.toString('latin1', 0, 4) === 'RIFF' && b.toString('latin1', 8, 12) === 'WEBP') return { ext: 'webp', kind: 'image' };
  if (b.toString('latin1', 4, 8) === 'ftyp') return { ext: b.toString('latin1', 8, 12) === 'qt  ' ? 'mov' : 'mp4', kind: 'video' };
  return null;
}
function skipSubBlocks(buf, p) { while (p < buf.length) { const n = buf[p++]; if (n === 0) return p; p += n; } return -1; }
function gifSeconds(buf) {
  if (buf.length < 14) return null;
  const packed = buf[10]; let p = 13, cs = 0;
  if (packed & 0x80) p += 3 * 2 ** ((packed & 7) + 1);
  while (p < buf.length) {
    const b = buf[p++];
    if (b === 0x3b) break;
    if (b === 0x21) {
      const label = buf[p++];
      if (label === 0xf9 && buf[p] === 4 && p + 4 <= buf.length) { const d = buf.readUInt16LE(p + 2); cs += d < 2 ? 10 : d; }
      p = skipSubBlocks(buf, p); if (p < 0) return null; continue;
    }
    if (b === 0x2c) {
      if (p + 9 > buf.length) return null;
      const f = buf[p + 8]; p += 9;
      if (f & 0x80) p += 3 * 2 ** ((f & 7) + 1);
      p += 1; p = skipSubBlocks(buf, p); if (p < 0) return null; continue;
    }
    return null;
  }
  return cs / 100;
}
function mvhdSeconds(buf) {
  let p = 0;
  while (p + 8 <= buf.length) {
    const sz = buf.readUInt32BE(p), type = buf.toString('latin1', p + 4, p + 8);
    if (sz < 8) return null;
    if (type === 'mvhd') {
      const d = p + 8; let timescale, dur;
      if (buf[d] === 1) { if (d + 32 > buf.length) return null; timescale = buf.readUInt32BE(d + 20); dur = Number(buf.readBigUInt64BE(d + 24)); }
      else { if (d + 20 > buf.length) return null; timescale = buf.readUInt32BE(d + 12); dur = buf.readUInt32BE(d + 16); }
      return timescale ? dur / timescale : null;
    }
    p += sz;
  }
  return null;
}
function mp4Seconds(file) {
  const fd = fs.openSync(file, 'r');
  try {
    const size = fs.fstatSync(fd).size, hdr = Buffer.alloc(16); let pos = 0;
    while (pos + 8 <= size) {
      hdr.fill(0); fs.readSync(fd, hdr, 0, 16, pos);
      let sz = hdr.readUInt32BE(0), head = 8; const type = hdr.toString('latin1', 4, 8);
      if (sz === 1) { if (pos + 16 > size) return null; sz = Number(hdr.readBigUInt64BE(8)); head = 16; }
      else if (sz === 0) sz = size - pos;
      if (sz < head) return null;
      if (type === 'moov') {
        if (sz > 32 * MB) return null;
        const box = Buffer.alloc(sz - head); fs.readSync(fd, box, 0, box.length, pos + head);
        return mvhdSeconds(box);
      }
      pos += sz;
    }
    return null;
  } finally { fs.closeSync(fd); }
}
function mediaDirSize() { let t = 0; for (const f of fs.readdirSync(MEDIA_DIR)) { try { t += fs.statSync(path.join(MEDIA_DIR, f)).size; } catch {} } return t; }
function gcMedia(uid, profile) {
  const st = json((getUser(uid) || {}).settings_json, {});
  const keep = new Set([profile.avatar, profile.avatarPoster, profile.banner, profile.bannerPoster, profile.backdrop, profile.backdropPoster, st.appBg, st.appBgPoster, st.appLogo, st.appLogoPoster].filter(Boolean).map(u => (MEDIA_URL_RE.exec(u) || [])[1]).filter(Boolean));
  for (const g of db.prepare('SELECT avatar,avatar_poster,banner,banner_poster FROM chat_groups').all())
    for (const u of [g.avatar, g.avatar_poster, g.banner, g.banner_poster]) { const id = u && (MEDIA_URL_RE.exec(u) || [])[1]; if (id) keep.add(id); }
  const rows = db.prepare("SELECT id,ext FROM media WHERE owner_id=? AND created_at < datetime('now','-15 minutes')").all(uid);
  for (const m of rows) {
    if (keep.has(m.id)) continue;
    db.prepare('DELETE FROM media WHERE id=?').run(m.id);
    fs.rm(path.join(MEDIA_DIR, `${m.id}.${m.ext}`), { force: true }, () => {});
  }
}
app.post('/api/media', requireAuth, mediaLimiter, (req, res) => {
  const purpose = String(req.query.purpose || '');
  if (!['avatar', 'banner', 'backdrop', 'poster'].includes(purpose)) return res.status(400).json({ error: 'Unknown upload type.' });
  const len = Number(req.headers['content-length'] || 0);
  const cap = purpose === 'poster' ? MEDIA_LIMITS.poster : MEDIA_LIMITS.video;
  if (!len) return res.status(411).json({ error: 'Upload size is required.' });
  if (len > cap) return res.status(413).json({ error: `That file is too large (max ${Math.floor(cap / MB)} MB).` });
  if (mediaDirSize() + len > MEDIA_TOTAL_MAX) return res.status(507).json({ error: 'Media storage is full right now. Please try again later.' });
  const tmp = path.join(MEDIA_DIR, `tmp_${id('up')}`);
  const out = fs.createWriteStream(tmp);
  let got = 0, failed = false;
  const fail = (code, msg) => {
    if (failed) return; failed = true;
    req.unpipe(out); out.destroy(); fs.rm(tmp, { force: true }, () => {});
    if (!res.headersSent) res.status(code).set('Connection', 'close').json({ error: msg });
  };
  req.on('data', c => { got += c.length; if (got > len || got > cap) fail(413, 'That file is too large.'); });
  req.on('error', () => fail(400, 'Upload interrupted.'));
  req.on('aborted', () => fail(400, 'Upload interrupted.'));
  out.on('error', () => fail(500, 'Could not save the upload.'));
  out.on('finish', () => {
    if (failed) return;
    try {
      const fd = fs.openSync(tmp, 'r'), head = Buffer.alloc(16); fs.readSync(fd, head, 0, 16, 0); fs.closeSync(fd);
      const t = sniffMedia(head);
      if (!t) throw new Error('Unsupported file. Use PNG, JPEG, WebP, GIF, or an MP4/MOV video.');
      if (purpose === 'poster' && t.kind !== 'image') throw new Error('Preview must be a still image.');
      const size = fs.statSync(tmp).size, limit = MEDIA_LIMITS[purpose === 'poster' ? 'poster' : t.kind];
      if (size > limit) throw new Error(`That ${t.kind === 'video' ? 'video' : t.kind === 'gif' ? 'GIF' : 'image'} is too large (max ${Math.floor(limit / MB) || '0.5'} MB).`);
      let duration = null;
      if (t.kind === 'gif') { duration = gifSeconds(fs.readFileSync(tmp)); if (duration == null) throw new Error('Could not read that GIF.'); }
      if (t.kind === 'video') { duration = mp4Seconds(tmp); if (!duration) throw new Error('Could not read the video length. Try exporting it as a standard MP4.'); }
      if (duration != null && duration > MEDIA_MAX_SECONDS + 1) throw new Error(`That is ${fmtDuration(duration)} long. The limit is 10 minutes.`);
      const mid = crypto.randomBytes(16).toString('hex');
      fs.renameSync(tmp, path.join(MEDIA_DIR, `${mid}.${t.ext}`));
      db.prepare('INSERT INTO media(id,owner_id,ext,kind,size,duration) VALUES(?,?,?,?,?,?)').run(mid, req.session.userId, t.ext, t.kind, size, duration);
      res.json({ url: `/media/${mid}.${t.ext}`, kind: t.kind, duration });
    } catch (e) { fs.rmSync(tmp, { force: true }); res.status(400).json({ error: e.message }); }
  });
  req.pipe(out);
});
app.get('/media/:file', requireAuth, (req, res) => {
  if (!/^[a-f0-9]{32}\.(png|jpg|webp|gif|mp4|mov)$/.test(req.params.file)) return res.status(404).end();
  res.sendFile(path.join(MEDIA_DIR, req.params.file), {
    headers: { 'Cache-Control': 'private, max-age=31536000, immutable', 'Content-Security-Policy': "default-src 'none'; sandbox", 'Cross-Origin-Resource-Policy': 'same-origin' }
  }, err => { if (err && !res.headersSent) res.status(404).end(); });
});
db.exec(`CREATE TABLE IF NOT EXISTS follows (
  follower_id TEXT NOT NULL, followee_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY(follower_id,followee_id),
  FOREIGN KEY(follower_id) REFERENCES users(id) ON DELETE CASCADE, FOREIGN KEY(followee_id) REFERENCES users(id) ON DELETE CASCADE);
  CREATE INDEX IF NOT EXISTS idx_follows_followee ON follows(followee_id);`);
const followLimiter = rateLimit({ windowMs: 60 * 60 * 1000, max: 120, key: req => req.session?.userId || req.ip });
const followCounts = (uid, me) => ({
  followers: db.prepare('SELECT COUNT(*) c FROM follows WHERE followee_id=?').get(uid).c,
  following: db.prepare('SELECT COUNT(*) c FROM follows WHERE follower_id=?').get(uid).c,
  isFollowing: !!db.prepare('SELECT 1 FROM follows WHERE follower_id=? AND followee_id=?').get(me, uid),
  followsYou: !!db.prepare('SELECT 1 FROM follows WHERE follower_id=? AND followee_id=?').get(uid, me),
});
app.get('/api/users/:id', requireAuth, (req, res) => {
  const row = getUser(req.params.id);
  if (!row) return res.status(404).json({ error: 'User not found.' });
  const friend = !!db.prepare('SELECT 1 FROM friendships WHERE user_id=? AND friend_id=?').get(req.session.userId, row.id);
  res.json({ user: publicUser(row), friend, joined: row.created_at, ...followCounts(row.id, req.session.userId) });
});
app.post('/api/follow/:id', requireAuth, followLimiter, (req, res) => {
  const me = req.session.userId, row = getUser(req.params.id);
  if (!row) return res.status(404).json({ error: 'User not found.' });
  if (row.id === me) return res.status(400).json({ error: "You can't follow yourself." });
  const r = db.prepare('INSERT OR IGNORE INTO follows(follower_id,followee_id) VALUES(?,?)').run(me, row.id);
  if (r.changes) broadcastToUser(row.id, { type: 'followed', user: publicUser(getUser(me)) });
  res.json(followCounts(row.id, me));
});
app.delete('/api/follow/:id', requireAuth, followLimiter, (req, res) => {
  const me = req.session.userId;
  db.prepare('DELETE FROM follows WHERE follower_id=? AND followee_id=?').run(me, String(req.params.id));
  res.json(followCounts(String(req.params.id), me));
});
app.get('/api/users/:id/follows', requireAuth, (req, res) => {
  const row = getUser(req.params.id);
  if (!row) return res.status(404).json({ error: 'User not found.' });
  const followers = req.query.type !== 'following';
  const rows = db.prepare(followers
    ? 'SELECT u.* FROM follows f JOIN users u ON u.id=f.follower_id WHERE f.followee_id=? ORDER BY f.created_at DESC LIMIT 200'
    : 'SELECT u.* FROM follows f JOIN users u ON u.id=f.followee_id WHERE f.follower_id=? ORDER BY f.created_at DESC LIMIT 200').all(row.id);
  res.json({ users: rows.map(publicUser) });
});
// ---------- chat attachments (photos, GIFs, files) and deleting messages ----------
const ATT_DIR = path.join(DATA_DIR, 'attachments');
fs.mkdirSync(ATT_DIR, { recursive: true });
for (const f of fs.readdirSync(ATT_DIR)) if (f.startsWith('tmp_')) fs.rmSync(path.join(ATT_DIR, f), { force: true });
db.exec(`CREATE TABLE IF NOT EXISTS attachments (
  id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, message_id TEXT, name TEXT NOT NULL, kind TEXT NOT NULL, mime TEXT NOT NULL,
  ext TEXT NOT NULL, size INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(owner_id) REFERENCES users(id) ON DELETE CASCADE, FOREIGN KEY(message_id) REFERENCES messages(id) ON DELETE CASCADE)`);
const ATT_MAX = 25 * MB, ATT_IMAGE_MAX = 8 * MB, ATT_GIF_MAX = 15 * MB;
const IMG_MIME = { png: 'image/png', jpg: 'image/jpeg', webp: 'image/webp', gif: 'image/gif' };
const BLOCKED_EXT = new Set(['exe','bat','cmd','com','scr','msi','msp','vbs','vbe','js','jse','wsf','wsh','ps1','jar','apk','lnk','reg','dll','hta','cpl','sh']);
const attLimiter = rateLimit({ windowMs: 60 * 60 * 1000, max: 40, key: req => req.session?.userId || req.ip });
const dirSize = d => { let t = 0; for (const f of fs.readdirSync(d)) { try { t += fs.statSync(path.join(d, f)).size; } catch {} } return t; };
const cleanFileName = n => String(n || 'file').replace(/[\\/:*?"<>|\u0000-\u001f\u007f]/g, '_').replace(/^\.+/, '').trim().slice(0, 120) || 'file';
function conversationTargets(c) { return c.type === 'dm' ? [c.user_a, c.user_b] : db.prepare('SELECT user_id FROM group_members WHERE group_id=?').all(c.group_id).map(x => x.user_id); }
function attachmentShape(a) { return { id: a.id, name: a.name, kind: a.kind, size: a.size, url: `/files/${a.id}` }; }
function dropAttachmentFiles(rows) { for (const f of rows) fs.rm(path.join(ATT_DIR, `${f.id}.${f.ext}`), { force: true }, () => {}); }
function sweepAttachments() {
  const old = db.prepare("SELECT id,ext FROM attachments WHERE message_id IS NULL AND created_at < datetime('now','-1 hour')").all();
  if (!old.length) return;
  db.prepare("DELETE FROM attachments WHERE message_id IS NULL AND created_at < datetime('now','-1 hour')").run();
  dropAttachmentFiles(old);
}
sweepAttachments(); setInterval(sweepAttachments, 60 * 60 * 1000).unref();

app.post('/api/attachments', requireAuth, attLimiter, (req, res) => {
  const name = cleanFileName(req.query.name);
  const ext = name.includes('.') ? name.split('.').pop().toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 10) : '';
  if (BLOCKED_EXT.has(ext)) return res.status(400).json({ error: `.${ext} files can't be sent, for safety reasons.` });
  const len = Number(req.headers['content-length'] || 0);
  if (!len) return res.status(411).json({ error: 'Upload size is required.' });
  if (len > ATT_MAX) return res.status(413).json({ error: `That file is too large (max ${ATT_MAX / MB} MB).` });
  if (mediaDirSize() + dirSize(ATT_DIR) + len > MEDIA_TOTAL_MAX) return res.status(507).json({ error: 'File storage is full right now. Please try again later.' });
  const tmp = path.join(ATT_DIR, `tmp_${id('up')}`), out = fs.createWriteStream(tmp);
  let got = 0, failed = false;
  const fail = (code, msg) => { if (failed) return; failed = true; req.unpipe(out); out.destroy(); fs.rm(tmp, { force: true }, () => {}); if (!res.headersSent) res.status(code).set('Connection', 'close').json({ error: msg }); };
  req.on('data', c => { got += c.length; if (got > len || got > ATT_MAX) fail(413, 'That file is too large.'); });
  req.on('error', () => fail(400, 'Upload interrupted.'));
  req.on('aborted', () => fail(400, 'Upload interrupted.'));
  out.on('error', () => fail(500, 'Could not save the upload.'));
  out.on('finish', () => {
    if (failed) return;
    try {
      const fd = fs.openSync(tmp, 'r'), head = Buffer.alloc(16); fs.readSync(fd, head, 0, 16, 0); fs.closeSync(fd);
      if ((head[0] === 0x4d && head[1] === 0x5a) || (head[0] === 0x7f && head.toString('latin1', 1, 4) === 'ELF')) throw new Error("Programs can't be sent, for safety reasons.");
      const t = sniffMedia(head), size = fs.statSync(tmp).size;
      let kind = 'file', mime = 'application/octet-stream', fext = 'bin';
      if (t && (t.kind === 'image' || t.kind === 'gif')) { kind = t.kind === 'gif' ? 'gif' : 'image'; mime = IMG_MIME[t.ext]; fext = t.ext; }
      if (kind === 'image' && size > ATT_IMAGE_MAX) throw new Error(`That photo is too large (max ${ATT_IMAGE_MAX / MB} MB).`);
      if (kind === 'gif' && size > ATT_GIF_MAX) throw new Error(`That GIF is too large (max ${ATT_GIF_MAX / MB} MB).`);
      const aid = crypto.randomBytes(16).toString('hex');
      fs.renameSync(tmp, path.join(ATT_DIR, `${aid}.${fext}`));
      db.prepare('INSERT INTO attachments(id,owner_id,name,kind,mime,ext,size) VALUES(?,?,?,?,?,?,?)').run(aid, req.session.userId, name, kind, mime, fext, size);
      res.json({ attachment: { id: aid, name, kind, size, url: `/files/${aid}` } });
    } catch (e) { fs.rmSync(tmp, { force: true }); res.status(400).json({ error: e.message }); }
  });
  req.pipe(out);
});
app.get('/files/:id', requireAuth, (req, res) => {
  if (!/^[a-f0-9]{32}$/.test(req.params.id)) return res.status(404).end();
  const a = db.prepare('SELECT * FROM attachments WHERE id=?').get(req.params.id);
  if (!a) return res.status(404).end();
  const uid = req.session.userId;
  if (a.message_id) {
    const c = db.prepare('SELECT c.* FROM messages m JOIN conversations c ON c.id=m.conversation_id WHERE m.id=?').get(a.message_id);
    if (!c || !conversationAllowed(uid, c)) return res.status(404).end();
  } else if (a.owner_id !== uid) return res.status(404).end();
  if (a.kind === 'file') res.attachment(a.name);
  res.set({ 'Content-Type': a.mime, 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'none'; sandbox", 'Cache-Control': 'private, max-age=3600', 'Cross-Origin-Resource-Policy': 'same-origin' });
  res.sendFile(path.join(ATT_DIR, `${a.id}.${a.ext}`), err => { if (err && !res.headersSent) res.status(404).end(); });
});
app.delete('/api/messages/:id', requireAuth, (req, res) => {
  const m = db.prepare('SELECT * FROM messages WHERE id=?').get(req.params.id);
  if (!m) return res.status(404).json({ error: 'Message not found.' });
  if (m.sender_id !== req.session.userId) return res.status(403).json({ error: 'You can only delete your own messages.' });
  const c = db.prepare('SELECT * FROM conversations WHERE id=?').get(m.conversation_id);
  const files = db.prepare('SELECT id,ext FROM attachments WHERE message_id=?').all(m.id);
  db.transaction(() => { db.prepare('DELETE FROM attachments WHERE message_id=?').run(m.id); db.prepare('DELETE FROM messages WHERE id=?').run(m.id); })();
  dropAttachmentFiles(files);
  if (c) conversationTargets(c).forEach(t => broadcastToUser(t, { type: 'message_deleted', conversationId: m.conversation_id, messageId: m.id }));
  res.json({ ok: true });
});
app.use('/api',(req,res)=>res.status(404).json({error:'Not found.'}));
app.get('*',(req,res)=>{ if(req.path.startsWith('/ws')) return res.status(404).end(); res.sendFile(path.join(__dirname,'index.html')); });
app.use((err,req,res,next)=>{
  if(err?.type==='entity.too.large') return res.status(413).json({error:'That upload is too large.'});
  if(err?.type==='entity.parse.failed') return res.status(400).json({error:'Invalid request.'});
  console.error('Unhandled error:',err);
  if(res.headersSent) return next(err);
  res.status(500).json({error:'Something went wrong. Please try again.'});
});
const wss=new WebSocketServer({noServer:true,maxPayload:65536});
server.on('upgrade',(req,socket,head)=>{
  if(!req.url?.startsWith('/ws')) return socket.destroy();
  const origin=req.headers.origin;
  if(origin){try{if(new URL(origin).host!==req.headers.host){socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');return socket.destroy();}}catch{return socket.destroy();}}
  const res = { getHeader(){}, setHeader(){}, removeHeader(){}, end(){}, writeHead(){}, headersSent:false };
  sessionMiddleware(req, res, ()=>{
    const uid=req.session?.userId;
    if(!uid || !getUser(uid)){socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');socket.destroy();return;}
    wss.handleUpgrade(req,socket,head,ws=>wss.emit('connection',ws,req,uid));
  });
});
function broadcastToUser(uid,payload){const set=presence.get(uid);if(!set)return;for(const ws of set){if(ws.readyState===1)ws.send(JSON.stringify(payload));}}
wss.on('connection',(ws,req,uid)=>{
  ws.isAlive=true;ws.on('pong',()=>{ws.isAlive=true;});
  if(!presence.has(uid))presence.set(uid,new Set());presence.get(uid).add(ws);broadcastPresence();
  ws.on('close',()=>{voice.leave(ws);presence.get(uid)?.delete(ws);if(!presence.get(uid)?.size)presence.delete(uid);broadcastPresence();});
  ws.on('message',raw=>{try{const m=JSON.parse(raw);if(m.type==='ping')ws.send(JSON.stringify({type:'pong'}));else if(m.type==='voice_join')voice.join(ws,uid,m.channelId);else if(m.type==='voice_leave')voice.leave(ws);else if(m.type==='voice_signal')voice.signal(ws,m);else if(m.type==='voice_meta')voice.meta(ws,m);}catch{}});
});
setInterval(()=>{for(const ws of wss.clients){if(ws.isAlive===false){ws.terminate();continue;}ws.isAlive=false;try{ws.ping();}catch{}}},30000).unref();
function broadcastPresence(){const online=[...presence.keys()].filter(uid=>{const u=getUser(uid);return u&&json(u.settings_json,defaultSettings()).online!==false;});for(const uid of presence.keys())broadcastToUser(uid,{type:'presence',online});}

process.on('unhandledRejection',e=>console.error('Unhandled rejection:',e));
process.on('uncaughtException',e=>console.error('Uncaught exception:',e));
function shutdown(){console.log('Shutting down…');wss.clients.forEach(c=>c.close());server.close(()=>{try{db.close();}catch{}process.exit(0);});setTimeout(()=>process.exit(0),8000).unref();}
process.on('SIGTERM',shutdown);process.on('SIGINT',shutdown);
server.listen(PORT,()=>console.log(`Nova running on http://localhost:${PORT}`));
