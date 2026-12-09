import express from 'express';
import session from 'express-session';
import bcrypt from 'bcryptjs';
import Database from 'better-sqlite3';
import path from 'node:path';
import crypto from 'node:crypto';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';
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
const db = new Database(path.join(DATA_DIR, 'nova.sqlite'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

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
function cleanProfile(current, input = {}) {
  const p = { ...current };
  if ('name' in input) p.name = cleanText(input.name, 40) || current.name || 'Nova User';
  if ('bio' in input) p.bio = cleanText(input.bio, 200);
  if ('tags' in input) p.tags = (Array.isArray(input.tags) ? input.tags : []).map(t => cleanText(t, 24)).filter(Boolean).slice(0, 8);
  if ('accent' in input) p.accent = cleanAccent(input.accent);
  if ('avatar' in input) p.avatar = cleanImage(input.avatar, 400_000);
  if ('banner' in input) p.banner = cleanImage(input.banner, 1_200_000);
  if ('handle' in input) p.handle = cleanHandle(input.handle) || current.handle;
  return p;
}
const SETTING_KEYS = ['notifications', 'online', 'sounds', 'compact', 'dark'];
const cleanSettings = (current, input = {}) => {
  const s = { ...current };
  for (const k of SETTING_KEYS) if (k in input) s[k] = !!input[k];
  return s;
};
const sessionMiddleware = session({
  secret: process.env.SESSION_SECRET || 'nova-dev-change-this-secret',
  store: new SQLite3Store(path.join(DATA_DIR, 'sessions.sqlite')),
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
function publicUser(row){
  const p=json(row.profile_json,defaultProfile(row.id));
  const st=json(row.settings_json,defaultSettings());
  return {id:row.id,name:p.name,handle:'@'+p.handle,bio:p.bio||'',tags:p.tags||[],accent:p.accent||'#8b5cf6',avatar:p.avatar||null,banner:p.banner||null,online:presence.has(row.id)&&st.online!==false};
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
  return {profile,settings,friends,requests,sentRequests,joinedGroups,lastConversation:''};
}
function bootstrap(userId){
  const row=getUser(userId); const state=userState(userId);
  const users=db.prepare('SELECT * FROM users ORDER BY created_at').all().map(publicUser);
  const convs=db.prepare('SELECT * FROM conversations ORDER BY created_at').all().filter(c=>conversationAllowed(userId,c)).map(c=>conversationShapeForUser(c,userId));
  return {user:{id:row.id,email:row.email},state,users,groups:groupsWithCounts(),conversations:convs};
}
const getGroup=gid=>db.prepare('SELECT * FROM chat_groups WHERE id=?').get(gid);
function groupShape(g,counts){
  const n=counts?(counts[g.id]||0):db.prepare('SELECT COUNT(*) c FROM group_members WHERE group_id=?').get(g.id).c;
  return {id:g.id,name:g.name,icon:g.icon,desc:g.description,members:n,ownerId:g.owner_id};
}
function groupsWithCounts(){
  const counts=Object.fromEntries(db.prepare('SELECT group_id,COUNT(*) c FROM group_members GROUP BY group_id').all().map(r=>[r.group_id,r.c]));
  return db.prepare('SELECT * FROM chat_groups ORDER BY created_at DESC').all().map(g=>groupShape(g,counts));
}
function conversationShapeForUser(c,userId){
  const rows=db.prepare(`SELECT m.sender_id,m.body,m.created_at FROM messages m WHERE m.conversation_id=? ORDER BY m.created_at,m.id`).all(c.id);
  return {id:c.type==='dm'?(c.user_a===userId?c.user_b:c.user_a):c.group_id,type:c.type,user:c.type==='dm'?(c.user_a===userId?c.user_b:c.user_a):undefined,name:c.type==='group'?getGroup(c.group_id)?.name:undefined,messages:rows.map(r=>[r.sender_id,r.body,r.created_at])};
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
  let p; try{p=cleanProfile(current,req.body||{});}catch(e){return res.status(400).json({error:e.message});}
  if(!p.handle)return res.status(400).json({error:'Handle can only use letters, numbers and underscores.'});
  const taken=db.prepare("SELECT id FROM users WHERE json_extract(profile_json,'$.handle')=? AND id<>?").get(p.handle,u.id);
  if(taken)return res.status(409).json({error:'That handle is already taken.'});
  try{db.prepare('UPDATE users SET profile_json=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(JSON.stringify(p),u.id);}
  catch{return res.status(409).json({error:'That handle is already taken.'});}
  broadcastToUser(u.id,{type:'profile_updated',user:publicUser(getUser(u.id))});res.json({profile:p});
});
app.put('/api/settings',requireAuth,(req,res)=>{const u=getUser(req.session.userId);const s=cleanSettings(userState(u.id).settings,req.body||{});db.prepare('UPDATE users SET settings_json=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(JSON.stringify(s),u.id);broadcastPresence();res.json({settings:s});});
app.get('/api/friends/requests',requireAuth,(req,res)=>res.json({requests:db.prepare("SELECT id,from_user,to_user,created_at FROM friend_requests WHERE to_user=? AND status='pending' ORDER BY created_at").all(req.session.userId)}));
app.post('/api/friends/request',requireAuth,friendLimiter,(req,res)=>{const from=req.session.userId,to=String(req.body?.userId||'');if(!getUser(to)||to===from)return res.status(400).json({error:'Invalid user.'});if(db.prepare('SELECT 1 FROM friendships WHERE user_id=? AND friend_id=?').get(from,to))return res.status(409).json({error:'Already friends.'});const reverse=db.prepare("SELECT id FROM friend_requests WHERE from_user=? AND to_user=? AND status='pending'").get(to,from);if(reverse){acceptFriend(from,to);return res.json({ok:true,status:'friends'});}try{db.prepare('INSERT INTO friend_requests(id,from_user,to_user,status) VALUES(?,?,?,?)').run(id('req'),from,to,'pending');broadcastToUser(to,{type:'friend_request',from:publicUser(getUser(from))});res.json({ok:true,status:'pending'});}catch{res.status(409).json({error:'Friend request already pending.'});}});
function acceptFriend(a,b){const tx=db.transaction(()=>{db.prepare("UPDATE friend_requests SET status='accepted',updated_at=CURRENT_TIMESTAMP WHERE from_user=? AND to_user=?").run(b,a);db.prepare('INSERT OR IGNORE INTO friendships(user_id,friend_id) VALUES(?,?)').run(a,b);db.prepare('INSERT OR IGNORE INTO friendships(user_id,friend_id) VALUES(?,?)').run(b,a);});tx();}
app.post('/api/friends/request/:id/accept',requireAuth,(req,res)=>{const r=db.prepare("SELECT * FROM friend_requests WHERE id=? AND to_user=? AND status='pending'").get(req.params.id,req.session.userId);if(!r)return res.status(404).json({error:'Request not found.'});acceptFriend(r.from_user,req.session.userId);broadcastToUser(r.from_user,{type:'friend_request_accepted',user:publicUser(getUser(req.session.userId))});res.json({ok:true});});
app.post('/api/friends/request/:id/decline',requireAuth,(req,res)=>{const r=db.prepare("SELECT * FROM friend_requests WHERE id=? AND to_user=? AND status='pending'").get(req.params.id,req.session.userId);if(!r)return res.status(404).json({error:'Request not found.'});db.prepare("UPDATE friend_requests SET status='declined',updated_at=CURRENT_TIMESTAMP WHERE id=?").run(r.id);res.json({ok:true});});
app.post('/api/dms/:userId',requireAuth,(req,res)=>{const other=getUser(req.params.userId);if(!other)return res.status(404).json({error:'User not found.'});const me=req.session.userId;if(other.id===me)return res.status(400).json({error:'You cannot message yourself.'});const exists=db.prepare("SELECT 1 FROM conversations WHERE id=?").get(`dm_${pairId(me,other.id)}`);const friends=db.prepare('SELECT 1 FROM friendships WHERE user_id=? AND friend_id=?').get(me,other.id);if(!exists&&!friends)return res.status(403).json({error:'You can only start a chat with friends. Send a friend request first.'});const c=dmConversation(me,other.id);res.json({conversation:conversationShapeForUser(c,me)});});
app.post('/api/messages',requireAuth,messageLimiter,(req,res)=>{const conversationId=String(req.body?.conversationId||''), body=String(req.body?.body||'').trim();const c=db.prepare('SELECT * FROM conversations WHERE id=?').get(conversationId);if(!c||!body||body.length>4000||!conversationAllowed(req.session.userId,c))return res.status(400).json({error:'Invalid message.'});const m={id:id('msg'),conversationId,senderId:req.session.userId,body,createdAt:new Date().toISOString()};db.prepare('INSERT INTO messages(id,conversation_id,sender_id,body,created_at) VALUES(?,?,?,?,?)').run(m.id,m.conversationId,m.senderId,m.body,m.createdAt);const payload={type:'message',message:m,conversationId,conversationType:c.type};const targets=c.type==='dm'?[c.user_a,c.user_b]:db.prepare('SELECT user_id FROM group_members WHERE group_id=?').all(c.group_id).map(x=>x.user_id);targets.forEach(t=>broadcastToUser(t,payload));res.json({message:m});});
const groupLimiter = rateLimit({ windowMs: 60 * 60 * 1000, max: 10, key: req => req.session?.userId || req.ip });
function cleanIcon(v){ const chars=Array.from(cleanText(v,12)); return chars.slice(0,2).join('')||'✦'; }
function notifyGroup(gid,payload,extra=[]){
  const ids=new Set([...db.prepare('SELECT user_id FROM group_members WHERE group_id=?').all(gid).map(x=>x.user_id),...extra]);
  ids.forEach(u=>broadcastToUser(u,payload));
}
app.post('/api/groups',requireAuth,groupLimiter,(req,res)=>{
  const uid=req.session.userId;
  const name=cleanText(req.body?.name,40), desc=cleanText(req.body?.desc,140), icon=cleanIcon(req.body?.icon);
  if(name.length<2)return res.status(400).json({error:'Group name must be at least 2 characters.'});
  if(db.prepare('SELECT COUNT(*) c FROM chat_groups WHERE owner_id=?').get(uid).c>=20)return res.status(400).json({error:'You can own up to 20 groups.'});
  const gid=id('g');
  db.transaction(()=>{
    db.prepare('INSERT INTO chat_groups(id,name,icon,description,owner_id) VALUES(?,?,?,?,?)').run(gid,name,icon,desc,uid);
    db.prepare('INSERT INTO group_members(group_id,user_id) VALUES(?,?)').run(gid,uid);
    db.prepare('INSERT INTO conversations(id,type,group_id) VALUES(?,?,?)').run(`group_${gid}`,'group',gid);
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
  db.transaction(()=>{
    db.prepare('DELETE FROM conversations WHERE id=?').run(`group_${g.id}`);
    db.prepare('DELETE FROM group_members WHERE group_id=?').run(g.id);
    db.prepare('DELETE FROM chat_groups WHERE id=?').run(g.id);
  })();
  for(const u of new Set([...members,...presence.keys()])) broadcastToUser(u,{type:'groups_changed'});
  res.json({ok:true});
});

// Serve ONLY the app shell. Never expose the project folder (source, databases, archives).
app.use('/api',(req,res)=>res.status(404).json({error:'Not found.'}));
app.get('*',(req,res)=>{ if(req.path.startsWith('/ws')) return res.status(404).end(); res.sendFile(path.join(__dirname,'index.html')); });
app.use((err,req,res,next)=>{
  if(err?.type==='entity.too.large') return res.status(413).json({error:'That upload is too large.'});
  if(err?.type==='entity.parse.failed') return res.status(400).json({error:'Invalid request.'});
  console.error('Unhandled error:',err);
  if(res.headersSent) return next(err);
  res.status(500).json({error:'Something went wrong. Please try again.'});
});
const wss=new WebSocketServer({noServer:true});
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
  ws.on('close',()=>{presence.get(uid)?.delete(ws);if(!presence.get(uid)?.size)presence.delete(uid);broadcastPresence();});
  ws.on('message',raw=>{try{const m=JSON.parse(raw);if(m.type==='ping')ws.send(JSON.stringify({type:'pong'}));}catch{}});
});
setInterval(()=>{for(const ws of wss.clients){if(ws.isAlive===false){ws.terminate();continue;}ws.isAlive=false;try{ws.ping();}catch{}}},30000).unref();
function broadcastPresence(){const online=[...presence.keys()].filter(uid=>{const u=getUser(uid);return u&&json(u.settings_json,defaultSettings()).online!==false;});for(const uid of presence.keys())broadcastToUser(uid,{type:'presence',online});}

process.on('unhandledRejection',e=>console.error('Unhandled rejection:',e));
process.on('uncaughtException',e=>console.error('Uncaught exception:',e));
function shutdown(){console.log('Shutting down…');wss.clients.forEach(c=>c.close());server.close(()=>{try{db.close();}catch{}process.exit(0);});setTimeout(()=>process.exit(0),8000).unref();}
process.on('SIGTERM',shutdown);process.on('SIGINT',shutdown);
server.listen(PORT,()=>console.log(`Nova running on http://localhost:${PORT}`));
