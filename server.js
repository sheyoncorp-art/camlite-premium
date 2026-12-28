/* =====================================================================
   Camlite Premium — SHEYON backend
   Sits in front of the GB28181 platform (WVP + ZLMediaKit).
   - Holds customer accounts + which NVR/site each owns
   - Authenticates customers (JWT); WVP admin creds never leave the server
   - Asks WVP to start a stream, returns a same-origin wss:// play URL
     (Caddy proxies /live/* -> ZLMediaKit :80, so the HTTPS app can play it)
   Node 18+ (global fetch). Run behind Caddy (auto-HTTPS) on premium.camlite.in
   ===================================================================== */
'use strict';
const express = require('express');
const Database = require('better-sqlite3');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const net = require('net');
const zlib = require('zlib');

const CFG = {
  PORT:        process.env.PORT        || 8000,
  WVP_BASE:    process.env.WVP_BASE    || 'http://127.0.0.1:18080',
  WVP_USER:    process.env.WVP_USER    || 'admin',
  WVP_PASS:    process.env.WVP_PASS    || '',          // set in .env (the WVP console password)
  PUBLIC_HOST: process.env.PUBLIC_HOST || 'cam.sheyoncorp.com',
  JWT_SECRET:  process.env.JWT_SECRET  || 'change-me',
  MAIL_PORT:   Number(process.env.MAIL_PORT || 2525),
  DOMAIN:      process.env.GB_DOMAIN   || '4401020049', // GB28181 centre code
  CHAN_TYPE:   '132',                                   // channel id type segment
};

/* ---------------- tiny JWT (HS256) ---------------- */
const b64u = b => Buffer.from(b).toString('base64url');
function jwtSign(payload){
  const h = b64u(JSON.stringify({alg:'HS256',typ:'JWT'}));
  const p = b64u(JSON.stringify({...payload, iat:Date.now()}));
  const s = crypto.createHmac('sha256',CFG.JWT_SECRET).update(h+'.'+p).digest('base64url');
  return `${h}.${p}.${s}`;
}
function jwtVerify(t){
  try{ const [h,p,s]=t.split('.');
    const chk=crypto.createHmac('sha256',CFG.JWT_SECRET).update(h+'.'+p).digest('base64url');
    if(chk!==s) return null; return JSON.parse(Buffer.from(p,'base64url'));
  }catch(e){ return null; }
}
const hashPass = (pw)=>crypto.scryptSync(pw,'camlite',32).toString('hex');

/* ---------------- DB ---------------- */
const db = new Database(path.join(__dirname,'camlite.db'));
db.pragma('journal_mode = WAL');
db.exec(`
 CREATE TABLE IF NOT EXISTS customers(id INTEGER PRIMARY KEY, phone TEXT UNIQUE, pass TEXT, name TEXT);
 CREATE TABLE IF NOT EXISTS sites(id TEXT PRIMARY KEY, customer_id INTEGER, name TEXT, nvr_id TEXT,
    chan_num INTEGER, anpr INTEGER DEFAULT 0, plan TEXT DEFAULT 'Basic', gate_plate TEXT);
 CREATE TABLE IF NOT EXISTS cams(site_id TEXT, idx INTEGER, name TEXT, two_way INTEGER DEFAULT 0);
 CREATE TABLE IF NOT EXISTS zones(site_id TEXT, n TEXT, cams TEXT, sched TEXT, siren TEXT, armed INTEGER DEFAULT 1);
 CREATE TABLE IF NOT EXISTS arm(site_id TEXT PRIMARY KEY, mode TEXT DEFAULT 'off');
 CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, site_id TEXT, type TEXT, cam TEXT, text TEXT, plate TEXT, ts INTEGER);
 CREATE TABLE IF NOT EXISTS watch(site_id TEXT PRIMARY KEY, enabled INTEGER DEFAULT 0, from_h TEXT DEFAULT '22:00',
    to_h TEXT DEFAULT '06:00', cams TEXT DEFAULT '[]', person INTEGER DEFAULT 1, vehicle INTEGER DEFAULT 0);
`);

/* ---------------- one-time demo seed (Hari's demo NVR = "Home") ---------- */
function seed(){
  if(db.prepare('SELECT count(*) c FROM customers').get().c) return;
  const pw = hashPass(crypto.randomBytes(18).toString('hex'));
  const cid = db.prepare('INSERT INTO customers(phone,pass,name) VALUES(?,?,?)')
                .run('9894559498', pw, 'SHEYON Demo').lastInsertRowid;
  const addSite=(id,name,nvr,ch,anpr,plan,plate,cams,zones)=>{
    db.prepare('INSERT INTO sites(id,customer_id,name,nvr_id,chan_num,anpr,plan,gate_plate) VALUES(?,?,?,?,?,?,?,?)')
      .run(id,cid,name,nvr,ch,anpr?1:0,plan,plate||null);
    const ci=db.prepare('INSERT INTO cams(site_id,idx,name,two_way) VALUES(?,?,?,?)');
    cams.forEach((c,i)=>ci.run(id,i+1,c[0],c[1]?1:0));
    const zi=db.prepare('INSERT INTO zones(site_id,n,cams,sched,siren,armed) VALUES(?,?,?,?,?,?)');
    zones.forEach(z=>zi.run(id,z.n,z.cams,z.sched,z.siren,z.armed?1:0));
    db.prepare('INSERT OR IGNORE INTO arm(site_id,mode) VALUES(?,?)').run(id,'off');
  };
  addSite('home','Home','44010200491189602475',16,true,'Pro','TN39 BZ 4412',
    [['Main Gate',1],['Front Door',1],['Hall',0],['Kitchen',0],['Backyard',1],['Parking',0],['Terrace',0],['Store Room',0]],
    [{n:'Perimeter',cams:'Main Gate, Backyard, Terrace',sched:'Always',siren:'Common',armed:1},
     {n:'Entry',cams:'Front Door, Parking',sched:'10 PM – 6 AM',siren:'Front Door speaker',armed:1},
     {n:'Indoor',cams:'Hall, Kitchen, Store Room',sched:'When Away',siren:'Common',armed:0}]);
  console.log('[seed] demo customer created, set its password with fix-login.sh');
}
seed();

/* ---------------- WVP client (login cache + play) ----------------
   NOTE: endpoints target wvp-28181-2.0 (the all-in-one image in use).
   Verify /api/user/login and /api/play/start shapes against the live
   server on first deploy (see /api/_wvptest below) and adjust if needed. */
// wvp-pro 2.0 uses Spring-Security session cookie auth (JSESSIONID). Login
// takes MD5(password); the play API returns flv/ws_flv URLs on ZLM (:80).
let wvpCookie = null, wvpCookieAt = 0;
async function wvpLogin(force){
  if(!force && wvpCookie && Date.now()-wvpCookieAt < 20*60*1000) return wvpCookie;
  const md5 = crypto.createHash('md5').update(CFG.WVP_PASS).digest('hex');
  const r = await fetch(`${CFG.WVP_BASE}/api/user/login?username=${encodeURIComponent(CFG.WVP_USER)}&password=${md5}`);
  const j = await r.json().catch(()=>null);
  if(!(j && (j.code===0 || j.code==='0'))) throw new Error('WVP login failed: '+JSON.stringify(j));
  const set = r.headers.getSetCookie ? r.headers.getSetCookie() : [r.headers.get('set-cookie')];
  const cookie = set.filter(Boolean).map(s=>s.split(';')[0]).find(s=>/JSESSIONID/i.test(s))
               || (set[0] ? set[0].split(';')[0] : '');
  wvpCookie = cookie; wvpCookieAt = Date.now();
  return wvpCookie;
}
async function wvpGet(pathq, force){
  const cookie = await wvpLogin(force);
  const r = await fetch(CFG.WVP_BASE+pathq, {headers: cookie ? {Cookie:cookie} : {}});
  return r.json();
}
// start a live stream; returns the ws-flv path on ZLM (:80), proxied as wss via /live
async function wvpPlay(deviceId, channelId){
  const path = `/api/play/start/${deviceId}/${channelId}`;
  let d = {}, ready = false;
  // play/start returns immediately, but the GB28181 feed takes a few seconds to
  // produce media. Poll until a video track is ready so the app connects warm.
  for(let i=0;i<7;i++){
    let j = await wvpGet(path);
    if(j && (j.code===401 || j.code==='401' || /unauth|登录|login/i.test(j.msg||''))) j = await wvpGet(path, true);
    if(!(j && (j.code===0 || j.code==='0'))) throw new Error('play failed: '+JSON.stringify(j).slice(0,220));
    d = j.data || {};
    const vid = (d.tracks||[]).find(t=>t.codec_type===0);
    if(vid && vid.ready){ ready = true; break; }
    await new Promise(r=>setTimeout(r,1200));
  }
  const src = d.ws_flv || d.flv || (d.app && d.streamId ? `/${d.app}/${d.streamId}.flv` : null);
  if(!src) throw new Error('no flv url in play response: '+JSON.stringify(d).slice(0,220));
  const u = new URL(src, 'http://x');          // src is a full ws://..:80/rtp/<id>.flv URL
  const flvPath = u.pathname + (u.search||'');  // -> /rtp/<id>.flv
  const width = ((d.tracks||[]).find(t=>t.codec_type===0)||{}).width || 0;
  return { wss:`wss://${CFG.PUBLIC_HOST}/live${flvPath}`, app:d.app, stream:d.streamId, ready, width };
}

/* ---- HD (main stream) on request ----
   The camlite-hd helper asks the NVR for the main stream for every channel
   listed in hd-channels.json. One camera has one quality at a time. */
const HD_FILE=path.join(__dirname,'hd-channels.json'), HD_READY=path.join(__dirname,'hd.ready');
const hdReady=()=>{ try{ return Date.now()-fs.statSync(HD_READY).mtimeMs < 60000; }catch(e){ return false; } };
let hdOn; try{ hdOn=new Set(JSON.parse(fs.readFileSync(HD_FILE,'utf8'))); }catch(e){ hdOn=new Set(); }
const queues=new Map();   // one quality change at a time per camera
function play(deviceId, channelId, wantHd){
  const job=async()=>{
    const ready=hdReady(), hd=wantHd && ready;
    const restart=async()=>{
      await wvpGet(`/api/play/stop/${deviceId}/${channelId}`).catch(()=>{});
      await new Promise(r=>setTimeout(r,2500));
    };
    if(hd!==hdOn.has(channelId)){
      hd ? hdOn.add(channelId) : hdOn.delete(channelId);
      fs.writeFileSync(HD_FILE, JSON.stringify([...hdOn]));
      await restart();
    }
    let r=await wvpPlay(deviceId, channelId);
    if(ready && r.width && (r.width>=1000)!==hd){ await restart(); r=await wvpPlay(deviceId, channelId); }
    return r;
  };
  const next=(queues.get(channelId)||Promise.resolve()).catch(()=>{}).then(job);
  queues.set(channelId,next);
  return next;
}

/* ---------------- app ---------------- */
const app = express();
app.use(express.json({limit:'50kb'}));
app.use((req,res,next)=>{ res.set('X-Content-Type-Options','nosniff'); res.set('X-Frame-Options','DENY'); res.set('Referrer-Policy','no-referrer'); next(); });
app.use(express.static(path.join(__dirname,'public'),{setHeaders:(res,f)=>{ if(/(html|sw\.js|webmanifest)$/.test(f)) res.set('Cache-Control','no-cache'); }}));
app.get('/admin',(req,res)=>res.set('Cache-Control','no-cache').sendFile(path.join(__dirname,'public','admin.html')));

db.exec('CREATE TABLE IF NOT EXISTS admin(id INTEGER PRIMARY KEY, hash TEXT)');
const mac=v=>crypto.createHmac('sha256',CFG.JWT_SECRET).update(String(v)).digest('base64url');
const same=(a,b)=>{ const x=Buffer.from(String(a)), y=Buffer.from(String(b)); return x.length===y.length && crypto.timingSafeEqual(x,y); };
const bearer=req=>(req.headers.authorization||'').replace(/^Bearer /,'');

/* wrong-password limit: 5 per account and 20 per address in 15 minutes */
const fails=new Map();
const ipOf=req=>String(req.headers['x-forwarded-for']||req.socket.remoteAddress||'').split(',').pop().trim();
function tooMany(key,max){ const f=fails.get(key); if(f && f.until<Date.now()){ fails.delete(key); return false; } return !!f && f.n>=max; }
function fail(key){ const f=fails.get(key); if(!f || f.until<Date.now()) fails.set(key,{n:1,until:Date.now()+900000}); else f.n++; }
setInterval(()=>{ for(const [k,f] of fails) if(f.until<Date.now()) fails.delete(k); },600000).unref();
const WAIT={error:'Too many wrong tries. Wait 15 minutes.'};

function auth(req,res,next){
  const u=jwtVerify(bearer(req));
  const row=u && u.cid && u.exp>Date.now() && db.prepare('SELECT pass FROM customers WHERE id=?').get(u.cid);
  if(!row || u.k!==mac(row.pass).slice(0,16)) return res.status(401).json({error:'Please log in again'});
  req.user=u; next();
}
function admin(req,res,next){
  const u=jwtVerify(bearer(req)); const a=db.prepare('SELECT hash FROM admin WHERE id=1').get();
  if(!u || !u.adm || !a || !(u.exp>Date.now()) || u.k!==mac(a.hash).slice(0,16)) return res.status(401).json({error:'Please log in again'});
  next();
}

app.post('/api/login',(req,res)=>{
  const {user,pass}=req.body||{}; const name=String(user||'').trim(), ip=ipOf(req), k=ip+'|'+name;
  if(tooMany(k,5)||tooMany(ip,20)) return res.status(429).json(WAIT);
  const row=db.prepare('SELECT * FROM customers WHERE phone=?').get(name);
  if(!row || !same(row.pass,hashPass(String(pass||'')))){ fail(k); fail(ip); return res.status(401).json({error:'Invalid login'}); }
  fails.delete(k);
  res.json({token:jwtSign({cid:row.id,name:row.name,k:mac(row.pass).slice(0,16),exp:Date.now()+30*86400000}), name:row.name});
});

/* ---------------- admin ---------------- */
app.post('/api/admin/login',(req,res)=>{
  const ip='adm|'+ipOf(req);
  if(tooMany(ip,5)) return res.status(429).json(WAIT);
  const a=db.prepare('SELECT hash FROM admin WHERE id=1').get();
  const [salt,h]=a?a.hash.split(':'):[];
  if(!a || !same(crypto.scryptSync(String((req.body||{}).password||''),salt,32).toString('hex'),h)){ fail(ip); return res.status(401).json({error:'Wrong password'}); }
  fails.delete(ip);
  res.json({token:jwtSign({adm:1,k:mac(a.hash).slice(0,16),exp:Date.now()+12*3600000})});
});
const clean=(v,n=40)=>String(v||'').replace(/[<>&"'`\\]/g,'').trim().slice(0,n);
const bad=(res,m)=>res.status(400).json({error:m});
app.get('/api/admin/customers',admin,(req,res)=>{
  res.json(db.prepare('SELECT id,name,phone FROM customers ORDER BY name COLLATE NOCASE').all().map(c=>({...c,
    sites:db.prepare('SELECT id,name,nvr_id AS nvrId FROM sites WHERE customer_id=?').all(c.id).map(s=>{
      const lines=[]; for(const m of db.prepare('SELECT idx,name FROM cams WHERE site_id=? ORDER BY idx').all(s.id)) lines[m.idx-1]=m.name;
      return {...s,cameras:Array.from(lines,x=>x||'').join('\n'),mail:mailAddress(s.id),mailPort:CFG.MAIL_PORT,
        mailSeen:(db.prepare('SELECT seen FROM nvrmail WHERE site_id=?').get(s.id)||{}).seen||0};
    })})));
});
function readSite(b){
  const name=clean(b.name)||'Home', nvrId=String(b.nvrId||'').trim();
  if(!/^\d{20}$/.test(nvrId)) return {error:'NVR device ID must be exactly 20 digits'};
  const lines=String(b.cameras||'').replace(/\s+$/,'').split('\n').map(x=>clean(x,30));
  if(lines.length>64 || !lines.some(Boolean)) return {error:'Enter 1 to 64 camera names, one per line'};
  return {name,nvrId,lines};
}
const writeSite=db.transaction((id,cid,s)=>{
  const n=s.lines.filter(Boolean).length;
  if(db.prepare('SELECT id FROM sites WHERE id=?').get(id)) db.prepare('UPDATE sites SET name=?,nvr_id=?,chan_num=? WHERE id=?').run(s.name,s.nvrId,n,id);
  else { db.prepare("INSERT INTO sites(id,customer_id,name,nvr_id,chan_num,anpr,plan) VALUES(?,?,?,?,?,0,'Basic')").run(id,cid,s.name,s.nvrId,n);
         db.prepare("INSERT OR IGNORE INTO arm(site_id,mode) VALUES(?,'off')").run(id); }
  db.prepare('DELETE FROM cams WHERE site_id=?').run(id);
  const ins=db.prepare('INSERT INTO cams(site_id,idx,name,two_way) VALUES(?,?,?,0)');
  s.lines.forEach((nm,i)=>{ if(nm) ins.run(id,i+1,nm); });
});
const nvrTaken=(nvrId,cid)=>db.prepare('SELECT 1 FROM sites WHERE nvr_id=? AND customer_id<>?').get(nvrId,cid);
app.post('/api/admin/customer',admin,(req,res)=>{
  const b=req.body||{}; const name=clean(b.name,60), phone=clean(b.phone,60), pw=String(b.password||'');
  if(!name||!phone) return bad(res,'Enter name and mobile number');
  if(pw && pw.length<8) return bad(res,'Password needs at least 8 characters');
  if(db.prepare('SELECT 1 FROM customers WHERE phone=? AND id<>?').get(phone,b.id||0)) return bad(res,'That mobile number already has an account');
  if(b.id){
    if(!db.prepare('SELECT 1 FROM customers WHERE id=?').get(b.id)) return bad(res,'Customer not found');
    db.prepare('UPDATE customers SET name=?,phone=? WHERE id=?').run(name,phone,b.id);
    if(pw) db.prepare('UPDATE customers SET pass=? WHERE id=?').run(hashPass(pw),b.id);
    return res.json({ok:true,id:b.id});
  }
  if(!pw) return bad(res,'Set a password of at least 8 characters');
  const site=readSite(b.site||{}); if(site.error) return bad(res,site.error);
  if(nvrTaken(site.nvrId,0)) return bad(res,'That NVR is already on another customer');
  const id=db.transaction(()=>{ const cid=db.prepare('INSERT INTO customers(phone,pass,name) VALUES(?,?,?)').run(phone,hashPass(pw),name).lastInsertRowid;
    writeSite('s'+crypto.randomBytes(6).toString('hex'),cid,site); return Number(cid); })();
  res.json({ok:true,id});
});
app.post('/api/admin/site',admin,(req,res)=>{
  const b=req.body||{}; const site=readSite(b); if(site.error) return bad(res,site.error);
  const old=b.id && db.prepare('SELECT customer_id FROM sites WHERE id=?').get(b.id);
  const cid=old?old.customer_id:b.customerId;
  if((b.id&&!old) || !db.prepare('SELECT 1 FROM customers WHERE id=?').get(cid||0)) return bad(res,'Customer not found');
  if(nvrTaken(site.nvrId,cid)) return bad(res,'That NVR is already on another customer');
  writeSite(old?b.id:'s'+crypto.randomBytes(6).toString('hex'),cid,site);
  res.json({ok:true});
});
const dropSite=id=>{ for(const t of ['cams','zones','arm','alerts','watch','nvrmail']) db.prepare(`DELETE FROM ${t} WHERE site_id=?`).run(id); db.prepare('DELETE FROM sites WHERE id=?').run(id); };
app.post('/api/admin/delete',admin,(req,res)=>{
  const {customerId,siteId}=req.body||{};
  db.transaction(()=>{
    if(siteId) dropSite(siteId);
    else if(customerId){ db.prepare('SELECT id FROM sites WHERE customer_id=?').all(customerId).forEach(s=>dropSite(s.id)); db.prepare('DELETE FROM customers WHERE id=?').run(customerId); }
  })();
  res.json({ok:true});
});

app.get('/api/sites',auth,(req,res)=>{
  const sites=db.prepare('SELECT * FROM sites WHERE customer_id=?').all(req.user.cid);
  const out=sites.map(s=>{
    const cams=db.prepare('SELECT idx,name,two_way FROM cams WHERE site_id=? ORDER BY idx').all(s.id)
                 .map(c=>({idx:c.idx,name:c.name,twoWay:!!c.two_way,online:true}));
    const zones=db.prepare('SELECT n,cams,sched,siren,armed FROM zones WHERE site_id=?').all(s.id)
                 .map(z=>({n:z.n,cams:z.cams,sched:z.sched,siren:z.siren,armed:!!z.armed}));
    const mode=(db.prepare('SELECT mode FROM arm WHERE site_id=?').get(s.id)||{}).mode||'off';
    return {id:s.id,name:s.name,nvrId:s.nvr_id,chanNum:s.chan_num,anpr:!!s.anpr,plan:s.plan,
            gatePlate:s.gate_plate,cams,zones,armMode:mode};
  });
  res.json(out);
});

/* ---------------- alerts ----------------
   The camlite-engine service watches the chosen cameras in the chosen hours
   and writes to the alerts table. This part only holds settings and serves them. */
const MAX_WATCH=Number(process.env.MAX_WATCH||10);      // cameras this server can watch
const SHOTS=path.join(__dirname,'shots'), ENGINE=path.join(__dirname,'engine-status.json');
const mine=(req,id)=>db.prepare('SELECT id FROM sites WHERE id=? AND customer_id=?').get(String(id||''),req.user.cid);
const list=t=>{ try{ const a=JSON.parse(t); return Array.isArray(a)?a:[]; }catch(e){ return []; } };
const HHMM=/^([01]\d|2[0-3]):[0-5]\d$/;
function watchOf(site){
  const w=db.prepare('SELECT * FROM watch WHERE site_id=?').get(site);
  return w ? {on:!!w.enabled,from:w.from_h,to:w.to_h,cams:list(w.cams),person:!!w.person,vehicle:!!w.vehicle}
           : {on:false,from:'22:00',to:'06:00',cams:[],person:true,vehicle:false};
}
function engineState(site){
  try{
    if(Date.now()-fs.statSync(ENGINE).mtimeMs>30000) return {running:false,cams:{}};
    const all=JSON.parse(fs.readFileSync(ENGINE,'utf8')).cams||{}, cams={};
    for(const [k,v] of Object.entries(all)){ const [s,i]=k.split(':'); if(s===site) cams[i]=v; }
    return {running:true,cams};
  }catch(e){ return {running:false,cams:{}}; }
}
app.get('/api/watch',auth,(req,res)=>{
  const s=mine(req,req.query.site); if(!s) return res.status(404).json({error:'no site'});
  res.json({...watchOf(s.id),max:MAX_WATCH,engine:engineState(s.id)});
});
app.post('/api/watch',auth,(req,res)=>{
  const b=req.body||{}; const s=mine(req,b.site); if(!s) return res.status(404).json({error:'no site'});
  const have=new Set(db.prepare('SELECT idx FROM cams WHERE site_id=?').all(s.id).map(c=>c.idx));
  const cams=[...new Set((Array.isArray(b.cams)?b.cams:[]).map(Number))].filter(i=>have.has(i));
  if(!HHMM.test(b.from)||!HHMM.test(b.to)) return res.status(400).json({error:'Check the alert hours'});
  const others=db.prepare('SELECT cams FROM watch WHERE enabled=1 AND site_id<>?').all(s.id).reduce((n,w)=>n+list(w.cams).length,0);
  if(b.on && others+cams.length>MAX_WATCH) return res.status(400).json({error:`This server can watch ${MAX_WATCH} cameras. ${Math.max(0,MAX_WATCH-others)} are free.`});
  db.prepare(`INSERT INTO watch(site_id,enabled,from_h,to_h,cams,person,vehicle) VALUES(?,?,?,?,?,?,?)
    ON CONFLICT(site_id) DO UPDATE SET enabled=excluded.enabled,from_h=excluded.from_h,to_h=excluded.to_h,cams=excluded.cams,person=excluded.person,vehicle=excluded.vehicle`)
    .run(s.id,b.on?1:0,b.from,b.to,JSON.stringify(cams),b.person?1:0,b.vehicle?1:0);
  res.json({ok:true});
});
/* newest alerts across this customer's sites; ?after=<id> returns only newer ones */
app.get('/api/alerts',auth,(req,res)=>{
  const after=Number(req.query.after)||0;
  const rows=db.prepare(`SELECT a.id,a.site_id AS site,a.type,CAST(a.cam AS INTEGER) AS cam,a.ts,c.name
    FROM alerts a JOIN sites s ON s.id=a.site_id LEFT JOIN cams c ON c.site_id=a.site_id AND c.idx=CAST(a.cam AS INTEGER)
    WHERE s.customer_id=? AND a.id>? ORDER BY a.id DESC LIMIT 100`).all(req.user.cid,after);
  res.json({now:Date.now(),alerts:rows});
});
app.get('/api/alerts/:id/photo',auth,(req,res)=>{
  const id=Number(req.params.id)|0;
  const row=db.prepare('SELECT 1 FROM alerts a JOIN sites s ON s.id=a.site_id WHERE a.id=? AND s.customer_id=?').get(id,req.user.cid);
  const file=path.join(SHOTS,id+'.jpg');
  if(!row || !fs.existsSync(file)) return res.sendStatus(404);
  res.set('Cache-Control','private, max-age=86400').sendFile(file);
});

/* ---------------- phone notifications (Firebase Cloud Messaging) ----------------
   Off until fcm-key.json (a Firebase service-account key) is put beside this file. */
db.exec('CREATE TABLE IF NOT EXISTS push(token TEXT PRIMARY KEY, customer_id INTEGER, k TEXT, ts INTEGER)');
const FCM_KEY=path.join(__dirname,'fcm-key.json');
let fcmAuth=null, fcmUntil=0; const lastPush=new Map();
async function fcmToken(key){
  if(fcmAuth && Date.now()<fcmUntil) return fcmAuth;
  const now=Math.floor(Date.now()/1000);
  const body=b64u(JSON.stringify({alg:'RS256',typ:'JWT'}))+'.'+b64u(JSON.stringify({iss:key.client_email,
    scope:'https://www.googleapis.com/auth/firebase.messaging',aud:'https://oauth2.googleapis.com/token',iat:now,exp:now+3600}));
  const r=await fetch('https://oauth2.googleapis.com/token',{method:'POST',signal:AbortSignal.timeout(10000),
    body:new URLSearchParams({grant_type:'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion:body+'.'+crypto.sign('RSA-SHA256',Buffer.from(body),key.private_key).toString('base64url')})});
  const j=await r.json(); if(!j.access_token) throw new Error('Google sign-in failed: '+(j.error_description||j.error||r.status));
  fcmAuth=j.access_token; fcmUntil=Date.now()+50*60000; return fcmAuth;
}
async function notify(site,alertId,type,cam){
  let key; try{ key=JSON.parse(fs.readFileSync(FCM_KEY,'utf8')); }catch(e){ return; }
  const s=db.prepare('SELECT s.name,s.customer_id,c.pass FROM sites s JOIN customers c ON c.id=s.customer_id WHERE s.id=?').get(site);
  if(!s) return;
  const gap=site+':'+cam; if(Date.now()-(lastPush.get(gap)||0)<30000) return; lastPush.set(gap,Date.now());
  const phones=db.prepare('SELECT token FROM push WHERE customer_id=? AND k=?').all(s.customer_id,mac(s.pass).slice(0,16));
  if(!phones.length) return;
  const camName=(db.prepare('SELECT name FROM cams WHERE site_id=? AND idx=?').get(site,cam)||{}).name||('Camera '+cam);
  const what=type==='vehicle'?'Vehicle':type==='motion'?'Motion':'Person';
  const auth=await fcmToken(key);
  for(const p of phones){
    const r=await fetch(`https://fcm.googleapis.com/v1/projects/${key.project_id}/messages:send`,{method:'POST',signal:AbortSignal.timeout(10000),
      headers:{Authorization:'Bearer '+auth,'Content-Type':'application/json'},
      body:JSON.stringify({message:{token:p.token,android:{priority:'HIGH',ttl:'600s'},
        data:{title:what+' detected',body:camName+' · '+s.name,id:String(alertId)}}})});
    if(r.ok) continue;
    const t=await r.text();
    if(r.status===404 || /UNREGISTERED/.test(t)) db.prepare('DELETE FROM push WHERE token=?').run(p.token);
    else console.error('[push]',r.status,t.slice(0,200));
  }
}
app.post('/api/push',auth,(req,res)=>{
  const token=String((req.body||{}).token||'');
  if(!/^[A-Za-z0-9_:.\-]{20,400}$/.test(token)) return res.status(400).json({error:'bad token'});
  const c=db.prepare('SELECT pass FROM customers WHERE id=?').get(req.user.cid);
  db.prepare('INSERT OR REPLACE INTO push(token,customer_id,k,ts) VALUES(?,?,?,?)').run(token,req.user.cid,mac(c.pass).slice(0,16),Date.now());
  db.prepare('DELETE FROM push WHERE customer_id=? AND token NOT IN (SELECT token FROM push WHERE customer_id=? ORDER BY ts DESC LIMIT 10)').run(req.user.cid,req.user.cid);
  res.json({ok:true});
});
app.post('/api/push/remove',auth,(req,res)=>{
  db.prepare('DELETE FROM push WHERE token=? AND customer_id=?').run(String((req.body||{}).token||''),req.user.cid);
  res.json({ok:true});
});

/* ---------------- NVR alarm mail ----------------
   The NVR mails each detection (with a photo) to this small receiver. Each site has
   its own secret address; mail for any other address is refused. Nothing is relayed. */
db.exec('CREATE TABLE IF NOT EXISTS nvrmail(site_id TEXT PRIMARY KEY, box TEXT UNIQUE, seen INTEGER)');
const MAIL_DOMAIN='camlite.test', MAIL_MAX=3*1024*1024;
function mailAddress(site){
  let r=db.prepare('SELECT box FROM nvrmail WHERE site_id=?').get(site);
  if(!r){ r={box:'a'+crypto.randomBytes(8).toString('hex')};
    db.prepare('INSERT INTO nvrmail(site_id,box) VALUES(?,?)').run(site,r.box); }
  return r.box+'@'+MAIL_DOMAIN;
}
function mimeParts(raw,depth=0){            // raw: latin1 string
  const cut=raw.search(/\r?\n\r?\n/); if(cut<0) return [];
  const head={};
  for(const l of raw.slice(0,cut).replace(/\r?\n[ \t]+/g,' ').split(/\r?\n/)){
    const i=l.indexOf(':'); if(i>0) head[l.slice(0,i).toLowerCase()]=l.slice(i+1).trim();
  }
  const body=raw.slice(cut).replace(/^\r?\n\r?\n/,'');
  const b=/boundary="?([^";]+)"?/i.exec(head['content-type']||'');
  if(b && depth<3) return [{head,data:Buffer.alloc(0)}].concat(
    body.split('--'+b[1]).slice(1).filter(x=>!x.startsWith('--')).flatMap(x=>mimeParts(x.replace(/^\r?\n/,''),depth+1)));
  const enc=String(head['content-transfer-encoding']||'').toLowerCase();
  const data=enc==='base64' ? Buffer.from(body,'base64')
    : enc==='quoted-printable' ? Buffer.from(body.replace(/=\r?\n/g,'').replace(/=([0-9A-F]{2})/gi,(m,h)=>String.fromCharCode(parseInt(h,16))),'latin1')
    : Buffer.from(body,'latin1');
  return [{head,data}];
}
const isJpeg=b=>b.length>3 && b[0]===0xff && b[1]===0xd8;
function jpegIn(data){                      // plain JPEG, or the NVR's "Pack" .tar.gz
  if(isJpeg(data)) return data;
  if(data[0]!==0x1f || data[1]!==0x8b) return null;
  let t; try{ t=zlib.gunzipSync(data,{maxOutputLength:8*1024*1024}); }catch(e){ return null; }
  if(isJpeg(t)) return t;
  for(let o=0;o+512<=t.length;){
    const size=parseInt(t.toString('latin1',o+124,o+136).replace(/[^0-7]/g,''),8)||0;
    const file=t.subarray(o+512,o+512+size);
    if(isJpeg(file)) return file;
    o+=512+Math.ceil(size/512)*512;
  }
  return null;
}
const words=v=>String(v||'').replace(/=\?[^?]+\?([BQ])\?([^?]*)\?=/gi,(m,k,x)=>k.toUpperCase()==='B'
  ? Buffer.from(x,'base64').toString('utf8') : x.replace(/_/g,' '));
/* ---------------- human filter for motion alarms ----------------
   A motion alarm's photo is checked on this server (YOLOX-tiny, installed earlier under ai/);
   only photos with a person become alerts. If the check itself cannot run, the alarm is still
   delivered, labelled Motion, so that a broken filter never hides an intruder. */
const { spawn } = require('child_process');
const AI_PY=process.env.AI_PY||path.join(__dirname,'ai/bin/python');
const AI_MODEL=process.env.AI_MODEL||path.join(__dirname,'ai/yolox_tiny.onnx');
const AI_MIN=Number(process.env.AI_MIN||0.4);
const AI_CODE=`
import sys,base64,cv2,numpy as np
cv2.setNumThreads(1)
net=cv2.dnn.readNet(sys.argv[1])
grid,stride=[],[]
for s in (8,16,32):
    n=416//s
    x,y=np.meshgrid(np.arange(n),np.arange(n))
    grid.append(np.stack((x,y),2).reshape(-1,2))
    stride.append(np.full((n*n,1),s))
grid,stride=np.concatenate(grid),np.concatenate(stride)
def person(img):
    r=min(416/img.shape[0],416/img.shape[1])
    small=cv2.resize(img,(int(img.shape[1]*r),int(img.shape[0]*r)))
    pad=np.full((416,416,3),114,np.uint8)
    pad[:small.shape[0],:small.shape[1]]=small
    net.setInput(cv2.dnn.blobFromImage(pad))
    out=net.forward()[0]
    scores=out[:,4:5]*out[:,5:]
    best=scores.argmax(1)==0
    return float(scores[best,0].max()) if best.any() else 0.0
print('ready',flush=True)
for line in sys.stdin:
    n,data=line.split()
    try:
        img=cv2.imdecode(np.frombuffer(base64.b64decode(data),np.uint8),1)
        print(n,person(img),flush=True)
    except Exception:
        print(n,-1,flush=True)
`;
let ai=null, aiSeq=0; const aiWait=new Map();
function aiStart(){
  if(ai || !fs.existsSync(AI_MODEL)) return ai;
  const child=spawn(AI_PY,['-c',AI_CODE,AI_MODEL],{stdio:['pipe','pipe','pipe']});
  let out='', err='';
  const gone=why=>{ if(ai!==child) return; ai=null; console.error('[filter] stopped:',why,err.slice(-300));
    for(const done of aiWait.values()) done(null); aiWait.clear(); };
  child.on('error',e=>gone(e.message)); child.on('exit',c=>gone('exit '+c)); child.stdin.on('error',()=>{});
  child.stderr.on('data',d=>{ err=(err+d).slice(-600); });
  child.stdout.on('data',d=>{ out+=d; let i; while((i=out.indexOf('\n'))>=0){
    const [n,v]=out.slice(0,i).trim().split(' '); out=out.slice(i+1);
    if(n==='ready'){ console.log('[filter] human filter ready'); continue; }
    const done=aiWait.get(Number(n)); if(done){ aiWait.delete(Number(n)); done(Number(v)<0?null:Number(v)); }
  } });
  return ai=child;
}
/* score 0..1 that there is a person; null when it could not be checked */
function personScore(pic){
  return new Promise(res=>{
    if(!aiStart() || aiWait.size>=40) return res(null);
    const n=++aiSeq;
    const timer=setTimeout(()=>{ aiWait.delete(n); res(null); if(ai) ai.kill(); },30000);
    aiWait.set(n,v=>{ clearTimeout(timer); res(v); });
    ai.stdin.write(n+' '+pic.toString('base64')+'\n');
  });
}
aiStart();
/* the last few rejected photos are kept so that a missed person can be checked */
function keepRejected(pic){
  const dir=path.join(SHOTS,'filtered'); fs.mkdirSync(dir,{recursive:true});
  fs.writeFileSync(path.join(dir,Date.now()+'.jpg'),pic);
  for(const f of fs.readdirSync(dir).sort().slice(0,-30)) fs.rmSync(path.join(dir,f),{force:true});
}

function storeMail(site,raw){
  db.prepare('UPDATE nvrmail SET seen=? WHERE site_id=?').run(Date.now(),site);
  const parts=mimeParts(raw); if(!parts.length) return;
  const text=words(parts[0].head.subject)+'\n'+parts.filter(p=>/^text\/plain/i.test(p.head['content-type']||'')).map(p=>p.data.toString('utf8')).join('\n');
  const ev=/EVENT_[A-Z_]+/.exec(text), ch=/CH_?(\d{1,2})(?!\d)/.exec(text);
  if(!ev || !ch) return console.log('[mail] '+site+': mail without an alarm (test mail)');
  const hour=db.prepare('SELECT count(*) c FROM alerts WHERE site_id=? AND ts>?').get(site,Date.now()-3600000).c;
  if(hour>=200) return console.log('[mail] '+site+': hourly limit reached');
  const type=/VEHICLE|PARKING|PLATE|RETROGRADE/.test(ev[0])?'vehicle':/MOTION/.test(ev[0])?'motion':'person';
  let pic=null; for(const p of parts){ pic=jpegIn(p.data); if(pic) break; }
  const channel=Number(ch[1]), at=Date.now();
  console.log('[nvr] '+words(parts[0].head.subject).replace(/\s+/g,' ').slice(0,200));   // carries the NVR's own event time
  if(type!=='motion' || !pic) return saveAlarm(site,type,channel,ev[0],pic,at);
  personScore(pic).then(score=>{
    if(score===null) return saveAlarm(site,'motion',channel,ev[0],pic,at);
    if(score>=AI_MIN) return saveAlarm(site,'person',channel,ev[0],pic,at);
    keepRejected(pic);
    console.log(`[filter] ${site}: channel ${channel} motion without a person (${score.toFixed(2)}), not sent`);
  }).catch(e=>console.error('[filter]',e.message));
}
function saveAlarm(site,type,channel,event,pic,at){
  const id=db.prepare('INSERT INTO alerts(site_id,type,cam,text,ts) VALUES(?,?,?,?,?)')
    .run(site,type,String(channel),event.slice(0,60),at).lastInsertRowid;
  if(pic){ fs.mkdirSync(SHOTS,{recursive:true}); fs.writeFileSync(path.join(SHOTS,id+'.jpg'),pic); }
  for(const o of db.prepare('SELECT id FROM alerts WHERE site_id=? ORDER BY id DESC LIMIT -1 OFFSET 1000').all(site)){
    db.prepare('DELETE FROM alerts WHERE id=?').run(o.id); fs.rmSync(path.join(SHOTS,o.id+'.jpg'),{force:true});
  }
  notify(site,Number(id),type,channel).catch(e=>console.error('[push]',e.message));
  console.log(`[mail] ${site}: ${event} channel ${channel}, ${type} alert${pic?' with photo':''}`);
}
const mailServer=net.createServer(sock=>{
  let buf='', data=null, site=null, auth=0, lines=0;
  const say=t=>{ if(sock.writable) sock.write(t+'\r\n'); };
  sock.setEncoding('latin1'); sock.setTimeout(30000,()=>sock.destroy()); sock.on('error',()=>{});
  const life=setTimeout(()=>sock.destroy(),120000); sock.on('close',()=>clearTimeout(life));
  function command(line){
    if(auth){ auth--; return say(auth?'334 UGFzc3dvcmQ6':'235 OK'); }   // login is accepted; the address is the secret
    const cmd=line.toUpperCase();
    if(++lines>60) return sock.destroy();
    if(cmd.startsWith('EHLO')){ say('250-camlite'); say('250-AUTH LOGIN PLAIN'); say('250 SIZE '+MAIL_MAX); }
    else if(cmd.startsWith('HELO')) say('250 camlite');
    else if(cmd.startsWith('AUTH LOGIN')){ const has=line.trim().split(/\s+/).length>2; auth=has?1:2; say(has?'334 UGFzc3dvcmQ6':'334 VXNlcm5hbWU6'); }
    else if(cmd.startsWith('AUTH PLAIN')){ if(line.trim().split(/\s+/).length>2) say('235 OK'); else { auth=1; say('334 '); } }
    else if(cmd.startsWith('MAIL FROM')){ site=null; say('250 OK'); }
    else if(cmd.startsWith('RCPT TO')){
      const m=/<?\s*([a-z0-9]+)@([a-z0-9.-]+)/i.exec(line.slice(8));
      const row=m && m[2].toLowerCase()===MAIL_DOMAIN && db.prepare('SELECT site_id FROM nvrmail WHERE box=?').get(m[1].toLowerCase());
      if(row){ site=row.site_id; say('250 OK'); } else say('550 not accepted here');
    }
    else if(cmd==='DATA'){ if(site){ data=''; say('354 send'); } else say('503 no recipient'); }
    else if(cmd.startsWith('QUIT')){ say('221 bye'); sock.end(); }
    else if(cmd.startsWith('RSET')||cmd.startsWith('NOOP')) say('250 OK');
    else say('502 not supported');
  }
  sock.on('data',chunk=>{
    buf+=chunk;
    for(;;){
      if(data!==null){
        const all=data+buf, from=Math.max(0,data.length-4);
        let end=all.indexOf('\r\n.\r\n',from);
        if(end<0){ if(all.length>MAIL_MAX) return sock.destroy(); data=all; buf=''; return; }
        const msg=all.slice(0,end).replace(/\r\n\.\./g,'\r\n.'); buf=all.slice(end+5); data=null;
        say('250 OK');
        try{ storeMail(site,msg); }catch(e){ console.error('[mail]',e.message); }
        continue;
      }
      const i=buf.indexOf('\n');
      if(i<0){ if(buf.length>8192) sock.destroy(); return; }
      const line=buf.slice(0,i).replace(/\r$/,''); buf=buf.slice(i+1);
      command(line);
    }
  });
  say('220 camlite ESMTP');
});
mailServer.maxConnections=20;
mailServer.on('error',e=>console.error('[mail] receiver not started:',e.message));
mailServer.listen(CFG.MAIL_PORT,'0.0.0.0',()=>console.log('[mail] NVR alarm receiver on port '+CFG.MAIL_PORT));

const liveSig=(p,e)=>mac('live:'+p+':'+e);
app.get('/api/_live',(req,res)=>{
  const u=new URL(req.headers['x-forwarded-uri']||'/','http://x');
  const e=Number(u.searchParams.get('e'));
  res.sendStatus(e>Date.now() && same(u.searchParams.get('s')||'',liveSig(u.pathname,e)) ? 200 : 403);
});

app.post('/api/stream/start',auth,async(req,res)=>{
  try{
    const {site,cam,quality}=req.body||{};
    const s=db.prepare('SELECT * FROM sites WHERE id=? AND customer_id=?').get(site,req.user.cid);
    if(!s) return res.status(404).json({error:'site not found'});
    if(!db.prepare('SELECT 1 FROM cams WHERE site_id=? AND idx=?').get(s.id,Number(cam))) return res.status(404).json({error:'camera not found'});
    const channelId = CFG.DOMAIN+CFG.CHAN_TYPE+String(cam).padStart(7,'0'); // matches provisioning scheme
    const r = await play(s.nvr_id, channelId, quality==='hd');
    const url=new URL(r.wss), e=Date.now()+120000; url.searchParams.set('e',e); url.searchParams.set('s',liveSig(url.pathname,e));
    res.json({url:url.href, type:'flv', quality:r.width>=1000?'hd':'sd'});
  }catch(e){ console.error('stream',e.message||e); res.status(502).json({error:'Camera is not reachable right now'}); }
});

app.post('/api/arm',auth,(req,res)=>{
  const {site,mode}=req.body||{};
  const s=db.prepare('SELECT id FROM sites WHERE id=? AND customer_id=?').get(site,req.user.cid);
  if(!s) return res.status(404).json({error:'no site'});
  db.prepare('INSERT INTO arm(site_id,mode) VALUES(?,?) ON CONFLICT(site_id) DO UPDATE SET mode=?').run(site,mode,mode);
  res.json({ok:true});
});
app.post('/api/zone',auth,(req,res)=>{
  const {site,zone,armed}=req.body||{};
  if(!db.prepare('SELECT id FROM sites WHERE id=? AND customer_id=?').get(site,req.user.cid)) return res.status(404).json({error:'no site'});
  db.prepare('UPDATE zones SET armed=? WHERE site_id=? AND n=?').run(armed?1:0,site,zone);
  res.json({ok:true});
});

app.get('/api/health',(req,res)=>res.json({ok:true,host:CFG.PUBLIC_HOST}));

app.listen(CFG.PORT,'127.0.0.1',()=>console.log(`Camlite backend on 127.0.0.1:${CFG.PORT} (public ${CFG.PUBLIC_HOST})`));
