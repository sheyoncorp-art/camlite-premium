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

const CFG = {
  PORT:        process.env.PORT        || 8000,
  WVP_BASE:    process.env.WVP_BASE    || 'http://127.0.0.1:18080',
  WVP_USER:    process.env.WVP_USER    || 'admin',
  WVP_PASS:    process.env.WVP_PASS    || '',          // set in .env (the WVP console password)
  PUBLIC_HOST: process.env.PUBLIC_HOST || 'cam.sheyoncorp.com',
  JWT_SECRET:  process.env.JWT_SECRET  || 'change-me',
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
      return {...s,cameras:Array.from(lines,x=>x||'').join('\n')};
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
const dropSite=id=>{ for(const t of ['cams','zones','arm','alerts','watch']) db.prepare(`DELETE FROM ${t} WHERE site_id=?`).run(id); db.prepare('DELETE FROM sites WHERE id=?').run(id); };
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
