// Ygram server: username + password accounts, realtime chat. Node 18+, dependency: ws
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const {WebSocketServer}=require('ws');
try{fs.readFileSync(path.join(__dirname,'.env'),'utf8').split(/\r?\n/).forEach(l=>{const m=l.match(/^([A-Z_]+)=(.*)$/);if(m&&!process.env[m[1]])process.env[m[1]]=m[2].trim()})}catch{}
const E=process.env,PORT=E.PORT||3000,DBF=path.join(__dirname,'data.json');
let db={users:{},msgs:[],owner:null,sessions:{}};
try{db=Object.assign(db,JSON.parse(fs.readFileSync(DBF,'utf8')))}catch{}
let st=null;const save=()=>{clearTimeout(st);st=setTimeout(()=>fs.writeFile(DBF,JSON.stringify(db),()=>{}),300)};
const key=u=>String(u||'').trim().toLowerCase(),okU=k=>/^[a-z0-9_.@]{3,32}$/.test(k);
const hash=(pw,salt)=>crypto.scryptSync(String(pw),salt,32).toString('hex');
const same=(a,b)=>a.length==b.length&&crypto.timingSafeEqual(Buffer.from(a),Buffer.from(b));
const mk=(u,f,l,pw)=>{const salt=crypto.randomBytes(16).toString('hex');return{username:u,name:(f+' '+l).trim()||u,salt,hash:hash(pw,salt),seen:Date.now()}};
// Owner account is created from environment variables on first start
if(E.OWNER_USER&&E.OWNER_PASS){const k=key(E.OWNER_USER);if(!db.users[k])db.users[k]=mk(E.OWNER_USER.trim(),E.OWNER_FIRST||'',E.OWNER_LAST||'',E.OWNER_PASS);if(!db.owner)db.owner=k;save()}
const online={},fails={};
const body=req=>new Promise(r=>{let b='';req.on('data',c=>{b+=c;if(b.length>1e5)req.destroy()});req.on('end',()=>{try{r(JSON.parse(b))}catch{r({})}})});
const json=(res,c,o)=>{res.writeHead(c,{'Content-Type':'application/json'});res.end(JSON.stringify(o))};
const session=k=>{const s=crypto.randomBytes(24).toString('hex');db.sessions[s]=k;save();return s};
const server=http.createServer(async(req,res)=>{
  if(req.method=='POST'&&req.url=='/api/register'){
    const b=await body(req),k=key(b.username),f=String(b.first||'').trim().slice(0,30),l=String(b.last||'').trim().slice(0,30),pw=String(b.password||'');
    if(!okU(k))return json(res,400,{error:'Username: 3-32 characters (letters, numbers, . _ @)'});
    if(!f||!l)return json(res,400,{error:'Enter first and last name'});
    if(pw.length<8||pw.length>100)return json(res,400,{error:'Password must be at least 8 characters'});
    if(db.users[k])return json(res,400,{error:'Username already taken'});
    db.users[k]=mk(String(b.username).trim(),f,l,pw);if(!db.owner)db.owner=k;return json(res,200,{token:session(k)})}
  if(req.method=='POST'&&req.url=='/api/login'){
    const b=await body(req),k=key(b.username),u=db.users[k],f=fails[k]||{n:0,at:0};
    if(Date.now()-f.at>600000)f.n=0;if(f.n>=5)return json(res,429,{error:'Too many attempts. Try again in 10 minutes'});
    if(!u||!same(u.hash,hash(b.password||'',u.salt))){f.n++;f.at=Date.now();fails[k]=f;return json(res,400,{error:'Wrong username or password'})}
    delete fails[k];return json(res,200,{token:session(k)})}
  const sf={'/manifest.json':'application/manifest+json','/sw.js':'text/javascript','/icon-192.png':'image/png','/icon-512.png':'image/png'};
  if(sf[req.url]){res.writeHead(200,{'Content-Type':sf[req.url]});return res.end(fs.readFileSync(path.join(__dirname,req.url)))}
  if(req.url=='/'||req.url=='/index.html'){res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});return res.end(fs.readFileSync(path.join(__dirname,'index.html')))}
  res.writeHead(404);res.end();
});
const wss=new WebSocketServer({server}),send=(ws,o)=>ws.readyState==1&&ws.send(JSON.stringify(o));
const toU=(p,o)=>(online[p]||new Set()).forEach(w=>send(w,o)),toAll=o=>Object.values(online).forEach(s=>s.forEach(w=>send(w,o)));
wss.on('connection',ws=>{
  let me=null;
  ws.on('message',raw=>{
    let m;try{m=JSON.parse(raw)}catch{return}
    if(!me){
      if(m.t!='auth'||!db.sessions[m.token]||!db.users[db.sessions[m.token]])return send(ws,{t:'bad'});
      me=db.sessions[m.token];(online[me]=online[me]||new Set()).add(ws);toAll({t:'pres',phone:me,on:true});
      const mine=db.msgs.filter(x=>x.from==me||x.to==me).slice(-3000),names={[me]:db.users[me].name};
      mine.forEach(x=>[x.from,x.to].forEach(p=>names[p]=db.users[p]?.name||p));
      return send(ws,{t:'init',me,name:db.users[me].name,owner:db.owner,msgs:mine,names,online:Object.keys(online).filter(p=>online[p].size)})}
    if(m.t=='msg'&&db.users[m.to]&&typeof m.text=='string'&&m.text.trim()){
      const x={id:crypto.randomUUID(),from:me,to:m.to,text:m.text.slice(0,4000),ts:Date.now(),reply:m.reply||null};
      db.msgs.push(x);save();const o={t:'msg',msg:x,names:{[me]:db.users[me].name}};toU(me,o);if(m.to!=me)toU(m.to,o)}
    else if(m.t=='find'){const k=key(m.u),u=db.users[k];send(ws,u?{t:'found',u:k,name:u.name}:{t:'nf'})}
    else if(m.t=='edit'){const x=db.msgs.find(y=>y.id==m.id&&y.from==me);if(x&&typeof m.text=='string'&&m.text.trim()){x.text=m.text.slice(0,4000);x.edited=true;save();const o={t:'edit',id:x.id,text:x.text};toU(me,o);toU(x.to,o)}}
    else if(m.t=='del'){const x=db.msgs.find(y=>y.id==m.id&&y.from==me);if(x){db.msgs=db.msgs.filter(y=>y!=x);save();const o={t:'del',id:x.id};toU(me,o);toU(x.to,o)}}
    else if(m.t=='read'&&db.users[m.peer]){let c=0;db.msgs.forEach(x=>{if(x.from==m.peer&&x.to==me&&!x.read){x.read=true;c++}});if(c){save();toU(m.peer,{t:'read',by:me})}}
    else if(m.t=='typing'&&db.users[m.to])toU(m.to,{t:'typing',from:me});
    else if(m.t=='name'&&typeof m.name=='string'){db.users[me].name=m.name.trim().slice(0,60)||db.users[me].username;save();send(ws,{t:'name',name:db.users[me].name})}
    else if(m.t=='pass'){const u=db.users[me],ok=same(u.hash,hash(m.old||'',u.salt))&&String(m.new||'').length>=8;if(ok){u.salt=crypto.randomBytes(16).toString('hex');u.hash=hash(m.new,u.salt);save()}send(ws,{t:'pass',ok})}
    else if(m.t=='owner'&&me==db.owner){const k=key(m.u);if(db.users[k]){db.owner=k;save();toAll({t:'owner',owner:k})}}
  });
  ws.on('close',()=>{if(me&&online[me]){online[me].delete(ws);if(!online[me].size){db.users[me].seen=Date.now();save();toAll({t:'pres',phone:me,on:false})}}});
});
server.listen(PORT,()=>console.log(`Ygram running on http://localhost:${PORT}  owner: ${db.owner||'(first account to register)'}`));
