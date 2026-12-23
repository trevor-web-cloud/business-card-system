#!/usr/bin/env python3
"""人脈管理器副機版：多使用者、獨立池、OTP 登入。Python stdlib only."""
import csv, hashlib, hmac, html, io, json, os, re, secrets, smtplib, sqlite3, time, urllib.parse, urllib.request, urllib.error, zipfile
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie

PORT = int(os.environ.get("PORT", "8097"))
DATA = os.environ.get("DATA_DIR", "/var/lib/contacts-manager")
DB = os.path.join(DATA, "contacts.db")
PHOTOS = os.path.join(DATA, "photos")
SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASS = os.environ.get("SMTP_APP_PASSWORD", "")
INGEST_TOKEN = os.environ.get("INGEST_TOKEN", "")
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@example.com").lower()
SCANNER_URL = os.environ.get("SCANNER_URL", "http://127.0.0.1:8080")
TZ = timezone(timedelta(hours=8))
FIELDS = ["name","name_alt","name_alt_lang","company","title","department","phone","extension","mobile","fax","email","website","address","address_alt","address_alt_lang","notes","category","industry","grade","met_at","met_via","birthday","last_contact","tracking_status","tracking_note","next_contact"]
LABELS = {"name":"姓名","name_alt":"第二語系姓名","name_alt_lang":"第二語系","company":"公司","title":"職稱","department":"部門","phone":"電話","extension":"分機","mobile":"手機","fax":"傳真","email":"Email","website":"網站","address":"地址","address_alt":"第二語系地址","address_alt_lang":"地址語系","notes":"備註","category":"分類","industry":"產業","grade":"客戶分級","met_at":"認識場合","met_via":"介紹人","birthday":"生日","last_contact":"最後聯絡日","tracking_status":"追蹤狀態","tracking_note":"追蹤備註","next_contact":"下次聯絡日"}
ROLES = {"admin":"管理員","editor":"編輯者","viewer":"唯讀者"}
GRADES = ["A", "B", "C"]
ITYPES = ["拜訪", "電話", "郵件", "展會", "認識", "其他"]
GRADE_BADGE = {"A": "#b91c1c", "B": "#d97706", "C": "#64748b"}

def now(): return datetime.now(TZ)
def ts(): return now().isoformat(timespec="seconds")
def esc(s): return html.escape(str(s or ""), quote=True)
def sha(s): return hashlib.sha256(s.encode()).hexdigest()

def db():
    os.makedirs(PHOTOS, exist_ok=True)
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    return c

def init_db():
    c = db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, role TEXT, active INTEGER DEFAULT 1, telegram_chat_id TEXT DEFAULT '', created TEXT);
    CREATE TABLE IF NOT EXISTS otp(email TEXT, code_hash TEXT, expires REAL, attempts INTEGER DEFAULT 0, created REAL);
    CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER, expires REAL, csrf TEXT);
    CREATE TABLE IF NOT EXISTS login_links(hash TEXT PRIMARY KEY, user_id INTEGER, expires REAL, used INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS contacts(id TEXT, owner_id INTEGER, labels TEXT DEFAULT '[]', deleted_at TEXT, merged_from TEXT DEFAULT '[]', source TEXT DEFAULT '', created TEXT, updated TEXT, PRIMARY KEY(owner_id,id));
    CREATE TABLE IF NOT EXISTS links(id TEXT PRIMARY KEY, owner_id INTEGER, from_id TEXT, to_id TEXT, type TEXT, note TEXT, created TEXT);
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, actor TEXT, action TEXT, target TEXT, detail TEXT, ts TEXT);
    CREATE TABLE IF NOT EXISTS notify_queue(id INTEGER PRIMARY KEY, user_id INTEGER, kind TEXT, text TEXT, created TEXT, sent INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS bind_codes(code TEXT PRIMARY KEY, user_id INTEGER, expires REAL);
    CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
    CREATE TABLE IF NOT EXISTS interactions(id INTEGER PRIMARY KEY, owner_id INTEGER, contact_id TEXT, type TEXT, date TEXT, content TEXT, next_step TEXT DEFAULT '', next_date TEXT DEFAULT '', created TEXT, updated TEXT, deleted_at TEXT);
    """)
    qcols = [r[1] for r in c.execute("PRAGMA table_info(notify_queue)")]
    if "attempts" not in qcols: c.execute("ALTER TABLE notify_queue ADD COLUMN attempts INTEGER DEFAULT 0")
    cols = [r[1] for r in c.execute("PRAGMA table_info(contacts)")]
    for f in FIELDS:
        if f not in cols: c.execute(f"ALTER TABLE contacts ADD COLUMN {f} TEXT DEFAULT ''")
    # 回填建檔互動：無任何互動的聯絡人補一筆（日期用建檔日）
    for r in c.execute("SELECT owner_id,id,met_at,created FROM contacts WHERE deleted_at IS NULL").fetchall():
        if not c.execute("SELECT 1 FROM interactions WHERE owner_id=? AND contact_id=?", (r["owner_id"], r["id"])).fetchone():
            c.execute("INSERT INTO interactions(owner_id,contact_id,type,date,content,created,updated) VALUES(?,?,?,?,?,?,?)",
                      (r["owner_id"], r["id"], "認識", (r["created"] or ts())[:10],
                       f"認識於 {r['met_at']}" if r["met_at"] else "名片建檔", ts(), ts()))
    if not c.execute("SELECT 1 FROM users WHERE email=?", (ADMIN_EMAIL,)).fetchone():
        c.execute("INSERT INTO users(email,role,created) VALUES(?,?,?)", (ADMIN_EMAIL, "admin", ts()))
    c.commit(); c.close()

def audit(c, actor, action, target="", detail=""):
    c.execute("INSERT INTO audit(actor,action,target,detail,ts) VALUES(?,?,?,?,?)", (actor, action, target, detail, ts()))

def send_mail(to, subject, body):
    if not SMTP_USER or not SMTP_PASS: raise RuntimeError("SMTP 未設定")
    m = EmailMessage(); m["From"] = SMTP_USER; m["To"] = to; m["Subject"] = subject; m.set_content(body)
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30) as s:
        s.starttls(); s.login(SMTP_USER, SMTP_PASS); s.send_message(m)

def contact_dict(r):
    d = {k: r[k] for k in r.keys()}
    try: d["labels"] = json.loads(d.get("labels") or "[]")
    except Exception: d["labels"] = []
    return d

def parse_date(v):
    try: return datetime.strptime(str(v)[:10], "%Y-%m-%d").date()
    except Exception: return None

def crm_thresholds(c):
    out = {"A": 30, "B": 90, "C": 180, "": 90}
    for g in ("A", "B", "C", ""):
        r = c.execute("SELECT v FROM settings WHERE k=?", (f"crm_days_{g or 'default'}",)).fetchone()
        if r:
            try: out[g] = max(1, int(r["v"]))
            except Exception: pass
    return out

def grade_badge(g):
    if g not in GRADE_BADGE: return ""
    return f"<span class=tag style='background:{GRADE_BADGE[g]};color:#fff'>{g} 級</span>"

def add_interaction(c, owner, cid, itype, date, content, next_step="", next_date=""):
    cur = c.execute("INSERT INTO interactions(owner_id,contact_id,type,date,content,next_step,next_date,created,updated) VALUES(?,?,?,?,?,?,?,?,?)",
                    (owner, cid, itype, date, content, next_step, next_date, ts(), ts()))
    sync_contact_crm(c, owner, cid, prefer_next=next_date or None, next_step=next_step)
    return cur.lastrowid

def sync_contact_crm(c, owner, cid, prefer_next=None, next_step=""):
    r = c.execute("SELECT last_contact,next_contact FROM contacts WHERE owner_id=? AND id=?", (owner, cid)).fetchone()
    if not r: return
    dates = [x[0] for x in c.execute("SELECT date FROM interactions WHERE owner_id=? AND contact_id=? AND deleted_at IS NULL", (owner, cid)) if x[0]]
    last = max(dates) if dates else r["last_contact"]
    if r["last_contact"] and (not last or r["last_contact"] > last) and not dates: last = r["last_contact"]
    nxts = [x[0] for x in c.execute("SELECT next_date FROM interactions WHERE owner_id=? AND contact_id=? AND deleted_at IS NULL AND next_date<>''", (owner, cid))]
    nxt = prefer_next or (min(nxts) if nxts else r["next_contact"])
    if next_step:
        c.execute("UPDATE contacts SET last_contact=?,next_contact=?,tracking_note=?,updated=? WHERE owner_id=? AND id=?",
                  (last or "", nxt or "", next_step, ts(), owner, cid))
    else:
        c.execute("UPDATE contacts SET last_contact=?,next_contact=?,updated=? WHERE owner_id=? AND id=?",
                  (last or "", nxt or "", ts(), owner, cid))

def photo_path(owner, cid, side):
    return os.path.join(PHOTOS, str(owner), f"{cid}-{side}.jpg")

def has_photo(owner, cid, side):
    return os.path.exists(photo_path(owner, cid, side))

CSS = """*{box-sizing:border-box}body{font-family:-apple-system,'PingFang TC','Microsoft JhengHei',sans-serif;margin:0;background:#f4f6f8;color:#1c2733;font-size:16px}
header{background:#14532d;color:#fff;padding:10px 14px;display:flex;gap:12px;align-items:center;flex-wrap:wrap}
header a{color:#fff;text-decoration:none}main{max-width:980px;margin:0 auto;padding:14px}
.card{background:#fff;border-radius:10px;padding:14px;margin:10px 0;box-shadow:0 1px 3px rgba(0,0,0,.08)}
input,select,textarea{width:100%;padding:9px;border:1px solid #cbd5e1;border-radius:8px;margin:4px 0 10px;font-size:16px}
button,.btn{background:#15803d;color:#fff;border:0;padding:9px 16px;border-radius:8px;cursor:pointer;text-decoration:none;display:inline-block;font-size:15px}
button.gray,.btn.gray{background:#64748b}button.red{background:#b91c1c}
table{width:100%;border-collapse:collapse}td,th{padding:7px;border-bottom:1px solid #e5e7eb;text-align:left;vertical-align:top}
.mut{color:#64748b;font-size:13px}.tag{background:#dcfce7;border-radius:99px;padding:2px 9px;font-size:12px;margin-right:4px}
.row{display:flex;gap:10px;flex-wrap:wrap}.row>*{flex:1;min-width:150px}
img.cardimg{max-width:100%;border-radius:8px;cursor:zoom-in}
#zoom{position:fixed;inset:0;background:rgba(0,0,0,.92);display:none;overflow:hidden;z-index:9}
#zoom img{position:absolute;transform-origin:0 0;max-width:none}
@media(max-width:640px){body{font-size:15px}td,th{padding:5px}}"""

def page(title, body, user=None):
    nav = ""
    if user:
        nav = f"""<a href="/">聯絡人</a>{'<a href="/scan">掃描名片</a>' if user['role']!='viewer' else ''}<a href="/map">地圖</a><a href="/crm">CRM</a><a href="/trash">回收站</a>
        {'<a href="/admin">管理</a>' if user['role']=='admin' else ''}<span style="margin-left:auto" class="mut">{esc(user['email'])}（{ROLES.get(user['role'],user['role'])}）</span>
        <form method="post" action="/logout" style="display:inline"><input type="hidden" name="csrf" value="{esc(user['_csrf'])}"><button class="gray">登出</button></form>"""
    return f"<!doctype html><html lang=zh-Hant><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>{esc(title)}</title><style>{CSS}</style></head><body><header><b>人脈管理器</b>{nav}</header><main>{body}</main></body></html>"


MAP_TEMPLATE = r"""
<style>
main{max-width:none;margin:0;padding:0}body{overflow-x:hidden}
.mapwrap{position:relative;width:100%;height:calc(100dvh - var(--hdr,52px));min-height:420px;background:#fffdf8;overflow:hidden}
.mapwrap:fullscreen{width:100vw;height:100dvh}
#svg{position:absolute;inset:0;width:100%;height:100%;display:block;touch-action:none;background:#fffdf8}
.mapbar{position:absolute;top:8px;left:8px;right:8px;z-index:5;display:flex;flex-direction:column;gap:6px;align-items:flex-start;pointer-events:none}
.mapbar>*{pointer-events:auto}
.mappanel{background:rgba(255,255,255,.93);border:1px solid #e5e7eb;border-radius:10px;padding:6px 8px;box-shadow:0 1px 4px rgba(0,0,0,.12);display:flex;gap:6px;flex-wrap:wrap;align-items:center;max-width:100%}
.mappanel select{width:auto;margin:0;padding:6px}
#chips{max-height:24dvh;overflow:auto}
.mapstats{position:absolute;left:8px;bottom:8px;z-index:5;background:rgba(255,255,255,.9);border:1px solid #e5e7eb;border-radius:8px;padding:4px 9px;max-width:calc(100vw - 16px)}
.mapbelow{max-width:980px;margin:0 auto;padding:14px}
@media(max-width:640px){#chips{max-height:13dvh}.mappanel{padding:5px 6px;gap:4px}button,.btn{padding:6px 9px;font-size:13px}.mapbar{top:6px;left:6px;right:6px}}
</style>
<div class=mapwrap id=mapwrap>
<svg id=svg></svg>
<div class=mapbar>
<div class=mappanel><b>人脈地圖</b><span class=mut>__COUNT__ 人 · __ECOUNT__ 關聯</span>
__PHOTO_BTN____ALL_BTN__
<button class=gray id=zin>＋</button><button class=gray id=zout>－</button><button class=gray id=zfit>適配全圖</button><button class=gray id=zreset>重設</button><button class=gray id=zfull>全螢幕</button>
<label class=mut>聚焦 <select id=focus><option value=''>全部人脈</option></select></label>
<select id=hops style='display:none'><option value=1>直接關聯（1層）</option><option value=2>兩層關係（2層）</option></select></div>
<div class=mappanel id=chips></div>
</div>
<div class=mapstats><span class=mut id=stats></span> <span class=mut id=selinfo></span></div>
<div id=pop style='display:none;position:fixed;inset:0;background:rgba(0,0,0,.75);z-index:8;overflow:auto' onclick='if(event.target===this)this.style.display="none"'>
<div style='background:#fff;max-width:720px;margin:4vh auto;padding:16px;border-radius:12px' id=popbody></div></div>
</div>
<div class=mapbelow><div class=card>
<div style='display:flex;gap:6px;flex-wrap:wrap;align-items:center'><b>找關係路徑</b>
<select id=pa style='width:auto'></select> → <select id=pb style='width:auto'></select> <button class=gray id=pgo>查詢</button> <span id=presult></span></div>
<p class=mut>力導向排版（比照 Space 版）：關聯越強越靠近、同公司自然成簇 · 拖曳節點自動排版、拖背景平移、滾輪/雙指捏合縮放 · 地圖滿版跟隨螢幕，視窗縮放/旋轉自動重排</p>
</div></div>
<script>
const ME=__ME__,N0=__NODES__,E0=__EDGES__,META=__META__;
const svg=document.getElementById('svg');
let MOBILE=false, VW=1000, VH=700, TOPRES=0;
// 滿版：虛擬座標長寬比跟隨畫布實際尺寸，viewBox 與容器同比例不變形
function fitSize(){
  const r=svg.getBoundingClientRect(), w=Math.max(r.width,320), h=Math.max(r.height,320);
  MOBILE=w<640;
  const asp=w/h;
  if(asp>=1){VW=Math.round(Math.min(1500,Math.max(1000,900*asp)));VH=Math.round(VW/asp)}
  else{VH=1150;VW=Math.round(VH*asp)}
  svg.setAttribute('viewBox','0 0 '+VW+' '+VH);
}
function setHdr(){const hd=document.querySelector('header');
  if(hd)document.documentElement.style.setProperty('--hdr',hd.offsetHeight+'px')}
const escJ=t=>String(t==null?'':t).replace(/[&<>"']/g,ch=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
const CAT={'客戶':'#1d7a5f','供應商':'#2563eb','合作夥伴':'#7c3aed','同業':'#d97706'};
const enabled={};Object.keys(META).forEach(k=>enabled[k]=(k!=='industry'));
let showLabels=true, focusId='', hops=1, selected=null;
let scale=1,ox=0,oy=0, nodes=[], edges=[], by={};
// 群組鍵：同公司（正規化剝後綴）為一簇；「我」/外部介紹人/無公司各自成簇
function grpKey(n){
  if(n.me)return '__me__';
  if(n.external||!n.company)return n.id;
  let v=String(n.company).toLowerCase().replace(/[\s\-·・,，.。()（）/／]/g,'');
  for(const suf of ['股份有限公司','有限公司','co.ltd','coltd','inc','ltd','corp','company'])
    if(v.endsWith(suf))v=v.slice(0,-suf.length);
  return v||n.id;
}
const crossGap=()=>58*Math.max(0.45,Math.min(1,Math.min(VW,VH)/800));
// Space layoutGraph 移植＋群組分離：簇種子分區、跨簇斥力加強、邊長分級、橫向展開塞框
function layoutGraph(ns,es){
  const deg={};ns.forEach(n=>deg[n.id]=0);
  es.forEach(e=>{if(deg[e.a]!=null)deg[e.a]++;if(deg[e.b]!=null)deg[e.b]++});
  const sorted=ns.slice().sort((a,b)=>deg[b.id]-deg[a.id]||String(a.name).localeCompare(String(b.name),'zh-Hant'));
  const cx=VW/2,cy=TOPRES+(VH-TOPRES)/2;
  // 簇種子：每公司一扇區中心（橢圓環、依簇大小排序），簇內小圓散布，群組一開始就分開
  const groups={};ns.forEach(n=>{n.grp=grpKey(n);(groups[n.grp]=groups[n.grp]||[]).push(n)});
  const gkeys=Object.keys(groups).filter(k=>k!=='__me__')
    .sort((a,b)=>groups[b].length-groups[a].length||a.localeCompare(b,'zh-Hant'));
  const gcen={};
  gkeys.forEach((k,gi)=>{const a=gi/Math.max(gkeys.length,1)*Math.PI*2-Math.PI/2;
    const ring=groups[k].length>1?0.30:0.40;
    gcen[k]={x:cx+Math.cos(a)*VW*ring,y:cy+Math.sin(a)*(VH-TOPRES)*ring}});
  sorted.forEach(n=>{n.vx=0;n.vy=0;n.deg=deg[n.id];
    n.r=n.me?18:(n.external?12:13+Math.min(deg[n.id],10)*1.3);
    if(n.me){n.x=cx;n.y=cy;return}
    const sib=groups[n.grp],si=sib.indexOf(n),c=gcen[n.grp];
    if(sib.length===1){n.x=c.x;n.y=c.y}
    else{const a=si/sib.length*Math.PI*2-Math.PI/2,rr=52+Math.min(sib.length,6)*13;
      n.x=c.x+Math.cos(a)*rr;n.y=c.y+Math.sin(a)*rr*0.8}});
  const idx={};ns.forEach(n=>idx[n.id]=n);
  const iters=ns.length<=60?260:(ns.length<=120?160:90);
  for(let it=0;it<iters;it++){const cool=1-it/iters;
    for(let i=0;i<ns.length;i++)for(let j=i+1;j<ns.length;j++){const a=ns[i],b=ns[j];
      let dx=a.x-b.x,dy=a.y-b.y,d2=dx*dx+dy*dy||1,d=Math.sqrt(d2);
      const mult=(a.grp===b.grp)?0.75:2.3;
      const f=Math.min(26000/d2,6)*mult*cool;a.vx+=dx/d*f;a.vy+=dy/d*f;b.vx-=dx/d*f;b.vy-=dy/d*f}
    // 簇心斥力：不同群組質心太近時整簇推開，保持簇間間隙
    const cen={};gkeys.forEach(k=>{let x=0,y=0;groups[k].forEach(n=>{x+=n.x;y+=n.y});
      cen[k]={x:x/groups[k].length,y:y/groups[k].length,r:75+Math.sqrt(groups[k].length)*58}});
    for(let i=0;i<gkeys.length;i++)for(let j=i+1;j<gkeys.length;j++){
      const A=cen[gkeys[i]],B=cen[gkeys[j]];
      let dx=A.x-B.x,dy=A.y-B.y,d=Math.sqrt(dx*dx+dy*dy)||1,want=A.r+B.r+crossGap();
      if(d<want){const f=(want-d)*0.012*cool,ux=dx/d,uy=dy/d;
        groups[gkeys[i]].forEach(n=>{n.vx+=ux*f;n.vy+=uy*f});
        groups[gkeys[j]].forEach(n=>{n.vx-=ux*f;n.vy-=uy*f})}}
    es.forEach(e=>{const a=idx[e.a],b=idx[e.b];if(!a||!b)return;
      let dx=b.x-a.x,dy=b.y-a.y,d=Math.sqrt(dx*dx+dy*dy)||1;
      const same=a.grp===b.grp;
      const rest=(a.me||b.me)?300:(same?Math.max(105,185-e.weight*8):Math.max(195,335-e.weight*12));
      const f=(d-rest)*((a.me||b.me)?0.012:(same?0.035:0.008))*cool;
      a.vx+=dx/d*f;a.vy+=dy/d*f;b.vx-=dx/d*f;b.vy-=dy/d*f});
    ns.forEach(n=>{n.vx+=(cx-n.x)*0.0012*cool;n.vy+=(cy-n.y)*0.002*cool;
      n.vx*=0.72;n.vy*=0.72;
      n.x+=Math.max(-14,Math.min(14,n.vx));n.y+=Math.max(-14,Math.min(14,n.vy))})}
  collide(ns,null,90);
  // 等比塞框（留白60、放大上限3）
  let minx=1e9,miny=1e9,maxx=-1e9,maxy=-1e9;
  ns.forEach(n=>{minx=Math.min(minx,n.x-n.r);maxx=Math.max(maxx,n.x+n.r);miny=Math.min(miny,n.y-n.r);maxy=Math.max(maxy,n.y+n.r+16)});
  const mg=Math.min(60,Math.max(24,Math.min(VW,VH)*0.07));
  const s=Math.min(3,(VW-2*mg)/Math.max(maxx-minx,1),(VH-TOPRES-2*mg)/Math.max(maxy-miny,1));
  // 橫向展開：高度限制塞框時把 x 拉開用滿滿版寬度（只拉位置、不變形節點），避免擠中央
  const sx=Math.max(1,Math.min(2.0,(VW-2*mg)/Math.max((maxx-minx)*s,1)));
  const ccx=(minx+maxx)/2;
  const oy0=TOPRES+(VH-TOPRES-(maxy-miny)*s)/2-miny*s;
  ns.forEach(n=>{n.x=VW/2+(n.x-ccx)*s*sx;n.y=n.y*s+oy0});
  const clampAll=()=>ns.forEach(n=>{const mx=Math.max(n.r+20,effR(n)+4);
      n.x=Math.max(mx,Math.min(VW-mx,n.x));
      n.y=Math.max(TOPRES+n.r+8,Math.min(VH-n.r-(MOBILE?56:28),n.y))});
  for(let k=0;k<8;k++){collide(ns,null,30);clampAll()}
  collide(ns,null,60);clampAll();collide(ns,null,30);clampAll();
  return ns;
}
// 碰撞避讓：節點＋標籤不重疊；不同群組再加 crossGap 間隙（bounding box 零重疊）
function effR(n){return Math.max(n.r+18,Math.min(String(n.name||'').length,9)*7.5)}
function collide(ns,pinned,rounds){
  for(let k=0;k<rounds;k++){let moved=0;
    for(let i=0;i<ns.length;i++)for(let j=i+1;j<ns.length;j++){const a=ns[i],b=ns[j];
      let dx=b.x-a.x,dy=b.y-a.y,d=Math.sqrt(dx*dx+dy*dy),min=effR(a)+effR(b)+34+((a.grp||grpKey(a))===(b.grp||grpKey(b))?0:crossGap());
      if(d<min){if(d<0.01){dx=(i-j)||1;dy=1;d=Math.sqrt(dx*dx+dy*dy)}
        const push=(min-d)/2,ux=dx/d,uy=dy/d;
        if(a!==pinned){a.x-=ux*push;a.y-=uy*push}
        if(b!==pinned){b.x+=ux*push;b.y+=uy*push}
        moved++}}
    if(!moved)break}
  return ns;
}
function visibleGraph(){
  let ns=[ME].concat(N0.map(n=>Object.assign({},n)));
  let es=E0.filter(e=>e.kinds.some(k=>enabled[k]));
  if(!enabled.self){ns=ns.filter(n=>!n.me);es=es.filter(e=>e.a!=='__me__'&&e.b!=='__me__')}
  if(focusId){
    const adj={};E0.forEach(e=>{if(e.a==='__me__'||e.b==='__me__')return;
      (adj[e.a]=adj[e.a]||[]).push(e.b);(adj[e.b]=adj[e.b]||[]).push(e.a)});
    const keep=new Set([focusId]);let frontier=[focusId];
    for(let h=0;h<hops;h++){const nx=[];frontier.forEach(id=>(adj[id]||[]).forEach(x=>{if(!keep.has(x)){keep.add(x);nx.push(x)}}));frontier=nx}
    if(enabled.self)keep.add('__me__');
    ns=ns.filter(n=>keep.has(n.id));es=es.filter(e=>keep.has(e.a)&&keep.has(e.b));
  }
  return {ns,es};
}
function rebuild(){const g=visibleGraph();nodes=g.ns;edges=g.es;by={};nodes.forEach(n=>by[n.id]=n);
  renderChips();
  const bar=document.querySelector('.mapbar'),sr=svg.getBoundingClientRect();
  // 頂部保留區＝浮動面板（工具列＋chips）實際底緣＋安全邊，節點與標籤不被遮
  TOPRES=bar&&sr.height?Math.min(VH*0.5,(bar.getBoundingClientRect().bottom-sr.top+16)/sr.height*VH):0;
  layoutGraph(nodes,edges);scale=1;ox=0;oy=0;draw();renderStats()}
function renderStats(){
  const deg={};edges.forEach(e=>{if(e.a!=='__me__')deg[e.a]=(deg[e.a]||0)+1;if(e.b!=='__me__')deg[e.b]=(deg[e.b]||0)+1});
  let top=null;Object.keys(deg).forEach(id=>{if(by[id]&&!by[id].external&&(!top||deg[id]>deg[top]))top=id});
  const iso=N0.filter(n=>!n.external&&!edges.some(e=>(e.a===n.id||e.b===n.id)&&!(e.kinds.length===1&&e.kinds[0]==='self'))).length;
  document.getElementById('stats').textContent=(top?('最中心：'+by[top].name+'（連到'+deg[top]+'人） · '):'')+'尚無關聯 '+iso+' 人';
}
function renderChips(){
  const counts={};E0.forEach(e=>e.kinds.forEach(k=>counts[k]=(counts[k]||0)+1));
  let h=Object.keys(META).map(k=>`<button data-k='${k}' style='border:1px solid ${META[k].color};background:${enabled[k]?META[k].color:'#fff'};color:${enabled[k]?'#fff':'#333'};border-radius:999px;padding:2px 10px;cursor:pointer'>● ${escJ(META[k].label)}${enabled[k]?' '+(counts[k]||0):''}</button>`).join('');
  h+=`<button data-k='__labels' style='border:1px solid #666;background:${showLabels?'#666':'#fff'};color:${showLabels?'#fff':'#333'};border-radius:999px;padding:2px 10px;cursor:pointer'>姓名標籤</button>`;
  const el=document.getElementById('chips');el.innerHTML=h;
  el.querySelectorAll('button').forEach(b=>b.onclick=()=>{const k=b.dataset.k;
    if(k==='__labels'){showLabels=!showLabels;draw();renderChips()}else{enabled[k]=!enabled[k];rebuild()}});
}
function ringColor(n){
  if(n.next){const t=new Date();t.setHours(0,0,0,0);const d=new Date(n.next.slice(0,10)+'T00:00:00');
    if(d<t)return '#dc2626';if(d.getTime()===t.getTime())return '#ea580c';return '#2563eb'}
  return CAT[n.category]||'#8a948e';
}
function draw(){
  const neigh=new Set();
  if(selected){neigh.add(selected);edges.forEach(e=>{if(e.a===selected)neigh.add(e.b);if(e.b===selected)neigh.add(e.a)})}
  let s='';
  edges.forEach(e=>{const a=by[e.a],b=by[e.b];if(!a||!b)return;
    const dim=selected&&!(neigh.has(e.a)&&neigh.has(e.b));
    const selfOnly=e.kinds.length===1&&e.kinds[0]==='self';
    s+=`<line x1='${a.x}' y1='${a.y}' x2='${b.x}' y2='${b.y}' stroke='${e.color}' stroke-width='${selfOnly?1:Math.min(1.2+0.55*e.weight,4.5)}' ${e.dash?"stroke-dasharray='6 5'":''} opacity='${dim?0.08:(selfOnly?0.45:0.75)}'><title>${escJ(e.reasons.join('；'))}</title></line>`});
  nodes.forEach(n=>{
    const dim=selected&&!neigh.has(n.id);
    let inner='';
    if(n.me){inner=`<circle cx='${n.x}' cy='${n.y}' r='18' fill='#d97706' stroke='#fff' stroke-width='2'/><text x='${n.x}' y='${n.y+5}' text-anchor='middle' font-size='15' fill='#fff' font-weight='bold'>我</text>`}
    else if(n.external){inner=`<circle cx='${n.x}' cy='${n.y}' r='12' fill='#fffdf8' stroke='#7c3aed' stroke-dasharray='4 3' stroke-width='2'/><text x='${n.x}' y='${n.y+4}' text-anchor='middle' font-size='11' fill='#7c3aed' font-weight='bold'>${escJ((n.name||'?').slice(0,1))}</text>`}
    else if(n.front){inner=`<defs><clipPath id='cp-${escJ(n.id)}'><circle cx='${n.x}' cy='${n.y}' r='${n.r}'/></clipPath></defs><image href='/photo/${n.owner}/${escJ(n.id)}/front' x='${n.x-n.r*1.5}' y='${n.y-n.r}' width='${n.r*3}' height='${n.r*2}' preserveAspectRatio='xMidYMid slice' clip-path='url(#cp-${escJ(n.id)})'/><circle cx='${n.x}' cy='${n.y}' r='${n.r}' fill='none' stroke='${ringColor(n)}' stroke-width='${selected===n.id?3.5:2.5}'/>`}
    else{inner=`<circle cx='${n.x}' cy='${n.y}' r='${n.r}' fill='${ringColor(n)}' stroke='${selected===n.id?'#111':'#fff'}' stroke-width='${selected===n.id?3.5:1.5}'/><text x='${n.x}' y='${n.y+4}' text-anchor='middle' font-size='${MOBILE?16:11}' fill='#fff' font-weight='bold'>${escJ((n.name||'?').slice(0,1))}</text>`}
    const label=(showLabels&&(nodes.length<=60||selected===n.id||neigh.has(n.id)||(n.deg||0)>=4))
      ?`<text x='${n.x}' y='${n.y+n.r+15}' text-anchor='middle' font-size='${MOBILE?18:11}' fill='#1c2733' style='paint-order:stroke;stroke:#fffdf8;stroke-width:3'>${escJ(String(n.name||'').slice(0,9)+(n.grade?' ['+n.grade+']':''))}</text>`:'';
    s+=`<g data-id='${escJ(n.id)}' opacity='${dim?0.25:1}' style='cursor:grab'>${inner}${label}<title>${escJ(n.company||'')}</title></g>`});
  svg.innerHTML=`<g transform='translate(${ox},${oy}) scale(${scale})'>${s}</g>`;
  svg.querySelectorAll('g[data-id]').forEach(g=>{g.addEventListener('pointerdown',ev=>startDrag(ev,by[g.dataset.id]))});
}
function showPop(n){
  if(n.me||n.external){document.getElementById('selinfo').textContent=n.me?'我（登入者）':(n.name+'（外部介紹人，未建檔）');return}
  let ph='';
  if(n.front)ph+=`<div style='flex:1;min-width:240px'><p class=mut>正面（點按放大）</p><img src='/photo/${n.owner}/${n.id}/front' style='width:100%;border-radius:8px;cursor:zoom-in' onclick='this.style.transform=this.style.transform?"":"scale(1.8)";this.style.transition="transform .2s"'></div>`;
  if(n.back)ph+=`<div style='flex:1;min-width:240px'><p class=mut>背面（點按放大）</p><img src='/photo/${n.owner}/${n.id}/back' style='width:100%;border-radius:8px;cursor:zoom-in' onclick='this.style.transform=this.style.transform?"":"scale(1.8)";this.style.transition="transform .2s"'></div>`;
  if(!ph)ph='<p class=mut>尚無名片照片</p>';
  const rel=edges.filter(e=>e.a===n.id||e.b===n.id).sort((x,y)=>y.weight-x.weight)
    .map(e=>{const o=by[e.a===n.id?e.b:e.a];return o?escJ(o.name)+'：'+escJ(e.reasons.join('；')):''}).filter(Boolean).join('<br>');
  document.getElementById('popbody').innerHTML=
   `<div style='display:flex;justify-content:space-between;align-items:start'><div><h3 style='margin:0'>${escJ(n.name)}</h3>
    <p class=mut style='margin:4px 0'>${escJ(n.company)} ${escJ(n.title)}${n.grade?' · '+escJ(n.grade)+' 級':''}</p>
    <p style='margin:4px 0'>${escJ(n.mobile||n.phone)} ${escJ(n.email)}</p></div>
    <button class=gray onclick='document.getElementById("pop").style.display="none"'>✕</button></div>
    <div style='display:flex;gap:12px;flex-wrap:wrap'>${ph}</div>
    <p class=mut>${rel}</p>
    <p><a class=btn href='/c/${n.id}?owner=${n.owner}'>進詳情</a></p>`;
  document.getElementById('pop').style.display='block';
}
// 即時力導向：拖曳時鄰近讓位＋碰撞避讓，放開後平滑穩定
let simRAF=null;
function simTick(pinned){
  const cx=VW/2,cy=TOPRES+(VH-TOPRES)/2;
  for(let i=0;i<nodes.length;i++)for(let j=i+1;j<nodes.length;j++){const a=nodes[i],b=nodes[j];
    let dx=a.x-b.x,dy=a.y-b.y,d2=dx*dx+dy*dy||1,d=Math.sqrt(d2);
    const mult=((a.grp||grpKey(a))===(b.grp||grpKey(b)))?0.75:2.3;
    const f=Math.min(26000/d2,6)*mult*0.6;a.vx=(a.vx||0)+dx/d*f;a.vy=(a.vy||0)+dy/d*f;b.vx=(b.vx||0)-dx/d*f;b.vy=(b.vy||0)-dy/d*f}
  edges.forEach(e=>{const a=by[e.a],b=by[e.b];if(!a||!b)return;
    let dx=b.x-a.x,dy=b.y-a.y,d=Math.sqrt(dx*dx+dy*dy)||1;
    const same=(a.grp||grpKey(a))===(b.grp||grpKey(b));
    const rest=(a.me||b.me)?300:(same?Math.max(105,185-e.weight*8):Math.max(195,335-e.weight*12));
    const f=(d-rest)*((a.me||b.me)?0.018:(same?0.045:0.012));
    a.vx+=dx/d*f;a.vy+=dy/d*f;b.vx-=dx/d*f;b.vy-=dy/d*f});
  let energy=0;
  nodes.forEach(n=>{if(n===pinned){n.vx=0;n.vy=0;return}
    n.vx=((n.vx||0)+(cx-n.x)*0.002)*0.72;n.vy=((n.vy||0)+(cy-n.y)*0.002)*0.72;
    const mx=Math.max(-14,Math.min(14,n.vx)),my=Math.max(-14,Math.min(14,n.vy));
    n.x+=mx;n.y+=my;energy+=Math.abs(mx)+Math.abs(my)});
  collide(nodes,pinned,3);
  draw();
  return energy;
}
function runSim(pinned,untilStable){
  if(simRAF)cancelAnimationFrame(simRAF);
  let frames=0;
  const step=()=>{const en=simTick(pinned);frames++;
    if(untilStable&&en<0.5||frames>240){simRAF=null;collide(nodes,null,60);draw();return}
    simRAF=requestAnimationFrame(step)};
  simRAF=requestAnimationFrame(step);
}
const pointers=new Map();let dragNode=null,dragMoved=0,panStart=null,pinchStart=null;
function toSVG(ev){const r=svg.getBoundingClientRect();
  return {x:(ev.clientX-r.left)/r.width*VW,y:(ev.clientY-r.top)/r.height*VH}}
function startDrag(ev,n){ev.stopPropagation();svg.setPointerCapture(ev.pointerId);
  pointers.set(ev.pointerId,{x:ev.clientX,y:ev.clientY});
  if(pointers.size===2){const p=[...pointers.values()];
    pinchStart={d:Math.hypot(p[0].x-p[1].x,p[0].y-p[1].y),scale,ox,oy,
      cx:(p[0].x+p[1].x)/2,cy:(p[0].y+p[1].y)/2};dragNode=null;return}
  dragNode=n;dragMoved=0;const pt=toSVG(ev);
  dragNode._dx=(pt.x-ox)/scale-n.x;dragNode._dy=(pt.y-oy)/scale-n.y;
  runSim(dragNode,false);
}
svg.addEventListener('pointerdown',ev=>{svg.setPointerCapture(ev.pointerId);
  pointers.set(ev.pointerId,{x:ev.clientX,y:ev.clientY});
  if(pointers.size===2){const p=[...pointers.values()];
    pinchStart={d:Math.hypot(p[0].x-p[1].x,p[0].y-p[1].y),scale,ox,oy,cx:(p[0].x+p[1].x)/2,cy:(p[0].y+p[1].y)/2};panStart=null;return}
  panStart={x:ev.clientX,y:ev.clientY,ox,oy,moved:0}});
svg.addEventListener('pointermove',ev=>{
  if(!pointers.has(ev.pointerId))return;
  pointers.set(ev.pointerId,{x:ev.clientX,y:ev.clientY});
  if(pinchStart&&pointers.size===2){const p=[...pointers.values()];
    const d=Math.hypot(p[0].x-p[1].x,p[0].y-p[1].y),r=svg.getBoundingClientRect();
    const ns=Math.min(3.5,Math.max(0.35,pinchStart.scale*d/Math.max(pinchStart.d,1)));
    const cx=(pinchStart.cx-r.left)/r.width*VW,cy=(pinchStart.cy-r.top)/r.height*VH;
    ox=cx-(cx-pinchStart.ox)*ns/pinchStart.scale;oy=cy-(cy-pinchStart.oy)*ns/pinchStart.scale;scale=ns;draw();return}
  if(dragNode){const pt=toSVG(ev);dragMoved++;
    dragNode.x=(pt.x-ox)/scale-dragNode._dx;dragNode.y=(pt.y-oy)/scale-dragNode._dy;
    collide(nodes,dragNode,2);draw();return}
  if(panStart){const r=svg.getBoundingClientRect();
    ox=panStart.ox+(ev.clientX-panStart.x)/r.width*VW;
    oy=panStart.oy+(ev.clientY-panStart.y)/r.height*VH;
    panStart.moved+=Math.abs(ev.movementX||0)+Math.abs(ev.movementY||0);draw()}
});
function endPointer(ev){
  const wasDrag=dragNode,wasPan=panStart;
  pointers.delete(ev.pointerId);
  if(pointers.size<2)pinchStart=null;
  if(wasDrag){dragNode=null;
    if(dragMoved<=2){selected=(selected===wasDrag.id?null:wasDrag.id);draw();
      if(selected)showPop(wasDrag);else document.getElementById('selinfo').textContent=''}
    runSim(null,true)}
  else if(wasPan){panStart=null;
    if(wasPan.moved<=4){selected=null;draw();document.getElementById('selinfo').textContent=''}}
}
svg.addEventListener('pointerup',endPointer);
svg.addEventListener('pointercancel',endPointer);
svg.addEventListener('wheel',ev=>{ev.preventDefault();const pt=toSVG(ev);
  const ns=Math.min(3.5,Math.max(0.35,scale*(ev.deltaY<0?1.1:1/1.1)));
  ox=pt.x-(pt.x-ox)*ns/scale;oy=pt.y-(pt.y-oy)*ns/scale;scale=ns;draw()},{passive:false});
function zoomBtn(f){const cx=VW/2,cy=VH/2,ns=Math.min(3.5,Math.max(0.35,scale*f));
  ox=cx-(cx-ox)*ns/scale;oy=cy-(cy-oy)*ns/scale;scale=ns;draw()}
document.getElementById('zin').onclick=()=>zoomBtn(1.3);
document.getElementById('zout').onclick=()=>zoomBtn(1/1.3);
document.getElementById('zfit').onclick=()=>{scale=1;ox=0;oy=0;draw()};
document.getElementById('zreset').onclick=()=>{selected=null;rebuild()};
document.getElementById('zfull').onclick=()=>{const w=document.getElementById('mapwrap');
  if(document.fullscreenElement)document.exitFullscreen();
  else if(w.requestFullscreen)w.requestFullscreen()};
const focusSel=document.getElementById('focus');
N0.filter(n=>!n.external).forEach(n=>{const o=document.createElement('option');o.value=n.id;o.textContent='以'+n.name+'為中心';focusSel.appendChild(o)});
focusSel.onchange=()=>{focusId=focusSel.value;
  document.getElementById('hops').style.display=focusId?'':'none';rebuild()};
document.getElementById('hops').onchange=ev=>{hops=+ev.target.value;rebuild()};
const pa=document.getElementById('pa'),pb=document.getElementById('pb');
N0.forEach(n=>{[pa,pb].forEach(sel=>{const o=document.createElement('option');o.value=n.id;o.textContent=n.name;sel.appendChild(o)})});
document.getElementById('pgo').onclick=()=>{
  const adj={};E0.forEach(e=>{if(e.a==='__me__'||e.b==='__me__')return;
    (adj[e.a]=adj[e.a]||[]).push([e.b,e]);(adj[e.b]=adj[e.b]||[]).push([e.a,e])});
  const prev={[pa.value]:null},q=[pa.value];
  while(q.length){const cur=q.shift();if(cur===pb.value)break;
    (adj[cur]||[]).forEach(([nx,e])=>{if(!(nx in prev)){prev[nx]=[cur,e];q.push(nx)}})}
  const el=document.getElementById('presult');
  if(!(pb.value in prev)){el.textContent='找不到關係路徑';return}
  const path=[];let cur=pb.value;
  while(cur){path.unshift(cur);cur=prev[cur]?prev[cur][0]:null}
  const nameOf=id=>id==='__me__'?'我':(N0.find(n=>n.id===id)||{}).name||id;
  el.textContent=path.map(nameOf).join(' → ')+'（共 '+(path.length-1)+' 步）';
};
setHdr();fitSize();rebuild();
let rszT=null;
function onResize(){clearTimeout(rszT);rszT=setTimeout(()=>{setHdr();fitSize();rebuild()},200)}
addEventListener('resize',onResize);
addEventListener('orientationchange',onResize);
document.addEventListener('fullscreenchange',onResize);
globalThis.__mapTest={layoutGraph,collide,simTick,fitSize,get nodes(){return nodes},get edges(){return edges},rebuild,
  get VW(){return VW},get VH(){return VH}};
</script>
"""

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_html(self, body, code=200, headers=None):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
        for k, v in (headers or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)
    def send_bytes(self, b, ctype, filename=None, code=200):
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(b)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if filename: self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{urllib.parse.quote(filename)}")
        self.end_headers(); self.wfile.write(b)
    def redirect(self, to, headers=None):
        self.send_response(303); self.send_header("Location", to)
        for k, v in (headers or {}).items(): self.send_header(k, v)
        self.end_headers()
    def form(self):
        n = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(min(n, 20_000_000))
        if "application/json" in self.headers.get("Content-Type", ""):
            try: return json.loads(raw or b"{}"), raw
            except Exception: return {}, raw
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw.decode("utf-8", "replace")).items()}, raw
    def user(self, c):
        ck = SimpleCookie(self.headers.get("Cookie", ""))
        if "session" not in ck: return None
        r = c.execute("SELECT u.*,s.csrf FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires>? AND u.active=1",
                      (sha(ck["session"].value), time.time())).fetchone()
        if not r: return None
        u = dict(r); u["_csrf"] = r["csrf"]; return u
    def csrf_ok(self, u, f): return u and hmac.compare_digest(str(f.get("csrf", "")), u["_csrf"])

    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        c = db()
        try: self.route_get(c, u.path, q)
        except Exception as e: self.send_html(page("錯誤", f"<div class=card>發生錯誤：{esc(e)}</div>"), 500)
        finally: c.close()

    def route_get(self, c, path, q):
        if path == "/healthz":
            return self.send_bytes(json.dumps({"ok": True, "service": "contacts-manager"}).encode(), "application/json")
        if path.startswith("/login-link/"):
            h = sha(path.split("/")[-1])
            r = c.execute("SELECT * FROM login_links WHERE hash=? AND used=0 AND expires>?", (h, time.time())).fetchone()
            if not r: return self.send_html(page("登入", "<div class=card>連結無效或已過期。</div>"), 400)
            c.execute("UPDATE login_links SET used=1 WHERE hash=?", (h,))
            return self.make_session(c, r["user_id"], "login_link")
        user = self.user(c)
        if not user:
            if path == "/":
                return self.send_html(page("登入", """<div class=card><h2>One-time PIN 登入</h2>
                <form method=post action=/login/request><label>Email</label><input name=email type=email required autocomplete=email>
                <button>寄送驗證碼</button></form><p class=mut>僅限已開通帳號；驗證碼 6 位數、10 分鐘有效。</p></div>"""))
            return self.redirect("/")
        if path == "/": return self.list_page(c, user, q)
        if path == "/new": return self.edit_page(c, user, None)
        if path.startswith("/c/"): return self.detail_page(c, user, path[3:], int(q["owner"]) if q.get("owner","").isdigit() and user["role"]=="admin" else None)
        if path.startswith("/edit/"): return self.edit_page(c, user, path[6:])
        if path.startswith("/photo/"):
            _, _, owner, cid, side = path.split("/")
            owner = int(owner)
            if owner != user["id"] and user["role"] != "admin": return self.send_html("forbidden", 403)
            p = photo_path(owner, cid, side)
            if not os.path.exists(p): return self.send_html("not found", 404)
            if owner != user["id"]:
                audit(c, user["email"], "cross_pool_photo", cid, f"owner={owner}"); c.commit()
            return self.send_bytes(open(p, "rb").read(), "image/jpeg")
        if path == "/scan": return self.scan_page(c, user, q)
        if path.startswith("/scan-api/"): return self.scan_proxy(c, user, path[10:], None)
        if path == "/trash": return self.trash_page(c, user)
        if path == "/map": return self.map_page(c, user, q)
        if path == "/crm": return self.crm_page(c, user)
        if path == "/admin": return self.admin_page(c, user, q)
        if path == "/audit": return self.audit_page(c, user)
        if path.startswith("/export/"): return self.export(c, user, path[8:], q)
        return self.send_html(page("404", "<div class=card>找不到頁面</div>", user), 404)


    def scanner_req(self, user, path, raw=None):
        req = urllib.request.Request(SCANNER_URL + path, data=raw,
            headers={"Content-Type": "application/json", "X-Ingest-Token": INGEST_TOKEN,
                     "X-User-Email": user["email"], "X-User-Role": user["role"]},
            method="POST" if raw is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=180) as r:
                return r.status, r.headers.get("Content-Type", "application/json"), r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers.get("Content-Type", "application/json"), e.read()

    def scan_page(self, c, user, q):
        if user["role"] == "viewer":
            return self.send_html(page("掃描名片", "<div class=card>唯讀者不可掃描存檔。</div>", user), 403)
        try:
            code, ctype, body = self.scanner_req(user, "/")
        except Exception as e:
            return self.send_html(page("掃描名片", f"<div class=card>掃描服務暫時無法連線：{esc(e)}</div>", user), 502)
        if code != 200:
            return self.send_html(page("掃描名片", "<div class=card>掃描服務回應異常。</div>", user), 502)
        h = body.decode("utf-8", "replace")
        for a in ("scan", "scan-status", "save", "resend", "delete", "cards", "logout"):
            h = h.replace(f"api('/{a}'", f"api('/scan-api/{a}'").replace(f'api("/{a}"', f'api("/scan-api/{a}"')
        h = h.replace("fetch('/me'", "fetch('/scan-api/me'")
        bar = ('<p style="background:#14532d;color:#fff;padding:10px 14px;margin:-8px -8px 12px">'
               '<b>人脈管理器</b>　<a style="color:#fff" href="/">聯絡人</a>　<a style="color:#fff" href="/map">地圖</a>　'
               '<a style="color:#fff" href="/crm">CRM</a></p>')
        h = h.replace("<body>", "<body>" + bar, 1)
        if q.get("from") == "map":
            h = h.replace("</body>", """<script>(function(){var of=window.fetch;window.fetch=function(u,o){return of(u,o).then(function(r){
            if(String(u).indexOf('/scan-api/save')>=0&&r.ok){r.clone().json().then(function(j){if(j&&j.ok){setTimeout(function(){location.href='/map';},1200);}}).catch(function(){});}
            return r;});};})();</script></body>""", 1)
        return self.send_html(h)

    def scan_proxy(self, c, user, sub, raw):
        # sub: scan/save/resend/delete/logout (POST) 或 scan-status/me/cards (GET)
        qs = urllib.parse.urlparse(self.path).query
        path = "/" + sub + (("?" + qs) if qs else "")
        try:
            code, ctype, body = self.scanner_req(user, path, raw)
        except Exception as e:
            return self.send_bytes(json.dumps({"ok": False, "error": f"掃描服務無法連線：{e}"}, ensure_ascii=False).encode(), "application/json", code=502)
        return self.send_bytes(body, ctype, code=code)

    def make_session(self, c, uid, how):
        tok = secrets.token_urlsafe(32); csrf = secrets.token_urlsafe(24)
        c.execute("INSERT INTO sessions VALUES(?,?,?,?)", (sha(tok), uid, time.time() + 30 * 86400, csrf))
        em = c.execute("SELECT email FROM users WHERE id=?", (uid,)).fetchone()["email"]
        audit(c, em, "login", how); c.commit()
        return self.redirect("/", {"Set-Cookie": f"session={tok}; Path=/; Max-Age={30*86400}; HttpOnly; Secure; SameSite=Lax"})

    def list_page(self, c, user, q):
        rows = [contact_dict(r) for r in c.execute("SELECT * FROM contacts WHERE owner_id=? AND deleted_at IS NULL ORDER BY company,name", (user["id"],))]
        kw = q.get("q", "").strip().lower(); cat = q.get("category", ""); ind = q.get("industry", ""); grd = q.get("grade", "")
        def hit(d):
            if cat and d["category"] != cat: return False
            if ind and d["industry"] != ind: return False
            if grd == "none" and d.get("grade", ""): return False
            if grd and grd != "none" and d.get("grade", "") != grd: return False
            if not kw: return True
            blob = " ".join(str(d.get(f, "")) for f in FIELDS) + " " + " ".join(d["labels"])
            return kw in blob.lower()
        rows = [d for d in rows if hit(d)]
        groups = {}
        for d in rows: groups.setdefault(d["company"] or "（無公司）", []).append(d)
        cats = ["客戶","供應商","合作夥伴","同業","其他"]; inds = ["塑膠","化工","機械","電子","貿易","其他"]
        body = f"""<div class=card><form method=get><div class=row>
        <input name=q placeholder="搜尋姓名/公司/標籤…" value="{esc(q.get('q',''))}">
        <select name=category><option value="">全部分類</option>{''.join(f'<option {"selected" if cat==x else ""}>{x}</option>' for x in cats)}</select>
        <select name=industry><option value="">全部產業</option>{''.join(f'<option {"selected" if ind==x else ""}>{x}</option>' for x in inds)}</select>
        <select name=grade><option value="">全部分級</option>{''.join(f'<option {"selected" if grd==x else ""} value={x}>{x} 級</option>' for x in GRADES)}<option {"selected" if grd=="none" else ""} value=none>未分級</option></select>
        </div><button>搜尋</button> <span class=mut>共 {len(rows)} 筆</span></form></div>"""
        for comp, ds in groups.items():
            body += f"<div class=card><h3>{esc(comp)} <span class=mut>{len(ds)}</span></h3><table>"
            for d in ds:
                thumb = f"<img src='/photo/{user['id']}/{d['id']}/front' style='width:64px;border-radius:6px'>" if has_photo(user["id"], d["id"], "front") else ""
                body += f"<tr><td style='width:72px'>{thumb}</td><td><a href='/c/{d['id']}'><b>{esc(d['name'])}</b></a> {grade_badge(d.get('grade',''))} {esc(d['name_alt'])}<br><span class=mut>{esc(d['title'])} {esc(d['department'])}</span><br>{''.join(f'<span class=tag>{esc(t)}</span>' for t in d['labels'])}</td><td>{esc(d['mobile'] or d['phone'])}<br><span class=mut>{esc(d['email'])}</span></td></tr>"
            body += "</table></div>"
        if user["role"] != "viewer":
            body += """<div class=card><a class=btn href=/new>＋ 新增聯絡人</a>
            <a class='btn gray' href=/export/vcf>匯出 vCard</a> <a class='btn gray' href=/export/csv>CSV</a>
            <a class='btn gray' href=/export/json>JSON 備份</a> <a class='btn gray' href=/export/zip>ZIP（含照片）</a>
            <form method=post action=/import-json enctype='multipart/form-data' style='margin-top:10px'>
            <input type=hidden name=csrf value=""" + esc(user["_csrf"]) + """>
            <input type=file name=file accept=.json required><button class=gray>匯入 JSON 備份（合併）</button></form></div>"""
        self.send_html(page("聯絡人", body, user))

    def detail_page(self, c, user, cid, owner=None):
        owner = owner or user["id"]
        r = c.execute("SELECT * FROM contacts WHERE owner_id=? AND id=?", (owner, cid)).fetchone()
        if not r: return self.send_html(page("404", "<div class=card>找不到</div>", user), 404)
        d = contact_dict(r)
        rows = ""
        for f in FIELDS:
            if not d.get(f): continue
            v = esc(d[f])
            if f in ("address", "address_alt"):
                qq = urllib.parse.quote(d[f])
                v += f" <a href='https://maps.apple.com/?q={qq}'>導航</a> · <a href='https://www.google.com/maps/search/?api=1&query={qq}'>Google</a>"
            if f == "email": v = f"<a href='mailto:{esc(d[f])}'>{v}</a>"
            if f in ("phone", "mobile"): v = f"<a href='tel:{esc(d[f])}'>{v}</a>"
            rows += f"<tr><th style='width:130px'>{LABELS[f]}</th><td>{v}</td></tr>"
        photos = ""
        for side, lab in (("front", "正面"), ("back", "背面")):
            if has_photo(owner, cid, side):
                photos += f"<div><p class=mut>{lab}（點按放大）</p><img class=cardimg src='/photo/{owner}/{cid}/{side}' onclick='zoom(this.src)'></div>"
        links = c.execute("SELECT * FROM links WHERE owner_id=? AND (from_id=? OR to_id=?)", (owner, cid, cid)).fetchall()
        link_html = ""
        for L in links:
            other = L["to_id"] if L["from_id"] == cid else L["from_id"]
            o = c.execute("SELECT name FROM contacts WHERE owner_id=? AND id=?", (owner, other)).fetchone()
            if o: link_html += f"<li><a href='/c/{other}'>{esc(o['name'])}</a>（{esc(L['type'])}）{esc(L['note'])}</li>"
        edit = f"<a class=btn href='/edit/{cid}'>✎ 編輯</a>" if user["role"] != "viewer" and owner == user["id"] else ""
        body = f"""<div class=card><h2 style='display:inline'>{esc(d['name'])}</h2> {edit}
        <p>{esc(d['company'])} {esc(d['title'])} {grade_badge(d.get('grade',''))}</p>{''.join(f'<span class=tag>{esc(t)}</span>' for t in d['labels'])}
        <table>{rows}</table>{('<h3>關聯</h3><ul>'+link_html+'</ul>') if link_html else ''}</div>
        <div class=card>{photos or '<p class=mut>無照片</p>'}</div>
        <div id=zoom onclick='this.style.display="none"'><img id=zimg></div>
        <script>let s=1,x=0,y=0;function zoom(src){{let z=document.getElementById('zoom'),i=document.getElementById('zimg');
        i.src=src;z.style.display='block';s=Math.min(innerWidth/i.naturalWidth,innerHeight/i.naturalHeight)||1;
        i.onload=()=>{{s=Math.min(innerWidth/i.naturalWidth,innerHeight/i.naturalHeight);x=(innerWidth-i.naturalWidth*s)/2;y=(innerHeight-i.naturalHeight*s)/2;ap()}}}}
        function ap(){{document.getElementById('zimg').style.transform=`translate(${{x}}px,${{y}}px) scale(${{s}})`}}
        let z=document.getElementById('zoom');z.addEventListener('wheel',e=>{{e.preventDefault();s=Math.min(5,Math.max(.2,s*(e.deltaY<0?1.15:.87)));ap()}},{{passive:false}});
        z.addEventListener('dblclick',e=>{{e.stopPropagation();s=s<1?1:s*1.6;if(s>5)s=.5;ap()}});
        let drag=null,pinch=0;z.addEventListener('pointerdown',e=>drag=[e.clientX-x,e.clientY-y]);
        z.addEventListener('pointermove',e=>{{if(drag){{x=e.clientX-drag[0];y=e.clientY-drag[1];ap()}}}});
        z.addEventListener('pointerup',()=>drag=null);
        z.addEventListener('touchmove',e=>{{if(e.touches.length==2){{e.preventDefault();let d=Math.hypot(e.touches[0].clientX-e.touches[1].clientX,e.touches[0].clientY-e.touches[1].clientY);if(pinch)s=Math.min(5,Math.max(.2,s*d/pinch));pinch=d;ap()}}}},{{passive:false}});
        z.addEventListener('touchend',()=>pinch=0);</script>"""
        # 互動時間軸
        irows = c.execute("SELECT * FROM interactions WHERE owner_id=? AND contact_id=? AND deleted_at IS NULL ORDER BY date DESC,id DESC", (owner, cid)).fetchall()
        tl = "<div class=card><h3>互動紀錄</h3>"
        if user["role"] != "viewer" and owner == user["id"]:
            tl += f"""<form method=post action=/interaction/save>
            <input type=hidden name=csrf value="{esc(user['_csrf'])}"><input type=hidden name=contact_id value="{esc(cid)}">
            <div class=row><select name=type>{''.join(f'<option>{t}</option>' for t in ITYPES)}</select>
            <input type=date name=date value="{now().strftime('%Y-%m-%d')}" required></div>
            <input name=content placeholder="一句話紀錄（必填）" required>
            <div class=row><input name=next_step placeholder="下一步（選填）"><input type=date name=next_date></div>
            <button>新增互動</button></form>"""
        if not irows: tl += "<p class=mut>尚無互動紀錄。</p>"
        for it in irows:
            tl += f"<div style='border-left:3px solid #15803d;padding:6px 10px;margin:8px 0'><b>{esc(it['date'])}</b> <span class=tag>{esc(it['type'])}</span> {esc(it['content'])}"
            if it["next_step"] or it["next_date"]:
                tl += f"<br><span class=mut>下一步：{esc(it['next_step'])} {esc(it['next_date'])}</span>"
            if user["role"] != "viewer" and owner == user["id"]:
                tl += f"""<details><summary class=mut>編輯／刪除</summary>
                <form method=post action=/interaction/save>
                <input type=hidden name=csrf value="{esc(user['_csrf'])}"><input type=hidden name=contact_id value="{esc(cid)}">
                <input type=hidden name=id value="{it['id']}">
                <div class=row><select name=type>{''.join(f'<option {"selected" if it["type"]==t else ""}>{t}</option>' for t in ITYPES)}</select>
                <input type=date name=date value="{esc(it['date'])}" required></div>
                <input name=content value="{esc(it['content'])}" required>
                <div class=row><input name=next_step value="{esc(it['next_step'])}" placeholder="下一步">
                <input type=date name=next_date value="{esc(it['next_date'])}"></div>
                <button class=gray>儲存修改</button></form>
                <form method=post action=/interaction/delete onsubmit="return confirm('刪除這筆互動？')">
                <input type=hidden name=csrf value="{esc(user['_csrf'])}"><input type=hidden name=id value="{it['id']}">
                <input type=hidden name=contact_id value="{esc(cid)}"><button class=red>刪除互動</button></form></details>"""
            tl += "</div>"
        body += tl + "</div>"
        self.send_html(page(d["name"], body, user))

    def edit_page(self, c, user, cid):
        if user["role"] == "viewer": return self.send_html(page("權限", "<div class=card>唯讀者不可修改。</div>", user), 403)
        d = {f: "" for f in FIELDS}; d["labels"] = []
        if cid:
            r = c.execute("SELECT * FROM contacts WHERE owner_id=? AND id=?", (user["id"], cid)).fetchone()
            if not r: return self.send_html("404", 404)
            d = contact_dict(r)
        inputs = ""
        for f in FIELDS:
            if f in ("notes", "tracking_note"):
                inputs += f"<label>{LABELS[f]}</label><textarea name={f} rows=3>{esc(d.get(f,''))}</textarea>"
            elif f == "grade":
                inputs += f"<label>{LABELS[f]}</label><select name=grade><option value=''>未分級</option>" + "".join(
                    f"<option value={g} {'selected' if d.get('grade')==g else ''}>{g} 級</option>" for g in GRADES) + "</select>"
            elif f in ("birthday", "last_contact", "next_contact"):
                inputs += f"<label>{LABELS[f]}</label><input type=date name={f} value='{esc(d.get(f,''))}'>"
            else:
                inputs += f"<label>{LABELS[f]}</label><input name={f} value='{esc(d.get(f,''))}'>"
        body = f"""<div class=card><h2>{'編輯' if cid else '新增'}聯絡人</h2>
        <form method=post action=/save enctype='multipart/form-data'>
        <input type=hidden name=csrf value="{esc(user['_csrf'])}"><input type=hidden name=id value="{esc(cid or '')}">
        {inputs}<label>標籤（逗號分隔）</label><input name=labels value="{esc(','.join(d['labels']))}">
        <label>正面照片（JPEG，上限 8MB）</label><input type=file name=photo_front accept=image/jpeg>
        <label>背面照片</label><input type=file name=photo_back accept=image/jpeg>
        <button>儲存</button></form>
        {f'''<form method=post action=/delete style='margin-top:12px'><input type=hidden name=csrf value="{esc(user['_csrf'])}">
        <input type=hidden name=id value="{esc(cid)}"><button class=red>移入回收站</button></form>''' if cid else ''}</div>"""
        self.send_html(page("編輯", body, user))

    def trash_page(self, c, user):
        rows = c.execute("SELECT * FROM contacts WHERE owner_id=? AND deleted_at IS NOT NULL ORDER BY deleted_at DESC", (user["id"],)).fetchall()
        body = "<div class=card><h2>回收站</h2><p class=mut>刪除滿 30 天自動清除。</p><table>"
        for r in rows:
            body += f"<tr><td>{esc(r['name'])}<br><span class=mut>{esc(r['company'])} · {esc(r['deleted_at'])}</span></td><td>"
            if user["role"] != "viewer":
                body += f"""<form method=post action=/restore style='display:inline'><input type=hidden name=csrf value="{esc(user['_csrf'])}"><input type=hidden name=id value="{r['id']}"><button>還原</button></form>
                <form method=post action=/purge style='display:inline' onsubmit="return confirm('永久刪除？')"><input type=hidden name=csrf value="{esc(user['_csrf'])}"><input type=hidden name=id value="{r['id']}"><button class=red>永久刪除</button></form>"""
            body += "</td></tr>"
        self.send_html(page("回收站", body + "</table></div>", user))

    def map_page(self, c, user, q):
        owner = user["id"]
        if q.get("all") == "1" and user["role"] == "admin":
            rows = [contact_dict(r) for r in c.execute("SELECT c.*,u.email owner_email FROM contacts c JOIN users u ON u.id=c.owner_id WHERE c.deleted_at IS NULL")]
            audit(c, user["email"], "cross_pool_map", "", f"{len(rows)}"); c.commit()
        else:
            rows = [contact_dict(r) for r in c.execute("SELECT * FROM contacts WHERE owner_id=? AND deleted_at IS NULL", (owner,))]
        # Space 版 buildGraph 移植：10 種邊、權重、多理由合併一線
        KIND = {"manual": ("手動關聯", 5, "#c2410c", 0), "introducer": ("介紹人", 4, "#7c3aed", 0),
                "company": ("同公司", 3, "#1d7a5f", 0), "occasion": ("同一認識場合", 2, "#2563eb", 0),
                "mention": ("脈絡提及", 2, "#db2777", 0), "address": ("相同地址", 2, "#65a30d", 0),
                "domain": ("相同 Email 網域", 2, "#0891b2", 0), "label": ("共同標籤", 1, "#d97706", 1),
                "industry": ("同產業", 0.5, "#94a3b8", 1), "self": ("連到「我」", 0.5, "#b8ab8f", 1)}
        PRIO = ["manual", "introducer", "company", "occasion", "mention", "address", "domain", "label", "industry", "self"]
        def norm_co(v):
            v = re.sub(r"[\s\-·・,，.。()（）/／]", "", str(v or "").lower())
            for suf in ("股份有限公司", "有限公司", "co.ltd", "coltd", "inc", "ltd", "corp", "company"):
                if v.endswith(suf): v = v[:-len(suf)]
            return v
        def norm_addr(v):
            return re.sub(r"[\s\-·・,，.。()（）/／]", "", str(v or "").lower())
        PUB = {"gmail.com", "yahoo.com", "yahoo.com.tw", "hotmail.com", "outlook.com", "icloud.com", "qq.com", "163.com"}
        emap = {}
        def add_edge(a, b, kind, reason):
            if a == b: return
            key = tuple(sorted((a, b)))
            e = emap.setdefault(key, {"a": key[0], "b": key[1], "kinds": [], "reasons": []})
            if kind not in e["kinds"]: e["kinds"].append(kind)
            if reason not in e["reasons"]: e["reasons"].append(reason)
        by_name = {}
        for d in rows: by_name.setdefault(d["name"], []).append(d)
        externals = {}
        for i, a in enumerate(rows):
            for b in rows[i+1:]:
                if a["company"] and norm_co(a["company"]) and norm_co(a["company"]) == norm_co(b["company"]):
                    add_edge(a["id"], b["id"], "company", f"同公司：{a['company']}")
                if a["met_at"] and a["met_at"] == b["met_at"]:
                    add_edge(a["id"], b["id"], "occasion", f"同一認識場合：{a['met_at']}")
                if set(a["labels"]) & set(b["labels"]):
                    add_edge(a["id"], b["id"], "label", "共同標籤：" + "、".join(sorted(set(a["labels"]) & set(b["labels"]))))
                if a["industry"] and a["industry"] not in ("其他",) and a["industry"] == b["industry"]:
                    add_edge(a["id"], b["id"], "industry", f"同產業：{a['industry']}")
                if norm_addr(a["address"]) and len(norm_addr(a["address"])) >= 6 and norm_addr(a["address"]) == norm_addr(b["address"]):
                    add_edge(a["id"], b["id"], "address", "相同地址")
                da = a["email"].rsplit("@", 1)[-1].lower() if "@" in a["email"] else ""
                db = b["email"].rsplit("@", 1)[-1].lower() if "@" in b["email"] else ""
                if da and da == db and da not in PUB:
                    add_edge(a["id"], b["id"], "domain", f"相同 Email 網域：{da}")
                if b["name"] and len(b["name"]) >= 2 and b["name"] in (a["notes"] or ""):
                    add_edge(a["id"], b["id"], "mention", f"{a['name']} 備註提及 {b['name']}")
                if a["name"] and len(a["name"]) >= 2 and a["name"] in (b["notes"] or ""):
                    add_edge(a["id"], b["id"], "mention", f"{b['name']} 備註提及 {a['name']}")
            via = (a["met_via"] or "").strip()
            if via:
                if via in by_name:
                    for t in by_name[via]:
                        if t["id"] != a["id"]: add_edge(a["id"], t["id"], "introducer", f"介紹人：{via}")
                else:
                    eid = "ext:" + via
                    externals[eid] = {"id": eid, "name": via, "company": "外部介紹人", "external": 1}
                    add_edge(a["id"], eid, "introducer", f"介紹人：{via}（未建檔）")
            add_edge(a["id"], "__me__", "self", "連到「我」")
        for L in c.execute("SELECT * FROM links WHERE owner_id=?", (owner,)):
            add_edge(L["from_id"], L["to_id"], "manual", f"手動關聯：{L['type']}")
        edges = []
        for e in emap.values():
            kinds = [k for k in PRIO if k in e["kinds"]]
            e["kinds"] = kinds
            e["weight"] = sum(KIND[k][1] for k in kinds)
            e["color"] = KIND[kinds[0]][2]; e["dash"] = KIND[kinds[0]][3]
            edges.append(e)
        nodes = [{"id": d["id"], "name": d["name"], "company": d["company"], "title": d.get("title", ""),
                  "phone": d.get("phone", ""), "mobile": d.get("mobile", ""), "email": d.get("email", ""),
                  "category": d.get("category", ""), "grade": d.get("grade", ""), "next": d.get("next_contact", ""),
                  "owner": d.get("owner_id", owner),
                  "front": has_photo(d.get("owner_id", owner), d["id"], "front"),
                  "back": has_photo(d.get("owner_id", owner), d["id"], "back")} for d in rows]
        nodes += list(externals.values())
        me = {"id": "__me__", "name": "我", "company": user["email"], "me": 1}
        meta = {k: {"label": v[0], "color": v[2]} for k, v in KIND.items()}
        tpl = MAP_TEMPLATE
        body = (tpl.replace("__ME__", json.dumps(me, ensure_ascii=False))
                   .replace("__NODES__", json.dumps(nodes, ensure_ascii=False))
                   .replace("__EDGES__", json.dumps(edges, ensure_ascii=False))
                   .replace("__META__", json.dumps(meta, ensure_ascii=False))
                   .replace("__EMAIL__", esc(user["email"]))
                   .replace("__COUNT__", str(len(rows)))
                   .replace("__ECOUNT__", str(len([e for e in edges if "self" not in e["kinds"] or len(e["kinds"]) > 1])))
                   .replace("__PHOTO_BTN__", '<a class=btn href="/scan?from=map">📷 拍照新增</a> ' if user["role"] != "viewer" else "")
                   .replace("__ALL_BTN__", '<a class=btn href="/map?all=1">全池合併地圖</a>' if user["role"] == "admin" else ""))
        self.send_html(page("人脈地圖", body, user))

    def stale_items(self, c, user, today=None):
        today = today or now().date(); th = crm_thresholds(c); out = []
        for r in c.execute("SELECT * FROM contacts WHERE owner_id=? AND deleted_at IS NULL", (user["id"],)):
            d = contact_dict(r)
            base = parse_date(d.get("last_contact")) or parse_date(d.get("created"))
            if not base: continue
            days = (today - base).days; lim = th.get(d.get("grade", ""), th[""])
            if days >= lim: out.append((d, days, lim))
        return sorted(out, key=lambda x: -x[1])

    def due_items(self, c, user):
        today = now().date(); out = []
        for r in c.execute("SELECT * FROM contacts WHERE owner_id=? AND deleted_at IS NULL", (user["id"],)):
            d = contact_dict(r)
            nd = parse_date(d.get("next_contact"))
            if nd and nd <= today:
                out.append((d, "追蹤到期" if nd == today else f"逾期 {(today-nd).days} 天"))
            if d.get("birthday") and len(d["birthday"]) >= 10:
                try:
                    bd = datetime.strptime(f"{today.year}-{d['birthday'][5:10]}", "%Y-%m-%d").date()
                    if bd < today: bd = datetime.strptime(f"{today.year+1}-{d['birthday'][5:10]}", "%Y-%m-%d").date()
                    dd = (bd - today).days
                    if dd == 0: out.append((d, "今日生日"))
                    elif dd <= 7: out.append((d, f"生日 {dd} 天後（{bd.strftime('%m-%d')}）"))
                except Exception: pass
        for d, days, lim in self.stale_items(c, user, today):
            out.append((d, f"{(d.get('grade') or '未分級')}級久未聯絡 {days} 天（門檻 {lim}）"))
        return out

    def crm_page(self, c, user):
        items = self.due_items(c, user); stale = self.stale_items(c, user); th = crm_thresholds(c)
        rows = [contact_dict(r) for r in c.execute("SELECT * FROM contacts WHERE owner_id=? AND deleted_at IS NULL", (user["id"],))]
        gc = {g: sum(1 for d in rows if d.get("grade") == g) for g in GRADES}
        body = f"<div class=card><h2>CRM 追蹤</h2><p class=mut>分級：A {gc['A']} · B {gc['B']} · C {gc['C']} · 未分級 {len(rows)-sum(gc.values())}；久未聯絡門檻 A {th['A']}／B {th['B']}／C {th['C']}／未分級 {th['']} 天</p>"
        if not items: body += "<p>目前無到期事項。</p>"
        body += "<table>" + "".join(f"<tr><td><a href='/c/{d['id']}'><b>{esc(d['name'])}</b></a> {grade_badge(d.get('grade',''))}<br><span class=mut>{esc(d['company'])}</span></td><td>{esc(why)}</td><td>{esc(d['tracking_status'])} {esc(d['next_contact'])}</td></tr>" for d, why in items) + "</table></div>"
        body += "<div class=card><h3>久未聯絡警示</h3>"
        body += ("<table>" + "".join(f"<tr><td><a href='/c/{d['id']}'><b>{esc(d['name'])}</b></a> {grade_badge(d.get('grade',''))}<br><span class=mut>{esc(d['company'])}</span></td><td>{days} 天未聯絡（門檻 {lim}）</td><td class=mut>最後聯絡 {esc(d.get('last_contact') or (d.get('created') or '')[:10])}</td></tr>" for d, days, lim in stale) + "</table>") if stale else "<p>無警示。</p>"
        body += "</div>"
        # 公司層級彙總
        comps = {}
        for d in rows: comps.setdefault(d["company"] or "（無公司）", []).append(d)
        body += "<div class=card><h3>公司彙總</h3><table><tr><th>公司</th><th>聯絡人</th><th>A 級</th><th>整體最後接觸</th><th>窗口</th></tr>"
        for comp, ds in sorted(comps.items(), key=lambda kv: -len(kv[1])):
            last = max([d.get("last_contact") or (d.get("created") or "")[:10] for d in ds] or [""])
            wins = "、".join(f"<a href='/c/{d['id']}'>{esc(d['name'])}</a>{('('+d['grade']+')') if d.get('grade') else ''}" for d in ds)
            body += f"<tr><td><b>{esc(comp)}</b></td><td>{len(ds)}</td><td>{sum(1 for d in ds if d.get('grade')=='A')}</td><td>{esc(last)}</td><td>{wins}</td></tr>"
        body += "</table></div>"
        recent = c.execute("""SELECT i.*,ct.name,ct.company FROM interactions i JOIN contacts ct
            ON ct.owner_id=i.owner_id AND ct.id=i.contact_id
            WHERE i.owner_id=? AND i.deleted_at IS NULL ORDER BY i.date DESC,i.id DESC LIMIT 20""", (user["id"],)).fetchall()
        body += "<div class=card><h3>最近互動</h3>"
        body += ("<table>" + "".join(f"<tr><td>{esc(r['date'])}</td><td><a href='/c/{r['contact_id']}'><b>{esc(r['name'])}</b></a><br><span class=mut>{esc(r['company'])}</span></td><td><span class=tag>{esc(r['type'])}</span>{esc(r['content'])}" + (f"<br><span class=mut>下一步：{esc(r['next_step'])} {esc(r['next_date'])}</span>" if r["next_step"] or r["next_date"] else "") + "</td></tr>" for r in recent) + "</table>") if recent else "<p class=mut>尚無互動。</p>"
        code = c.execute("SELECT code FROM bind_codes WHERE user_id=? AND expires>?", (user["id"], time.time())).fetchone()
        body += f"""<h3>通知</h3><p class=mut>Email：{esc(user['email'])}（每日彙整）· Telegram：{'已綁定' if user['telegram_chat_id'] else '未綁定'}</p>
        <form method=post action=/crm/bind-code><input type=hidden name=csrf value="{esc(user['_csrf'])}"><button class=gray>產生 Telegram 綁定碼</button></form>
        {f"<p>綁定碼：<b>{esc(code['code'])}</b>（10 分鐘有效，傳給 bot 完成綁定）</p>" if code else ''}
        <form method=post action=/crm/test-email style='margin-top:8px'><input type=hidden name=csrf value="{esc(user['_csrf'])}"><button class=gray>寄測試彙整 Email</button></form></div>"""
        self.send_html(page("CRM", body, user))

    def admin_page(self, c, user, q):
        if user["role"] != "admin": return self.send_html(page("權限", "<div class=card>僅管理員。</div>", user), 403)
        users = c.execute("SELECT u.*,(SELECT COUNT(*) FROM contacts WHERE owner_id=u.id AND deleted_at IS NULL) n FROM users u ORDER BY u.id").fetchall()
        body = "<div class=card><h2>帳號管理</h2><table><tr><th>Email</th><th>角色</th><th>聯絡人</th><th>狀態</th><th></th></tr>"
        for u in users:
            body += f"""<tr><td>{esc(u['email'])}</td><td>{ROLES.get(u['role'],u['role'])}</td><td>{u['n']}</td><td>{'啟用' if u['active'] else '停用'}</td>
            <td><form method=post action=/admin/user style='display:inline'><input type=hidden name=csrf value="{esc(user['_csrf'])}">
            <input type=hidden name=uid value="{u['id']}"><select name=role style='width:auto'>{''.join(f'<option value={k} {"selected" if u["role"]==k else ""}>{v}</option>' for k,v in ROLES.items())}</select>
            <select name=active style='width:auto'><option value=1 {'selected' if u['active'] else ''}>啟用</option><option value=0 {'selected' if not u['active'] else ''}>停用</option></select>
            <button class=gray>儲存</button></form>
            <form method=post action=/admin/login-link style='display:inline'><input type=hidden name=csrf value="{esc(user['_csrf'])}">
            <input type=hidden name=uid value="{u['id']}"><button class=gray>核發登入連結</button></form></td></tr>"""
        body += f"""</table><h3>新增帳號</h3><form method=post action=/admin/user-add>
        <input type=hidden name=csrf value="{esc(user['_csrf'])}"><div class=row>
        <input name=email type=email placeholder=Email required>
        <select name=role>{''.join(f'<option value={k}>{v}</option>' for k,v in ROLES.items())}</select></div>
        <button>建立帳號</button></form><p class=mut>建立後對方以該 Email 收 One-time PIN 登入。</p></div>"""
        th = crm_thresholds(c)
        body += f"""<div class=card><h2>CRM 久未聯絡門檻（天）</h2>
        <form method=post action=/admin/crm-settings><input type=hidden name=csrf value="{esc(user['_csrf'])}">
        <div class=row><label>A 級<input type=number name=days_A min=1 value="{th['A']}"></label>
        <label>B 級<input type=number name=days_B min=1 value="{th['B']}"></label>
        <label>C 級<input type=number name=days_C min=1 value="{th['C']}"></label>
        <label>未分級<input type=number name=days_default min=1 value="{th['']}"></label></div>
        <button>儲存門檻</button></form></div>"""
        # merged view + dup detection
        rows = [contact_dict(r) for r in c.execute("SELECT c.*,u.email owner_email FROM contacts c JOIN users u ON u.id=c.owner_id WHERE c.deleted_at IS NULL ORDER BY c.company,c.name")]
        audit(c, user["email"], "cross_pool_view", "", f"{len(rows)}"); c.commit()
        kw = q.get("q", "").strip().lower()
        shown = [d for d in rows if not kw or kw in (d["name"]+d["company"]+d["email"]+d["mobile"]).lower()]
        body += f"""<div class=card><h2>全池合併檢視（{len(shown)}/{len(rows)}）</h2>
        <form method=get action=/admin><input name=q placeholder=搜尋 value="{esc(q.get('q',''))}"><button>搜尋</button>
        <a class=btn href="/map?all=1">合併地圖</a> <a class='btn gray' href=/audit>稽核紀錄</a></form><table>"""
        for d in shown:
            body += f"<tr><td><b>{esc(d['name'])}</b><br><span class=mut>{esc(d['company'])}</span></td><td>{esc(d['email'])}<br><span class=mut>{esc(d['mobile'])}</span></td><td class=mut>{esc(d['owner_email'])}</td><td>"
            if d["owner_id"] != user["id"]:
                body += f"""<form method=post action=/admin/copy><input type=hidden name=csrf value="{esc(user['_csrf'])}">
                <input type=hidden name=owner value="{d['owner_id']}"><input type=hidden name=id value="{d['id']}">
                <button class=gray>複製到我的池</button></form>"""
            body += "</td></tr>"
        body += "</table></div>"
        # duplicates across pools
        groups = {}
        for d in rows:
            for key in (("name", d["name"].replace(" ", "")), ("email", d["email"].lower()), ("mobile", d["mobile"])):
                if key[1]: groups.setdefault(key, []).append(d)
        dups = [(k, v) for k, v in groups.items() if len({x['owner_id'] for x in v}) > 1 or len(v) > 1]
        seen = set(); dup_html = ""
        for (kind, val), v in dups:
            ids = tuple(sorted((x["owner_id"], x["id"]) for x in v))
            if ids in seen: continue
            seen.add(ids)
            dup_html += f"<li>{kind}={esc(val)}：" + "、".join(f"{esc(x['name'])}（{esc(x['owner_email'])}）" for x in v) + "</li>"
        body += f"<div class=card><h2>跨池重複偵測</h2>{'<ul>'+dup_html+'</ul>' if dup_html else '<p>無重複候選。</p>'}</div>"
        self.send_html(page("管理", body, user))

    def audit_page(self, c, user):
        if user["role"] == "admin":
            rows = c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200").fetchall()
        else:
            rows = c.execute("SELECT * FROM audit WHERE actor=? OR detail LIKE ? ORDER BY id DESC LIMIT 200",
                             (user["email"], f"%owner={user['id']}%")).fetchall()
        body = "<div class=card><h2>稽核紀錄</h2><table>" + "".join(
            f"<tr><td class=mut>{esc(r['ts'])}</td><td>{esc(r['actor'])}</td><td>{esc(r['action'])}</td><td>{esc(r['target'])} {esc(r['detail'])}</td></tr>" for r in rows) + "</table></div>"
        self.send_html(page("稽核", body, user))

    def vcard(self, d):
        lines = ["BEGIN:VCARD", "VERSION:3.0", f"FN:{d['name']}", f"N:{d['name']};;;;"]
        if d["company"]: lines.append(f"ORG:{d['company']}" + (f";{d['department']}" if d["department"] else ""))
        if d["title"]: lines.append(f"TITLE:{d['title']}")
        if d["phone"]: lines.append(f"TEL;TYPE=WORK,VOICE:{d['phone']}" + (f";ext={d['extension']}" if d["extension"] else ""))
        if d["mobile"]: lines.append(f"TEL;TYPE=CELL:{d['mobile']}")
        if d["fax"]: lines.append(f"TEL;TYPE=FAX:{d['fax']}")
        if d["email"]: lines.append(f"EMAIL:{d['email']}")
        if d["website"]: lines.append(f"URL:{d['website']}")
        if d["address"]: lines.append(f"ADR;TYPE=WORK:;;{d['address']};;;;")
        note = d["notes"]
        if d["name_alt"]: note += f"\n{d['name_alt_lang']}姓名：{d['name_alt']}"
        if d["address_alt"]: note += f"\n{d['address_alt_lang']}地址：{d['address_alt']}"
        if note.strip(): lines.append("NOTE:" + note.replace("\n", "\\n"))
        lines.append("END:VCARD")
        return "\r\n".join(lines) + "\r\n"

    def export(self, c, user, kind, q):
        if user["role"] == "viewer": return self.send_html(page("權限", "<div class=card>唯讀者不可匯出。</div>", user), 403)
        rows = [contact_dict(r) for r in c.execute("SELECT * FROM contacts WHERE owner_id=? AND deleted_at IS NULL ORDER BY name", (user["id"],))]
        if q.get("id"): rows = [d for d in rows if d["id"] == q["id"]]
        audit(c, user["email"], "export", kind, f"{len(rows)}"); c.commit()
        stamp = now().strftime("%Y%m%d-%H%M")
        if kind == "vcf":
            return self.send_bytes("".join(self.vcard(d) for d in rows).encode(), "text/vcard; charset=utf-8", f"contacts-{stamp}.vcf")
        if kind == "csv":
            buf = io.StringIO(); w = csv.writer(buf)
            w.writerow([LABELS[f] for f in FIELDS] + ["標籤"])
            for d in rows: w.writerow([d.get(f, "") for f in FIELDS] + [",".join(d["labels"])])
            return self.send_bytes(("﻿" + buf.getvalue()).encode(), "text/csv; charset=utf-8", f"contacts-{stamp}.csv")
        if kind == "json":
            links = [dict(r) for r in c.execute("SELECT * FROM links WHERE owner_id=?", (user["id"],))]
            payload = {"schema": 1, "exported_at": ts(), "contacts": rows, "links": links}
            return self.send_bytes(json.dumps(payload, ensure_ascii=False, indent=1).encode(), "application/json", f"contacts-backup-{stamp}.json")
        if kind == "zip":
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                for d in rows:
                    z.writestr(f"{d['name']}-{d['id']}.vcf", self.vcard(d))
                    for side in ("front", "back"):
                        p = photo_path(user["id"], d["id"], side)
                        if os.path.exists(p): z.write(p, f"photos/{d['id']}-{side}.jpg")
            return self.send_bytes(buf.getvalue(), "application/zip", f"contacts-{stamp}.zip")
        return self.send_html("404", 404)

    def do_POST(self):
        u = urllib.parse.urlparse(self.path); c = db()
        try: self.route_post(c, u.path)
        except Exception as e: self.send_html(page("錯誤", f"<div class=card>{esc(e)}</div>"), 500)
        finally: c.close()

    def route_post(self, c, path):
        if path == "/api/ingest": return self.ingest(c)
        if path == "/api/auth": return self.auth_api(c)
        if path == "/api/notify-queue": return self.notify_queue_api(c)
        f, raw = self.form()
        if path == "/login/request": return self.login_request(c, f)
        if path == "/login/verify": return self.login_verify(c, f)
        user = self.user(c)
        if not user:
            if path.startswith("/scan-api/"): return self.send_bytes(json.dumps({"ok":False,"error":"unauthorized"}).encode(), "application/json", code=401)
            return self.redirect("/")
        if path.startswith("/scan-api/"):
            if user["role"] == "viewer" and path[10:] in ("scan","save","resend","delete"):
                return self.send_bytes(json.dumps({"ok":False,"error":"唯讀者不可掃描存檔"}, ensure_ascii=False).encode(), "application/json", code=403)
            return self.scan_proxy(c, user, path[10:], raw)
        # multipart fields are parsed manually for save/import
        if path in ("/save", "/import-json"):
            return self.multipart_post(c, user, path, raw)
        if not self.csrf_ok(user, f): return self.send_html(page("錯誤", "<div class=card>CSRF 驗證失敗</div>", user), 400)
        if path == "/logout":
            ck = SimpleCookie(self.headers.get("Cookie", ""))
            if "session" in ck: c.execute("DELETE FROM sessions WHERE token_hash=?", (sha(ck["session"].value),)); c.commit()
            return self.redirect("/", {"Set-Cookie": "session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"})
        if user["role"] == "viewer" and path not in ("/crm/bind-code",):
            return self.send_html(page("權限", "<div class=card>唯讀者不可修改。</div>", user), 403)
        if path == "/delete":
            c.execute("UPDATE contacts SET deleted_at=? WHERE owner_id=? AND id=?", (ts(), user["id"], f["id"]))
            audit(c, user["email"], "soft_delete", f["id"]); c.commit(); return self.redirect("/")
        if path == "/restore":
            c.execute("UPDATE contacts SET deleted_at=NULL WHERE owner_id=? AND id=?", (user["id"], f["id"]))
            audit(c, user["email"], "restore", f["id"]); c.commit(); return self.redirect("/trash")
        if path == "/purge":
            c.execute("DELETE FROM contacts WHERE owner_id=? AND id=? AND deleted_at IS NOT NULL", (user["id"], f["id"]))
            for side in ("front", "back"):
                p = photo_path(user["id"], f["id"], side)
                if os.path.exists(p): os.remove(p)
            audit(c, user["email"], "purge", f["id"]); c.commit(); return self.redirect("/trash")
        if path in ("/interaction/save", "/interaction/delete"):
            return self.interaction_post(c, user, path, f)
        if path == "/crm/bind-code":
            code = f"{secrets.randbelow(900000)+100000}"
            c.execute("DELETE FROM bind_codes WHERE user_id=?", (user["id"],))
            c.execute("INSERT INTO bind_codes VALUES(?,?,?)", (code, user["id"], time.time() + 600)); c.commit()
            return self.redirect("/crm")
        if path == "/crm/test-email":
            items = self.due_items(c, user)
            body = "CRM 每日彙整（測試）\n" + ("\n".join(f"- {d['name']}（{d['company']}）：{why}" for d, why in items) or "目前無到期事項。")
            try:
                send_mail(user["email"], "[人脈管理器] CRM 追蹤彙整", body)
                audit(c, user["email"], "crm_email", "", f"{len(items)}"); c.commit()
                return self.send_html(page("CRM", "<div class=card>測試彙整 Email 已寄出。</div>", user))
            except Exception as e:
                return self.send_html(page("CRM", f"<div class=card>寄送失敗：{esc(e)}</div>", user), 500)
        if path.startswith("/admin/"):
            if user["role"] != "admin": return self.send_html("403", 403)
            return self.admin_post(c, user, path, f)
        return self.send_html("404", 404)

    def interaction_post(self, c, user, path, f):
        cid = str(f.get("contact_id", ""))
        ct = c.execute("SELECT * FROM contacts WHERE owner_id=? AND id=? AND deleted_at IS NULL", (user["id"], cid)).fetchone()
        if not ct: return self.send_html(page("404", "<div class=card>找不到聯絡人</div>", user), 404)
        if path == "/interaction/delete":
            c.execute("UPDATE interactions SET deleted_at=?,updated=? WHERE id=? AND owner_id=? AND contact_id=?",
                      (ts(), ts(), int(f.get("id", 0)), user["id"], cid))
            sync_contact_crm(c, user["id"], cid)
            audit(c, user["email"], "interaction_delete", cid, str(f.get("id", ""))); c.commit()
            return self.redirect(f"/c/{cid}")
        itype = f.get("type", "其他"); date = str(f.get("date", "")).strip()
        content = str(f.get("content", "")).strip(); nxt_step = str(f.get("next_step", "")).strip()
        nxt_date = str(f.get("next_date", "")).strip()
        if itype not in ITYPES or not parse_date(date) or not content:
            return self.send_html(page("錯誤", "<div class=card>互動類型、日期、內容必填且格式正確</div>", user), 400)
        if nxt_date and not parse_date(nxt_date):
            return self.send_html(page("錯誤", "<div class=card>下一步日期格式錯誤</div>", user), 400)
        if f.get("id"):
            cur = c.execute("UPDATE interactions SET type=?,date=?,content=?,next_step=?,next_date=?,updated=? WHERE id=? AND owner_id=? AND contact_id=? AND deleted_at IS NULL",
                            (itype, date, content, nxt_step, nxt_date, ts(), int(f["id"]), user["id"], cid))
            if not cur.rowcount: return self.send_html("404", 404)
            sync_contact_crm(c, user["id"], cid, prefer_next=nxt_date or None, next_step=nxt_step)
            audit(c, user["email"], "interaction_update", cid, str(f["id"]))
        else:
            iid = add_interaction(c, user["id"], cid, itype, date, content, nxt_step, nxt_date)
            audit(c, user["email"], "interaction_add", cid, str(iid))
        c.commit(); return self.redirect(f"/c/{cid}")

    def admin_post(self, c, user, path, f):
        if path == "/admin/crm-settings":
            for g in ("A", "B", "C", "default"):
                try: v = max(1, min(3650, int(f.get(f"days_{g}", 0))))
                except Exception: continue
                c.execute("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (f"crm_days_{g}", str(v)))
            audit(c, user["email"], "crm_settings", "", str({g: f.get(f"days_{g}") for g in ("A","B","C","default")})); c.commit()
            return self.redirect("/admin")
        if path == "/admin/user-add":
            em = f["email"].strip().lower()
            if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", em): return self.send_html(page("錯誤", "<div class=card>Email 格式錯誤</div>", user), 400)
            c.execute("INSERT OR IGNORE INTO users(email,role,created) VALUES(?,?,?)", (em, f.get("role", "editor"), ts()))
            audit(c, user["email"], "user_add", em, f.get("role", "")); c.commit(); return self.redirect("/admin")
        if path == "/admin/user":
            c.execute("UPDATE users SET role=?,active=? WHERE id=?", (f["role"], int(f["active"]), int(f["uid"])))
            if int(f["active"]) == 0: c.execute("DELETE FROM sessions WHERE user_id=?", (int(f["uid"]),))
            audit(c, user["email"], "user_update", f["uid"], f"{f['role']}/{f['active']}"); c.commit(); return self.redirect("/admin")
        if path == "/admin/login-link":
            tok = secrets.token_urlsafe(32)
            c.execute("INSERT INTO login_links VALUES(?,?,?,0)", (sha(tok), int(f["uid"]), time.time() + 3600))
            audit(c, user["email"], "login_link_issue", f["uid"]); c.commit()
            return self.send_html(page("登入連結", f"<div class=card>一次性登入連結（1 小時有效）：<br><code>/login-link/{tok}</code><br><span class=mut>請以安全方式交給該使用者。</span></div>", user))
        if path == "/admin/copy":
            r = c.execute("SELECT * FROM contacts WHERE owner_id=? AND id=?", (int(f["owner"]), f["id"])).fetchone()
            if not r: return self.send_html("404", 404)
            d = contact_dict(r); nid = secrets.token_hex(4)
            cols = ["id", "owner_id"] + FIELDS + ["labels", "source", "created", "updated"]
            vals = [nid, user["id"]] + [d.get(x, "") for x in FIELDS] + [json.dumps(d["labels"], ensure_ascii=False),
                    f"copy-from:{d['owner_id']}/{d['id']}", ts(), ts()]
            c.execute(f"INSERT INTO contacts({','.join(cols)}) VALUES({','.join('?'*len(cols))})", vals)
            for side in ("front", "back"):
                src = photo_path(int(f["owner"]), f["id"], side)
                if os.path.exists(src):
                    os.makedirs(os.path.join(PHOTOS, str(user["id"])), exist_ok=True)
                    open(photo_path(user["id"], nid, side), "wb").write(open(src, "rb").read())
            audit(c, user["email"], "cross_pool_copy", f["id"], f"owner={f['owner']} -> {nid}"); c.commit()
            return self.redirect(f"/c/{nid}")
        return self.send_html("404", 404)

    def login_request(self, c, f):
        em = str(f.get("email", "")).strip().lower()
        msg = "<div class=card><h2>驗證碼已寄出</h2><p>若該 Email 已開通，驗證碼將寄達信箱（10 分鐘有效）。</p>"
        form = f"""<form method=post action=/login/verify><input type=hidden name=email value="{esc(em)}">
        <label>6 位數驗證碼</label><input name=code inputmode=numeric pattern='[0-9]{{6}}' required autocomplete=one-time-code>
        <button>登入</button></form></div>"""
        u = c.execute("SELECT * FROM users WHERE email=? AND active=1", (em,)).fetchone()
        if u:
            recent = c.execute("SELECT COUNT(*) n FROM otp WHERE email=? AND created>?", (em, time.time() - 60)).fetchone()["n"]
            daily = c.execute("SELECT COUNT(*) n FROM otp WHERE email=? AND created>?", (em, time.time() - 86400)).fetchone()["n"]
            if recent == 0 and daily < 10:
                code = f"{secrets.randbelow(900000)+100000}"
                c.execute("DELETE FROM otp WHERE email=?", (em,))
                c.execute("INSERT INTO otp VALUES(?,?,?,?,?)", (em, sha(em + code), time.time() + 600, 0, time.time()))
                c.commit()
                try: send_mail(em, "[人脈管理器] 登入驗證碼", f"您的 One-time PIN：{code}\n10 分鐘內有效，單次使用。非本人操作請忽略。")
                except Exception: pass
        return self.send_html(page("驗證", msg + form))

    def login_verify(self, c, f):
        em = str(f.get("email", "")).strip().lower(); code = str(f.get("code", "")).strip()
        r = c.execute("SELECT * FROM otp WHERE email=?", (em,)).fetchone()
        u = c.execute("SELECT * FROM users WHERE email=? AND active=1", (em,)).fetchone()
        ok = r and u and r["expires"] > time.time() and r["attempts"] < 5 and hmac.compare_digest(r["code_hash"], sha(em + code))
        if not ok:
            if r: c.execute("UPDATE otp SET attempts=attempts+1 WHERE email=?", (em,)); c.commit()
            audit(c, em, "login_fail"); c.commit()
            return self.send_html(page("登入", "<div class=card>驗證碼錯誤、過期或嘗試次數過多，請重新寄送。<br><a href=/>回登入</a></div>"), 401)
        c.execute("DELETE FROM otp WHERE email=?", (em,)); c.commit()
        return self.make_session(c, u["id"], "otp")

    def multipart_post(self, c, user, path, raw):
        # minimal multipart parser
        ct = self.headers.get("Content-Type", "")
        m = re.search(r"boundary=(.+)$", ct)
        if not m: return self.send_html("400", 400)
        boundary = m.group(1).strip().strip('"').encode()
        fields, files = {}, {}
        for part in raw.split(b"--" + boundary):
            if b"\r\n\r\n" not in part: continue
            head, data = part.split(b"\r\n\r\n", 1)
            data = data.rstrip(b"\r\n-")
            nm = re.search(rb'name="([^"]+)"', head)
            if not nm: continue
            name = nm.group(1).decode()
            if b"filename=" in head and re.search(rb'filename="[^"]+"', head):
                files[name] = data
            else:
                fields[name] = data.decode("utf-8", "replace")
        if not self.csrf_ok(user, fields): return self.send_html(page("錯誤", "<div class=card>CSRF 驗證失敗</div>", user), 400)
        if user["role"] == "viewer": return self.send_html(page("權限", "<div class=card>唯讀者不可修改。</div>", user), 403)
        if path == "/import-json":
            try: payload = json.loads(files.get("file", b"{}"))
            except Exception: return self.send_html(page("錯誤", "<div class=card>JSON 格式錯誤</div>", user), 400)
            n = 0
            for d in payload.get("contacts", []):
                cid = str(d.get("id") or secrets.token_hex(4))
                cols = ["id", "owner_id"] + FIELDS + ["labels", "source", "created", "updated"]
                vals = [cid, user["id"]] + [str(d.get(x, "") or "") for x in FIELDS] + [json.dumps(d.get("labels", []), ensure_ascii=False), "json-import", ts(), ts()]
                c.execute(f"INSERT OR IGNORE INTO contacts({','.join(cols)}) VALUES({','.join('?'*len(cols))})", vals); n += 1
            audit(c, user["email"], "import_json", "", str(n)); c.commit()
            return self.send_html(page("匯入", f"<div class=card>已處理 {n} 筆（既有 id 不覆蓋）。</div>", user))
        # /save
        cid = fields.get("id") or secrets.token_hex(4)
        vals = {f: fields.get(f, "").strip() for f in FIELDS}
        if vals.get("grade") not in GRADES: vals["grade"] = ""
        if not vals["name"]: return self.send_html(page("錯誤", "<div class=card>姓名必填</div>", user), 400)
        labels = [x.strip() for x in re.split(r"[,，、;；]", fields.get("labels", "")) if x.strip()][:30]
        exists = c.execute("SELECT 1 FROM contacts WHERE owner_id=? AND id=?", (user["id"], cid)).fetchone()
        if exists:
            c.execute(f"UPDATE contacts SET {','.join(f+'=?' for f in FIELDS)},labels=?,updated=? WHERE owner_id=? AND id=?",
                      [vals[f] for f in FIELDS] + [json.dumps(labels, ensure_ascii=False), ts(), user["id"], cid])
            audit(c, user["email"], "update", cid)
        else:
            cols = ["id", "owner_id"] + FIELDS + ["labels", "source", "created", "updated"]
            c.execute(f"INSERT INTO contacts({','.join(cols)}) VALUES({','.join('?'*len(cols))})",
                      [cid, user["id"]] + [vals[f] for f in FIELDS] + [json.dumps(labels, ensure_ascii=False), "manual", ts(), ts()])
            audit(c, user["email"], "create", cid)
            add_interaction(c, user["id"], cid, "認識", now().strftime("%Y-%m-%d"),
                            f"認識於 {vals['met_at']}" if vals.get("met_at") else "名片建檔")
        for key, side in (("photo_front", "front"), ("photo_back", "back")):
            data = files.get(key)
            if data:
                if len(data) > 8_000_000 or data[:3] != b"\xff\xd8\xff":
                    return self.send_html(page("錯誤", "<div class=card>照片須為 JPEG 且 ≤8MB</div>", user), 400)
                os.makedirs(os.path.join(PHOTOS, str(user["id"])), exist_ok=True)
                open(photo_path(user["id"], cid, side), "wb").write(data)
        c.commit(); return self.redirect(f"/c/{cid}")

    def ingest(self, c):
        if not INGEST_TOKEN or not hmac.compare_digest(self.headers.get("X-Ingest-Token", ""), INGEST_TOKEN):
            return self.send_bytes(b'{"error":"unauthorized"}', "application/json", code=401)
        f, _ = self.form()
        em = str(f.get("owner_email", "")).lower()
        u = c.execute("SELECT * FROM users WHERE email=? AND active=1", (em,)).fetchone()
        if not u: return self.send_bytes(b'{"error":"unknown owner"}', "application/json", code=404)
        if u["role"] == "viewer":
            return self.send_bytes(json.dumps({"error": "viewer cannot save", "role": "viewer"}).encode(), "application/json", code=403)
        d = f.get("contact", {})
        cid = str(d.get("id") or secrets.token_hex(4))
        mapping = {"name_alt": "name_alt", "metAt": "met_at", "metVia": "met_via"}
        vals = {}
        for fld in FIELDS:
            vals[fld] = str(d.get(fld, d.get([k for k, v in mapping.items() if v == fld][0], "") if fld in mapping.values() else "") or "")
        existed = c.execute("SELECT * FROM contacts WHERE owner_id=? AND id=?", (u["id"], cid)).fetchone()
        if existed:
            for keep in ("grade", "birthday", "last_contact", "tracking_status", "tracking_note", "next_contact"):
                if not vals.get(keep): vals[keep] = existed[keep] or ""
        if vals.get("grade") not in GRADES: vals["grade"] = vals.get("grade") if vals.get("grade") in GRADES else (existed["grade"] if existed else "")
        cols = ["id", "owner_id"] + FIELDS + ["labels", "source", "created", "updated"]
        c.execute(f"INSERT OR REPLACE INTO contacts({','.join(cols)}) VALUES({','.join('?'*len(cols))})",
                  [cid, u["id"]] + [vals[x] for x in FIELDS] + [json.dumps(d.get("labels", []), ensure_ascii=False), "scanner-ingest",
                   existed["created"] if existed else ts(), ts()])
        if not c.execute("SELECT 1 FROM interactions WHERE owner_id=? AND contact_id=?", (u["id"], cid)).fetchone():
            add_interaction(c, u["id"], cid, "認識", now().strftime("%Y-%m-%d"),
                            f"認識於 {vals['met_at']}" if vals.get("met_at") else "名片建檔")
        import base64
        for key, side in (("image_base64", "front"), ("image_back_base64", "back")):
            if d.get(key):
                data = base64.b64decode(d[key])
                if data[:3] == b"\xff\xd8\xff" and len(data) <= 8_000_000:
                    os.makedirs(os.path.join(PHOTOS, str(u["id"])), exist_ok=True)
                    open(photo_path(u["id"], cid, side), "wb").write(data)
        audit(c, "scanner-ingest", "ingest", cid, em); c.commit()
        return self.send_bytes(json.dumps({"ok": True, "id": cid}).encode(), "application/json")


    def auth_api(self, c):
        """內部帳號 API（掃描器整合第二期）：INGEST_TOKEN 認證，僅供同機服務。
        action=otp_request 寄碼（不洩漏帳號是否存在）；otp_verify 驗碼回 email/role；
        user 查帳號狀態。OTP 規則與網頁登入相同（6 位、10 分鐘、單次、限流）。"""
        if not INGEST_TOKEN or not hmac.compare_digest(self.headers.get("X-Ingest-Token", ""), INGEST_TOKEN):
            return self.send_bytes(b'{"error":"unauthorized"}', "application/json", code=401)
        f, _ = self.form()
        em = str(f.get("email", "")).strip().lower()
        act = f.get("action", "")
        u = c.execute("SELECT * FROM users WHERE email=? AND active=1", (em,)).fetchone()
        if act == "otp_request":
            if u:
                recent = c.execute("SELECT COUNT(*) n FROM otp WHERE email=? AND created>?", (em, time.time() - 60)).fetchone()["n"]
                daily = c.execute("SELECT COUNT(*) n FROM otp WHERE email=? AND created>?", (em, time.time() - 86400)).fetchone()["n"]
                if recent == 0 and daily < 10:
                    code = f"{secrets.randbelow(900000)+100000}"
                    c.execute("DELETE FROM otp WHERE email=?", (em,))
                    c.execute("INSERT INTO otp VALUES(?,?,?,?,?)", (em, sha(em + code), time.time() + 600, 0, time.time()))
                    c.commit()
                    try: send_mail(em, "[名片掃描] 登入驗證碼", f"您的 One-time PIN：{code}\n10 分鐘內有效，單次使用。非本人操作請忽略。")
                    except Exception: pass
            return self.send_bytes(b'{"ok":true}', "application/json")
        if act == "otp_verify":
            code = str(f.get("code", "")).strip()
            r = c.execute("SELECT * FROM otp WHERE email=?", (em,)).fetchone()
            ok = r and u and r["expires"] > time.time() and r["attempts"] < 5 and hmac.compare_digest(r["code_hash"], sha(em + code))
            if not ok:
                if r: c.execute("UPDATE otp SET attempts=attempts+1 WHERE email=?", (em,)); c.commit()
                audit(c, em, "scanner_login_fail"); c.commit()
                return self.send_bytes(b'{"error":"bad code"}', "application/json", code=401)
            c.execute("DELETE FROM otp WHERE email=?", (em,))
            audit(c, em, "scanner_login", "otp"); c.commit()
            return self.send_bytes(json.dumps({"ok": True, "email": em, "role": u["role"]}).encode(), "application/json")
        if act == "user":
            if not u: return self.send_bytes(b'{"error":"unknown"}', "application/json", code=404)
            return self.send_bytes(json.dumps({"ok": True, "email": em, "role": u["role"]}).encode(), "application/json")
        return self.send_bytes(b'{"error":"bad action"}', "application/json", code=400)

    def notify_queue_api(self, c):
        if not INGEST_TOKEN or not hmac.compare_digest(self.headers.get("X-Ingest-Token", ""), INGEST_TOKEN):
            return self.send_bytes(b'{"error":"unauthorized"}', "application/json")
        f, _ = self.form()
        if f.get("action") == "status":
            pend = c.execute("SELECT COUNT(*) FROM notify_queue WHERE sent=0 AND attempts<5").fetchone()[0]
            binds = c.execute("SELECT COUNT(*) FROM bind_codes WHERE expires>?", (time.time(),)).fetchone()[0]
            return self.send_bytes(json.dumps({"pending": pend, "bind_pending": binds}).encode(), "application/json")
        if f.get("action") == "fail":
            for i in f.get("ids", []): c.execute("UPDATE notify_queue SET attempts=attempts+1 WHERE id=? AND sent=0", (int(i),))
            c.commit(); return self.send_bytes(b'{"ok":true}', "application/json")
        if f.get("action") == "enqueue":
            u = c.execute("SELECT * FROM users WHERE email=? AND active=1", (str(f.get("email", "")).lower(),)).fetchone()
            if not u or not u["telegram_chat_id"]: return self.send_bytes(b'{"error":"not bound"}', "application/json")
            cur = c.execute("INSERT INTO notify_queue(user_id,kind,text,created) VALUES(?,?,?,?)",
                            (u["id"], "telegram", str(f.get("text", ""))[:2000], ts()))
            c.commit(); return self.send_bytes(json.dumps({"ok": True, "id": cur.lastrowid}).encode(), "application/json")
        if f.get("action") == "bind-code":
            u = c.execute("SELECT * FROM users WHERE email=? AND active=1", (str(f.get("email", "")).lower(),)).fetchone()
            if not u: return self.send_bytes(b'{"error":"no user"}', "application/json")
            code = f"{secrets.randbelow(900000)+100000}"
            c.execute("DELETE FROM bind_codes WHERE user_id=?", (u["id"],))
            c.execute("INSERT INTO bind_codes VALUES(?,?,?)", (code, u["id"], time.time() + 600)); c.commit()
            return self.send_bytes(json.dumps({"ok": True, "code": code}).encode(), "application/json")
        if f.get("action") == "bind":
            r = c.execute("SELECT * FROM bind_codes WHERE code=? AND expires>?", (str(f.get("code", "")), time.time())).fetchone()
            if not r: return self.send_bytes(b'{"error":"bad code"}', "application/json")
            c.execute("UPDATE users SET telegram_chat_id=? WHERE id=?", (str(f.get("chat_id", "")), r["user_id"]))
            c.execute("DELETE FROM bind_codes WHERE code=?", (str(f.get("code", "")),)); c.commit()
            return self.send_bytes(b'{"ok":true}', "application/json")
        rows = c.execute("SELECT q.*,u.email,u.telegram_chat_id FROM notify_queue q JOIN users u ON u.id=q.user_id WHERE q.sent=0 AND q.attempts<5 ORDER BY q.id LIMIT 50").fetchall()
        if f.get("ack"):
            for i in f["ack"]: c.execute("UPDATE notify_queue SET sent=1 WHERE id=?", (int(i),))
            c.commit()
        return self.send_bytes(json.dumps([dict(r) for r in rows], ensure_ascii=False).encode(), "application/json")

def cron_jobs():
    """每日彙整與到期通知佇列（由 systemd timer 呼叫 --cron）。"""
    init_db(); c = db(); today = now().date()
    for u in c.execute("SELECT * FROM users WHERE active=1").fetchall():
        h = H.__new__(H)
        items = H.due_items(h, c, dict(u))
        if not items: continue
        text = "CRM 追蹤提醒\n" + "\n".join(f"- {d['name']}（{d['company']}）：{why}" for d, why in items)
        try: send_mail(u["email"], "[人脈管理器] CRM 追蹤彙整", text)
        except Exception as e: print("mail fail", u["email"], e)
        if u["telegram_chat_id"]:
            c.execute("INSERT INTO notify_queue(user_id,kind,text,created) VALUES(?,?,?,?)", (u["id"], "telegram", text, ts()))
    c.execute("DELETE FROM contacts WHERE deleted_at IS NOT NULL AND deleted_at < ?", ((now() - timedelta(days=30)).isoformat(),))
    c.commit(); c.close(); print("cron done", today)

if __name__ == "__main__":
    import sys
    if "--cron" in sys.argv:
        cron_jobs()
    else:
        init_db()
        ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
