#!/usr/bin/env python3
"""人脈管理器副機版：多使用者、獨立池、OTP 登入。Python stdlib only."""
import csv, gzip, hashlib, hmac, html, io, json, os, re, secrets, smtplib, sqlite3, subprocess, threading, time, urllib.parse, urllib.request, urllib.error, zipfile
import xml.etree.ElementTree as ET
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
PRODUCT_PRESETS = ["Cover Tape", "TIM 導熱", "ESD 防靜電", "CPO 矽光子", "GaN"]
ATTACH = os.path.join(DATA, "attachments")
ATTACH_EXTS = {"xlsx", "xls", "docx", "doc", "pdf", "txt", "md"}
ATTACH_IMG_EXTS = {"jpg", "jpeg", "png", "gif", "webp", "heic"}
ATTACH_MAX = 5_000_000
ATTACH_CTYPES = {"xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                 "xls": "application/vnd.ms-excel",
                 "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                 "doc": "application/msword", "pdf": "application/pdf",
                 "txt": "text/plain; charset=utf-8", "md": "text/markdown; charset=utf-8"}

def now(): return datetime.now(TZ)
def ts(): return now().isoformat(timespec="seconds")
def esc(s): return html.escape(str(s or ""), quote=True)
def em_text(email):
    # <!--email_off--> 為 Cloudflare 官方停用混淆標記：登入後頁面顯示真實 Email，不被改寫為 [email protected]
    return f"<!--email_off-->{esc(email)}<!--/email_off-->" if email else ""
def em_actions(email):
    if not email: return ""
    q = urllib.parse.quote(email)
    return ("<!--email_off-->"
            f"<a href='mailto:{esc(email)}'>{esc(email)}</a> "
            f"<a class='btn gray' style='padding:2px 8px;font-size:12px' href='mailto:{esc(email)}'>✉ 寄信</a> "
            f"<a class='btn gray' style='padding:2px 8px;font-size:12px' target=_blank rel=noopener "
            f"href='https://outlook.office.com/mail/deeplink/compose?to={q}'>Outlook 網頁版</a> "
            f"<button type=button class=gray style='padding:2px 8px;font-size:12px' data-email=\"{esc(email)}\" "
            "onclick='navigator.clipboard&&navigator.clipboard.writeText(this.dataset.email).then(()=>this.textContent=\"已複製\")'>複製 Email</button>"
            "<!--/email_off-->")
def sha(s): return hashlib.sha256(s.encode()).hexdigest()

def db():
    os.makedirs(PHOTOS, exist_ok=True); os.makedirs(ATTACH, exist_ok=True)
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
    CREATE TABLE IF NOT EXISTS product_tag_defs(id INTEGER PRIMARY KEY, owner_id INTEGER, name TEXT, created TEXT, UNIQUE(owner_id,name));
    CREATE TABLE IF NOT EXISTS attachments(id INTEGER PRIMARY KEY, owner_id INTEGER, contact_id TEXT, interaction_id INTEGER, filename TEXT, stored_name TEXT, size INTEGER, ext TEXT, text TEXT DEFAULT '', extract_status TEXT DEFAULT '', created TEXT, deleted_at TEXT);
    """)
    qcols = [r[1] for r in c.execute("PRAGMA table_info(notify_queue)")]
    if "attempts" not in qcols: c.execute("ALTER TABLE notify_queue ADD COLUMN attempts INTEGER DEFAULT 0")
    cols = [r[1] for r in c.execute("PRAGMA table_info(contacts)")]
    for f in FIELDS:
        if f not in cols: c.execute(f"ALTER TABLE contacts ADD COLUMN {f} TEXT DEFAULT ''")
    if "products" not in cols: c.execute("ALTER TABLE contacts ADD COLUMN products TEXT DEFAULT '[]'")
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
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10) as s:
        s.starttls(); s.login(SMTP_USER, SMTP_PASS); s.send_message(m)

def send_mail_async(to, subject, body):
    threading.Thread(target=lambda: _mail_quiet(to, subject, body), daemon=True).start()
def _mail_quiet(to, subject, body):
    try: send_mail(to, subject, body)
    except Exception: pass
def parse_list(v):
    if isinstance(v, list): return [str(x) for x in v if str(x).strip()]
    try:
        x = json.loads(v or "[]")
        return [str(i) for i in x if str(i).strip()] if isinstance(x, list) else []
    except Exception: return []

def contact_dict(r):
    d = {k: r[k] for k in r.keys()}
    d["labels"] = parse_list(d.get("labels"))
    d["products"] = parse_list(d.get("products"))
    return d

def clean_products(items):
    out = []
    for x in items:
        x = str(x).strip()[:40]
        if x and x not in out: out.append(x)
    return out[:20]

def product_tags(c, owner):
    tags = {}
    for r in c.execute("SELECT products FROM contacts WHERE owner_id=? AND deleted_at IS NULL", (owner,)):
        for t in parse_list(r["products"]): tags[t] = tags.get(t, 0) + 1
    return tags

def ensure_product_tag_defs(c, owner):
    # 每使用者自己的標籤清單；首次存取種入預設五個＋既有聯絡人已用標籤（遷移不破壞）。
    # settings 標記避免使用者刪光後重啟又被種回。
    key = f"product_tags_seeded_{owner}"
    if c.execute("SELECT 1 FROM settings WHERE k=?", (key,)).fetchone(): return
    names = list(PRODUCT_PRESETS)
    for r in c.execute("SELECT products FROM contacts WHERE owner_id=?", (owner,)):
        for t in parse_list(r["products"]):
            if t not in names: names.append(t)
    for t in names:
        c.execute("INSERT OR IGNORE INTO product_tag_defs(owner_id,name,created) VALUES(?,?,?)", (owner, t, ts()))
    c.execute("INSERT OR IGNORE INTO settings(k,v) VALUES(?,?)", (key, ts()))
    c.commit()

def product_tag_names(c, owner):
    ensure_product_tag_defs(c, owner)
    return [r["name"] for r in c.execute(
        "SELECT name FROM product_tag_defs WHERE owner_id=? ORDER BY id", (owner,))]

def register_product_tags(c, owner, names):
    ensure_product_tag_defs(c, owner)
    for t in clean_products(names):
        c.execute("INSERT OR IGNORE INTO product_tag_defs(owner_id,name,created) VALUES(?,?,?)", (owner, t, ts()))

def product_badges(products):
    return "".join(f"<a class=tag style='background:#e0e7ff;text-decoration:none;color:#3730a3' href='/products?tag={urllib.parse.quote(t)}'>{esc(t)}</a>" for t in products)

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


def _xml_texts(data, tag_suffix):
    out = []
    try:
        root = ET.fromstring(data)
        for el in root.iter():
            if el.tag.rsplit("}", 1)[-1] == tag_suffix and el.text:
                out.append(el.text)
    except Exception:
        pass
    return out

def extract_text(ext, data):
    """副機本機萃取文字（不送雲端、無 AI）。回 (text, status)。"""
    try:
        if ext in ("jpg", "jpeg", "png"):
            return "", "圖片附件，未萃取文字"
        if ext in ("txt", "md"):
            for enc in ("utf-8-sig", "cp950", "gb18030"):
                try: return data.decode(enc), "已萃取文字"
                except Exception: continue
            return data.decode("utf-8", "replace"), "已萃取文字（編碼近似）"
        if ext == "docx":
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                root = ET.fromstring(z.read("word/document.xml"))
            paras = []
            for para in root.iter():
                if para.tag.rsplit("}", 1)[-1] == "p":
                    t = "".join(e.text or "" for e in para.iter()
                                if e.tag.rsplit("}", 1)[-1] == "t")
                    if t.strip(): paras.append(t)
            txt = "\n".join(paras)
            return txt, "已萃取文字" if txt else "萃取完成但無文字內容"
        if ext == "xlsx":
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                names = z.namelist()
                shared = []
                if "xl/sharedStrings.xml" in names:
                    root = ET.fromstring(z.read("xl/sharedStrings.xml"))
                    for si in root:
                        shared.append("".join(t.text or "" for t in si.iter()
                                              if t.tag.rsplit("}", 1)[-1] == "t"))
                lines = []
                for name in sorted(n for n in names
                                   if re.match(r"xl/worksheets/sheet\d+\.xml$", n)):
                    root = ET.fromstring(z.read(name))
                    for row in root.iter():
                        if row.tag.rsplit("}", 1)[-1] != "row": continue
                        cells = []
                        for cell in row:
                            if cell.tag.rsplit("}", 1)[-1] != "c": continue
                            t = cell.get("t", "")
                            v = next((e.text for e in cell
                                      if e.tag.rsplit("}", 1)[-1] == "v"), None)
                            if t == "s" and v is not None:
                                try: cells.append(shared[int(v)])
                                except Exception: cells.append("")
                            elif t == "inlineStr":
                                cells.append("".join(e.text or "" for e in cell.iter()
                                                     if e.tag.rsplit("}", 1)[-1] == "t"))
                            else:
                                cells.append(v or "")
                        if any(cells): lines.append("\t".join(cells))
            txt = "\n".join(lines)
            return txt, "已萃取文字" if txt else "萃取完成但無文字內容"
        if ext == "pdf":
            try:
                r = subprocess.run(["pdftotext", "-layout", "-", "-"], input=data,
                                   capture_output=True, timeout=60)
                if r.returncode == 0:
                    txt = r.stdout.decode("utf-8", "replace").strip()
                    return txt, "已萃取文字" if txt else "萃取完成但無文字內容（可能為掃描影像 PDF）"
            except Exception:
                pass
            return "", "萃取失敗：pdftotext 無法解析"
        if ext in ("doc", "xls"):
            # 舊 OLE 二進位格式無函式庫：UTF-16LE 可讀片段粗萃取，明示為部分結果
            raw = data.decode("utf-16le", "ignore")
            runs = re.findall(r"[\u4e00-\u9fff\u3400-\u4dbfA-Za-z0-9 ,.，。、：；（）()\-_/]{4,}", raw)
            txt = "\n".join(r.strip() for r in runs if len(r.strip()) >= 4)
            return txt[:200000], "舊格式粗萃取（部分文字，建議轉存 docx/xlsx 後重傳）"
        return "", "不支援的格式，未萃取"
    except Exception as e:
        return "", f"萃取失敗：{type(e).__name__}"

def clean_filename(fn):
    fn = os.path.basename(str(fn or "").replace("\\", "/")).strip()
    fn = re.sub(r"[\x00-\x1f<>:\"/?*|]", "_", fn)[:120]
    return fn or "attachment"

def save_attachments(c, user, cid, iid, files):
    """files: [(filename, data)]；先全驗證＋萃取，蒸餾後只保留文字，原檔不落盤。
    任一檔超限/格式不支援/無文字可保留 → 回錯誤訊息且不寫入任何附件。"""
    checked = []
    for fn, data in files:
        fn = clean_filename(fn)
        ext = fn.rsplit(".", 1)[-1].lower() if "." in fn else ""
        if ext in ATTACH_IMG_EXTS:
            return f"附件「{fn}」為圖片：蒸餾後只保留文字，圖片無文字可保留，不接受上傳（請改傳 Excel/Word/PDF/txt/md）"
        if ext not in ATTACH_EXTS:
            return f"附件「{fn}」格式不支援（限 xlsx/xls/docx/doc/pdf/txt/md）"
        if len(data) > ATTACH_MAX:
            return f"附件「{fn}」超過 5MB 上限（{len(data)/1000000:.1f}MB）"
        if not data:
            return f"附件「{fn}」為空檔"
        text, status = extract_text(ext, data)
        if not text.strip():
            return f"附件「{fn}」{status}：無文字可保留，原檔不保存，請確認檔案內容後重傳"
        checked.append((fn, ext, len(data), text, status + "；原檔已刪除，只保留文字"))
    for fn, ext, size, text, status in checked:
        c.execute("INSERT INTO attachments(owner_id,contact_id,interaction_id,filename,stored_name,size,ext,text,extract_status,created)"
                  " VALUES(?,?,?,?,?,?,?,?,?,?)",
                  (user["id"], cid, iid, fn, "", size, ext, text[:1000000], status, ts()))
        audit(c, user["email"], "attachment_add", cid, f"interaction={iid} file={fn} size={size} status={status}")
    return None

def parse_multipart(raw, ctype):
    """回 (fields dict, files [(field, filename, data)])；正確處理 binary 結尾。"""
    m = re.search(r"boundary=(.+)$", ctype or "")
    if not m: return {}, []
    boundary = m.group(1).strip().strip('"').encode()
    fields, files = {}, []
    for part in raw.split(b"--" + boundary):
        if part in (b"", b"--", b"--\r\n", b"\r\n"): continue
        if part.startswith(b"\r\n"): part = part[2:]
        if part.endswith(b"--"): part = part[:-2]
        if part.endswith(b"\r\n"): part = part[:-2]
        if b"\r\n\r\n" not in part: continue
        head, data = part.split(b"\r\n\r\n", 1)
        nm = re.search(rb'name="([^"]+)"', head)
        if not nm: continue
        name = nm.group(1).decode("utf-8", "replace")
        fm = re.search(rb'filename="([^"]*)"', head)
        if fm is not None:
            if fm.group(1):
                files.append((name, fm.group(1).decode("utf-8", "replace"), data))
        else:
            fields[name] = data.decode("utf-8", "replace")
    return fields, files

def fmt_size(n):
    n = int(n or 0)
    return f"{n/1048576:.1f} MB" if n >= 1048576 else (f"{n/1024:.0f} KB" if n >= 1024 else f"{n} B")

def photo_path(owner, cid, side):
    return os.path.join(PHOTOS, str(owner), f"{cid}-{side}.jpg")

def has_photo(owner, cid, side):
    return os.path.exists(photo_path(owner, cid, side))

THUMBS = os.path.join(DATA, "thumbs")
def thumb_path(owner, cid, side):
    src = photo_path(owner, cid, side)
    d = os.path.join(THUMBS, str(owner)); os.makedirs(d, exist_ok=True)
    dst = os.path.join(d, f"{cid}-{side}.jpg")
    if os.path.exists(dst) and os.path.getmtime(dst) >= os.path.getmtime(src):
        return dst
    try:
        from PIL import Image
        im = Image.open(src).convert("RGB"); im.thumbnail((192, 192))
        im.save(dst, "JPEG", quality=72)
        return dst
    except Exception:
        return src

CSS = """*{box-sizing:border-box}body{font-family:-apple-system,'PingFang TC','Microsoft JhengHei',sans-serif;margin:0;background:#f4f6f8;color:#1c2733;font-size:16px}
header{background:#1e3a8a;color:#fff;padding:10px 16px;display:flex;gap:8px 16px;align-items:center;flex-wrap:wrap}
header a{color:#fff;text-decoration:none;white-space:nowrap;padding:4px 2px}
header a.active{font-weight:bold;border-bottom:3px solid #fbbf24}
header .who{margin-left:auto;color:#bfdbfe;font-size:13px;overflow-wrap:anywhere}main{max-width:1180px;margin:0 auto;padding:16px}
.card{overflow-x:auto}
.card{background:#fff;border-radius:10px;padding:14px;margin:10px 0;box-shadow:0 1px 3px rgba(0,0,0,.08)}
input,select,textarea{width:100%;padding:9px;border:1px solid #cbd5e1;border-radius:8px;margin:4px 0 10px;font-size:16px}
button,.btn{background:#2563eb;color:#fff;border:0;padding:9px 16px;border-radius:8px;cursor:pointer;text-decoration:none;display:inline-block;font-size:15px}
button.gray,.btn.gray{background:#64748b}button.red{background:#b91c1c}
table{width:100%;border-collapse:collapse}td,th{padding:7px;border-bottom:1px solid #e5e7eb;text-align:left;vertical-align:top}
.mut{color:#64748b;font-size:13px}.tag{background:#dbeafe;border-radius:99px;padding:2px 9px;font-size:12px;margin-right:4px}
.row{display:flex;gap:10px;flex-wrap:wrap}.row>*{flex:1;min-width:150px}
img.cardimg{max-width:100%;border-radius:8px;cursor:zoom-in}
#zoom{position:fixed;inset:0;background:rgba(0,0,0,.92);display:none;overflow:hidden;z-index:9}
#zoom img{position:absolute;transform-origin:0 0;max-width:none}
@media(max-width:640px){body{font-size:15px}td,th{padding:5px}header{gap:4px 10px;padding:8px 10px}header .who{margin-left:0;width:100%}main{padding:10px}}"""

NAV_ITEMS = [("/today", "今日待辦"), ("/", "聯絡人"), ("/products", "產品"),
             ("/scan", "掃描名片"), ("/map", "地圖"), ("/crm", "CRM"),
             ("/interviews", "訪談紀錄"), ("/trash", "回收站"), ("/admin", "管理")]
NAV_ACTIVE_BY_TITLE = {"今日待辦": "/today", "聯絡人": "/", "編輯": "/", "產品標籤": "/products",
                       "掃描名片": "/scan", "人脈地圖": "/map", "CRM": "/crm", "訪談紀錄": "/interviews",
                       "回收站": "/trash", "管理": "/admin", "稽核": "/admin"}

def nav_items(user):
    return [(h, t) for h, t in NAV_ITEMS
            if not (h == "/scan" and user["role"] == "viewer")
            and not (h == "/admin" and user["role"] != "admin")]

def nav_html(user, active=""):
    links = "".join(
        f'<a href="{h}"{" class=active aria-current=page" if h == active else ""}>{t}</a>'
        for h, t in nav_items(user))
    return (f"<b>人脈管理器</b>{links}"
            f"<span class=who>{em_text(user['email'])}（{ROLES.get(user['role'], user['role'])}）</span>"
            f'<form method="post" action="/logout" style="display:inline">'
            f'<input type="hidden" name="csrf" value="{esc(user["_csrf"])}">'
            f'<button class="gray">登出</button></form>')

def page(title, body, user=None, active=None):
    if active is None:
        active = NAV_ACTIVE_BY_TITLE.get(title, "/products" if str(title).startswith("產品 ") else "")
    nav = nav_html(user, active) if user else "<b>人脈管理器</b>"
    return f"<!doctype html><html lang=zh-Hant><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>{esc(title)}</title><style>{CSS}</style></head><body><header>{nav}</header><main>{body}</main></body></html>"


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
.mapbelow{max-width:1180px;margin:0 auto;padding:14px}
@media(max-width:640px){#chips{max-height:13dvh}.mappanel{padding:5px 6px;gap:4px}button,.btn{padding:6px 9px;font-size:13px}.mapbar{top:6px;left:6px;right:6px}}
</style>
<div class=mapwrap id=mapwrap>
<svg id=svg></svg>
<div class=mapbar>
<div class=mappanel><b>人脈地圖</b><span class=mut>__COUNT__ 人 · __ECOUNT__ 關聯</span>
__PHOTO_BTN____ALL_BTN__
<button class=gray id=zin>＋</button><button class=gray id=zout>－</button><button class=gray id=zfit>適配全圖</button><button class=gray id=zreset>重設</button><button class=gray id=zfull>全螢幕</button>
<label class=mut>聚焦 <select id=focus><option value=''>全部人脈</option></select></label>
<label class=mut>產品 <select id=prodfilter><option value=''>全部產品</option></select></label>
<span id=exportbox><a class='btn gray' id=exp-png href='/map/export/png'>匯出 PNG</a>
<a class='btn gray' id=exp-svg href='/map/export/svg'>SVG</a>
<a class='btn gray' id=exp-html href='/map/export/html'>互動 HTML</a>
<label class=mut><input type=checkbox id=exp-anon style='width:auto'> 去識別</label></span>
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
const CSRF='__CSRF__',MYOWNER=__OWNER__,TODAY='__TODAY__',CANWRITE=__CANWRITE__,ALLQ='__ALLQ__';
let prodFilter='__PRODUCTQ__';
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
  ns.forEach(n=>{minx=Math.min(minx,n.x-n.r);maxx=Math.max(maxx,n.x+n.r);miny=Math.min(miny,n.y-n.r);maxy=Math.max(maxy,n.y+n.r+32)});
  const mg=Math.min(60,Math.max(24,Math.min(VW,VH)*0.07));
  const s=Math.min(3,(VW-2*mg)/Math.max(maxx-minx,1),(VH-TOPRES-2*mg)/Math.max(maxy-miny,1));
  // 橫向展開：高度限制塞框時把 x 拉開用滿滿版寬度（只拉位置、不變形節點），避免擠中央
  const sx=Math.max(1,Math.min(2.0,(VW-2*mg)/Math.max((maxx-minx)*s,1)));
  const ccx=(minx+maxx)/2;
  const oy0=TOPRES+(VH-TOPRES-(maxy-miny)*s)/2-miny*s;
  ns.forEach(n=>{n.x=VW/2+(n.x-ccx)*s*sx;n.y=n.y*s+oy0});
  const clampAll=()=>ns.forEach(n=>{const mx=Math.max(n.r+20,effR(n)+4);
      n.x=Math.max(mx,Math.min(VW-mx,n.x));
      n.y=Math.max(TOPRES+n.r+8,Math.min(VH-n.r-(MOBILE?76:44),n.y))});
  for(let k=0;k<8;k++){collide(ns,null,30);clampAll()}
  collide(ns,null,60);clampAll();collide(ns,null,30);clampAll();
  return ns;
}
// 碰撞避讓：節點＋標籤不重疊；不同群組再加 crossGap 間隙（bounding box 零重疊）
function effR(n){return Math.max(n.r+18,Math.min(String(n.name||'').length,9)*7.5,Math.min(String(n.company||'').length,8)*5)}
// 節點 bounding box：圓＋姓名標籤（標籤在圓下方）
function nodeBox(n){
  const hw=Math.max(n.r,Math.min(String(n.name||'').length,9)*(MOBILE?9:6)+(n.grade?16:0));
  return {x1:n.x-hw,x2:n.x+hw,y1:n.y-n.r-4,y2:n.y+n.r+(MOBILE?26:20)};
}
// 群組 bounding box：同群組全部節點 box 聯集（「我」不計）
function groupBoxes(ns){
  const map={};
  ns.forEach(n=>{if(n.me)return;const k=n.grp||grpKey(n);const b=nodeBox(n);
    const g=map[k]||(map[k]={key:k,members:[],x1:1e9,y1:1e9,x2:-1e9,y2:-1e9});
    g.members.push(n);
    g.x1=Math.min(g.x1,b.x1);g.y1=Math.min(g.y1,b.y1);
    g.x2=Math.max(g.x2,b.x2);g.y2=Math.max(g.y2,b.y2)});
  return Object.values(map);
}
// 群組級碰撞：不同群組 bbox 保持最小間隙，整簇推開；拖曳中的群組（pinned 所在）不動、對方退讓
function groupCollide(ns,pinned){
  const gap=Math.min(28,crossGap()*0.5),gs=groupBoxes(ns);let moved=0;
  for(let i=0;i<gs.length;i++)for(let j=i+1;j<gs.length;j++){const A=gs[i],B=gs[j];
    const ox=Math.min(A.x2,B.x2)-Math.max(A.x1,B.x1)+gap;
    const oy=Math.min(A.y2,B.y2)-Math.max(A.y1,B.y1)+gap;
    if(ox<=0||oy<=0)continue;
    const aPin=pinned&&A.members.includes(pinned),bPin=pinned&&B.members.includes(pinned);
    if(aPin&&bPin)continue;
    let dx=0,dy=0;
    if(ox<oy)dx=((A.x1+A.x2)<(B.x1+B.x2)?-1:1)*ox;
    else dy=((A.y1+A.y2)<(B.y1+B.y2)?-1:1)*oy;
    const aShare=aPin?0:(bPin?1:0.5),bShare=bPin?0:(aPin?1:0.5);
    A.members.forEach(n=>{if(n!==pinned){n.x+=dx*aShare;n.y+=dy*aShare}});
    B.members.forEach(n=>{if(n!==pinned){n.x-=dx*bShare;n.y-=dy*bShare}});
    moved++}
  return moved;
}
function clampNodes(ns,pinned){
  ns.forEach(n=>{if(n===pinned)return;const mx=Math.max(n.r+20,effR(n)+4);
    n.x=Math.max(mx,Math.min(VW-mx,n.x));
    n.y=Math.max(TOPRES+n.r+8,Math.min(VH-n.r-(MOBILE?76:44),n.y))});
}
function collide(ns,pinned,rounds,clamp){
  const pairPass=()=>{let moved=0;
    for(let i=0;i<ns.length;i++)for(let j=i+1;j<ns.length;j++){const a=ns[i],b=ns[j];
      let dx=b.x-a.x,dy=b.y-a.y,d=Math.sqrt(dx*dx+dy*dy),min=effR(a)+effR(b)+34+((a.grp||grpKey(a))===(b.grp||grpKey(b))?0:crossGap());
      if(d<min){if(d<0.01){dx=(i-j)||1;dy=1;d=Math.sqrt(dx*dx+dy*dy)}
        const push=min-d,ux=dx/d,uy=dy/d;
        const aShare=a===pinned?0:(b===pinned?1:0.5),bShare=b===pinned?0:(a===pinned?1:0.5);
        a.x-=ux*push*aShare;a.y-=uy*push*aShare;
        b.x+=ux*push*bShare;b.y+=uy*push*bShare
        moved++}}
    return moved};
  for(let k=0;k<rounds;k++){
    let moved=pairPass();
    moved+=groupCollide(ns,pinned);
    moved+=pairPass();
    if(clamp){clampNodes(ns,pinned);moved+=pairPass()}
    if(!moved)break}
  return ns;
}
// 群組標籤 pill 放置：bbox 與所有節點/姓名/其他 pill 零重疊搜尋；無零重疊位時取最小重疊
// 跟隨性：錨點＝簇質心 x＋簇頂上方；評分含與錨點/前幀距離，拖曳時平滑跟隨不跳位；縮放/平移同 SVG transform 同步
let pillCache={};
function placeGroupLabels(){
  const groups={};
  nodes.forEach(n=>{if(!n.me&&!n.external&&n.company){(groups[n.company]=groups[n.company]||[]).push(n)}});
  const fs=12,lh=fs+10,placed=[];
  const boxes=nodes.map(nodeBox);
  const score=(x,y,w)=>{
    let sc=0;const x1=x-w/2-4,x2=x+w/2+4,y1=y-lh/2-4,y2=y+lh/2+4;
    for(const b of boxes){const ox=Math.min(x2,b.x2)-Math.max(x1,b.x1),oy=Math.min(y2,b.y2)-Math.max(y1,b.y1);
      if(ox>0&&oy>0)sc+=ox*oy}
    for(const q of placed){const ox=Math.min(x2,q.x+q.w/2+6)-Math.max(x1,q.x-q.w/2-6),
      oy=Math.min(y2,q.y+lh/2+6)-Math.max(y1,q.y-lh/2-6);
      if(ox>0&&oy>0)sc+=ox*oy*2}
    return sc};
  Object.keys(groups).sort().forEach(co=>{
    const ms=groups[co];
    const cx=ms.reduce((a,n)=>a+n.x,0)/ms.length;
    const top=Math.min(...ms.map(n=>n.y-n.r));
    const text=String(co).slice(0,14)+(ms.length>1?' · '+ms.length+'人':'');
    const w=Math.max(56,text.length*(fs*0.95)+18);
    const ax=Math.max(w/2+4,Math.min(VW-w/2-4,cx));
    const ay=Math.max(TOPRES+lh/2+4,Math.min(VH-lh/2-4,top-lh/2-10));
    const prev=pillCache[co];
    const obj=(x,y,sc)=>sc*20+Math.hypot(x-ax,y-ay)*4+(prev?Math.hypot(x-prev.x,y-prev.y)*14:0);
    let best={x:ax,y:ay,sc:score(ax,ay,w)};
    best.obj=obj(best.x,best.y,best.sc);
    if(prev){const px=Math.max(w/2+4,Math.min(VW-w/2-4,prev.x)),
      py=Math.max(TOPRES+lh/2+4,Math.min(VH-lh/2-4,prev.y)),psc=score(px,py,w);
      if(psc===0&&(best.sc>0||obj(px,py,0)<best.obj))best={x:px,y:py,sc:0,obj:obj(px,py,0)}}
    // 錨點/前幀已零重疊且貼近錨點時直接採用（拖曳每幀免全域搜尋、跟隨不滯後）
    if(best.sc===0&&Math.hypot(best.x-ax,best.y-ay)<70){
      pillCache[co]={x:best.x,y:best.y};
      placed.push({company:co,text,x:best.x,y:best.y,w,h:lh,fs,overlap:0,
                   anchorX:ax,anchorY:ay,centroidX:cx});
      return;
    }
    const cands=[[ax,ay]];
    if(prev)cands.push([Math.max(w/2+4,Math.min(VW-w/2-4,prev.x)),
                         Math.max(TOPRES+lh/2+4,Math.min(VH-lh/2-4,prev.y))]);
    const grid=[],R=Math.max(240,Math.min(VW,VH)*0.42);
    for(let y=TOPRES+lh/2+4;y<=VH-lh/2-4;y+=lh)
      for(let x=w/2+4;x<=VW-w/2-4;x+=36){
        const da=Math.hypot(x-ax,y-ay),dp=prev?Math.hypot(x-prev.x,y-prev.y):0;
        if(da>R&&dp>R)continue; // 不與群組分離過遠；半徑內無零重疊位時下方全域兜底
        grid.push([da*4+dp*14,x,y])}
    grid.sort((a,b)=>a[0]-b[0]);
    grid.slice(0,260).forEach(g=>cands.push([g[1],g[2]]));
    for(const [x,y] of cands){
      const sc=score(x,y,w),o=obj(x,y,sc);
      // 零重疊優先；同為零重疊或同為重疊時取跟隨評分最佳（近錨點＋近前幀）
      if((sc===0&&best.sc>0)||((sc===0)===(best.sc===0)&&o<best.obj))
        best={x,y,sc,obj:o};
    }
    if(best.sc>0){
      const far=[];
      for(let y=TOPRES+lh/2+4;y<=VH-lh/2-4;y+=lh)
        for(let x=w/2+4;x<=VW-w/2-4;x+=36)
          far.push([Math.hypot(x-ax,y-ay),x,y]);
      far.sort((a,b)=>a[0]-b[0]);
      for(const [,x,y] of far.slice(0,400)){
        const sc=score(x,y,w),o=obj(x,y,sc);
        if(sc===0&&o<best.obj||sc>0&&best.sc>0&&o<best.obj)best={x,y,sc,obj:o};
        if(best.sc===0&&Math.hypot(x-ax,y-ay)>Math.hypot(best.x-ax,best.y-ay)+120)break;
      }
    }
    pillCache[co]={x:best.x,y:best.y};
    placed.push({company:co,text,x:best.x,y:best.y,w,h:lh,fs,overlap:best.sc,
                 anchorX:ax,anchorY:ay,centroidX:cx});
  });
  return placed;
}
function visibleGraph(){
  let ns=[ME].concat(N0.map(n=>Object.assign({},n)));
  let es=E0.filter(e=>e.kinds.some(k=>enabled[k]));
  if(prodFilter){const keep=new Set(['__me__']);
    ns.forEach(n=>{if((n.products||[]).includes(prodFilter))keep.add(n.id)});
    ns=ns.filter(n=>keep.has(n.id));es=es.filter(e=>keep.has(e.a)&&keep.has(e.b))}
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
function rebuild(){pillCache={};const g=visibleGraph();nodes=g.ns;edges=g.es;by={};nodes.forEach(n=>by[n.id]=n);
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
    else if(n.external){inner=`<circle cx='${n.x}' cy='${n.y}' r='12' fill='#fffdf8' stroke='#7c3aed' stroke-dasharray='4 3' stroke-width='2'/>`}
    else{inner=`<circle cx='${n.x}' cy='${n.y}' r='${n.r}' fill='${ringColor(n)}' stroke='${selected===n.id?'#111':'#fff'}' stroke-width='${selected===n.id?3.5:1.5}'/>`}
    const labOn=showLabels&&(nodes.length<=60||selected===n.id||neigh.has(n.id)||(n.deg||0)>=4);
    const label=labOn
      ?`<text x='${n.x}' y='${n.y+n.r+15}' text-anchor='middle' font-size='${MOBILE?18:11}' fill='#1c2733' style='paint-order:stroke;stroke:#fffdf8;stroke-width:3'>${escJ(String(n.name||'').slice(0,9)+(n.grade?' ['+n.grade+']':''))}</text>`:'';
    s+=`<g data-id='${escJ(n.id)}' opacity='${dim?0.25:1}' style='cursor:grab'>${inner}${label}<title>${escJ(n.company||'')}</title></g>`});
  // 群組標籤：每公司一枚 pill（公司名稱＋人數），placeGroupLabels 保證與節點/姓名/其他 pill 零重疊
  if(showLabels){
    placeGroupLabels().forEach(q=>{
      s+=`<g class=grouplabel data-company='${escJ(q.company)}' pointer-events='none'><rect x='${q.x-q.w/2}' y='${q.y-q.h/2}' width='${q.w}' height='${q.h}' rx='${q.h/2}' fill='#1e3a8a' opacity='0.92'/><text x='${q.x}' y='${q.y+q.fs*0.36}' text-anchor='middle' font-size='${q.fs}' font-weight='bold' fill='#fff'>${escJ(q.text)}</text></g>`;
    });
  }
  svg.innerHTML=`<g transform='translate(${ox},${oy}) scale(${scale})'>${s}</g>`;
  svg.querySelectorAll('g[data-id]').forEach(g=>{g.addEventListener('pointerdown',ev=>startDrag(ev,by[g.dataset.id]))});
}
function showMapPhotos(btn){const n=by[btn.dataset.pid];if(!n)return;btn.style.display='none';
  let h='';
  if(n.front)h+=`<div style='flex:1;min-width:240px'><p class=mut>正面（點按放大）</p><img src='/photo/${n.owner}/${escJ(n.id)}/front' style='width:100%;border-radius:8px;cursor:zoom-in' onclick='this.style.transform=this.style.transform?"":"scale(1.8)";this.style.transition="transform .2s"'></div>`;
  if(n.back)h+=`<div style='flex:1;min-width:240px'><p class=mut>背面（點按放大）</p><img src='/photo/${n.owner}/${escJ(n.id)}/back' style='width:100%;border-radius:8px;cursor:zoom-in' onclick='this.style.transform=this.style.transform?"":"scale(1.8)";this.style.transition="transform .2s"'></div>`;
  btn.nextElementSibling.innerHTML=h}
function showPop(n){
  if(n.me||n.external){document.getElementById('selinfo').textContent=n.me?'我（登入者）':(n.name+'（外部介紹人，未建檔）');return}
  let ph=(n.front||n.back)
    ?`<div><button class=gray data-pid='${escJ(n.id)}' onclick='showMapPhotos(this)'>顯示照片</button><div style='display:flex;gap:12px;flex-wrap:wrap'></div></div>`
    :'<p class=mut>尚無名片照片</p>';
  const rel=edges.filter(e=>e.a===n.id||e.b===n.id).sort((x,y)=>y.weight-x.weight)
    .map(e=>{const o=by[e.a===n.id?e.b:e.a];return o?escJ(o.name)+'：'+escJ(e.reasons.join('；')):''}).filter(Boolean).join('<br>');
  document.getElementById('popbody').innerHTML=
   `<div style='display:flex;justify-content:space-between;align-items:start'><div><h3 style='margin:0'>${escJ(n.name)}</h3>
    <p class=mut style='margin:4px 0'>${escJ(n.company)} ${escJ(n.title)}${n.grade?' · '+escJ(n.grade)+' 級':''}</p>
    <p style='margin:4px 0'>${escJ(n.mobile||n.phone)} ${escJ(n.email)}</p>
    <p style='margin:4px 0'>${(n.products||[]).map(t=>`<a class=tag style='background:#e0e7ff;color:#3730a3;text-decoration:none' href='/products?tag=${encodeURIComponent(t)}'>${escJ(t)}</a>`).join('')}</p></div>
    <button class=gray onclick='document.getElementById("pop").style.display="none"'>✕</button></div>
    <div style='display:flex;gap:12px;flex-wrap:wrap'>${ph}</div>
    <p class=mut>${rel}</p>
    <p><a class=btn href='/c/${n.id}?owner=${n.owner}'>進詳情</a></p>
    ${(CANWRITE&&n.owner===MYOWNER)?`<details><summary class=mut style='cursor:pointer'>✎ 記一筆</summary>
    <form method=post action=/interaction/save>
    <input type=hidden name=csrf value='${CSRF}'><input type=hidden name=contact_id value='${escJ(n.id)}'>
    <input type=hidden name=date value='${TODAY}'><input type=hidden name=return_to value='/map'>
    <div class=row><select name=type><option>拜訪</option><option>電話</option><option>郵件</option><option>展會</option><option>認識</option><option>其他</option></select>
    <input name=content placeholder='一句話紀錄' required></div>
    <div class=row><input name=next_step placeholder='下一步（選填）'><input type=date name=next_date></div>
    <button>記錄</button></form></details>`:''}`;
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
  // 簇心斥力（拖曳中同 layoutGraph）：不同群組質心太近整簇推開，維持簇間間隙
  const gmap={};nodes.forEach(n=>{if(n.me)return;const k=n.grp||grpKey(n);(gmap[k]=gmap[k]||[]).push(n)});
  const gks=Object.keys(gmap),cen={};
  gks.forEach(k=>{let x=0,y=0;gmap[k].forEach(n=>{x+=n.x;y+=n.y});
    cen[k]={x:x/gmap[k].length,y:y/gmap[k].length,r:75+Math.sqrt(gmap[k].length)*58}});
  for(let i=0;i<gks.length;i++)for(let j=i+1;j<gks.length;j++){
    const A=cen[gks[i]],B=cen[gks[j]];
    let dx=A.x-B.x,dy=A.y-B.y,d=Math.sqrt(dx*dx+dy*dy)||1,want=A.r+B.r+crossGap();
    if(d<want){const f=(want-d)*0.012,ux=dx/d,uy=dy/d;
      gmap[gks[i]].forEach(n=>{n.vx=(n.vx||0)+ux*f;n.vy=(n.vy||0)+uy*f});
      gmap[gks[j]].forEach(n=>{n.vx=(n.vx||0)-ux*f;n.vy=(n.vy||0)-uy*f})}}
  let energy=0;
  nodes.forEach(n=>{if(n===pinned){n.vx=0;n.vy=0;return}
    n.vx=((n.vx||0)+(cx-n.x)*0.002)*0.72;n.vy=((n.vy||0)+(cy-n.y)*0.002)*0.72;
    const mx=Math.max(-14,Math.min(14,n.vx)),my=Math.max(-14,Math.min(14,n.vy));
    n.x+=mx;n.y+=my;energy+=Math.abs(mx)+Math.abs(my)});
  collide(nodes,pinned,10,true);
  draw();
  return energy;
}
function runSim(pinned,untilStable){
  if(simRAF)cancelAnimationFrame(simRAF);
  let frames=0;
  const step=()=>{const en=simTick(pinned);frames++;
    if(untilStable&&en<0.5||frames>240){simRAF=null;collide(nodes,null,300,true);draw();return}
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
    collide(nodes,dragNode,10,true);draw();return}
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
const prodSel=document.getElementById('prodfilter');
[...new Set(N0.flatMap(n=>n.products||[]))].sort().forEach(t=>{
  const o=document.createElement('option');o.value=t;o.textContent=t;prodSel.appendChild(o)});
if(prodFilter)prodSel.value=prodFilter;
function updExport(){const anon=document.getElementById('exp-anon').checked;
  ['png','svg','html'].forEach(k=>{const qs=[];
    if(anon)qs.push('anon=1');if(prodFilter)qs.push('product='+encodeURIComponent(prodFilter));
    if(ALLQ)qs.push('all=1');
    document.getElementById('exp-'+k).href='/map/export/'+k+(qs.length?'?'+qs.join('&'):'')})}
prodSel.onchange=()=>{prodFilter=prodSel.value;updExport();rebuild()};
document.getElementById('exp-anon').onchange=updExport;updExport();
if(!CANWRITE)document.getElementById('exportbox').style.display='none';
setHdr();fitSize();rebuild();
let rszT=null;
function onResize(){clearTimeout(rszT);rszT=setTimeout(()=>{setHdr();fitSize();rebuild()},200)}
addEventListener('resize',onResize);
addEventListener('orientationchange',onResize);
document.addEventListener('fullscreenchange',onResize);
globalThis.__mapTest={layoutGraph,collide,simTick,fitSize,placeGroupLabels,groupBoxes,nodeBox,grpKey,get nodes(){return nodes},get edges(){return edges},rebuild,
  get VW(){return VW},get VH(){return VH}};
</script>
"""

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def _gzip(self, b, ctype):
        if len(b) > 1024 and "gzip" in self.headers.get("Accept-Encoding", "") and \
           ctype.split(";")[0] in ("text/html", "application/json", "text/plain", "text/csv", "image/svg+xml"):
            return gzip.compress(b, 6), True
        return b, False
    def send_html(self, body, code=200, headers=None):
        b, gz = self._gzip(body.encode(), "text/html")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if gz: self.send_header("Content-Encoding", "gzip")
        self.send_header("Vary", "Accept-Encoding")
        self.send_header("Cache-Control", "private, no-cache")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
        for k, v in (headers or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)
    def send_bytes(self, b, ctype, filename=None, code=200, cache=None, etag=None):
        if etag and self.headers.get("If-None-Match") == etag:
            self.send_response(304); self.send_header("ETag", etag)
            if cache: self.send_header("Cache-Control", cache)
            self.send_header("Content-Length", "0"); self.end_headers(); return
        b, gz = self._gzip(b, ctype)
        self.send_response(code); self.send_header("Content-Type", ctype)
        if gz: self.send_header("Content-Encoding", "gzip")
        self.send_header("Vary", "Accept-Encoding")
        if cache: self.send_header("Cache-Control", cache)
        if etag: self.send_header("ETag", etag)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if filename: self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{urllib.parse.quote(filename)}")
        self.end_headers(); self.wfile.write(b)
    def redirect(self, to, headers=None):
        self.send_response(303); self.send_header("Location", to); self.send_header("Content-Length", "0")
        for k, v in (headers or {}).items(): self.send_header(k, v)
        self.end_headers()
    def form(self):
        n = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(min(n, 70_000_000))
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
        if path == "/today": return self.today_page(c, user)
        if path == "/products": return self.products_page(c, user, q)
        if path.startswith("/map/export/"): return self.map_export(c, user, path[12:], q)
        if path == "/new": return self.edit_page(c, user, None)
        if path.startswith("/c/"): return self.detail_page(c, user, path[3:], int(q["owner"]) if q.get("owner","").isdigit() and user["role"]=="admin" else None)
        if path.startswith("/edit/"): return self.edit_page(c, user, path[6:])
        if path.startswith("/photo/") or path.startswith("/thumb/"):
            _, _, owner, cid, side = path.split("/")
            owner = int(owner)
            if owner != user["id"] and user["role"] != "admin": return self.send_html("forbidden", 403)
            p = photo_path(owner, cid, side)
            if not os.path.exists(p): return self.send_html("not found", 404)
            if owner != user["id"]:
                audit(c, user["email"], "cross_pool_photo", cid, f"owner={owner}"); c.commit()
            if path.startswith("/thumb/"): p = thumb_path(owner, cid, side)
            st = os.stat(p); etag = f'"{int(st.st_mtime)}-{st.st_size}"'
            return self.send_bytes(open(p, "rb").read(), "image/jpeg",
                                   cache="private, max-age=86400", etag=etag)
        if path.startswith("/attachment/"):
            return self.attachment_download(c, user, path[12:])
        if path == "/scan": return self.scan_page(c, user, q)
        if path.startswith("/scan-api/"): return self.scan_proxy(c, user, path[10:], None)
        if path == "/trash": return self.trash_page(c, user)
        if path == "/map": return self.map_page(c, user, q)
        if path == "/crm": return self.crm_page(c, user)
        if path == "/interviews": return self.interviews_page(c, user, q)
        if path == "/admin": return self.admin_page(c, user, q)
        if path == "/audit": return self.audit_page(c, user)
        if path.startswith("/export/"): return self.export(c, user, path[8:], q)
        return self.send_html(page("404", "<div class=card>找不到頁面</div>", user), 404)


    def attachment_download(self, c, user, aid_s):
        # 蒸餾後只保留文字，原檔不保存，無下載；文字版在聯絡人詳情頁展開
        return self.send_html(page("附件", "<div class=card>附件蒸餾後只保留文字，原檔已刪除不保存。請至聯絡人詳情頁的互動紀錄展開文字版。</div>", user), 410)

    def scanner_req(self, user, path, raw=None, timeout=15):
        req = urllib.request.Request(SCANNER_URL + path, data=raw,
            headers={"Content-Type": "application/json", "X-Ingest-Token": INGEST_TOKEN,
                     "X-User-Email": user["email"], "X-User-Role": user["role"]},
            method="POST" if raw is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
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
        for a in ("scan-status", "scan", "save", "resend", "delete", "cards", "logout"):
            # 須同時改寫 api('/x' 與 api('/x? 兩種寫法：scan-status 帶
            # ?id= 查詢字串，只比對結尾引號會漏改，輪詢打到 contacts
            # 本體回 404 HTML、前端 JSON 解析失敗而無限卡「辨識中」
            # （2026-12-28 實證根因）。
            h = h.replace(f"api('/{a}'", f"api('/scan-api/{a}'").replace(f'api("/{a}"', f'api("/scan-api/{a}"')
            h = h.replace(f"api('/{a}?", f"api('/scan-api/{a}?").replace(f'api("/{a}?', f'api("/scan-api/{a}?')
        h = h.replace("fetch('/me'", "fetch('/scan-api/me'")
        nav = nav_html(user, "/scan")
        bar = ('<style>body{max-width:1160px!important;padding:0 16px 24px;box-sizing:border-box}'
               'header.cmnav{background:#1e3a8a;color:#fff;padding:10px 16px;margin:0 -16px 14px;'
               'display:flex;gap:8px 16px;align-items:center;flex-wrap:wrap;'
               'font-family:-apple-system,sans-serif}'
               'header.cmnav a{color:#fff;text-decoration:none;white-space:nowrap;padding:4px 2px}'
               'header.cmnav a.active{font-weight:bold;border-bottom:3px solid #fbbf24}'
               'header.cmnav .who{margin-left:auto;color:#bfdbfe;font-size:13px;overflow-wrap:anywhere}'
               'header.cmnav button{background:#64748b;color:#fff;border:0;padding:7px 13px;border-radius:8px;cursor:pointer}'
               '@media(max-width:640px){body{padding:0 10px 20px}header.cmnav{gap:4px 10px;padding:8px 10px;margin:0 -10px 12px}'
               'header.cmnav .who{margin-left:0;width:100%}}'
               '</style><header class=cmnav>' + nav + '</header>')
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
            code, ctype, body = self.scanner_req(user, path, raw, timeout=180 if sub in ("scan", "save", "resend") else 15)
        except Exception as e:
            return self.send_bytes(json.dumps({"ok": False, "error": f"掃描服務無法連線：{e}"}, ensure_ascii=False).encode(), "application/json", code=502)
        return self.send_bytes(body, ctype, code=code)

    def make_session(self, c, uid, how):
        tok = secrets.token_urlsafe(32); csrf = secrets.token_urlsafe(24)
        c.execute("INSERT INTO sessions VALUES(?,?,?,?)", (sha(tok), uid, time.time() + 30 * 86400, csrf))
        em = c.execute("SELECT email FROM users WHERE id=?", (uid,)).fetchone()["email"]
        audit(c, em, "login", how); c.commit()
        return self.redirect("/today", {"Set-Cookie": f"session={tok}; Path=/; Max-Age={30*86400}; HttpOnly; Secure; SameSite=Lax"})

    def quick_form(self, user, cid, return_to="/"):
        if user["role"] == "viewer": return ""
        return f"""<details style='margin-top:4px'><summary class=mut style='cursor:pointer'>✎ 記一筆</summary>
        <form method=post action=/interaction/save enctype='multipart/form-data' style='min-width:260px'>
        <input type=hidden name=csrf value="{esc(user['_csrf'])}"><input type=hidden name=contact_id value="{esc(cid)}">
        <input type=hidden name=date value="{now().strftime('%Y-%m-%d')}"><input type=hidden name=return_to value="{esc(return_to)}">
        <div class=row><select name=type>{''.join(f'<option>{t}</option>' for t in ITYPES)}</select>
        <input name=content placeholder="一句話紀錄" required></div>
        <div class=row><input name=next_step placeholder="下一步（選填）"><input type=date name=next_date></div>
        <label class=mut>附件（選填，可多檔，單檔 ≤5MB；蒸餾後只保留文字，原檔刪除，圖片不保留）</label>
        <input type=file name=attachments multiple accept='.xlsx,.xls,.docx,.doc,.pdf,.txt,.md'>
        <button>記錄</button></form></details>"""

    def list_page(self, c, user, q):
        rows = [contact_dict(r) for r in c.execute("SELECT * FROM contacts WHERE owner_id=? AND deleted_at IS NULL ORDER BY company,name", (user["id"],))]
        kw = q.get("q", "").strip().lower(); cat = q.get("category", ""); ind = q.get("industry", ""); grd = q.get("grade", ""); prod = q.get("product", "")
        att_hits = []
        if kw:
            like = "%" + kw.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            att_hits = c.execute(
                "SELECT a.id,a.filename,a.text,a.contact_id,i.date,i.type,i.content,ct.name,ct.company "
                "FROM attachments a JOIN interactions i ON i.id=a.interaction_id AND i.deleted_at IS NULL "
                "JOIN contacts ct ON ct.owner_id=a.owner_id AND ct.id=a.contact_id AND ct.deleted_at IS NULL "
                "WHERE a.owner_id=? AND a.deleted_at IS NULL AND (a.filename LIKE ? ESCAPE '\\' OR a.text LIKE ? ESCAPE '\\') "
                "ORDER BY i.date DESC LIMIT 50", (user["id"], like, like)).fetchall()
        att_cids = {h["contact_id"] for h in att_hits}
        def hit(d):
            if cat and d["category"] != cat: return False
            if ind and d["industry"] != ind: return False
            if grd == "none" and d.get("grade", ""): return False
            if grd and grd != "none" and d.get("grade", "") != grd: return False
            if prod and prod not in d["products"]: return False
            if not kw: return True
            if d["id"] in att_cids: return True
            blob = " ".join(str(d.get(f, "")) for f in FIELDS) + " " + " ".join(d["labels"]) + " " + " ".join(d["products"])
            return kw in blob.lower()
        rows = [d for d in rows if hit(d)]
        groups = {}
        for d in rows: groups.setdefault(d["company"] or "（無公司）", []).append(d)
        cats = ["客戶","供應商","合作夥伴","同業","其他"]; inds = ["塑膠","化工","機械","電子","貿易","其他"]
        tags = product_tags(c, user["id"])
        tag_opts = "".join(f'<option {"selected" if prod==t else ""} value="{esc(t)}">{esc(t)}（{n}）</option>' for t, n in sorted(tags.items()))
        msg = f"<div class=card style='background:#dbeafe'>{esc(q['msg'])}</div>" if q.get("msg") else ""
        body = msg + f"""<div class=card><form method=get><div class=row>
        <input name=q placeholder="搜尋姓名/公司/標籤/附件文字…" value="{esc(q.get('q',''))}">
        <select name=category><option value="">全部分類</option>{''.join(f'<option {"selected" if cat==x else ""}>{x}</option>' for x in cats)}</select>
        <select name=industry><option value="">全部產業</option>{''.join(f'<option {"selected" if ind==x else ""}>{x}</option>' for x in inds)}</select>
        <select name=grade><option value="">全部分級</option>{''.join(f'<option {"selected" if grd==x else ""} value={x}>{x} 級</option>' for x in GRADES)}<option {"selected" if grd=="none" else ""} value=none>未分級</option></select>
        <select name=product><option value="">全部產品</option>{tag_opts}</select>
        </div><button>搜尋</button> <span class=mut>共 {len(rows)} 筆</span></form></div>"""
        if att_hits:
            body += f"<div class=card><h3>附件命中（{len(att_hits)}）</h3>"
            for h in att_hits:
                txt = h["text"] or ""
                pos = txt.lower().find(kw)
                if pos >= 0:
                    snip = txt[max(0, pos - 40):pos + len(kw) + 80].replace("\n", " ")
                    snip_html = esc(snip)
                elif kw in (h["filename"] or "").lower():
                    snip_html = "（檔名命中）"
                else:
                    snip_html = ""
                body += (f"<div style='margin:6px 0'>📎 {esc(h['filename'])} "
                         f"<span class=mut>{esc(h['date'])} {esc(h['type'])} · {esc(h['content'])}</span><br>"
                         f"<a href='/c/{h['contact_id']}'><b>{esc(h['name'])}</b></a> <span class=mut>{esc(h['company'])}</span>"
                         f"{('<br><span class=mut>…'+snip_html+'…</span>') if snip_html else ''}</div>")
            body += "</div>"
        if user["role"] != "viewer":
            body += f"""<div class=card><b>批次分級</b>
            <label style='margin-left:10px'><input type=checkbox id=selall style='width:auto'> 全選（目前清單 {len(rows)} 筆）</label>
            <span class=mut id=selcount>已選 0 筆</span>
            <form method=post action=/batch-grade id=batchform style='display:inline-flex;gap:6px;align-items:center;margin-left:10px;flex-wrap:wrap'>
            <input type=hidden name=csrf value="{esc(user['_csrf'])}"><input type=hidden name=ids class=batchids>
            <select name=grade style='width:auto;margin:0'><option value=A>指定 A 級</option><option value=B>指定 B 級</option>
            <option value=C>指定 C 級</option><option value=clear>清除分級</option></select>
            <button>套用批次分級</button></form>
            <form method=post action=/batch-products id=batchprodform style='display:flex;gap:6px;align-items:center;margin-top:8px;flex-wrap:wrap'>
            <input type=hidden name=csrf value="{esc(user['_csrf'])}"><input type=hidden name=ids class=batchids>
            <b>產品標籤</b>
            <select name=mode style='width:auto;margin:0'><option value=add>批次加上</option><option value=remove>批次移除</option></select>
            {''.join(f"<label style='flex:none'><input type=checkbox name=prod{i} value='{esc(t)}' style='width:auto'> {esc(t)}</label>" for i,t in enumerate(product_tag_names(c, user['id'])))}
            <button>套用批次標籤</button>
            <a class=mut href=/products>管理標籤</a></form>
            <script>
            const boxes=()=>[...document.querySelectorAll('.selbox')];
            function upd(){{const n=boxes().filter(b=>b.checked).length;
              document.getElementById('selcount').textContent='已選 '+n+' 筆';
              document.querySelectorAll('.batchids').forEach(el=>el.value=boxes().filter(b=>b.checked).map(b=>b.value).join(','))}}
            document.addEventListener('change',e=>{{
              if(e.target.id==='selall')boxes().forEach(b=>b.checked=e.target.checked);
              if(e.target.classList&&e.target.classList.contains('selco'))
                boxes().filter(b=>b.dataset.company===e.target.dataset.company).forEach(b=>b.checked=e.target.checked);
              upd()}});
            document.getElementById('batchform').addEventListener('submit',e=>{{upd();
              const n=boxes().filter(b=>b.checked).length;
              if(!n){{e.preventDefault();alert('請先勾選聯絡人');return}}
              if(!confirm('確定將 '+n+' 筆套用所選分級？'))e.preventDefault()}});
            document.getElementById('batchprodform').addEventListener('submit',e=>{{upd();
              const n=boxes().filter(b=>b.checked).length;
              const tags=[...e.target.querySelectorAll('input[type=checkbox]:checked')].map(b=>b.value);
              if(!n){{e.preventDefault();alert('請先勾選聯絡人');return}}
              if(!tags.length){{e.preventDefault();alert('請先勾選產品標籤');return}}
              const mode=e.target.querySelector('select[name=mode]').value==='remove'?'移除':'加上';
              if(!confirm('確定將 '+n+' 筆'+mode+'標籤：'+tags.join('、')+'？'))e.preventDefault()}});
            </script></div>"""
        for comp, ds in groups.items():
            co_box = (f"<label class=mut style='font-weight:normal'><input type=checkbox class=selco data-company=\"{esc(comp)}\" style='width:auto'> 選此公司</label>"
                      if user["role"] != "viewer" else "")
            body += f"<div class=card><h3>{esc(comp)} <span class=mut>{len(ds)}</span> {co_box}</h3><table>"
            for d in ds:
                sel = (f"<input type=checkbox class=selbox value=\"{esc(d['id'])}\" data-company=\"{esc(comp)}\" style='width:auto'>"
                       if user["role"] != "viewer" else "")
                body += (f"<tr><td style='width:28px'>{sel}</td>"
                         f"<td><a href='/c/{d['id']}'><b>{esc(d['name'])}</b></a> {grade_badge(d.get('grade',''))} {esc(d['name_alt'])}<br>"
                         f"<span class=mut>{esc(d['title'])} {esc(d['department'])}</span><br>"
                         f"{''.join(f'<span class=tag>{esc(t)}</span>' for t in d['labels'])}{product_badges(d['products'])}"
                         f"{self.quick_form(user, d['id'], '/')}</td>"
                         f"<td>{esc(d['mobile'] or d['phone'])}<br><span class=mut>{em_text(d['email'])}</span></td></tr>")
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
            if f == "email": v = em_actions(d[f])
            if f in ("phone", "mobile"): v = f"<a href='tel:{esc(d[f])}'>{v}</a>"
            rows += f"<tr><th style='width:130px'>{LABELS[f]}</th><td>{v}</td></tr>"
        photo_items = [[lab, f"/photo/{owner}/{cid}/{side}"] for side, lab in (("front", "正面"), ("back", "背面"))
                       if has_photo(owner, cid, side)]
        if photo_items:
            photos = (f"<button class=gray onclick='showDetailPhotos(this)'>顯示照片（{len(photo_items)} 面）</button>"
                      f"<div id=detailphotos></div>"
                      f"<script>function showDetailPhotos(b){{b.style.display='none';"
                      f"document.getElementById('detailphotos').innerHTML="
                      f"{json.dumps(photo_items, ensure_ascii=False)}.map(function(it){{return "
                      f"'<div><p class=mut>'+it[0]+'（點按放大）</p><img class=cardimg src=\"'+it[1]+'\" onclick=\"zoom(this.src)\"></div>'}}).join('')}}</script>")
        else:
            photos = ""
        links = c.execute("SELECT * FROM links WHERE owner_id=? AND (from_id=? OR to_id=?)", (owner, cid, cid)).fetchall()
        link_html = ""
        for L in links:
            other = L["to_id"] if L["from_id"] == cid else L["from_id"]
            o = c.execute("SELECT name FROM contacts WHERE owner_id=? AND id=?", (owner, other)).fetchone()
            if o: link_html += f"<li><a href='/c/{other}'>{esc(o['name'])}</a>（{esc(L['type'])}）{esc(L['note'])}</li>"
        edit = f"<a class=btn href='/edit/{cid}'>✎ 編輯</a>" if user["role"] != "viewer" and owner == user["id"] else ""
        body = f"""<div class=card><h2 style='display:inline'>{esc(d['name'])}</h2> {edit}
        <p>{esc(d['company'])} {esc(d['title'])} {grade_badge(d.get('grade',''))}</p>{''.join(f'<span class=tag>{esc(t)}</span>' for t in d['labels'])}{product_badges(d['products'])}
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
        att_map = {}
        for a in c.execute("SELECT * FROM attachments WHERE owner_id=? AND contact_id=? AND deleted_at IS NULL ORDER BY id", (owner, cid)):
            att_map.setdefault(a["interaction_id"], []).append(a)
        tl = "<div class=card><h3>互動紀錄</h3>"
        if user["role"] != "viewer" and owner == user["id"]:
            tl += f"""<form method=post action=/interaction/save enctype='multipart/form-data'>
            <input type=hidden name=csrf value="{esc(user['_csrf'])}"><input type=hidden name=contact_id value="{esc(cid)}">
            <div class=row><select name=type>{''.join(f'<option>{t}</option>' for t in ITYPES)}</select>
            <input type=date name=date value="{now().strftime('%Y-%m-%d')}" required></div>
            <input name=content placeholder="一句話紀錄（必填）" required>
            <div class=row><input name=next_step placeholder="下一步（選填）"><input type=date name=next_date></div>
            <label class=mut>訪談紀錄附件（選填，可多檔：Excel/Word/PDF/txt/md，單檔 ≤5MB；副機本機轉文字供搜尋、不送雲端，蒸餾後只保留文字、原檔刪除，圖片無文字不保留）</label>
            <input type=file name=attachments multiple accept='.xlsx,.xls,.docx,.doc,.pdf,.txt,.md'>
            <button>新增互動</button></form>"""
        if not irows: tl += "<p class=mut>尚無互動紀錄。</p>"
        for it in irows:
            tl += f"<div style='border-left:3px solid #2563eb;padding:6px 10px;margin:8px 0'><b>{esc(it['date'])}</b> <span class=tag>{esc(it['type'])}</span> {esc(it['content'])}"
            if it["next_step"] or it["next_date"]:
                tl += f"<br><span class=mut>下一步：{esc(it['next_step'])} {esc(it['next_date'])}</span>"
            for a in att_map.get(it["id"], []):
                tl += (f"<div style='margin:4px 0 4px 12px'>📎 {esc(a['filename'])} "
                       f"<span class=mut>{fmt_size(a['size'])} · {esc((a['created'] or '')[:10])} · {esc(a['extract_status'])}"
                       f"{('（'+str(len(a['text']))+' 字）') if a['text'] else ''}</span>")
                if a["text"]:
                    tl += (f"<details><summary class=mut style='cursor:pointer'>展開文字版</summary>"
                           f"<pre style='white-space:pre-wrap;word-break:break-word;background:#f8fafc;padding:8px;border-radius:8px;max-height:420px;overflow:auto'>{esc(a['text'][:200000])}</pre></details>")
                if user["role"] != "viewer" and owner == user["id"]:
                    tl += (f"<form method=post action=/attachment/delete style='display:inline' "
                           f"onsubmit=\"return confirm('刪除附件「{esc(a['filename'])}」？文字版與紀錄將移除（原檔上傳時已刪除）。')\">"
                           f"<input type=hidden name=csrf value=\"{esc(user['_csrf'])}\">"
                           f"<input type=hidden name=id value=\"{a['id']}\">"
                           f"<input type=hidden name=contact_id value=\"{esc(cid)}\">"
                           f"<button class=red style='padding:2px 8px;font-size:12px'>刪除附件</button></form>")
                tl += "</div>"
            if user["role"] != "viewer" and owner == user["id"]:
                tl += f"""<details><summary class=mut>編輯／刪除</summary>
                <form method=post action=/interaction/save enctype='multipart/form-data'>
                <input type=hidden name=csrf value="{esc(user['_csrf'])}"><input type=hidden name=contact_id value="{esc(cid)}">
                <input type=hidden name=id value="{it['id']}">
                <div class=row><select name=type>{''.join(f'<option {"selected" if it["type"]==t else ""}>{t}</option>' for t in ITYPES)}</select>
                <input type=date name=date value="{esc(it['date'])}" required></div>
                <input name=content value="{esc(it['content'])}" required>
                <div class=row><input name=next_step value="{esc(it['next_step'])}" placeholder="下一步">
                <input type=date name=next_date value="{esc(it['next_date'])}"></div>
                <label class=mut>追加附件（選填，可多檔，單檔 ≤5MB；蒸餾後只保留文字，原檔刪除，圖片不保留）</label>
                <input type=file name=attachments multiple accept='.xlsx,.xls,.docx,.doc,.pdf,.txt,.md'>
                <button class=gray>儲存修改</button></form>
                <form method=post action=/interaction/delete onsubmit="return confirm('刪除這筆互動？')">
                <input type=hidden name=csrf value="{esc(user['_csrf'])}"><input type=hidden name=id value="{it['id']}">
                <input type=hidden name=contact_id value="{esc(cid)}"><button class=red>刪除互動</button></form></details>"""
            tl += "</div>"
        body += tl + "</div>"
        self.send_html(page(d["name"], body, user, active="/"))

    def edit_page(self, c, user, cid):
        if user["role"] == "viewer": return self.send_html(page("權限", "<div class=card>唯讀者不可修改。</div>", user), 403)
        d = {f: "" for f in FIELDS}; d["labels"] = []; d["products"] = []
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
        tag_names = product_tag_names(c, user["id"])
        cur_photos = ""
        if cid:
            for side, lab in (("front", "正面"), ("back", "背面")):
                if has_photo(user["id"], cid, side):
                    cur_photos += (f"<div style='flex:1;min-width:220px'><p class=mut>現有{lab}照片</p>"
                                   f"<img class=cardimg src='/photo/{user['id']}/{cid}/{side}'></div>")
            if cur_photos:
                cur_photos = f"<div style='display:flex;gap:12px;flex-wrap:wrap;margin:10px 0'>{cur_photos}</div>"
        body = f"""<div class=card><h2>{'編輯' if cid else '新增'}聯絡人</h2>
        <form method=post action=/save enctype='multipart/form-data'>
        <input type=hidden name=csrf value="{esc(user['_csrf'])}"><input type=hidden name=id value="{esc(cid or '')}">
        {inputs}<label>標籤（逗號分隔）</label><input name=labels value="{esc(','.join(d['labels']))}">
        <label>產品興趣標籤（<a href=/products>管理標籤</a>）</label><div class=row>{''.join(f"<label style='flex:none'><input type=checkbox name=prod{i} value='{esc(t)}' style='width:auto' {'checked' if t in d['products'] else ''}> {esc(t)}</label>" for i,t in enumerate(tag_names))}</div>
        <input name=products_custom placeholder="新增自訂產品標籤（逗號分隔，存檔後加入標籤清單）" value="{esc(','.join(t for t in d['products'] if t not in tag_names))}">
        {cur_photos}<label>正面照片（JPEG，上限 8MB）</label><input type=file name=photo_front accept=image/jpeg>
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

    def today_page(self, c, user):
        today = now().date()
        rows = [contact_dict(r) for r in c.execute(
            "SELECT * FROM contacts WHERE owner_id=? AND deleted_at IS NULL ORDER BY company,name", (user["id"],))]
        due, overdue, bdays = [], [], []
        for d in rows:
            nd = parse_date(d.get("next_contact"))
            if nd and nd == today: due.append(d)
            elif nd and nd < today: overdue.append((d, (today - nd).days))
            if d.get("birthday") and len(d["birthday"]) >= 10:
                try:
                    bd = datetime.strptime(f"{today.year}-{d['birthday'][5:10]}", "%Y-%m-%d").date()
                    if bd < today: bd = datetime.strptime(f"{today.year+1}-{d['birthday'][5:10]}", "%Y-%m-%d").date()
                    dd = (bd - today).days
                    if dd <= 7: bdays.append((d, dd, bd))
                except Exception: pass
        overdue.sort(key=lambda x: -x[1]); bdays.sort(key=lambda x: x[1])
        stale = self.stale_items(c, user, today)
        recent = c.execute("""SELECT i.*,ct.name,ct.company FROM interactions i JOIN contacts ct
            ON ct.owner_id=i.owner_id AND ct.id=i.contact_id
            WHERE i.owner_id=? AND i.deleted_at IS NULL ORDER BY i.date DESC,i.id DESC LIMIT 10""",
            (user["id"],)).fetchall()
        total_todo = len(due) + len(overdue) + len(stale) + len(bdays)
        def row(d, why):
            return (f"<tr><td><a href='/c/{d['id']}'><b>{esc(d['name'])}</b></a> {grade_badge(d.get('grade',''))}<br>"
                    f"<span class=mut>{esc(d['company'])} {esc(d['title'])}</span>{product_badges(d['products'])}"
                    f"{self.quick_form(user, d['id'], '/today')}</td><td>{esc(why)}</td>"
                    f"<td class=mut>{esc(d.get('tracking_note') or '')}<br>{esc(d.get('next_contact') or '')}</td></tr>")
        body = f"""<div class=card><h2>今日待辦 <span class=mut>{today.strftime('%Y-%m-%d')}</span></h2>
        <div class=row style='text-align:center'>
        <div><div style='font-size:28px;font-weight:bold;color:#ea580c'>{len(due)}</div><div class=mut>今日到期</div></div>
        <div><div style='font-size:28px;font-weight:bold;color:#dc2626'>{len(overdue)}</div><div class=mut>逾期</div></div>
        <div><div style='font-size:28px;font-weight:bold;color:#b91c1c'>{len(stale)}</div><div class=mut>久未聯絡警示</div></div>
        <div><div style='font-size:28px;font-weight:bold;color:#7c3aed'>{len(bdays)}</div><div class=mut>生日（7 天內）</div></div>
        </div></div>"""
        if total_todo == 0:
            body += "<div class=card><p>🎉 今日無待辦事項。</p><p class=mut>沒有到期、逾期、久未聯絡或近期生日。<a href='/'>查看全部聯絡人</a></p></div>"
        if due:
            body += "<div class=card><h3>📌 今日到期（%d）</h3><table>%s</table></div>" % (
                len(due), "".join(row(d, "今日到期") for d in due))
        if overdue:
            body += "<div class=card><h3>⏰ 逾期（%d）</h3><table>%s</table></div>" % (
                len(overdue), "".join(row(d, f"逾期 {n} 天") for d, n in overdue))
        if stale:
            body += "<div class=card><h3>⚠️ 久未聯絡警示（%d）</h3><table>%s</table></div>" % (
                len(stale), "".join(row(d, f"{days} 天未聯絡（門檻 {lim}）") for d, days, lim in stale))
        if bdays:
            body += "<div class=card><h3>🎂 生日（%d）</h3><table>%s</table></div>" % (
                len(bdays), "".join(row(d, "今日生日" if dd == 0 else f"生日 {dd} 天後（{bd.strftime('%m-%d')}）")
                                     for d, dd, bd in bdays))
        body += "<div class=card><h3>最近互動</h3>"
        body += ("<table>" + "".join(
            f"<tr><td>{esc(r['date'])}</td><td><a href='/c/{r['contact_id']}'><b>{esc(r['name'])}</b></a><br>"
            f"<span class=mut>{esc(r['company'])}</span></td><td><span class=tag>{esc(r['type'])}</span>{esc(r['content'])}"
            + (f"<br><span class=mut>下一步：{esc(r['next_step'])} {esc(r['next_date'])}</span>"
               if r["next_step"] or r["next_date"] else "") + "</td></tr>" for r in recent) + "</table>"
            ) if recent else "<p class=mut>尚無互動紀錄。</p>"
        body += "</div>"
        self.send_html(page("今日待辦", body, user))

    def products_page(self, c, user, q):
        tag = q.get("tag", "").strip()
        rows = [contact_dict(r) for r in c.execute(
            "SELECT * FROM contacts WHERE owner_id=? AND deleted_at IS NULL ORDER BY company,name", (user["id"],))]
        tags = product_tags(c, user["id"])
        if tag:
            hit = [d for d in rows if tag in d["products"]]
            body = f"""<div class=card><h2>產品：{esc(tag)} <span class=mut>共 {len(hit)} 位客戶</span></h2>
            <p><a href=/products>← 全部產品</a> · <a href='/?product={urllib.parse.quote(tag)}'>在聯絡人清單篩選</a>
            · <a href='/map?product={urllib.parse.quote(tag)}'>在地圖查看</a></p>"""
            if not hit:
                body += "<p class=mut>尚無聯絡人標記此產品。可在聯絡人編輯頁勾選產品興趣標籤。</p>"
            else:
                body += "<table><tr><th>姓名</th><th>公司</th><th>分級</th><th>最後聯絡</th><th>下次聯絡</th><th>其他產品</th></tr>"
                for d in hit:
                    body += (f"<tr><td><a href='/c/{d['id']}'><b>{esc(d['name'])}</b></a><br><span class=mut>{esc(d['title'])}</span>"
                             f"{self.quick_form(user, d['id'], '/products?tag=' + urllib.parse.quote(tag))}</td>"
                             f"<td>{esc(d['company'])}</td><td>{grade_badge(d.get('grade','')) or '未分級'}</td>"
                             f"<td>{esc(d.get('last_contact') or '')}</td><td>{esc(d.get('next_contact') or '')}</td>"
                             f"<td>{product_badges([t for t in d['products'] if t != tag])}</td></tr>")
                body += "</table>"
            body += "</div>"
            return self.send_html(page(f"產品 {tag}", body, user))
        all_tags = product_tag_names(c, user["id"])
        # 聯絡人身上有、但不在清單的舊標籤（理論上遷移已收）一併顯示，避免遺失
        all_tags += sorted(t for t in tags if t not in all_tags)
        can_write = user["role"] != "viewer"
        msg = q.get("msg", "")
        body = (f"<div class=card style='background:#dbeafe'>{esc(msg)}</div>" if msg else "")
        body += "<div class=card><h2>產品興趣標籤</h2><p class=mut>點產品反查客戶清單；在聯絡人編輯頁勾選。標籤清單為你自己的池，可自行新增、改名、刪除（刪除會一併移除已標記聯絡人的該標籤）。</p><div class=row>"
        for t in all_tags:
            body += (f"<div class=card style='text-align:center;min-width:150px'>"
                     f"<a style='text-decoration:none;color:inherit' href='/products?tag={urllib.parse.quote(t)}'>"
                     f"<div style='font-size:24px;font-weight:bold'>{tags.get(t, 0)}</div>"
                     f"<div>{esc(t)}</div><div class=mut>位客戶</div></a>")
            if can_write:
                body += (f"<button class=gray style='padding:5px 12px;font-size:13px;margin-top:8px' "
                         f"onclick=\"this.style.display='none';this.nextElementSibling.style.display='block'\">修改</button>"
                         f"<div style='display:none'>"
                         f"<form method=post action=/products/rename style='display:flex;gap:4px;margin-top:8px'>"
                         f"<input type=hidden name=csrf value='{esc(user['_csrf'])}'><input type=hidden name=old value='{esc(t)}'>"
                         f"<input name=new value='{esc(t)}' maxlength=40 style='margin:0;padding:5px;font-size:13px'>"
                         f"<button class=gray style='padding:5px 9px;font-size:13px'>改名</button></form>"
                         f"<form method=post action=/products/delete style='margin-top:4px;display:inline' "
                         f"onsubmit=\"return confirm('刪除標籤「{esc(t)}」？已標記的 {tags.get(t, 0)} 位聯絡人將一併移除此標籤。')\">"
                         f"<input type=hidden name=csrf value='{esc(user['_csrf'])}'><input type=hidden name=tag value='{esc(t)}'>"
                         f"<button class=red style='padding:5px 9px;font-size:13px'>刪除</button></form> "
                         f"<button class=gray style='padding:5px 9px;font-size:13px;margin-top:4px' "
                         f"onclick=\"this.parentElement.style.display='none';this.parentElement.previousElementSibling.style.display=''\">取消</button>"
                         f"</div>")
            body += "</div>"
        body += "</div>"
        if can_write:
            body += (f"<form method=post action=/products/add style='display:flex;gap:6px;max-width:520px;margin-top:10px'>"
                     f"<input type=hidden name=csrf value='{esc(user['_csrf'])}'>"
                     f"<input name=tag maxlength=40 placeholder='新增產品標籤名稱' required style='margin:0'>"
                     f"<button style='white-space:nowrap'>新增標籤</button></form>")
        body += "</div>"
        self.send_html(page("產品標籤", body, user))

    def build_graph(self, c, user, all_pool=False):
        owner = user["id"]
        if all_pool and user["role"] == "admin":
            rows = [contact_dict(r) for r in c.execute("SELECT c.*,u.email owner_email FROM contacts c JOIN users u ON u.id=c.owner_id WHERE c.deleted_at IS NULL")]
            audit(c, user["email"], "cross_pool_map", "", f"{len(rows)}"); c.commit()
        else:
            rows = [contact_dict(r) for r in c.execute("SELECT * FROM contacts WHERE owner_id=? AND deleted_at IS NULL", (owner,))]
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
                dbd = b["email"].rsplit("@", 1)[-1].lower() if "@" in b["email"] else ""
                if da and da == dbd and da not in PUB:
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
                    externals[eid] = {"id": eid, "name": via, "company": "外部介紹人", "external": 1, "products": []}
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
                  "products": d["products"], "owner": d.get("owner_id", owner),
                  "front": has_photo(d.get("owner_id", owner), d["id"], "front"),
                  "back": has_photo(d.get("owner_id", owner), d["id"], "back")} for d in rows]
        nodes += list(externals.values())
        me = {"id": "__me__", "name": "我", "company": user["email"], "me": 1, "products": []}
        meta = {k: {"label": v[0], "color": v[2]} for k, v in KIND.items()}
        return {"rows": rows, "nodes": nodes, "edges": edges, "me": me, "meta": meta}

    def map_page(self, c, user, q):
        g = self.build_graph(c, user, q.get("all") == "1")
        rows, nodes, edges = g["rows"], g["nodes"], g["edges"]
        tpl = MAP_TEMPLATE
        body = (tpl.replace("__ME__", json.dumps(g["me"], ensure_ascii=False))
                   .replace("__NODES__", json.dumps(nodes, ensure_ascii=False))
                   .replace("__EDGES__", json.dumps(edges, ensure_ascii=False))
                   .replace("__META__", json.dumps(g["meta"], ensure_ascii=False))
                   .replace("__EMAIL__", esc(user["email"]))
                   .replace("__COUNT__", str(len(rows)))
                   .replace("__ECOUNT__", str(len([e for e in edges if "self" not in e["kinds"] or len(e["kinds"]) > 1])))
                   .replace("__CSRF__", esc(user["_csrf"]))
                   .replace("__OWNER__", str(user["id"]))
                   .replace("__TODAY__", now().strftime("%Y-%m-%d"))
                   .replace("__CANWRITE__", "1" if user["role"] != "viewer" else "0")
                   .replace("__PRODUCTQ__", esc(q.get("product", "")))
                   .replace("__ALLQ__", "1" if q.get("all") == "1" and user["role"] == "admin" else "")
                   .replace("__PHOTO_BTN__", '<a class=btn href="/scan?from=map">📷 拍照新增</a> ' if user["role"] != "viewer" else "")
                   .replace("__ALL_BTN__", '<a class=btn href="/map?all=1">全池合併地圖</a>' if user["role"] == "admin" else ""))
        self.send_html(page("人脈地圖", body, user))

    def map_layout(self, nodes, edges, W=1600, H=1100):
        import math
        ns = [dict(n) for n in nodes]
        deg = {n["id"]: 0 for n in ns}
        for e in edges:
            if e["a"] in deg: deg[e["a"]] += 1
            if e["b"] in deg: deg[e["b"]] += 1
        def grp(n):
            if n.get("me"): return "__me__"
            if n.get("external") or not n.get("company"): return n["id"]
            v = re.sub(r"[\s\-·・,，.。()（）/／]", "", str(n["company"]).lower())
            for suf in ("股份有限公司", "有限公司", "co.ltd", "coltd", "inc", "ltd", "corp", "company"):
                if v.endswith(suf): v = v[:-len(suf)]
            return v or n["id"]
        groups = {}
        for n in ns:
            n["grp"] = grp(n); n["deg"] = deg[n["id"]]
            n["r"] = 26 if n.get("me") else (18 if n.get("external") else 20 + min(deg[n["id"]], 10) * 2)
            n["vx"] = n["vy"] = 0.0
            groups.setdefault(n["grp"], []).append(n)
        cx, cy = W / 2, H / 2
        gkeys = sorted([k for k in groups if k != "__me__"], key=lambda k: -len(groups[k]))
        for gi, k in enumerate(gkeys):
            a = gi / max(len(gkeys), 1) * math.pi * 2 - math.pi / 2
            ring = 0.30 if len(groups[k]) > 1 else 0.40
            gx, gy = cx + math.cos(a) * W * ring, cy + math.sin(a) * H * ring
            for si, n in enumerate(groups[k]):
                if len(groups[k]) == 1: n["x"], n["y"] = gx, gy
                else:
                    aa = si / len(groups[k]) * math.pi * 2 - math.pi / 2
                    rr = 80 + min(len(groups[k]), 6) * 20
                    n["x"], n["y"] = gx + math.cos(aa) * rr, gy + math.sin(aa) * rr * 0.8
        for n in ns:
            if n.get("me"): n["x"], n["y"] = cx, cy
        idx = {n["id"]: n for n in ns}
        for it in range(280):
            cool = 1 - it / 280
            for i in range(len(ns)):
                for j in range(i + 1, len(ns)):
                    a, b = ns[i], ns[j]
                    dx, dy = a["x"] - b["x"], a["y"] - b["y"]
                    d2 = dx * dx + dy * dy or 1; d = math.sqrt(d2)
                    f = min(60000 / d2, 9) * (0.75 if a["grp"] == b["grp"] else 2.3) * cool
                    a["vx"] += dx / d * f; a["vy"] += dy / d * f
                    b["vx"] -= dx / d * f; b["vy"] -= dy / d * f
            for e in edges:
                a, b = idx.get(e["a"]), idx.get(e["b"])
                if not a or not b: continue
                dx, dy = b["x"] - a["x"], b["y"] - a["y"]
                d = math.sqrt(dx * dx + dy * dy) or 1
                same = a["grp"] == b["grp"]
                rest = 420 if (a.get("me") or b.get("me")) else (max(150, 260 - e["weight"] * 12) if same else max(280, 470 - e["weight"] * 16))
                f = (d - rest) * (0.012 if (a.get("me") or b.get("me")) else (0.035 if same else 0.008)) * cool
                a["vx"] += dx / d * f; a["vy"] += dy / d * f
                b["vx"] -= dx / d * f; b["vy"] -= dy / d * f
            for n in ns:
                n["vx"] = (n["vx"] + (cx - n["x"]) * 0.0012 * cool) * 0.72
                n["vy"] = (n["vy"] + (cy - n["y"]) * 0.002 * cool) * 0.72
                n["x"] += max(-20, min(20, n["vx"])); n["y"] += max(-20, min(20, n["vy"]))
        def eff(n): return max(n["r"] + 26, min(len(str(n.get("name") or "")), 9) * 11, min(len(str(n.get("company") or "")), 8) * 8)
        for _ in range(120):
            moved = 0
            for i in range(len(ns)):
                for j in range(i + 1, len(ns)):
                    a, b = ns[i], ns[j]
                    dx, dy = b["x"] - a["x"], b["y"] - a["y"]
                    d = math.sqrt(dx * dx + dy * dy)
                    mn = eff(a) + eff(b) + 46 + (0 if a["grp"] == b["grp"] else 80)
                    if d < mn:
                        if d < 0.01: dx, dy, d = 1, 1, 1.41
                        push = (mn - d) / 2; ux, uy = dx / d, dy / d
                        a["x"] -= ux * push; a["y"] -= uy * push
                        b["x"] += ux * push; b["y"] += uy * push; moved += 1
            if not moved: break
        if ns:
            minx = min(n["x"] - eff(n) for n in ns); maxx = max(n["x"] + eff(n) for n in ns)
            miny = min(n["y"] - n["r"] for n in ns); maxy = max(n["y"] + n["r"] + 62 for n in ns)
            mg = 70
            s = min(3, (W - 2 * mg) / max(maxx - minx, 1), (H - 2 * mg - 40) / max(maxy - miny, 1))
            sx = max(1, min(2.0, (W - 2 * mg) / max((maxx - minx) * s, 1)))
            ccx = (minx + maxx) / 2
            oy = 40 + (H - 40 - (maxy - miny) * s) / 2 - miny * s
            for n in ns:
                n["x"] = W / 2 + (n["x"] - ccx) * s * sx
                n["y"] = n["y"] * s + oy
                n["x"] = max(eff(n) + 6, min(W - eff(n) - 6, n["x"]))
                n["y"] = max(n["r"] + 46, min(H - n["r"] - 66, n["y"]))
        return ns

    def map_export_data(self, c, user, q):
        g = self.build_graph(c, user, q.get("all") == "1")
        nodes = [g["me"]] + g["nodes"]; edges = g["edges"]
        prod = q.get("product", "").strip()
        if prod:
            keep = {"__me__"} | {n["id"] for n in nodes if prod in (n.get("products") or [])}
            nodes = [n for n in nodes if n["id"] in keep]
            edges = [e for e in edges if e["a"] in keep and e["b"] in keep]
        return self.map_layout(nodes, edges), edges

    def map_svg(self, nodes, edges, anon):
        import base64
        W, H = 1600, 1100
        by = {n["id"]: n for n in nodes}
        CAT = {"客戶": "#1d7a5f", "供應商": "#2563eb", "合作夥伴": "#7c3aed", "同業": "#d97706"}
        out = [f"<svg xmlns='http://www.w3.org/2000/svg' width='{W}' height='{H}' viewBox='0 0 {W} {H}' font-family='sans-serif'>",
               f"<rect width='{W}' height='{H}' fill='#fffdf8'/>",
               f"<text x='24' y='36' font-size='26' font-weight='bold' fill='#1c2733'>人脈地圖{'（去識別）' if anon else ''}</text>",
               f"<text x='24' y='62' font-size='15' fill='#64748b'>{now().strftime('%Y-%m-%d %H:%M')} · {len([n for n in nodes if not n.get('me')])} 人</text>"]
        for e in edges:
            a, b = by.get(e["a"]), by.get(e["b"])
            if not a or not b: continue
            self_only = e["kinds"] == ["self"]
            dash = " stroke-dasharray='8 6'" if e.get("dash") else ""
            title = "" if anon else f"<title>{esc('；'.join(e['reasons']))}</title>"
            out.append(f"<line x1='{a['x']:.1f}' y1='{a['y']:.1f}' x2='{b['x']:.1f}' y2='{b['y']:.1f}' stroke='{e['color']}' "
                       f"stroke-width='{1.2 if self_only else min(1.6 + 0.7 * e['weight'], 5):.1f}'{dash} opacity='{0.4 if self_only else 0.7}'>{title}</line>")
        for i, n in enumerate(nodes):
            x, y, r = n["x"], n["y"], n["r"]
            if n.get("me"):
                out.append(f"<circle cx='{x:.1f}' cy='{y:.1f}' r='{r}' fill='#d97706' stroke='#fff' stroke-width='3'/>"
                           f"<text x='{x:.1f}' y='{y + 7:.1f}' text-anchor='middle' font-size='20' fill='#fff' font-weight='bold'>我</text>")
                label = ""
            elif n.get("external"):
                out.append(f"<circle cx='{x:.1f}' cy='{y:.1f}' r='{r}' fill='#fffdf8' stroke='#7c3aed' stroke-dasharray='5 4' stroke-width='2.5'/>"
                           f"<text x='{x:.1f}' y='{y + 6:.1f}' text-anchor='middle' font-size='15' fill='#7c3aed' font-weight='bold'>{esc('外' if anon else (n['name'] or '?')[:1])}</text>")
                label = "外部介紹人" if anon else n["name"]
            else:
                ring = CAT.get(n.get("category"), "#8a948e")
                out.append(f"<circle cx='{x:.1f}' cy='{y:.1f}' r='{r}' fill='{ring}' stroke='#fff' stroke-width='2'/>")
                label = (n.get("company") or f"聯絡人{i}") if anon else (n["name"] + (f" [{n['grade']}]" if n.get("grade") else ""))
            if label:
                out.append(f"<text x='{x:.1f}' y='{y + r + 20:.1f}' text-anchor='middle' font-size='16' fill='#1c2733' "
                           f"style='paint-order:stroke;stroke:#fffdf8;stroke-width:4'>{esc(str(label)[:14])}</text>")
            prods = n.get("products") or []
            if prods and not n.get("me"):
                out.append(f"<text x='{x:.1f}' y='{y + r + 39:.1f}' text-anchor='middle' font-size='12' fill='#3730a3' "
                           f"style='paint-order:stroke;stroke:#fffdf8;stroke-width:3'>{esc('、'.join(prods)[:26])}</text>")
        if not anon:
            groups = {}
            for n in nodes:
                if not n.get("me") and not n.get("external") and n.get("company"):
                    groups.setdefault(n["company"], []).append(n)
            for co in sorted(groups):
                ms = groups[co]
                cx = sum(n["x"] for n in ms) / len(ms)
                top = min(n["y"] - n["r"] for n in ms)
                text = str(co)[:14] + (f" · {len(ms)}人" if len(ms) > 1 else "")
                w = max(70, len(text) * 15 + 22); lh = 26
                lx = max(w / 2 + 4, min(W - w / 2 - 4, cx)); ly = max(84, top - lh / 2 - 12)
                out.append(f"<g class='grouplabel'><rect x='{lx - w / 2:.1f}' y='{ly - lh / 2:.1f}' width='{w:.1f}' height='{lh}' "
                           f"rx='{lh / 2}' fill='#1e3a8a' opacity='0.92'/>"
                           f"<text x='{lx:.1f}' y='{ly + 5:.1f}' text-anchor='middle' font-size='14' font-weight='bold' fill='#fff'>{esc(text)}</text></g>")
        out.append("</svg>")
        return "".join(out)

    def map_png(self, nodes, edges, anon):
        from PIL import Image, ImageDraw, ImageFont
        W, H, S = 2000, 1375, 1.25
        img = Image.new("RGB", (W, H), (255, 253, 248))
        dr = ImageDraw.Draw(img, "RGBA")
        font_paths = ["/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
                      "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"]
        def font(sz):
            for fp in font_paths:
                if os.path.exists(fp):
                    try: return ImageFont.truetype(fp, int(sz * S))
                    except Exception: pass
            return ImageFont.load_default()
        def xy(n): return n["x"] * S, n["y"] * S
        def hexrgb(h):
            h = h.lstrip("#"); return tuple(int(h[i:i+2], 16) for i in (0, 2, 4))
        dr.text((30, 22), "人脈地圖" + ("（去識別）" if anon else ""), fill=(28, 39, 51), font=font(26))
        dr.text((30, 66), f"{now().strftime('%Y-%m-%d %H:%M')} · {len([n for n in nodes if not n.get('me')])} 人",
                fill=(100, 116, 139), font=font(15))
        by = {n["id"]: n for n in nodes}
        for e in edges:
            a, b = by.get(e["a"]), by.get(e["b"])
            if not a or not b: continue
            self_only = e["kinds"] == ["self"]
            col = hexrgb(e["color"]) + (110 if self_only else 180,)
            wdt = max(1, int((1.2 if self_only else min(1.6 + 0.7 * e["weight"], 5)) * S))
            if e.get("dash"):
                import math
                x1, y1 = xy(a); x2, y2 = xy(b)
                dist = math.hypot(x2 - x1, y2 - y1) or 1
                steps = int(dist // 16)
                for k in range(steps + 1):
                    if k % 2: continue
                    t1, t2 = k * 16 / dist, min((k + 1) * 16, dist) / dist
                    dr.line([x1 + (x2 - x1) * t1, y1 + (y2 - y1) * t1,
                             x1 + (x2 - x1) * t2, y1 + (y2 - y1) * t2], fill=col, width=wdt)
            else:
                dr.line([xy(a), xy(b)], fill=col, width=wdt)
        CAT = {"客戶": "#1d7a5f", "供應商": "#2563eb", "合作夥伴": "#7c3aed", "同業": "#d97706"}
        for i, n in enumerate(nodes):
            x, y = xy(n); r = n["r"] * S
            if n.get("me"):
                dr.ellipse([x - r, y - r, x + r, y + r], fill=(217, 119, 6), outline=(255, 255, 255), width=4)
                dr.text((x, y), "我", fill=(255, 255, 255), font=font(20), anchor="mm")
                label = ""
            elif n.get("external"):
                dr.ellipse([x - r, y - r, x + r, y + r], fill=(255, 253, 248), outline=(124, 58, 237), width=3)
                dr.text((x, y), "外" if anon else (n["name"] or "?")[:1], fill=(124, 58, 237), font=font(15), anchor="mm")
                label = "外部介紹人" if anon else n["name"]
            else:
                ring = hexrgb(CAT.get(n.get("category"), "#8a948e"))
                dr.ellipse([x - r, y - r, x + r, y + r], fill=ring, outline=(255, 255, 255), width=3)
                label = (n.get("company") or f"聯絡人{i}") if anon else (n["name"] + (f" [{n['grade']}]" if n.get("grade") else ""))
            if label:
                dr.text((x, y + r + 14 * S), str(label)[:14], fill=(28, 39, 51), font=font(16),
                        anchor="mm", stroke_width=3, stroke_fill=(255, 253, 248))
            prods = n.get("products") or []
            if prods and not n.get("me"):
                dr.text((x, y + r + 34 * S), "、".join(prods)[:26], fill=(55, 48, 163), font=font(12),
                        anchor="mm", stroke_width=3, stroke_fill=(255, 253, 248))
        if not anon:
            groups = {}
            for n in nodes:
                if not n.get("me") and not n.get("external") and n.get("company"):
                    groups.setdefault(n["company"], []).append(n)
            for co in sorted(groups):
                ms = groups[co]
                cx = sum(n["x"] for n in ms) / len(ms) * S
                top = min(n["y"] - n["r"] for n in ms) * S
                text = str(co)[:14] + (f" · {len(ms)}人" if len(ms) > 1 else "")
                w = max(88, len(text) * 19 + 28); lh = 33
                lx = max(w / 2 + 5, min(W - w / 2 - 5, cx)); ly = max(105, top - lh / 2 - 15)
                dr.rounded_rectangle([lx - w / 2, ly - lh / 2, lx + w / 2, ly + lh / 2], radius=lh / 2, fill=(20, 83, 45))
                dr.text((lx, ly), text, fill=(255, 255, 255), font=font(14), anchor="mm")
        buf = io.BytesIO(); img.save(buf, "PNG")
        return buf.getvalue()

    def map_export(self, c, user, kind, q):
        if user["role"] == "viewer":
            return self.send_html(page("權限", "<div class=card>唯讀者不可匯出地圖。</div>", user), 403)
        if kind not in ("png", "svg", "html"):
            return self.send_html("404", 404)
        anon = q.get("anon") == "1"
        nodes, edges = self.map_export_data(c, user, q)
        audit(c, user["email"], "map_export", kind,
              f"anon={int(anon)} product={q.get('product','')} nodes={len(nodes)}"); c.commit()
        stamp = now().strftime("%Y%m%d-%H%M")
        fname = f"人脈地圖-{stamp}{'-去識別' if anon else ''}.{kind}"
        if kind == "png":
            try:
                return self.send_bytes(self.map_png(nodes, edges, anon), "image/png", fname)
            except ImportError:
                return self.send_html(page("錯誤", "<div class=card>PNG 匯出需要 Pillow，主機未安裝。</div>", user), 500)
        svg = self.map_svg(nodes, edges, anon)
        if kind == "svg":
            return self.send_bytes(svg.encode(), "image/svg+xml; charset=utf-8", fname)
        inline = svg.replace(" xmlns='http://www.w3.org/2000/svg'", "")
        doc = ("<!doctype html><html lang=zh-Hant><head><meta charset=utf-8>"
               "<meta name=viewport content='width=device-width,initial-scale=1'>"
               f"<title>人脈地圖{'（去識別）' if anon else ''}</title>"
               "<style>body{margin:0;font-family:sans-serif;background:#fffdf8}"
               "#bar{padding:8px 12px;background:#1e3a8a;color:#fff}"
               "button{padding:6px 12px;border:0;border-radius:6px;cursor:pointer}"
               "#wrap{overflow:auto}#stage{transform-origin:0 0}svg{display:block;max-width:none}</style></head><body>"
               "<div id=bar><b>人脈地圖</b> <button onclick='zoom(1.25)'>＋ 放大</button> "
               "<button onclick='zoom(0.8)'>－ 縮小</button> <button onclick='zoom(0)'>重設</button> "
               f"<span>{now().strftime('%Y-%m-%d %H:%M')} · 離線互動版（零外部參照）</span></div>"
               f"<div id=wrap><div id=stage>{inline}</div></div>"
               "<script>let s=1;function zoom(f){s=f?s*f:1;"
               "document.getElementById('stage').style.transform='scale('+s+')'}</script>"
               "</body></html>")
        return self.send_bytes(doc.encode(), "text/html; charset=utf-8", fname)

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

    def _interview_rows(self, c, user, scope="own", q="", itype="", dfrom="", dto="", ids=None):
        # ids: [(owner_id, interaction_id)]；非管理員強制只查自己池，管理員 scope=all 才跨池
        where = ["i.deleted_at IS NULL", "ct.deleted_at IS NULL"]
        args = []
        if not (user["role"] == "admin" and scope == "all"):
            where.append("i.owner_id=?"); args.append(user["id"])
        if ids is not None:
            if not ids: return []
            where.append("(" + " OR ".join("(i.owner_id=? AND i.id=?)" for _ in ids) + ")")
            for oid, iid in ids: args += [oid, iid]
        if itype:
            where.append("i.type=?"); args.append(itype)
        if dfrom:
            where.append("i.date>=?"); args.append(dfrom)
        if dto:
            where.append("i.date<=?"); args.append(dto)
        if q:
            like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            where.append("(ct.name LIKE ? ESCAPE '\\' OR ct.company LIKE ? ESCAPE '\\' OR i.content LIKE ? ESCAPE '\\' "
                         "OR EXISTS (SELECT 1 FROM attachments a WHERE a.interaction_id=i.id AND a.owner_id=i.owner_id "
                         "AND a.deleted_at IS NULL AND (a.filename LIKE ? ESCAPE '\\' OR a.text LIKE ? ESCAPE '\\')))")
            args += [like] * 5
        rows = c.execute(
            "SELECT i.id iid,i.owner_id,i.contact_id,i.type,i.date,i.content,i.next_step,i.next_date,"
            "ct.name,ct.company,u.email owner_email FROM interactions i "
            "JOIN contacts ct ON ct.owner_id=i.owner_id AND ct.id=i.contact_id "
            "JOIN users u ON u.id=i.owner_id WHERE " + " AND ".join(where) +
            " ORDER BY i.date DESC,i.id DESC LIMIT 1000", args).fetchall()
        out = []
        for r in rows:
            atts = c.execute("SELECT filename,size,created,extract_status,text FROM attachments "
                             "WHERE owner_id=? AND interaction_id=? AND deleted_at IS NULL ORDER BY id",
                             (r["owner_id"], r["iid"])).fetchall()
            d = dict(r); d["attachments"] = [dict(a) for a in atts]; out.append(d)
        return out

    def interviews_page(self, c, user, q):
        scope = "all" if (user["role"] == "admin" and q.get("scope") == "all") else "own"
        kw = q.get("q", "").strip(); itype = q.get("type", "")
        dfrom = q.get("from", ""); dto = q.get("to", "")
        rows = self._interview_rows(c, user, scope, kw, itype, dfrom, dto)
        scope_html = ""
        if user["role"] == "admin":
            scope_html = ("<select name=scope style='width:auto;margin:0'>"
                          f"<option value=own {'selected' if scope=='own' else ''}>我的池</option>"
                          f"<option value=all {'selected' if scope=='all' else ''}>全池（管理員）</option></select>")
        body = f"""<div class=card><h2>客戶訪談紀錄</h2>
        <p class=mut>跨聯絡人互動紀錄；勾選多筆後一次匯出 MD 或 Excel（含附件蒸餾文字）。範圍：{'全池（管理員）' if scope=='all' else '我的池'}；唯讀者可匯出自己可見範圍，匯出留稽核。</p>
        <form method=get action=/interviews><div class=row>
        <input name=q placeholder="搜尋姓名/公司/內容/附件文字…" value="{esc(kw)}">
        <select name=type><option value="">全部類型</option>{''.join(f'<option {"selected" if itype==t else ""}>{t}</option>' for t in ITYPES)}</select>
        <label class=mut>起<input type=date name=from value="{esc(dfrom)}"></label>
        <label class=mut>訖<input type=date name=to value="{esc(dto)}"></label>
        </div>{scope_html} <button>篩選</button> <span class=mut>共 {len(rows)} 筆</span></form></div>"""
        body += f"""<div class=card>
        <label><input type=checkbox id=selall style='width:auto'> 全選（目前清單 {len(rows)} 筆）</label>
        <span class=mut id=selcount>已選 0 筆</span>
        <form method=post action=/interviews/export id=exportform style='display:inline-flex;gap:6px;margin-left:10px;flex-wrap:wrap'>
        <input type=hidden name=csrf value="{esc(user['_csrf'])}"><input type=hidden name=ids id=exportids>
        <input type=hidden name=scope value="{scope}">
        <button name=fmt value=md>匯出 MD</button>
        <button name=fmt value=xlsx class=gray>匯出 Excel</button></form>
        <table><tr><th style='width:28px'></th><th>日期</th><th>聯絡人</th><th>類型</th><th>內容</th><th>下一步</th><th>附件</th></tr>"""
        for r in rows:
            att = "<br>".join(f"📎 {esc(a['filename'])}" for a in r["attachments"]) or "<span class=mut>—</span>"
            owner_note = f"<br><span class=mut>{esc(r['owner_email'])}</span>" if scope == "all" else ""
            body += (f"<tr><td><input type=checkbox class=selbox value='{r['owner_id']}:{r['iid']}' style='width:auto'></td>"
                     f"<td>{esc(r['date'])}</td>"
                     f"<td><a href='/c/{esc(r['contact_id'])}'><b>{esc(r['name'])}</b></a><br><span class=mut>{esc(r['company'])}</span>{owner_note}</td>"
                     f"<td><span class=tag>{esc(r['type'])}</span></td>"
                     f"<td>{esc(r['content'])}</td>"
                     f"<td>{esc(r['next_step'])}<br><span class=mut>{esc(r['next_date'])}</span></td>"
                     f"<td>{att}</td></tr>")
        body += """</table>
        <script>
        const boxes=()=>[...document.querySelectorAll('.selbox')];
        function upd(){const sel=boxes().filter(b=>b.checked);
          document.getElementById('selcount').textContent='已選 '+sel.length+' 筆';
          document.getElementById('exportids').value=sel.map(b=>b.value).join(',')}
        document.addEventListener('change',e=>{
          if(e.target.id==='selall')boxes().forEach(b=>b.checked=e.target.checked);
          upd()});
        document.getElementById('exportform').addEventListener('submit',e=>{upd();
          if(!boxes().some(b=>b.checked)){e.preventDefault();alert('請先勾選訪談紀錄')}});
        </script></div>"""
        self.send_html(page("訪談紀錄", body, user))

    def _xlsx_bytes(self, headers, rows):
        # 零相依 xlsx：inlineStr 儲存格；Excel 單格上限 32767 字，超限截斷並明列
        def col(n):
            s = ""
            n += 1
            while n:
                n, r = divmod(n - 1, 26); s = chr(65 + r) + s
            return s
        def cell(ref, v, style=""):
            v = "" if v is None else str(v)
            if len(v) > 32000:
                v = v[:32000] + f"\n…（附件文字過長，Excel 單格上限截斷，原長 {len(v)} 字；全文請匯出 MD）"
            v = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", v)
            return f'<c r="{ref}" t="inlineStr"{style}><is><t xml:space="preserve">{html.escape(v)}</t></is></c>'
        widths = [12, 16, 22, 10, 50, 30, 13, 30, 70, 22]
        cols = "".join(f'<col min="{i+1}" max="{i+1}" width="{w}" customWidth="1"/>' for i, w in enumerate(widths))
        trs = ["<row r=\"1\">" + "".join(cell(f"{col(i)}1", h, ' s="1"') for i, h in enumerate(headers)) + "</row>"]
        for ri, row in enumerate(rows, start=2):
            trs.append(f'<row r="{ri}">' + "".join(cell(f"{col(ci)}{ri}", v) for ci, v in enumerate(row)) + "</row>")
        sheet = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                 '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                 f'<cols>{cols}</cols><sheetViews><sheetView workbookViewId="0">'
                 '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>'
                 f'<sheetData>{"".join(trs)}</sheetData>'
                 f'<autoFilter ref="A1:{col(len(headers)-1)}{len(rows)+1}"/></worksheet>')
        styles = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                  '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                  '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>'
                  '<font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
                  '<fills count="2"><fill><patternFill patternType="none"/></fill>'
                  '<fill><patternFill patternType="gray125"/></fill></fills>'
                  '<borders count="1"><border/></borders>'
                  '<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/>'
                  '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" applyFont="1"/></cellXfs></styleSheet>')
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("[Content_Types].xml",
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                '<Default Extension="xml" ContentType="application/xml"/>'
                '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>')
            z.writestr("_rels/.rels",
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
            z.writestr("xl/workbook.xml",
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                '<sheets><sheet name="客戶訪談紀錄" sheetId="1" r:id="rId1"/></sheets></workbook>')
            z.writestr("xl/_rels/workbook.xml.rels",
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
                '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>')
            z.writestr("xl/styles.xml", styles)
            z.writestr("xl/worksheets/sheet1.xml", sheet)
        return buf.getvalue()

    def interviews_export(self, c, user, f):
        fmt = str(f.get("fmt", ""))
        if fmt not in ("md", "xlsx"):
            return self.send_html(page("錯誤", "<div class=card>匯出格式不正確</div>", user), 400)
        scope = "all" if (user["role"] == "admin" and f.get("scope") == "all") else "own"
        ids = []
        for part in str(f.get("ids", "")).split(","):
            m = re.fullmatch(r"(\d+):(\d+)", part.strip())
            if m: ids.append((int(m.group(1)), int(m.group(2))))
        ids = list(dict.fromkeys(ids))[:1000]
        if not ids:
            return self.send_html(page("錯誤", "<div class=card>未勾選任何訪談紀錄</div>", user), 400)
        rows = self._interview_rows(c, user, scope, ids=ids)
        if not rows:
            return self.send_html(page("錯誤", "<div class=card>勾選紀錄不存在或不在可匯出範圍</div>", user), 400)
        audit(c, user["email"], "interview_export", fmt,
              f"scope={scope} count={len(rows)} ids={','.join(str(r['owner_id'])+':'+str(r['iid']) for r in rows)}")
        c.commit()
        stamp = now().strftime("%Y%m%d-%H%M")
        scope_label = "全池（管理員）" if scope == "all" else "我的池"
        if fmt == "md":
            out = [f"# 客戶訪談紀錄", "", f"- 匯出時間：{ts()}", f"- 範圍：{scope_label}",
                   f"- 筆數：{len(rows)}", ""]
            for r in rows:
                out += [f"## {r['date']} {r['name']}（{r['company']}）", "",
                        f"- 類型：{r['type']}", f"- 內容：{r['content']}"]
                if r["next_step"] or r["next_date"]:
                    out.append(f"- 下一步：{r['next_step']} {r['next_date']}".rstrip())
                if scope == "all":
                    out.append(f"- 所屬池：{r['owner_email']}")
                out.append("")
                if r["attachments"]:
                    for a in r["attachments"]:
                        out += [f"### 附件：{a['filename']}", "",
                                f"（{fmt_size(a['size'])} · {(a['created'] or '')[:10]} · {a['extract_status']}）", "",
                                a["text"] or "（無文字）", ""]
                else:
                    out += ["（無附件）", ""]
            return self.send_bytes("\n".join(out).encode(), "text/markdown; charset=utf-8",
                                   f"客戶訪談紀錄-{stamp}.md")
        headers = ["日期", "姓名", "公司", "類型", "內容", "下一步", "下一步日期", "附件檔名", "附件文字", "所屬池"]
        xrows = []
        for r in rows:
            att_names = "\n".join(a["filename"] for a in r["attachments"])
            att_text = "\n\n".join(f"【{a['filename']}】\n{a['text'] or '（無文字）'}" for a in r["attachments"])
            xrows.append([r["date"], r["name"], r["company"], r["type"], r["content"],
                          r["next_step"], r["next_date"], att_names, att_text, r["owner_email"]])
        return self.send_bytes(self._xlsx_bytes(headers, xrows),
                               "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                               f"客戶訪談紀錄-{stamp}.xlsx")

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
        if d.get("products"): note += "\n產品興趣：" + "、".join(d["products"])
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
            w.writerow([LABELS[f] for f in FIELDS] + ["標籤", "產品標籤"])
            for d in rows: w.writerow([d.get(f, "") for f in FIELDS] + [",".join(d["labels"]), ",".join(d["products"])])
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
        if path == "/interaction/save" and "multipart/form-data" in self.headers.get("Content-Type", ""):
            if user["role"] == "viewer":
                return self.send_html(page("權限", "<div class=card>唯讀者不可修改。</div>", user), 403)
            fields, files = parse_multipart(raw, self.headers.get("Content-Type", ""))
            if not self.csrf_ok(user, fields):
                return self.send_html(page("錯誤", "<div class=card>CSRF 驗證失敗</div>", user), 400)
            att = [(fn, data) for name, fn, data in files if name == "attachments"]
            return self.interaction_post(c, user, path, fields, att)
        if not self.csrf_ok(user, f): return self.send_html(page("錯誤", "<div class=card>CSRF 驗證失敗</div>", user), 400)
        if path == "/logout":
            ck = SimpleCookie(self.headers.get("Cookie", ""))
            if "session" in ck: c.execute("DELETE FROM sessions WHERE token_hash=?", (sha(ck["session"].value),)); c.commit()
            return self.redirect("/", {"Set-Cookie": "session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"})
        if user["role"] == "viewer" and path not in ("/crm/bind-code", "/interviews/export"):
            return self.send_html(page("權限", "<div class=card>唯讀者不可修改。</div>", user), 403)
        if path == "/batch-grade":
            grade = str(f.get("grade", ""))
            if grade not in GRADES + ["clear"]:
                return self.send_html(page("錯誤", "<div class=card>分級值不正確</div>", user), 400)
            ids = [x.strip() for x in str(f.get("ids", "")).split(",") if x.strip()][:500]
            if not ids:
                return self.send_html(page("錯誤", "<div class=card>未勾選任何聯絡人</div>", user), 400)
            new_grade = "" if grade == "clear" else grade
            done = []
            for cid in ids:
                cur = c.execute("UPDATE contacts SET grade=?,updated=? WHERE owner_id=? AND id=? AND deleted_at IS NULL",
                                (new_grade, ts(), user["id"], cid))
                if cur.rowcount: done.append(cid)
            audit(c, user["email"], "batch_grade", new_grade or "clear",
                  f"count={len(done)} ids={','.join(done)}"); c.commit()
            label = f"{new_grade} 級" if new_grade else "清除分級"
            return self.redirect("/?msg=" + urllib.parse.quote(f"批次分級完成：{len(done)} 筆已套用「{label}」"))
        if path == "/batch-products":
            mode = str(f.get("mode", "add"))
            if mode not in ("add", "remove"):
                return self.send_html(page("錯誤", "<div class=card>套用模式不正確</div>", user), 400)
            ids = [x.strip() for x in str(f.get("ids", "")).split(",") if x.strip()][:500]
            tags = clean_products([f[f"prod{i}"] for i in range(60) if f.get(f"prod{i}")])
            if not ids:
                return self.send_html(page("錯誤", "<div class=card>未勾選任何聯絡人</div>", user), 400)
            if not tags:
                return self.send_html(page("錯誤", "<div class=card>未勾選任何產品標籤</div>", user), 400)
            register_product_tags(c, user["id"], tags)
            done = []
            for cid in ids:
                r = c.execute("SELECT products FROM contacts WHERE owner_id=? AND id=? AND deleted_at IS NULL",
                              (user["id"], cid)).fetchone()
                if not r: continue
                ps = parse_list(r["products"])
                new_ps = clean_products(ps + tags) if mode == "add" else [t for t in ps if t not in tags]
                c.execute("UPDATE contacts SET products=?,updated=? WHERE owner_id=? AND id=?",
                          (json.dumps(new_ps, ensure_ascii=False), ts(), user["id"], cid))
                done.append(cid)
            audit(c, user["email"], "batch_products", mode,
                  f"tags={','.join(tags)} count={len(done)} ids={','.join(done)}"); c.commit()
            verb = "加上" if mode == "add" else "移除"
            return self.redirect("/?msg=" + urllib.parse.quote(
                f"批次標籤完成：{len(done)} 筆已{verb}「{'、'.join(tags)}」"))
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
        if path in ("/products/add", "/products/delete", "/products/rename"):
            return self.product_tag_post(c, user, path, f)
        if path in ("/interaction/save", "/interaction/delete", "/attachment/delete"):
            return self.interaction_post(c, user, path, f)
        if path == "/interviews/export":
            return self.interviews_export(c, user, f)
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

    def product_tag_post(self, c, user, path, f):
        owner = user["id"]
        ensure_product_tag_defs(c, owner)
        if path == "/products/add":
            tag = str(f.get("tag", "")).strip()[:40]
            if not tag:
                return self.send_html(page("錯誤", "<div class=card>標籤名稱必填</div>", user), 400)
            cur = c.execute("INSERT OR IGNORE INTO product_tag_defs(owner_id,name,created) VALUES(?,?,?)",
                            (owner, tag, ts()))
            audit(c, user["email"], "product_tag_add", tag, "new" if cur.rowcount else "exists")
            c.commit()
            return self.redirect("/products?msg=" + urllib.parse.quote(
                f"標籤「{tag}」已新增" if cur.rowcount else f"標籤「{tag}」已存在"))
        if path == "/products/delete":
            tag = str(f.get("tag", "")).strip()
            removed = 0
            for r in c.execute("SELECT id,products FROM contacts WHERE owner_id=?", (owner,)).fetchall():
                ps = parse_list(r["products"])
                if tag in ps:
                    ps = [t for t in ps if t != tag]
                    c.execute("UPDATE contacts SET products=?,updated=? WHERE owner_id=? AND id=?",
                              (json.dumps(ps, ensure_ascii=False), ts(), owner, r["id"]))
                    removed += 1
            c.execute("DELETE FROM product_tag_defs WHERE owner_id=? AND name=?", (owner, tag))
            audit(c, user["email"], "product_tag_delete", tag, f"removed_from={removed}")
            c.commit()
            return self.redirect("/products?msg=" + urllib.parse.quote(
                f"標籤「{tag}」已刪除，自 {removed} 位聯絡人移除"))
        # rename
        old = str(f.get("old", "")).strip(); new = str(f.get("new", "")).strip()[:40]
        if not old or not new:
            return self.send_html(page("錯誤", "<div class=card>新名稱必填</div>", user), 400)
        if old == new:
            return self.redirect("/products")
        if c.execute("SELECT 1 FROM product_tag_defs WHERE owner_id=? AND name=?", (owner, new)).fetchone():
            return self.send_html(page("錯誤", f"<div class=card>標籤「{esc(new)}」已存在，請改用其他名稱或先刪除。</div>", user), 400)
        changed = 0
        for r in c.execute("SELECT id,products FROM contacts WHERE owner_id=?", (owner,)).fetchall():
            ps = parse_list(r["products"])
            if old in ps:
                ps = clean_products([new if t == old else t for t in ps])
                c.execute("UPDATE contacts SET products=?,updated=? WHERE owner_id=? AND id=?",
                          (json.dumps(ps, ensure_ascii=False), ts(), owner, r["id"]))
                changed += 1
        c.execute("UPDATE product_tag_defs SET name=? WHERE owner_id=? AND name=?", (new, owner, old))
        if not c.execute("SELECT 1 FROM product_tag_defs WHERE owner_id=? AND name=?", (owner, new)).fetchone():
            c.execute("INSERT OR IGNORE INTO product_tag_defs(owner_id,name,created) VALUES(?,?,?)", (owner, new, ts()))
        audit(c, user["email"], "product_tag_rename", old, f"->{new} changed={changed}")
        c.commit()
        return self.redirect("/products?msg=" + urllib.parse.quote(f"標籤已改名為「{new}」（{changed} 位聯絡人）"))

    def interaction_post(self, c, user, path, f, att_files=None):
        cid = str(f.get("contact_id", ""))
        ct = c.execute("SELECT * FROM contacts WHERE owner_id=? AND id=? AND deleted_at IS NULL", (user["id"], cid)).fetchone()
        if not ct: return self.send_html(page("404", "<div class=card>找不到聯絡人</div>", user), 404)
        if path == "/attachment/delete":
            r = c.execute("SELECT * FROM attachments WHERE id=? AND owner_id=? AND contact_id=? AND deleted_at IS NULL",
                          (int(f.get("id", 0)), user["id"], cid)).fetchone()
            if not r: return self.send_html("404", 404)
            if r["stored_name"]:
                p = os.path.join(ATTACH, str(user["id"]), os.path.basename(r["stored_name"]))
                if os.path.isfile(p): os.remove(p)
            c.execute("UPDATE attachments SET deleted_at=?,text='' WHERE id=?", (ts(), r["id"]))
            audit(c, user["email"], "attachment_delete", cid,
                  f"interaction={r['interaction_id']} file={r['filename']} size={r['size']}")
            c.commit(); return self.redirect(f"/c/{cid}")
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
        # 附件先驗證（格式/大小），不合格不動互動資料
        if att_files:
            for fn, data in att_files:
                ext = clean_filename(fn).rsplit(".", 1)[-1].lower() if "." in fn else ""
                if ext in ATTACH_IMG_EXTS:
                    return self.send_html(page("錯誤", f"<div class=card>附件「{esc(clean_filename(fn))}」為圖片：蒸餾後只保留文字，圖片無文字可保留，不接受上傳</div>", user), 400)
                if ext not in ATTACH_EXTS or len(data) > ATTACH_MAX or not data:
                    return self.send_html(page("錯誤", f"<div class=card>附件「{esc(clean_filename(fn))}」格式不支援、為空檔或超過 5MB（限 xlsx/xls/docx/doc/pdf/txt/md）</div>", user), 400)
        iid = int(f["id"]) if f.get("id") else None
        if f.get("id"):
            cur = c.execute("UPDATE interactions SET type=?,date=?,content=?,next_step=?,next_date=?,updated=? WHERE id=? AND owner_id=? AND contact_id=? AND deleted_at IS NULL",
                            (itype, date, content, nxt_step, nxt_date, ts(), int(f["id"]), user["id"], cid))
            if not cur.rowcount: return self.send_html("404", 404)
            sync_contact_crm(c, user["id"], cid, prefer_next=nxt_date or None, next_step=nxt_step)
            audit(c, user["email"], "interaction_update", cid, str(f["id"]))
        else:
            iid = add_interaction(c, user["id"], cid, itype, date, content, nxt_step, nxt_date)
            audit(c, user["email"], "interaction_add", cid, str(iid))
        if att_files:
            err = save_attachments(c, user, cid, iid, att_files)
            if err:
                c.rollback()
                return self.send_html(page("錯誤", f"<div class=card>{esc(err)}</div>", user), 400)
        c.commit()
        back = str(f.get("return_to", ""))
        if back in ("/", "/today", "/map", "/crm") or back.startswith("/products?tag="):
            return self.redirect(back)
        return self.redirect(f"/c/{cid}")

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
            cols = ["id", "owner_id"] + FIELDS + ["labels", "products", "source", "created", "updated"]
            vals = [nid, user["id"]] + [d.get(x, "") for x in FIELDS] + [json.dumps(d["labels"], ensure_ascii=False),
                    json.dumps(d["products"], ensure_ascii=False),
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
                try: send_mail_async(em, "[人脈管理器] 登入驗證碼", f"您的 One-time PIN：{code}\n10 分鐘內有效，單次使用。非本人操作請忽略。")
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
                cols = ["id", "owner_id"] + FIELDS + ["labels", "products", "source", "created", "updated"]
                vals = [cid, user["id"]] + [str(d.get(x, "") or "") for x in FIELDS] + [json.dumps(parse_list(d.get("labels")), ensure_ascii=False),
                        json.dumps(clean_products(parse_list(d.get("products"))), ensure_ascii=False), "json-import", ts(), ts()]
                c.execute(f"INSERT OR IGNORE INTO contacts({','.join(cols)}) VALUES({','.join('?'*len(cols))})", vals); n += 1
            for d in payload.get("contacts", []):
                register_product_tags(c, user["id"], clean_products(parse_list(d.get("products"))))
            audit(c, user["email"], "import_json", "", str(n)); c.commit()
            return self.send_html(page("匯入", f"<div class=card>已處理 {n} 筆（既有 id 不覆蓋）。</div>", user))
        # /save
        cid = fields.get("id") or secrets.token_hex(4)
        vals = {f: fields.get(f, "").strip() for f in FIELDS}
        if vals.get("grade") not in GRADES: vals["grade"] = ""
        if not vals["name"]: return self.send_html(page("錯誤", "<div class=card>姓名必填</div>", user), 400)
        labels = [x.strip() for x in re.split(r"[,，、;；]", fields.get("labels", "")) if x.strip()][:30]
        products = clean_products([fields[f"prod{i}"] for i in range(60) if fields.get(f"prod{i}")]
                                  + [x for x in re.split(r"[,，、;；]", fields.get("products_custom", "")) if x.strip()])
        register_product_tags(c, user["id"], products)
        exists = c.execute("SELECT 1 FROM contacts WHERE owner_id=? AND id=?", (user["id"], cid)).fetchone()
        if exists:
            c.execute(f"UPDATE contacts SET {','.join(f+'=?' for f in FIELDS)},labels=?,products=?,updated=? WHERE owner_id=? AND id=?",
                      [vals[f] for f in FIELDS] + [json.dumps(labels, ensure_ascii=False),
                       json.dumps(products, ensure_ascii=False), ts(), user["id"], cid])
            audit(c, user["email"], "update", cid)
        else:
            cols = ["id", "owner_id"] + FIELDS + ["labels", "products", "source", "created", "updated"]
            c.execute(f"INSERT INTO contacts({','.join(cols)}) VALUES({','.join('?'*len(cols))})",
                      [cid, user["id"]] + [vals[f] for f in FIELDS] + [json.dumps(labels, ensure_ascii=False),
                       json.dumps(products, ensure_ascii=False), "manual", ts(), ts()])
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
        keep_products = parse_list(existed["products"]) if existed else clean_products(parse_list(d.get("products")))
        cols = ["id", "owner_id"] + FIELDS + ["labels", "products", "source", "created", "updated"]
        c.execute(f"INSERT OR REPLACE INTO contacts({','.join(cols)}) VALUES({','.join('?'*len(cols))})",
                  [cid, u["id"]] + [vals[x] for x in FIELDS] + [json.dumps(parse_list(d.get("labels")), ensure_ascii=False),
                   json.dumps(keep_products, ensure_ascii=False), "scanner-ingest",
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
                    try: send_mail_async(em, "[名片掃描] 登入驗證碼", f"您的 One-time PIN：{code}\n10 分鐘內有效，單次使用。非本人操作請忽略。")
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
        srv = ThreadingHTTPServer(("127.0.0.1", PORT), H); srv.daemon_threads = True; srv.request_queue_size = 64; srv.serve_forever()
