#!/usr/bin/env python3
# Business card scanner - Osaka your-server, Python stdlib only.
# Listens 127.0.0.1 only; public access via Cloudflare Tunnel
# (card.example.com; Tailscale Funnel closed 2026-12-13).
# Flow: upload photo -> Inferway Qwen3.8 vision -> JSON (fields + category + industry)
#       -> user edits -> save to data/cards.jsonl -> list / export CSV.
# No key / DRY_RUN=1 => mock parse, no Gemini call (for testing).
import base64, csv, hashlib, hmac, io, json, os, re, secrets, subprocess, sys, tarfile, threading, time, uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
try:
    from preprocess import preprocess_image, rotate_jpeg
except Exception:
    preprocess_image = None  # OpenCV missing -> scan uses original image
    rotate_jpeg = None
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

BASE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE, "data")
os.makedirs(DATA_DIR, exist_ok=True)
CARDS_FILE = os.path.join(DATA_DIR, "cards.jsonl")
IMAGES_DIR = os.path.join(DATA_DIR, "images")
os.makedirs(IMAGES_DIR, exist_ok=True)

CACHE_FILE = os.path.join(DATA_DIR, "extract_cache.json")
CACHE_MAX = 200  # 最多保留筆數，超過時淘汰最舊者（FIFO）
CACHE_LOCK = threading.Lock()
# Async /scan jobs: POST /scan {async:true} returns a job id at once
# and the browser polls /scan-status, so channel recognition may
# wait up to AGENT_CHANNEL_TIMEOUT_S (900s) without hitting the
# Cloudflare Tunnel proxy read timeout (~100-125s, error 524).
SCAN_JOBS = {}
SCAN_JOBS_LOCK = threading.Lock()
SCAN_JOB_TTL = 3600
_SCAN_CTX = threading.local()

def _cache_load():
    # 讀取快取檔；任何錯誤都回傳空 dict（fail open，絕不中斷辨識）
    try:
        if os.path.exists(CACHE_FILE):
            with open(CACHE_FILE, encoding="utf-8") as fh:
                d = json.load(fh)
            if isinstance(d, dict):
                return d
    except Exception:
        pass
    return {}

def _cache_save(cache):
    try:
        tmp = CACHE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(cache, fh, ensure_ascii=False)
        os.replace(tmp, CACHE_FILE)
    except Exception:
        pass

def _norm_rotation(v):
    """正規化照片旋轉角度：回傳 0/90/180/270（順時針），無法判斷回 0（不旋轉）。"""
    try:
        d = int(round(float(v)))
    except Exception:
        return 0
    return (int(round((((d % 360) + 360) % 360) / 90.0)) * 90) % 360

def cache_lookup(img_hash):
    """查快取：命中回傳 (欄位 dict, rotation dict, model)，未命中或任何
    錯誤回傳 None。舊版快取條目沒有 rotation，視為未命中，讓重掃能取得
    旋轉資訊、照片轉正。Groq/Inferway/Gemini 任一來源的結果都可命中。"""
    try:
        with CACHE_LOCK:
            c = _cache_load()
        e = c.get(img_hash)
        if isinstance(e, dict) and isinstance(e.get("card"), dict) and isinstance(e.get("rotation"), dict):
            _m = e.get("model", MODEL)
            if _m not in KNOWN_MODELS and not (
                    isinstance(_m, str) and (_m.startswith("channel:")
                                             or _m.startswith("mail:"))):
                return None
            card = {f: str(e["card"].get(f, "") or "") for f in FIELDS}
            rot = {"front": _norm_rotation(e["rotation"].get("front")),
                   "back": _norm_rotation(e["rotation"].get("back"))}
            return card, rot, e.get("model", MODEL)
    except Exception:
        pass
    return None

def cache_store(img_hash, card, rotation, model=None):
    """寫入快取：FIELDS 欄位＋旋轉角度＋時間戳＋實際使用的模型；
    超過上限淘汰最舊者。失敗結果永不寫入（呼叫端保證）。"""
    try:
        with CACHE_LOCK:
            c = _cache_load()
            c[img_hash] = {"card": {f: str(card.get(f, "") or "") for f in FIELDS},
                           "rotation": {"front": _norm_rotation((rotation or {}).get("front")),
                                        "back": _norm_rotation((rotation or {}).get("back"))},
                           "ts": now_iso(), "model": model or MODEL}
            while len(c) > CACHE_MAX:
                oldest = min(c, key=lambda k: c[k].get("ts", ""))
                del c[oldest]
            _cache_save(c)
    except Exception:
        pass


def load_env():
    p = os.path.join(BASE, ".env")
    if os.path.exists(p):
        for line in open(p, encoding="utf-8"):
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
load_env()

PORT = int(os.environ.get("PORT", "8080"))
MODEL = os.environ.get("INFERWAY_MODEL", "qwen/qwen4-35b-a3b-uncensored")
INFERWAY_KEY = os.environ.get("INFERWAY_API_KEY", "")
# 辨識來源順位（2026-12-19 使用者指示調整）：Groq 主力 ->
# Inferway 備援 -> Gemini 第三備援。同 prompt、同圖片、同解析；
# 金鑰只讀副機 .env，未設定者自動跳過。
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.8-flash")
GEMINI_KEY = os.environ.get("GEMINI_API_KEY", "")
# Groq 主力（OpenAI 相容 API，qwen/qwen3.8-27b 視覺模型，與
# Inferway 同系；2026-12-19 實測最快且可靠，使用者指示升為主力）。
GROQ_MODEL = os.environ.get("GROQ_MODEL", "qwen/qwen3.8-27b")
GROQ_KEY = os.environ.get("GROQ_API_KEY", "")
KNOWN_MODELS = (MODEL, GEMINI_MODEL, GROQ_MODEL)

def _provider_of(model):
    if isinstance(model, str) and (model.startswith("channel:")
                                   or model.startswith("mail:")):
        return model
    if model == GEMINI_MODEL:
        return "gemini"
    if model == GROQ_MODEL:
        return "groq"
    return "inferway"
# 整合第二期（2026-12-23）：帳號併入人脈管理器（contacts），email +
# One-time PIN 登入、三級角色、存檔進登入者自己的池。舊單一密碼
# APP_PASSWORD 與 X-Access-Token 已完全退役（無法區分使用者/池；
# 緊急備援改用 contacts 管理員核發的一次性登入連結與 OTP 重寄）。
# 驗證與寫入經 contacts 內部 API（同機 127.0.0.1，INGEST_TOKEN 認證，
# token 只在主機 .env）。
CONTACTS_URL = os.environ.get("CONTACTS_URL", "http://127.0.0.1:8097")
CONTACTS_INGEST_TOKEN = os.environ.get("CONTACTS_INGEST_TOKEN", "")
MAX_UPLOAD = 10 * 1024 * 1024  # P1: 10 MB per request
# P1: per-IP rate limits (count, window seconds)
RATE_LIMITS = {"/scan": (10, 60), "/save": (30, 60), "/login": (10, 60)}
SESSION_TTL = 30 * 24 * 3600  # P0: 30 days
SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASSWORD = os.environ.get("SMTP_APP_PASSWORD", "")
DRY_RUN = os.environ.get("DRY_RUN", "0") == "1" or not INFERWAY_KEY

# --- P0 session store (in-memory; restart logs everyone out) ---
_SESSIONS = {}
_SESSION_LOCK = threading.Lock()

def new_session(email, role):
    tok = secrets.token_urlsafe(32)
    with _SESSION_LOCK:
        _SESSIONS[tok] = {"exp": time.time() + SESSION_TTL,
                          "email": email, "role": role}
    return tok

def session_user(tok):
    """回傳 {email, role} 或 None。session 在記憶體，重啟即登出。"""
    if not tok:
        return None
    with _SESSION_LOCK:
        rec = _SESSIONS.get(tok)
        if not rec:
            return None
        if rec["exp"] < time.time():
            del _SESSIONS[tok]
            return None
        return {"email": rec["email"], "role": rec["role"]}

def contacts_api(path, payload, timeout=15):
    """同機 contacts 內部 API。回傳 (http_code, dict)。"""
    if not CONTACTS_INGEST_TOKEN:
        return 0, {"error": "CONTACTS_INGEST_TOKEN 未設定"}
    req = Request(CONTACTS_URL + path,
                  data=json.dumps(payload, ensure_ascii=False).encode(),
                  headers={"Content-Type": "application/json",
                           "X-Ingest-Token": CONTACTS_INGEST_TOKEN},
                  method="POST")
    try:
        with urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode() or "{}")
        except Exception:
            return e.code, {"error": "contacts API error"}
    except Exception as e:
        return 0, {"error": "contacts 連線失敗：" + str(e)[:120]}

def ingest_to_contacts(card):
    """存檔即寫入登入者自己的池（含處理後正反面照片）。回傳 (ok, err)。"""
    owner = (card.get("owner_email") or "").strip().lower()
    if not owner:
        return False, "無登入者 email"
    contact = {f: card.get(f, "") for f in FIELDS}
    contact.update({"id": card.get("id", ""), "metAt": card.get("metAt", ""),
                    "metVia": card.get("metVia", ""),
                    "labels": _norm_labels(card.get("labels"))})
    for key, bkey in (("image", "image_base64"), ("image_back", "image_back_base64")):
        fn = card.get(key)
        if fn:
            path = os.path.join(IMAGES_DIR, fn)
            if os.path.exists(path):
                with open(path, "rb") as fh:
                    contact[bkey] = base64.b64encode(fh.read()).decode()
    code, resp = contacts_api("/api/ingest",
                              {"owner_email": owner, "contact": contact},
                              timeout=30)
    if code == 200 and resp.get("ok"):
        return True, ""
    return False, (resp.get("error") or ("HTTP %s" % code))[:160]

def drop_session(tok):
    if not tok:
        return
    with _SESSION_LOCK:
        _SESSIONS.pop(tok, None)

def session_from_cookie(cookie_header):
    if not cookie_header:
        return ""
    for part in cookie_header.split(";"):
        part = part.strip()
        if part.startswith("session="):
            return part[len("session="):].strip()
    return ""

# --- P1 in-memory per-IP rate limiter ---
_RATE = {}
_RATE_LOCK = threading.Lock()

def rate_ok(ip, route):
    limit, window = RATE_LIMITS[route]
    now = time.time()
    with _RATE_LOCK:
        lst = _RATE.setdefault((ip, route), [])
        lst[:] = [t for t in lst if now - t < window]
        if len(lst) >= limit:
            return False
        lst.append(now)
        return True

CATEGORIES = ["客戶", "供應商", "合作夥伴", "同業", "其他"]
INDUSTRIES = ["塑膠", "化工", "機械", "電子", "貿易", "其他"]
FIELDS = ["name", "name_alt", "name_alt_lang", "company", "title", "department",
          "phone", "extension", "mobile", "fax", "email", "website", "address",
          "address_alt", "address_alt_lang", "notes", "category", "industry"]

# 個人脈絡（使用者手填，非辨識欄位，不送 Inferway）。欄位名與人脈管理器
# context 對齊：metAt=認識場合、metVia=介紹人、labels=標籤（list），
# 讓自動匯入能把脈絡帶進管理器的關係地圖。長度上限比照管理器。
CONTEXT_FIELDS = ["metAt", "metVia", "labels"]

def _norm_labels(v):
    """標籤正規化：接受逗號分隔字串或 list，回傳去空白、去重、截斷後的 list
    （每支最多 40 字、最多 30 支，比照管理器上限）。"""
    if isinstance(v, str):
        parts = re.split(r"[,，、;；]", v)
    elif isinstance(v, (list, tuple)):
        parts = [str(x) for x in v]
    else:
        parts = []
    out = []
    for p in parts:
        p = p.strip()[:40]
        if p and p not in out:
            out.append(p)
        if len(out) >= 30:
            break
    return out

PROMPT = """你是名片辨識助手。看這張名片照片，抽出以下欄位，回傳純 JSON（不要 markdown、不要解釋）：
name（姓名）, company（公司）, title（職稱）, department（部門）, phone（公司電話）, extension（分機）, mobile（手機）, fax（傳真）, email, website, address（地址）, notes（其他資訊，如統編、LINE ID）
name_alt（第二語系姓名）, name_alt_lang（語系，如 英文、日文、韓文）, address_alt（第二語系地址）, address_alt_lang（語系）
category 只能填：客戶、供應商、合作夥伴、同業、其他；無法判斷填「其他」，不要硬猜。
industry 只能填：塑膠、化工、機械、電子、貿易、其他；依公司名稱與業務判斷，無法判斷填「其他」。
缺失欄位填空字串，不要編造。
電話一律純數字，不加 dash、空白：03-473-5050→034735050，0912-338-387→0912338387，+886-3-473-5050→034735050（+886 換成 0）。
公司電話若有分機（分機 321、ext. 321、#321、轉 321），號碼放 phone，分機放 extension，勿寫進 phone。
名片若有兩種語言，第二語系姓名／地址填 name_alt／address_alt，語系填 name_alt_lang／address_alt_lang（英文、日文、韓文、其他）；只有一種語言時 alt 欄位留空。
多支電話或多個 Email：第一個填欄位，其餘寫 notes（如「電話2：…」「Email2：…」）。
姓名或部門旁的縮寫職級標記（如 GL）不要丟棄：明確是職稱就填 title，否則寫入 notes（如「職級標記：GL」）。
front_rotation（數字）：正面照片需順時針旋轉幾度文字才會正向，只能填 0、90、180、270，已正向填 0。"""

PROMPT_MERGE = """
第二張是同一張名片的背面。回答前先逐欄位對照正反兩面再合併：每個欄位從有寫的那一面取，兩面都有時取較完整明確的一面；正面為主、背面補正面空白。
職稱：任一面有職稱就填 title，不要留空；一面是縮寫職級標記（如 GL）、另一面是完整職稱（如 MANAGER）時，title 填完整職稱，縮寫標記寫入 notes。
部門與職稱分工：組織單位（事業部／本部／部／課／営業1G 這類組別名）一律放 department，不要放 title；兩面寫法不同時，以較完整的一面為準合併 department。
背面若是另一種語言，姓名／地址填 name_alt／address_alt，語系填 name_alt_lang／address_alt_lang；同語系但內容不同者寫入 notes；正面 category／industry 為「其他」而背面可判斷時，採用背面的分類。
電話跨面去重：同一號碼只出現一次；phone 填代表號，其餘（直通等）寫 notes 並標明（如「直通電話：…」），兩面標示不一致時以有標示的一面為準。
另外回傳 back_rotation（數字）：背面照片需順時針旋轉幾度文字才會正向，只能填 0、90、180、270，已正向填 0。"""


MOCK_CARD = {
    "name": "陳小明", "company": "香純滴雞精股份有限公司", "title": "業務經理",
    "department": "業務部", "phone": "0412345678", "extension": "",
    "mobile": "0912345678",
    "fax": "", "email": "sales@example.com", "website": "https://example.com",
    "address": "彰化縣彰化市中山路一段1號", "notes": "DRY_RUN 測試資料",
    "category": "客戶", "industry": "貿易",
    "name_alt": "", "name_alt_lang": "", "address_alt": "", "address_alt_lang": "",
}

def now_iso():
    return datetime.now(timezone.utc).isoformat()

def load_cards():
    out = []
    if os.path.exists(CARDS_FILE):
        for line in open(CARDS_FILE, encoding="utf-8"):
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except Exception:
                    pass
    return out

def save_card(card, owner_email=""):
    card = normalize_card(card)
    img_b64 = card.pop("image_base64", None)
    img_back_b64 = card.pop("image_back_base64", None)
    # 掃描時模型判斷的旋轉角度（順時針 0/90/180/270）；不寫入紀錄，
    # 儲存的照片本身已轉正。缺失或異常一律不旋轉，絕不擋儲存。
    rot_front = _norm_rotation(card.pop("image_rotation", 0))
    rot_back = _norm_rotation(card.pop("image_back_rotation", 0))
    for f in FIELDS:
        card.setdefault(f, "")
    if card.get("category") not in CATEGORIES:
        card["category"] = "其他"
    if card.get("industry") not in INDUSTRIES:
        card["industry"] = "其他"
    card["email_to"] = normalize_recipients(card.get("email_to"))
    card["id"] = card.get("id") or uuid.uuid4().hex[:8]
    card["created_at"] = card.get("created_at") or now_iso()
    # 記錄實際辨識來源（前端帶回 /scan 的 model）；只接受已知模型，
    # 缺失或異常一律記 Groq 主力模型。
    if card.get("model") not in KNOWN_MODELS and not (
            isinstance(card.get("model"), str)
            and (card["model"].startswith("channel:")
                 or card["model"].startswith("mail:"))
            and re.fullmatch(r"(channel|mail):[A-Za-z0-9_.@-]{1,80}",
                             card["model"])):
        card["model"] = GROQ_MODEL
    card["provider"] = _provider_of(card["model"])
    card["dry_run"] = DRY_RUN
    card["owner_email"] = (owner_email or "").strip().lower()
    card["emailed"] = False
    card["email_error"] = ""
    card["contacts_synced"] = False
    card["contacts_error"] = ""
    if img_b64:
        try:
            raw = base64.b64decode(img_b64)
            if preprocess_image is not None:
                raw, _info = preprocess_image(raw, rotate_cw=rot_front, mode="archive")
            elif rotate_jpeg is not None and rot_front:
                raw = rotate_jpeg(raw, rot_front)
            fn = card["id"] + ".jpg"
            with open(os.path.join(IMAGES_DIR, fn), "wb") as fh:
                fh.write(raw)
            card["image"] = fn
        except Exception:
            card["image"] = ""
    if img_back_b64:
        try:
            raw = base64.b64decode(img_back_b64)
            if preprocess_image is not None:
                raw, _info = preprocess_image(raw, rotate_cw=rot_back, mode="archive")
            elif rotate_jpeg is not None and rot_back:
                raw = rotate_jpeg(raw, rot_back)
            fn = card["id"] + "-back.jpg"
            with open(os.path.join(IMAGES_DIR, fn), "wb") as fh:
                fh.write(raw)
            card["image_back"] = fn
        except Exception:
            card["image_back"] = ""
    # 存檔即進自己池；失敗不擋存檔/郵件，旗標留待重試（重複存檔時補送）。
    synced, sync_err = ingest_to_contacts(card)
    card["contacts_synced"] = synced
    card["contacts_error"] = "" if synced else sync_err
    ok, err = send_card_email(card)
    card["emailed"] = ok
    card["email_error"] = "" if ok else (err or "")
    with open(CARDS_FILE, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(card, ensure_ascii=False) + "\n")
    return card

def build_card_email(card):
    """EmailMessage for one saved card: subject carries both classifications."""
    from email.message import EmailMessage
    msg = EmailMessage()
    msg["From"] = SMTP_USER
    msg["To"] = normalize_recipients(card.get("email_to"))
    msg["Subject"] = "[名片][{c}][{i}] {co} - {n}".format(
        c=card.get("category", "其他"), i=card.get("industry", "其他"),
        co=card.get("company", ""), n=card.get("name", ""))
    lines = [("對象分類", card.get("category", "")), ("產業分類", card.get("industry", "")),
             ("收件者", normalize_recipients(card.get("email_to"))),
             ("姓名", card.get("name", "")),
             (_alt_label("第二語系姓名", card.get("name_alt_lang", "")), card.get("name_alt", "")),
             ("公司", card.get("company", "")),
             ("職稱", card.get("title", "")), ("部門", card.get("department", "")),
             ("公司電話", card.get("phone", "")), ("分機", card.get("extension", "")),
             ("手機", card.get("mobile", "")), ("傳真", card.get("fax", "")),
             ("Email", card.get("email", "")), ("網站", card.get("website", "")),
             ("地址", card.get("address", "")),
             (_alt_label("第二語系地址", card.get("address_alt_lang", "")), card.get("address_alt", "")),
             ("備註", card.get("notes", "")),
             ("認識場合", card.get("metAt", "")), ("介紹人", card.get("metVia", "")),
             ("標籤", "、".join(_norm_labels(card.get("labels")))),
             ("儲存時間", card.get("created_at", "")), ("名片編號", card.get("id", ""))]
    msg.set_content("\n".join(f"{k}：{v}" for k, v in lines if v != "") + "\n")
    for key in ("image", "image_back"):
        img = card.get(key)
        if img:
            path = os.path.join(IMAGES_DIR, img)
            if os.path.exists(path):
                with open(path, "rb") as fh:
                    msg.add_attachment(fh.read(), maintype="image", subtype="jpeg", filename=img)
    # Structured contact record: the archive email carries the .vcf too,
    # so Muse Mail (and any mailbox) holds a complete importable contact.
    try:
        vcf = build_vcard(card)
        msg.add_attachment(vcf.encode("utf-8"), maintype="text", subtype="vcard",
                           filename=(card.get("id") or "contact") + ".vcf")
    except Exception:
        pass
    return msg


def send_card_email(card):
    """Direct SMTP send from the host. Returns (True, None) or (False, error)."""
    recipients = parse_recipients(card.get("email_to"))
    if not recipients:
        return False, "未填寫收件者"
    if not SMTP_USER or not SMTP_PASSWORD:
        return False, "尚未設定 SMTP（SMTP_USER / SMTP_APP_PASSWORD）"
    import smtplib
    try:
        msg = build_card_email(card)
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30) as server:
            server.starttls()
            server.login(SMTP_USER, SMTP_PASSWORD)
            refused = server.send_message(msg, to_addrs=recipients)
        if refused:
            # 部分收件者被拒：其餘已寄達，不宣稱全數送達；重寄會重複寄給已寄達者。
            return False, "部分收件者被拒（其餘已寄達）：" + ", ".join(sorted(refused))
        return True, None
    except smtplib.SMTPRecipientsRefused as e:
        return False, "收件者全數被拒：" + ", ".join(sorted(e.recipients))[:180]
    except Exception as e:
        return False, str(e)[:200]


def vcard_escape(v):
    return (v or "").replace("\\", "\\\\").replace("\n", "\\n").replace(",", "\\,").replace(";", "\\;")


def build_vcard(card):
    """vCard 3.0 (UTF-8) for one saved card; iPhone opens it as '加入聯絡人'."""
    def esc(v):
        return vcard_escape(v)
    name = card.get("name", "")
    # N: whole name in one component on purpose. Splitting given/family
    # by spaces mangles family-first names (Chen Xiao-Ming, 陳小明);
    # iPhone displays FN, so N is only a fallback identifier.
    lines = ["BEGIN:VCARD", "VERSION:3.0",
             "FN:" + esc(name),
             "N:" + esc(name) + ";;;;",
             "ORG:" + esc(card.get("company", "")),
             "TITLE:" + esc(card.get("title", ""))]
    _tel = _tel_uri(card.get("phone"), card.get("extension"))
    if _tel:
        lines.append("TEL;TYPE=WORK,VOICE:" + _tel)
    elif card.get("phone"):
        lines.append("TEL;TYPE=WORK,VOICE:" + esc(card["phone"]))
    _tel = _tel_uri(card.get("mobile"))
    if _tel:
        lines.append("TEL;TYPE=CELL,VOICE:" + _tel)
    elif card.get("mobile"):
        lines.append("TEL;TYPE=CELL,VOICE:" + esc(card["mobile"]))
    _tel = _tel_uri(card.get("fax"))
    if _tel:
        lines.append("TEL;TYPE=FAX:" + _tel)
    elif card.get("fax"):
        lines.append("TEL;TYPE=FAX:" + esc(card["fax"]))
    if card.get("email"):
        lines.append("EMAIL:" + esc(card["email"]))
    if card.get("website"):
        lines.append("URL:" + esc(card["website"]))
    if card.get("address"):
        lines.append("ADR:;;" + esc(card["address"]) + ";;;;")
    note_parts = [card.get("notes", "")]
    if card.get("name_alt"):
        note_parts.append(_alt_label("第二語系姓名", card.get("name_alt_lang", "")) + "：" + card["name_alt"])
    if card.get("address_alt"):
        note_parts.append(_alt_label("第二語系地址", card.get("address_alt_lang", "")) + "：" + card["address_alt"])
    note_parts.append("對象分類：" + card.get("category", "") + "／產業分類：" + card.get("industry", ""))
    note = "\n".join(x for x in note_parts if x)
    if note:
        lines.append("NOTE:" + esc(note))
    if card.get("created_at"):
        lines.append("REV:" + card["created_at"].replace("-", "").replace(":", "").split(".")[0] + "Z")
    lines.append("END:VCARD")
    return "\r\n".join(lines) + "\r\n"


_QR_LABEL = {"name": "姓名", "company": "公司", "title": "職稱", "department": "部門",
             "phone": "公司電話", "mobile": "手機", "fax": "傳真", "email": "Email",
             "website": "網站", "address": "地址"}


def _parse_qr_contact(raw):
    """Parse a QR vCard / MECARD payload into a FIELDS subset (CardKeep
    qr_content.dart classify + toParsed, stdlib only)."""
    out = {}
    if not raw:
        return out
    t = raw.strip()
    if t.upper().startswith("BEGIN:VCARD"):
        text = re.sub(r"\r\n[ \t]", "", t.replace("\r\n", "\n"))
        for line in text.split("\n"):
            if ":" not in line:
                continue
            key, _, val = line.partition(":")
            key = key.strip().upper()
            val = val.strip()
            if not val:
                continue
            base = key.split(";")[0]
            if base == "FN":
                out["name"] = val
            elif base == "ORG":
                out["company"] = val.split(";")[0]
            elif base == "TITLE":
                out["title"] = val
            elif base == "TEL":
                if "FAX" in key:
                    out.setdefault("fax", val)
                elif "CELL" in key:
                    out.setdefault("mobile", val)
                else:
                    out.setdefault("phone", val)
            elif base == "EMAIL":
                out.setdefault("email", val)
            elif base == "URL":
                out.setdefault("website", val)
            elif base == "ADR":
                parts = [x for x in val.split(";") if x]
                out["address"] = " ".join(parts) if parts else val
            elif base == "NOTE":
                out["notes"] = val
    elif t.upper().startswith("MECARD:"):
        for part in t[len("MECARD:"):].split(";"):
            part = part.strip()
            if ":" not in part:
                continue
            key, _, val = part.partition(":")
            key = key.strip().upper()
            val = val.strip().replace("\\:", ":").replace("\\;", ";").replace("\\\\", "\\")
            if not val:
                continue
            if key == "N":
                out["name"] = val.replace(",", " ")
            elif key == "ORG":
                out["company"] = val
            elif key == "TITLE":
                out["title"] = val
            elif key == "TEL":
                out.setdefault("phone", val)
            elif key == "EMAIL":
                out.setdefault("email", val)
            elif key == "URL":
                out.setdefault("website", val)
            elif key == "ADR":
                out["address"] = val
            elif key == "NOTE":
                out["notes"] = val
    return out


def _norm_compare(a):
    return re.sub(r"[^a-z0-9]", "", (a or "").lower())


def _digits(a):
    return re.sub(r"\D", "", a or "")


def merge_qr_card(card, qr_fields):
    """CardKeep mergeStructured, simplified: the QR contact wins, the LLM
    result fills gaps; disagreements are returned as Chinese labels so the
    form can ask the user to confirm. Returns (merged, conflicts)."""
    merged = dict(card)
    conflicts = []
    for k in ("name", "company", "title", "department", "phone", "mobile", "fax",
              "email", "website", "address"):
        q = (qr_fields.get(k) or "").strip()
        c = (merged.get(k) or "").strip()
        if not q:
            continue
        if not c:
            merged[k] = q
        else:
            same = (_digits(q) == _digits(c)) if k in ("phone", "mobile", "fax") \
                else (_norm_compare(q) == _norm_compare(c))
            if not same:
                conflicts.append(_QR_LABEL.get(k, k))
    qn = (qr_fields.get("notes") or "").strip()
    if qn and qn not in (merged.get("notes") or ""):
        merged["notes"] = ((merged.get("notes") or "") + "\n" + qn).strip()
    return merged, conflicts


def _card_signature(card):
    """Comparable content of a normalized card, minus ids/timestamps/photos.
    Used by the double-tap idempotency guard: an identical payload saved
    twice in a row is one save, while an edited re-save (any field changed)
    still goes through. Context fields (metAt/metVia/labels) are included:
    they are user-entered content, so a re-save with different context is
    an edit, not a double-tap (same reasoning as email_to)."""
    base = tuple((card.get(k) or "") for k in FIELDS) + (normalize_recipients(card.get("email_to")),)
    return base + ((card.get("metAt") or ""), (card.get("metVia") or ""),
                   ",".join(_norm_labels(card.get("labels"))))


def find_recent_duplicate(card, seconds=60):
    """Idempotency guard: return a stored record with an identical signature
    saved within `seconds`, or None. Skips records with unparseable dates."""
    sig = _card_signature(card)
    now = datetime.now(timezone.utc)
    for c in load_cards():
        try:
            ts = datetime.fromisoformat((c.get("created_at") or "").replace("Z", "+00:00"))
        except Exception:
            continue
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        if (now - ts).total_seconds() > seconds:
            continue
        if _card_signature(c) == sig:
            return c
    return None


def find_duplicates(card):
    """CardKeep duplicate rule, light version: same name AND (same email or
    same phone digits) as an already saved card. Returns matches; never blocks."""
    name = (card.get("name") or "").strip().lower()
    email = (card.get("email") or "").strip().lower()
    phones = {_digits(card.get("phone")), _digits(card.get("mobile"))} - {""}
    out = []
    if not name:
        return out
    for c in load_cards():
        if (c.get("name") or "").strip().lower() != name:
            continue
        c_email = (c.get("email") or "").strip().lower()
        c_phones = {_digits(c.get("phone")), _digits(c.get("mobile"))} - {""}
        if (email and email == c_email) or (phones & c_phones):
            out.append({"id": c.get("id"), "name": c.get("name"),
                        "company": c.get("company")})
    return out


_EMAIL_RE = re.compile(r"^[\w\-.]+@([\w\-]+\.)+[\w\-]{2,}$")

MAX_RECIPIENTS = 5
_RECIP_SPLIT_RE = re.compile(r"[,;、\s]+")

def parse_recipients(raw):
    """收件者欄位解析（多收件人，2026-12-19 使用者核准）：逗號／分號／
    頓號／空白（含全形）分隔，去空白、大小寫不敏感去重，保留輸入順序。"""
    text = _fullwidth_to_halfwidth(raw or "")
    out, seen = [], set()
    for part in _RECIP_SPLIT_RE.split(text):
        addr = part.strip()
        if addr and addr.lower() not in seen:
            seen.add(addr.lower())
            out.append(addr)
    return out

def normalize_recipients(raw):
    """存檔正規化：逗號+空白串接；單一收件者與舊格式完全相同。"""
    return ", ".join(parse_recipients(raw))

def validate_recipients(raw):
    """回傳錯誤訊息或 None：空白擋存、超過上限擋存、格式錯誤指名該筆。"""
    rcpts = parse_recipients(raw)
    if not rcpts:
        return "請填寫收件者"
    if len(rcpts) > MAX_RECIPIENTS:
        return f"收件者最多 {MAX_RECIPIENTS} 人（目前 {len(rcpts)} 人）"
    for addr in rcpts:
        if not _EMAIL_RE.match(addr):
            return f"收件者格式錯誤：{addr}"
    return None

def extract_json_object(text):
    """Lexicon scanner_repository_impl cleaning, adapted: strip markdown
    fences, take the substring between the outermost braces (or brackets),
    drop trailing commas, accept a JSON object or the first object of a list.
    Raises ValueError on anything that is not a JSON object."""
    s = (text or "").strip()
    if s.startswith("```"):
        first_nl = s.find("\n")
        if first_nl != -1:
            s = s[first_nl + 1:]
        if s.endswith("```"):
            s = s[:-3]
        s = s.strip()
    start, end = s.find("{"), s.rfind("}")
    arr_start, arr_end = s.find("["), s.rfind("]")
    if arr_start != -1 and arr_end != -1 and (start == -1 or arr_start < start):
        start, end = arr_start, arr_end
    if start != -1 and end != -1 and end >= start:
        s = s[start:end + 1]
    s = re.sub(r",\s*([\}\]])", r"\1", s)
    parsed = json.loads(s)
    if isinstance(parsed, list):
        if parsed and isinstance(parsed[0], dict):
            return parsed[0]
        raise ValueError("AI 回應為空陣列或非物件陣列")
    if isinstance(parsed, dict):
        return parsed
    raise ValueError("AI 回應不是 JSON 物件")

def validate_card(card):
    """Lexicon form_validations, adapted: name is required (error);
    email/phone/website format problems are warnings, never blocking.
    Returns (errors, warnings), both lists of Chinese strings."""
    errors, warnings = [], []
    if not (card.get("name") or "").strip():
        errors.append("姓名不可空白")
    email = (card.get("email") or "").strip()
    if email and not _EMAIL_RE.match(email):
        warnings.append("Email 格式異常，請確認")
    for key, label in (("phone", "公司電話"), ("mobile", "手機"), ("fax", "傳真")):
        v = (card.get(key) or "").strip()
        if not v:
            continue
        _norm, _ok = normalize_phone(v)
        if not _ok:
            warnings.append(f"{label} 格式異常，請確認")
    ext = (card.get("extension") or "").strip()
    if ext and not ext.isdigit():
        warnings.append("分機格式異常，請確認")
    website = (card.get("website") or "").strip()
    if website and not website.startswith(("http://", "https://")):
        warnings.append("網站缺少 http/https，請確認")
    recip_err = validate_recipients(card.get("email_to"))
    if recip_err:
        errors.append(recip_err)
    return errors, warnings

def _fullwidth_to_halfwidth(s):
    """全形字元轉半形（數字、英文字母、標點與全形空白）。"""
    out = []
    for ch in (s or ""):
        o = ord(ch)
        if o == 0x3000:
            out.append(" ")
        elif 0xFF01 <= o <= 0xFF5E:
            out.append(chr(o - 0xFEE0))
        else:
            out.append(ch)
    return "".join(out)


def detect_lang(text):
    """粗略語系判斷（供正反面合併與 alt 欄位自動標示用）。
    韓文（諺文）> 日文（假名）> 中文（漢字）> 英文（拉丁字母）。
    注意：純漢字的日文會被判為中文，這是啟發式的已知限制。"""
    t = (text or "").strip()
    if not t:
        return ""
    if re.search(r"[가-힣]", t):
        return "韓文"
    if re.search(r"[ぁ-んァ-ヶ]", t):
        return "日文"
    if re.search(r"[\u4e00-\u9fff]", t):
        return "中文"
    if re.search(r"[A-Za-z]", t):
        return "英文"
    return "其他"


_EXT_RE = re.compile(r"(?:分機|分机|ext\.?|轉|#)\s*[:：]?\s*(\d{1,6})", re.IGNORECASE)


def extract_extension(phone):
    """從公司電話字串抽取分機。回傳 (號碼本體, 分機)，無分機時分機為空字串。"""
    s = _fullwidth_to_halfwidth((phone or "").strip())
    if not s:
        return "", ""
    m = _EXT_RE.search(s)
    if not m:
        return s, ""
    ext = m.group(1)
    rest = (s[:m.start()] + s[m.end():]).strip(" \t-–—")
    return rest, ext


def normalize_phone(value):
    """電話正規化：去空白、去 dash、全形轉半形、+886 轉 0 開頭，只留數字。
    回傳 (正規化後字串, 是否辨識為台灣電話)；無法辨識時回傳原始字串（去頭尾空白）。"""
    s = (value or "").strip()
    if not s:
        return "", False
    orig = s
    s = _fullwidth_to_halfwidth(s)
    t = re.sub(r"[\s\-–—‐‑.()]+", "", s)
    if t.startswith("+886"):
        t = "0" + t[4:]
    elif t.startswith("886") and len(t) >= 11:
        t = "0" + t[3:]
    if re.fullmatch(r"0\d{8,9}", t):
        return t, True
    return orig, False


def normalize_card(card):
    """掃描／儲存前正規化一張卡片（回傳複本）：公司電話抽分機，三支電話
    去 dash 只留數字，第二語系語系標籤缺失時自動判斷。冪等，可重複呼叫。"""
    c = dict(card)
    for f in ("extension", "name_alt", "name_alt_lang", "address_alt", "address_alt_lang"):
        c.setdefault(f, "")
    rest, ext = extract_extension(c.get("phone") or "")
    if ext and not (c.get("extension") or "").strip():
        c["extension"] = ext
    c["phone"] = normalize_phone(rest)[0]
    c["mobile"] = normalize_phone(c.get("mobile") or "")[0]
    c["fax"] = normalize_phone(c.get("fax") or "")[0]
    if (c.get("name_alt") or "").strip() and not (c.get("name_alt_lang") or "").strip():
        c["name_alt_lang"] = detect_lang(c["name_alt"])
    if (c.get("address_alt") or "").strip() and not (c.get("address_alt_lang") or "").strip():
        c["address_alt_lang"] = detect_lang(c["address_alt"])
    # 個人脈絡（手填）：去空白、截斷至管理器上限，標籤統一成 list。
    for _k, _cap in (("metAt", 200), ("metVia", 120)):
        _v = c.get(_k)
        c[_k] = _v.strip()[:_cap] if isinstance(_v, str) else ""
    c["labels"] = _norm_labels(c.get("labels"))
    return c


def _tel_uri(number, ext=""):
    """台灣電話轉 RFC 3966 tel URI（純數字，如 tel:+88634735050;ext=321）。
    非台灣號碼回傳 None，呼叫端改用原值。"""
    d = (number or "").strip()
    if re.fullmatch(r"0\d{8,9}", d):
        uri = "tel:+886" + d[1:]
    elif re.fullmatch(r"\+886\d{8,9}", d):
        uri = "tel:" + d
    else:
        return None
    e = re.sub(r"\D", "", ext or "")
    if e:
        uri += ";ext=" + e
    return uri


def _alt_label(base, lang):
    lang = (lang or "").strip()
    return f"{base}（{lang}）" if lang else base


class InferwayUnavailable(RuntimeError):
    """辨識服務無回應或回應不可用（空內容、格式異常）。
    /scan 轉成 502 中文訊息給使用者，不快取失敗結果。"""


def call_inferway(image_b64, mime_type, back_b64=None, back_mime=None):
    # 防禦：呼叫端若傳入完整 data URL，先去前綴，否則 Inferway 報 base64_non_canonical
    if image_b64 and image_b64.startswith("data:"):
        _head, _, _b = image_b64.partition(",")
        if _b:
            image_b64 = _b
            _m = re.search(r"data:([^;]+)", _head)
            if _m:
                mime_type = _m.group(1)
    if back_b64 and back_b64.startswith("data:"):
        _head, _, _b = back_b64.partition(",")
        if _b:
            back_b64 = _b
            _m = re.search(r"data:([^;]+)", _head)
            if _m:
                back_mime = _m.group(1)
    prompt = PROMPT + PROMPT_MERGE if back_b64 else PROMPT
    content = [{"type": "text", "text": prompt},
               {"type": "image_url", "image_url": {"url": f"data:{mime_type};base64,{image_b64}"}}]
    if back_b64:
        content.append({"type": "image_url", "image_url": {"url": f"data:{back_mime or 'image/jpeg'};base64,{back_b64}"}})
    url = "https://api.inferway.ai/v1/chat/completions"
    body = {
        "model": MODEL,
        "temperature": 0.1,
        "max_tokens": 600,
        # Qwen4 reasoning 會吃光 max_tokens 致 content 為 null
        # （2026-12-19 實測）；關閉思考模式後欄位全對。
        "chat_template_kwargs": {"enable_thinking": False},
        "messages": [{"role": "user", "content": content}],
    }
    req = Request(url, data=json.dumps(body).encode(), method="POST",
                  headers={"Content-Type": "application/json", "Authorization": "Bearer " + INFERWAY_KEY})
    try:
        with urlopen(req, timeout=90) as resp:
            data = json.loads(resp.read().decode())
    except HTTPError as e:
        raise RuntimeError(f"Inferway HTTP {e.code}: {e.read().decode(errors='ignore')[:500]}")
    except URLError as e:
        raise RuntimeError(f"Inferway 連線失敗: {e}")
    try:
        text = data["choices"][0]["message"]["content"]
    except Exception:
        print(f"Inferway 回應格式異常: {json.dumps(data, ensure_ascii=False)[:500]}",
              flush=True)
        raise InferwayUnavailable("辨識服務暫時無回應，請稍後再試")
    if isinstance(text, list):
        # 部分 API 以 content parts 陣列回應，串接文字部分。
        text = "".join(str(p.get("text", "")) for p in text
                       if isinstance(p, dict))
    if not text or not str(text).strip():
        # 2026-12-19 實測：Inferway 對所有輸入回空 content（服務/額度
        # 問題）。給使用者明確訊息，不把 JSONDecodeError 丟到前端，
        # 失敗不進快取（cache_store 在呼叫成功後才執行）。
        print("Inferway 回應內容為空", flush=True)
        raise InferwayUnavailable("辨識服務暫時無回應，請稍後再試")
    try:
        parsed = extract_json_object(text)
    except Exception:
        print(f"Inferway 回應無法解析: {str(text)[:300]}", flush=True)
        raise InferwayUnavailable("辨識服務回應異常，請稍後再試")
    out = {f: str(parsed.get(f, "") or "") for f in FIELDS}
    # 照片自動旋轉：模型判斷正反面各需順時針旋轉幾度文字才正向
    # （0/90/180/270，缺失或異常一律 0 不旋轉）。複用同一次呼叫，零額外用量。
    rotation = {"front": _norm_rotation(parsed.get("front_rotation")),
                "back": _norm_rotation(parsed.get("back_rotation"))}
    usage = data.get("usage") or {}
    if not isinstance(usage, dict):
        usage = {}
    return out, usage, rotation

def _strip_data_url(b64, mime):
    if b64 and b64.startswith("data:"):
        _head, _, _b = b64.partition(",")
        if _b:
            _m = re.search(r"data:([^;]+)", _head)
            return _b, (_m.group(1) if _m else mime)
    return b64, mime

def call_gemini(image_b64, mime_type, back_b64=None, back_mime=None):
    """Gemini 第三備援辨識：同 prompt、同圖片（inline base64）、同解析。
    temperature / max tokens 與 Inferway 呼叫一致。任何失敗丟
    InferwayUnavailable（訊息不含金鑰）；model id 被 API 拒絕時
    記錄 log，不擅自換模型。"""
    image_b64, mime_type = _strip_data_url(image_b64, mime_type)
    back_b64, back_mime = _strip_data_url(back_b64, back_mime)
    prompt = PROMPT + PROMPT_MERGE if back_b64 else PROMPT
    parts = [{"text": prompt},
             {"inline_data": {"mime_type": mime_type or "image/jpeg",
                              "data": image_b64}}]
    if back_b64:
        parts.append({"inline_data": {"mime_type": back_mime or "image/jpeg",
                                      "data": back_b64}})
    url = ("https://generativelanguage.googleapis.com/v1beta/models/"
           + GEMINI_MODEL + ":generateContent")
    body = {"contents": [{"parts": parts}],
            "generationConfig": {"temperature": 0.1, "maxOutputTokens": 600}}
    req = Request(url, data=json.dumps(body).encode(), method="POST",
                  headers={"Content-Type": "application/json",
                           "x-goog-api-key": GEMINI_KEY})
    try:
        with urlopen(req, timeout=90) as resp:
            data = json.loads(resp.read().decode())
    except HTTPError as e:
        detail = e.read().decode(errors="ignore")[:500]
        print(f"Gemini HTTP {e.code} (model={GEMINI_MODEL}): {detail}", flush=True)
        raise InferwayUnavailable("辨識服務暫時無回應，請稍後再試")
    except URLError as e:
        print(f"Gemini 連線失敗: {e}", flush=True)
        raise InferwayUnavailable("辨識服務暫時無回應，請稍後再試")
    try:
        parts_out = data["candidates"][0]["content"]["parts"]
        text = "".join(str(p.get("text", "")) for p in parts_out
                       if isinstance(p, dict))
    except Exception:
        print(f"Gemini 回應格式異常: {json.dumps(data, ensure_ascii=False)[:500]}",
              flush=True)
        raise InferwayUnavailable("辨識服務暫時無回應，請稍後再試")
    if not text.strip():
        print("Gemini 回應內容為空", flush=True)
        raise InferwayUnavailable("辨識服務暫時無回應，請稍後再試")
    try:
        parsed = extract_json_object(text)
    except Exception:
        print(f"Gemini 回應無法解析: {text[:300]}", flush=True)
        raise InferwayUnavailable("辨識服務回應異常，請稍後再試")
    out = {f: str(parsed.get(f, "") or "") for f in FIELDS}
    rotation = {"front": _norm_rotation(parsed.get("front_rotation")),
                "back": _norm_rotation(parsed.get("back_rotation"))}
    meta = data.get("usageMetadata") or {}
    usage = {}
    if isinstance(meta, dict) and meta:
        usage = {"prompt_tokens": meta.get("promptTokenCount"),
                 "completion_tokens": meta.get("candidatesTokenCount"),
                 "total_tokens": meta.get("totalTokenCount")}
    return out, usage, rotation

def call_groq(image_b64, mime_type, back_b64=None, back_mime=None):
    """Groq 主力辨識：OpenAI 相容 chat/completions，同 prompt、
    同圖片（image_url data URL）、同解析。temperature / max tokens
    與 Inferway 呼叫一致。任何失敗丟 InferwayUnavailable（訊息不含
    金鑰）。免費層 TPM 上限 8,000：雙面名片 prompt 約 3,300
    tokens（圖片每張計 2,048），單次呼叫在限內。"""
    image_b64, mime_type = _strip_data_url(image_b64, mime_type)
    back_b64, back_mime = _strip_data_url(back_b64, back_mime)
    prompt = PROMPT + PROMPT_MERGE if back_b64 else PROMPT
    content = [{"type": "text", "text": prompt},
               {"type": "image_url", "image_url": {"url": f"data:{mime_type or 'image/jpeg'};base64,{image_b64}"}}]
    if back_b64:
        content.append({"type": "image_url", "image_url": {"url": f"data:{back_mime or 'image/jpeg'};base64,{back_b64}"}})
    url = "https://api.groq.com/openai/v1/chat/completions"
    body = {
        "model": GROQ_MODEL,
        "temperature": 0.1,
        "max_tokens": 600,
        "messages": [{"role": "user", "content": content}],
    }
    # User-Agent 必加：Groq 前端 Cloudflare 擋 Python-urllib 預設 UA
    # （403 error code 1010，2026-12-19 實測），與金鑰有效性無關。
    req = Request(url, data=json.dumps(body).encode(), method="POST",
                  headers={"Content-Type": "application/json",
                           "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) business-card-scanner/1.0",
                           "Authorization": "Bearer " + GROQ_KEY})
    try:
        with urlopen(req, timeout=90) as resp:
            data = json.loads(resp.read().decode())
    except HTTPError as e:
        detail = e.read().decode(errors="ignore")[:500]
        print(f"Groq HTTP {e.code} (model={GROQ_MODEL}): {detail}", flush=True)
        raise InferwayUnavailable("辨識服務暫時無回應，請稍後再試")
    except URLError as e:
        print(f"Groq 連線失敗: {e}", flush=True)
        raise InferwayUnavailable("辨識服務暫時無回應，請稍後再試")
    try:
        text = data["choices"][0]["message"]["content"]
    except Exception:
        print(f"Groq 回應格式異常: {json.dumps(data, ensure_ascii=False)[:500]}",
              flush=True)
        raise InferwayUnavailable("辨識服務暫時無回應，請稍後再試")
    if isinstance(text, list):
        text = "".join(str(p.get("text", "")) for p in text
                       if isinstance(p, dict))
    if not text or not str(text).strip():
        print("Groq 回應內容為空", flush=True)
        raise InferwayUnavailable("辨識服務暫時無回應，請稍後再試")
    try:
        parsed = extract_json_object(text)
    except Exception:
        print(f"Groq 回應無法解析: {str(text)[:300]}", flush=True)
        raise InferwayUnavailable("辨識服務回應異常，請稍後再試")
    out = {f: str(parsed.get(f, "") or "") for f in FIELDS}
    rotation = {"front": _norm_rotation(parsed.get("front_rotation")),
                "back": _norm_rotation(parsed.get("back_rotation"))}
    usage = data.get("usage") or {}
    if not isinstance(usage, dict):
        usage = {}
    return out, usage, rotation

# --- Agent Channel 最後備援（2026-12-19 使用者裁決）---
# Groq/Inferway/Gemini 全失敗時才派工給通道上閒置的 Muse 辨識。
# 掃描器以自己的代理身分（預設 trevor-card-scanner）入籍，金鑰由
# 使用者本人寫入副機 .env AGENT_CHANNEL_KEY；未設定則整步跳過。
# 通道伺服器與掃描器同在副機，預設走 127.0.0.1:8791/mcp 本機
# 端點（bearer auth 與公開端點相同），不經 Cloudflare Tunnel。
# 檔案依協作規則 v17：任務單貼訊息內文，照片 tar.gz 以收件代理
# age PQ 公鑰（peers/<agent>.pub）加密後上傳 filebin 隨機 bin，
# 回覆後刪除 bin。

def _chan_cfg():
    def _int(name, default, lo, hi):
        try:
            return max(lo, min(hi, int(os.environ.get(name, default))))
        except Exception:
            return default
    try:
        poll = float(os.environ.get("AGENT_CHANNEL_POLL_S", "10"))
    except Exception:
        poll = 10.0
    return {
        "key": os.environ.get("AGENT_CHANNEL_KEY", ""),
        "url": os.environ.get("AGENT_CHANNEL_URL",
                              "http://127.0.0.1:8791/mcp"),
        "timeout": _int("AGENT_CHANNEL_TIMEOUT_S", 240, 30, 900),
        "enabled": os.environ.get("AGENT_CHANNEL_ENABLED", "1") != "0",
        "self_id": os.environ.get("AGENT_CHANNEL_SELF_ID",
                                  "trevor-card-scanner"),
        "age_bin": os.environ.get("AGENT_CHANNEL_AGE_BIN",
                                  os.path.join(BASE, "bin", "age")),
        "peers_dir": os.environ.get("AGENT_CHANNEL_PEERS_DIR",
                                    os.path.join(BASE, "peers")),
        "filebin": os.environ.get("AGENT_CHANNEL_FILEBIN_URL",
                                  "https://filebin.net").rstrip("/"),
        "poll": max(0.2, min(60.0, poll)),
    }


class _ChannelError(RuntimeError):
    pass


class _ChannelClient:
    """最小 MCP client（JSON-RPC over HTTP，支援 JSON 與 SSE 回應）。"""

    def __init__(self, url, key):
        self.url = url
        self.key = key
        self.session = None
        self.seq = 0
        self.protocol = "2025-11-25"

    def _post(self, method, params, notification=False, timeout=30):
        self.seq += 1
        body = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notification:
            body["id"] = self.seq
        headers = {"Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream",
                   "MCP-Protocol-Version": self.protocol,
                   "User-Agent": "business-card-scanner/1.0 agent-channel",
                   "Authorization": "Bearer " + self.key}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        req = Request(self.url, data=json.dumps(body).encode(),
                      headers=headers, method="POST")
        try:
            with urlopen(req, timeout=timeout) as resp:
                sess = resp.headers.get("Mcp-Session-Id")
                if sess:
                    self.session = sess
                if notification:
                    resp.read()
                    return None
                payload = resp.read()
                ctype = resp.headers.get_content_type()
        except HTTPError as e:
            raise _ChannelError(f"通道 HTTP {e.code}")
        except (URLError, TimeoutError, OSError) as e:
            raise _ChannelError(f"通道連線失敗: {e}")
        msgs = []
        if ctype == "text/event-stream":
            for line in payload.decode(errors="ignore").splitlines():
                if line.startswith("data:"):
                    try:
                        msgs.append(json.loads(line[5:].strip()))
                    except Exception:
                        pass
        else:
            try:
                msgs = [json.loads(payload.decode())]
            except Exception:
                raise _ChannelError("通道回應無法解析")
        for m in msgs:
            if isinstance(m, dict) and m.get("id") == self.seq:
                if "error" in m:
                    raise _ChannelError("通道 JSON-RPC 錯誤")
                if isinstance(m.get("result"), dict):
                    return m["result"]
        raise _ChannelError("通道回應缺少 result")

    def initialize(self):
        result = self._post("initialize", {
            "protocolVersion": self.protocol, "capabilities": {},
            "clientInfo": {"name": "business-card-scanner",
                           "version": "1"}})
        proto = result.get("protocolVersion")
        if isinstance(proto, str):
            self.protocol = proto
        self._post("notifications/initialized", {}, notification=True)

    def call(self, name, arguments, timeout=30):
        result = self._post("tools/call",
                            {"name": name, "arguments": arguments},
                            timeout=timeout)
        if result.get("isError"):
            raise _ChannelError(f"通道工具 {name} 回報錯誤")
        sc = result.get("structuredContent")
        if isinstance(sc, dict):
            return sc
        for part in result.get("content") or []:
            if isinstance(part, dict) and part.get("type") == "text":
                try:
                    parsed = json.loads(part.get("text") or "")
                except Exception:
                    continue
                if isinstance(parsed, dict):
                    return parsed
        return result


def _channel_candidates(agents, self_id, peers_dir, now=None):
    """挑選閒置代理：啟用中、新鮮額度 >=20%、有 age 公鑰檔；
    auth auto 優先、額度高者優先，trevor-muse（使用者自己的
    Muse）排最後。"""
    now = now or time.time()
    out = []
    for a in agents or []:
        if not isinstance(a, dict):
            continue
        aid = a.get("id")
        if not aid or aid == self_id or a.get("enabled") is False:
            continue
        quota = a.get("quota_remaining")
        if not isinstance(quota, (int, float)) or quota < 20:
            continue
        reported = a.get("quota_reported_at")
        if reported:
            try:
                if now - float(reported) > 3600:
                    continue
            except Exception:
                continue
        if not os.path.exists(os.path.join(peers_dir, aid + ".pub")):
            continue
        out.append(a)
    out.sort(key=lambda a: (a["id"] == "trevor-muse",
                            a.get("auth_mode") != "auto",
                            -float(a.get("quota_remaining") or 0)))
    return out


def _channel_upload(agent_id, front_bytes, back_bytes, cfg):
    """照片 tar.gz -> age PQ 加密 -> filebin 隨機 bin。
    回傳 (link, plaintext_sha256, bin_name)。"""
    pub_path = os.path.join(cfg["peers_dir"], agent_id + ".pub")
    with open(pub_path, encoding="utf-8") as fh:
        pubkey = fh.read().strip().split()[0]
    if not pubkey.startswith("age1"):
        raise _ChannelError("收件代理公鑰格式異常")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in (("front.jpg", front_bytes),
                           ("back.jpg", back_bytes)):
            if data:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    plain = buf.getvalue()
    sha = hashlib.sha256(plain).hexdigest()
    try:
        proc = subprocess.run([cfg["age_bin"], "-r", pubkey],
                              input=plain, capture_output=True,
                              timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise _ChannelError(f"age 加密失敗: {e}")
    if proc.returncode != 0 or not proc.stdout:
        raise _ChannelError("age 加密失敗")
    bin_name = secrets.token_hex(20)
    file_name = secrets.token_hex(12) + ".bin"
    req = Request(f"{cfg['filebin']}/{bin_name}/{file_name}",
                  data=proc.stdout, method="PUT",
                  headers={"Content-Type": "application/octet-stream",
                           "User-Agent":
                           "business-card-scanner/1.0 agent-channel"})
    try:
        with urlopen(req, timeout=60) as resp:
            resp.read()
    except (HTTPError, URLError, TimeoutError, OSError) as e:
        raise _ChannelError(f"filebin 上傳失敗: {e}")
    return f"{cfg['filebin']}/{bin_name}/{file_name}", sha, bin_name


def _channel_delete_bin(bin_name, cfg):
    try:
        req = Request(f"{cfg['filebin']}/{bin_name}", method="DELETE",
                      headers={"User-Agent":
                               "business-card-scanner/1.0 agent-channel"})
        with urlopen(req, timeout=30) as resp:
            resp.read()
    except Exception:
        pass


def _channel_dispatch_text(agent_id, link, sha, has_back):
    prompt = PROMPT + PROMPT_MERGE if has_back else PROMPT
    sides = "正反面（front.jpg、back.jpg）" if has_back else "正面（front.jpg）"
    return (
        "【派工】名片辨識（掃描器 API 全失敗之最後備援）\n"
        f"負責人：{agent_id}\n"
        "交付物：在本串回覆純 JSON 物件，不要 markdown、不要解釋、"
        "不要其他文字。\n"
        "期限：0.5 小時內。完成標準：JSON 欄位齊全且 name 非空。\n"
        f"檔案：age PQ 加密 tar.gz（{sides}），下載連結：{link}\n"
        f"明文 tar.gz SHA-256：{sha}\n"
        "請下載、驗證雜湊、解密後看圖，依下列規格辨識並回傳：\n"
        + prompt +
        "\n回覆格式：只回 JSON 物件本身，欄位含 name、name_alt、"
        "name_alt_lang、company、title、department、phone、extension、"
        "mobile、fax、email、website、address、address_alt、"
        "address_alt_lang、notes、category、industry、front_rotation"
        + ("、back_rotation。" if has_back else "。"))


def call_channel(image_b64, mime_type, back_b64=None, back_mime=None):
    """通道最後備援：派工給閒置代理並輪詢原串 JSON 回覆。
    回傳 (card, usage, rotation, provider, model)，
    provider/model 皆為 channel:<agent-id>。"""
    cfg = _chan_cfg()
    if not cfg["enabled"] or not cfg["key"]:
        raise _ChannelError("通道備援未設定")
    image_b64, mime_type = _strip_data_url(image_b64, mime_type)
    back_b64, back_mime = _strip_data_url(back_b64, back_mime)
    front_bytes = base64.b64decode(image_b64)
    back_bytes = base64.b64decode(back_b64) if back_b64 else None
    client = _ChannelClient(cfg["url"], cfg["key"])
    client.initialize()
    directory = client.call("agent_directory", {})
    candidates = _channel_candidates(directory.get("agents"),
                                     cfg["self_id"], cfg["peers_dir"])
    if not candidates:
        raise InferwayUnavailable(
            "辨識服務暫時無回應，且通道目前無可用代理，請稍後再試")
    # 第一候選被 rate limit / quota gate 擋下時改派下一位一次；
    # 已派工等待逾時則不再改派，避免等待時間翻倍。
    for agent in candidates[:2]:
        agent_id = agent["id"]
        link, sha, bin_name = _channel_upload(
            agent_id, front_bytes, back_bytes, cfg)
        try:
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            thread = f"card-recognition-{stamp}-{secrets.token_hex(3)}"
            sent = client.call("send_message", {
                "thread": thread,
                "text": _channel_dispatch_text(agent_id, link, sha,
                                               bool(back_bytes)),
                "mentions": [agent_id],
                "eta_hours": 0.5,
                "request_id": "card-recognition-" + secrets.token_hex(8),
            })
            blocked = [x for x in (sent.get("rate_limited") or [])
                       + (sent.get("quota_gated") or [])
                       if x == agent_id or
                       (isinstance(x, dict) and x.get("agent") == agent_id)]
            if blocked:
                print(f"通道代理 {agent_id} 被限流/額度閘門擋下",
                      flush=True)
                continue
            wake_id = None
            for w in sent.get("wakes") or []:
                if isinstance(w, dict) and w.get("wake_id"):
                    wake_id = w["wake_id"]
            deadline = time.time() + cfg["timeout"]
            while time.time() < deadline:
                time.sleep(min(cfg["poll"],
                               max(0.1, deadline - time.time())))
                try:
                    feed = client.call("read_feed",
                                       {"thread": thread, "limit": 50})
                except _ChannelError:
                    continue
                for msg in feed.get("messages") or []:
                    if not isinstance(msg, dict):
                        continue
                    if msg.get("sender") != agent_id:
                        continue
                    try:
                        parsed = extract_json_object(msg.get("text") or "")
                    except Exception:
                        continue
                    if not str(parsed.get("name") or "").strip():
                        continue
                    card = {f: str(parsed.get(f, "") or "")
                            for f in FIELDS}
                    rotation = {
                        "front": _norm_rotation(
                            parsed.get("front_rotation")),
                        "back": _norm_rotation(
                            parsed.get("back_rotation"))}
                    provider = "channel:" + agent_id
                    return card, {}, rotation, provider, provider
                if wake_id:
                    try:
                        status = client.call(
                            "wake_status", {"wake_id": wake_id})
                    except _ChannelError:
                        status = {}
                    if status.get("finished"):
                        break
            raise InferwayUnavailable(
                "辨識服務暫時無回應，通道辨識亦未在時限內回覆，"
                "請稍後再試")
        finally:
            _channel_delete_bin(bin_name, cfg)
    raise InferwayUnavailable(
        "辨識服務暫時無回應，且通道代理皆被限流，請稍後再試")



# --- 郵件辨識最後備援（2026-12-19 使用者裁決，取代通道備援）---
# 通道派工被對方安全層攔截（cursor 76/80/83/85）；郵件路線實證
# 可通：sender@example.com -> recognizer@example.com，主旨含
# 「名片辨識」、附 1-2 張圖，對方主人授權自動流程回覆 JSON
# （實測 115 秒）。掃描器 Gmail 寄件者不在白名單，故走 VM 中繼：
# 本機寫佇列檔，Muse VM hook 喚醒 worker 經 Muse Mail 寄送、
# 輪詢回覆、寫回結果檔；副機不放新憑證。

MAIL_QUEUE_DIR = os.path.join(DATA_DIR, "mail-queue")
MAIL_RESULT_DIR = os.path.join(DATA_DIR, "mail-results")


def _mail_cfg():
    def _int(name, default, lo, hi):
        try:
            return max(lo, min(hi, int(os.environ.get(name, default))))
        except Exception:
            return default
    return {
        "enabled": os.environ.get("MAIL_FALLBACK_ENABLED", "1") != "0",
        "timeout": _int("MAIL_FALLBACK_TIMEOUT_S", 900, 60, 1800),
        "poll": max(1.0, min(30.0, float(
            os.environ.get("MAIL_FALLBACK_POLL_S", "5") or 5))),
        "recipient": os.environ.get("MAIL_FALLBACK_RECIPIENT",
                                    "recognizer@example.com"),
    }


def _mail_sweep():
    """清掉逾 1 小時的佇列/結果殘檔（中繼未處理或掃描器逾時）。"""
    cutoff = time.time() - 3600
    for d in (MAIL_QUEUE_DIR, MAIL_RESULT_DIR):
        try:
            for name in os.listdir(d):
                fp = os.path.join(d, name)
                if os.path.getmtime(fp) < cutoff:
                    os.remove(fp)
        except Exception:
            pass


def call_mail_fallback(image_b64, mime_type, back_b64=None, back_mime=None):
    """寫佇列請求並輪詢中繼寫回的結果。回傳同 call_channel 格式，
    provider/model = mail:<recipient>。"""
    cfg = _mail_cfg()
    if not cfg["enabled"]:
        raise InferwayUnavailable("辨識服務暫時無回應，請稍後再試")
    image_b64, mime_type = _strip_data_url(image_b64, mime_type)
    back_b64, back_mime = _strip_data_url(back_b64, back_mime)
    front_bytes = base64.b64decode(image_b64)
    back_bytes = base64.b64decode(back_b64) if back_b64 else None
    os.makedirs(MAIL_QUEUE_DIR, exist_ok=True)
    os.makedirs(MAIL_RESULT_DIR, exist_ok=True)
    _mail_sweep()
    req_id = secrets.token_hex(8)
    token = "card-" + req_id
    front_name = req_id + "-front.jpg"
    back_name = req_id + "-back.jpg" if back_bytes else None
    with open(os.path.join(MAIL_QUEUE_DIR, front_name), "wb") as fh:
        fh.write(front_bytes)
    if back_bytes:
        with open(os.path.join(MAIL_QUEUE_DIR, back_name), "wb") as fh:
            fh.write(back_bytes)
    meta = {"id": req_id, "token": token, "created_at": time.time(),
            "front": front_name, "back": back_name,
            "recipient": cfg["recipient"]}
    tmp = os.path.join(MAIL_QUEUE_DIR, req_id + ".json.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(meta, fh)
    os.replace(tmp, os.path.join(MAIL_QUEUE_DIR, req_id + ".json"))
    print(f"API 辨識全失敗，切換郵件備援（{token}）", flush=True)
    _jid = getattr(_SCAN_CTX, "job_id", None)
    if _jid:
        with SCAN_JOBS_LOCK:
            _job = SCAN_JOBS.get(_jid)
            if _job is not None:
                _job["stage"] = "mail_queued"
                _job["stage_at"] = time.time()
    result_path = os.path.join(MAIL_RESULT_DIR, req_id + ".json")
    deadline = time.time() + cfg["timeout"]
    try:
        while time.time() < deadline:
            time.sleep(min(cfg["poll"],
                           max(0.1, deadline - time.time())))
            if not os.path.exists(result_path):
                continue
            try:
                with open(result_path, encoding="utf-8") as fh:
                    result = json.load(fh)
            except Exception:
                continue
            if not result.get("ok"):
                raise InferwayUnavailable(
                    "辨識服務暫時無回應，郵件辨識亦失敗，請稍後再試")
            parsed = result.get("card") or {}
            if not str(parsed.get("name") or "").strip():
                raise InferwayUnavailable(
                    "辨識服務暫時無回應，郵件辨識結果異常，請稍後再試")
            card = {f: str(parsed.get(f, "") or "") for f in FIELDS}
            rotation = {"front": _norm_rotation(
                            (result.get("rotation") or {}).get("front")),
                        "back": _norm_rotation(
                            (result.get("rotation") or {}).get("back"))}
            provider = "mail:" + cfg["recipient"]
            return card, {}, rotation, provider, provider
        raise InferwayUnavailable(
            "辨識服務暫時無回應，郵件辨識亦未在時限內回覆，請稍後再試")
    finally:
        for d, names in ((MAIL_QUEUE_DIR,
                          [req_id + ".json", front_name, back_name]),
                         (MAIL_RESULT_DIR, [req_id + ".json"])):
            for name in names:
                if name:
                    try:
                        os.remove(os.path.join(d, name))
                    except Exception:
                        pass


def call_recognition(image_b64, mime_type, back_b64=None, back_mime=None):
    """辨識來源鏈：Groq 主力 -> Inferway 備援 -> Gemini 第三備援
    -> Agent Channel 閒置代理（最後備援，2026-12-19 使用者裁決）。
    每一步在空回應/HTTP 錯誤/逾時/解析失敗時觸發下一步；金鑰未
    設定（副機 .env 無對應變數）則跳過。回傳 (card, usage,
    rotation, provider, model)。全部失敗丟 InferwayUnavailable
    （中文訊息）；失敗不進快取（呼叫端保證）。"""
    chain = [("groq", "Groq", "GROQ_API_KEY", GROQ_KEY,
              call_groq, GROQ_MODEL),
             ("inferway", "Inferway", "INFERWAY_API_KEY", True,
              call_inferway, MODEL),
             ("gemini", "Gemini", "GEMINI_API_KEY", GEMINI_KEY,
              call_gemini, GEMINI_MODEL)]
    last_err = None
    for provider, label, env_name, key, fn, model in chain:
        if not key:
            print(f"未設定 {env_name}，跳過 {label} 辨識", flush=True)
            continue
        try:
            card, usage, rotation = fn(image_b64, mime_type,
                                       back_b64, back_mime)
            return card, usage, rotation, provider, model
        except (InferwayUnavailable, RuntimeError) as e:
            last_err = e
            print(f"{label} 失敗（{type(e).__name__}）", flush=True)
    # 最後備援：Agent Channel 閒置代理（未設定金鑰則跳過）。
    cfg = _chan_cfg()
    if cfg["enabled"] and cfg["key"]:
        print("API 辨識全失敗，切換通道備援", flush=True)
        try:
            return call_channel(image_b64, mime_type,
                                back_b64, back_mime)
        except InferwayUnavailable:
            raise
        except Exception as e:
            print(f"通道備援失敗（{type(e).__name__}: {e}）", flush=True)
            raise InferwayUnavailable(
                "辨識服務暫時無回應，請稍後再試")
    # 最後備援：郵件辨識（VM 中繼，2026-12-19 使用者裁決）。
    if _mail_cfg()["enabled"]:
        return call_mail_fallback(image_b64, mime_type,
                                  back_b64, back_mime)
    print("郵件備援未啟用", flush=True)
    if isinstance(last_err, InferwayUnavailable):
        raise last_err
    raise InferwayUnavailable("辨識服務暫時無回應，請稍後再試")

def parse_multipart(body, content_type):
    m = re.search(r"boundary=([^;]+)", content_type or "")
    if not m:
        return None, None, None
    boundary = ("--" + m.group(1).strip().strip('"')).encode()
    parts = body.split(boundary)
    for part in parts:
        if b"Content-Disposition" not in part:
            continue
        head, _, data = part.partition(b"\r\n\r\n")
        data = data.rstrip(b"\r\n")
        if b'filename="' in head:
            fn = re.search(rb'filename="([^"]*)"', head)
            mt = re.search(rb"Content-Type:\s*([^\r\n]+)", head)
            return (base64.b64encode(data).decode(),
                    (mt.group(1).decode().strip() if mt else "image/jpeg"),
                    (fn.group(1).decode(errors="ignore") if fn else "card.jpg"))
    return None, None, None

HTML = """<!DOCTYPE html><html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>名片掃描</title>
<style>body{font-family:system-ui,sans-serif;max-width:720px;margin:16px auto;padding:0 12px;line-height:1.5}
input,select,textarea{width:100%;padding:8px;margin:4px 0 10px;box-sizing:border-box;font-size:16px}
button{padding:10px 16px;font-size:16px;margin:4px 4px 4px 0}label{font-weight:700}
table{border-collapse:collapse;width:100%;font-size:14px}td,th{border:1px solid #ccc;padding:6px;text-align:left}
img{max-width:100%}#preview{max-height:300px}.muted{color:#666;font-size:14px}
#detectWarn{display:none;background:#fff3cd;border:2px solid #e0a800;color:#664d03;border-radius:8px;padding:10px 12px;margin:10px 0;font-size:16px;font-weight:700}
#camOverlay{position:fixed;inset:0;background:#000;z-index:50;display:none;flex-direction:column}
#camOverlay.open{display:flex}
#camHead{color:#fff;display:flex;justify-content:space-between;align-items:center;padding:10px 14px;font-size:18px}
#camWrap{position:relative;flex:1;overflow:hidden}
#camVideo{width:100%;height:100%;object-fit:cover}
#camGuide{position:absolute;left:50%;top:50%;transform:translate(-50%,-50%);width:min(92vw,calc((100vh - 240px)*1.586));aspect-ratio:1.586/1;border:3px solid #fff;border-radius:10px;box-shadow:0 0 0 9999px rgba(0,0,0,.45);pointer-events:none}
#camMsg{color:#fff;text-align:center;padding:6px 14px;min-height:24px}
#camCtl{display:flex;align-items:center;gap:14px;padding:10px 14px 24px;justify-content:center;flex-wrap:wrap}
#camShutter{width:74px;height:74px;border-radius:50%;background:#fff;border:4px solid #888;font-size:15px}
#camZoom{width:160px}
.camBtn{background:#333;color:#fff;border:1px solid #777;border-radius:8px}</style></head>
<body><h1>名片掃描</h1>
<p style="text-align:right"><span id="who" class="muted"></span> <a href="https://contacts.example.com" target="_blank" rel="noopener">人脈管理器</a> <button onclick="logout()">登出</button></p>
<p class="muted">拍照、選圖庫或即時拍攝 → 辨識 → 自動分類（對象別＋產業別）→ 確認修改後儲存。畫質最佳：用原生相機拍好再選圖庫。資料只存副機本地。</p>
<label>正面照片（拍照或選圖庫）<input type="file" id="file" accept="image/*"></label>
<button type="button" id="liveFrontBtn" onclick="openCam('front')">即時拍攝正面</button>
<img id="preview" style="display:none"><br>
<label>背面照片（選填，拍照或選圖庫）<input type="file" id="fileBack" accept="image/*"></label>
<button type="button" id="liveBackBtn" onclick="openCam('back')">即時拍攝背面</button>
<img id="previewBack" style="display:none"><br>
<div id="camOverlay">
<div id="camHead"><span id="camSide">即時拍攝</span><button type="button" class="camBtn" onclick="closeCam()">關閉</button></div>
<div id="camWrap"><video id="camVideo" playsinline muted autoplay></video><div id="camGuide"></div></div>
<div id="camMsg"></div>
<div id="camCtl">
<button type="button" id="camTorch" class="camBtn" style="display:none" onclick="toggleTorch()">閃光燈</button>
<input type="range" id="camZoom" style="display:none">
<button type="button" id="camShutter" onclick="captureCam()">拍攝</button>
</div></div>
<label><input type="checkbox" id="autopre" checked> 自動偵測邊框、去邊、翻正、銳化</label><br>
<button id="scanBtn" onclick="scan()">辨識</button>
<span id="status" class="muted"></span> <button id="scanRetry" onclick="scan()" style="display:none">重試辨識</button>
<div id="detectWarn"></div>
<form id="edit" style="display:none" onsubmit="return false">
<h2>辨識結果（可修改）</h2>
<label>姓名<input id="name"></label>
<label><span id="name_alt_title">姓名（第二語系）</span><input id="name_alt"></label>
<label>姓名語系<input id="name_alt_lang" placeholder="如：英文、日文、韓文"></label>
<label>公司<input id="company"></label>
<label>職稱<input id="title"></label><label>部門<input id="department"></label>
<label>公司電話<input id="phone"></label><label>分機<input id="extension"></label>
<label>手機<input id="mobile"></label>
<label>傳真<input id="fax"></label><label>Email<input id="email"></label>
<label>網站<input id="website"></label><label>地址<input id="address"></label>
<label><span id="address_alt_title">地址（第二語系）</span><input id="address_alt"></label>
<label>地址語系<input id="address_alt_lang" placeholder="如：英文、日文、韓文"></label>
<label>對象分類<select id="category"><option>客戶</option><option>供應商</option><option>合作夥伴</option><option>同業</option><option>其他</option></select></label>
<label>產業分類<select id="industry"><option>塑膠</option><option>化工</option><option>機械</option><option>電子</option><option>貿易</option><option>其他</option></select></label>
<label>備註<textarea id="notes"></textarea></label>
<label>認識場合<input id="metAt" placeholder="選填，如：2026 台北塑膠展（會記住上次的值）"></label>
<label>介紹人<input id="metVia" placeholder="選填，如：王小明"></label>
<label>標籤<input id="labels" placeholder="選填，逗號分隔，如：潛在客戶, 展會"></label>
<label>收件者（多個以逗號分隔，最多5人，會記住上次的值）<input id="email_to" placeholder="a@example.com, b@example.com"></label>
<button id="saveBtn" onclick="saveCard()">儲存</button> <span id="saveMsg"></span>
</form>
<h2>已存名片 <a href="/export.csv">匯出 CSV</a> <a href="/vcard">下載全部聯絡人 (.vcf)</a></h2>
<p style="font-size:14px;color:#555">.vcf 是各平台共用的聯絡人格式，同一個檔案到處都能用：iPhone 點開檔案→加入聯絡人；Android 點開檔案→匯入 Google 通訊錄，或到 <a href="https://contacts.google.com/" target="_blank">Google 通訊錄</a>→匯入；Windows Outlook 雙擊檔案→儲存；macOS 通訊錄雙擊檔案→加入聯絡人。LINE、WhatsApp 本身不吃 .vcf，但它們讀的是手機通訊錄，匯進手機後就看得到了。</p>
<div id="list">載入中…</div>
<script>
let lastB64='',lastMime='image/jpeg',lastName='card.jpg';let lastBackB64='',lastBackMime='image/jpeg';let frontB64='',backB64='';let frontRot=0,backRot=0;
function api(p,o){o=o||{};o.headers=Object.assign({'Content-Type':'application/json'},o.headers||{});return fetch(p,o).then(r=>{if(r.status===401){location.href='/';}return r;});}
function setPhoto(side,srcCanvas,name){
  let c=document.createElement('canvas');let s=Math.min(1,2000/Math.max(srcCanvas.width,srcCanvas.height));
  c.width=Math.round(srcCanvas.width*s);c.height=Math.round(srcCanvas.height*s);
  c.getContext('2d').drawImage(srcCanvas,0,0,c.width,c.height);
  let url=c.toDataURL('image/jpeg',0.85);
  if(side==='front'){lastB64=url.split(',')[1];lastMime='image/jpeg';lastName=name||'card.jpg';
    let p=document.getElementById('preview');p.src=url;p.style.display='block';}
  else{lastBackB64=url.split(',')[1];lastBackMime='image/jpeg';
    let p=document.getElementById('previewBack');p.src=url;p.style.display='block';}
}
function handleFile(side,f,inputEl){
  if(!f)return;
  if(f.size>10*1024*1024){alert('照片超過 10MB，請換一張較小的照片或降低解析度');inputEl.value='';return;}
  let r=new FileReader();r.onload=()=>{let img=new Image();
    let _orig=()=>{let b64=String(r.result).split(',')[1]||'';
      if(side==='front'){lastB64=b64;lastMime=f.type||'image/jpeg';lastName=f.name||'card.jpg';}
      else{lastBackB64=b64;lastBackMime=f.type||'image/jpeg';}};
    img.onload=()=>{try{let c=document.createElement('canvas');c.width=img.width;c.height=img.height;
      c.getContext('2d').drawImage(img,0,0);setPhoto(side,c,f.name);}catch(e){_orig();}};
    img.onerror=()=>{_orig();};
    img.src=r.result;};r.readAsDataURL(f);
}
document.getElementById('file').addEventListener('change',e=>{liveFront=false;handleFile('front',e.target.files[0],e.target);});
document.getElementById('fileBack').addEventListener('change',e=>{liveBack=false;handleFile('back',e.target.files[0],e.target);});
let camStream=null,camSide='front',camOpening=false,camTorchOn=false,camZoomOk=1;
let liveFront=false,liveBack=false;
function camErrText(err){
  if(err&&err.name==='NotAllowedError')return '未授權相機權限';
  if(err&&err.name==='NotFoundError')return '找不到相機';
  if(err&&err.message==='unsupported')return '此瀏覽器不支援即時拍攝';
  return '相機錯誤';
}
async function openCam(side){
  if(camOpening||camStream)return;camOpening=true;camSide=side;
  let ov=document.getElementById('camOverlay');let msg=document.getElementById('camMsg');
  document.getElementById('camSide').textContent='即時拍攝（'+(side==='front'?'正面':'背面')+'）';
  msg.textContent='開啟相機中…';ov.classList.add('open');
  document.getElementById('camZoom').style.display='none';
  let tb=document.getElementById('camTorch');tb.style.display='none';tb.textContent='閃光燈';camTorchOn=false;
  try{
    if(!navigator.mediaDevices||!navigator.mediaDevices.getUserMedia)throw new Error('unsupported');
    camStream=await navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:'environment'},width:{ideal:2560},height:{ideal:1440}},audio:false});
    let v=document.getElementById('camVideo');v.srcObject=camStream;
    await v.play().catch(()=>{});
    msg.textContent='將名片對齊框線後按拍攝';
    setupCamControls();
  }catch(err){
    stopCamTracks();
    msg.textContent='無法開啟相機（'+camErrText(err)+'），請改用拍照或選圖庫，再按關閉。';
  }finally{camOpening=false;}
}
function setupCamControls(){
  try{
    let track=camStream.getVideoTracks()[0];if(!track||!track.getCapabilities)return;
    let caps=track.getCapabilities();
    if(caps.zoom){let z=document.getElementById('camZoom');
      z.min=caps.zoom.min;z.max=caps.zoom.max;z.step=caps.zoom.step||0.1;
      let cur=(track.getSettings&&track.getSettings().zoom)||caps.zoom.min;
      z.value=cur;camZoomOk=cur;z.style.display='block';
      z.oninput=async()=>{let val=parseFloat(z.value);
        try{await track.applyConstraints({advanced:[{zoom:val}]});camZoomOk=val;}
        catch(e){z.value=camZoomOk;}};}
    if(caps.torch){document.getElementById('camTorch').style.display='block';}
  }catch(e){}
}
async function toggleTorch(){
  if(!camStream)return;let btn=document.getElementById('camTorch');if(btn.disabled)return;btn.disabled=true;
  try{let track=camStream.getVideoTracks()[0];let next=!camTorchOn;
    await track.applyConstraints({advanced:[{torch:next}]});camTorchOn=next;
    btn.textContent=next?'閃光燈：開':'閃光燈';}
  catch(e){document.getElementById('camMsg').textContent='閃光燈切換失敗';}
  finally{btn.disabled=false;}
}
function stopCamTracks(){
  if(camStream){camStream.getTracks().forEach(t=>t.stop());camStream=null;}
  let v=document.getElementById('camVideo');if(v)v.srcObject=null;camTorchOn=false;
}
function closeCam(){stopCamTracks();document.getElementById('camOverlay').classList.remove('open');}
function guideCropRect(videoW,videoH,wrapW,wrapH,g){
  // Map the guide frame (g = {x,y,w,h} in wrap CSS px) back to native
  // video pixels under object-fit:cover: the video is scaled to cover
  // the wrap and centered, so part of it is cropped off-screen.
  // Expand by 5% of the guide size on each side so slight misalignment
  // does not clip the card edge; clamp to the video bounds.
  let scale=Math.max(wrapW/videoW,wrapH/videoH);
  let offX=(wrapW-videoW*scale)/2,offY=(wrapH-videoH*scale)/2;
  let sx=(g.x-offX)/scale,sy=(g.y-offY)/scale;
  let sw=g.w/scale,sh=g.h/scale;
  sx-=sw*0.05;sy-=sh*0.05;sw*=1.10;sh*=1.10;
  let x0=Math.max(0,Math.floor(sx)),y0=Math.max(0,Math.floor(sy));
  let x1=Math.min(videoW,Math.ceil(sx+sw)),y1=Math.min(videoH,Math.ceil(sy+sh));
  return {x:x0,y:y0,w:Math.max(1,x1-x0),h:Math.max(1,y1-y0)};
}
function captureCam(){
  if(!camStream)return;let btn=document.getElementById('camShutter');if(btn.disabled)return;btn.disabled=true;
  try{let v=document.getElementById('camVideo');
    if(!v.videoWidth)throw new Error('no frame');
    // Crop to the guide frame (+5% margin) before the pipeline: even
    // if backend border detection then fails (card now fills >90% of
    // the frame, quad rejected by design), the saved photo is this
    // guide crop, never the full original frame.
    let wrap=document.getElementById('camWrap').getBoundingClientRect();
    let gr=document.getElementById('camGuide').getBoundingClientRect();
    let r=guideCropRect(v.videoWidth,v.videoHeight,wrap.width,wrap.height,
      {x:gr.left-wrap.left,y:gr.top-wrap.top,w:gr.width,h:gr.height});
    let c=document.createElement('canvas');c.width=r.w;c.height=r.h;
    c.getContext('2d').drawImage(v,r.x,r.y,r.w,r.h,0,0,r.w,r.h);
    if(camSide==='front')liveFront=true;else liveBack=true;
    setPhoto(camSide,c,camSide==='front'?'card-live.jpg':'card-back-live.jpg');
    closeCam();
  }catch(e){document.getElementById('camMsg').textContent='拍攝失敗，請再試一次或改用選圖庫';}
  finally{btn.disabled=false;}
}
function updateAltLabels(){
  let nl=document.getElementById('name_alt_lang').value.trim();
  document.getElementById('name_alt_title').textContent=nl?'姓名（'+nl+'）':'姓名（第二語系）';
  let al=document.getElementById('address_alt_lang').value.trim();
  document.getElementById('address_alt_title').textContent=al?'地址（'+al+'）':'地址（第二語系）';
}
document.getElementById('name_alt_lang').addEventListener('input',updateAltLabels);
document.getElementById('address_alt_lang').addEventListener('input',updateAltLabels);
async function scan(){if(window._scanning)return;if(!lastB64){alert('請先選一張正面照片');return;}
  window._scanning=true;let _sb=document.getElementById('scanBtn');if(_sb)_sb.disabled=true;
  let _slowT=setTimeout(()=>{document.getElementById('status').textContent='辨識中…（API 無回應時已寄郵件辨識，可能需數分鐘，請勿關閉）';},8000);
  try{document.getElementById('status').textContent='辨識中…';let _rb0=document.getElementById('scanRetry');if(_rb0)_rb0.style.display='none';let _dw0=document.getElementById('detectWarn');_dw0.textContent='';_dw0.style.display='none';
  let res=await api('/scan',{method:'POST',body:JSON.stringify({async:true,image_base64:lastB64,mime_type:lastMime,filename:lastName,image_back_base64:lastBackB64||'',back_mime_type:lastBackMime,preprocess:document.getElementById('autopre').checked})});
  let j=await res.json();
  if(j.job_id){let _job=j.job_id;let _t0=Date.now();let _fails=0;let _mail=false;j=null;
    let _fail=(m)=>{document.getElementById('status').textContent=m;let _rb=document.getElementById('scanRetry');if(_rb)_rb.style.display='inline-block';};
    while(Date.now()-_t0<(_mail?16*60*1000:360*1000)){await new Promise(r=>setTimeout(r,1000));
      let _ctl=(typeof AbortController!=='undefined')?new AbortController():null;
      let _to=_ctl?setTimeout(()=>_ctl.abort(),10000):null;
      let _sr=await api('/scan-status?id='+encodeURIComponent(_job),{method:'GET',signal:_ctl?_ctl.signal:undefined}).catch(()=>null);
      if(_to)clearTimeout(_to);
      if(!_sr||!_sr.ok){_fails++;
        if(_sr&&_sr.status===404){_fail('失敗：辨識工作已失效或結果無法取得，請按「重試辨識」');return;}
        if(_fails>=15){_fail('失敗：連續無法取得辨識結果，請確認網路後按「重試辨識」');return;}
        continue;}
      let _sj=await _sr.json().catch(()=>null);
      if(!_sj||typeof _sj.status==='undefined'){_fails++;
        if(_fails>=15){_fail('失敗：辨識結果回應異常，請按「重試辨識」');return;}
        continue;}
      _fails=0;
      if(_sj.status==='done'){j=_sj;break;}
      if(_sj.status!=='running'){_fail('失敗：辨識回應異常，請按「重試辨識」');return;}
      if(_sj.stage==='mail_queued'){_mail=true;let _el=Math.floor((Date.now()-_t0)/1000);document.getElementById('status').textContent='已排程郵件辨識，請等待…已等待 '+Math.floor(_el/60)+' 分 '+(_el%60)+' 秒（結果回來自動填表，最長約 15 分鐘，請勿關閉）';}
      else if(Date.now()-_t0>3000){let _el=Math.floor((Date.now()-_t0)/1000);document.getElementById('status').textContent='辨識中…已等待 '+Math.floor(_el/60)+' 分 '+(_el%60)+' 秒（API 無回應時郵件辨識最長約 15 分鐘，請勿關閉）';}}
    if(!j){_fail('失敗：辨識逾時（'+(_mail?'郵件辨識逾 16 分鐘':'逾 6 分鐘')+'），請按「重試辨識」');return;}}
  if(!j.ok){document.getElementById('status').textContent='失敗：'+(j.error||res.status);let _rb1=document.getElementById('scanRetry');if(_rb1)_rb1.style.display='inline-block';return;}
  let pr=j.preprocess||{};let msg=j.cached?'已取回快取辨識結果，請確認後儲存':'辨識完成，請確認後儲存';
  if(pr.detected){msg+='（正面已自動去邊、翻正 '+(pr.angle_deg??'')+'°，並銳化）';}
  else if(pr.sharpened){msg+='（正面未偵測到邊框，用原圖辨識，已銳化）';}
  let pb=j.preprocess_back||{};if(j.images===2){if(pb.detected){msg+='（背面已自動去邊、翻正）';}else if(pb.sharpened){msg+='（背面未偵測到邊框，用原圖辨識）';}}
  let _qi=[...((pr.quality||{}).issues||[]),...((pb.quality||{}).issues||[])];
  let _retake=_qi.filter(i=>i.code==='blurry'||i.code==='small');
  if(_retake.length){msg='⚠ 照片偏糊或名片太小，建議靠近一點、對焦後重拍，辨識結果可能有誤（仍可直接儲存）。'+msg;}
  let ql=_qi.filter(i=>i.code!=='blurry'&&i.code!=='small').map(i=>i.hint);if(ql.length){msg+='（提醒：'+ql.join('、')+'）';}
  if(j.qr&&j.qr.kind==='contact'){msg+='（已用名片上的 QR 碼補齊資料）';}
  if(j.conflicts&&j.conflicts.length){msg+='（QR 碼與辨識結果不一致：'+j.conflicts.join('、')+'，請確認）';}
  if(j.qr&&j.qr.kind==='link'&&j.qr.warnings&&j.qr.warnings.length){msg+='（QR 碼網址提醒：'+j.qr.warnings.join('、')+'）';}
  let _rot=j.rotation||{};if(_rot.front||_rot.back){msg+='（照片將自動旋轉正向）';}
  if(j.provider==='inferway'||j.provider==='gemini'){msg+='（已切換備援辨識 '+(j.provider==='inferway'?'Inferway':'Gemini')+'）';}
  if(j.provider&&j.provider.indexOf('channel:')===0){msg+='（已切換通道辨識（'+j.provider.slice(8)+'））';}
  if(j.provider&&j.provider.indexOf('mail:')===0){msg+='（已切換郵件辨識（'+j.provider.slice(5)+'））';}
  window._scanModel=j.model||'';
  let _dw=[];
  if(document.getElementById('autopre').checked){
    if(!pr.detected)_dw.push(liveFront?'⚠ 正面未偵測到名片邊框，照片將以框線裁切版儲存，建議名片完整入鏡、對齊框線後重拍（仍可直接儲存）':'⚠ 正面未偵測到名片邊框，照片將以原圖儲存，建議換素面背景、名片完整入鏡後重拍（仍可直接儲存）');
    if(j.images===2&&!pb.detected)_dw.push(liveBack?'⚠ 背面未偵測到名片邊框，照片將以框線裁切版儲存，建議名片完整入鏡、對齊框線後重拍（仍可直接儲存）':'⚠ 背面未偵測到名片邊框，照片將以原圖儲存，建議換素面背景、名片完整入鏡後重拍（仍可直接儲存）');
  }
  let _dwe=document.getElementById('detectWarn');
  if(_dw.length){_dwe.textContent=_dw.join(' ');_dwe.style.display='block';}
  else{_dwe.textContent='';_dwe.style.display='none';}
  document.getElementById('status').textContent=msg;
  frontB64=lastB64;backB64=lastBackB64;frontRot=(j.rotation&&j.rotation.front)||0;backRot=(j.rotation&&j.rotation.back)||0;
  let c=j.card;document.getElementById('edit').style.display='block';
  for(let k of ['name','name_alt','name_alt_lang','company','title','department','phone','extension','mobile','fax','email','website','address','address_alt','address_alt_lang','notes','category','industry']){let el=document.getElementById(k);if(el)el.value=c[k]||'';}
  updateAltLabels();
  let _et=document.getElementById('email_to');if(c.email_to)_et.value=c.email_to;else if(!_et.value){try{let _rc=localStorage.getItem('cardScanner.recipient');if(_rc)_et.value=_rc;}catch(e){}}}catch(e){document.getElementById('status').textContent='失敗：連線中斷，請確認網路後按「重試辨識」';let _rb2=document.getElementById('scanRetry');if(_rb2)_rb2.style.display='inline-block';}finally{clearTimeout(_slowT);window._scanning=false;if(_sb)_sb.disabled=false;}}
async function saveCard(){if(window._saving)return;window._saving=true;let _svb=document.getElementById('saveBtn');if(_svb){_svb.disabled=true;_svb.textContent='儲存中…';}
  try{let c={image_base64:frontB64||lastB64,image_back_base64:backB64,image_rotation:frontRot,image_back_rotation:backRot,model:window._scanModel||''};for(let k of ['name','name_alt','name_alt_lang','company','title','department','phone','extension','mobile','fax','email','website','address','address_alt','address_alt_lang','notes','category','industry','metAt','metVia','labels'])c[k]=document.getElementById(k).value;c.email_to=document.getElementById('email_to').value;
  let res=await api('/save',{method:'POST',body:JSON.stringify(c)});let j=await res.json();
  let m=!j.ok?'儲存失敗：'+(j.error||''):j.duplicate?'已儲存過，未重複建立':(j.emailed?'已儲存，郵件已寄出':'已儲存，郵件未寄出'+(j.email_error?'：'+j.email_error:''));
  if(j.ok)m+=j.contacts_synced?'，已進人脈管理器你的池':'，⚠ 未進人脈管理器'+(j.contacts_error?'：'+j.contacts_error:'')+'（再按一次儲存可補送）';
  if(j.possible_duplicate&&j.possible_duplicate.length){m+='（提醒：可能與已存的「'+j.possible_duplicate.map(d=>d.name+'（'+(d.company||'')+'）').join('、')+'」重複，請確認）';}
  if(j.validation_warnings&&j.validation_warnings.length){m+='（格式提醒：'+j.validation_warnings.join('、')+'）';}
  document.getElementById('saveMsg').textContent=m;
  if(j.ok){try{localStorage.setItem('cardScanner.metAt',document.getElementById('metAt').value);localStorage.setItem('cardScanner.recipient',document.getElementById('email_to').value);}catch(e){}
    document.getElementById('metVia').value='';document.getElementById('labels').value='';loadList();}
  }finally{window._saving=false;if(_svb){_svb.disabled=false;_svb.textContent='儲存';}}}
async function resendCard(id,btn){if(btn&&btn.disabled)return;if(btn)btn.disabled=true;
  try{let res=await api('/resend',{method:'POST',body:JSON.stringify({id})});let j=await res.json();
  alert(j.ok?'郵件已寄出':'寄送失敗：'+(j.email_error||j.error||''));loadList();}finally{if(btn)btn.disabled=false;}}
async function delCard(id){if(!confirm('刪除這張？'))return;await api('/delete',{method:'POST',body:JSON.stringify({id})});loadList();}
async function loadList(){let res=await api('/cards');let j=await res.json();let el=document.getElementById('list');
  if(!j.ok){el.textContent='載入失敗';return;}if(!j.cards.length){el.textContent='尚無資料';return;}
  el.innerHTML='<table><tr><th>姓名</th><th>公司</th><th>對象</th><th>產業</th><th>電話</th><th>收件者</th><th>寄信</th><th></th></tr>'+j.cards.slice().reverse().map(c=>{let tel=c.phone?c.phone+(c.extension?' 分機 '+c.extension:''):'';if(c.mobile)tel+=(tel?'<br>':'')+c.mobile;return '<tr><td>'+(c.name||'')+(c.name_alt?'<br><span class="muted">'+c.name_alt+'</span>':'')+'</td><td>'+(c.company||'')+'</td><td>'+(c.category||'')+'</td><td>'+(c.industry||'')+'</td><td>'+tel+'</td><td>'+(c.email_to||'')+'</td><td>'+(c.emailed?'已寄':'<button onclick="resendCard(\\''+c.id+'\\',this)">重寄</button>')+'</td><td><a href="/vcard/'+c.id+'">聯絡人</a> <button onclick="delCard(\\''+c.id+'\\')">刪除</button></td></tr>';}).join('')+'</table>';}
async function logout(){await api('/logout',{method:'POST'});location.href='/';}
try{let _occ=localStorage.getItem('cardScanner.metAt');if(_occ)document.getElementById('metAt').value=_occ;let _rcp=localStorage.getItem('cardScanner.recipient');if(_rcp)document.getElementById('email_to').value=_rcp;}catch(e){}
fetch('/me').then(r=>r.json()).then(j=>{if(j.user)document.getElementById('who').textContent=j.user.email+'（'+({admin:'管理員',editor:'編輯者',viewer:'唯讀者'}[j.user.role]||j.user.role)+'）';}).catch(()=>{});
loadList();
</script></body></html>"""

LOGIN_HTML = """<!DOCTYPE html><html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>登入 - 名片掃描</title>
<style>body{font-family:system-ui,sans-serif;max-width:420px;margin:80px auto;padding:0 12px;line-height:1.6}
input{width:100%;padding:10px;margin:6px 0 12px;box-sizing:border-box;font-size:16px}
button{padding:10px 18px;font-size:16px}.err{color:#c00}.mut{color:#64748b;font-size:14px}</style></head>
<body><h1>名片掃描</h1><p>以人脈管理器帳號登入（Email + One-time PIN）。</p>
<!--ERR-->
<form method="post" action="/login/request"><label>Email<input type="email" name="email" value="<!--EMAIL-->" autocomplete="email" autofocus required></label><br>
<button type="submit">寄送驗證碼</button></form>
<p class="mut">僅限已開通帳號；驗證碼 6 位數、10 分鐘有效。唯讀者不可掃描存檔。</p>
</body></html>"""

VERIFY_HTML = """<!DOCTYPE html><html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>驗證 - 名片掃描</title>
<style>body{font-family:system-ui,sans-serif;max-width:420px;margin:80px auto;padding:0 12px;line-height:1.6}
input{width:100%;padding:10px;margin:6px 0 12px;box-sizing:border-box;font-size:16px}
button{padding:10px 18px;font-size:16px}.err{color:#c00}</style></head>
<body><h1>輸入驗證碼</h1><p>若該 Email 已開通，驗證碼將寄達信箱（10 分鐘有效）。</p>
<!--ERR-->
<form method="post" action="/login/verify"><input type="hidden" name="email" value="<!--EMAIL-->">
<label>6 位數驗證碼<input name="code" inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" autofocus required></label><br>
<button type="submit">登入</button></form></body></html>"""

SECURITY_HEADERS = (
    ("Strict-Transport-Security", "max-age=31536000"),
    ("Content-Security-Policy",
     "default-src 'self'; script-src 'self' 'unsafe-inline'; "
     "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
     "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; "
     "base-uri 'none'; object-src 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()"),
    ("Cache-Control", "no-store"),
)

def scan_result(raw, ctype):
    """Run one scan (preprocess + recognition chain) and return
    (http_code, payload). Used synchronously and by async jobs."""
    if "multipart/form-data" in ctype:
        b64, mime, fn = parse_multipart(raw, ctype)
        if not b64:
            return 400, {"ok": False, "error": "no image in upload"}
        back_b64, back_mime = None, "image/jpeg"
    else:
        d = json.loads(raw.decode() or "{}")
        b64, mime, fn = d.get("image_base64"), d.get("mime_type", "image/jpeg"), d.get("filename", "card.jpg")
        back_b64 = d.get("image_back_base64") or None
        back_mime = d.get("back_mime_type", "image/jpeg") or "image/jpeg"
        if back_b64 and back_b64.startswith("data:"):
            _head, _, _b = back_b64.partition(",")
            if _b:
                back_b64 = _b
                _m = re.search(r"data:([^;]+)", _head)
                if _m:
                    back_mime = _m.group(1)
        if not b64:
            return 400, {"ok": False, "error": "image_base64 required"}
        if b64.startswith("data:"):
            _head, _, _b = b64.partition(",")
            if _b:
                b64 = _b
                _m = re.search(r"data:([^;]+)", _head)
                if _m:
                    mime = _m.group(1)
    want_pre = True if "multipart/form-data" in ctype else d.get("preprocess", True)
    pre_info, pre_info_back, preview = {"detected": False, "sharpened": False, "method": "original"}, None, None
    if want_pre and preprocess_image is not None:
        try:
            raw_bytes = base64.b64decode(b64)
            # 雙路：送模型用 recognition（輕轉白、不放大），
            # 存檔/郵件照片在 save_card 用 archive。
            proc_bytes, pre_info = preprocess_image(raw_bytes, mode="recognition")
            # NOTE: preview is intentionally NOT returned here.
            # Large /scan responses are truncated in transit through
            # Tailscale Funnel (observed cuts at 47,376 and 21,057
            # bytes, 2026-12-12); the small card-only response
            # works reliably. The browser already shows the
            # original photo; preprocess status is in pre_info.
            if pre_info.get("method") == "warp":
                b64, mime = base64.b64encode(proc_bytes).decode(), "image/jpeg"
        except Exception:
            pre_info, preview = {"detected": False, "sharpened": False, "method": "original"}, None
        if back_b64:
            try:
                raw_back = base64.b64decode(back_b64)
                proc_back, pre_info_back = preprocess_image(raw_back, mode="recognition")
                if (pre_info_back or {}).get("method") == "warp":
                    back_b64, back_mime = base64.b64encode(proc_back).decode(), "image/jpeg"
            except Exception:
                pre_info_back = None
    # Cache key: SHA-256 of the exact bytes sent to the provider.
    # Front only -> hash(front); front+back -> hash(front) fed
    # with hash(back), so a repeat of the same pair hits and any
    # different pair misses. Any cache error fails open.
    img_hash = None
    try:
        _h = hashlib.sha256(base64.b64decode(b64))
        if back_b64:
            _h.update(hashlib.sha256(base64.b64decode(back_b64)).digest())
        img_hash = _h.hexdigest()
    except Exception:
        img_hash = None
    card, cached, usage_out = None, False, {}
    rotation = {"front": 0, "back": 0}
    provider, used_model = "groq", GROQ_MODEL
    if img_hash:
        hit = cache_lookup(img_hash)
        if hit is not None:
            card, rotation, used_model = hit
            provider = _provider_of(used_model)
            cached = True
    if card is None:
        if DRY_RUN:
            card, usage_out = dict(MOCK_CARD), {}
        else:
            try:
                (card, usage_out, rotation,
                 provider, used_model) = call_recognition(
                    b64, mime, back_b64, back_mime)
            except InferwayUnavailable as e:
                # 失敗不快取：直接回 502，cache_store 不執行。
                return 502, {"ok": False, "error": str(e)}
        if img_hash:
            cache_store(img_hash, card, rotation, model=used_model)
    qr_info = pre_info.get("qr") or {}
    conflicts = []
    if qr_info.get("kind") == "contact" and qr_info.get("raw"):
        card, conflicts = merge_qr_card(card, _parse_qr_contact(qr_info["raw"]))
    card = normalize_card(card)
    qr_out = {"kind": qr_info.get("kind", "none")}
    if qr_info.get("warnings"):
        qr_out["warnings"] = qr_info["warnings"]
    return 200, {"ok": True, "card": card, "dry_run": DRY_RUN,
                           "preprocess": pre_info, "preprocess_back": pre_info_back,
                           "preview": preview, "qr": qr_out, "conflicts": conflicts,
                           "cached": cached, "usage": usage_out,
                           "provider": provider, "model": used_model,
                           "rotation": rotation,
                           "images": 2 if back_b64 else 1}


def _run_scan_job(job_id, raw, ctype):
    _SCAN_CTX.job_id = job_id
    try:
        code, payload = scan_result(raw, ctype)
    except Exception as e:
        code, payload = 500, {"ok": False, "error": str(e)}
    with SCAN_JOBS_LOCK:
        job = SCAN_JOBS.get(job_id)
        if job is not None:
            job.update(status="done", code=code, result=payload,
                       done_at=time.time())


def _new_scan_job(raw, ctype):
    job_id = uuid.uuid4().hex
    now = time.time()
    with SCAN_JOBS_LOCK:
        for jid in [j for j, job in SCAN_JOBS.items()
                    if now - job["created"] > SCAN_JOB_TTL]:
            del SCAN_JOBS[jid]
        while len(SCAN_JOBS) >= 50:
            del SCAN_JOBS[min(SCAN_JOBS,
                              key=lambda j: SCAN_JOBS[j]["created"])]
        SCAN_JOBS[job_id] = {"created": now, "status": "running",
                             "code": None, "result": None}
    threading.Thread(target=_run_scan_job,
                     args=(job_id, raw, ctype), daemon=True).start()
    return job_id


class Handler(BaseHTTPRequestHandler):
    # P2: never disclose BaseHTTP / Python version in responses.
    def version_string(self):
        return "CardScanner/1.0"
    def send_response(self, code, message=None):
        # Every response carries the security headers (2026-12-13 audit:
        # none were present). send_error() also routes through here.
        super().send_response(code, message)
        for k, v in SECURITY_HEADERS:
            self.send_header(k, v)
    def client_ip(self):
        """Real client IP for rate limiting and logs. The only public
        entry is Cloudflare Tunnel, whose connector connects from
        loopback and sets CF-Connecting-IP (Cloudflare overwrites any
        client-supplied value at the edge, so it cannot be spoofed
        through the tunnel). Trust it only from a loopback peer;
        otherwise use the socket peer. Before this, every visitor
        shared 127.0.0.1 and one shared login rate-limit bucket."""
        peer = self.client_address[0]
        if peer in ("127.0.0.1", "::1"):
            cf = (self.headers.get("CF-Connecting-IP") or "").strip()
            if cf:
                try:
                    import ipaddress
                    return str(ipaddress.ip_address(cf))
                except Exception:
                    pass
        return peer
    def address_string(self):
        return self.client_ip()
    def log_message(self, fmt, *args):
        user = getattr(self, "_auth_user", "anon")
        sys.stdout.write("%s [%s] - %s\n" % (self.address_string(), user, fmt % args))
        sys.stdout.flush()
    def send_json(self, obj, code=200):
        b = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def current_user(self):
        # 整合為一：contacts 同機代理以 INGEST_TOKEN + 使用者標頭呼叫
        tok = self.headers.get("X-Ingest-Token", "")
        email = (self.headers.get("X-User-Email", "") or "").strip().lower()
        role = self.headers.get("X-User-Role", "")
        if (CONTACTS_INGEST_TOKEN and email and role in ("admin", "editor", "viewer")
                and hmac.compare_digest(tok, CONTACTS_INGEST_TOKEN)):
            self._auth_user = email
            return {"email": email, "role": role}
        u = session_user(session_from_cookie(self.headers.get("Cookie", "")))
        self._auth_user = u["email"] if u else "anon"
        return u
    def redirect_card_host(self, path):
        # 公開入口整合至 contacts；card 網域一律 301（healthz 除外）
        host = (self.headers.get("Host", "") or "").split(":")[0].lower()
        if host.startswith("card.") and path != "/healthz":
            target = "https://contacts.example.com/scan"
            self.send_response(301); self.send_header("Location", target)
            self.send_header("Content-Length", "0"); self.end_headers()
            return True
        return False
    def is_authorized(self):
        return self.current_user() is not None
    def visible_cards(self, user):
        """管理員看全部；編輯者只看自己存的（舊紀錄無 owner 歸管理員）。"""
        cards = load_cards()
        if user and user["role"] == "admin":
            return cards
        return [c for c in cards
                if (c.get("owner_email") or "") == (user or {}).get("email", "")]
    def send_login_page(self, code=200, err="", email="", verify=False):
        import html as _html
        tpl = VERIFY_HTML if verify else LOGIN_HTML
        b = tpl.replace("<!--ERR-->", ('<p class="err">' + err + '</p>') if err else "").replace("<!--EMAIL-->", _html.escape(email, quote=True)).encode()
        self.send_response(code); self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def _form_fields(self, raw):
        ctype = self.headers.get("Content-Type", "")
        if "application/json" in ctype:
            try:
                return json.loads(raw.decode() or "{}") or {}, True
            except Exception:
                return {}, True
        from urllib.parse import parse_qs
        q = parse_qs(raw.decode(errors="ignore"))
        return {k: v[0] for k, v in q.items()}, False
    def do_login_request(self, raw):
        f, is_json = self._form_fields(raw)
        email = str(f.get("email", "")).strip().lower()
        contacts_api("/api/auth", {"action": "otp_request", "email": email})
        if is_json:
            return self.send_json({"ok": True})
        return self.send_login_page(200, "", email, verify=True)
    def do_login_verify(self, raw):
        f, is_json = self._form_fields(raw)
        email = str(f.get("email", "")).strip().lower()
        code = str(f.get("code", "")).strip()
        status, resp = contacts_api("/api/auth", {"action": "otp_verify",
                                                  "email": email, "code": code})
        if status != 200 or not resp.get("ok"):
            if is_json:
                return self.send_json({"ok": False, "error": "驗證碼錯誤、過期或嘗試次數過多"}, 401)
            return self.send_login_page(401, "驗證碼錯誤、過期或嘗試次數過多，請重新寄送。", email, verify=True)
        tok = new_session(resp["email"], resp["role"])
        self._auth_user = resp["email"]
        cookie = "session=" + tok + "; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=" + str(SESSION_TTL)
        if is_json:
            b = json.dumps({"ok": True, "email": resp["email"], "role": resp["role"]}, ensure_ascii=False).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Set-Cookie", cookie)
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b); return
        self.send_response(303); self.send_header("Location", "/")
        self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", "0"); self.end_headers()
    def do_logout(self):
        drop_session(session_from_cookie(self.headers.get("Cookie", "")))
        b = json.dumps({"ok": True}, ensure_ascii=False).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Set-Cookie", "session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        from urllib.parse import urlparse
        path = urlparse(self.path).path
        if self.redirect_card_host(path): return
        if path == "/healthz":
            # Public endpoint: no model name or other internals.
            return self.send_json({"ok": True, "service": "business-card-scanner",
                                   "dry_run": DRY_RUN})
        if not self.is_authorized():
            if path == "/":
                return self.send_login_page()
            return self.send_json({"ok": False, "error": "unauthorized"}, 401)
        if path == "/":
            b = HTML.encode()
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b); return
        if path == "/scan-status":
            from urllib.parse import parse_qs
            job_id = (parse_qs(urlparse(self.path).query).get("id") or [""])[0]
            with SCAN_JOBS_LOCK:
                job = SCAN_JOBS.get(job_id)
                job = dict(job) if job else None
            if not job:
                return self.send_json({"ok": False, "error": "job not found"}, 404)
            if job["status"] != "done":
                return self.send_json({"ok": True, "status": "running",
                                       "stage": job.get("stage", ""),
                                       "elapsed_s": int(time.time() - job["created"])})
            payload = dict(job["result"] or {})
            payload["status"] = "done"
            return self.send_json(payload)
        if path == "/me":
            return self.send_json({"ok": True, "user": self.current_user()})
        if path == "/cards":
            return self.send_json({"ok": True, "cards": self.visible_cards(self.current_user())})
        if path == "/vcard" or path.startswith("/vcard/"):
            cards = self.visible_cards(self.current_user())
            if path.startswith("/vcard/"):
                cid = path[len("/vcard/"):]
                cards = [c for c in cards if c.get("id") == cid]
                if not cards:
                    return self.send_json({"ok": False, "error": "card not found"}, 404)
            b = "".join(build_vcard(c) for c in cards).encode("utf-8")
            self.send_response(200); self.send_header("Content-Type", "text/vcard; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="contacts.vcf"')
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b); return
        if path == "/export.csv":
            buf = io.StringIO(); w = csv.DictWriter(buf, fieldnames=["id", "created_at"] + FIELDS + ["email_to"])
            w.writeheader()
            for c in self.visible_cards(self.current_user()):
                w.writerow({k: c.get(k, "") for k in ["id", "created_at"] + FIELDS + ["email_to"]})
            b = buf.getvalue().encode("utf-8-sig")
            self.send_response(200); self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="cards.csv"')
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b); return
        self.send_json({"ok": False, "error": "not found"}, 404)
    def do_POST(self):
        from urllib.parse import urlparse
        path = urlparse(self.path).path
        if self.redirect_card_host(path): return
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_UPLOAD:
            return self.send_json({"ok": False, "error": "檔案超過 10MB"}, 413)
        if path in ("/login/request", "/login/verify"):
            if not rate_ok(self.client_ip(), "/login"):
                return self.send_json({"ok": False, "error": "登入嘗試過多，請稍後再試"}, 429)
            raw = self.rfile.read(n) if n else b""
            return self.do_login_request(raw) if path.endswith("request") else self.do_login_verify(raw)
        if path == "/logout":
            raw = self.rfile.read(n) if n else b""
            return self.do_logout()
        user = self.current_user()
        if not user:
            return self.send_json({"ok": False, "error": "unauthorized"}, 401)
        if user["role"] == "viewer" and path in ("/scan", "/save", "/resend", "/delete"):
            return self.send_json({"ok": False, "error": "唯讀者不可掃描存檔"}, 403)
        if path in RATE_LIMITS and not rate_ok(self.client_ip(), path):
            return self.send_json({"ok": False, "error": "操作過於頻繁，請稍後再試"}, 429)
        raw = self.rfile.read(n) if n else b""
        try:
            if path == "/scan":
                ctype = self.headers.get("Content-Type", "")
                async_scan = False
                if "application/json" in ctype:
                    try:
                        async_scan = bool((json.loads(raw.decode() or "{}") or {}).get("async"))
                    except Exception:
                        async_scan = False
                if async_scan:
                    job_id = _new_scan_job(raw, ctype)
                    return self.send_json({"ok": True, "status": "running",
                                           "job_id": job_id}, 202)
                code, payload = scan_result(raw, ctype)
                return self.send_json(payload, code)
            if path == "/save":
                d = normalize_card(json.loads(raw.decode() or "{}"))
                errors, warnings = validate_card(d)
                if errors:
                    return self.send_json({"ok": False, "error": errors[0]}, 400)
                dupes = find_duplicates(d)
                recent = find_recent_duplicate(d)
                if recent is not None and (recent.get("owner_email") or "") == user["email"]:
                    if not recent.get("contacts_synced"):
                        synced, sync_err = ingest_to_contacts(recent)
                        recent["contacts_synced"] = synced
                        recent["contacts_error"] = "" if synced else sync_err
                    return self.send_json({"ok": True, "card": recent, "emailed": recent.get("emailed", False),
                                           "email_error": recent.get("email_error", ""),
                                           "contacts_synced": recent.get("contacts_synced", False),
                                           "contacts_error": recent.get("contacts_error", ""),
                                           "duplicate": True,
                                           "possible_duplicate": dupes,
                                           "validation_warnings": warnings})
                saved = save_card(d, owner_email=user["email"])
                return self.send_json({"ok": True, "card": saved, "emailed": saved.get("emailed", False),
                                       "email_error": saved.get("email_error", ""),
                                       "contacts_synced": saved.get("contacts_synced", False),
                                       "contacts_error": saved.get("contacts_error", ""),
                                       "possible_duplicate": dupes,
                                       "validation_warnings": warnings})
            if path == "/resend":
                d = json.loads(raw.decode() or "{}")
                cards = load_cards()
                target = next((c for c in self.visible_cards(user) if c.get("id") == d.get("id")), None)
                if not target:
                    return self.send_json({"ok": False, "error": "card not found"}, 404)
                ok, err = send_card_email(target)
                target["emailed"] = ok
                target["email_error"] = "" if ok else (err or "")
                with open(CARDS_FILE, "w", encoding="utf-8") as fh:
                    for c in cards:
                        fh.write(json.dumps(c, ensure_ascii=False) + "\n")
                return self.send_json({"ok": ok, "emailed": ok, "email_error": target["email_error"]})
            if path == "/delete":
                d = json.loads(raw.decode() or "{}")
                visible_ids = {c.get("id") for c in self.visible_cards(user)}
                if d.get("id") not in visible_ids:
                    return self.send_json({"ok": False, "error": "card not found"}, 404)
                for c in load_cards():
                    if c.get("id") == d.get("id"):
                        for key in ("image", "image_back"):
                            if c.get(key):
                                try:
                                    os.remove(os.path.join(IMAGES_DIR, c[key]))
                                except Exception:
                                    pass
                cards = [c for c in load_cards() if c.get("id") != d.get("id")]
                with open(CARDS_FILE, "w", encoding="utf-8") as fh:
                    for c in cards:
                        fh.write(json.dumps(c, ensure_ascii=False) + "\n")
                return self.send_json({"ok": True, "remaining": len(cards)})
        except Exception as e:
            return self.send_json({"ok": False, "error": str(e)}, 500)
        self.send_json({"ok": False, "error": "not found"}, 404)

if __name__ == "__main__":
    print(f"business-card-scanner listening 127.0.0.1:{PORT} model={MODEL} dry_run={DRY_RUN}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
