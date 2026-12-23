#!/usr/bin/env python3
"""郵件辨識中繼（Muse VM 端）。

掃描器（副機）API 全失敗時寫佇列 data/mail-queue/<id>.json；
本腳本供 hook worker 使用：
  pending          列出副機佇列中未寄送的請求 id（JSON）
  prepare          下載待寄請求照片到 relay/work/<id>/，輸出寄送規格 JSON
  mark-sent <id>   記錄已交 mail worker 寄送（防重複寄）
  await <id> [秒]  輪詢 Muse Mail 收件匣找含 token 的回覆，解析
                   JSON 後經 SSH 原子寫回副機 data/mail-results/
寄送本身只能由 mail worker 執行（mail.handoff），本腳本不寄信。
日誌不含名片內容。
"""
import html as html_mod
import json
import os
import re
import subprocess
import sys
import time

BASE = os.path.dirname(os.path.abspath(__file__))
STATE_DIR = os.path.join(BASE, "state")
WORK_DIR = os.path.join(BASE, "work")
HOST = "ubuntu@203.0.113.10"
REMOTE = "~/business-card-scanner/data"
SSH = ["ssh", "-i", os.path.expanduser("~/.ssh/oracle-osaka"),
       "-o", "ProxyCommand=python3 " + os.path.expanduser(
           "~/workspace/oracle-osaka/ssh_proxy.py") + " %h %p",
       "-o", "StrictHostKeyChecking=accept-new",
       "-o", "ConnectTimeout=30", HOST]
SCP = ["scp", "-i", os.path.expanduser("~/.ssh/oracle-osaka"),
       "-o", "ProxyCommand=python3 " + os.path.expanduser(
           "~/workspace/oracle-osaka/ssh_proxy.py") + " %h %p",
       "-o", "StrictHostKeyChecking=accept-new",
       "-o", "ConnectTimeout=30"]
FIELDS = ["name", "name_alt", "name_alt_lang", "company", "title",
          "department", "phone", "extension", "mobile", "fax", "email",
          "website", "address", "address_alt", "address_alt_lang",
          "notes", "category", "industry"]
BODY = ("名片辨識協助。附上名片{ sides }照片，請依自動流程把欄位"
        "整理成 JSON 回覆本郵件。欄位：name、name_alt、name_alt_lang、"
        "company、title、department、phone、extension、mobile、fax、"
        "email、website、address、address_alt、address_alt_lang、notes、"
        "category、industry、front_rotation、back_rotation。"
        "正反兩面逐欄對照：正面為主、背面補空白；第二語系姓名/地址"
        "放 name_alt/address_alt 並標語系；縮寫職級標記若另一面有"
        "完整職稱，title 填完整職稱、縮寫入 notes；組織單位歸 "
        "department；電話去重、直通號入 notes。謝謝。")


def ssh(cmd, timeout=60, inp=None):
    return subprocess.run(SSH + [cmd], capture_output=True, text=True,
                          timeout=timeout, input=inp)


def state_path(req_id):
    return os.path.join(STATE_DIR, req_id + ".json")


def load_state(req_id):
    try:
        with open(state_path(req_id), encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


def save_state(st):
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = state_path(st["id"]) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(st, fh)
    os.replace(tmp, state_path(st["id"]))


def queue_ids():
    r = ssh(f"ls {REMOTE}/mail-queue/*.json 2>/dev/null | "
            "xargs -n1 basename 2>/dev/null | sed 's/.json$//'")
    if r.returncode != 0:
        return []
    return [x.strip() for x in r.stdout.splitlines() if x.strip()]


def cmd_pending():
    ids = [i for i in queue_ids()
           if not (load_state(i) or {}).get("sent_at")]
    print(json.dumps(ids))


def cmd_prepare():
    out = []
    for req_id in queue_ids():
        st = load_state(req_id)
        if st and st.get("sent_at"):
            continue
        r = ssh(f"cat {REMOTE}/mail-queue/{req_id}.json")
        if r.returncode != 0:
            continue
        meta = json.loads(r.stdout)
        work = os.path.join(WORK_DIR, req_id)
        os.makedirs(work, exist_ok=True)
        paths = []
        for name in (meta.get("front"), meta.get("back")):
            if not name:
                continue
            dst = os.path.join(work, name)
            subprocess.run(SCP + [f"{HOST}:business-card-scanner/data/"
                                  f"mail-queue/{name}", dst],
                           capture_output=True, timeout=120, check=True)
            paths.append(dst)
        st = {"id": req_id, "token": meta["token"], "claimed_at": time.time(),
              "recipient": meta.get("recipient", "recognizer@example.com"),
              "created_at": meta.get("created_at"), "sent_at": None,
              "attachments": paths}
        save_state(st)
        sides = "正反面" if len(paths) > 1 else "正面"
        out.append({"id": req_id, "token": meta["token"],
                    "to": st["recipient"],
                    "subject": "名片辨識 " + meta["token"],
                    "body": BODY.replace("{ sides }", sides),
                    "attachments": paths})
    print(json.dumps(out, ensure_ascii=False))


def cmd_mark_sent(req_id):
    st = load_state(req_id)
    if not st:
        print(json.dumps({"ok": False, "error": "no state"}))
        return 1
    if not st.get("sent_at"):
        st["sent_at"] = time.time()
        save_state(st)
    print(json.dumps({"ok": True, "id": req_id}))
    return 0


def extract_json(text):
    text = html_mod.unescape(text or "")
    text = re.sub(r"```(?:json)?", "", text)
    start = text.find("{")
    while start >= 0:
        depth = 0
        for i in range(start, len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(text[start:i + 1])
                    except Exception:
                        break
                    if isinstance(obj, dict) and str(
                            obj.get("name") or "").strip():
                        return obj
                    break
        start = text.find("{", start + 1)
    return None


def inbox_reply(token, since):
    r = subprocess.run(["/opt/hatch/bin/muse-mail", "messages", "list",
                        "--limit", "25"], capture_output=True, text=True,
                       timeout=60)
    if r.returncode != 0:
        return None
    data = json.loads(r.stdout).get("data") or []
    for m in data:
        if m.get("direction") != "INBOUND":
            continue
        if token not in (m.get("subject") or ""):
            continue
        if since and (m.get("created_at") or 0) < since - 120:
            continue
        body = m.get("extracted_text") or m.get("extracted_html") or ""
        parsed = extract_json(body)
        if parsed:
            return parsed
    return None


def write_result(req_id, payload):
    data = json.dumps(payload, ensure_ascii=False)
    cmd = (f"mkdir -p {REMOTE}/mail-results && "
           f"cat > {REMOTE}/mail-results/{req_id}.json.tmp && "
           f"mv {REMOTE}/mail-results/{req_id}.json.tmp "
           f"{REMOTE}/mail-results/{req_id}.json")
    r = ssh(cmd, inp=data)
    return r.returncode == 0


def cmd_await(req_id, timeout_s=900):
    st = load_state(req_id)
    if not st:
        print(json.dumps({"ok": False, "error": "no state"}))
        return 1
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        parsed = inbox_reply(st["token"], st.get("sent_at"))
        if parsed:
            card = {f: str(parsed.get(f, "") or "") for f in FIELDS}
            payload = {"id": req_id, "ok": True, "card": card,
                       "rotation": {
                           "front": parsed.get("front_rotation", 0),
                           "back": parsed.get("back_rotation", 0)}}
            ok = write_result(req_id, payload)
            print(json.dumps({"ok": ok, "id": req_id,
                              "name": card["name"]},
                             ensure_ascii=False))
            return 0 if ok else 1
        time.sleep(15)
    write_result(req_id, {"id": req_id, "ok": False,
                          "error": "mail reply timeout"})
    print(json.dumps({"ok": False, "id": req_id, "error": "timeout"}))
    return 1


def cmd_tick():
    """低頻檢查（hook 每 30 秒）：已寄送請求查收件匣，有回覆直接
    寫回結果並清狀態；輸出仍待寄送的請求 id 清單供 hook 喚醒
    worker 寄送。不做高頻輪詢，依賴系統收信機制送達。"""
    done = []
    try:
        names = os.listdir(STATE_DIR)
    except Exception:
        names = []
    for name in names:
        if not name.endswith(".json"):
            continue
        st = load_state(name[:-5])
        if not st or not st.get("sent_at") or st.get("done"):
            continue
        if time.time() - st["sent_at"] > 1800:
            write_result(st["id"], {"id": st["id"], "ok": False,
                                    "error": "mail reply timeout"})
            st["done"] = True
            save_state(st)
            continue
        parsed = inbox_reply(st["token"], st.get("sent_at"))
        if parsed:
            card = {f: str(parsed.get(f, "") or "") for f in FIELDS}
            if write_result(st["id"], {
                    "id": st["id"], "ok": True, "card": card,
                    "rotation": {
                        "front": parsed.get("front_rotation", 0),
                        "back": parsed.get("back_rotation", 0)}}):
                st["done"] = True
                save_state(st)
                done.append(st["id"])
    pending = []
    for i in queue_ids():
        st = load_state(i) or {}
        if st.get("sent_at"):
            continue
        if st.get("claimed_at") and time.time() - st["claimed_at"] < 600:
            continue
        pending.append(i)
    print(json.dumps({"pending_send": pending, "completed": done}))


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "pending":
        cmd_pending()
    elif cmd == "prepare":
        cmd_prepare()
    elif cmd == "mark-sent":
        sys.exit(cmd_mark_sent(sys.argv[2]))
    elif cmd == "tick":
        cmd_tick()
    elif cmd == "await":
        sys.exit(cmd_await(sys.argv[2],
                           int(sys.argv[3]) if len(sys.argv) > 3 else 900))
    else:
        print(__doc__)
        sys.exit(2)

