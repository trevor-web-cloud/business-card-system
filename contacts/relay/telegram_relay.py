#!/usr/bin/env python3
"""人脈管理器 Telegram 通知中繼（Muse VM 端）。

副機 contacts-manager 的 notify_queue 經 SSH 在主機本機呼叫
/api/notify-queue（INGEST_TOKEN 只在主機 env 展開，不離開主機）；
Telegram 發送與 getUpdates 經 custom.telegram 連接器 helper（token 在
Secure Vault，只在 VM 端使用，不上副機）。

指令：
  tick                      輸出 {"pending":n,"bind_pending":n}（hook 探測，無憑證）
  process                   處理綁定碼（getUpdates）＋發送佇列＋ack/fail
  bind-code <email>         代產生綁定碼（實測用；正式流程在網頁 CRM 頁）
  bind <code> <chat_id>     以綁定碼完成綁定
  enqueue <email> <text>    佇列一筆通知（已綁定帳號）
去重：已發 id 記在本機 state，ack 失敗下輪只補 ack 不重發。
重試：發送失敗呼叫 fail 累計 attempts，副機佇列 attempts>=5 不再回傳。
"""
import json
import os
import re
import subprocess
import sys

BASE = os.path.dirname(os.path.abspath(__file__))
STATE = os.path.join(BASE, "state.json")
TG = os.path.expanduser(
    "~/workspace/custom-connectors/custom.telegram/bin/telegram.py")
SSH = ["ssh", "-i", os.path.expanduser("~/.ssh/oracle-osaka"),
       "-o", "ProxyCommand=python3 " + os.path.expanduser(
           "~/workspace/oracle-osaka/ssh_proxy.py") + " %h %p",
       "-o", "StrictHostKeyChecking=accept-new",
       "-o", "ConnectTimeout=30", "ubuntu@203.0.113.10"]
REMOTE = ("sudo bash -c 'set -a; . /etc/contacts-manager.env; "
          "curl -s --max-time 20 -X POST -H \"Content-Type: application/json\" "
          "-H \"X-Ingest-Token: $INGEST_TOKEN\" --data-binary @- "
          "http://127.0.0.1:8097/api/notify-queue'")


def api(payload):
    r = subprocess.run(SSH + [REMOTE], input=json.dumps(payload),
                       capture_output=True, text=True, timeout=90)
    if r.returncode != 0:
        raise RuntimeError(f"ssh/api rc={r.returncode} {r.stderr.strip()[:200]}")
    return json.loads(r.stdout)


def load_state():
    try:
        return json.load(open(STATE))
    except Exception:
        return {"offset": 0, "sent_ids": []}


def save_state(st):
    st["sent_ids"] = st["sent_ids"][-200:]
    json.dump(st, open(STATE, "w"))


def tg_send(chat_id, text):
    r = subprocess.run([sys.executable, TG, "send-message",
                        str(chat_id), text],
                       capture_output=True, text=True, timeout=60)
    try:
        return bool(json.loads(r.stdout).get("ok"))
    except Exception:
        return False


def process_binds(st):
    """有待綁定碼時才 poll getUpdates（減少消費其他訊息）。"""
    done = []
    r = subprocess.run([sys.executable, TG, "get-updates",
                        "--offset", str(st["offset"]), "--timeout", "0"],
                       capture_output=True, text=True, timeout=60)
    try:
        updates = json.loads(r.stdout).get("result", [])
    except Exception:
        return done
    for u in updates:
        st["offset"] = max(st["offset"], u["update_id"] + 1)
        msg = u.get("message") or {}
        text = (msg.get("text") or "").strip()
        chat_id = (msg.get("chat") or {}).get("id")
        m = re.fullmatch(r"(?:/bind\s+)?(\d{6})", text)
        if not m or not chat_id:
            continue
        res = api({"action": "bind", "code": m.group(1),
                   "chat_id": str(chat_id)})
        if res.get("ok"):
            tg_send(chat_id, "人脈管理器 Telegram 綁定完成，"
                             "CRM 追蹤提醒會推播到這裡。")
            done.append(str(chat_id))
    save_state(st)
    return done


def process():
    st = load_state()
    status = api({"action": "status"})
    bound = process_binds(st) if status.get("bind_pending") else []
    rows = api({})
    sent, failed, acked = [], [], []
    for row in rows:
        rid = row["id"]
        if rid in st["sent_ids"]:
            acked.append(rid)
            continue
        chat_id = row.get("telegram_chat_id")
        if chat_id and tg_send(chat_id, row["text"]):
            st["sent_ids"].append(rid)
            save_state(st)
            sent.append(rid)
            acked.append(rid)
        else:
            failed.append(rid)
    if acked:
        api({"ack": acked})
    if failed:
        api({"action": "fail", "ids": failed})
    print(json.dumps({"bound": bound, "sent": sent, "failed": failed,
                      "remaining": api({"action": "status"})},
                     ensure_ascii=False))


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "tick"
    if cmd == "tick":
        print(json.dumps(api({"action": "status"})))
    elif cmd == "process":
        process()
    elif cmd == "bind-code":
        print(json.dumps(api({"action": "bind-code",
                              "email": sys.argv[2]})))
    elif cmd == "bind":
        print(json.dumps(api({"action": "bind", "code": sys.argv[2],
                              "chat_id": sys.argv[3]})))
    elif cmd == "enqueue":
        print(json.dumps(api({"action": "enqueue", "email": sys.argv[2],
                              "text": sys.argv[3]}), ensure_ascii=False))
    else:
        sys.exit(f"unknown command {cmd}")


if __name__ == "__main__":
    main()
