# 名片掃描（副機 your-server）

Python，只聽 127.0.0.1:8080，公開走 Tailscale Funnel。
拍照 → 自動前處理 → Inferway Qwen3.8 視覺辨識 → 欄位＋兩種自動分類 → 人工修正後儲存 → 本地 JSONL / CSV 匯出。

- 模型：`inferway/qwen3.8-27b-uncensored`（一張約 810 tokens，與 Hermes 共用每日 60 萬 tokens 額度）
- 分類：對象別（客戶／供應商／合作夥伴／同業／其他）＋產業別（塑膠／化工／機械／電子／貿易／其他）
  - 名片本身通常看不出客戶／供應商，判不出時回「其他」，儲存前手動修正

## 自動前處理（2026-12-12 新增）
- `preprocess.py`（OpenCV）：EXIF 方向修正 → Canny＋最大四邊形輪廓偵測邊框 → 透視變換去邊＋翻正（deskew）→ 銳化（unsharp mask，補償失焦）
- 偵測不到邊框（如名片拍滿整個畫面）時自動用原圖＋銳化，不會失敗；頁面有勾選框可關閉
- 辨識後狀態列會顯示「已自動去邊、翻正 X°，並銳化」或「未偵測到名片邊框，用原圖辨識，已銳化」
- 執行環境：副機 `.venv`（`opencv-python-headless` 5.1.0），systemd ExecStart 走 `.venv/bin/python`
- 注意：/scan 回應不含處理後圖片預覽——大回應經 Tailscale Funnel 會被截斷（2026-12-12 實測 47,376／21,057 bytes 處截斷），故只回小 JSON；瀏覽器本來就會顯示原圖預覽

## 掃描品質旗標＋QR 碼合併（2026-12-12，CardKeep 蒸餾）
- 品質閘門（只旗標、不阻擋）：清晰度＝Laplacian 變異數（長邊 1000px，< 80 判模糊）、曝光用亮度百分位（99 百分位 < 90 太暗、1 百分位 > 225 過曝）、反光＝亮度 ≥253 且面積 ≥ 卡片 8% 的區塊佔比 ≥ 0.35；狀態列顯示中文提示。純白合成圖會誤判反光，真實手機照片實測無此問題（反光佔比 0.118）。
- QR 碼：名片上的 QR 碼以 OpenCV 解碼分類——vCard／MECARD 為聯絡人（解析後與辨識結果合併：QR 優先、辨識補空缺、不一致的欄位列出請使用者確認）、http(s) 為連結（短網址／punycode／非 https／裸 IP 會警告）。
- 儲存時輕量重複提示：同姓名＋同 Email 或電話即提示，不擋儲存。
- 附帶修復：scanBack 前端 JS 的 `'\n'` 在 Python 字串內被解讀為真換行，導致整段前端 JS 語法錯誤（部署版前端目前無法執行）；本機已改為 `'\\n'` 並以 `node --check` 驗證通過，待部署後再驗。

## 人脈管理器（2026-12-12，nexfolk 蒸餾，設計＋原型）
- 設計：`DESIGN-manager-nexfolk.md`——vCard 為真源的三層模型（vCard／fields／extra／personal）、
  掃描器→管理器單向同步、搜尋／生日／追蹤／重複合併／垃圾桶 30 天；多人共用＋CardDAV 列為第二階段。
- 原型：`manager_prototype.py`（唯讀，不寫回）——`python3 manager_prototype.py --demo --today 2026-12-12 --search 塑膠`
- 報告：`REPORT-nexfolk.md`；蒸餾清單：`DISTILL-nexfolk.md`

## AI 抽取強健化（2026-12-12，Lexicon-Scanner 蒸餾）
- `extract_json_object()`：LLM 回應清理（去圍欄→取大括號／中括號子字串→去尾逗號→物件或陣列首個物件），
  `call_inferway` 改用它；`validate_card()`：姓名空白擋存（400），Email／電話／網站格式異常只警告不擋存；
  PROMPT 加多值指示（其餘電話／Email 寫入 notes）。
- 報告：`REPORT-lexicon.md`；蒸餾清單：`DISTILL-lexicon.md`

## 分機＋電話純數字＋第二語系（2026-12-12）
- 電話一律純數字儲存／顯示：去空白、去 dash、全形轉半形、+886 轉 0 開頭（03-473-5050→034735050、0912-338-387→0912338387、+886-3-473-5050→034735050）；公司電話、手機、傳真三欄皆同。無法辨識的格式原樣保留、只警告不擋存；Prompt 也要求模型直接回傳純數字電話。
- 分機：`extension` 欄位。儲存／掃描時從公司電話自動抽取（分機：321／分機321／分機: 321／ext. 321／ext 321／#321／轉321），抽取後公司電話只留號碼本體；表單在公司電話下方、列表顯示電話時附分機；CSV、Email 內文皆列出分機；vCard 用 RFC 3966 tel URI（`tel:+88634735050;ext=321`，有分機才加 `;ext=`）。
- 第二語系（語系無關，非寫死英文）：`name_alt`／`address_alt`＋`name_alt_lang`／`address_alt_lang`（英文／日文／韓文／其他，由模型判斷或儲存時自動偵測）。正反面語言不同時，背面姓名／地址進 alt 欄位，不再塞進備註；同語系差異值維持備註附加規則。語系判斷為字元範圍啟發式（諺文→韓文、假名→日文、漢字→中文、拉丁字母→英文；純漢字的日文會被判為中文，已知限制）。表單第二語系欄位標題帶語系（如「姓名（日文）」）、無值留空；列表有值時顯示第二語系姓名；CSV 新增四欄；Email 內文獨立列出並帶語系標示；vCard FN／ADR 維持正面主要語系，第二語系姓名／地址寫入 NOTE（「第二語系姓名（日文）：…」）。
- 人脈管理器 Space 未改：新欄位隨 cards.jsonl 帶出，舊欄位不受影響，匯入相容。

## 安全：單人 P0/P1/P2＋指定收件者（2026-12-12，本機完成、尚未部署）
- P0（2026-12-23 整合第二期已退役，見文末）：`APP_PASSWORD`（副機 `.env`，未設定時維持公開舊行為）。未登入時 `/` 顯示登入頁，`POST /login` 以 hmac.compare_digest 比對，通過發 HttpOnly／Secure／SameSite=Lax 的 session cookie（30 天，記憶體內、重啟即登出）；`POST /logout` 清除。除 `/healthz` 與登入／登出外全部路由都要認證；`?token=` 查詢字串認證已移除，只留 `X-Access-Token` header 供 API 用；前端 401 自動導回登入頁。
- P1：`backup-cards.sh` 每日 03:00 打包 `data/` 到 `backups/`、保留 7 天（cron 見下）；上傳上限 10MB（伺服器回 413、前端先擋）；限流（記憶體內、依 IP）：`/scan` 10／分、`/save` 30／分、`/login` 5／分。
- P2：回應標頭只剩 `CardScanner/1.0`（不再露出 BaseHTTP／Python 版本）；存取日誌記 `[user]`／`[token]`／`[anon]`。
- 指定收件者：編輯表單「收件者」欄位（預設 sender@example.com），格式錯誤擋存（400），存進卡片紀錄、寄信與重寄都用該卡的收件者，列表與 CSV 皆顯示。
- 備份 cron（裝到副機）：`0 3 * * * /home/ubuntu/business-card-scanner/backup-cards.sh >> /home/ubuntu/business-card-scanner/backups/backup.log 2>&1`

## 上機狀態
- systemd：`business-card-scanner.service`，enabled／active
- Funnel：`https://osaka-02.tail447844.ts.net` → 127.0.0.1:8080（須 `sudo tailscale funnel --bg 8080`）
- 端點：`/` 上傳、`/scan`、`/save`、`/cards`、`/export.csv`、`/healthz`
- 金鑰：只走副機 `.env` 的 `INFERWAY_API_KEY`（600）

## 整合第二期（2026-12-23）
- 登入改為人脈管理器帳號（email + One-time PIN，經同機 contacts /api/auth 驗證）；舊單一密碼 APP_PASSWORD 與 X-Access-Token 已完全退役，不需再記掃描器密碼。緊急備援：OTP 重寄、contacts 管理員核發一次性登入連結。
- 角色：管理員/編輯者可掃描存檔；唯讀者登入後不可掃描/存檔/重寄/刪除（403），清單只看自己存的（管理員看全部，舊無 owner 紀錄歸管理員）。
- 存檔即寫入登入者自己的人脈池（contacts ingest，含處理後正反面照片、脈絡三欄、第二語系）；cards.jsonl 追加與歸檔郵件不變。同步失敗時畫面提示、紀錄 contacts_synced=false，再按儲存補送。
- session 在記憶體（30 天），服務重啟需重新 OTP 登入。business-card-auto-import 排程已停用，Space 版唯讀快照。

## 整合為一（2026-12-23）
- 公開入口整合至 https://contacts.example.com（掃描頁 /scan，contacts 內嵌本服務頁面並代理 /scan-api/*）；card.example.com 全站 301 轉址 contacts/scan（healthz 除外），舊書籤不失效。
- 本服務保留作後端 API（127.0.0.1:8080）：新增同機內部認證——X-Ingest-Token（=CONTACTS_INGEST_TOKEN）＋X-User-Email/X-User-Role 標頭，contacts 登入後掃描免再登入；OTP 登入頁仍保留作後備（僅同機直連可達，公開 card 網域已轉址）。
- 辨識鏈、照片處理、歸檔郵件、權限（唯讀者 403）不變。備份 app.py.bak-20261223-merge；md5 94cff867…。
## v1.2.4 掃描提速（2026-12-28）
- 前端辨識輪詢 /scan-status 間隔 3s→1s，結果就緒最多省 2 秒顯示延遲。
- 上傳前前端壓圖：canvas 縮放長邊上限 2000px、JPEG q85（正反面與即時拍攝皆適用，與伺服器辨識上限同級）；壓圖/解碼失敗（如 HEIC canvas 不支援）退回原圖上傳不中斷流程。存檔處理版品質不變。
- 驗證：4000px 模擬圖壓至 2000px（5.48MB→0.94MB，約 17%）、served JS node --check、py_compile、部署後公開入口 200、真實資料筆數未動。
## v1.2.5 輪詢逾時保護（2026-12-28）
- 辨識輪詢加失敗/逾時保護，不再無限卡「辨識中」：每請求 10 秒 AbortController 上限；404（工作失效）立即顯示錯誤＋「重試辨識」按鈕；連續失敗/回應異常 15 次顯示錯誤＋重試；非郵件階段逾 6 分鐘、郵件辨識階段逾 16 分鐘顯示逾時＋重試；等待秒數 3 秒起即時更新。儲存/連線失敗亦顯示重試按鈕。
- 驗證：served JS node --check、Node DOM stub 前端 harness（done 正確填表、404 顯示錯誤與重試按鈕 PASS）、部署後公開入口 200、真實資料筆數未動。
