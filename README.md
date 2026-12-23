# Business Card System（名片系統整合版）

名片掃描辨識＋人脈管理整合系統，部署於自有主機，單一入口。

## 結構
- `scanner/` — 名片掃描器後端 API：雙面拍照/上傳、影像前處理（裁邊/轉正/去陰影/白底）、辨識鏈 Groq → Inferway → Gemini → 郵件備援、歸檔郵件（多收件人）、vCard。
- `scanner/relay/` — 郵件辨識備援 relay（VM 端）。
- `contacts/` — 人脈管理器網頁版：One-time PIN 登入、三級權限（管理員/編輯者/唯讀者）、每人獨立聯絡人池、管理員跨池合併、CRM 追蹤與 Email/Telegram 通知、人脈地圖（以本人為中心）。
- `contacts/relay/` — Telegram 通知發送 relay（VM 端，bot token 不上主機）。
- `docs/` — 規格書。

## 運作方式
- 唯一入口為 contacts 網頁（登入後含掃描名片）；掃描器僅作同機後端 API，舊掃描網址 301 轉址至 contacts/scan。
- 存檔即進登入者自己的聯絡人池（含處理後正反面照片），同時寄歸檔郵件。
- 所有金鑰只存主機 `.env`（不入庫）；聯絡人資料、照片、資料庫不入庫（見 `.gitignore`）。

## 同步紀律
- 本 repo 為原始碼真源；部署以主機現行版本為準。主機改版後須同步回本 repo 並發 Release，版本以 Release tag 為準。
- 地圖排版已比照 Space 版完成（力導向＋縮放＋拖曳自動排版）；v1.0.2 修標籤/縮圖顯示＋防重疊；v1.0.3 地圖滿版跟隨螢幕（工具列浮動、全螢幕切換、resize/旋轉自動重排）；v1.0.4 地圖不同群組不重疊（簇分區種子、跨簇斥力與間隙、橫向展開、頂部面板保留區實測）；v1.0.5 CRM 第一層＋第二層（互動紀錄時間軸、客戶分級 A/B/C、久未聯絡警示、公司彙總、生日提醒）。

## 安全
- OTP 雜湊儲存、session cookie、CSRF、限流、安全標頭；服務只綁 127.0.0.1，經 Cloudflare Tunnel 對外。
- 本 repo 已去個資化：網域/信箱/IP/bot 名稱皆為 example 佔位，部署時以主機設定為準。
