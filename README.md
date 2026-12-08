# Windows 事件紀錄智慧分析工具 (WinEventAnalyzer)

專為 **Windows 10 / 11** 與 **Windows Server** 設計的 C# (`.NET 8 WPF`) 桌面視窗事件分析工具，具備專屬系統管理工具風格圖示 (`app.ico`)。

## 核心功能特色

1. **雙系統模式切換（分析前自由點選）**
   - **Windows 一般系統模式 (Windows 10 / 11)**：載入 `Application`（應用程式）、`Security`（安全性）、`System`（系統）、`Setup`（安裝與更新）四大核心紀錄，重點診斷藍白屏異常斷電 (`41`/`6008`/`1001`)、桌面應用程式崩潰與卡死 (`1000`/`1002`/`1026`)、Windows Update 失敗 (`3`/`20`)、磁碟壞軌 (`7`/`51`/`153`) 與本機登入安全。
   - **Windows Server 系統模式 (Server 2016 ~ 2025)**：除基礎四大紀錄外，額外載入 `RDP 遠端桌面工作階段`、`Directory Service (AD)`、`DNS Server` 等伺服器通道，並啟用 AD 網域帳號鎖定 (`4740`)、Domain/Administrators 特權群組異動 (`4728`/`4732`/`4756`)、Kerberos/NTLM 驗證異常 (`4768`/`4771`/`4776`) 與 **RDP (LogonType 10) 遠端暴力破解來源 IP 彙整**。
2. **多元資料來源（本機直接搜尋 + 外部檔案匯入）**
   - **直接找尋本機 Windows 紀錄**：可自訂搜尋時間範圍與每通道筆數上限；內建一鍵 **「以系統管理員身分重啟 (UAC)」** 按鈕以完整讀取 `Security` 安全性紀錄，一般權限啟動時亦完全支援從檔案總管拖曳檔案。
   - **匯入事件紀錄檔**：支援單檔、多檔或視窗拖曳匯入 **`.evtx`**、**`.csv`**、**`.xml`** 三種格式。
3. **智慧判讀、統計總覽、多維度篩選與報告匯出**
   - **統計摘要總覽**：即時統計總事件數、智慧風險診斷數、重大/錯誤、安全性稽核失敗、警告數量、各通道分佈與高頻異常 Event ID 排行。
   - **智慧風險與異常判讀**：自動將繁雜的 Event ID 轉譯為繁體中文白話說明與排查處置建議，並具備跨事件關聯偵測（如連續登入失敗暴力破解、稽核紀錄被清除 `1102`/`104`）。
   - **多維度即時篩選**：依通道、事件等級、起訖日期、多個 Event ID（逗號分隔）、關鍵字及「僅看風險規則事件」即時過濾。
   - **匯出報告**：支援匯出獨立排版的 **HTML 視覺化分析報告**，以及含 `UTF-8 BOM`（Windows Excel 直接開啟中文不亂碼）的 **CSV 報表**。
4. **隨時可控的【取消分析】與【終止程式】**
   - **取消分析**：於掃描大量紀錄途中點擊可立即安全中斷背景作業，並**完整保留目前已讀到的部分結果**供檢視分析（亦可隨時按「清除結果」重來）。
   - **終止程式**：立即取消所有背景任務、釋放系統資源並關閉應用程式。

---

## 執行環境需求與下載使用

- **作業系統**：Windows 10 (64-bit) / Windows 11 / Windows Server 2016–2025
- **執行階段**：已安裝 **.NET 8 Desktop Runtime (x64)**

### 快速啟動
1. 前往本儲存庫的 **[Releases](../../releases)** 頁面下載 **`WinEventAnalyzer-win10-x64.zip`**。
2. 解壓縮至任意資料夾，直接雙擊 **`WinEventAnalyzer.exe`** 即可啟動。
3. 壓縮包內的 `samples/` 資料夾附有 Windows Server 安全性紀錄 (`sample_security_server.xml`) 與 Windows 10 系統紀錄 (`sample_workstation_events.csv`)，可直接拖曳進視窗體驗雙模式智慧分析效果。

---

## 自行編譯指令 (Windows .NET 8 SDK)

可直接雙擊執行專案根目錄的 `build-windows.bat`，或執行以下指令：

```powershell
dotnet publish src/WinEventAnalyzer.App/WinEventAnalyzer.App.csproj -c Release -r win-x64 --no-self-contained -o publish/WinEventAnalyzer
```

執行自動化測試套件：

```powershell
dotnet run --project tests/WinEventAnalyzer.Tests/WinEventAnalyzer.Tests.csproj
```
