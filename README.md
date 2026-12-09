<div align="center">
  <img src="docs/images/app-icon.png" alt="WinEventAnalyzer Icon" width="110" />
  <h1>Windows 事件紀錄智慧分析工具 (WinEventAnalyzer)</h1>
  <p>
    專為 <strong>Windows 10 / 11</strong> 與 <strong>Windows Server</strong> 打造的 C# (<code>.NET 8 WPF</code>) 桌面事件分析工具<br />
    一鍵掃描本機或匯入 <code>.evtx</code> / <code>.csv</code> / <code>.xml</code>，自動將繁雜的系統與資安 Event ID 轉譯為繁體中文白話診斷與處置建議
  </p>
  <p>
    <a href="https://github.com/coffeedo-hi/win-event-analyzer/releases/latest">
      <img src="https://img.shields.io/badge/下載最新版本-v1.0.0_Windows_x64-2563EB?style=for-the-badge" alt="Download Latest Release" />
    </a>
    <img src="https://img.shields.io/badge/Platform-Windows_10_%7C_11_%7C_Server-0F766E?style=for-the-badge" alt="Platform" />
    <img src="https://img.shields.io/badge/.NET-8.0_WPF-512BD4?style=for-the-badge" alt=".NET 8" />
  </p>
</div>

---

## 目錄

- [功能亮點](#功能亮點)
- [系統需求與安裝步驟](#系統需求與安裝步驟)
- [操作教學（一步一步上手）](#操作教學一步一步上手)
  - [步驟 1：選擇系統模式（Windows 一般系統 vs Windows Server）](#步驟-1選擇系統模式windows-一般系統-vs-windows-server)
  - [步驟 2A：直接找尋本機 Windows 紀錄](#步驟-2a直接找尋本機-windows-紀錄)
  - [步驟 2B：匯入外部紀錄檔（.evtx / .csv / .xml）](#步驟-2b匯入外部紀錄檔evtx--csv--xml)
  - [步驟 3：檢視智慧風險判讀與事件明細](#步驟-3檢視智慧風險判讀與事件明細)
  - [步驟 4：多維度篩選與匯出分析報告](#步驟-4多維度篩選與匯出分析報告)
  - [取消分析 vs 終止程式說明](#取消分析-vs-終止程式說明)
- [雙模式重點偵測 Event ID 對照表](#雙模式重點偵測-event-id-對照表)
- [使用內附範例檔快速體驗](#使用內附範例檔快速體驗)
- [資安設計與防護機制](#資安設計與防護機制)
- [常見問題 (FAQ)](#常見問題-faq)
- [開發者自行編譯](#開發者自行編譯)

---

## 功能亮點

- **雙系統分析模式**：分析前可自由切換 **「Windows 一般系統」**（Win 10 / 11）與 **「Windows Server 系統」**（Server 2016–2025），自動載入對應事件通道與專屬診斷規則。
- **多元資料來源**：支援 **本機即時搜尋**（Application、Security、System、Setup 及 Server 專屬通道），也支援單檔、多檔或視窗拖曳匯入 **`.evtx`、`.csv`、`.xml`** 紀錄檔。
- **智慧風險與中文白話判讀**：自動識別關鍵資安與系統事件（如暴力登入、稽核紀錄遭清除、AD 帳號鎖定、特權群組異動、藍白屏重開機、程式崩潰、硬碟壞軌、更新失敗），附上中文說明與具體排查建議。
- **統計摘要與高頻排行**：儀表板即時顯示總事件數、風險診斷項、重大/錯誤、稽核失敗、警告數、各通道分佈及高頻異常 Event ID 排行。
- **多維度即時篩選**：支援依通道、嚴重等級、起訖日期、多個 Event ID（逗號分隔如 `4625, 4740, 1102`）、全文關鍵字及「僅看命中風險規則事件」即時過濾。
- **視覺化報告匯出**：可匯出獨立排版的 **HTML 網頁分析報告**，以及含 `UTF-8 BOM`（繁體中文 Excel 開啟不亂碼）的 **CSV 報表**。
- **隨時可控的【取消分析】與【終止程式】**：大量紀錄掃描途中可隨時按「取消分析」中途停止並保留已讀結果，或按「終止程式」立即結束所有作業並關閉視窗。

---

## 系統需求與安裝步驟

### 執行環境需求
| 項目 | 需求規格 |
| :--- | :--- |
| **作業系統** | Windows 10 (64-bit) / Windows 11 / Windows Server 2016–2025 |
| **執行階段** | [.NET 8 Desktop Runtime (x64)](https://dotnet.microsoft.com/en-us/download/dotnet/8.0)（若電腦已安裝則免再安裝） |
| **權限需求** | 一般權限即可匯入檔案與讀取 Application / System / Setup；若需直接掃描本機 `Security`（安全性）紀錄，程式內建一鍵 UAC 提權重啟按鈕 |

### 下載與啟動（免安裝）
1. 前往本專案的 **[Releases 發佈頁面](https://github.com/coffeedo-hi/win-event-analyzer/releases/latest)**。
2. 下載最新版壓縮包 **`WinEventAnalyzer-win10-x64.zip`**。
3. 將壓縮包解壓縮至任意資料夾（例如 `D:\Tools\WinEventAnalyzer`）。
4. 雙擊 **`WinEventAnalyzer.exe`** 即可啟動使用（執行檔、視窗左上角與工作列皆會顯示專屬系統診斷圖示）。

---

## 操作教學（一步一步上手）

### 步驟 1：選擇系統模式（Windows 一般系統 vs Windows Server）
啟動程式後，先在左側 **「步驟 1：選擇目標系統模式」** 點選要分析的系統類型：
- **Windows 一般系統 (Win 10 / Win 11)**：自動勾選 `Application`、`Security`、`System`、`Setup` 四大通道，側重桌面程式崩潰/無回應、藍白屏異常斷電、硬碟壞軌與 Windows Update 故障診斷。
- **Windows Server (2016 ~ 2025)**：除四大基礎通道外，額外載入 `遠端桌面工作階段 (RDP)`、`AD 目錄服務 (Directory Service)`、`DNS Server`，並啟用伺服器專屬資安規則（AD 鎖定、Domain Admins 異動、Kerberos/NTLM 與 RDP 暴力破解彙整）。

> **小提示**：即使已經載入紀錄，隨時點擊切換系統模式也會立即以新規則重新分析目前畫面上的資料。

---

### 步驟 2A：直接找尋本機 Windows 紀錄
1. 在左側 **「步驟 2A」** 確認已勾選要掃描的事件通道（`Application`、`Security`、`System`、`Setup` 等）。
2. 設定 **搜尋時間範圍**（例如：過去 24 小時、過去 7 天、過去 30 天、過去 90 天或全部時間）與 **每通道筆數上限**。
3. 點擊 **【開始本機紀錄分析】** 即可開始由最新紀錄往回掃描。

> **關於讀取本機「安全性 (Security)」紀錄**：
> Windows 規定必須具備系統管理員權限才能讀取本機 `Security` 紀錄。若您目前以一般權限啟動，只需點擊視窗右上角 **【以系統管理員身分重啟 (UAC)】**，通過確認後即可完整讀取本機所有通道。

---

### 步驟 2B：匯入外部紀錄檔（`.evtx` / `.csv` / `.xml`）
若要分析其他電腦或伺服器匯出的事件檔，可使用以下任一方式：
- 點擊左側 **【選擇並匯入檔案 (.evtx / .csv / .xml)】**，支援一次多選多個檔案同時合併分析。
- **直接將檔案拖曳進程式視窗**（支援單檔或多檔拖曳；一般權限啟動下即可使用）。

> **如何從 Windows 事件檢視器匯出檔案？**
> 開啟 Windows `事件檢視器 (eventvwr.msc)` → 展開「Windows 紀錄」→ 在 `應用程式`、`安全性`、`系統` 或 `Setup` 上按右鍵 → 選擇 **「將所有事件另存為...」** → 存成 `.evtx`、`.csv` 或 `.xml` 後即可直接匯入本程式。

---

### 步驟 3：檢視智慧風險判讀與事件明細
分析完成後，右側主工作區會呈現兩大檢視分頁：
1. **智慧風險與異常判讀 (Smart Insights)**：
   - 依 **高風險 → 中風險 → 低風險** 自動排序列出所有異常診斷（含關聯帳號、來源 IP、發生次數、中文白話原因說明與建議處置）。
   - 點擊任一診斷項右側的 **【檢視明細】**，會自動跳轉並篩選出對應的事件紀錄。
   - 右欄同步顯示 **各通道統計分佈** 與 **高頻異常 Event ID 排行**。
2. **事件紀錄明細檢視**：
   - 高速虛擬化表格列出所有符合條件的事件，點擊任一列即可在下方查看 **中文知識庫解讀卡片** 與 **完整事件訊息**。

---

### 步驟 4：多維度篩選與匯出分析報告
- **即時篩選**：可組合使用「通道篩選」、「事件等級」、「Event ID（逗號分隔，例如 `4625, 1102, 41`）」、「起訖日期」、「關鍵字搜尋」與「僅顯示命中重要風險規則事件」核取方塊。
- **匯出 HTML 報告**：點擊 **【匯出 HTML 報告】** 產生單一獨立、排版清晰的繁體中文視覺化網頁報告（可直接用 Chrome / Edge 開啟檢視或歸檔提交）。
- **匯出 CSV 報表**：點擊 **【匯出 CSV 報表】** 將目前篩選後的明細存為 `UTF-8 BOM` CSV（支援繁體中文 Excel 直接雙擊開啟不亂碼，且自動防護 Excel 公式注入）。

---

### 取消分析 vs 終止程式說明
視窗右上角提供兩個獨立控制按鈕：
- **【取消分析 (保留已讀結果)】**：在掃描大量本機紀錄或大型 `.evtx` / `.csv` / `.xml` 檔案的途中按下，會**立即安全停止背景讀取**，並**保留取消前已經讀到的部分紀錄**進行分析呈現；若想清空重來，再按【清除結果】即可。
- **【終止程式】**：立即中斷所有背景執行緒、釋放系統資源並關閉應用程式。

---

## 雙模式重點偵測 Event ID 對照表

| 適用模式 | 通道 | 重點 Event ID | 智慧分析判讀內容 |
| :--- | :--- | :--- | :--- |
| **雙模式共通** | Security | `4625` / `4624` / `4672` | 帳號登入失敗（連續達門檻自動觸發暴力破解預警）、登入成功、系統管理員特權指派 |
| **雙模式共通** | Security / System | `1102` / `104` / `4719` | **安全性或系統事件紀錄遭清除（高風險）**、稽核原則遭變更 |
| **雙模式共通** | Security / System | `4720` / `4726` / `4697` / `4698` / `7045` | 新增或刪除使用者帳號、安裝新系統服務、新增排程工作 |
| **雙模式共通** | System | `41` / `6008` / `1001` | 系統未正常關機重啟 (Kernel-Power 41)、非預期關機、藍白屏傾印 (BugCheck) |
| **雙模式共通** | System | `7000` / `7001` / `7031` / `7034` | 系統服務啟動失敗、相依服務失敗、服務意外崩潰與重啟 |
| **一般系統重點** | Application | `1000` / `1002` / `1026` / `11708` | 桌面應用程式崩潰、停止回應卡死、.NET 未處理例外、MSI 安裝失敗 |
| **一般系統重點** | Setup / System | `2` / `3` / `19` / `20` / `7` / `51` / `153` | Windows Update 更新成功/失敗、硬碟壞軌 (Bad Block) 與磁碟 I/O 異常 |
| **Server 專屬** | Security | `4740` / `4728` / `4732` / `4756` | **AD 網域帳號鎖定 (Account Lockout)**、Domain/Enterprise/本機 Administrators 特權群組異動 |
| **Server 專屬** | Security | `4768` / `4769` / `4771` / `4776` | Kerberos TGT/TGS 票證、Kerberos 預先驗證失敗、NTLM 驗證異常 |
| **Server 專屬** | RDP / Security | `21` / `24` / `25` / `4625 (LogonType 10)` | **Windows Server 遠端桌面 (RDP) 成功登入彙整與暴力破解來源 IP 統計** |

---

## 使用內附範例檔快速體驗

下載的壓縮包內附 `samples/` 資料夾，可直接拖曳進視窗體驗雙模式分析：
- `samples/sample_security_server.xml`：請先切換至 **「Windows Server」** 模式再拖曳匯入，即可看到 RDP 暴力登入預警 (`4625`)、AD 帳號鎖定 (`4740`)、Domain Admins 群組異動 (`4728`) 與稽核紀錄清除 (`1102`) 診斷。
- `samples/sample_workstation_events.csv`：請先切換至 **「Windows 一般系統」** 模式再拖曳匯入，即可看到異常斷電 (`41`)、硬碟壞軌 (`7`)、桌面程式崩潰彙整 (`1000`/`1002`) 與更新失敗 (`3`) 診斷。

---

## 資安設計與防護機制

本工具專為處理可能含有惡意攻擊痕跡的事件紀錄所設計，內建多層縱深防禦：
- **純本機離線、零外連**：不傳送任何紀錄資料至外部伺服器，且對本機事件紀錄採**完全唯讀**模式。
- **零第三方 NuGet 套件依賴**：完全採用 Microsoft `.NET 8` 官方內建基礎類別庫，杜絕第三方套件供應鏈風險。
- **CSV 公式與 DDE 注入防護 (`CWE-1236`)**：匯出 CSV 時自動中和 `=`, `+`, `@`, `-` 等開頭的潛在 Excel 惡意公式。
- **XML XXE / DTD 炸彈阻擋 (`CWE-611` / `CWE-776`)**：所有 XML 解析強制停用 DTD (`DtdProcessing.Prohibit`) 與外部實體解析 (`XmlResolver = null`)。
- **記憶體耗盡與 ReDoS 防護 (`CWE-400` / `CWE-1333`)**：匯入驗證阻擋 Windows 保留裝置路徑（`\\.\`、`CON`、`NUL` 等）與超大容量單檔，CSV 解析限制儲存格與列數上限，並對所有正規表示式強制設定 `100ms` 逾時。
- **HTML 報告嚴格 CSP (`CWE-79`)**：匯出之 HTML 報告除完整 HTML 轉義外，另內嵌嚴格 `Content-Security-Policy` 禁止執行任何腳本與外部連線。

---

## 常見問題 (FAQ)

**Q1：點擊「開始本機紀錄分析」時，顯示安全性 (Security) 通道存取被拒怎麼辦？**
> 這是 Windows 系統的安全保護機制。請點擊視窗右上角的 **【以系統管理員身分重啟 (UAC)】** 按鈕並按「是」，重新啟動後即可完整讀取本機 `Security` 紀錄。

**Q2：為什麼以系統管理員身分執行時，沒辦法從檔案總管直接拖曳檔案進視窗？**
> 這是 Windows 10/11 的 UIPI (User Interface Privilege Isolation) 安全限制（低權限的檔案總管無法拖曳檔案到高權限視窗）。此時請改點左側的 **【選擇並匯入檔案】** 按鈕選取檔案即可；若平常僅需匯入外部檔案，直接以一般權限啟動就能自由拖曳。

**Q3：在 Windows 10 雙擊執行檔沒反應或提示缺少 .NET Runtime？**
> 本程式為輕量框架相依版，請先安裝微軟官方的 [.NET 8 Desktop Runtime (x64)](https://dotnet.microsoft.com/en-us/download/dotnet/8.0) 後即可正常執行。

**Q4：在 Windows Server 模式掃描一般 Windows 10 電腦時，提示找不到 `Directory Service` 或 `DNS Server` 通道正常嗎？**
> 正常。這兩個通道僅存在於已安裝 AD 網域控制站或 DNS 伺服器角色的 Windows Server 上，程式遇到不存在的通道會自動略過並於上方黃色提示列告知，不影響其他通道的正常分析。

---

## 開發者自行編譯

於已安裝 `.NET 8 SDK` 的 Windows 環境中，直接雙擊執行專案根目錄的 [`build-windows.bat`](build-windows.bat)，或執行：

```powershell
# 執行自動化功能與資安測試套件 (13 項測試)
dotnet run --project tests/WinEventAnalyzer.Tests/WinEventAnalyzer.Tests.csproj

# 編譯發佈 Windows 10 x64 桌面執行檔
dotnet publish src/WinEventAnalyzer.App/WinEventAnalyzer.App.csproj -c Release -r win-x64 --no-self-contained -o publish/WinEventAnalyzer
```

---

<div align="left">
  <sub>by ㄚ龍ㄟ唉製作 ｜ Windows 事件紀錄智慧分析工具 (WinEventAnalyzer)</sub>
</div>
