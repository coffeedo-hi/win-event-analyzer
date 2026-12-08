using WinEventAnalyzer.Core.Models;

namespace WinEventAnalyzer.Core.Rules;

/// <summary>
/// Windows 一般系統與 Windows Server 系統雙模式事件知識庫。
/// </summary>
public static class EventRuleCatalog
{
    private static readonly IReadOnlyList<EventRuleDefinition> AllRules = new List<EventRuleDefinition>
    {
        // ==================== 安全性 (Security) - 雙模式共通 ====================
        new(1102, "Security", "資安稽核警示", "安全性稽核紀錄遭清除",
            "Windows 安全性事件紀錄 (Security Log) 被人為清空，常見於攻擊者入侵後試圖抹除操作痕跡，或管理員手動清除。",
            "立即確認清除操作的帳號 (SubjectUserName) 是否為授權維護作業；若非預期行為，請立刻隔離主機並檢查是否有後門或異常新帳號。",
            RiskLevel.High),

        new(4625, "Security", "身分驗證安全", "帳號登入失敗",
            "使用者或遠端連線嘗試登入失敗（密碼錯誤、帳號不存在或停用）。若短時間大量出現，代表可能遭受密碼暴力破解攻擊。",
            "檢查失敗目標帳號、登入類型 (LogonType，如 3=網路、10=RDP) 與來源 IP 位址，必要時啟用帳號鎖定原則與防火牆封鎖。",
            RiskLevel.Medium),

        new(4624, "Security", "身分驗證稽核", "帳號登入成功",
            "帳號成功登入系統。可搭配登入類型判讀：類型 2 為本機鍵盤登入、類型 3 為網路共用、類型 10 為遠端桌面 (RDP)。",
            "留意非上班時段之高權限帳號登入或未知外部 IP 的遠端互動式登入 (LogonType 10)。",
            RiskLevel.Info),

        new(4672, "Security", "特權存取稽核", "系統管理員特權指派登入",
            "登入的工作階段被賦予系統管理員級別的敏感特權（如 SeDebugPrivilege、SeBackupPrivilege）。",
            "核對取得特權之帳號是否屬於授權系統管理員，避免一般帳號遭提權利用。",
            RiskLevel.Low),

        new(4720, "Security", "帳號生命週期", "已建立新的使用者帳號",
            "系統或網域中新增了一個使用者帳號。",
            "確認此帳號是否由合法管理員建立，檢查是否隨後被加入 Administrators 等高權限群組。",
            RiskLevel.High),

        new(4726, "Security", "帳號生命週期", "使用者帳號已被刪除",
            "系統或網域中的使用者帳號遭到移除。",
            "確認是否為正常離職或帳號清理流程。",
            RiskLevel.Medium),

        new(4724, "Security", "帳號生命週期", "嘗試重設帳號密碼",
            "管理員或系統執行了重設其他帳號密碼的操作。",
            "確認密碼重設申請單與執行人員身分是否相符。",
            RiskLevel.Medium),

        new(4697, "Security", "持久化與系統異動", "安全性稽核偵測到新系統服務安裝",
            "系統註冊了新的背景服務，惡意程式常利用新增服務達成開機自動執行與權限維持。",
            "檢查服務執行檔路徑與數位簽章是否合法（留意 Temp、AppData 或 PowerShell 編碼指令）。",
            RiskLevel.High),

        new(4698, "Security", "持久化與系統異動", "已建立新的排程工作 (Scheduled Task)",
            "系統新增了工作排程器任務，攻擊者或外掛程式常透過排程工作定期執行腳本。",
            "開啟工作排程器檢查該任務執行的程式路徑與觸發條件。",
            RiskLevel.Medium),

        new(4719, "Security", "資安稽核警示", "系統稽核原則已變更",
            "Windows 安全性稽核政策被修改，可能導致關鍵資安事件不再被記錄。",
            "核對群組原則 (GPO) 或本機安全性原則變更紀錄，確保登入與權限異動稽核未被關閉。",
            RiskLevel.High),

        // ==================== 安全性 / AD / RDP - Windows Server 系統專屬重點 ====================
        new(4740, "Security", "AD 與帳號安全", "使用者帳號因多次驗證失敗遭鎖定 (Account Lockout)",
            "帳號因輸入錯誤密碼達上限而被鎖定。在 Windows Server / AD 環境中，常代表遭受暴力破解，或某台設備殘留過期舊密碼不斷重試。",
            "檢查 Caller Computer Name（來源工作站或伺服器名稱），排查排程服務、網路磁碟機或惡意暴力猜測來源。",
            RiskLevel.High, RuleApplicability.ServerOnly),

        new(4728, "Security", "AD 特權群組異動", "成員已被加入網域通用安全群組 (如 Domain Admins)",
            "Active Directory 全域安全群組新增了成員，若涉及 Domain Admins 將直接影響全網域控制權。",
            "立即核對目標群組名稱與操作者帳號，確認是否為合法授權變更。",
            RiskLevel.High, RuleApplicability.ServerOnly),

        new(4732, "Security", "特權群組異動", "成員已被加入本機安全群組 (如 Administrators / Remote Desktop Users)",
            "帳號被加入本機高權限或遠端桌面存取群組，在伺服器環境屬於高敏感度權限提升。",
            "檢查被加入的帳號與群組 SID（S-1-5-32-544 為 Administrators），若未經授權請立即移除。",
            RiskLevel.High, RuleApplicability.ServerOnly),

        new(4756, "Security", "AD 特權群組異動", "成員已被加入萬用安全群組 (如 Enterprise Admins)",
            "Active Directory 萬用安全群組新增了成員，需嚴格控管森林級別特權。",
            "確認網域管理員變更紀錄並審查該帳號權限範圍。",
            RiskLevel.High, RuleApplicability.ServerOnly),

        new(4768, "Security", "Kerberos 網域驗證", "Kerberos TGT 驗證票證請求 (AS-REQ)",
            "網域控制站處理 Kerberos 初始票證請求；若伴隨錯誤代碼（如 0x18 預先驗證失敗）代表網域密碼錯誤或遭受噴灑攻擊。",
            "留意失敗狀態碼與異常來源 IP。",
            RiskLevel.Low, RuleApplicability.ServerOnly),

        new(4769, "Security", "Kerberos 網域驗證", "Kerberos 服務票證請求 (TGS-REQ)",
            "網域成員請求存取特定伺服器資源票證；若短時間單一帳號大量請求 RC4 加密票證，需防範 Kerberoasting 攻擊。",
            "檢查加密類型是否出現異常降級 (0x17 RC4-HMAC) 及短時間大量 SPN 請求。",
            RiskLevel.Low, RuleApplicability.ServerOnly),

        new(4771, "Security", "Kerberos 網域驗證", "Kerberos 預先驗證失敗",
            "Active Directory 網域帳號 Kerberos 驗證失敗（密碼錯誤或時鐘不同步）。",
            "若大量發生於不同帳號，請警覺網域密碼噴灑攻擊 (Password Spraying)。",
            RiskLevel.Medium, RuleApplicability.ServerOnly),

        new(4776, "Security", "NTLM 驗證安全", "伺服器嘗試驗證 NTLM 認證資訊",
            "伺服器或網域控制站執行 NTLM 驗證；若帶有非零錯誤碼（如 0xC000006A 密碼錯誤）代表遠端 SMB/RDP NTLM 驗證失敗。",
            "檢視來源工作站名稱 (Workstation) 與錯誤碼，逐步評估停用舊版 NTLMv1。",
            RiskLevel.Medium, RuleApplicability.ServerOnly),

        new(21, "TerminalServices", "RDP 遠端桌面", "遠端桌面 (RDP) 工作階段登入成功並啟動 Shell",
            "遠端使用者成功建立 Windows Server 遠端桌面連線並載入桌面環境。",
            "核對來源 IP 位址與登入帳號是否符合伺服器維運白名單。",
            RiskLevel.Low, RuleApplicability.ServerOnly),

        new(24, "TerminalServices", "RDP 遠端桌面", "遠端桌面 (RDP) 工作階段已中斷連線",
            "遠端桌面使用者中斷連線（工作階段仍保留於伺服器背景）。",
            "建議於伺服器設定閒置工作階段逾時登出，避免背景佔用記憶體與憑證殘留。",
            RiskLevel.Info, RuleApplicability.ServerOnly),

        new(25, "TerminalServices", "RDP 遠端桌面", "遠端桌面 (RDP) 工作階段已重新連線",
            "使用者重新接回先前存在的遠端桌面工作階段。",
            "核對重新連線之來源 IP 是否與原登入來源一致。",
            RiskLevel.Low, RuleApplicability.ServerOnly),

        // ==================== 系統 (System) - 雙模式共通與系統穩定度 ====================
        new(41, "System", "系統重大異常", "系統未正常關機即重新啟動 (Kernel-Power 41)",
            "Windows 核心偵測到非預期斷電、強制長按電源鍵、硬體過熱重啟或藍白屏當機 (BSOD)。",
            "搭配檢查前後是否有 Event ID 1001 (BugCheck 傾印碼)、電源供應器狀態、驅動程式更新紀錄或伺服器 UPS 電力紀錄。",
            RiskLevel.High, RuleApplicability.Both, "Kernel-Power"),

        new(6008, "System", "系統重大異常", "前次系統關機非預期發生",
            "EventLog 服務啟動時發現上一次系統並未透過正常關機程序結束。",
            "比對當機時間點的應用程式負載、記憶體耗盡或硬體事件紀錄。",
            RiskLevel.High),

        new(1001, "System", "系統藍白屏診斷", "系統當機藍白屏錯誤傾印 (BugCheck)",
            "系統發生核心錯誤並已將記憶體傾印寫入磁碟 (MEMORY.DMP / Minidump)。",
            "檢視訊息中的 BugCheck 十六進位錯誤碼，更新衝突的硬體驅動程式或執行記憶體檢測。",
            RiskLevel.High, RuleApplicability.Both, "BugCheck"),

        new(104, "System", "資安稽核警示", "系統事件紀錄 (System Log) 已被清除",
            "System 或其他事件檢視器通道紀錄被手動清空。",
            "檢查清除操作者身分，確認是否為異常掩蓋故障或入侵行為。",
            RiskLevel.High, RuleApplicability.Both, "Eventlog"),

        new(7045, "System", "持久化與系統異動", "系統已安裝新的服務 (Service Control Manager)",
            "Service Control Manager 記錄了新安裝的 Windows 服務及其執行檔路徑。",
            "逐一審查新安裝服務的 ImagePath 是否為信任的軟體廠商路徑。",
            RiskLevel.High),

        new(7034, "System", "服務穩定度", "Windows 系統服務意外終止 (崩潰)",
            "背景系統服務非預期閃退中斷，可能導致防毒、資料庫、網域或網路功能失效。",
            "查看訊息中終止的服務名稱，並至 Application 紀錄尋找同時間對應的崩潰例外訊息。",
            RiskLevel.Medium),

        new(7031, "System", "服務穩定度", "系統服務意外終止並將自動嘗試重啟",
            "關鍵背景服務異常當掉，服務控制管理員正依復原設定自動重新啟動該服務。",
            "若短時間重複發生形成重啟風暴，請檢查該服務設定檔、連接埠衝突或相依資料庫連線。",
            RiskLevel.Medium),

        new(7000, "System", "服務穩定度", "系統服務啟動失敗",
            "服務因登入帳號密碼錯誤、找不到執行檔或權限不足而無法啟動。",
            "在伺服器或工作站開啟 services.msc 檢查該服務的啟動身分憑證與檔案完整性。",
            RiskLevel.Medium),

        new(7001, "System", "服務穩定度", "相依服務啟動失敗導致服務無法執行",
            "此服務依賴的上游服務未能啟動，造成連鎖啟動失敗。",
            "優先排查並修復訊息中指出的上游相依服務。",
            RiskLevel.Medium),

        new(7, "System", "儲存與硬體健康", "磁碟裝置發現損壞區塊 (Bad Block)",
            "實體硬碟或 SSD 出現壞軌區塊，可能導致檔案損毀、系統卡頓或藍白屏。",
            "立即備份重要資料！並執行 chkdsk 及檢測硬碟 SMART 健康度準備更換磁碟。",
            RiskLevel.High, RuleApplicability.WorkstationPreferred, "disk"),

        new(51, "System", "儲存與硬體健康", "磁碟分頁作業期間偵測到裝置錯誤",
            "Windows 讀寫磁碟分頁時發生 I/O 失敗，常與排線鬆動、硬碟老化或儲存控制器驅動異常有關。",
            "檢查硬碟 SMART 數值、SATA/NVMe 介面或虛擬機底層儲存體延遲。",
            RiskLevel.Medium),

        new(153, "System", "儲存與硬體健康", "磁碟邏輯區塊位址發生重試 I/O 作業",
            "儲存裝置回應逾時導致系統重試磁碟讀寫，大量出現時會造成系統或資料庫嚴重凍住。",
            "檢查儲存體陣列負載、RAID 卡快取電池或更換反應遲緩的硬碟。",
            RiskLevel.Medium),

        // ==================== 應用程式 (Application) - Windows 一般系統重點 ====================
        new(1000, "Application", "應用程式穩定度", "應用程式錯誤崩潰 (Application Error)",
            "桌面程式或背景處理序發生未處理的記憶體存取違規或致命錯誤而閃退。",
            "檢視訊息中的「失敗的應用程式名稱」與「失敗的模組名稱 (.dll)」，重新安裝該軟體、更新 VC++ 執行階段或顯示卡驅動。",
            RiskLevel.Medium, RuleApplicability.WorkstationPreferred, "Application Error"),

        new(1002, "Application", "應用程式穩定度", "應用程式停止回應卡死 (Application Hang)",
            "視窗程式主執行緒長時間無法回應 Windows 訊息而被使用者或系統關閉。",
            "檢查該程式是否因讀寫網路磁碟機逾時、外掛衝突或系統磁碟 100% 滿載而卡住。",
            RiskLevel.Low, RuleApplicability.WorkstationPreferred, "Application Hang"),

        new(1026, "Application", "應用程式穩定度", ".NET Runtime 未處理例外錯誤",
            "以 .NET 開發的應用程式拋出未捕捉例外（常緊接在 Event ID 1000 之前提供完整堆疊追蹤）。",
            "查看訊息中的 Exception Info 與 Stack Trace，即可精確定位設定錯誤或程式 Bug。",
            RiskLevel.Medium),

        new(11708, "Application", "軟體安裝診斷", "Windows Installer (MSI) 套件安裝作業失敗",
            "MSI 軟體安裝程式未能完成安裝並已回滾。",
            "檢查安裝權限、磁碟剩餘空間或是否有其他 Windows Installer 程序正在執行。",
            RiskLevel.Low, RuleApplicability.WorkstationPreferred, "MsiInstaller"),

        // ==================== 安裝與更新 (Setup / WindowsUpdate) ====================
        new(2, "Setup", "系統更新與安裝", "Windows 更新套件已成功變更為已安裝狀態",
            "KB 安全性更新或系統功能套件已順利完成安裝。",
            "確認是否需要重新開機以讓安全性修補正式生效。",
            RiskLevel.Info, RuleApplicability.Both, "Servicing"),

        new(3, "Setup", "系統更新與安裝", "Windows 更新套件安裝失敗並發生錯誤",
            "系統元件服務 (Servicing) 套用 Windows Update 修補檔失敗。",
            "記錄訊息中的十六進位錯誤碼（如 0x800f081f），執行 `DISM /Online /Cleanup-Image /RestoreHealth` 與 `sfc /scannow` 修復元件存放區。",
            RiskLevel.Medium),

        new(20, "System", "系統更新與安裝", "Windows Update 安裝失敗",
            "WindowsUpdateClient 回報系統更新下載或安裝失敗。",
            "檢查 Windows Update 服務、WSUS 連線狀態或磁碟空間，並對照錯誤碼排查。",
            RiskLevel.Medium, RuleApplicability.WorkstationPreferred, "WindowsUpdateClient"),

        new(19, "System", "系統更新與安裝", "Windows Update 安裝成功",
            "WindowsUpdateClient 已成功套用系統更新。",
            "一般維護紀錄，無須特別處置。",
            RiskLevel.Info, RuleApplicability.WorkstationPreferred, "WindowsUpdateClient")
    };

    /// <summary>
    /// 依據目前選擇的系統模式（Windows 一般系統 vs Windows Server 系統）取得啟用的規則清單。
    /// </summary>
    public static IReadOnlyList<EventRuleDefinition> GetRulesForMode(SystemProfileMode mode)
    {
        return AllRules
            .Where(r => mode == SystemProfileMode.WindowsServer
                ? true // Server 模式啟用所有共通規則 + Server 專屬強化規則
                : r.Applicability != RuleApplicability.ServerOnly)
            .ToList();
    }

    /// <summary>
    /// 嘗試為單筆事件匹配對應系統模式下的最佳知識庫規則。
    /// </summary>
    public static EventRuleDefinition? MatchRule(NormalizedEventRecord record, SystemProfileMode mode)
    {
        var candidates = AllRules.Where(r =>
            r.EventId == record.EventId &&
            (mode == SystemProfileMode.WindowsServer || r.Applicability != RuleApplicability.ServerOnly));

        EventRuleDefinition? fallback = null;
        foreach (var rule in candidates)
        {
            bool channelMatches = string.IsNullOrEmpty(rule.ChannelHint) ||
                                  record.Channel.Contains(rule.ChannelHint, StringComparison.OrdinalIgnoreCase);

            if (!string.IsNullOrEmpty(rule.ProviderFilter))
            {
                if (record.ProviderName.Contains(rule.ProviderFilter, StringComparison.OrdinalIgnoreCase) && channelMatches)
                {
                    return rule;
                }
                continue;
            }

            if (channelMatches)
            {
                return rule;
            }

            fallback ??= rule;
        }

        return fallback;
    }
}
