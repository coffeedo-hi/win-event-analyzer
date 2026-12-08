namespace WinEventAnalyzer.Core.Models;

/// <summary>
/// 使用者在開始分析前選擇的目標系統模式。
/// </summary>
public enum SystemProfileMode
{
    /// <summary>
    /// Windows 一般系統（Windows 10 / Windows 11 個人電腦與工作站）
    /// </summary>
    WindowsWorkstation = 0,

    /// <summary>
    /// Windows Server 系統（Windows Server 2016 / 2019 / 2022 / 2025 伺服器）
    /// </summary>
    WindowsServer = 1
}

/// <summary>
/// 定義各系統模式預設支援的事件通道項目。
/// </summary>
public sealed record ChannelDefinition(
    string LogName,
    string DisplayName,
    string Description,
    bool RequiresAdmin,
    bool DefaultChecked,
    bool ServerSpecific = false);

/// <summary>
/// 提供「Windows 一般系統」與「Windows Server 系統」對應的預設通道與模式說明。
/// </summary>
public static class SystemProfilePresets
{
    public static string GetModeDisplayName(SystemProfileMode mode) =>
        mode switch
        {
            SystemProfileMode.WindowsServer => "Windows Server 系統",
            _ => "Windows 一般系統 (Windows 10 / 11)"
        };

    public static string GetModeFocusDescription(SystemProfileMode mode) =>
        mode switch
        {
            SystemProfileMode.WindowsServer =>
                "專注於伺服器資安與高可用性：包含基礎四大紀錄（應用程式、安全性、系統、Setup），並額外納入 AD 網域帳號鎖定 (4740)、特權群組異動、Kerberos/NTLM 驗證、RDP 遠端連線暴力破解、DNS 與目錄服務及關鍵伺服器服務崩潰診斷。",
            _ =>
                "專注於 Windows 10/11 系統穩定度與端點資安：載入應用程式 (Application)、安全性 (Security)、系統 (System) 與安裝更新 (Setup) 四大核心紀錄，診斷藍白屏異常重開機、程式崩潰卡死、Windows Update 失敗、磁碟壞軌與本機登入異常。"
        };

    public static IReadOnlyList<ChannelDefinition> GetChannelsForMode(SystemProfileMode mode)
    {
        var list = new List<ChannelDefinition>
        {
            new(
                "Application",
                "應用程式 (Application)",
                "軟體錯誤、應用程式崩潰 (1000)、無回應 (1002)、.NET 例外與服務回報",
                RequiresAdmin: false,
                DefaultChecked: true),
            new(
                "Security",
                "安全性 (Security)",
                "帳號登入成功/失敗 (4624/4625)、特權使用 (4672)、稽核清除 (1102)、帳號與權限異動",
                RequiresAdmin: true,
                DefaultChecked: true),
            new(
                "System",
                "系統 (System)",
                "驅動程式、藍白屏異常斷電 (41/6008)、系統服務故障 (7000/7034)、磁碟與硬體警告",
                RequiresAdmin: false,
                DefaultChecked: true),
            new(
                "Setup",
                "安裝與更新 (Setup)",
                "Windows 系統安裝、重大版本升級、KB 修補套件安裝成功與失敗紀錄",
                RequiresAdmin: false,
                DefaultChecked: true)
        };

        if (mode == SystemProfileMode.WindowsServer)
        {
            list.Add(new(
                "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
                "遠端桌面工作階段 (RDP Session)",
                "Windows Server 遠端桌面連線登入 (21)、斷線 (24) 與重新連線 (25) 紀錄",
                RequiresAdmin: false,
                DefaultChecked: true,
                ServerSpecific: true));
            list.Add(new(
                "Directory Service",
                "AD 目錄服務 (Directory Service)",
                "Active Directory 網域控制站複寫、NTDS 資料庫與目錄服務事件（僅網域控制站具備）",
                RequiresAdmin: false,
                DefaultChecked: true,
                ServerSpecific: true));
            list.Add(new(
                "DNS Server",
                "DNS 伺服器 (DNS Server)",
                "DNS 區域轉送、解析異常與服務狀態紀錄（僅安裝 DNS 角色之伺服器具備）",
                RequiresAdmin: false,
                DefaultChecked: true,
                ServerSpecific: true));
        }

        return list;
    }
}
