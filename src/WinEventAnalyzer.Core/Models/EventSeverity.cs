namespace WinEventAnalyzer.Core.Models;

/// <summary>
/// 標準化事件嚴重等級（整合 Windows Event Level 與稽核失敗）。
/// </summary>
public enum EventSeverity
{
    Critical = 1,
    Error = 2,
    Warning = 3,
    AuditFailure = 4,
    Information = 5,
    AuditSuccess = 6,
    Verbose = 7
}

/// <summary>
/// 智慧風險診斷等級。
/// </summary>
public enum RiskLevel
{
    High = 1,
    Medium = 2,
    Low = 3,
    Info = 4
}

public static class SeverityExtensions
{
    public static string ToDisplayText(this EventSeverity severity) =>
        severity switch
        {
            EventSeverity.Critical => "重大 (Critical)",
            EventSeverity.Error => "錯誤 (Error)",
            EventSeverity.Warning => "警告 (Warning)",
            EventSeverity.AuditFailure => "稽核失敗 (Audit Failure)",
            EventSeverity.Information => "資訊 (Information)",
            EventSeverity.AuditSuccess => "稽核成功 (Audit Success)",
            EventSeverity.Verbose => "詳細 (Verbose)",
            _ => "資訊 (Information)"
        };

    public static string ToDisplayText(this RiskLevel risk) =>
        risk switch
        {
            RiskLevel.High => "高風險 (High)",
            RiskLevel.Medium => "中風險 (Medium)",
            RiskLevel.Low => "低風險 / 注意 (Low)",
            _ => "一般資訊 (Info)"
        };

    public static EventSeverity ParseFromLevelAndKeywords(int? level, string? levelText, string? keywordsText)
    {
        var kw = (keywordsText ?? string.Empty).Trim();
        var lt = (levelText ?? string.Empty).Trim();

        if (kw.Contains("Audit Failure", StringComparison.OrdinalIgnoreCase) ||
            kw.Contains("稽核失敗", StringComparison.OrdinalIgnoreCase) ||
            lt.Contains("Audit Failure", StringComparison.OrdinalIgnoreCase) ||
            lt.Contains("稽核失敗", StringComparison.OrdinalIgnoreCase))
        {
            return EventSeverity.AuditFailure;
        }

        if (level.HasValue)
        {
            return level.Value switch
            {
                1 => EventSeverity.Critical,
                2 => EventSeverity.Error,
                3 => EventSeverity.Warning,
                5 => EventSeverity.Verbose,
                _ => kw.Contains("Audit Success", StringComparison.OrdinalIgnoreCase) || kw.Contains("稽核成功", StringComparison.OrdinalIgnoreCase)
                    ? EventSeverity.AuditSuccess
                    : EventSeverity.Information
            };
        }

        if (lt.Contains("Critical", StringComparison.OrdinalIgnoreCase) || lt.Contains("重大", StringComparison.OrdinalIgnoreCase))
            return EventSeverity.Critical;
        if (lt.Contains("Error", StringComparison.OrdinalIgnoreCase) || lt.Contains("錯誤", StringComparison.OrdinalIgnoreCase))
            return EventSeverity.Error;
        if (lt.Contains("Warning", StringComparison.OrdinalIgnoreCase) || lt.Contains("警告", StringComparison.OrdinalIgnoreCase))
            return EventSeverity.Warning;
        if (lt.Contains("Audit Success", StringComparison.OrdinalIgnoreCase) || lt.Contains("稽核成功", StringComparison.OrdinalIgnoreCase))
            return EventSeverity.AuditSuccess;
        if (lt.Contains("Verbose", StringComparison.OrdinalIgnoreCase) || lt.Contains("詳細", StringComparison.OrdinalIgnoreCase))
            return EventSeverity.Verbose;

        return EventSeverity.Information;
    }
}
