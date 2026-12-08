namespace WinEventAnalyzer.Core.Models;

/// <summary>
/// 定義知識庫中單一重要 Event ID 的判讀規則。
/// </summary>
public sealed record EventRuleDefinition(
    int EventId,
    string ChannelHint,
    string Category,
    string Title,
    string Explanation,
    string Remediation,
    RiskLevel Risk,
    RuleApplicability Applicability = RuleApplicability.Both,
    string? ProviderFilter = null);

public enum RuleApplicability
{
    Both = 0,
    WorkstationPreferred = 1,
    ServerOnly = 2
}

/// <summary>
/// 經分析引擎歸納產出的智慧風險與異常診斷項目。
/// </summary>
public sealed class SmartInsight
{
    public RiskLevel Risk { get; init; }
    public string Category { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public int? PrimaryEventId { get; init; }
    public string Channel { get; init; } = string.Empty;
    public int OccurrenceCount { get; init; }
    public DateTime FirstSeen { get; init; }
    public DateTime LastSeen { get; init; }
    public string AffectedEntities { get; init; } = string.Empty;
    public string Explanation { get; init; } = string.Empty;
    public string Recommendation { get; init; } = string.Empty;

    public string RiskDisplay => Risk.ToDisplayText();
    public string EventIdDisplay => PrimaryEventId.HasValue ? PrimaryEventId.Value.ToString() : "關聯分析";
    public string TimeRangeDisplay =>
        FirstSeen == DateTime.MinValue
            ? "-"
            : FirstSeen == LastSeen
                ? FirstSeen.ToString("yyyy-MM-dd HH:mm:ss")
                : $"{FirstSeen:MM-dd HH:mm:ss} ~ {LastSeen:MM-dd HH:mm:ss}";
}

public sealed record ChannelSummary(
    string Channel,
    int TotalCount,
    int CriticalOrErrorCount,
    int WarningCount,
    int AuditFailureCount);

public sealed record EventIdFrequency(
    int EventId,
    string Channel,
    string Title,
    int Count,
    string TopSeverity);

/// <summary>
/// 完整分析報告摘要物件。
/// </summary>
public sealed class AnalysisReport
{
    public SystemProfileMode ProfileMode { get; init; }
    public DateTime GeneratedAt { get; init; } = DateTime.Now;
    public bool WasCancelled { get; init; }
    public IReadOnlyList<string> Warnings { get; init; } = Array.Empty<string>();

    public int TotalEvents { get; init; }
    public int CriticalCount { get; init; }
    public int ErrorCount { get; init; }
    public int WarningCount { get; init; }
    public int AuditFailureCount { get; init; }
    public int InformationCount { get; init; }
    public int MatchedRiskEventsCount { get; init; }

    public DateTime? EarliestEventTime { get; init; }
    public DateTime? LatestEventTime { get; init; }

    public IReadOnlyList<SmartInsight> Insights { get; init; } = Array.Empty<SmartInsight>();
    public IReadOnlyList<ChannelSummary> ChannelSummaries { get; init; } = Array.Empty<ChannelSummary>();
    public IReadOnlyList<EventIdFrequency> TopAbnormalEvents { get; init; } = Array.Empty<EventIdFrequency>();
}

/// <summary>
/// 多維度篩選條件。
/// </summary>
public sealed class EventFilterCriteria
{
    public DateTime? StartTime { get; set; }
    public DateTime? EndTime { get; set; }
    public string? Channel { get; set; }
    public EventSeverity? Severity { get; set; }
    public string? EventIdsText { get; set; }
    public string? Keyword { get; set; }
    public bool OnlyMatchedRules { get; set; }
}

/// <summary>
/// 掃描進度回報結構。
/// </summary>
public sealed record ScanProgress(
    string CurrentSource,
    int LoadedCount,
    string StatusMessage);
