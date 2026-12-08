namespace WinEventAnalyzer.Core.Models;

/// <summary>
/// 標準化後的單筆 Windows 事件紀錄（不論來自本機搜尋、.evtx、.csv 或 .xml 皆轉為此結構）。
/// </summary>
public sealed class NormalizedEventRecord
{
    public long RecordId { get; init; }
    public DateTime TimeCreated { get; init; }
    public string Channel { get; init; } = "Application";
    public int EventId { get; init; }
    public EventSeverity Severity { get; init; } = EventSeverity.Information;
    public string ProviderName { get; init; } = string.Empty;
    public string MachineName { get; init; } = string.Empty;
    public string TaskCategory { get; init; } = string.Empty;
    public string AccountName { get; init; } = string.Empty;
    public string SourceIp { get; init; } = string.Empty;
    public string LogonType { get; init; } = string.Empty;
    public string Message { get; init; } = string.Empty;
    public string RawXml { get; init; } = string.Empty;
    public string SourceOrigin { get; init; } = "本機紀錄";
    public IReadOnlyDictionary<string, string> EventData { get; init; } = new Dictionary<string, string>();

    /// <summary>
    /// 分析後若命中知識庫規則，會填入對應的中文規則定義。
    /// </summary>
    public EventRuleDefinition? MatchedRule { get; set; }

    public string SeverityDisplay => Severity.ToDisplayText();
    public string TimeDisplay => TimeCreated == DateTime.MinValue ? "-" : TimeCreated.ToString("yyyy-MM-dd HH:mm:ss");
    public string RuleTitleDisplay => MatchedRule?.Title ?? "-";
    public string RiskDisplay => MatchedRule?.Risk.ToDisplayText() ?? "-";

    public string SummaryLine
    {
        get
        {
            if (string.IsNullOrWhiteSpace(Message))
            {
                return MatchedRule?.Explanation ?? "(無事件詳細描述)";
            }

            var firstLine = Message
                .Replace("\r\n", " ")
                .Replace('\n', ' ')
                .Replace('\r', ' ')
                .Trim();

            return firstLine.Length > 180 ? firstLine[..180] + "..." : firstLine;
        }
    }
}
