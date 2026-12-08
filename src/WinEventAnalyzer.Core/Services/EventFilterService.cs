using WinEventAnalyzer.Core.Models;

namespace WinEventAnalyzer.Core.Services;

/// <summary>
/// 提供多維度即時事件篩選（時間區間、嚴重等級、通道、Event ID 清單、風險規則開關、全文關鍵字）。
/// </summary>
public sealed class EventFilterService
{
    public IReadOnlyList<NormalizedEventRecord> Filter(
        IEnumerable<NormalizedEventRecord> source,
        EventFilterCriteria criteria)
    {
        HashSet<int>? eventIds = ParseEventIdSet(criteria.EventIdsText);
        string keyword = (criteria.Keyword ?? string.Empty).Trim();
        string channel = (criteria.Channel ?? string.Empty).Trim();
        bool filterChannel = !string.IsNullOrEmpty(channel) &&
                             !channel.Equals("全部", StringComparison.OrdinalIgnoreCase) &&
                             !channel.Equals("All", StringComparison.OrdinalIgnoreCase);

        var result = new List<NormalizedEventRecord>();
        foreach (var rec in source)
        {
            if (criteria.OnlyMatchedRules && (rec.MatchedRule is null || rec.MatchedRule.Risk > RiskLevel.Low))
                continue;

            if (criteria.Severity.HasValue && rec.Severity != criteria.Severity.Value)
                continue;

            if (filterChannel && !rec.Channel.Equals(channel, StringComparison.OrdinalIgnoreCase))
                continue;

            if (criteria.StartTime.HasValue && rec.TimeCreated != DateTime.MinValue && rec.TimeCreated < criteria.StartTime.Value)
                continue;

            if (criteria.EndTime.HasValue && rec.TimeCreated != DateTime.MinValue && rec.TimeCreated > criteria.EndTime.Value)
                continue;

            if (eventIds is { Count: > 0 } && !eventIds.Contains(rec.EventId))
                continue;

            if (!string.IsNullOrEmpty(keyword) && !MatchesKeyword(rec, keyword))
                continue;

            result.Add(rec);
        }

        return result;
    }

    private static bool MatchesKeyword(NormalizedEventRecord rec, string keyword)
    {
        return rec.Message.Contains(keyword, StringComparison.OrdinalIgnoreCase) ||
               rec.ProviderName.Contains(keyword, StringComparison.OrdinalIgnoreCase) ||
               rec.Channel.Contains(keyword, StringComparison.OrdinalIgnoreCase) ||
               rec.AccountName.Contains(keyword, StringComparison.OrdinalIgnoreCase) ||
               rec.SourceIp.Contains(keyword, StringComparison.OrdinalIgnoreCase) ||
               rec.MachineName.Contains(keyword, StringComparison.OrdinalIgnoreCase) ||
               rec.EventId.ToString().Contains(keyword, StringComparison.OrdinalIgnoreCase) ||
               (rec.MatchedRule?.Title.Contains(keyword, StringComparison.OrdinalIgnoreCase) ?? false) ||
               (rec.MatchedRule?.Explanation.Contains(keyword, StringComparison.OrdinalIgnoreCase) ?? false);
    }

    public static HashSet<int>? ParseEventIdSet(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return null;

        var set = new HashSet<int>();
        var tokens = text.Split(new[] { ',', ';', ' ', '、' }, StringSplitOptions.RemoveEmptyEntries);
        foreach (var token in tokens)
        {
            if (int.TryParse(token.Trim(), out int id))
            {
                set.Add(id);
            }
        }

        return set.Count > 0 ? set : null;
    }
}
