using WinEventAnalyzer.Core.Models;
using WinEventAnalyzer.Core.Rules;

namespace WinEventAnalyzer.Core.Services;

/// <summary>
/// 核心智慧分析引擎：依「Windows 一般系統」或「Windows Server 系統」模式套用規則並執行跨事件關聯分析。
/// </summary>
public sealed class EventAnalysisService
{
    private const int BruteForceThreshold = 3;

    public AnalysisReport Analyze(
        IReadOnlyList<NormalizedEventRecord> records,
        SystemProfileMode mode,
        bool wasCancelled = false,
        IReadOnlyList<string>? warnings = null)
    {
        int critical = 0, error = 0, warning = 0, auditFailure = 0, info = 0, matchedRisk = 0;
        DateTime? earliest = null;
        DateTime? latest = null;

        foreach (var rec in records)
        {
            rec.MatchedRule = EventRuleCatalog.MatchRule(rec, mode);
            if (rec.MatchedRule is { Risk: <= RiskLevel.Low })
            {
                matchedRisk++;
            }

            switch (rec.Severity)
            {
                case EventSeverity.Critical:
                    critical++;
                    break;
                case EventSeverity.Error:
                    error++;
                    break;
                case EventSeverity.Warning:
                    warning++;
                    break;
                case EventSeverity.AuditFailure:
                    auditFailure++;
                    break;
                default:
                    info++;
                    break;
            }

            if (rec.TimeCreated != DateTime.MinValue)
            {
                if (!earliest.HasValue || rec.TimeCreated < earliest.Value)
                    earliest = rec.TimeCreated;
                if (!latest.HasValue || rec.TimeCreated > latest.Value)
                    latest = rec.TimeCreated;
            }
        }

        var channelSummaries = records
            .GroupBy(r => string.IsNullOrWhiteSpace(r.Channel) ? "未知通道" : r.Channel, StringComparer.OrdinalIgnoreCase)
            .Select(g => new ChannelSummary(
                g.Key,
                g.Count(),
                g.Count(x => x.Severity is EventSeverity.Critical or EventSeverity.Error),
                g.Count(x => x.Severity == EventSeverity.Warning),
                g.Count(x => x.Severity == EventSeverity.AuditFailure)))
            .OrderByDescending(c => c.CriticalOrErrorCount + c.AuditFailureCount)
            .ThenByDescending(c => c.TotalCount)
            .ToList();

        var topAbnormal = records
            .Where(r => r.Severity is EventSeverity.Critical or EventSeverity.Error or EventSeverity.Warning or EventSeverity.AuditFailure
                        || r.MatchedRule is { Risk: <= RiskLevel.Medium })
            .GroupBy(r => (r.EventId, Channel: r.Channel))
            .Select(g =>
            {
                var sample = g.First();
                var topSev = g.MinBy(x => (int)x.Severity)?.Severity.ToDisplayText() ?? sample.SeverityDisplay;
                var title = sample.MatchedRule?.Title
                            ?? (!string.IsNullOrWhiteSpace(sample.ProviderName) ? $"{sample.ProviderName} 事件" : "系統/應用程式事件");
                return new EventIdFrequency(g.Key.EventId, g.Key.Channel, title, g.Count(), topSev);
            })
            .OrderByDescending(x => x.Count)
            .Take(12)
            .ToList();

        var insights = BuildSmartInsights(records, mode);

        return new AnalysisReport
        {
            ProfileMode = mode,
            GeneratedAt = DateTime.Now,
            WasCancelled = wasCancelled,
            Warnings = warnings ?? Array.Empty<string>(),
            TotalEvents = records.Count,
            CriticalCount = critical,
            ErrorCount = error,
            WarningCount = warning,
            AuditFailureCount = auditFailure,
            InformationCount = info,
            MatchedRiskEventsCount = matchedRisk,
            EarliestEventTime = earliest,
            LatestEventTime = latest,
            Insights = insights,
            ChannelSummaries = channelSummaries,
            TopAbnormalEvents = topAbnormal
        };
    }

    private static List<SmartInsight> BuildSmartInsights(IReadOnlyList<NormalizedEventRecord> records, SystemProfileMode mode)
    {
        var insights = new List<SmartInsight>();

        // 1. 關聯分析：登入失敗與暴力破解偵測 (Event 4625 / 4771 / 4776)
        var failedLogons = records.Where(r => r.EventId == 4625).ToList();
        if (failedLogons.Count >= BruteForceThreshold)
        {
            var rdpFailed = failedLogons.Where(r => r.LogonType == "10").ToList();
            var topAccounts = SummarizeTopValues(failedLogons.Select(r => r.AccountName), "未知帳號");
            var topIps = SummarizeTopValues(failedLogons.Select(r => r.SourceIp), "本機/未記錄IP");

            bool isRdpAttack = mode == SystemProfileMode.WindowsServer && rdpFailed.Count >= 2;
            insights.Add(new SmartInsight
            {
                Risk = RiskLevel.High,
                Category = isRdpAttack ? "Server 遠端桌面資安告警" : "身分驗證暴力破解預警",
                Title = isRdpAttack
                    ? $"偵測到多次 RDP 遠端桌面登入失敗（共 {failedLogons.Count} 次失敗，含 {rdpFailed.Count} 次 RDP）"
                    : $"偵測到連續多次帳號登入失敗（共 {failedLogons.Count} 次，疑似密碼猜測或憑證過期）",
                PrimaryEventId = 4625,
                Channel = "Security",
                OccurrenceCount = failedLogons.Count,
                FirstSeen = SafeMinTime(failedLogons),
                LastSeen = SafeMaxTime(failedLogons),
                AffectedEntities = $"目標帳號: {topAccounts} | 來源 IP: {topIps}",
                Explanation = isRdpAttack
                    ? "伺服器遭受多次遠端登入失敗嘗試，若來源為外部公網 IP，極可能正在遭受自動化 RDP 暴力破解掃描。"
                    : "短時間內累積多筆 Event ID 4625 登入失敗紀錄，可能為惡意密碼暴力測試，或區網內有舊設備以過期密碼持續嘗試連線。",
                Recommendation = isRdpAttack
                    ? "1. 立即於防火牆限制 RDP (TCP 3389) 僅允許 VPN 或管理網段存取；2. 啟用網路層級驗證 (NLA) 與帳號鎖定原則；3. 封鎖可疑來源 IP。"
                    : "1. 檢查來源 IP 與工作站名稱是否為內部已知設備；2. 確認帳號鎖定門檻已啟用；3. 為高權限帳號更換高強度密碼。"
            });
        }

        // 2. Server 模式專屬關聯：遠端桌面成功登入彙整 (Event 4624 LogonType=10 或 Event 21)
        if (mode == SystemProfileMode.WindowsServer)
        {
            var rdpSuccess = records
                .Where(r => (r.EventId == 4624 && r.LogonType == "10") ||
                            (r.EventId == 21 && r.Channel.Contains("TerminalServices", StringComparison.OrdinalIgnoreCase)))
                .ToList();
            if (rdpSuccess.Count > 0)
            {
                var users = SummarizeTopValues(rdpSuccess.Select(r => r.AccountName), "系統使用者");
                var ips = SummarizeTopValues(rdpSuccess.Select(r => r.SourceIp), "本機/內網");
                insights.Add(new SmartInsight
                {
                    Risk = RiskLevel.Low,
                    Category = "Server 遠端存取稽核",
                    Title = $"Windows Server 遠端桌面 (RDP) 成功登入活動彙整（共 {rdpSuccess.Count} 次）",
                    PrimaryEventId = rdpSuccess[0].EventId,
                    Channel = rdpSuccess[0].Channel,
                    OccurrenceCount = rdpSuccess.Count,
                    FirstSeen = SafeMinTime(rdpSuccess),
                    LastSeen = SafeMaxTime(rdpSuccess),
                    AffectedEntities = $"登入帳號: {users} | 來源 IP: {ips}",
                    Explanation = "彙整伺服器模式下的遠端互動式登入紀錄，協助管理員快速核對所有遠端連線來源是否皆在授權範圍內。",
                    Recommendation = "核對上述登入時間與來源 IP 是否符合維運紀錄；若發現陌生帳號或非工作時段連線，請立即稽核其操作軌跡。"
                });
            }
        }

        // 3. 一般模式專屬關聯：應用程式頻繁崩潰熱點彙整 (Event 1000 / 1002 / 1026)
        if (mode == SystemProfileMode.WindowsWorkstation)
        {
            var appCrashes = records
                .Where(r => r.Channel.Equals("Application", StringComparison.OrdinalIgnoreCase) &&
                            r.EventId is 1000 or 1002 or 1026)
                .ToList();
            if (appCrashes.Count >= 2)
            {
                insights.Add(new SmartInsight
                {
                    Risk = RiskLevel.Medium,
                    Category = "Windows 桌面穩定度診斷",
                    Title = $"偵測到多起桌面應用程式崩潰或卡死無回應（共 {appCrashes.Count} 筆）",
                    PrimaryEventId = 1000,
                    Channel = "Application",
                    OccurrenceCount = appCrashes.Count,
                    FirstSeen = SafeMinTime(appCrashes),
                    LastSeen = SafeMaxTime(appCrashes),
                    AffectedEntities = SummarizeTopValues(appCrashes.Select(r => r.ProviderName), "Application Error"),
                    Explanation = "一般 Windows 系統出現多次程式閃退 (1000)、停止回應 (1002) 或 .NET 例外 (1026)，會直接影響使用者日常操作體驗。",
                    Recommendation = "切換至「事件紀錄明細」篩選 Event ID 1000, 1002, 1026，確認發生崩潰的 .exe 與故障 .dll 模組，更新對應軟體或顯示卡/系統執行階段元件。"
                });
            }
        }

        // 4. 針對所有命中知識庫的重要規則（排除單純 Info 等級，除非為重要更新或登入）依規則分組產出診斷卡片
        var ruleGroups = records
            .Where(r => r.MatchedRule is not null && r.MatchedRule.Risk <= RiskLevel.Low)
            .GroupBy(r => (r.MatchedRule!.EventId, r.MatchedRule.Title));

        foreach (var group in ruleGroups)
        {
            var rule = group.First().MatchedRule!;
            var items = group.ToList();

            // 若 4625 已由上方暴力破解關聯告警涵蓋，且筆數 >= 門檻，不重複列出相同卡片
            if (rule.EventId == 4625 && failedLogons.Count >= BruteForceThreshold)
            {
                continue;
            }

            var entities = SummarizeEntities(items);
            insights.Add(new SmartInsight
            {
                Risk = rule.Risk,
                Category = rule.Category,
                Title = $"{rule.Title} (Event ID {rule.EventId})",
                PrimaryEventId = rule.EventId,
                Channel = items[0].Channel,
                OccurrenceCount = items.Count,
                FirstSeen = SafeMinTime(items),
                LastSeen = SafeMaxTime(items),
                AffectedEntities = entities,
                Explanation = rule.Explanation,
                Recommendation = rule.Remediation
            });
        }

        // 5. 若還有未在規則庫內、但嚴重等級為 Critical 或高頻 Error 的事件（發生 >= 3 次），自動補充異常熱點提示
        var unmappedCriticalOrErrors = records
            .Where(r => r.MatchedRule is null && r.Severity is EventSeverity.Critical or EventSeverity.Error)
            .GroupBy(r => (r.EventId, r.Channel, r.ProviderName))
            .Where(g => g.Any(x => x.Severity == EventSeverity.Critical) || g.Count() >= 3)
            .OrderByDescending(g => g.Count())
            .Take(6);

        foreach (var grp in unmappedCriticalOrErrors)
        {
            var list = grp.ToList();
            bool hasCritical = list.Any(x => x.Severity == EventSeverity.Critical);
            var provider = string.IsNullOrWhiteSpace(grp.Key.ProviderName) ? grp.Key.Channel : grp.Key.ProviderName;
            insights.Add(new SmartInsight
            {
                Risk = hasCritical ? RiskLevel.High : RiskLevel.Medium,
                Category = "高頻系統/元件錯誤",
                Title = $"元件 [{provider}] 重複回報錯誤 (Event ID {grp.Key.EventId})",
                PrimaryEventId = grp.Key.EventId,
                Channel = grp.Key.Channel,
                OccurrenceCount = list.Count,
                FirstSeen = SafeMinTime(list),
                LastSeen = SafeMaxTime(list),
                AffectedEntities = $"來源元件: {provider}",
                Explanation = $"在 [{grp.Key.Channel}] 通道中偵測到 {list.Count} 筆來自 {provider} 的 {(hasCritical ? "重大 (Critical)" : "錯誤 (Error)")} 紀錄。代表摘要：{list[0].SummaryLine}",
                Recommendation = "建議於明細分頁篩選此 Event ID 檢視完整錯誤訊息，檢查該服務或驅動程式元件狀態。"
            });
        }

        return insights
            .OrderBy(i => (int)i.Risk)
            .ThenByDescending(i => i.OccurrenceCount)
            .ToList();
    }

    private static string SummarizeEntities(IReadOnlyList<NormalizedEventRecord> items)
    {
        var accounts = items.Select(x => x.AccountName).Where(s => !string.IsNullOrWhiteSpace(s) && s != "-").Distinct().Take(3).ToList();
        var ips = items.Select(x => x.SourceIp).Where(s => !string.IsNullOrWhiteSpace(s) && s != "-").Distinct().Take(3).ToList();
        var machines = items.Select(x => x.MachineName).Where(s => !string.IsNullOrWhiteSpace(s)).Distinct().Take(2).ToList();

        var parts = new List<string>();
        if (accounts.Count > 0) parts.Add("帳號: " + string.Join(", ", accounts));
        if (ips.Count > 0) parts.Add("IP: " + string.Join(", ", ips));
        if (parts.Count == 0 && machines.Count > 0) parts.Add("主機: " + string.Join(", ", machines));
        if (parts.Count == 0 && !string.IsNullOrWhiteSpace(items[0].ProviderName)) parts.Add("來源: " + items[0].ProviderName);

        return parts.Count > 0 ? string.Join(" | ", parts) : "-";
    }

    private static string SummarizeTopValues(IEnumerable<string> values, string fallback)
    {
        var top = values
            .Where(v => !string.IsNullOrWhiteSpace(v) && v != "-")
            .GroupBy(v => v, StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(g => g.Count())
            .Take(3)
            .Select(g => $"{g.Key}({g.Count()})")
            .ToList();

        return top.Count > 0 ? string.Join(", ", top) : fallback;
    }

    private static DateTime SafeMinTime(IReadOnlyList<NormalizedEventRecord> items)
    {
        var valid = items.Where(x => x.TimeCreated != DateTime.MinValue).Select(x => x.TimeCreated).ToList();
        return valid.Count > 0 ? valid.Min() : DateTime.MinValue;
    }

    private static DateTime SafeMaxTime(IReadOnlyList<NormalizedEventRecord> items)
    {
        var valid = items.Where(x => x.TimeCreated != DateTime.MinValue).Select(x => x.TimeCreated).ToList();
        return valid.Count > 0 ? valid.Max() : DateTime.MinValue;
    }
}
