using System.Net;
using System.Text;
using WinEventAnalyzer.Core.Models;

namespace WinEventAnalyzer.Core.Exporters;

/// <summary>
/// 將分析結果與篩選後事件匯出為視覺化 HTML 報告或 Excel 相容之 UTF-8 BOM CSV 報表。
/// </summary>
public sealed class ReportExporter
{
    public async Task ExportToCsvAsync(
        string filePath,
        IReadOnlyList<NormalizedEventRecord> records,
        CancellationToken cancellationToken = default)
    {
        // 使用 UTF-8 with BOM，確保繁體中文 Windows 10 以 Excel 直接雙擊開啟不會亂碼
        var utf8Bom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: true);
        await using var stream = new FileStream(filePath, FileMode.Create, FileAccess.Write, FileShare.None);
        await using var writer = new StreamWriter(stream, utf8Bom);

        await writer.WriteLineAsync("發生時間,通道,事件ID,嚴重等級,風險判讀標題,風險等級,來源元件,主機名稱,相關帳號,來源IP,紀錄來源,事件訊息摘要");

        foreach (var r in records)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var fields = new[]
            {
                r.TimeDisplay,
                r.Channel,
                r.EventId.ToString(),
                r.SeverityDisplay,
                r.RuleTitleDisplay,
                r.RiskDisplay,
                r.ProviderName,
                r.MachineName,
                r.AccountName,
                r.SourceIp,
                r.SourceOrigin,
                r.Message.Replace("\r\n", " ").Replace('\n', ' ')
            };

            await writer.WriteLineAsync(string.Join(",", fields.Select(EscapeCsv)));
        }
    }

    public async Task ExportToHtmlAsync(
        string filePath,
        AnalysisReport report,
        IReadOnlyList<NormalizedEventRecord> filteredRecords,
        int maxDetailRows = 1000,
        CancellationToken cancellationToken = default)
    {
        var sb = new StringBuilder(32768);
        string modeName = SystemProfilePresets.GetModeDisplayName(report.ProfileMode);

        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"zh-Hant\">");
        sb.AppendLine("<head><meta charset=\"utf-8\" />");
        sb.AppendLine("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none';\" />");
        sb.AppendLine("<meta name=\"referrer\" content=\"no-referrer\" />");
        sb.AppendLine($"<title>Windows 事件紀錄分析報告 - {Encode(modeName)}</title>");
        sb.AppendLine("<style>");
        sb.AppendLine("""
            :root { --bg:#f1f5f9; --card:#ffffff; --text:#0f172a; --muted:#475569; --border:#e2e8f0; --primary:#1d4ed8; --high:#dc2626; --med:#d97706; --low:#0284c7; }
            * { box-sizing:border-box; font-family:"Microsoft JhengHei","Segoe UI",sans-serif; }
            body { margin:0; padding:24px; background:var(--bg); color:var(--text); line-height:1.55; }
            .container { max-width:1360px; margin:0 auto; }
            .header { background:linear-gradient(135deg,#1e3a8a,#2563eb); color:#fff; padding:24px 28px; border-radius:12px; margin-bottom:20px; }
            .header h1 { margin:0 0 8px 0; font-size:24px; }
            .meta { font-size:14px; opacity:0.92; }
            .badge-mode { display:inline-block; background:rgba(255,255,255,0.2); padding:3px 10px; border-radius:999px; font-weight:600; margin-right:10px; }
            .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:14px; margin-bottom:22px; }
            .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px 18px; box-shadow:0 1px 3px rgba(0,0,0,0.04); }
            .card .label { font-size:13px; color:var(--muted); }
            .card .val { font-size:28px; font-weight:700; margin-top:4px; }
            .val.crit { color:#dc2626; } .val.warn { color:#d97706; } .val.audit { color:#9333ea; } .val.primary { color:#1d4ed8; }
            .section { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:20px; margin-bottom:20px; }
            .section h2 { margin:0 0 14px 0; font-size:18px; border-left:4px solid var(--primary); padding-left:10px; }
            table { width:100%; border-collapse:collapse; font-size:13px; }
            th, td { text-align:left; padding:9px 10px; border-bottom:1px solid var(--border); vertical-align:top; }
            th { background:#f8fafc; color:#334155; font-weight:600; position:sticky; top:0; }
            .pill { display:inline-block; padding:2px 8px; border-radius:6px; font-size:12px; font-weight:600; color:#fff; }
            .pill-high { background:var(--high); } .pill-med { background:var(--med); } .pill-low { background:var(--low); } .pill-info { background:#64748b; }
            .notice { background:#fef3c7; border:1px solid #f59e0b; color:#92400e; padding:10px 14px; border-radius:8px; margin-bottom:16px; font-size:13px; }
            .footer { text-align:left; color:#64748b; font-size:12.5px; margin-top:8px; padding:4px 2px; }
        """);
        sb.AppendLine("</style></head><body><div class=\"container\">");

        sb.AppendLine("<div class=\"header\">");
        sb.AppendLine("<h1>Windows 事件紀錄智慧分析報告</h1>");
        string timeSpanText = report.EarliestEventTime.HasValue && report.LatestEventTime.HasValue
            ? $"{report.EarliestEventTime:yyyy-MM-dd HH:mm:ss} ~ {report.LatestEventTime:yyyy-MM-dd HH:mm:ss}"
            : "無有效時間區間";
        sb.AppendLine($"<div class=\"meta\"><span class=\"badge-mode\">{Encode(modeName)}</span> 產生時間：{report.GeneratedAt:yyyy-MM-dd HH:mm:ss} ｜ 紀錄涵蓋區間：{Encode(timeSpanText)}</div>");
        sb.AppendLine("</div>");

        if (report.WasCancelled)
        {
            sb.AppendLine("<div class=\"notice\">提示：本次掃描由使用者中途執行「取消分析」，以下報告係根據取消前已讀取並保留的部分紀錄所產出。</div>");
        }

        sb.AppendLine("<div class=\"cards\">");
        AppendCard(sb, "分析事件總數", report.TotalEvents.ToString("N0"), "primary");
        AppendCard(sb, "智慧風險診斷項", report.Insights.Count.ToString("N0"), "crit");
        AppendCard(sb, "重大 / 錯誤 (Critical + Error)", (report.CriticalCount + report.ErrorCount).ToString("N0"), "crit");
        AppendCard(sb, "稽核失敗 (Audit Failure)", report.AuditFailureCount.ToString("N0"), "audit");
        AppendCard(sb, "警告 (Warning)", report.WarningCount.ToString("N0"), "warn");
        AppendCard(sb, "一般資訊 / 稽核成功", report.InformationCount.ToString("N0"), "");
        sb.AppendLine("</div>");

        // 智慧風險判讀區
        sb.AppendLine("<div class=\"section\"><h2>智慧風險與異常判讀結果</h2>");
        if (report.Insights.Count == 0)
        {
            sb.AppendLine("<p style=\"color:#475569;\">未偵測到明顯高風險或異常規則事件。</p>");
        }
        else
        {
            sb.AppendLine("<table><thead><tr><th style=\"width:110px;\">風險等級</th><th style=\"width:130px;\">類別 / 通道</th><th>診斷標題與中文說明</th><th style=\"width:75px;\">次數</th><th style=\"width:190px;\">關聯對象</th><th style=\"width:28%;\">建議排查處置</th></tr></thead><tbody>");
            foreach (var ins in report.Insights)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string pillClass = ins.Risk switch
                {
                    RiskLevel.High => "pill-high",
                    RiskLevel.Medium => "pill-med",
                    RiskLevel.Low => "pill-low",
                    _ => "pill-info"
                };
                sb.AppendLine($"<tr><td><span class=\"pill {pillClass}\">{Encode(ins.RiskDisplay)}</span></td>");
                sb.AppendLine($"<td><strong>{Encode(ins.Category)}</strong><br/><span style=\"color:#64748b;\">{Encode(ins.Channel)}</span></td>");
                sb.AppendLine($"<td><strong>{Encode(ins.Title)}</strong><br/>{Encode(ins.Explanation)}<br/><small style=\"color:#64748b;\">時間：{Encode(ins.TimeRangeDisplay)}</small></td>");
                sb.AppendLine($"<td><strong>{ins.OccurrenceCount:N0}</strong></td>");
                sb.AppendLine($"<td>{Encode(ins.AffectedEntities)}</td>");
                sb.AppendLine($"<td>{Encode(ins.Recommendation)}</td></tr>");
            }
            sb.AppendLine("</tbody></table>");
        }
        sb.AppendLine("</div>");

        // 通道統計與高頻排行
        sb.AppendLine("<div class=\"section\"><h2>各通道統計與高頻異常 Event ID 排行</h2>");
        sb.AppendLine("<table><thead><tr><th>通道名稱</th><th>總筆數</th><th>重大/錯誤</th><th>警告</th><th>稽核失敗</th></tr></thead><tbody>");
        foreach (var ch in report.ChannelSummaries)
        {
            sb.AppendLine($"<tr><td><strong>{Encode(ch.Channel)}</strong></td><td>{ch.TotalCount:N0}</td><td>{ch.CriticalOrErrorCount:N0}</td><td>{ch.WarningCount:N0}</td><td>{ch.AuditFailureCount:N0}</td></tr>");
        }
        sb.AppendLine("</tbody></table></div>");

        // 篩選後事件明細
        var rows = filteredRecords.Take(maxDetailRows).ToList();
        sb.AppendLine($"<div class=\"section\"><h2>事件紀錄明細（目前篩選共 {filteredRecords.Count:N0} 筆，報告列出前 {rows.Count:N0} 筆）</h2>");
        sb.AppendLine("<table><thead><tr><th style=\"width:145px;\">發生時間</th><th style=\"width:110px;\">通道</th><th style=\"width:75px;\">Event ID</th><th style=\"width:130px;\">等級</th><th style=\"width:170px;\">來源 / 規則</th><th>訊息摘要</th></tr></thead><tbody>");
        foreach (var r in rows)
        {
            cancellationToken.ThrowIfCancellationRequested();
            sb.AppendLine($"<tr><td>{Encode(r.TimeDisplay)}</td><td>{Encode(r.Channel)}</td><td><strong>{r.EventId}</strong></td><td>{Encode(r.SeverityDisplay)}</td>");
            string srcInfo = string.IsNullOrWhiteSpace(r.RuleTitleDisplay) || r.RuleTitleDisplay == "-"
                ? r.ProviderName
                : $"{r.ProviderName} ({r.RuleTitleDisplay})";
            sb.AppendLine($"<td>{Encode(srcInfo)}</td><td>{Encode(r.SummaryLine)}</td></tr>");
        }
        sb.AppendLine("</tbody></table></div>");
        sb.AppendLine("<div class=\"footer\">by ㄚ龍ㄟ唉製作 ｜ Windows 事件紀錄智慧分析工具 (WinEventAnalyzer)</div>");
        sb.AppendLine("</div></body></html>");

        await File.WriteAllTextAsync(filePath, sb.ToString(), new UTF8Encoding(false), cancellationToken);
    }

    private static void AppendCard(StringBuilder sb, string label, string val, string cls)
    {
        sb.AppendLine($"<div class=\"card\"><div class=\"label\">{Encode(label)}</div><div class=\"val {cls}\">{Encode(val)}</div></div>");
    }

    private static string Encode(string? text) => WebUtility.HtmlEncode(text ?? string.Empty);

    /// <summary>
    /// 同時防禦 CSV 欄位分隔破壞與 Excel 公式注入 / DDE 指令注入 (CWE-1236)。
    /// </summary>
    public static string EscapeCsv(string? val)
    {
        if (string.IsNullOrEmpty(val))
            return string.Empty;

        string sanitized = NeutralizeFormulaInjection(val);

        if (sanitized.Contains(',') || sanitized.Contains('"') || sanitized.Contains('\n') || sanitized.Contains('\r'))
            return $"\"{sanitized.Replace("\"", "\"\"")}\"";

        return sanitized;
    }

    private static string NeutralizeFormulaInjection(string val)
    {
        if (val == "-")
            return val;

        string trimmedStart = val.TrimStart(' ');
        if (trimmedStart.Length == 0)
            return val;

        char first = trimmedStart[0];
        bool isDangerousPrefix = first is '=' or '+' or '@' or '\t' or '\r' or '|';
        if (!isDangerousPrefix && first == '-')
        {
            // 若並非單純負數，例如 -2+3+cmd|' /C calc'!A0，亦視為潛在公式注入並予以中和
            if (!double.TryParse(trimmedStart, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out _))
            {
                isDangerousPrefix = true;
            }
        }

        return isDangerousPrefix ? "'" + val : val;
    }
}
