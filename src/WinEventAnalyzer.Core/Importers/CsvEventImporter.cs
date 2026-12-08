using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using WinEventAnalyzer.Core.Models;

namespace WinEventAnalyzer.Core.Importers;

/// <summary>
/// 支援匯入 Windows 事件檢視器或 PowerShell Get-WinEvent | Export-Csv 產出的 .csv 紀錄檔（含引號內多行訊息與中英文欄位識別）。
/// </summary>
public sealed class CsvEventImporter
{
    public const int MaxImportRecords = 200_000;
    public const int MaxCellChars = 131_072; // 單一儲存格上限 128K 字元，防禦惡意未閉合引號 OOM
    public const int MaxColumnsPerRow = 64;
    private const int MaxRegexInspectLength = 16_384;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(100);

    private static readonly Regex IpRegex = new(@"\b(?:\d{1,3}\.){3}\d{1,3}\b", RegexOptions.Compiled, RegexTimeout);
    private static readonly Regex AccountRegex = new(@"(?:Account Name|帳戶名稱|帳號名稱|TargetUserName)\s*[:：]\s*([^\r\n\t,;]{1,128})", RegexOptions.IgnoreCase | RegexOptions.Compiled, RegexTimeout);
    private static readonly Regex LogonTypeRegex = new(@"(?:Logon Type|登入類型|LogonType)\s*[:：]\s*(\d{1,3})", RegexOptions.IgnoreCase | RegexOptions.Compiled, RegexTimeout);

    public async Task<BatchImportResult> ImportAsync(
        string filePath,
        IProgress<ScanProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var records = new List<NormalizedEventRecord>();
        var warnings = new List<string>();
        bool cancelled = false;
        string fileName = Path.GetFileName(filePath);
        string fallbackChannel = XmlEventImporter.GuessChannelFromFileName(fileName);

        try
        {
            await Task.Run(() =>
            {
                using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);

                List<string>? headers = null;
                int colLevel = -1, colTime = -1, colSource = -1, colEventId = -1, colTask = -1, colMessage = -1, colChannel = -1, colMachine = -1, colKeywords = -1;
                long rowIdx = 0;

                foreach (var row in ReadCsvRows(reader))
                {
                    if (cancellationToken.IsCancellationRequested)
                    {
                        cancelled = true;
                        break;
                    }

                    if (records.Count >= MaxImportRecords)
                    {
                        warnings.Add($"CSV 檔案 [{fileName}] 超過單檔安全筆數上限 ({MaxImportRecords:N0} 筆)，已自動截斷保護系統記憶體。");
                        break;
                    }

                    // 跳過 PowerShell #TYPE 標頭列
                    if (row.Count == 1 && row[0].StartsWith("#TYPE", StringComparison.OrdinalIgnoreCase))
                        continue;

                    if (headers is null)
                    {
                        headers = row.Select(h => h.Trim()).ToList();
                        colLevel = FindColumn(headers, "Level", "LevelDisplayName", "等級", "層級", "EntryType");
                        colKeywords = FindColumn(headers, "Keywords", "KeywordsDisplayNames", "關鍵字");
                        colTime = FindColumn(headers, "Date and Time", "TimeCreated", "TimeGenerated", "日期和時間", "時間", "Date");
                        colSource = FindColumn(headers, "Source", "ProviderName", "來源", "Provider");
                        colEventId = FindColumn(headers, "Event ID", "Id", "EventID", "InstanceId", "事件識別碼");
                        colTask = FindColumn(headers, "Task Category", "TaskDisplayName", "工作類別", "Category");
                        colChannel = FindColumn(headers, "LogName", "ContainerLog", "Channel", "記錄檔名稱", "通道");
                        colMachine = FindColumn(headers, "MachineName", "Computer", "電腦");
                        colMessage = FindColumn(headers, "Message", "訊息", "Description", "描述");
                        continue;
                    }

                    if (row.All(string.IsNullOrWhiteSpace))
                        continue;

                    rowIdx++;
                    string levelStr = GetCell(row, colLevel);
                    string kwStr = GetCell(row, colKeywords);
                    string timeStr = GetCell(row, colTime);
                    string sourceStr = GetCell(row, colSource);
                    string idStr = GetCell(row, colEventId);
                    string taskStr = GetCell(row, colTask);
                    string channelStr = GetCell(row, colChannel);
                    string machineStr = GetCell(row, colMachine);
                    string msgStr = colMessage >= 0
                        ? GetCell(row, colMessage)
                        : (row.Count > 5 ? row[^1] : string.Empty);

                    int.TryParse(idStr.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int eventId);
                    DateTime.TryParse(timeStr.Trim(), out DateTime parsedTime);

                    var severity = SeverityExtensions.ParseFromLevelAndKeywords(
                        int.TryParse(levelStr, out int lvNum) ? lvNum : null,
                        levelStr,
                        $"{kwStr} {levelStr}");

                    // 從訊息文字安全提取 IP、帳號、LogonType（限制檢查長度與 Regex Timeout 防禦 ReDoS）
                    string inspectSlice = msgStr.Length > MaxRegexInspectLength
                        ? msgStr[..MaxRegexInspectLength]
                        : msgStr;

                    string extractedIp = SafeRegexExtract(IpRegex, inspectSlice, groupIndex: 0);
                    string extractedAcc = SafeRegexExtract(AccountRegex, inspectSlice, groupIndex: 1);
                    string extractedLogonType = SafeRegexExtract(LogonTypeRegex, inspectSlice, groupIndex: 1);

                    records.Add(new NormalizedEventRecord
                    {
                        RecordId = rowIdx,
                        TimeCreated = parsedTime,
                        Channel = string.IsNullOrWhiteSpace(channelStr) ? fallbackChannel : channelStr.Trim(),
                        EventId = eventId,
                        Severity = severity,
                        ProviderName = sourceStr.Trim(),
                        MachineName = machineStr.Trim(),
                        TaskCategory = taskStr.Trim(),
                        AccountName = extractedAcc,
                        SourceIp = extractedIp,
                        LogonType = extractedLogonType,
                        Message = msgStr.Trim(),
                        SourceOrigin = $"匯入 CSV: {fileName}"
                    });

                    if (records.Count % 250 == 0)
                    {
                        progress?.Report(new ScanProgress(
                            fileName,
                            records.Count,
                            $"正在解析 CSV [{fileName}]，已載入 {records.Count:N0} 筆..."));
                    }
                }
            }, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            cancelled = true;
        }
        catch (Exception ex)
        {
            warnings.Add($"解析 CSV 檔案 [{fileName}] 時發生錯誤：{ex.Message}");
        }

        progress?.Report(new ScanProgress(
            fileName,
            records.Count,
            cancelled
                ? $"已取消解析 [{fileName}]（已保留 {records.Count:N0} 筆紀錄）"
                : $"已完成匯入 [{fileName}]（共 {records.Count:N0} 筆紀錄）"));

        return new BatchImportResult(records, cancelled, warnings);
    }

    private static string SafeRegexExtract(Regex regex, string input, int groupIndex)
    {
        if (string.IsNullOrEmpty(input))
            return string.Empty;

        try
        {
            var m = regex.Match(input);
            return m.Success && groupIndex < m.Groups.Count ? m.Groups[groupIndex].Value.Trim() : string.Empty;
        }
        catch (RegexMatchTimeoutException)
        {
            return string.Empty;
        }
    }

    private static int FindColumn(IReadOnlyList<string> headers, params string[] names)
    {
        for (int i = 0; i < headers.Count; i++)
        {
            var h = headers[i].Trim('\uFEFF', '"', ' ');
            foreach (var candidate in names)
            {
                if (h.Equals(candidate, StringComparison.OrdinalIgnoreCase))
                    return i;
            }
        }
        return -1;
    }

    private static string GetCell(IReadOnlyList<string> row, int index) =>
        index >= 0 && index < row.Count ? row[index] : string.Empty;

    private static IEnumerable<List<string>> ReadCsvRows(TextReader reader)
    {
        var row = new List<string>();
        var cell = new StringBuilder();
        bool inQuotes = false;

        static void AppendBounded(StringBuilder sb, char ch)
        {
            if (sb.Length < MaxCellChars)
            {
                sb.Append(ch);
            }
        }

        static void AddColumnBounded(List<string> targetRow, StringBuilder sb)
        {
            if (targetRow.Count < MaxColumnsPerRow)
            {
                targetRow.Add(sb.ToString());
            }
            sb.Clear();
        }

        int ch;
        while ((ch = reader.Read()) != -1)
        {
            char c = (char)ch;
            if (inQuotes)
            {
                if (c == '"')
                {
                    if (reader.Peek() == '"')
                    {
                        reader.Read();
                        AppendBounded(cell, '"');
                    }
                    else
                    {
                        inQuotes = false;
                    }
                }
                else
                {
                    AppendBounded(cell, c);
                }
            }
            else
            {
                if (c == '"')
                {
                    inQuotes = true;
                }
                else if (c == ',')
                {
                    AddColumnBounded(row, cell);
                }
                else if (c == '\r')
                {
                    if (reader.Peek() == '\n')
                        reader.Read();
                    AddColumnBounded(row, cell);
                    yield return row;
                    row = new List<string>();
                }
                else if (c == '\n')
                {
                    AddColumnBounded(row, cell);
                    yield return row;
                    row = new List<string>();
                }
                else
                {
                    AppendBounded(cell, c);
                }
            }
        }

        if (cell.Length > 0 || row.Count > 0)
        {
            AddColumnBounded(row, cell);
            yield return row;
        }
    }
}
