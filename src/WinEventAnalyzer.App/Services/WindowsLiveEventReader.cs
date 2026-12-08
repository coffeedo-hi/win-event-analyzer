using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Xml;
using System.Xml.Linq;
using WinEventAnalyzer.Core.Importers;
using WinEventAnalyzer.Core.Models;
using WinEventAnalyzer.Core.Services;

namespace WinEventAnalyzer.App.Services;

/// <summary>
/// 封裝 Windows 10 / Server 原生 EventLogQuery 與 EventLogReader：
/// 1. 直接讀取本機 Windows 事件通道（由新到舊、支援 ISO-8601 UTC XPath 時間區間查詢與取消保留）。
/// 2. 原生讀取單一或多個匯入之 .evtx 事件紀錄檔。
/// </summary>
public sealed class WindowsLiveEventReader
{
    public async Task<BatchImportResult> ReadLocalChannelsAsync(
        IReadOnlyList<string> channelNames,
        DateTime? sinceLocalTime,
        int maxEventsPerChannel,
        IProgress<ScanProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var allRecords = new List<NormalizedEventRecord>();
        var warnings = new List<string>();
        bool cancelled = false;

        string xpath = BuildXPathTimeQuery(sinceLocalTime);

        await Task.Run(() =>
        {
            foreach (var channel in channelNames)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    cancelled = true;
                    break;
                }

                progress?.Report(new ScanProgress(
                    channel,
                    allRecords.Count,
                    $"正在搜尋本機通道 [{channel}]... (累計 {allRecords.Count:N0} 筆)"));

                try
                {
                    var query = new EventLogQuery(channel, PathType.LogName, xpath)
                    {
                        ReverseDirection = true, // 優先讀取最新發生的事件紀錄
                        TolerateQueryErrors = true
                    };

                    using var reader = new EventLogReader(query);
                    int channelCount = 0;

                    while (true)
                    {
                        if (cancellationToken.IsCancellationRequested)
                        {
                            cancelled = true;
                            break;
                        }

                        if (maxEventsPerChannel > 0 && channelCount >= maxEventsPerChannel)
                        {
                            break;
                        }

                        using EventRecord? record = reader.ReadEvent();
                        if (record is null)
                            break;

                        var normalized = ConvertEventRecord(record, sourceOrigin: $"本機通道: {channel}", fallbackChannel: channel);
                        if (normalized is not null)
                        {
                            allRecords.Add(normalized);
                            channelCount++;

                            if (allRecords.Count % 150 == 0)
                            {
                                progress?.Report(new ScanProgress(
                                    channel,
                                    allRecords.Count,
                                    $"正在讀取本機 [{channel}]：本通道 {channelCount:N0} 筆 / 總計 {allRecords.Count:N0} 筆..."));
                            }
                        }
                    }
                }
                catch (UnauthorizedAccessException)
                {
                    warnings.Add($"通道 [{channel}] 存取被拒：讀取安全性紀錄需系統管理員權限（請點擊視窗上方「以系統管理員身分重啟」）。");
                }
                catch (EventLogNotFoundException)
                {
                    warnings.Add($"本機未發現通道 [{channel}]（可能未安裝對應的伺服器角色或服務），已自動略過。");
                }
                catch (EventLogException ex)
                {
                    warnings.Add($"讀取本機通道 [{channel}] 發生限制：{ex.Message}");
                }
                catch (Exception ex)
                {
                    warnings.Add($"讀取本機通道 [{channel}] 發生例外：{ex.Message}");
                }
            }
        }, CancellationToken.None).ConfigureAwait(false);

        return new BatchImportResult(allRecords, cancelled, warnings);
    }

    public async Task<BatchImportResult> ReadEvtxFileAsync(
        string evtxFilePath,
        int maxEvents,
        IProgress<ScanProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var records = new List<NormalizedEventRecord>();
        var warnings = new List<string>();
        bool cancelled = false;
        string fileName = Path.GetFileName(evtxFilePath);
        string fallbackChannel = XmlEventImporter.GuessChannelFromFileName(fileName);

        await Task.Run(() =>
        {
            try
            {
                var query = new EventLogQuery(evtxFilePath, PathType.FilePath, "*")
                {
                    ReverseDirection = true,
                    TolerateQueryErrors = true
                };

                using var reader = new EventLogReader(query);
                while (true)
                {
                    if (cancellationToken.IsCancellationRequested)
                    {
                        cancelled = true;
                        break;
                    }

                    if (maxEvents > 0 && records.Count >= maxEvents)
                    {
                        break;
                    }

                    using EventRecord? record = reader.ReadEvent();
                    if (record is null)
                        break;

                    var normalized = ConvertEventRecord(record, sourceOrigin: $"匯入 EVTX: {fileName}", fallbackChannel: fallbackChannel);
                    if (normalized is not null)
                    {
                        records.Add(normalized);
                        if (records.Count % 200 == 0)
                        {
                            progress?.Report(new ScanProgress(
                                fileName,
                                records.Count,
                                $"正在讀取 EVTX [{fileName}]，已載入 {records.Count:N0} 筆..."));
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                warnings.Add($"讀取 EVTX 檔案 [{fileName}] 時發生錯誤：{ex.Message}");
            }
        }, CancellationToken.None).ConfigureAwait(false);

        return new BatchImportResult(records, cancelled, warnings);
    }

    private static NormalizedEventRecord? ConvertEventRecord(EventRecord record, string sourceOrigin, string fallbackChannel)
    {
        string? formattedDescription = null;
        try
        {
            formattedDescription = record.FormatDescription();
        }
        catch
        {
            // 當匯入其他主機的 .evtx 而本機缺少該軟體 Event Message DLL 時，自動退回使用 XML EventData 解析
        }

        try
        {
            string rawXml = record.ToXml();
            if (!string.IsNullOrWhiteSpace(rawXml))
            {
                var el = EventXmlParserHelper.SafeParseXmlElement(rawXml);
                var parsed = EventXmlParserHelper.ParseSingleEventElement(
                    el,
                    sourceOrigin: sourceOrigin,
                    overrideMessage: formattedDescription,
                    fallbackChannel: record.LogName ?? fallbackChannel);

                if (parsed is not null)
                    return parsed;
            }
        }
        catch
        {
            // 若 XML 解析異常則使用屬性直接建立
        }

        string kwText = string.Empty;
        try
        {
            kwText = string.Join(", ", record.KeywordsDisplayNames ?? Enumerable.Empty<string>());
        }
        catch
        {
            // Ignore missing keyword metadata provider
        }

        string levelDisplay = string.Empty;
        try
        {
            levelDisplay = record.LevelDisplayName ?? string.Empty;
        }
        catch
        {
            // Ignore missing level display metadata
        }

        return new NormalizedEventRecord
        {
            RecordId = record.RecordId ?? 0,
            TimeCreated = record.TimeCreated?.ToLocalTime() ?? DateTime.MinValue,
            Channel = string.IsNullOrWhiteSpace(record.LogName) ? fallbackChannel : record.LogName,
            EventId = record.Id,
            Severity = SeverityExtensions.ParseFromLevelAndKeywords(record.Level, levelDisplay, kwText),
            ProviderName = record.ProviderName ?? string.Empty,
            MachineName = record.MachineName ?? string.Empty,
            Message = formattedDescription ?? BuildFallbackPropertiesText(record),
            SourceOrigin = sourceOrigin
        };
    }

    private static string BuildFallbackPropertiesText(EventRecord record)
    {
        try
        {
            if (record.Properties is { Count: > 0 })
            {
                return string.Join(" | ", record.Properties.Select(p => p.Value?.ToString()).Where(s => !string.IsNullOrWhiteSpace(s)));
            }
        }
        catch
        {
            // Ignore property access errors
        }
        return string.Empty;
    }

    private static string BuildXPathTimeQuery(DateTime? sinceLocalTime)
    {
        if (!sinceLocalTime.HasValue)
            return "*";

        string utcIso = XmlConvert.ToString(sinceLocalTime.Value.ToUniversalTime(), XmlDateTimeSerializationMode.Utc);
        return $"*[System[TimeCreated[@SystemTime >= '{utcIso}']]]";
    }
}
