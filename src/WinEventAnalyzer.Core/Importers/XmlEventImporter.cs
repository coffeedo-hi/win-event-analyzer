using System.Xml;
using System.Xml.Linq;
using WinEventAnalyzer.Core.Models;
using WinEventAnalyzer.Core.Services;

namespace WinEventAnalyzer.Core.Importers;

public sealed record BatchImportResult(
    IReadOnlyList<NormalizedEventRecord> Records,
    bool WasCancelled,
    IReadOnlyList<string> Warnings);

/// <summary>
/// 支援串流讀取 Windows 事件檢視器匯出的 .xml 事件檔，並在取消時保留已解析的部分紀錄。
/// </summary>
public sealed class XmlEventImporter
{
    public const int MaxImportRecords = 200_000;
    private const long MaxDocumentCharacters = 268_435_456L; // 256M 字元安全上限

    public async Task<BatchImportResult> ImportAsync(
        string filePath,
        IProgress<ScanProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var records = new List<NormalizedEventRecord>();
        var warnings = new List<string>();
        bool cancelled = false;
        string fileName = Path.GetFileName(filePath);
        string fallbackChannel = GuessChannelFromFileName(fileName);

        try
        {
            await Task.Run(() =>
            {
                var settings = new XmlReaderSettings
                {
                    ConformanceLevel = ConformanceLevel.Fragment,
                    IgnoreComments = true,
                    IgnoreWhitespace = true,
                    IgnoreProcessingInstructions = true,
                    DtdProcessing = DtdProcessing.Prohibit,
                    XmlResolver = null,
                    MaxCharactersFromEntities = 0,
                    MaxCharactersInDocument = MaxDocumentCharacters
                };

                using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var reader = XmlReader.Create(stream, settings);

                while (reader.Read())
                {
                    if (cancellationToken.IsCancellationRequested)
                    {
                        cancelled = true;
                        break;
                    }

                    if (records.Count >= MaxImportRecords)
                    {
                        warnings.Add($"XML 檔案 [{fileName}] 超過單檔安全筆數上限 ({MaxImportRecords:N0} 筆)，已自動截斷保護系統記憶體。");
                        break;
                    }

                    if (reader.NodeType == XmlNodeType.Element && reader.LocalName == "Event")
                    {
                        using var subReader = reader.ReadSubtree();
                        var eventEl = XElement.Load(subReader);
                        var parsed = EventXmlParserHelper.ParseSingleEventElement(
                            eventEl,
                            sourceOrigin: $"匯入 XML: {fileName}",
                            fallbackChannel: fallbackChannel);

                        if (parsed is not null)
                        {
                            records.Add(parsed);
                            if (records.Count % 200 == 0)
                            {
                                progress?.Report(new ScanProgress(
                                    fileName,
                                    records.Count,
                                    $"正在解析 XML [{fileName}]，已載入 {records.Count:N0} 筆..."));
                            }
                        }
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
            warnings.Add($"解析 XML 檔案 [{fileName}] 時發生錯誤：{ex.Message}");
        }

        progress?.Report(new ScanProgress(
            fileName,
            records.Count,
            cancelled
                ? $"已取消解析 [{fileName}]（已保留 {records.Count:N0} 筆紀錄）"
                : $"已完成匯入 [{fileName}]（共 {records.Count:N0} 筆紀錄）"));

        return new BatchImportResult(records, cancelled, warnings);
    }

    public static string GuessChannelFromFileName(string fileName)
    {
        if (fileName.Contains("sec", StringComparison.OrdinalIgnoreCase) || fileName.Contains("安全", StringComparison.OrdinalIgnoreCase))
            return "Security";
        if (fileName.Contains("sys", StringComparison.OrdinalIgnoreCase) || fileName.Contains("系統", StringComparison.OrdinalIgnoreCase))
            return "System";
        if (fileName.Contains("setup", StringComparison.OrdinalIgnoreCase) || fileName.Contains("安裝", StringComparison.OrdinalIgnoreCase))
            return "Setup";
        if (fileName.Contains("dns", StringComparison.OrdinalIgnoreCase))
            return "DNS Server";
        if (fileName.Contains("ad", StringComparison.OrdinalIgnoreCase) || fileName.Contains("directory", StringComparison.OrdinalIgnoreCase))
            return "Directory Service";
        if (fileName.Contains("rdp", StringComparison.OrdinalIgnoreCase) || fileName.Contains("terminal", StringComparison.OrdinalIgnoreCase))
            return "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";
        return "Application";
    }
}
