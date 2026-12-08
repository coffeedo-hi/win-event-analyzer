using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using WinEventAnalyzer.Core.Models;

namespace WinEventAnalyzer.Core.Services;

/// <summary>
/// 解析標準 Windows Event XML (<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">)，
/// 自動提取安全性登入欄位 (帳號、來源 IP、LogonType) 與關鍵稽核旗標 (0x8010000000000000 = Audit Failure)。
/// </summary>
public static class EventXmlParserHelper
{
    public const long MaxSingleEventXmlChars = 1_048_576; // 單筆事件 XML 最大 1 MB 上限 (防禦 XML Bomb)
    private const ulong AuditFailureKeywordMask = 0x0010000000000000UL;
    private const ulong AuditSuccessKeywordMask = 0x0020000000000000UL;

    /// <summary>
    /// 使用強制禁用 DTD 與外部實體 (XXE 防護) 且限制最大長度的 XmlReader 安全解析單一事件 XML。
    /// </summary>
    public static XElement SafeParseXmlElement(string rawXml)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersFromEntities = 0,
            MaxCharactersInDocument = MaxSingleEventXmlChars,
            IgnoreComments = true,
            IgnoreProcessingInstructions = true
        };

        using var sr = new StringReader(rawXml);
        using var xr = XmlReader.Create(sr, settings);
        return XElement.Load(xr);
    }

    public static NormalizedEventRecord? ParseSingleEventElement(
        XElement eventEl,
        string sourceOrigin,
        string? overrideMessage = null,
        string? fallbackChannel = null)
    {
        var sysEl = eventEl.Elements().FirstOrDefault(e => e.Name.LocalName == "System");
        if (sysEl is null)
            return null;

        int eventId = ParseInt(GetChildValue(sysEl, "EventID"));
        long recordId = ParseLong(GetChildValue(sysEl, "EventRecordID"));
        int? levelNum = ParseNullableInt(GetChildValue(sysEl, "Level"));
        string keywordsRaw = GetChildValue(sysEl, "Keywords") ?? string.Empty;
        string channel = GetChildValue(sysEl, "Channel");
        if (string.IsNullOrWhiteSpace(channel))
            channel = fallbackChannel ?? "Application";

        string machine = GetChildValue(sysEl, "Computer") ?? string.Empty;
        var providerEl = sysEl.Elements().FirstOrDefault(e => e.Name.LocalName == "Provider");
        string provider = providerEl?.Attribute("Name")?.Value
                          ?? providerEl?.Attribute("Guid")?.Value
                          ?? string.Empty;

        var timeEl = sysEl.Elements().FirstOrDefault(e => e.Name.LocalName == "TimeCreated");
        DateTime timeCreated = ParseDateTime(timeEl?.Attribute("SystemTime")?.Value);

        var secEl = sysEl.Elements().FirstOrDefault(e => e.Name.LocalName == "Security");
        string userIdAttr = secEl?.Attribute("UserID")?.Value ?? string.Empty;

        // 解析 RenderingInfo (若有匯出完整本地化字串)
        var renderEl = eventEl.Elements().FirstOrDefault(e => e.Name.LocalName == "RenderingInfo");
        string? renderedMsg = renderEl is not null ? GetChildValue(renderEl, "Message") : null;
        string? renderedLevel = renderEl is not null ? GetChildValue(renderEl, "Level") : null;
        string? renderedTask = renderEl is not null ? GetChildValue(renderEl, "Task") : null;
        string? renderedKeywords = renderEl is not null
            ? string.Join(", ", renderEl.Elements().FirstOrDefault(e => e.Name.LocalName == "Keywords")?.Elements().Select(k => k.Value) ?? Enumerable.Empty<string>())
            : null;

        // 解析 Keywords 十六進位遮罩 (Windows Security Log 預設 Level=0，靠 Keywords 判斷稽核成功/失敗)
        string combinedKeywords = $"{keywordsRaw} {renderedKeywords}".Trim();
        if (TryParseHexUlong(keywordsRaw, out ulong kwMask))
        {
            if ((kwMask & AuditFailureKeywordMask) != 0)
                combinedKeywords += " Audit Failure";
            else if ((kwMask & AuditSuccessKeywordMask) != 0)
                combinedKeywords += " Audit Success";
        }

        // 解析 EventData / UserData 鍵值對
        var dataDict = ExtractEventDataDictionary(eventEl);

        string account = FirstNonEmpty(
            GetDictValue(dataDict, "TargetUserName"),
            GetDictValue(dataDict, "Account"),
            GetDictValue(dataDict, "User"),
            GetDictValue(dataDict, "SubjectUserName"),
            userIdAttr);

        string sourceIp = FirstNonEmpty(
            GetDictValue(dataDict, "IpAddress"),
            GetDictValue(dataDict, "SourceNetworkAddress"),
            GetDictValue(dataDict, "ClientAddress"),
            GetDictValue(dataDict, "Address"),
            GetDictValue(dataDict, "CallerComputerName"),
            GetDictValue(dataDict, "WorkstationName"),
            GetDictValue(dataDict, "Workstation"));

        string logonType = GetDictValue(dataDict, "LogonType");

        string finalMessage = !string.IsNullOrWhiteSpace(overrideMessage)
            ? overrideMessage!
            : !string.IsNullOrWhiteSpace(renderedMsg)
                ? renderedMsg!
                : BuildSyntheticMessageFromData(dataDict);

        var severity = SeverityExtensions.ParseFromLevelAndKeywords(levelNum, renderedLevel, combinedKeywords);

        return new NormalizedEventRecord
        {
            RecordId = recordId,
            TimeCreated = timeCreated,
            Channel = channel,
            EventId = eventId,
            Severity = severity,
            ProviderName = provider,
            MachineName = machine,
            TaskCategory = renderedTask ?? GetChildValue(sysEl, "Task") ?? string.Empty,
            AccountName = account,
            SourceIp = sourceIp,
            LogonType = logonType,
            Message = finalMessage,
            RawXml = eventEl.ToString(SaveOptions.DisableFormatting),
            SourceOrigin = sourceOrigin,
            EventData = dataDict
        };
    }

    public static Dictionary<string, string> ExtractEventDataDictionary(XElement eventEl)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        var eventDataEl = eventEl.Elements().FirstOrDefault(e => e.Name.LocalName == "EventData");
        if (eventDataEl is not null)
        {
            int idx = 0;
            foreach (var dataEl in eventDataEl.Elements())
            {
                idx++;
                string key = dataEl.Attribute("Name")?.Value ?? $"Data{idx}";
                string val = (dataEl.Value ?? string.Empty).Trim();
                if (!string.IsNullOrEmpty(val))
                {
                    dict[key] = val;
                }
            }
        }

        var userDataEl = eventEl.Elements().FirstOrDefault(e => e.Name.LocalName == "UserData");
        if (userDataEl is not null)
        {
            foreach (var leaf in userDataEl.Descendants().Where(x => !x.HasElements))
            {
                string val = (leaf.Value ?? string.Empty).Trim();
                if (!string.IsNullOrEmpty(val) && !dict.ContainsKey(leaf.Name.LocalName))
                {
                    dict[leaf.Name.LocalName] = val;
                }
            }
        }

        return dict;
    }

    private static string BuildSyntheticMessageFromData(Dictionary<string, string> dataDict)
    {
        if (dataDict.Count == 0)
            return string.Empty;

        return string.Join(" | ", dataDict.Select(kv => $"{kv.Key}: {kv.Value}"));
    }

    private static string GetChildValue(XElement parent, string localName) =>
        parent.Elements().FirstOrDefault(e => e.Name.LocalName == localName)?.Value?.Trim() ?? string.Empty;

    private static string GetDictValue(Dictionary<string, string> dict, string key) =>
        dict.TryGetValue(key, out var val) ? val : string.Empty;

    private static string FirstNonEmpty(params string?[] candidates)
    {
        foreach (var c in candidates)
        {
            if (!string.IsNullOrWhiteSpace(c) && c != "-" && c != "::1" && c != "127.0.0.1")
                return c.Trim();
        }
        foreach (var c in candidates)
        {
            if (!string.IsNullOrWhiteSpace(c) && c != "-")
                return c.Trim();
        }
        return string.Empty;
    }

    private static int ParseInt(string? s) => int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out int v) ? v : 0;
    private static long ParseLong(string? s) => long.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out long v) ? v : 0L;
    private static int? ParseNullableInt(string? s) => int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out int v) ? v : null;

    private static DateTime ParseDateTime(string? s)
    {
        if (string.IsNullOrWhiteSpace(s))
            return DateTime.MinValue;
        if (DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var dt))
            return dt.ToLocalTime();
        if (DateTime.TryParse(s, out dt))
            return dt;
        return DateTime.MinValue;
    }

    private static bool TryParseHexUlong(string? s, out ulong value)
    {
        value = 0;
        if (string.IsNullOrWhiteSpace(s))
            return false;
        var trimmed = s.Trim();
        if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            trimmed = trimmed[2..];
        return ulong.TryParse(trimmed, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value);
    }
}
