using System.Text;
using WinEventAnalyzer.Core.Exporters;
using WinEventAnalyzer.Core.Importers;
using WinEventAnalyzer.Core.Models;
using WinEventAnalyzer.Core.Rules;
using WinEventAnalyzer.Core.Services;

namespace WinEventAnalyzer.Tests;

internal static class Program
{
    private static int _passed;
    private static int _failed;

    private static async Task<int> Main()
    {
        Console.WriteLine("=== WinEventAnalyzer 自動化測試套件 ===");

        await RunTestAsync("1. 雙模式預設通道與規則差異測試 (Windows 一般系統 vs Windows Server)", TestProfileModesAsync);
        await RunTestAsync("2. XML 匯入與十六進位稽核遮罩解析測試 (4625/1102/41/4740)", TestXmlImporterAndAuditMaskAsync);
        await RunTestAsync("3. CSV 多行引號與中英文標題匯入測試", TestCsvImporterAsync);
        await RunTestAsync("4. 暴力破解偵測與 Server RDP / 一般桌面崩潰關聯分析測試", TestSmartAnalysisCorrelationAsync);
        await RunTestAsync("5. 取消分析 (CancellationToken) 中途停止並保留已讀紀錄測試", TestCancellationPartialRetentionAsync);
        await RunTestAsync("6. 多維度即時篩選器測試", TestMultiDimensionalFilterAsync);
        await RunTestAsync("7. HTML 視覺化報告與 UTF-8 BOM CSV 匯出驗證", TestReportExportersAsync);
        await RunTestAsync("8. 自訂 app.ico 多解析度二進位結構驗證", TestCustomIconBinaryHeaderAsync);
        await RunTestAsync("9. 專案內附 samples 範例檔 (Server XML + Win10 CSV) 端到端分析驗證", TestBundledSampleFilesAsync);
        await RunTestAsync("10. [資安測試] CSV 公式注入 / DDE 指令注入防護驗證 (CWE-1236)", TestCsvFormulaInjectionDefenseAsync);
        await RunTestAsync("11. [資安測試] XML XXE 外部實體與 DTD 炸彈阻擋驗證 (CWE-611 / CWE-776)", TestXmlXxeAndDtdDefenseAsync);
        await RunTestAsync("12. [資安測試] CSV 惡意未閉合引號記憶體上限保護驗證 (CWE-400)", TestCsvUnboundedQuoteProtectionAsync);
        await RunTestAsync("13. [資安測試] 系統裝置保留路徑阻擋與 HTML 嚴格 CSP 標頭驗證", TestFileValidatorAndHtmlCspAsync);

        Console.WriteLine($"=== 測試結果：通過 {_passed} 項，失敗 {_failed} 項 ===");
        return _failed == 0 ? 0 : 1;
    }

    private static async Task RunTestAsync(string name, Func<Task> test)
    {
        try
        {
            await test();
            _passed++;
            Console.WriteLine($"[PASS] {name}");
        }
        catch (Exception ex)
        {
            _failed++;
            Console.WriteLine($"[FAIL] {name} -> {ex.Message}");
        }
    }

    private static Task TestProfileModesAsync()
    {
        var clientChannels = SystemProfilePresets.GetChannelsForMode(SystemProfileMode.WindowsWorkstation);
        var serverChannels = SystemProfilePresets.GetChannelsForMode(SystemProfileMode.WindowsServer);

        Assert(clientChannels.Count == 4, "一般 Windows 模式應預設 4 大核心通道 (Application/Security/System/Setup)");
        Assert(serverChannels.Count > clientChannels.Count, "Windows Server 模式應包含額外伺服器專屬通道 (RDP/AD/DNS)");

        // Event 4740 (AD 帳號鎖定) 僅於 Server 模式啟用專屬高風險規則
        var lockoutEvent = new NormalizedEventRecord
        {
            EventId = 4740,
            Channel = "Security",
            Severity = EventSeverity.AuditSuccess,
            AccountName = "corp_admin"
        };

        var clientMatch = EventRuleCatalog.MatchRule(lockoutEvent, SystemProfileMode.WindowsWorkstation);
        var serverMatch = EventRuleCatalog.MatchRule(lockoutEvent, SystemProfileMode.WindowsServer);

        Assert(clientMatch is null, "一般模式不應套用 ServerOnly 之 AD 4740 規則");
        Assert(serverMatch is not null && serverMatch.Risk == RiskLevel.High, "Server 模式必須將 Event 4740 標示為高風險規則");
        return Task.CompletedTask;
    }

    private static async Task TestXmlImporterAndAuditMaskAsync()
    {
        string tempXml = Path.Combine(Path.GetTempPath(), $"test_events_{Guid.NewGuid():N}.xml");
        try
        {
            string xmlContent = """
                <Events>
                  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                    <System>
                      <Provider Name="Microsoft-Windows-Security-Auditing" />
                      <EventID>4625</EventID>
                      <Level>0</Level>
                      <Keywords>0x8010000000000000</Keywords>
                      <TimeCreated SystemTime="2026-12-07T10:15:30.000Z" />
                      <EventRecordID>101</EventRecordID>
                      <Channel>Security</Channel>
                      <Computer>SRV-DC01.corp.local</Computer>
                    </System>
                    <EventData>
                      <Data Name="TargetUserName">administrator</Data>
                      <Data Name="LogonType">10</Data>
                      <Data Name="IpAddress">203.0.113.55</Data>
                    </EventData>
                  </Event>
                  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                    <System>
                      <Provider Name="Microsoft-Windows-Kernel-Power" />
                      <EventID>41</EventID>
                      <Level>1</Level>
                      <TimeCreated SystemTime="2026-12-07T11:00:00.000Z" />
                      <EventRecordID>102</EventRecordID>
                      <Channel>System</Channel>
                      <Computer>WIN10-PC01</Computer>
                    </System>
                  </Event>
                </Events>
                """;
            await File.WriteAllTextAsync(tempXml, xmlContent, Encoding.UTF8);

            var importer = new XmlEventImporter();
            var res = await importer.ImportAsync(tempXml);

            Assert(!res.WasCancelled && res.Records.Count == 2, "應成功解析 2 筆 XML 事件");
            Assert(res.Records[0].Severity == EventSeverity.AuditFailure, "0x8010000000000000 必須正確識別為 AuditFailure");
            Assert(res.Records[0].AccountName == "administrator", "應提取 TargetUserName");
            Assert(res.Records[0].SourceIp == "203.0.113.55", "應提取 IpAddress");
            Assert(res.Records[0].LogonType == "10", "應提取 LogonType=10");
            Assert(res.Records[1].Severity == EventSeverity.Critical, "Level=1 應識別為 Critical");
        }
        finally
        {
            if (File.Exists(tempXml)) File.Delete(tempXml);
        }
    }

    private static async Task TestCsvImporterAsync()
    {
        string tempCsv = Path.Combine(Path.GetTempPath(), $"System_Export_{Guid.NewGuid():N}.csv");
        try
        {
            string csv = "等級,日期和時間,來源,事件識別碼,工作類別,訊息\r\n" +
                         "錯誤,2026-12-07 14:20:00,Application Error,1000,(100),\"失敗的應用程式名稱: notepad.exe\r\n失敗的模組名稱: ntdll.dll\"\r\n" +
                         "稽核失敗,2026-12-07 14:22:00,Microsoft-Windows-Security-Auditing,4625,登入,\"帳戶名稱: backup_svc\r\n登入類型: 3\r\n來源網路位址: 192.168.1.99\"\r\n";
            await File.WriteAllTextAsync(tempCsv, csv, Encoding.UTF8);

            var importer = new CsvEventImporter();
            var res = await importer.ImportAsync(tempCsv);

            Assert(res.Records.Count == 2, $"CSV 應解析出 2 筆紀錄，實際為 {res.Records.Count}");
            Assert(res.Records[0].EventId == 1000 && res.Records[0].Severity == EventSeverity.Error, "第 1 筆應為 Event 1000 Error");
            Assert(res.Records[1].AccountName == "backup_svc" && res.Records[1].SourceIp == "192.168.1.99", "第 2 筆應從中文多行訊息提取帳號與 IP");
        }
        finally
        {
            if (File.Exists(tempCsv)) File.Delete(tempCsv);
        }
    }

    private static Task TestSmartAnalysisCorrelationAsync()
    {
        var sampleRecords = new List<NormalizedEventRecord>
        {
            new() { EventId = 4625, Channel = "Security", Severity = EventSeverity.AuditFailure, AccountName = "admin", SourceIp = "198.51.100.23", LogonType = "10", TimeCreated = DateTime.Now.AddMinutes(-5) },
            new() { EventId = 4625, Channel = "Security", Severity = EventSeverity.AuditFailure, AccountName = "admin", SourceIp = "198.51.100.23", LogonType = "10", TimeCreated = DateTime.Now.AddMinutes(-4) },
            new() { EventId = 4625, Channel = "Security", Severity = EventSeverity.AuditFailure, AccountName = "root", SourceIp = "198.51.100.23", LogonType = "10", TimeCreated = DateTime.Now.AddMinutes(-3) },
            new() { EventId = 1102, Channel = "Security", Severity = EventSeverity.Information, AccountName = "attacker", TimeCreated = DateTime.Now.AddMinutes(-2) },
            new() { EventId = 1000, Channel = "Application", Severity = EventSeverity.Error, ProviderName = "Application Error", TimeCreated = DateTime.Now.AddMinutes(-1) },
            new() { EventId = 1002, Channel = "Application", Severity = EventSeverity.Error, ProviderName = "Application Hang", TimeCreated = DateTime.Now }
        };

        var analyzer = new EventAnalysisService();

        var serverReport = analyzer.Analyze(sampleRecords, SystemProfileMode.WindowsServer);
        Assert(serverReport.Insights.Any(i => i.Category.Contains("Server 遠端桌面") && i.Risk == RiskLevel.High),
            "Server 模式應將多筆 LogonType=10 之 4625 識別為 RDP 遠端桌面暴力破解高風險告警");
        Assert(serverReport.Insights.Any(i => i.PrimaryEventId == 1102 && i.Risk == RiskLevel.High),
            "應偵測出 Event 1102 稽核紀錄清除高風險告警");

        var clientReport = analyzer.Analyze(sampleRecords, SystemProfileMode.WindowsWorkstation);
        Assert(clientReport.Insights.Any(i => i.Category.Contains("桌面穩定度")),
            "Windows 一般系統模式應針對多筆 1000/1002 產出桌面穩定度診斷彙整");

        return Task.CompletedTask;
    }

    private static async Task TestCancellationPartialRetentionAsync()
    {
        string tempCsv = Path.Combine(Path.GetTempPath(), $"Cancel_Test_{Guid.NewGuid():N}.csv");
        try
        {
            var sb = new StringBuilder();
            sb.AppendLine("Level,Date and Time,Source,Event ID,Task Category,Message");
            for (int i = 1; i <= 1000; i++)
            {
                sb.AppendLine($"Error,2026-12-07 12:00:00,Service Control Manager,7034,None,Service crash #{i}");
            }
            await File.WriteAllTextAsync(tempCsv, sb.ToString(), Encoding.UTF8);

            using var cts = new CancellationTokenSource();
            var progress = new SynchronousCancelAfterCountProgress(cts, cancelAtCount: 250);

            var importer = new CsvEventImporter();
            var result = await importer.ImportAsync(tempCsv, progress, cts.Token);

            Assert(result.WasCancelled, "觸發取消後 WasCancelled 應為 true");
            Assert(result.Records.Count >= 250 && result.Records.Count < 1000,
                $"取消分析後應保留已讀取的部分紀錄 (預期 250~999 筆，實際 {result.Records.Count} 筆)");
        }
        finally
        {
            if (File.Exists(tempCsv)) File.Delete(tempCsv);
        }
    }

    private static Task TestMultiDimensionalFilterAsync()
    {
        var records = new List<NormalizedEventRecord>
        {
            new() { EventId = 4625, Channel = "Security", Severity = EventSeverity.AuditFailure, Message = "Failed logon from 10.0.0.8" },
            new() { EventId = 7034, Channel = "System", Severity = EventSeverity.Error, Message = "Spooler service terminated unexpectedly" },
            new() { EventId = 2, Channel = "Setup", Severity = EventSeverity.Information, Message = "KB5034441 installed" }
        };

        var analyzer = new EventAnalysisService();
        analyzer.Analyze(records, SystemProfileMode.WindowsWorkstation);

        var filter = new EventFilterService();
        var filtered = filter.Filter(records, new EventFilterCriteria
        {
            EventIdsText = "4625, 7034",
            Keyword = "Spooler"
        });

        Assert(filtered.Count == 1 && filtered[0].EventId == 7034, "多維度篩選應精準命中 Event 7034 Spooler");
        return Task.CompletedTask;
    }

    private static async Task TestReportExportersAsync()
    {
        string htmlPath = Path.Combine(Path.GetTempPath(), $"report_{Guid.NewGuid():N}.html");
        string csvPath = Path.Combine(Path.GetTempPath(), $"report_{Guid.NewGuid():N}.csv");
        try
        {
            var records = new List<NormalizedEventRecord>
            {
                new() { EventId = 1102, Channel = "Security", Severity = EventSeverity.Warning, ProviderName = "Eventlog", Message = "稽核記錄已清除", TimeCreated = DateTime.Now }
            };
            var report = new EventAnalysisService().Analyze(records, SystemProfileMode.WindowsServer, wasCancelled: true);
            var exporter = new ReportExporter();

            await exporter.ExportToHtmlAsync(htmlPath, report, records);
            await exporter.ExportToCsvAsync(csvPath, records);

            string html = await File.ReadAllTextAsync(htmlPath, Encoding.UTF8);
            Assert(html.Contains("Windows Server 系統") && html.Contains("安全性稽核紀錄遭清除") && html.Contains("取消分析"),
                "HTML 報告應包含系統模式、智慧判讀標題與取消分析提示");

            byte[] csvBytes = await File.ReadAllBytesAsync(csvPath);
            Assert(csvBytes.Length > 3 && csvBytes[0] == 0xEF && csvBytes[1] == 0xBB && csvBytes[2] == 0xBF,
                "匯出的 CSV 必須包含 UTF-8 BOM (EF BB BF) 以支援繁體中文 Excel");
        }
        finally
        {
            if (File.Exists(htmlPath)) File.Delete(htmlPath);
            if (File.Exists(csvPath)) File.Delete(csvPath);
        }
    }

    private static Task TestCustomIconBinaryHeaderAsync()
    {
        string dir = AppContext.BaseDirectory;
        while (!string.IsNullOrEmpty(dir) && !File.Exists(Path.Combine(dir, "WinEventAnalyzer.sln")))
        {
            dir = Path.GetDirectoryName(dir)!;
        }

        string icoPath = Path.Combine(dir, "src", "WinEventAnalyzer.App", "Assets", "app.ico");
        Assert(File.Exists(icoPath), $"找不到自訂圖示檔案：{icoPath}");

        byte[] bytes = File.ReadAllBytes(icoPath);
        Assert(bytes.Length > 1000, "app.ico 檔案大小異常");
        ushort reserved = BitConverter.ToUInt16(bytes, 0);
        ushort type = BitConverter.ToUInt16(bytes, 2);
        ushort count = BitConverter.ToUInt16(bytes, 4);
        Assert(reserved == 0 && type == 1 && count >= 4, $"app.ico 必須為有效 Windows ICO 格式且含多尺寸圖層 (實際圖層數={count})");
        return Task.CompletedTask;
    }

    private static async Task TestBundledSampleFilesAsync()
    {
        string dir = AppContext.BaseDirectory;
        while (!string.IsNullOrEmpty(dir) && !File.Exists(Path.Combine(dir, "WinEventAnalyzer.sln")))
        {
            dir = Path.GetDirectoryName(dir)!;
        }

        string serverXml = Path.Combine(dir, "samples", "sample_security_server.xml");
        string clientCsv = Path.Combine(dir, "samples", "sample_workstation_events.csv");

        var xmlRes = await new XmlEventImporter().ImportAsync(serverXml);
        var serverReport = new EventAnalysisService().Analyze(xmlRes.Records, SystemProfileMode.WindowsServer);
        Assert(xmlRes.Records.Count == 6, "Server 範例 XML 應含 6 筆紀錄");
        Assert(serverReport.Insights.Any(i => i.PrimaryEventId == 4740) &&
               serverReport.Insights.Any(i => i.PrimaryEventId == 4728) &&
               serverReport.Insights.Any(i => i.PrimaryEventId == 1102),
            "Server 範例分析應成功識別 4740 (AD鎖定)、4728 (Domain Admins 異動) 與 1102 (稽核清除)");

        var csvRes = await new CsvEventImporter().ImportAsync(clientCsv);
        var clientReport = new EventAnalysisService().Analyze(csvRes.Records, SystemProfileMode.WindowsWorkstation);
        Assert(csvRes.Records.Count == 6, "Win10 範例 CSV 應含 6 筆紀錄");
        Assert(clientReport.Insights.Any(i => i.PrimaryEventId == 41) &&
               clientReport.Insights.Any(i => i.PrimaryEventId == 7) &&
               clientReport.Insights.Any(i => i.PrimaryEventId == 3),
            "Win10 範例分析應成功識別 41 (異常斷電)、7 (磁碟壞軌) 與 3 (Windows Update 失敗)");
    }

    private static Task TestCsvFormulaInjectionDefenseAsync()
    {
        string ddePayload = "=cmd|' /C calc'!A0";
        string plusPayload = "+HYPERLINK(\"http://evil.invalid\", \"click\")";
        string atPayload = "  @SUM(1+1)*cmd|' /C calc'!A0";
        string minusPayload = "-2+3+cmd|' /C calc'!A0";

        Assert(ReportExporter.EscapeCsv(ddePayload).StartsWith("'=", StringComparison.Ordinal), "必須中和 '=' 開頭的 DDE 公式注入");
        Assert(ReportExporter.EscapeCsv(plusPayload).StartsWith("\"'+" , StringComparison.Ordinal), "必須中和 '+' 開頭並正確處理雙引號");
        Assert(ReportExporter.EscapeCsv(atPayload).StartsWith("'  @", StringComparison.Ordinal), "必須中和前導空白後的 '@' 公式注入");
        Assert(ReportExporter.EscapeCsv(minusPayload).StartsWith("'-2+3", StringComparison.Ordinal), "必須中和非純數值之 '-' 公式注入");
        Assert(ReportExporter.EscapeCsv("-") == "-", "單純 '-' 佔位符不應被誤加引號");
        Assert(ReportExporter.EscapeCsv("Normal_User01") == "Normal_User01", "一般帳號字串應維持原樣");
        return Task.CompletedTask;
    }

    private static async Task TestXmlXxeAndDtdDefenseAsync()
    {
        string xxeXml = """
            <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
            <Events>
              <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                <System>
                  <EventID>4625</EventID>
                  <Channel>Security</Channel>
                </System>
                <EventData>
                  <Data Name="TargetUserName">&xxe;</Data>
                </EventData>
              </Event>
            </Events>
            """;

        bool blockedDirect = false;
        try
        {
            EventXmlParserHelper.SafeParseXmlElement(xxeXml);
        }
        catch (System.Xml.XmlException)
        {
            blockedDirect = true;
        }
        Assert(blockedDirect, "SafeParseXmlElement 必須拋出 XmlException 拒絕含 DTD/XXE 的惡意 XML");

        string tempXxeFile = Path.Combine(Path.GetTempPath(), $"xxe_{Guid.NewGuid():N}.xml");
        try
        {
            await File.WriteAllTextAsync(tempXxeFile, xxeXml, Encoding.UTF8);
            var res = await new XmlEventImporter().ImportAsync(tempXxeFile);
            Assert(res.Records.Count == 0 && res.Warnings.Count > 0, "XmlEventImporter 遇到 DTD/XXE 應拒絕解析並記錄安全警告");
        }
        finally
        {
            if (File.Exists(tempXxeFile)) File.Delete(tempXxeFile);
        }
    }

    private static async Task TestCsvUnboundedQuoteProtectionAsync()
    {
        string tempCsv = Path.Combine(Path.GetTempPath(), $"huge_quote_{Guid.NewGuid():N}.csv");
        try
        {
            string oversizedMessage = new string('A', CsvEventImporter.MaxCellChars + 25_000);
            // 故意不閉合最後一個雙引號
            string content = "Level,Date and Time,Source,Event ID,Task Category,Message\r\n" +
                             $"Error,2026-12-07 12:00:00,TestSrc,1000,None,\"{oversizedMessage}";
            await File.WriteAllTextAsync(tempCsv, content, Encoding.UTF8);

            var res = await new CsvEventImporter().ImportAsync(tempCsv);
            Assert(res.Records.Count == 1 && res.Records[0].Message.Length <= CsvEventImporter.MaxCellChars,
                "未閉合超長引號儲存格必須被限制於 MaxCellChars 上限內，防止記憶體耗盡");
        }
        finally
        {
            if (File.Exists(tempCsv)) File.Delete(tempCsv);
        }
    }

    private static async Task TestFileValidatorAndHtmlCspAsync()
    {
        Assert(!FileSecurityValidator.TryValidateImportFile(@"\\.\PhysicalDrive0", out _, out _), "必須阻擋 \\\\.\\ 裝置命名空間路徑");
        Assert(!FileSecurityValidator.TryValidateImportFile("CON.csv", out _, out _), "必須阻擋 CON 等系統保留裝置名稱");
        Assert(!FileSecurityValidator.TryValidateImportFile("NUL.xml", out _, out _), "必須阻擋 NUL 等系統保留裝置名稱");

        string htmlPath = Path.Combine(Path.GetTempPath(), $"csp_test_{Guid.NewGuid():N}.html");
        try
        {
            var records = new List<NormalizedEventRecord>
            {
                new() { EventId = 4625, Channel = "Security", Severity = EventSeverity.AuditFailure, Message = "<script>alert(1)</script>", TimeCreated = DateTime.Now }
            };
            var report = new EventAnalysisService().Analyze(records, SystemProfileMode.WindowsWorkstation);
            await new ReportExporter().ExportToHtmlAsync(htmlPath, report, records);

            string html = await File.ReadAllTextAsync(htmlPath, Encoding.UTF8);
            Assert(html.Contains("Content-Security-Policy") && html.Contains("default-src 'none'"),
                "HTML 報告必須包含嚴格 CSP 標頭禁止執行任何腳本");
            Assert(!html.Contains("<script>alert(1)</script>") && html.Contains("&lt;script&gt;"),
                "HTML 報告必須完整轉義惡意 <script> 標籤防禦 XSS");
            Assert(html.Contains("by ㄚ龍ㄟ唉製作"),
                "HTML 報告頁尾應包含作者標示");
        }
        finally
        {
            if (File.Exists(htmlPath)) File.Delete(htmlPath);
        }
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }

    private sealed class SynchronousCancelAfterCountProgress(CancellationTokenSource cts, int cancelAtCount) : IProgress<ScanProgress>
    {
        public void Report(ScanProgress value)
        {
            if (value.LoadedCount >= cancelAtCount && !cts.IsCancellationRequested)
            {
                cts.Cancel();
            }
        }
    }
}
