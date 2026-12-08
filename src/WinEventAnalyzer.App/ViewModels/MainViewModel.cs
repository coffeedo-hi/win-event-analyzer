using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using Microsoft.Win32;
using WinEventAnalyzer.App.Services;
using WinEventAnalyzer.Core.Exporters;
using WinEventAnalyzer.Core.Importers;
using WinEventAnalyzer.Core.Models;
using WinEventAnalyzer.Core.Services;

namespace WinEventAnalyzer.App.ViewModels;

public sealed record TimeRangeOption(string DisplayName, TimeSpan? Lookback);
public sealed record SeverityFilterOption(string DisplayName, EventSeverity? Severity);

public sealed class MainViewModel : ObservableObject
{
    private readonly WindowsLiveEventReader _liveReader = new();
    private readonly CsvEventImporter _csvImporter = new();
    private readonly XmlEventImporter _xmlImporter = new();
    private readonly EventAnalysisService _analysisService = new();
    private readonly EventFilterService _filterService = new();
    private readonly ReportExporter _reportExporter = new();

    private List<NormalizedEventRecord> _allRecords = new();
    private AnalysisReport? _latestReport;
    private CancellationTokenSource? _cts;

    private SystemProfileMode _selectedMode = SystemProfileMode.WindowsWorkstation;
    private bool _isBusy;
    private string _statusMessage = "就緒 — 請先於左側點選「Windows 一般系統」或「Windows Server 系統」模式，再選擇直接搜尋本機或匯入紀錄檔。";
    private int _progressLoadedCount;

    private TimeRangeOption _selectedTimeRange;
    private int _selectedMaxCount = 5000;

    private int _totalEventsCount;
    private int _insightsCount;
    private int _criticalAndErrorCount;
    private int _auditFailureCount;
    private int _warningCount;
    private int _infoCount;
    private string _warningsBannerText = string.Empty;

    private string _selectedFilterChannel = "全部";
    private SeverityFilterOption _selectedSeverityOption;
    private DateTime? _filterStartDate;
    private DateTime? _filterEndDate;
    private string _filterEventIdsText = string.Empty;
    private string _filterKeyword = string.Empty;
    private bool _filterOnlyMatchedRules;
    private int _filteredEventsCount;

    private int _selectedTabIndex;
    private NormalizedEventRecord? _selectedEvent;

    public MainViewModel()
    {
        IsAdmin = AdminPrivilegeHelper.IsRunningAsAdministrator();

        TimeRangeOptions = new ObservableCollection<TimeRangeOption>
        {
            new("過去 24 小時", TimeSpan.FromHours(24)),
            new("過去 7 天", TimeSpan.FromDays(7)),
            new("過去 30 天", TimeSpan.FromDays(30)),
            new("過去 90 天", TimeSpan.FromDays(90)),
            new("全部時間 (不限)", null)
        };
        _selectedTimeRange = TimeRangeOptions[1]; // 預設過去 7 天

        MaxCountOptions = new ObservableCollection<int> { 2000, 5000, 15000, 50000 };

        SeverityOptions = new ObservableCollection<SeverityFilterOption>
        {
            new("全部等級", null),
            new("重大 (Critical)", EventSeverity.Critical),
            new("錯誤 (Error)", EventSeverity.Error),
            new("警告 (Warning)", EventSeverity.Warning),
            new("稽核失敗 (Audit Failure)", EventSeverity.AuditFailure),
            new("資訊 (Information)", EventSeverity.Information),
            new("稽核成功 (Audit Success)", EventSeverity.AuditSuccess)
        };
        _selectedSeverityOption = SeverityOptions[0];

        AvailableChannels = new ObservableCollection<string> { "全部" };

        SelectWorkstationModeCommand = new RelayCommand(_ => SwitchProfileMode(SystemProfileMode.WindowsWorkstation), _ => !IsBusy);
        SelectServerModeCommand = new RelayCommand(_ => SwitchProfileMode(SystemProfileMode.WindowsServer), _ => !IsBusy);
        ElevateAdminCommand = new RelayCommand(_ => AdminPrivilegeHelper.TryRestartAsAdministrator(), _ => !IsAdmin && !IsBusy);

        ScanLocalLogsCommand = new AsyncRelayCommand(_ => ScanLocalLogsAsync(), _ => !IsBusy);
        ImportFilesCommand = new AsyncRelayCommand(_ => BrowseAndImportFilesAsync(), _ => !IsBusy);

        CancelAnalysisCommand = new RelayCommand(_ => CancelCurrentAnalysis(), _ => IsBusy);
        ClearResultsCommand = new RelayCommand(_ => ClearAllResults(), _ => !IsBusy && _allRecords.Count > 0);
        TerminateAppCommand = new RelayCommand(_ => TerminateApplication());

        ResetFilterCommand = new RelayCommand(_ => ResetFilters());
        FilterByInsightCommand = new RelayCommand(param => JumpToInsightEvents(param as SmartInsight));

        ExportHtmlCommand = new AsyncRelayCommand(_ => ExportHtmlReportAsync(), _ => !IsBusy && _allRecords.Count > 0);
        ExportCsvCommand = new AsyncRelayCommand(_ => ExportCsvReportAsync(), _ => !IsBusy && _allRecords.Count > 0);

        LoadChannelsForCurrentMode();
    }

    public bool IsAdmin { get; }
    public string AdminStatusText => IsAdmin
        ? "目前權限：系統管理員 (可完整讀取 Security 等所有通道)"
        : "目前權限：一般使用者 (可拖曳匯入檔案；讀取本機 Security 請點右側提權)";

    public ObservableCollection<ChannelOptionViewModel> Channels { get; } = new();
    public ObservableCollection<TimeRangeOption> TimeRangeOptions { get; }
    public ObservableCollection<int> MaxCountOptions { get; }
    public ObservableCollection<string> AvailableChannels { get; }
    public ObservableCollection<SeverityFilterOption> SeverityOptions { get; }

    public ObservableCollection<SmartInsight> SmartInsights { get; } = new();
    public ObservableCollection<EventIdFrequency> TopAbnormalEvents { get; } = new();
    public ObservableCollection<ChannelSummary> ChannelSummaries { get; } = new();
    public ObservableCollection<NormalizedEventRecord> FilteredEvents { get; } = new();

    public RelayCommand SelectWorkstationModeCommand { get; }
    public RelayCommand SelectServerModeCommand { get; }
    public RelayCommand ElevateAdminCommand { get; }
    public AsyncRelayCommand ScanLocalLogsCommand { get; }
    public AsyncRelayCommand ImportFilesCommand { get; }
    public RelayCommand CancelAnalysisCommand { get; }
    public RelayCommand ClearResultsCommand { get; }
    public RelayCommand TerminateAppCommand { get; }
    public RelayCommand ResetFilterCommand { get; }
    public RelayCommand FilterByInsightCommand { get; }
    public AsyncRelayCommand ExportHtmlCommand { get; }
    public AsyncRelayCommand ExportCsvCommand { get; }

    public SystemProfileMode SelectedMode
    {
        get => _selectedMode;
        private set
        {
            if (SetProperty(ref _selectedMode, value))
            {
                OnPropertyChanged(nameof(IsWorkstationMode));
                OnPropertyChanged(nameof(IsServerMode));
                OnPropertyChanged(nameof(ModeTitle));
                OnPropertyChanged(nameof(ModeFocusDescription));
            }
        }
    }

    public bool IsWorkstationMode => SelectedMode == SystemProfileMode.WindowsWorkstation;
    public bool IsServerMode => SelectedMode == SystemProfileMode.WindowsServer;
    public string ModeTitle => SystemProfilePresets.GetModeDisplayName(SelectedMode);
    public string ModeFocusDescription => SystemProfilePresets.GetModeFocusDescription(SelectedMode);

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (SetProperty(ref _isBusy, value))
            {
                System.Windows.Input.CommandManager.InvalidateRequerySuggested();
            }
        }
    }

    public string StatusMessage
    {
        get => _statusMessage;
        private set => SetProperty(ref _statusMessage, value);
    }

    public int ProgressLoadedCount
    {
        get => _progressLoadedCount;
        private set => SetProperty(ref _progressLoadedCount, value);
    }

    public TimeRangeOption SelectedTimeRange
    {
        get => _selectedTimeRange;
        set => SetProperty(ref _selectedTimeRange, value);
    }

    public int SelectedMaxCount
    {
        get => _selectedMaxCount;
        set => SetProperty(ref _selectedMaxCount, value);
    }

    public int TotalEventsCount { get => _totalEventsCount; private set => SetProperty(ref _totalEventsCount, value); }
    public int InsightsCount { get => _insightsCount; private set => SetProperty(ref _insightsCount, value); }
    public int CriticalAndErrorCount { get => _criticalAndErrorCount; private set => SetProperty(ref _criticalAndErrorCount, value); }
    public int AuditFailureCount { get => _auditFailureCount; private set => SetProperty(ref _auditFailureCount, value); }
    public int WarningCount { get => _warningCount; private set => SetProperty(ref _warningCount, value); }
    public int InfoCount { get => _infoCount; private set => SetProperty(ref _infoCount, value); }

    public string WarningsBannerText
    {
        get => _warningsBannerText;
        private set
        {
            if (SetProperty(ref _warningsBannerText, value))
            {
                OnPropertyChanged(nameof(HasWarnings));
            }
        }
    }

    public bool HasWarnings => !string.IsNullOrWhiteSpace(WarningsBannerText);

    public string SelectedFilterChannel
    {
        get => _selectedFilterChannel;
        set
        {
            if (SetProperty(ref _selectedFilterChannel, value))
                ApplyFilters();
        }
    }

    public SeverityFilterOption SelectedSeverityOption
    {
        get => _selectedSeverityOption;
        set
        {
            if (SetProperty(ref _selectedSeverityOption, value))
                ApplyFilters();
        }
    }

    public DateTime? FilterStartDate
    {
        get => _filterStartDate;
        set
        {
            if (SetProperty(ref _filterStartDate, value))
                ApplyFilters();
        }
    }

    public DateTime? FilterEndDate
    {
        get => _filterEndDate;
        set
        {
            if (SetProperty(ref _filterEndDate, value))
                ApplyFilters();
        }
    }

    public string FilterEventIdsText
    {
        get => _filterEventIdsText;
        set
        {
            if (SetProperty(ref _filterEventIdsText, value))
                ApplyFilters();
        }
    }

    public string FilterKeyword
    {
        get => _filterKeyword;
        set
        {
            if (SetProperty(ref _filterKeyword, value))
                ApplyFilters();
        }
    }

    public bool FilterOnlyMatchedRules
    {
        get => _filterOnlyMatchedRules;
        set
        {
            if (SetProperty(ref _filterOnlyMatchedRules, value))
                ApplyFilters();
        }
    }

    public int FilteredEventsCount
    {
        get => _filteredEventsCount;
        private set => SetProperty(ref _filteredEventsCount, value);
    }

    public int SelectedTabIndex
    {
        get => _selectedTabIndex;
        set => SetProperty(ref _selectedTabIndex, value);
    }

    public NormalizedEventRecord? SelectedEvent
    {
        get => _selectedEvent;
        set => SetProperty(ref _selectedEvent, value);
    }

    private void SwitchProfileMode(SystemProfileMode newMode)
    {
        if (SelectedMode == newMode)
            return;

        SelectedMode = newMode;
        LoadChannelsForCurrentMode();

        if (_allRecords.Count > 0)
        {
            RunAnalysisAndRefreshUi(_allRecords, wasCancelled: _latestReport?.WasCancelled ?? false, warnings: _latestReport?.Warnings);
            StatusMessage = $"已切換為【{ModeTitle}】模式，並針對目前 {_allRecords.Count:N0} 筆紀錄重新套用專屬分析規則。";
        }
        else
        {
            StatusMessage = $"已選擇【{ModeTitle}】模式，已載入對應的預設紀錄通道與分析項目。";
        }
    }

    private void LoadChannelsForCurrentMode()
    {
        Channels.Clear();
        foreach (var ch in SystemProfilePresets.GetChannelsForMode(SelectedMode))
        {
            Channels.Add(new ChannelOptionViewModel(ch));
        }
    }

    private async Task ScanLocalLogsAsync()
    {
        var selectedChannels = Channels.Where(c => c.IsSelected).Select(c => c.LogName).ToList();
        if (selectedChannels.Count == 0)
        {
            MessageBox.Show("請至少勾選一個要分析的 Windows 事件紀錄通道。", "提示", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        if (!IsAdmin && selectedChannels.Any(c => c.Equals("Security", StringComparison.OrdinalIgnoreCase)))
        {
            var choice = MessageBox.Show(
                "您勾選了「安全性 (Security)」紀錄，但目前並非以系統管理員權限執行。\n\n" +
                "• 按【是】：立即以系統管理員身分重新啟動程式 (建議)\n" +
                "• 按【否】：略過權限限制，繼續搜尋其他已勾選的通道\n" +
                "• 按【取消】：返回修改勾選項目",
                "需要系統管理員權限以讀取 Security 紀錄",
                MessageBoxButton.YesNoCancel,
                MessageBoxImage.Question);

            if (choice == MessageBoxResult.Cancel)
                return;
            if (choice == MessageBoxResult.Yes)
            {
                AdminPrivilegeHelper.TryRestartAsAdministrator();
                return;
            }
        }

        DateTime? since = SelectedTimeRange.Lookback.HasValue
            ? DateTime.Now.Subtract(SelectedTimeRange.Lookback.Value)
            : null;

        await ExecuteScanPipelineAsync(async (progress, token) =>
            await _liveReader.ReadLocalChannelsAsync(selectedChannels, since, SelectedMaxCount, progress, token));
    }

    private async Task BrowseAndImportFilesAsync()
    {
        var dlg = new OpenFileDialog
        {
            Title = $"選擇要匯入至【{ModeTitle}】模式的 Windows 事件紀錄檔",
            Filter = "支援的事件紀錄檔 (*.evtx;*.csv;*.xml)|*.evtx;*.csv;*.xml|Windows 事件紀錄 (*.evtx)|*.evtx|CSV 匯出檔 (*.csv)|*.csv|XML 事件匯出檔 (*.xml)|*.xml|所有檔案 (*.*)|*.*",
            Multiselect = true
        };

        if (dlg.ShowDialog() == true && dlg.FileNames.Length > 0)
        {
            await ImportFromPathsAsync(dlg.FileNames);
        }
    }

    public async Task ImportFromPathsAsync(IReadOnlyList<string> filePaths)
    {
        if (IsBusy || filePaths.Count == 0)
            return;

        await ExecuteScanPipelineAsync(async (progress, token) =>
        {
            var combined = new List<NormalizedEventRecord>();
            var warnings = new List<string>();
            bool cancelled = false;

            foreach (var path in filePaths)
            {
                if (token.IsCancellationRequested)
                {
                    cancelled = true;
                    break;
                }

                if (!FileSecurityValidator.TryValidateImportFile(path, out string safePath, out string errorReason))
                {
                    warnings.Add(errorReason);
                    continue;
                }

                string ext = Path.GetExtension(safePath).ToLowerInvariant();
                BatchImportResult part = ext switch
                {
                    ".evtx" => await _liveReader.ReadEvtxFileAsync(safePath, SelectedMaxCount * 4, progress, token),
                    ".csv" => await _csvImporter.ImportAsync(safePath, progress, token),
                    ".xml" => await _xmlImporter.ImportAsync(safePath, progress, token),
                    _ => new BatchImportResult(Array.Empty<NormalizedEventRecord>(), false, new[] { $"不支援的檔案副檔名 ({ext})：{Path.GetFileName(safePath)}" })
                };

                combined.AddRange(part.Records);
                warnings.AddRange(part.Warnings);
                if (part.WasCancelled)
                {
                    cancelled = true;
                    break;
                }
            }

            return new BatchImportResult(combined, cancelled, warnings);
        });
    }

    private async Task ExecuteScanPipelineAsync(Func<IProgress<ScanProgress>, CancellationToken, Task<BatchImportResult>> loader)
    {
        _cts?.Dispose();
        _cts = new CancellationTokenSource();
        var sw = Stopwatch.StartNew();

        try
        {
            IsBusy = true;
            ProgressLoadedCount = 0;
            StatusMessage = $"正在以【{ModeTitle}】模式讀取紀錄中...（可隨時點擊右上角「取消分析」中途停止並保留已讀結果）";

            var progress = new Progress<ScanProgress>(p =>
            {
                ProgressLoadedCount = p.LoadedCount;
                StatusMessage = p.StatusMessage;
            });

            var result = await loader(progress, _cts.Token);
            sw.Stop();

            var ordered = result.Records
                .OrderByDescending(r => r.TimeCreated)
                .ThenByDescending(r => r.RecordId)
                .ToList();

            RunAnalysisAndRefreshUi(ordered, result.WasCancelled, result.Warnings);

            StatusMessage = result.WasCancelled
                ? $"已取消分析 — 已保留取消前讀取的 {_allRecords.Count:N0} 筆紀錄並完成【{ModeTitle}】判讀（耗時 {sw.Elapsed.TotalSeconds:F1} 秒）。"
                : $"分析完成 — 模式：【{ModeTitle}】，共載入 {_allRecords.Count:N0} 筆紀錄，發現 {InsightsCount:N0} 項智慧風險診斷（耗時 {sw.Elapsed.TotalSeconds:F1} 秒）。";
        }
        catch (Exception ex)
        {
            StatusMessage = $"分析作業發生錯誤：{ex.Message}";
            MessageBox.Show($"執行分析時發生錯誤：\n{ex.Message}", "分析錯誤", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void RunAnalysisAndRefreshUi(
        List<NormalizedEventRecord> records,
        bool wasCancelled,
        IReadOnlyList<string>? warnings)
    {
        _allRecords = records;
        var report = _analysisService.Analyze(_allRecords, SelectedMode, wasCancelled, warnings);
        _latestReport = report;

        TotalEventsCount = report.TotalEvents;
        InsightsCount = report.Insights.Count;
        CriticalAndErrorCount = report.CriticalCount + report.ErrorCount;
        AuditFailureCount = report.AuditFailureCount;
        WarningCount = report.WarningCount;
        InfoCount = report.InformationCount;

        var bannerLines = new List<string>();
        if (wasCancelled)
        {
            bannerLines.Add("本次作業已由使用者點擊「取消分析」中途停止，目前畫面顯示已保留的部分紀錄分析結果（可點擊「清除結果」重新開始）。");
        }
        if (warnings is { Count: > 0 })
        {
            bannerLines.AddRange(warnings);
        }
        WarningsBannerText = string.Join("\n", bannerLines);

        SmartInsights.Clear();
        foreach (var ins in report.Insights)
            SmartInsights.Add(ins);

        TopAbnormalEvents.Clear();
        foreach (var top in report.TopAbnormalEvents)
            TopAbnormalEvents.Add(top);

        ChannelSummaries.Clear();
        foreach (var ch in report.ChannelSummaries)
            ChannelSummaries.Add(ch);

        // 更新可用通道篩選清單
        string prevChannel = SelectedFilterChannel;
        AvailableChannels.Clear();
        AvailableChannels.Add("全部");
        foreach (var chName in _allRecords.Select(r => r.Channel).Where(s => !string.IsNullOrWhiteSpace(s)).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(s => s))
        {
            AvailableChannels.Add(chName);
        }
        _selectedFilterChannel = AvailableChannels.Contains(prevChannel) ? prevChannel : "全部";
        OnPropertyChanged(nameof(SelectedFilterChannel));

        ApplyFilters();
    }

    private void ApplyFilters()
    {
        var criteria = new EventFilterCriteria
        {
            Channel = SelectedFilterChannel,
            Severity = SelectedSeverityOption?.Severity,
            StartTime = FilterStartDate,
            EndTime = FilterEndDate?.Date.AddDays(1).AddTicks(-1),
            EventIdsText = FilterEventIdsText,
            Keyword = FilterKeyword,
            OnlyMatchedRules = FilterOnlyMatchedRules
        };

        var filtered = _filterService.Filter(_allRecords, criteria);
        FilteredEvents.Clear();
        foreach (var item in filtered)
        {
            FilteredEvents.Add(item);
        }

        FilteredEventsCount = FilteredEvents.Count;
        SelectedEvent = FilteredEvents.FirstOrDefault();
    }

    private void ResetFilters()
    {
        _selectedFilterChannel = "全部";
        _selectedSeverityOption = SeverityOptions[0];
        _filterStartDate = null;
        _filterEndDate = null;
        _filterEventIdsText = string.Empty;
        _filterKeyword = string.Empty;
        _filterOnlyMatchedRules = false;

        OnPropertyChanged(nameof(SelectedFilterChannel));
        OnPropertyChanged(nameof(SelectedSeverityOption));
        OnPropertyChanged(nameof(FilterStartDate));
        OnPropertyChanged(nameof(FilterEndDate));
        OnPropertyChanged(nameof(FilterEventIdsText));
        OnPropertyChanged(nameof(FilterKeyword));
        OnPropertyChanged(nameof(FilterOnlyMatchedRules));

        ApplyFilters();
    }

    private void JumpToInsightEvents(SmartInsight? insight)
    {
        if (insight is null)
            return;

        ResetFilters();
        if (insight.PrimaryEventId.HasValue)
        {
            FilterEventIdsText = insight.PrimaryEventId.Value.ToString();
        }
        if (!string.IsNullOrWhiteSpace(insight.Channel) && AvailableChannels.Contains(insight.Channel))
        {
            SelectedFilterChannel = insight.Channel;
        }
        SelectedTabIndex = 1; // 切換至事件紀錄明細分頁
    }

    private void CancelCurrentAnalysis()
    {
        if (_cts is { IsCancellationRequested: false })
        {
            StatusMessage = "正在取消分析並整理目前已讀取的部分紀錄...";
            _cts.Cancel();
        }
    }

    private void ClearAllResults()
    {
        _allRecords.Clear();
        _latestReport = null;
        SmartInsights.Clear();
        TopAbnormalEvents.Clear();
        ChannelSummaries.Clear();
        FilteredEvents.Clear();
        SelectedEvent = null;

        TotalEventsCount = 0;
        InsightsCount = 0;
        CriticalAndErrorCount = 0;
        AuditFailureCount = 0;
        WarningCount = 0;
        InfoCount = 0;
        FilteredEventsCount = 0;
        WarningsBannerText = string.Empty;
        StatusMessage = $"已清除分析結果 — 目前模式：【{ModeTitle}】，可重新搜尋或匯入紀錄。";
    }

    private void TerminateApplication()
    {
        try
        {
            _cts?.Cancel();
            _cts?.Dispose();
        }
        catch
        {
            // Ignore cancellation disposal errors on shutdown
        }

        Application.Current.Shutdown();
    }

    private async Task ExportHtmlReportAsync()
    {
        if (_latestReport is null)
            return;

        var dlg = new SaveFileDialog
        {
            Title = "匯出 HTML 視覺化分析報告",
            Filter = "HTML 網頁報告 (*.html)|*.html",
            FileName = $"WinEventReport_{SelectedMode}_{DateTime.Now:yyyyMMdd_HHmmss}.html"
        };

        if (dlg.ShowDialog() == true)
        {
            await _reportExporter.ExportToHtmlAsync(dlg.FileName, _latestReport, FilteredEvents.ToList());
            StatusMessage = $"已匯出 HTML 報告：{dlg.FileName}";
            MessageBox.Show($"已成功匯出 HTML 分析報告至：\n{dlg.FileName}", "匯出完成", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private async Task ExportCsvReportAsync()
    {
        var dlg = new SaveFileDialog
        {
            Title = "匯出 CSV 事件報表 (Excel 相容 UTF-8 BOM)",
            Filter = "CSV 逗號分隔報表 (*.csv)|*.csv",
            FileName = $"WinEventExport_{SelectedMode}_{DateTime.Now:yyyyMMdd_HHmmss}.csv"
        };

        if (dlg.ShowDialog() == true)
        {
            await _reportExporter.ExportToCsvAsync(dlg.FileName, FilteredEvents.ToList());
            StatusMessage = $"已匯出 CSV 報表（共 {FilteredEvents.Count:N0} 筆）：{dlg.FileName}";
            MessageBox.Show($"已成功匯出 {FilteredEvents.Count:N0} 筆事件至 CSV 報表：\n{dlg.FileName}", "匯出完成", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }
}
