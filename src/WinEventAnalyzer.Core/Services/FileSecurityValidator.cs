namespace WinEventAnalyzer.Core.Services;

/// <summary>
/// 匯入檔案路徑與大小安全驗證器：阻擋 Windows 裝置命名空間 (\\.\)、保留裝置名稱 (CON/NUL/COM1 等) 與異常超大檔案 DoS。
/// </summary>
public static class FileSecurityValidator
{
    public const long MaxAllowedFileSizeBytes = 512L * 1024L * 1024L; // 512 MB 單檔安全上限

    private static readonly HashSet<string> ReservedWindowsDeviceNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    private static readonly HashSet<string> AllowedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".evtx", ".csv", ".xml"
    };

    public static bool TryValidateImportFile(string? filePath, out string fullPath, out string errorReason)
    {
        fullPath = string.Empty;
        errorReason = string.Empty;

        if (string.IsNullOrWhiteSpace(filePath))
        {
            errorReason = "檔案路徑為空。";
            return false;
        }

        string trimmed = filePath.Trim();
        if (trimmed.StartsWith(@"\\.\", StringComparison.Ordinal) ||
            trimmed.StartsWith(@"\\?\", StringComparison.Ordinal) ||
            trimmed.StartsWith("//./", StringComparison.Ordinal) ||
            trimmed.StartsWith("//?/", StringComparison.Ordinal))
        {
            errorReason = "基於安全性考量，拒絕讀取裝置命名空間路徑。";
            return false;
        }

        string fileNameWithoutExt = Path.GetFileNameWithoutExtension(trimmed);
        if (ReservedWindowsDeviceNames.Contains(fileNameWithoutExt))
        {
            errorReason = $"拒絕讀取系統保留裝置名稱 ({fileNameWithoutExt})。";
            return false;
        }

        try
        {
            fullPath = Path.GetFullPath(trimmed);
        }
        catch (Exception ex)
        {
            errorReason = $"無效的檔案路徑：{ex.Message}";
            return false;
        }

        string ext = Path.GetExtension(fullPath);
        if (!AllowedExtensions.Contains(ext))
        {
            errorReason = $"不支援的檔案副檔名 ({ext})，僅允許 .evtx、.csv、.xml。";
            return false;
        }

        var fi = new FileInfo(fullPath);
        if (!fi.Exists)
        {
            errorReason = $"找不到檔案：{Path.GetFileName(fullPath)}";
            return false;
        }

        if ((fi.Attributes & FileAttributes.Directory) != 0)
        {
            errorReason = "目標路徑為資料夾而非檔案。";
            return false;
        }

        if (fi.Length > MaxAllowedFileSizeBytes)
        {
            errorReason = $"檔案 [{fi.Name}] 大小 ({fi.Length / (1024 * 1024):N0} MB) 超過安全上限 (512 MB)，已阻擋載入以防止記憶體耗盡。";
            return false;
        }

        return true;
    }
}
