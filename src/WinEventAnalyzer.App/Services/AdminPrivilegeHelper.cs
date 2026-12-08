using System.Diagnostics;
using System.Security.Principal;
using System.Windows;

namespace WinEventAnalyzer.App.Services;

/// <summary>
/// 檢查目前處理序是否具備系統管理員權限，並支援一鍵 UAC 提權重新啟動以讀取本機 Security 安全性紀錄。
/// </summary>
public static class AdminPrivilegeHelper
{
    public static bool IsRunningAsAdministrator()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public static bool TryRestartAsAdministrator()
    {
        try
        {
            string? exePath = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exePath))
            {
                exePath = Process.GetCurrentProcess().MainModule?.FileName;
            }

            if (string.IsNullOrWhiteSpace(exePath))
            {
                MessageBox.Show("無法取得目前執行檔路徑，請對程式按右鍵選擇「以系統管理員身分執行」。", "權限提升失敗", MessageBoxButton.OK, MessageBoxImage.Warning);
                return false;
            }

            var psi = new ProcessStartInfo
            {
                FileName = exePath,
                UseShellExecute = true,
                Verb = "runas"
            };

            Process.Start(psi);
            Application.Current.Shutdown();
            return true;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // 使用者在 UAC 提示視窗按了「否/取消」
            return false;
        }
        catch (Exception ex)
        {
            MessageBox.Show($"無法以系統管理員權限啟動：{ex.Message}", "權限提升失敗", MessageBoxButton.OK, MessageBoxImage.Warning);
            return false;
        }
    }
}
