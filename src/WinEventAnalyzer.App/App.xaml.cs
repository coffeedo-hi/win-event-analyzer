using System.Windows;

namespace WinEventAnalyzer.App;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        DispatcherUnhandledException += (_, args) =>
        {
            MessageBox.Show(
                $"發生未預期的執行錯誤：\n{args.Exception.Message}",
                "Windows 事件紀錄智慧分析工具",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            args.Handled = true;
        };
    }
}
