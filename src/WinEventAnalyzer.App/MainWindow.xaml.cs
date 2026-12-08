using System.IO;
using System.Windows;
using WinEventAnalyzer.App.ViewModels;

namespace WinEventAnalyzer.App;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;

    public MainWindow()
    {
        InitializeComponent();
        _viewModel = new MainViewModel();
        DataContext = _viewModel;
    }

    private void Window_DragOver(object sender, DragEventArgs e)
    {
        if (!_viewModel.IsBusy && e.Data.GetDataPresent(DataFormats.FileDrop))
        {
            e.Effects = DragDropEffects.Copy;
        }
        else
        {
            e.Effects = DragDropEffects.None;
        }
        e.Handled = true;
    }

    private async void Window_Drop(object sender, DragEventArgs e)
    {
        if (_viewModel.IsBusy || !e.Data.GetDataPresent(DataFormats.FileDrop))
            return;

        if (e.Data.GetData(DataFormats.FileDrop) is string[] files && files.Length > 0)
        {
            var supported = files
                .Where(f => Path.GetExtension(f).ToLowerInvariant() is ".evtx" or ".csv" or ".xml")
                .ToList();

            if (supported.Count == 0)
            {
                MessageBox.Show(
                    "請拖曳支援的 Windows 事件紀錄檔格式：.evtx、.csv 或 .xml",
                    "檔案格式提示",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
                return;
            }

            await _viewModel.ImportFromPathsAsync(supported);
        }
    }
}
