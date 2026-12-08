using WinEventAnalyzer.Core.Models;

namespace WinEventAnalyzer.App.ViewModels;

public sealed class ChannelOptionViewModel : ObservableObject
{
    private bool _isSelected;

    public ChannelOptionViewModel(ChannelDefinition definition)
    {
        LogName = definition.LogName;
        DisplayName = definition.DisplayName;
        Description = definition.Description;
        RequiresAdmin = definition.RequiresAdmin;
        ServerSpecific = definition.ServerSpecific;
        _isSelected = definition.DefaultChecked;
    }

    public string LogName { get; }
    public string DisplayName { get; }
    public string Description { get; }
    public bool RequiresAdmin { get; }
    public bool ServerSpecific { get; }

    public bool IsSelected
    {
        get => _isSelected;
        set => SetProperty(ref _isSelected, value);
    }
}
