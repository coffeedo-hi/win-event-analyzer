using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using WinEventAnalyzer.Core.Models;

namespace WinEventAnalyzer.App.Converters;

public sealed class InverseBoolConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is bool b ? !b : true;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is bool b ? !b : false;
}

public sealed class InverseBoolToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is bool b && b ? Visibility.Collapsed : Visibility.Visible;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class NullToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object parameter, CultureInfo culture) =>
        value is null ? Visibility.Collapsed : Visibility.Visible;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class SeverityBadgeBrushConverter : IValueConverter
{
    private static readonly SolidColorBrush CriticalBrush = CreateFrozen("#DC2626");
    private static readonly SolidColorBrush ErrorBrush = CreateFrozen("#EA580C");
    private static readonly SolidColorBrush WarningBrush = CreateFrozen("#D97706");
    private static readonly SolidColorBrush AuditFailBrush = CreateFrozen("#9333EA");
    private static readonly SolidColorBrush InfoBrush = CreateFrozen("#2563EB");
    private static readonly SolidColorBrush DefaultBrush = CreateFrozen("#64748B");

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is EventSeverity sev)
        {
            return sev switch
            {
                EventSeverity.Critical => CriticalBrush,
                EventSeverity.Error => ErrorBrush,
                EventSeverity.Warning => WarningBrush,
                EventSeverity.AuditFailure => AuditFailBrush,
                EventSeverity.Information or EventSeverity.AuditSuccess => InfoBrush,
                _ => DefaultBrush
            };
        }
        return DefaultBrush;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();

    private static SolidColorBrush CreateFrozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

public sealed class RiskBadgeBrushConverter : IValueConverter
{
    private static readonly SolidColorBrush HighBrush = CreateFrozen("#DC2626");
    private static readonly SolidColorBrush MedBrush = CreateFrozen("#D97706");
    private static readonly SolidColorBrush LowBrush = CreateFrozen("#0284C7");
    private static readonly SolidColorBrush InfoBrush = CreateFrozen("#64748B");

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is RiskLevel risk)
        {
            return risk switch
            {
                RiskLevel.High => HighBrush,
                RiskLevel.Medium => MedBrush,
                RiskLevel.Low => LowBrush,
                _ => InfoBrush
            };
        }
        return InfoBrush;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();

    private static SolidColorBrush CreateFrozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}
