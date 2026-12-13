using System.Collections.Specialized;
using System.Windows.Controls;
using System.Windows.Media;

namespace v2rayN.Views;

/// <summary>
/// PattN: the log panel of the Aether pages, for an <see cref="AetherLogViewModel" />: errors in the error colour,
/// warnings in amber, the core's own output dimmed; it follows the newest line, and Copy puts every line on the clipboard.
/// </summary>
public partial class AetherLogPanel
{
    private AetherLogViewModel? _shown;

    public AetherLogPanel()
    {
        InitializeComponent();

        btnCopy.Click += (_, _) =>
        {
            if (ViewModel is { } log && log.Entries.Count > 0)
            {
                WindowsUtils.SetClipboardData(log.Text);
                NoticeManager.Instance.Enqueue(ResUI.OperationSuccess);
            }
        };

        this.WhenActivated(disposables =>
        {
            this.WhenAnyValue(v => v.ViewModel)
                .Subscribe(Show)
                .DisposeWith(disposables);
        });
    }

    private void Show(AetherLogViewModel? log)
    {
        if (_shown != null)
        {
            _shown.Entries.CollectionChanged -= OnEntriesChanged;
        }
        _shown = log;
        lstLog.ItemsSource = log?.Entries;
        txtEmpty.Text = log?.EmptyText ?? string.Empty;
        if (log != null)
        {
            log.Entries.CollectionChanged += OnEntriesChanged;
        }
        OnEntriesChanged(null, null);
    }

    private void OnEntriesChanged(object? sender, NotifyCollectionChangedEventArgs? e)
    {
        var entries = _shown?.Entries;
        var any = entries is { Count: > 0 };
        txtEmpty.Visibility = any ? Visibility.Collapsed : Visibility.Visible;
        btnCopy.IsEnabled = any;
        if (any)
        {
            // The log's own scroll area alone, as PattNG's scrollToItem: ScrollIntoView passes the line on to the form
            // around the panel, which then scrolls down to the log on every line.
            LogScroll()?.ScrollToBottom();
        }
    }

    /// <summary>The scroll area of the log list itself, from its template.</summary>
    private ScrollViewer? LogScroll()
    {
        lstLog.ApplyTemplate();
        return FirstScroll(lstLog);

        static ScrollViewer? FirstScroll(DependencyObject parent)
        {
            for (var i = 0; i < VisualTreeHelper.GetChildrenCount(parent); i++)
            {
                var child = VisualTreeHelper.GetChild(parent, i);
                if ((child as ScrollViewer ?? FirstScroll(child)) is { } scroll)
                {
                    return scroll;
                }
            }
            return null;
        }
    }
}
