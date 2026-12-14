using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;

namespace CertTailor.Editor
{
    internal sealed partial class EventsPane : UserControl
    {
        private const int Limit = 500;
        private CancellationTokenSource pending;

        // The policy and dispatcher log one field per line. The sample exit script records a JSON object.
        private static readonly Regex Request = new Regex(
            @"(?:^RequestId=|""RequestId""\s*:\s*)([0-9]+)(?=\r?$|[,}])", RegexOptions.Multiline);

        private sealed class Entry
        {
            public long? Record { get; set; }
            public string Time { get; set; }
            public string Source { get; set; }
            public string Level { get; set; }
            public int Id { get; set; }
            public string RequestId { get; set; }
            public string Summary { get; set; }
            public string Message { get; set; }
        }

        internal EventsPane()
        {
            InitializeComponent();
            Ui.Columns(records, true, ("Time", "Time", 20), ("Source", "Source", 16), ("Level", "Level", 13),
                ("Event ID", "Id", 0), ("Request ID", "RequestId", 0), ("Message", "Summary", 44));
            records.Columns[1].Width = records.Columns[2].Width = DataGridLength.Auto;

            // Refresh on entry and cancel reads when the user leaves or changes the filters.
            Loaded += (s, e) => Refresh();
            Unloaded += (s, e) => pending?.Cancel();
            foreach (var box in new[] { period, source, level })
                box.SelectionChanged += (s, e) => Refresh(true);
            foreach (var box in new[] { requestId, eventId, find })
                box.TextChanged += (s, e) => Refresh(true);
            refresh.Click += (s, e) => Refresh();
            reset.Click += (s, e) =>
            {
                period.SelectedIndex = 1;
                source.SelectedIndex = level.SelectedIndex = 0;
                requestId.Text = eventId.Text = find.Text = "";
                Refresh();
            };
            PreviewKeyDown += (s, e) =>
            {
                if (e.Key == Key.Enter && e.OriginalSource is TextBox input && !input.IsReadOnly)
                {
                    e.Handled = true;
                    Refresh();
                }
            };

            // Keep the original message selectable, including multi-line diagnostics and correlation IDs.
            records.SelectionChanged += (s, e) =>
            {
                var entry = records.SelectedItem as Entry;
                details.Text = entry?.Message ?? "";
                details.ScrollToHome();
                Ui.Show(copy, entry != null);
            };
            copy.Click += (s, e) =>
            {
                if (!(records.SelectedItem is Entry entry))
                    return;
                try
                {
                    Clipboard.SetText($"{Environment.MachineName}   {entry.Time}   {entry.Source}   " +
                        $"{entry.Level}   Event {entry.Id}\r\n{entry.Message}");
                }
                catch (Exception error) { Ui.Error(Window.GetWindow(this), error); }
            };
        }

        internal async void Refresh(bool delay = false)
        {
            pending?.Cancel();
            var selected = delay ? null : (records.SelectedItem as Entry)?.Record;
            records.ItemsSource = null;
            if (!IsLoaded)
                return;

            // Only fixed provider names and parsed numbers enter the Windows event query.
            string request = requestId.Text.Trim(), id = eventId.Text.Trim(), text = find.Text.Trim();
            if (request.Length != 0)
            {
                if (!int.TryParse(request, NumberStyles.None, CultureInfo.InvariantCulture, out int number) ||
                    number < 1)
                {
                    status.Text = "Enter a positive request ID.";
                    return;
                }
                request = number.ToString(CultureInfo.InvariantCulture);
            }
            string filter = source.SelectedIndex == 1 ? "Provider[@Name='CertTailor']" :
                source.SelectedIndex == 2 ? "Provider[@Name='CertTailorExit']" :
                "(Provider[@Name='CertTailor'] or Provider[@Name='CertTailorExit'])";
            if (id.Length != 0)
            {
                if (!ushort.TryParse(id, NumberStyles.None, CultureInfo.InvariantCulture, out ushort number))
                {
                    status.Text = "Enter an event ID from 0 to 65535.";
                    return;
                }
                filter += $" and EventID={number}";
            }
            if (level.SelectedIndex > 0)
                filter += $" and Level={level.SelectedIndex + 1}";
            int hours = new[] { 1, 24, 168, 720, 0 }[period.SelectedIndex];
            if (hours > 0)
                filter += $" and TimeCreated[timediff(@SystemTime) <= {hours * 3600000L}]";

            // Debounce typing and discard any older read that finishes after its replacement.
            status.Text = $"Reading the Application log on {Environment.MachineName}…";
            using (var read = new CancellationTokenSource())
            {
                pending = read;
                try
                {
                    // Resume on the WPF dispatcher after it paints the status and applies any remaining filters.
                    await Dispatcher.Yield(DispatcherPriority.Background);
                    read.Token.ThrowIfCancellationRequested();
                    if (delay)
                        await Task.Delay(250, read.Token);
                    var entries = await Task.Run(() => Read(filter, request, text, read.Token), read.Token);
                    read.Token.ThrowIfCancellationRequested();
                    records.ItemsSource = entries;
                    records.SelectedItem = entries.FirstOrDefault(item => item.Record == selected) ??
                        entries.FirstOrDefault();
                    if (records.SelectedItem != null)
                        records.ScrollIntoView(records.SelectedItem);
                    string count = entries.Count == Limit ? $"Newest {Limit} matches" :
                        entries.Count == 0 ? "No matching events" : entries.Count == 1 ? "1 event" :
                        $"{entries.Count} events";
                    status.Text = $"{Environment.MachineName}  ·  Application  ·  {count}  ·  Newest first";
                }
                catch (OperationCanceledException) { }
                catch (Exception error)
                {
                    if (!read.IsCancellationRequested)
                        status.Text = $"Could not read the local Application log. {error.Message}";
                }
                finally
                {
                    if (pending == read)
                        pending = null;
                }
            }
        }

        private static List<Entry> Read(string filter, string request, string text, CancellationToken token)
        {
            var entries = new List<Entry>();
            var query = new EventLogQuery("Application", PathType.LogName, $"*[System[{filter}]]")
            {
                ReverseDirection = true
            };
            using (var reader = new EventLogReader(query))
            {
                while (entries.Count < Limit)
                {
                    token.ThrowIfCancellationRequested();
                    using (var record = reader.ReadEvent())
                    {
                        if (record == null)
                            break;

                        // Read the insertion string directly even when Windows lacks a message resource.
                        string message = record.Properties.FirstOrDefault()?.Value as string ?? "";
                        if (message.IndexOf(text, StringComparison.OrdinalIgnoreCase) < 0)
                            continue;
                        string number = Request.Match(message).Groups[1].Value;
                        if (request.Length != 0 && number != request)
                            continue;
                        int end = message.IndexOf('\n');
                        string summary = end < 0 ? message : message.Substring(0, end).TrimEnd();
                        if (record.Id == 210 && record.ProviderName == "CertTailorExit")
                        {
                            var kind = Regex.Match(message, @"^\{""Event"":""([a-zA-Z]+)""");
                            if (kind.Success)
                                summary = $"Certificate event recorded ({kind.Groups[1].Value}).";
                        }
                        entries.Add(new Entry
                        {
                            Record = record.RecordId,
                            Time = record.TimeCreated?.ToLocalTime().ToString("G"),
                            Source = record.ProviderName,
                            Level = record.Level == 2 ? "Error" : record.Level == 3 ? "Warning" : "Information",
                            Id = record.Id,
                            RequestId = number,
                            Summary = summary,
                            Message = message
                        });
                    }
                }
            }
            return entries;
        }
    }
}
