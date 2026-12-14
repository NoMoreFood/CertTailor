using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Xml.Linq;

namespace CertTailor.Editor
{
    internal sealed partial class PreviewPane : UserControl
    {
        private readonly Func<XDocument> snapshot;
        private readonly Dictionary<string, string[]> requestFields = new Dictionary<string, string[]>(RuleFile.Names);
        private readonly Dictionary<string, string> samples = new Dictionary<string, string>(RuleFile.Names);
        private string[] configured = Array.Empty<string>(), catalog = Array.Empty<string>();
        private int searchVersion, previewVersion;
        internal DirectoryLookup Directory { get; private set; } = new DirectoryLookup(false);
        private string[] SelectedRequestFields => template.SelectedItem is string id &&
            requestFields.TryGetValue(id, out var fields) ? fields : Array.Empty<string>();

        internal PreviewPane(Func<XDocument> snapshot)
        {
            this.snapshot = snapshot;
            InitializeComponent();
            Ui.Columns(matches, true, ("Assigned Rule", "First", 28), ("Result", "Second", 17),
                ("Criteria", "Third", 48));
            Ui.Columns(values, false, ("Certificate Field", "First", 28), ("Value", "ShortValue", 48),
                ("Source", "Third", 28));

            Ui.Columns(proposals, false, ("Certificate Field", "First", 28), ("Proposed Value", "ShortValue", 48),
                ("Audit Rule", "Third", 28));
            Ui.Columns(conflicts, false, ("First Rule", "First", 26), ("Second Rule", "Second", 26),
                ("Conflict", "Third", 48));

            // The match and value tables open details with a double-click or Enter.
            ConnectDetails(matches, criteriaDetails);
            ConnectDetails(values, valueDetails);
            ConnectDetails(proposals, proposalDetails);
            browse.Click += (s, e) => BrowseTemplates();
            search.Click += (s, e) => Search();
            run.Click += (s, e) => Run();
            request.Click += (s, e) => EditRequest();

            // Discard results immediately when the input changes, including outstanding directory requests.
            query.TextChanged += (s, e) =>
            {
                searchVersion++;
                search.IsEnabled = query.Text.Trim().Length != 0;
                user.Items.Clear();
                ClearResults();
            };
            query.KeyDown += (s, e) =>
            {
                if (e.Key == Key.Enter && search.IsEnabled)
                {
                    e.Handled = true;
                    Search();
                }
            };
            eventKind.ItemsSource = ExitActions.Events;
            eventKind.SelectedIndex = 0;
            eventKind.SelectionChanged += (s, e) => SetRequestFields(snapshot(), false);
            template.SelectionChanged += (s, e) => ClearResults();
            user.SelectionChanged += (s, e) => ClearResults();
            ClearResults();
        }

        internal void CancelPending()
        {
            searchVersion++;
            previewVersion++;
        }

        private void ConnectDetails(DataGrid grid, Button button)
        {
            grid.SelectionUnit = DataGridSelectionUnit.Cell;
            grid.SelectionMode = DataGridSelectionMode.Extended;
            void Open()
            {
                if (!(grid.CurrentItem is TableRow row))
                    return;
                var dialog = new Window
                {
                    Owner = Window.GetWindow(this), Title = row.First, Width = Ui.ScaledWidth(600),
                    Height = Ui.ScaledHeight(360), MinWidth = 300, MinHeight = 180,
                    WindowStartupLocation = WindowStartupLocation.CenterOwner, ShowInTaskbar = false
                };
                Ui.SetupWindow(dialog);
                NativeDialogs.RemoveSizeBoxes(dialog);
                var text = new TextBox
                {
                    Text = grid == matches ? row.Third : row.Second, IsReadOnly = true, AcceptsReturn = true,
                    TextWrapping = TextWrapping.Wrap, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                    VerticalContentAlignment = VerticalAlignment.Top
                };
                AutomationProperties.SetName(text, grid == matches ? "Full Match Criteria" : "Full Certificate Value");
                var close = new Button { Content = "_Close", IsCancel = true, MinWidth = 86 * Ui.Scale,
                    HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(2, 9, 2, 3) };
                var body = Ui.Grid(new[] { 1d }, 1, 0);
                body.Margin = new Thickness(14, 12, 14, 11);
                body.Put(text, 0, 0);
                body.Put(close, 0, 1);
                dialog.Content = body;
                dialog.Loaded += (s, e) => { text.Focus(); text.SelectAll(); };
                dialog.ShowDialog();
            }
            grid.CurrentCellChanged += (s, e) => Ui.Show(button,
                grid.CurrentItem is TableRow selected && (grid == matches || selected.Second.Length > 320));
            button.Click += (s, e) => Open();
            Ui.OnItemDoubleClick(grid, Open);
            grid.PreviewKeyDown += (s, e) =>
            {
                if (e.Key != Key.Enter || grid.CurrentItem == null)
                    return;
                e.Handled = true;
                Open();
            };
        }

        internal void SetDirectory(bool useGlobalCatalog)
        {
            if (Directory.UseGlobalCatalog == useGlobalCatalog)
                return;
            Directory = new DirectoryLookup(useGlobalCatalog);
            searchVersion++;
            user.Items.Clear();
            catalog = Array.Empty<string>();
            browse.Content = "_Browse Templates…";
            browse.IsEnabled = true;
            search.IsEnabled = query.Text.Trim().Length != 0;
            SetTemplates(configured);
        }

        internal void SetTemplates(IEnumerable<string> names)
        {
            configured = names.ToArray();
            string selected = template.SelectedItem as string;
            var choices = configured.Concat(catalog).Distinct(RuleFile.Names).ToArray();
            template.ItemsSource = choices;
            SelectTemplate(selected);
            if (template.SelectedIndex < 0 && choices.Length != 0)
                template.SelectedIndex = 0;
            ClearResults();
        }

        internal void SelectTemplate(string id)
        {
            if (id != null)
                template.SelectedItem = template.Items.Cast<string>()
                    .FirstOrDefault(name => RuleFile.Names.Equals(name, id));
        }

        private void ClearResults()
        {
            previewVersion++;
            matches.Items.Clear();
            conflicts.Items.Clear();
            proposals.Items.Clear();
            if (conflictTab.IsSelected || proposalTab.IsSelected)
                results.SelectedIndex = 0;
            Ui.Show(conflictTab, false);
            Ui.Show(proposalTab, false);
            Ui.Show(proposalDetails, false);
            values.Items.Clear();
            Ui.Show(criteriaDetails, false);
            Ui.Show(valueDetails, false);
            statusScroll.ScrollToTop();
            run.IsEnabled = template.SelectedIndex >= 0 && user.SelectedIndex >= 0;
            Ui.Show(request, SelectedRequestFields.Length != 0);
            status.Text = template.Items.Count == 0 ? "Browse for a template or add one on the Templates tab." :
                user.SelectedIndex >= 0 ? (string)run.ToolTip :
                (Directory.UseGlobalCatalog ? "Search the forest" : "Search Active Directory") +
                @" for a user, computer or service account by name, DNS name, SPN or DOMAIN\name.";
        }

        internal void SetRequestFields(XDocument document, bool clearSamples)
        {
            // Preview samples belong to the open document and are never saved in the CA configuration.
            bool exit = document.Root.Name == "ExitRules";
            bool auditOnly = RuleFile.AuditOnly(document);
            Ui.Show(eventKind, exit);
            Ui.Show(eventLabel, exit);
            outputTab.Header = exit ? "Planned Scripts" : auditOnly ? "Proposed Values" : "Certificate Values";
            AutomationProperties.SetName(values, (string)outputTab.Header);
            values.Columns[0].Header = exit ? "Event" : "Certificate Field";
            values.Columns[1].Header = exit ? "Script" : "Value";
            values.Columns[2].Header = exit ? "Rule" : "Source";
            run.ToolTip = exit ? "List the scripts that would run for this event." :
                auditOnly ? "Audit only. Preview proposed changes without running policy scripts." :
                "Matching enforced scripts run as you and can change external data. Audit-only scripts are skipped.";
            valueNote.Text = exit ? "Preview lists scripts without running them." :
                "Dates assume issuance now. The CA and request determine the final values.";
            if (clearSamples)
                samples.Clear();
            requestFields.Clear();
            var rules = document.Root.Elements("Rule").ToDictionary(r => RuleFile.Key(r, "name"), RuleFile.Names);
            foreach (var binding in document.Root.Elements("Template"))
            {
                var assigned = binding.Elements("Apply").Select(a => rules[RuleFile.Key(a, "rule")]).ToArray();
                if (assigned.Length == 0)
                    continue;
                var names = exit ? ExitActions.ForEvent(assigned, binding, (string)eventKind.SelectedItem)
                    ?.RequestFields ?? Array.Empty<string>() :
                    new CertificateRules.PolicySet(assigned, binding, true, auditOnly).RequestFields.Union(
                        new CertificateRules.PolicySet(assigned, binding, false, auditOnly).RequestFields);
                requestFields[RuleFile.Key(binding, "id")] = names.Where(n => n != "RequesterName").ToArray();
            }
            ClearResults();
        }

        private void EditRequest()
        {
            var dialog = new RequestSamplesDialog(SelectedRequestFields, samples) { Owner = Window.GetWindow(this) };
            if (dialog.ShowDialog() != true)
                return;
            foreach (var pair in dialog.Values)
                samples[pair.Key] = pair.Value;
            ClearResults();
        }

        private void BrowseTemplates() => Ui.BrowseTemplates(browse, () => Directory, names =>
        {
            catalog = names;
            SetTemplates(configured);
            if (IsVisible && template.Items.Count != 0)
            {
                template.Focus();
                template.IsDropDownOpen = true;
            }
        });

        private async void Search()
        {
            var lookup = Directory;
            var timer = Stopwatch.StartNew();
            string text = query.Text.Trim();
            int version = ++searchVersion;
            user.Items.Clear();
            ClearResults();
            search.IsEnabled = false;
            status.Text = "Searching Active Directory…";
            try
            {
                var found = await Task.Run(() => lookup.FindUsers(text));
                OperationLog.Editor.Info(411, "Directory account search completed.", "Results=" + found.Users.Length,
                    "More=" + found.More, "GlobalCatalog=" + lookup.UseGlobalCatalog,
                    "Current=" + (version == searchVersion), "DurationMs=" + timer.ElapsedMilliseconds);
                if (version != searchVersion)
                    return;
                foreach (var choice in found.Users)
                    user.Items.Add(choice);
                if (found.Users.Length == 1 && !found.More)
                    user.SelectedIndex = 0;
                else if (found.Users.Length == 0)
                    status.Text = "No enabled AD accounts matched this search.";
                else
                {
                    status.Text = found.More ? "Showing 50 accounts. Choose an account or narrow your search." :
                        $"Choose one of the {found.Users.Length} matching accounts.";
                    if (IsVisible)
                    {
                        user.Focus();
                        user.IsDropDownOpen = true;
                    }
                }
            }
            catch (Exception error)
            {
                OperationLog.Editor.Error(413, "Directory account search failed.", error,
                    "GlobalCatalog=" + lookup.UseGlobalCatalog, "DurationMs=" + timer.ElapsedMilliseconds);
                if (version == searchVersion)
                    status.Text = "Account search failed. " + error.Message;
            }
            finally { if (version == searchVersion) search.IsEnabled = true; }
        }

        private async void Run()
        {
            // Copy unsaved edits on the UI thread before the worker evaluates matching rules and policy scripts.
            ClearResults();
            int version = previewVersion;
            var timer = Stopwatch.StartNew();
            var selected = (DirectoryLookup.DirectoryUser)user.SelectedItem;
            string id = (string)template.SelectedItem;
            var document = snapshot();
            var sample = new Dictionary<string, string>(samples, RuleFile.Names);
            var lookup = Directory;
            string kind = (string)eventKind.SelectedItem;
            run.IsEnabled = false;
            status.Text = "Evaluating rules…";
            try
            {
                var result = await Task.Run(() => PreviewResult.Read(document, id, selected, lookup, sample, kind));
                OperationLog.Editor.Info(412, "Rule preview completed.", "Template=" + id,
                    "Document=" + document.Root.Name,
                    "Event=" + (document.Root.Name == "ExitRules" ? kind : ""), "Outcome=" + result.Outcome,
                    "Rules=" + result.Matches.Count, "Proposals=" + result.Proposals.Count,
                    "Matched=" + result.Matches.Count(r => r[1].StartsWith("Matched", StringComparison.Ordinal)),
                    "Outputs=" + result.Values.Count, "Current=" + (version == previewVersion),
                    "DurationMs=" + timer.ElapsedMilliseconds);
                if (version != previewVersion)
                    return;
                requestFields[id] = result.RequestFields;
                Ui.Show(request, result.RequestFields.Length != 0);
                foreach (var row in result.Matches)
                    matches.Items.Add(new TableRow(row[0], row[1], row[2]));
                foreach (var row in result.Values)
                    values.Items.Add(new TableRow(row[0], row[1], row[2]));
                foreach (var row in result.Proposals)
                    proposals.Items.Add(new TableRow(row[0], row[1], row[2]));
                Ui.Show(proposalTab, proposals.Items.Count != 0);
                foreach (var grid in new[] { matches, values, proposals })
                    if (grid.Items.Count > 0)
                        grid.CurrentCell = new DataGridCellInfo(grid.Items[0], grid.Columns[0]);
                foreach (var warning in result.Conflicts)
                    conflicts.Items.Add(new TableRow(warning.Earlier, warning.Later, warning.Reason));
                conflictTab.Header = $"Conflicts ({conflicts.Items.Count})";
                Ui.Show(conflictTab, conflicts.Items.Count != 0);
                status.Text = result.Status;
            }
            catch (Exception error)
            {
                OperationLog.Editor.Error(413, "Rule preview failed.", error, "Template=" + id,
                    "DurationMs=" + timer.ElapsedMilliseconds);
                if (version == previewVersion)
                {
                    values.Items.Clear();
                    status.Text = "Preview failed. " + error.Message;
                }
            }
            finally { if (version == previewVersion) run.IsEnabled = true; }
        }
    }

    internal sealed class RequestSamplesDialog : EditDialog
    {
        internal readonly Dictionary<string, string> Values = new Dictionary<string, string>(RuleFile.Names);
        private readonly Dictionary<string, TextBox> editors = new Dictionary<string, TextBox>(RuleFile.Names);

        internal RequestSamplesDialog(string[] names, Dictionary<string, string> samples)
            : base("Preview Request Properties", 580)
        {
            MinWidth = Ui.ScaledWidth(460);
            MaxHeight = Ui.ScaledHeight(620);
            var body = Ui.Grid(new[] { 1d }, 0, 100);
            body.Put(Ui.Note("Enter sample request values. Leave a field blank to mark it absent."), 0, 0);
            var fields = new Fields();
            var keys = new HashSet<char>();
            foreach (string name in names)
            {
                bool multiline = name.StartsWith("Subject.", StringComparison.Ordinal) || name == "RequestAttributes";
                var edit = new TextBox { AcceptsReturn = multiline, MinHeight = multiline ? 48 * Ui.Scale : 30,
                    TextWrapping = multiline ? TextWrapping.Wrap : TextWrapping.NoWrap,
                    VerticalContentAlignment = multiline ? VerticalAlignment.Top : VerticalAlignment.Center };
                samples.TryGetValue(name, out string value);
                edit.Text = value ?? "";

                // Rules refer to these property names. Prefer word initials after "Subject." for the access keys.
                int start = name.IndexOf('.') + 1;
                int? key = Enumerable.Range(0, name.Length).Where(i => char.IsLetter(name[i]))
                    .OrderBy(i => char.IsUpper(name[i]) ? (i >= start ? 0 : 1) : 2).Select(i => (int?)i)
                    .FirstOrDefault(i => keys.Add(char.ToUpperInvariant(name[i.Value])));
                var label = fields.Add(key == null ? name : name.Insert(key.Value, "_"), edit);
                if (multiline)
                {
                    // Line the label up with the first line of text in its multi-line box.
                    label.VerticalAlignment = VerticalAlignment.Top;
                    label.Margin = new Thickness(0, 3, 0, 0);
                }
                if (name == "SubmittedWhen")
                    fields.Add("", Ui.Note("Enter UTC or include an offset, such as 2030-01-01T09:00:00Z."));
                editors.Add(name, edit);
            }
            var scroll = new ScrollViewer { Content = fields, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            body.Put(scroll, 0, 1);
            Frame.Put(body, 0, 0);
            Loaded += (s, e) => editors.Values.FirstOrDefault()?.Focus();
        }

        protected override void Commit()
        {
            foreach (var pair in editors)
                Values[pair.Key] = RequestProperties.Sample(pair.Key, pair.Value.Text);
        }
    }
}
