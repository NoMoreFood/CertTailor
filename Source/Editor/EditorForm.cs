using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Xml;
using System.Xml.Linq;
using Microsoft.Win32;
using Forms = System.Windows.Forms;

namespace CertTailor.Editor
{
    internal sealed partial class EditorForm : Window, Forms.IWin32Window
    {
        private XDocument document = EmptyDocument();
        private string file;
        private byte[] openedHash;
        private bool dirty;
        private readonly PreviewPane preview;
        IntPtr Forms.IWin32Window.Handle => new WindowInteropHelper(this).Handle;
        private bool IsExit => document.Root.Name == "ExitRules";
        private IEnumerable<XElement> Rules => document.Root.Elements("Rule");
        private IEnumerable<XElement> Templates => document.Root.Elements("Template");
        private XElement SelectedTemplate => (templates.SelectedItem as ListBoxItem)?.Tag as XElement;
        private static XDocument EmptyDocument() => new XDocument(new XElement("CertificateRules"));

        [STAThread]
        private static void Main(string[] args)
        {
            var app = new Application();
            OperationLog.Editor.Info(400, "Rule editor started.");
            app.Run(new EditorForm(args.FirstOrDefault()));
            OperationLog.Editor.Info(401, "Rule editor closed.");
        }

        internal EditorForm(string initialPath)
        {
            InitializeComponent();
            Ui.SetupWindow(this);
            MinWidth = Ui.ScaledWidth(MinWidth);
            MinHeight = Ui.ScaledHeight(MinHeight);
            Width = Ui.ScaledWidth(Width);
            Height = Ui.ScaledHeight(Height);
            preview = new PreviewPane(() => new XDocument(document));
            previewTab.Content = preview;

            // File commands share their menu and keyboard entry points.
            CommandBindings.Add(new CommandBinding(ApplicationCommands.New, (s, e) =>
            {
                if (MayCloseDocument())
                    SetDocument(EmptyDocument(), null, null);
            }));
            CommandBindings.Add(new CommandBinding(ApplicationCommands.Open, (s, e) => Open()));
            CommandBindings.Add(new CommandBinding(ApplicationCommands.Save, (s, e) => Save(false)));
            CommandBindings.Add(new CommandBinding(ApplicationCommands.SaveAs, (s, e) => Save(true)));
            InputBindings.Add(new KeyBinding(ApplicationCommands.SaveAs, Key.S,
                ModifierKeys.Control | ModifierKeys.Shift));
            newExit.Click += (s, e) =>
            {
                if (MayCloseDocument())
                    SetDocument(new XDocument(new XElement("ExitRules")), null, null);
            };
            exitMetadata.Click += (s, e) =>
            {
                var dialog = new MetadataDialog(document.Root) { Owner = this };
                if (dialog.ShowDialog() == true)
                    RecordEdit("ExitMetadata");
            };
            exit.Click += (s, e) => Close();
            auditOnly.Click += (s, e) =>
            {
                document.Root.SetAttributeValue("auditOnly", auditOnly.IsChecked);
                RecordEdit("PolicyMode", auditOnly.IsChecked ? "AuditOnly" : "Enforce");
                status.Text = auditOnly.IsChecked ?
                    "All policy rules are in audit mode. Policy scripts are skipped. Exit rules still run." :
                    "Enforcement enabled for rules without Audit Only checked.";
            };
            globalCatalog.Click += (s, e) =>
            {
                document.Root.SetAttributeValue("useGlobalCatalog", globalCatalog.IsChecked);
                preview.SetDirectory(globalCatalog.IsChecked);
                RecordEdit("DirectoryMode", globalCatalog.IsChecked ? "GlobalCatalog" : "DomainController");
            };

            // All editor copies share the guide managed by the MSI, including custom install locations.
            if (Registry.GetValue(@"HKEY_LOCAL_MACHINE\Software\CertTailor\Setup", "InstallFolder", null)
                is string folder)
            {
                string tools = Path.Combine(folder, "Tools");
                string guide = Path.Combine(tools, "Administration-Guide.pdf");

                // The Start menu shortcut opens the active rules on a CA. Explicit files take precedence.
                if (string.IsNullOrEmpty(initialPath) && string.Equals(tools,
                    AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                {
                    string live = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                        "CertTailor", "Rules.xml");
                    if (File.Exists(live))
                        initialPath = live;
                }
                if (File.Exists(guide))
                {
                    Ui.Show(help, true);
                    CommandBindings.Add(new CommandBinding(ApplicationCommands.Help, (s, e) => OpenGuide(guide)));
                }
            }

            // Templates retain their own order when several templates share the same rule.
            Ui.Columns(library, true, ("Rule Name", "First", 26), ("Match Criteria", "Second", 32),
                ("Transformations", "Third", 42));
            Ui.Columns(assigned, true, ("Order", "First", 0), ("Rule Name", "Second", 39),
                ("Transformations", "Third", 61));
            Ui.Columns(conflicts, false, ("Template", "First", 21), ("Rules", "Second", 33),
                ("Potential Conflict", "Third", 46));
            showTemplate.Click += (s, e) => ShowConflict();
            Ui.OnItemDoubleClick(conflicts, ShowConflict);
            newRule.Click += (s, e) => EditRule(null);
            editRule.Click += (s, e) => EditRule(Selected(library));
            deleteRule.Click += (s, e) => DeleteRule();
            addTemplate.Click += (s, e) => EditTemplate(null);
            editTemplate.Click += (s, e) => EditTemplate(SelectedTemplate);
            deleteTemplate.Click += (s, e) => DeleteTemplate();
            choose.Click += (s, e) => ChooseRules();
            unassign.Click += (s, e) =>
            {
                var apply = Selected(assigned);
                apply.Remove();
                RecordEdit("UnassignRule", RuleFile.Key(apply, "rule"));
                ShowAssignments();
            };
            up.Click += (s, e) => MoveAssignment(-1);
            down.Click += (s, e) => MoveAssignment(1);
            library.SelectionChanged += (s, e) => UpdateButtons();
            assigned.SelectionChanged += (s, e) => UpdateButtons();
            templates.SelectionChanged += (s, e) => ShowAssignments();
            Ui.OnItemDoubleClick(library, () => { if (Selected(library) != null) EditRule(Selected(library)); });
            Ui.OnItemDoubleClick(templates, () => { if (SelectedTemplate != null && Rules.Any()) ChooseRules(); });
            Ui.OnItemDoubleClick(assigned, () =>
            {
                var row = Selected(assigned);
                if (row != null)
                    EditRule(FindRule(RuleFile.Key(row, "rule")));
            });
            tabs.SelectionChanged += (s, e) =>
            {
                if (e.OriginalSource != tabs)
                    return;
                if (e.RemovedItems.Contains(bindingsTab) && SelectedTemplate != null)
                    preview.SelectTemplate(RuleFile.Key(SelectedTemplate, "id"));
                if (eventsTab.IsSelected && eventsTab.Content == null)
                    eventsTab.Content = new EventsPane();
                MinHeight = Ui.ScaledHeight(previewTab.IsSelected || eventsTab.IsSelected ? 540 : 390);
            };
            PreviewKeyDown += (s, e) =>
            {
                if (e.Key == Key.F5 && eventsTab.IsSelected && eventsTab.Content is EventsPane events)
                {
                    e.Handled = true;
                    events.Refresh();
                }
            };
            SourceInitialized += (s, e) => NativeDialogs.AttachIcons(this);
            Closing += (s, e) => e.Cancel = !MayCloseDocument();
            Closed += (s, e) => preview.CancelPending();
            Loaded += (s, e) => { StartDocument(initialPath); library.Focus(); };
        }

        private static XElement Selected(DataGrid list) => (list.SelectedItem as TableRow)?.Element;

        private static void AddRow(DataGrid list, XElement element, string first, string second, string third) =>
            list.Items.Add(new TableRow(first, second, third, element));

        private static void SelectRow(DataGrid list, XElement element)
        {
            var row = list.Items.Cast<TableRow>().FirstOrDefault(i => i.Element == element);
            row = row ?? list.Items.Cast<TableRow>().FirstOrDefault();
            list.SelectedItem = row;
            if (row != null)
                list.ScrollIntoView(row);
        }

        private XElement FindRule(string name) =>
            Rules.First(r => RuleFile.Names.Equals(RuleFile.Key(r, "name"), name));

        private void RefreshLists(XElement selectRule = null, XElement selectTemplate = null)
        {
            selectRule = selectRule ?? Selected(library);
            selectTemplate = selectTemplate ?? SelectedTemplate;
            library.Items.Clear();
            foreach (var rule in Rules)
                AddRow(library, rule, RuleFile.Key(rule, "name"),
                    RuleText.Summary(rule, true), RuleText.Summary(rule, false));
            SelectRow(library, selectRule);
            templates.Items.Clear();
            foreach (var template in Templates)
            {
                string id = RuleFile.Key(template, "id");
                var item = new ListBoxItem { Tag = template, ToolTip = id,
                    Content = new TextBlock { Text = id, TextTrimming = TextTrimming.CharacterEllipsis } };
                AutomationProperties.SetName(item, id);
                templates.Items.Add(item);
            }
            templates.SelectedItem = templates.Items.Cast<ListBoxItem>().FirstOrDefault(i => i.Tag == selectTemplate);
            if (templates.SelectedIndex < 0 && templates.Items.Count != 0)
                templates.SelectedIndex = 0;
            if (templates.SelectedItem != null)
                templates.ScrollIntoView(templates.SelectedItem);
            ShowAssignments();
            preview.SetTemplates(Templates.Select(t => RuleFile.Key(t, "id")));
        }

        private void ShowAssignments(XElement select = null)
        {
            assigned.Items.Clear();
            var rows = SelectedTemplate?.Elements("Apply") ?? Enumerable.Empty<XElement>();
            var definitions = Rules.ToDictionary(rule => RuleFile.Key(rule, "name"), RuleFile.Names);
            foreach (var apply in rows)
            {
                var rule = definitions[RuleFile.Key(apply, "rule")];
                AddRow(assigned, apply, (assigned.Items.Count + 1).ToString(),
                    RuleFile.Key(rule, "name"), RuleText.Summary(rule, false));
            }
            SelectRow(assigned, select);
            assignmentHint.Text = SelectedTemplate == null ? "Each template has its own list of rules." :
                !Rules.Any() ? "Create a rule in the Rule Library first." : "Use Choose Rules to assign rules here.";
            UpdateButtons();
        }

        private void CheckConflicts()
        {
            conflicts.Items.Clear();
            if (!IsExit)
            {
                // Resolve draft assignments in execution order. Bound the size of an unusually large report.
                var rules = Rules.ToDictionary(rule => RuleFile.Key(rule, "name"), RuleFile.Names);
                string Label(string name) => rules.TryGetValue(name.Trim(), out var rule) &&
                    RuleFile.IsAuditRule(rule) ? name + " (Audit Only)" : name;
                foreach (var template in Templates)
                {
                    var ordered = template.Elements("Apply").Select(a => rules[RuleFile.Key(a, "rule")]);
                    foreach (var warning in RuleConflict.Potential(ordered).Take(200 - conflicts.Items.Count))
                        AddRow(conflicts, template, RuleFile.Key(template, "id"),
                            Label(warning.Earlier) + Environment.NewLine + Label(warning.Later), warning.Reason);
                    if (conflicts.Items.Count == 200)
                        break;
                }
            }
            int count = conflicts.Items.Count;
            conflictTab.Header = count == 200 ? "Conflicts (200+)" : $"Conflicts ({count})";
            if (count == 0 && conflictTab.IsSelected)
                tabs.SelectedIndex = 0;
            Ui.Show(conflictTab, count != 0);
            if (count != 0)
                conflicts.SelectedIndex = 0;
        }

        private void ShowConflict()
        {
            var template = Selected(conflicts);
            if (template == null)
                return;
            templates.SelectedItem = templates.Items.Cast<ListBoxItem>().First(i => i.Tag == template);
            bindingsTab.IsSelected = true;
            templates.ScrollIntoView(templates.SelectedItem);
            assigned.Focus();
        }

        private void UpdateButtons()
        {
            Ui.Show(editRule, Selected(library) != null);
            deleteRule.Visibility = editRule.Visibility;
            Ui.Show(editTemplate, SelectedTemplate != null);
            deleteTemplate.Visibility = choose.Visibility = editTemplate.Visibility;
            choose.IsEnabled = Rules.Any();
            int index = assigned.SelectedIndex;
            Ui.Show(unassign, index >= 0);
            Ui.Show(up, index >= 0 && assigned.Items.Count > 1);
            down.Visibility = up.Visibility;
            up.IsEnabled = index > 0;
            down.IsEnabled = index >= 0 && index < assigned.Items.Count - 1;
        }

        private void EditRule(XElement original)
        {
            var others = Rules.Where(r => r != original).Select(r => RuleFile.Key(r, "name"));
            var assignedTo = original == null ? Enumerable.Empty<string>() :
                AssignmentsTo(RuleFile.Key(original, "name")).Select(a => RuleFile.Key(a.Parent, "id"));
            var dialog = new RuleDialog(original, others, assignedTo, IsExit)
                { Owner = this, Directory = preview.Directory };
            if (dialog.ShowDialog() != true)
                return;
            var rule = new XElement(dialog.Result);
            if (original == null)
                RuleFile.InsertRule(document, rule);
            else
            {
                // Rename references in every template as part of the same in-memory edit.
                string oldName = RuleFile.Key(original, "name");
                foreach (var apply in AssignmentsTo(oldName))
                    apply.SetAttributeValue("rule", RuleFile.Key(rule, "name"));
                original.ReplaceWith(rule);
            }
            RecordEdit(original == null ? "CreateRule" : "EditRule", RuleFile.Key(rule, "name"));
            RefreshLists(rule);
        }

        private IEnumerable<XElement> AssignmentsTo(string name) => Templates.Elements("Apply")
            .Where(a => RuleFile.Names.Equals(RuleFile.Key(a, "rule"), name));

        private void DeleteRule()
        {
            var rule = Selected(library);
            string name = RuleFile.Key(rule, "name");
            var references = AssignmentsTo(name).ToArray();
            string scope = references.Length == 0 ? "" : " and remove it from " +
                string.Join(", ", references.Select(a => RuleFile.Key(a.Parent, "id")));
            if (MessageBox.Show(this, $"Delete '{name}'{scope}?", "Delete Rule", MessageBoxButton.YesNo,
                MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes)
                return;
            references.Remove();
            rule.Remove();
            RecordEdit("DeleteRule", name);
            RefreshLists();
        }

        private void EditTemplate(XElement original)
        {
            var others = Templates.Where(t => t != original).Select(t => RuleFile.Key(t, "id"));
            var dialog = new TemplateDialog(original, others, preview.Directory, IsExit) { Owner = this };
            if (dialog.ShowDialog() != true)
                return;
            var template = original ?? new XElement("Template");
            template.SetAttributeValue("id", dialog.Identifier);
            template.SetAttributeValue("lookupRequestProperty", dialog.LookupProperty);
            template.SetAttributeValue("lookupUserAttribute", dialog.LookupAttribute);
            if (original == null)
                document.Root.Add(template);
            RecordEdit(original == null ? "CreateTemplate" : "EditTemplate", dialog.Identifier);
            RefreshLists(null, template);
        }

        private void DeleteTemplate()
        {
            var template = SelectedTemplate;
            string id = RuleFile.Key(template, "id");
            if (MessageBox.Show(this, $"Remove template '{id}' and its rule assignments from this configuration?",
                "Delete Template", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No)
                != MessageBoxResult.Yes)
                return;
            template.Remove();
            RecordEdit("DeleteTemplate", id);
            RefreshLists();
        }

        private void ChooseRules()
        {
            var template = SelectedTemplate;
            var dialog = new AssignmentDialog(Rules, template) { Owner = this };
            if (dialog.ShowDialog() != true)
                return;
            var selected = new HashSet<string>(dialog.Chosen, RuleFile.Names);
            foreach (var apply in template.Elements("Apply").ToArray())
                if (!selected.Remove(RuleFile.Key(apply, "rule")))
                    apply.Remove();
            foreach (string name in dialog.Chosen.Where(selected.Contains))
                template.Add(new XElement("Apply", new XAttribute("rule", name)));
            RecordEdit("AssignRules", RuleFile.Key(template, "id"));
            ShowAssignments();
        }

        private void MoveAssignment(int offset)
        {
            var apply = Selected(assigned);
            var other = offset < 0 ? apply.ElementsBeforeSelf("Apply").Last() :
                apply.ElementsAfterSelf("Apply").First();
            apply.Remove();
            if (offset < 0)
                other.AddBeforeSelf(apply);
            else
                other.AddAfterSelf(apply);
            RecordEdit(offset < 0 ? "MoveRuleUp" : "MoveRuleDown", RuleFile.Key(apply, "rule"));
            ShowAssignments(apply);
        }

        private void StartDocument(string path)
        {
            SetDocument(EmptyDocument(), null, null);
            try
            {
                if (!string.IsNullOrEmpty(path))
                    LoadFile(path, false);
                else
                {
                    var local = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Rules.xml");
                    if (!File.Exists(local))
                        local = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ExitRules.xml");
                    var sample = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Rules.example.xml");
                    if (File.Exists(local))
                        LoadFile(local, false);
                    else if (File.Exists(sample))
                        LoadFile(sample, true);
                }
            }
            catch (Exception error) { Ui.Error(this, error); }
        }

        private void OpenGuide(string path)
        {
            try
            {
                Process.Start(new ProcessStartInfo(path) { UseShellExecute = true })?.Dispose();
            }
            catch (Exception error)
            {
                MessageBox.Show(this, $"Could not open the administration guide.\n\n{path}\n\n{error.Message}",
                    "CertTailor", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        private void Open()
        {
            try
            {
                string path = ChooseFile(false);
                if (path != null && MayCloseDocument())
                    LoadFile(path, false);
            }
            catch (Exception error) { Ui.Error(this, error); }
        }

        private string ChooseFile(bool save)
        {
            const string rules = "Rule Files (*.xml)|*.xml";
            string defaultName = IsExit ? "ExitRules.xml" : "Rules.xml";
            FileDialog dialog = save ?
                (FileDialog)new SaveFileDialog { DefaultExt = "xml", FileName = file ?? defaultName } :
                new OpenFileDialog();
            dialog.Filter = save ? rules : rules + "|All Files (*.*)|*.*";
            try { return dialog.ShowDialog(this) == true ? dialog.FileName : null; }
            catch (COMException error) when (error.HResult == unchecked((int)0x80040111) ||
                error.HResult == unchecked((int)0x80040154))
            {
                // Server Core can provide the classic common dialog without the shell's file-dialog COM class.
                using (Forms.FileDialog classic = save ? (Forms.FileDialog)new Forms.SaveFileDialog() :
                    new Forms.OpenFileDialog())
                {
                    classic.AutoUpgradeEnabled = false;
                    classic.Filter = dialog.Filter;
                    classic.DefaultExt = dialog.DefaultExt;
                    classic.FileName = dialog.FileName;
                    return classic.ShowDialog(this) == Forms.DialogResult.OK ? classic.FileName : null;
                }
            }
        }

        private static byte[] Digest(Stream stream)
        {
            stream.Position = 0;
            using (var sha = SHA256.Create())
                return sha.ComputeHash(stream);
        }

        private void LoadFile(string path, bool asExample)
        {
            try
            {
                using (var stream = File.OpenRead(path))
                {
                    var loaded = RuleFile.OpenForEditing(stream);
                    SetDocument(loaded, asExample ? null : Path.GetFullPath(path), asExample ? null : Digest(stream));
                    if (asExample)
                        status.Text = "Example rules loaded. Save As to create a configuration.";
                }
                OperationLog.Editor.Info(407, "Rules opened.", "File=" + path, "Example=" + asExample);
            }
            catch (Exception error)
            {
                OperationLog.Editor.Error(403, "Could not open rules.", error, "File=" + path);
                throw;
            }
        }

        private void SetDocument(XDocument value, string path, byte[] hash)
        {
            document = value;
            Ui.Show(policy, !IsExit);
            auditOnly.IsChecked = RuleFile.AuditOnly(document);
            Ui.Show(exitMetadata, IsExit);
            library.Columns[2].Header = assigned.Columns[2].Header = IsExit ? "PowerShell Action" : "Transformations";
            globalCatalog.IsChecked = RuleFile.UsesGlobalCatalog(document);
            preview.SetDirectory(globalCatalog.IsChecked);
            file = path;
            openedHash = hash;
            dirty = false;
            preview.SetRequestFields(document, true);
            RefreshLists();
            CheckConflicts();
            UpdateTitle();
            OperationLog.Editor.Info(408, "Editor document selected.", "Document=" + document.Root.Name,
                "File=" + (path ?? "Untitled"), "Rules=" + Rules.Count(), "Templates=" + Templates.Count());
        }

        private void RecordEdit(string operation, string target = null)
        {
            Changed();
            OperationLog.Editor.Info(405, "Draft configuration edited.", "Operation=" + operation,
                "Document=" + document.Root.Name, "File=" + (file ?? "Untitled"), "Target=" + target);
        }

        private void Changed()
        {
            dirty = true;
            preview.SetRequestFields(document, false);
            CheckConflicts();
            UpdateTitle();
        }

        private void UpdateTitle()
        {
            mode.Text = IsExit ? "Exit Rules" : auditOnly.IsChecked ? "Policy Rules · Audit Only" : "Policy Rules";
            string name = Path.GetFileName(file) ?? (IsExit ? "Untitled Exit Rules" : "Untitled Rules");
            Title = name + (dirty ? "*" : "") + " — CertTailor Rule Editor";
            status.Text = file ?? "New Configuration";
        }

        private bool MayCloseDocument()
        {
            if (!dirty)
                return true;
            var answer = MessageBox.Show(this, "Save changes to this rule configuration?", "CertTailor",
                MessageBoxButton.YesNoCancel, MessageBoxImage.Question);
            if (answer == MessageBoxResult.No)
                OperationLog.Editor.Info(404, "Unsaved changes discarded.", "File=" + (file ?? "Untitled"));
            return answer == MessageBoxResult.No || (answer == MessageBoxResult.Yes && Save(false));
        }

        private bool Save(bool saveAs)
        {
            try
            {
                string path = saveAs || file == null ? ChooseFile(true) : file;
                if (path == null)
                    return false;
                SaveTo(path);
                return true;
            }
            catch (Exception error) { Ui.Error(this, error); return false; }
        }

        internal void SaveTo(string path)
        {
            path = Path.GetFullPath(path);
            string temp = Path.Combine(Path.GetDirectoryName(path), Path.GetRandomFileName());
            string programFiles = Environment.GetEnvironmentVariable("ProgramW6432") ??
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string installed = Path.Combine(programFiles, "CertTailor", "Rules.xml");
            string exitDir = Path.Combine(Path.GetDirectoryName(installed), "Exit");
            bool activePolicy = RuleFile.Names.Equals(path, installed);
            bool activeExit = RuleFile.Names.Equals(path, Path.Combine(exitDir, "ExitRules.xml"));
            string target = activePolicy ? "InstalledPolicy" : activeExit ? "InstalledExit" : "File";
            bool staged = false;
            try
            {
                // Validate the actual serialized file. The installed configuration also receives the CA preflight.
                using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    staged = true;
                    var settings = new XmlWriterSettings
                        { Encoding = new UTF8Encoding(false), Indent = true, NewLineChars = "\r\n" };
                    using (var writer = XmlWriter.Create(stream, settings))
                        document.Save(writer);
                }
                byte[] savedHash;
                using (var stream = File.OpenRead(temp))
                {
                    if (activePolicy)
                        PolicyModule.ValidateRules(temp);
                    else if (activeExit)
                        ExitActions.Load(temp, Path.Combine(exitDir, "Scripts"), out _, out _);
                    else
                        RuleFile.BindForEditor(RuleFile.Read(stream));
                    savedHash = Digest(stream);
                }

                // Keep the existing file intact on errors and detect edits made since this copy was opened.
                using (new FileStream(path + ".CertTailor.lock", FileMode.CreateNew, FileAccess.Write,
                    FileShare.None, 1, FileOptions.DeleteOnClose))
                {
                    if (RuleFile.Names.Equals(file, path))
                    {
                        if (!File.Exists(path))
                            throw new IOException("The open file was removed. Use Save As to choose a destination.");
                        using (var current = File.OpenRead(path))
                            if (!openedHash.SequenceEqual(Digest(current)))
                                throw new IOException("The file changed on disk. Reopen it or use Save As.");
                    }

                    void Publish()
                    {
                        if (File.Exists(path))
                            File.Replace(temp, path, null);
                        else
                            File.Move(temp, path);
                    }

                    // Only an account change alters the dispatcher. Publish the rules in the same transaction.
                    string account = (string)document.Root.Attribute("serviceAccount");
                    if (activeExit && (!File.Exists(path) || !RuleFile.Names.Equals(account,
                        (string)XDocument.Load(path).Root.Attribute("serviceAccount"))))
                    {
                        using (File.Open(Path.Combine(exitDir, @"Queue\Pending\.dispatcher.lock"),
                            FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
                            ExitActions.ApplyAccount(exitDir, account, null, Publish);
                    }
                    else
                        Publish();
                }
                file = path;
                openedHash = savedHash;
                dirty = false;
                UpdateTitle();
                status.Text = activePolicy || activeExit ? "Rules saved. Restart Certificate Services to apply them." :
                    "Saved " + path;
                OperationLog.Editor.Info(402, "Validated rules saved.", "File=" + path, "Target=" + target,
                    "Rules=" + Rules.Count(), "Templates=" + Templates.Count());
            }
            catch (Exception error)
            {
                OperationLog.Editor.Error(403, "Could not save rules.", error, "File=" + path, "Target=" + target);
                throw;
            }
            finally
            {
                if (staged)
                    File.Delete(temp);
            }
        }
    }

    internal sealed class AssignmentDialog : EditDialog
    {
        private readonly ListBox list = new ListBox();
        internal string[] Chosen { get; private set; }

        internal AssignmentDialog(IEnumerable<XElement> rules, XElement template)
            : base("Choose Rules — " + RuleFile.Key(template, "id"), 465, 320)
        {
            MinWidth = Ui.ScaledWidth(350);
            MinHeight = Ui.ScaledHeight(240);
            AutomationProperties.SetName(list, "Rules Assigned to Template");
            var selected = new HashSet<string>(template.Elements("Apply").Select(a => RuleFile.Key(a, "rule")),
                RuleFile.Names);
            foreach (var rule in rules)
            {
                string name = RuleFile.Key(rule, "name");
                string label = RuleFile.IsAuditRule(rule) ? name + " (Audit Only)" : name;
                var check = new CheckBox { Content = new TextBlock { Text = label, TextWrapping = TextWrapping.Wrap },
                    Tag = name, IsChecked = selected.Contains(name) };
                AutomationProperties.SetName(check, label);
                list.Items.Add(check);
            }
            var body = Ui.Grid(new[] { 1d }, 0, 1);
            body.Put(Ui.Note("Check the rules to assign. Set their order on the Templates tab."), 0, 0);
            body.Put(list, 0, 1);
            Frame.Put(body, 0, 0);
            Loaded += (s, e) => list.Focus();
        }

        protected override void Commit() => Chosen = list.Items.Cast<CheckBox>()
            .Where(c => c.IsChecked == true).Select(c => (string)c.Tag).ToArray();
    }

    internal sealed class TemplateDialog : EditDialog
    {
        private readonly ComboBox id = Ui.OpenChoice(Array.Empty<string>());
        private readonly ComboBox lookup = Ui.Options("CA-Approved Requester", "Match a Request Property");
        private readonly ComboBox property = Ui.Options(RequestProperties.Names);
        private readonly ComboBox attribute = Ui.OpenChoice(Ui.Attributes);
        private readonly HashSet<string> otherIds;
        internal string Identifier { get; private set; }
        internal string LookupProperty => lookup.SelectedIndex == 0 ? null : property.Text;
        internal string LookupAttribute => lookup.SelectedIndex == 0 ? null :
            Ui.Required(attribute.Text, "an AD attribute");

        internal TemplateDialog(XElement original, IEnumerable<string> others, DirectoryLookup directory,
            bool exit)
            : base(original == null ? "Add Template" : "Edit Template", 560)
        {
            otherIds = new HashSet<string>(others, RuleFile.Names);
            MinWidth = Ui.ScaledWidth(450);
            var fields = new Fields();
            id.Text = (string)original?.Attribute("id") ?? "";
            fields.Add("Template _Name or OID", id);
            fields.Add("", Ui.TemplateBrowser(id, () => directory));
            if (!exit)
                fields.Add("", Ui.Note("Certificate changes require an enabled AD user, computer " +
                    "or managed service account."));
            fields.Add("Target Acco_unt Lookup", lookup);
            fields.Add("_Request Property", property);
            fields.Add("AD Lookup _Attribute", attribute);
            var note = Ui.Note("The lookup must identify the enrollee approved by the CA.");
            fields.Add("", note);
            string configured = (string)original?.Attribute("lookupRequestProperty");
            lookup.SelectedIndex = configured == null ? 0 : 1;
            property.SelectedItem = configured == null ? "Subject.EMail" : RequestProperties.Canonical(configured);
            attribute.Text = (string)original?.Attribute("lookupUserAttribute") ?? "mail";
            Action update = () =>
            {
                foreach (var input in new FrameworkElement[] { property, attribute, note })
                    fields.ShowField(input, lookup.SelectedIndex == 1);
            };
            lookup.SelectionChanged += (s, e) => update();
            update();
            Frame.Put(new ScrollViewer { Content = fields, VerticalScrollBarVisibility = ScrollBarVisibility.Auto },
                0, 0);
            Loaded += (s, e) => id.Focus();
        }

        protected override void Commit()
        {
            Identifier = Ui.Required(id.Text, "a template common name or OID");
            if (otherIds.Contains(Identifier))
                throw new ArgumentException($"Template '{Identifier}' already exists.");
            var test = new XElement("Template", new XAttribute("id", Identifier));
            test.SetAttributeValue("lookupRequestProperty", LookupProperty);
            test.SetAttributeValue("lookupUserAttribute", LookupAttribute);
            RuleFile.Bind(new XDocument(new XElement("CertificateRules", test)));
        }
    }
}
