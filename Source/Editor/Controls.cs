using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Interop;
using System.Windows.Media.Imaging;
using System.Xml.Linq;

namespace CertTailor.Editor
{
    internal static class Ui
    {
        internal static readonly string[] Attributes =
        {
            "accountExpires", "c", "cn", "company", "countryCode", "department", "description", "displayName",
            "distinguishedName", "dNSHostName", "employeeID", "employeeNumber", "givenName", "l", "mail", "manager",
            "memberOf", "mobile", "objectCategory", "objectClass", "objectGUID", "operatingSystem",
            "operatingSystemVersion", "physicalDeliveryOfficeName", "postalCode", "primaryGroupID", "proxyAddresses",
            "sAMAccountName", "sAMAccountType", "servicePrincipalName", "sn", "st", "streetAddress", "telephoneNumber",
            "title", "userPrincipalName"
        };

        private static readonly Uri IconUri =
            new Uri("pack://application:,,,/CertTailor.Editor;component/CertTailor.ico");
        private static readonly BitmapFrame AppIcon = BitmapFrame.Create(IconUri);
        internal static double Scale => Math.Max(1, SystemFonts.MessageFontSize / 13);
        internal static double ScaledWidth(double width) => Math.Min(width * Scale, SystemParameters.WorkArea.Width);
        internal static double ScaledHeight(double height) =>
            Math.Min(height * Scale, SystemParameters.WorkArea.Height);

        internal static void SetupWindow(Window window)
        {
            window.Icon = AppIcon;
            window.UseLayoutRounding = true;
            window.FontSize = 13 * Scale;
            window.Resources.MergedDictionaries.Add(new ResourceDictionary
            {
                Source = new Uri("/CertTailor.Editor;component/Styles.xaml", UriKind.Relative)
            });

            // Use the user's contrast palette for the editor's accents and secondary surfaces.
            if (SystemParameters.HighContrast)
            {
                window.Resources["Accent"] = window.Resources["SecondaryText"] = SystemColors.WindowTextBrush;
                window.Resources["PrimaryText"] = SystemColors.WindowBrush;
                window.Resources["Selection"] = SystemColors.HighlightBrush;
                window.Resources["SelectionText"] = SystemColors.HighlightTextBrush;
                window.Resources["Divider"] = window.Resources["Outline"] = SystemColors.WindowTextBrush;
                window.Resources["Panel"] = window.Resources["Tint"] = SystemColors.WindowBrush;
            }
        }

        internal static Grid Grid(double[] columns, params double[] rows)
        {
            GridLength Length(double weight) =>
                weight == 0 ? GridLength.Auto : new GridLength(weight, GridUnitType.Star);
            var grid = new Grid();
            foreach (double width in columns)
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = Length(width) });
            foreach (double height in rows)
                grid.RowDefinitions.Add(new RowDefinition { Height = Length(height) });
            return grid;
        }

        internal static void Put(this Grid grid, UIElement child, int column, int row)
        {
            System.Windows.Controls.Grid.SetColumn(child, column);
            System.Windows.Controls.Grid.SetRow(child, row);
            grid.Children.Add(child);
        }

        internal static WrapPanel Bar(params UIElement[] controls)
        {
            var bar = new WrapPanel();
            foreach (var control in controls)
                bar.Children.Add(control);
            return bar;
        }

        internal static Button Button(string caption, Action action)
        {
            var button = new Button { Content = caption };
            button.Click += (s, e) => action();
            return button;
        }

        internal static void Show(UIElement element, bool visible) =>
            element.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;

        // Double-clicks on headers, scroll bars and empty space must not open the selected item.
        internal static void OnItemDoubleClick(ItemsControl list, Action open) => list.MouseDoubleClick += (s, e) =>
        {
            if (ItemsControl.ContainerFromElement(list, (DependencyObject)e.OriginalSource) != null)
                open();
        };

        internal static Button TemplateBrowser(ComboBox id, Func<DirectoryLookup> getDirectory)
        {
            // Keep the entered template while the list opens with the names from the directory.
            var browse = new Button { Content = "_Browse Active Directory…" };
            browse.Click += (s, e) => BrowseTemplates(browse, getDirectory, names =>
            {
                string entered = id.Text;
                id.ItemsSource = names;
                id.Text = entered;
                id.Focus();
                id.IsDropDownOpen = true;
            });
            return browse;
        }

        internal static async void BrowseTemplates(Button browse,
            Func<DirectoryLookup> getDirectory, Action<string[]> show)
        {
            // A mode switch can start a new browse before the previous directory responds.
            var owner = Window.GetWindow(browse);
            var lookup = getDirectory();
            var timer = Stopwatch.StartNew();
            bool IsCurrent() => owner.IsLoaded && lookup == getDirectory();
            var caption = browse.Content;
            browse.IsEnabled = false;
            browse.Content = "Loading Templates…";
            try
            {
                var names = await Task.Run(lookup.ListTemplates);
                OperationLog.Editor.Info(410, "Directory templates listed.", "Templates=" + names.Length,
                    "GlobalCatalog=" + lookup.UseGlobalCatalog, "Current=" + IsCurrent(),
                    "DurationMs=" + timer.ElapsedMilliseconds);
                if (IsCurrent())
                    show(names);
            }
            catch (Exception error)
            {
                OperationLog.Editor.Error(413, "Directory template listing failed.", error,
                    "DurationMs=" + timer.ElapsedMilliseconds);
                if (IsCurrent()) Error(owner, error);
            }
            finally
            {
                if (IsCurrent())
                {
                    browse.Content = caption;
                    browse.IsEnabled = true;
                }
            }
        }

        internal static ComboBox Options(params string[] labels) =>
            new ComboBox { ItemsSource = labels, SelectedIndex = 0 };

        internal static ComboBox OpenChoice(string[] suggestions) =>
            new ComboBox { IsEditable = true, IsTextSearchEnabled = true, ItemsSource = suggestions };

        internal static TextBlock Note(string text)
        {
            var note = new TextBlock { Text = text };
            note.SetResourceReference(FrameworkElement.StyleProperty, "Hint");
            return note;
        }

        internal static void Columns(DataGrid grid, bool limitHeight,
            params (string Header, string Property, int Width)[] columns)
        {
            foreach (var column in columns)
            {
                // Keep summaries compact while allowing full values to wrap and scroll.
                var style = new Style(typeof(TextBlock));
                style.Setters.Add(new Setter(FrameworkElement.MarginProperty, new Thickness(8, 5, 8, 5)));
                style.Setters.Add(new Setter(TextBlock.TextWrappingProperty, TextWrapping.Wrap));
                style.Setters.Add(new Setter(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis));
                if (limitHeight)
                    style.Setters.Add(new Setter(FrameworkElement.MaxHeightProperty, 54 * Scale));
                if (column.Property != nameof(TableRow.ShortValue))
                    style.Setters.Add(new Setter(FrameworkElement.ToolTipProperty, new Binding(column.Property)));
                grid.Columns.Add(new DataGridTextColumn
                {
                    Header = column.Header, Binding = new Binding(column.Property), ElementStyle = style,
                    Width = column.Width == 0 ? DataGridLength.SizeToHeader :
                        new DataGridLength(column.Width, DataGridLengthUnitType.Star),
                    ClipboardContentBinding = new Binding(column.Property == nameof(TableRow.ShortValue) ?
                        nameof(TableRow.Second) : column.Property)
                });
            }
        }

        internal static void Error(Window owner, Exception error) =>
            MessageBox.Show(owner, error.Message, "CertTailor", MessageBoxButton.OK, MessageBoxImage.Warning);

        internal static string Required(string value, string field)
        {
            if (string.IsNullOrWhiteSpace(value))
                throw new ArgumentException("Enter " + field + ".");
            return value.Trim();
        }
    }

    internal static class NativeDialogs
    {
        private const int WhCbt = 5, HcbtActivate = 5, GcwAtom = -32, DialogClass = 32770, GwOwner = 4;
        private const int WmGetIcon = 0x007F, WmSetIcon = 0x0080, IconSmall = 0, IconBig = 1;
        private const int GwlStyle = -16, WsMaximizeBox = 0x10000, WsMinimizeBox = 0x20000;
        private delegate IntPtr HookProc(int code, IntPtr window, IntPtr data);

        [DllImport("kernel32.dll")]
        private static extern uint GetCurrentThreadId();
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr SetWindowsHookEx(int type, HookProc callback, IntPtr module, uint thread);
        [DllImport("user32.dll")]
        private static extern bool UnhookWindowsHookEx(IntPtr hook);
        [DllImport("user32.dll")]
        private static extern IntPtr CallNextHookEx(IntPtr hook, int code, IntPtr window, IntPtr data);
        [DllImport("user32.dll")]
        private static extern ushort GetClassWord(IntPtr window, int index);
        [DllImport("user32.dll")]
        private static extern IntPtr GetWindow(IntPtr window, uint relationship);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr SendMessage(IntPtr window, int message, IntPtr type, IntPtr icon);
        [DllImport("user32.dll")]
        private static extern int GetWindowLong(IntPtr window, int index);
        [DllImport("user32.dll")]
        private static extern int SetWindowLong(IntPtr window, int index, int value);

        // Owned dialogs keep their resize border but cannot be minimized or maximized.
        internal static void RemoveSizeBoxes(Window dialog) => dialog.SourceInitialized += (s, e) =>
        {
            var handle = new WindowInteropHelper(dialog).Handle;
            SetWindowLong(handle, GwlStyle, GetWindowLong(handle, GwlStyle) & ~(WsMinimizeBox | WsMaximizeBox));
        };

        internal static void AttachIcons(Window editor)
        {
            var owner = new WindowInteropHelper(editor).Handle;

            // Windows creates its own dialogs for messages, file selection and overwrite prompts.
            IntPtr OnActivate(int code, IntPtr dialog, IntPtr data)
            {
                if (code == HcbtActivate && GetClassWord(dialog, GcwAtom) == DialogClass && IsOwnedBy(dialog, owner))
                {
                    for (int size = IconSmall; size <= IconBig; size++)
                    {
                        var type = (IntPtr)size;
                        var icon = SendMessage(owner, WmGetIcon, type, IntPtr.Zero);
                        if (icon != IntPtr.Zero)
                            SendMessage(dialog, WmSetIcon, type, icon);
                    }
                }
                return CallNextHookEx(IntPtr.Zero, code, dialog, data);
            }

            // The callback and its borrowed icons live as long as their WPF owner.
            HookProc callback = OnActivate;
            var hook = SetWindowsHookEx(WhCbt, callback, IntPtr.Zero, GetCurrentThreadId());
            if (hook != IntPtr.Zero)
                editor.Closed += (s, e) => { UnhookWindowsHookEx(hook); GC.KeepAlive(callback); };
        }

        private static bool IsOwnedBy(IntPtr dialog, IntPtr owner)
        {
            for (var parent = GetWindow(dialog, GwOwner); parent != IntPtr.Zero; parent = GetWindow(parent, GwOwner))
                if (parent == owner)
                    return true;
            return false;
        }
    }

    internal sealed class TableRow
    {
        internal XElement Element { get; }
        public string First { get; }
        public string Second { get; }
        public string Third { get; }
        public string ShortValue => Second.Length > 320 ? Second.Substring(0, 256) + "…" : Second;

        internal TableRow(string first, string second, string third, XElement element = null)
        {
            First = first;
            Second = second;
            Third = third;
            Element = element;
        }
    }

    internal sealed class Fields : Grid
    {
        // A scrolling editor requests a fixed initial viewport and fills any extra height on resize.
        private sealed class EditorArea : Decorator
        {
            protected override Size MeasureOverride(Size constraint) =>
                base.MeasureOverride(new Size(constraint.Width, MinHeight));
        }

        private readonly Dictionary<FrameworkElement, Label> labels = new Dictionary<FrameworkElement, Label>();

        internal Fields()
        {
            VerticalAlignment = VerticalAlignment.Top;
            ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            ColumnDefinitions.Add(new ColumnDefinition());
        }

        internal Label Add(string title, FrameworkElement input, FrameworkElement focusTarget = null,
            double editorHeight = 0)
        {
            int row = RowDefinitions.Count;
            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            var label = new Label { Content = title, Target = focusTarget ?? input };
            labels.Add(input, label);
            AutomationProperties.SetName(focusTarget ?? input, title.Replace("_", ""));
            this.Put(label, 0, row);
            if (editorHeight > 0)
            {
                VerticalAlignment = VerticalAlignment.Stretch;
                RowDefinitions.Add(new RowDefinition());
                var area = new EditorArea { Child = input, MinHeight = editorHeight * Ui.Scale };
                SetColumnSpan(area, 2);
                this.Put(area, 0, row + 1);
            }
            else
                this.Put(input, 1, row);
            return label;
        }

        internal void ShowField(FrameworkElement input, bool visible)
        {
            // A hidden label keeps its width so the inputs stay in place as fields appear and disappear.
            var label = labels[input];
            label.Visibility = visible ? Visibility.Visible : Visibility.Hidden;
            RowDefinitions[GetRow(label)].Height = visible ? GridLength.Auto : new GridLength(0);
            if (input.Parent is EditorArea area)
            {
                RowDefinitions[GetRow(area)].Height = visible ?
                    new GridLength(1, GridUnitType.Star) : new GridLength(0);
                Ui.Show(area, visible);
            }
            Ui.Show(input, visible);
        }

        internal void Reserve(FrameworkElement input, params string[] captions)
        {
            // Captions that an input shows in other modes also reserve their width in the label column.
            foreach (string caption in captions)
                this.Put(new Label { Content = caption.Replace("_", ""), Visibility = Visibility.Hidden }, 0,
                    GetRow(labels[input]));
        }

        internal void Caption(FrameworkElement input, string text)
        {
            labels[input].Content = text;
            AutomationProperties.SetName(input, text.Replace("_", ""));
        }
    }

    internal abstract class EditDialog : Window
    {
        protected readonly Grid Frame = Ui.Grid(new[] { 1d }, 1, 0);

        protected EditDialog(string title, double width, double height = 0)
        {
            Ui.SetupWindow(this);
            Title = title;

            // Grow with the system text size. Dialogs without lists fit their height to the visible fields.
            Width = Ui.ScaledWidth(width + 16);
            if (height == 0)
            {
                SizeToContent = SizeToContent.Height;
                MinHeight = 150;

                // A choice can reveal more fields after Windows has centered the dialog.
                SizeChanged += (s, e) =>
                {
                    if (!IsLoaded || !e.HeightChanged || SizeToContent != SizeToContent.Height)
                        return;
                    var screen = System.Windows.Forms.Screen.FromHandle(new WindowInteropHelper(this).Handle);
                    double dpi = System.Windows.Media.VisualTreeHelper.GetDpi(this).DpiScaleY;
                    MaxHeight = Math.Min(MaxHeight, screen.WorkingArea.Height / dpi);
                    double bottom = screen.WorkingArea.Bottom / dpi;
                    if (Top + ActualHeight > bottom)
                        Top = bottom - Math.Min(ActualHeight, MaxHeight);
                };
            }
            else
                Height = Ui.ScaledHeight(height + 40);
            MaxHeight = SystemParameters.WorkArea.Height;
            WindowStartupLocation = WindowStartupLocation.CenterOwner;
            ShowInTaskbar = false;
            NativeDialogs.RemoveSizeBoxes(this);
            Frame.Margin = new Thickness(14, 12, 14, 11);
            Content = Frame;

            // Keep validation in the dialog so a rejected entry retains the user's selections.
            var ok = Ui.Button("OK", () =>
            {
                try
                {
                    Commit();
                    DialogResult = true;
                }
                catch (Exception error)
                {
                    OperationLog.Editor.Warn(406, "Dialog validation failed.", "Dialog=" + Title,
                        "ErrorType=" + error.GetType().Name);
                    Ui.Error(this, error);
                }
            });

            // The footer ends on the same 2-pixel inset as the fields above it.
            var cancel = new Button { Content = "Cancel", IsCancel = true, Margin = new Thickness(2, 3, 2, 3) };
            ok.IsDefault = true;
            ok.SetResourceReference(StyleProperty, "PrimaryButton");
            ok.MinWidth = cancel.MinWidth = 86 * Ui.Scale;
            var footer = Ui.Bar(ok, cancel);
            footer.HorizontalAlignment = HorizontalAlignment.Right;
            var divider = new Border { Child = footer, BorderThickness = new Thickness(0, 1, 0, 0),
                Margin = new Thickness(2, 12, 0, 0), Padding = new Thickness(0, 8, 0, 0) };
            divider.SetResourceReference(Border.BorderBrushProperty, "Divider");
            Frame.Put(divider, 0, 1);
        }

        protected abstract void Commit();
    }

    internal sealed class ElementList : UserControl
    {
        private readonly ListBox list = new ListBox();
        internal readonly TextBlock EmptyHint = new TextBlock { Margin = new Thickness(12, 6, 12, 6) };
        private readonly Func<XElement, XElement> edit;
        internal event EventHandler Changed;
        internal IEnumerable<XElement> Values => list.Items.Cast<ListBoxItem>().Select(i => (XElement)i.Tag);

        internal ElementList(string label, IEnumerable<XElement> items, Func<XElement, XElement> edit, bool ordered,
            bool alternateKeys = false, params Control[] prefix)
        {
            this.edit = edit;
            AutomationProperties.SetName(list, label);
            EmptyHint.SetResourceReference(StyleProperty, "EmptyHint");
            EmptyHint.DataContext = list;
            foreach (var item in items)
                list.Items.Add(Row(item));

            // A second list in the same dialog takes internal letters so each command keeps a unique access key.
            var add = Ui.Button(alternateKeys ? "A_dd…" : "_Add…", () => Edit(true));
            var change = Ui.Button(alternateKeys ? "Ed_it…" : "_Edit…", () => Edit(false));
            var remove = Ui.Button(alternateKeys ? "Re_move" : "_Remove", () =>
            {
                int index = list.SelectedIndex;
                list.Items.RemoveAt(index);
                list.SelectedIndex = Math.Min(index, list.Items.Count - 1);
                Changed?.Invoke(this, EventArgs.Empty);
            });
            var up = Ui.Button("Move _Up", () => MoveItem(-1));
            var down = Ui.Button("Move D_own", () => MoveItem(1));
            void Update()
            {
                int index = list.SelectedIndex;
                Ui.Show(change, index >= 0);
                Ui.Show(remove, index >= 0);
                Ui.Show(up, ordered && list.Items.Count > 1 && index >= 0);
                down.Visibility = up.Visibility;
                up.IsEnabled = index > 0;
                down.IsEnabled = index >= 0 && index < list.Items.Count - 1;
            }
            list.SelectionChanged += (s, e) => Update();
            Ui.OnItemDoubleClick(list, () => Edit(false));
            if (list.Items.Count > 0)
                list.SelectedIndex = 0;
            Update();
            var layout = Ui.Grid(new[] { 1d }, 0, 1);
            layout.Put(Ui.Bar(prefix.Concat(new Control[] { add, change, remove, up, down }).ToArray()), 0, 0);
            layout.Put(list, 0, 1);
            layout.Put(EmptyHint, 0, 1);
            Content = layout;
        }

        private static ListBoxItem Row(XElement item)
        {
            // Long entries end in an ellipsis and show their full text on hover.
            string text = RuleText.Describe(item);
            var row = new ListBoxItem
            {
                Content = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, MaxHeight = 54 * Ui.Scale,
                    TextTrimming = TextTrimming.CharacterEllipsis },
                ToolTip = text, Tag = item
            };
            AutomationProperties.SetName(row, text);
            return row;
        }

        private void Edit(bool add)
        {
            int index = list.SelectedIndex;
            if (!add && index < 0)
                return;
            var item = edit(add ? null : (XElement)((ListBoxItem)list.Items[index]).Tag);
            if (item == null)
                return;
            if (add)
                index = list.Items.Add(Row(item));
            else
                list.Items[index] = Row(item);
            list.SelectedIndex = index;
            list.ScrollIntoView(list.SelectedItem);
            Changed?.Invoke(this, EventArgs.Empty);
        }

        private void MoveItem(int offset)
        {
            int index = list.SelectedIndex;
            object item = list.Items[index];
            list.Items.RemoveAt(index);
            list.Items.Insert(index + offset, item);
            list.SelectedIndex = index + offset;
            list.ScrollIntoView(list.SelectedItem);
            Changed?.Invoke(this, EventArgs.Empty);
        }
    }
}
