using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Xml.Linq;

namespace CertTailor.Editor
{
    internal sealed class Options
    {
        private readonly (string Key, string Label)[] items;
        internal Options(params (string Key, string Label)[] items) => this.items = items;
        internal ComboBox Picker() => Ui.Options(items.Select(x => x.Label).ToArray());
        internal string Key(ComboBox box) => items[box.SelectedIndex].Key;
        internal string Label(string key) => items.First(x => x.Key == key).Label;
        internal void Select(ComboBox box, string key) =>
            box.SelectedIndex = Array.FindIndex(items, x => x.Key == key);
    }

    internal static class RuleText
    {
        internal static readonly string[] TemplateAttributes =
        {
            "cn", "displayName", "description", "msPKI-Cert-Template-OID", "msPKI-Template-Schema-Version",
            "msPKI-Template-Minor-Revision", "msPKI-Minimal-Key-Size", "msPKI-Certificate-Name-Flag",
            "msPKI-Enrollment-Flag", "msPKI-Private-Key-Flag", "pKIExtendedKeyUsage", "revision"
        };
        internal static readonly Options Comparisons = new Options(
            ("equals", "Equals"), ("notEquals", "Does Not Equal"), ("contains", "Contains"),
            ("startsWith", "Starts With"), ("endsWith", "Ends With"),
            ("present", "Is Present"), ("absent", "Is Absent"));
        internal static readonly Options Actions = new Options(
            ("Subject", "Set Subject Field"), ("SubjectAlternativeName", "Set Subject Alternative Names"),
            ("AddSubjectAlternativeName", "Add Subject Alternative Names"),
            ("RemoveSubjectAlternativeName", "Remove Subject Alternative Names"),
            ("KeyUsage", "Change Key Usage"), ("AddExtendedKeyUsage", "Add Extended Key Usage"),
            ("RemoveExtendedKeyUsage", "Remove Extended Key Usage"), ("ChangePolicyOid", "Change Policy OID"),
            ("MaxValidity", "Limit Validity in Days"), ("NotBefore", "Set Earliest Start"),
            ("NotAfter", "Set Latest Expiration"), ("Extension", "Set Extension"),
            ("RemoveExtension", "Remove Extension"), ("Script", "Run PowerShell Script"),
            ("UseTemplate", "Use Another Template"));
        internal static readonly Options SubjectFields = new Options(
            ("CommonName", "Common Name"), ("Country", "Country"), ("DeviceSerialNumber", "Device Serial Number"),
            ("DomainComponent", "Domain Component"), ("EMail", "Email"), ("GivenName", "Given Name"),
            ("Initials", "Initials"), ("Locality", "Locality"), ("Organization", "Organization"),
            ("OrgUnit", "Organizational Unit"), ("State", "State"), ("StreetAddress", "Street Address"),
            ("SurName", "Surname"), ("Title", "Title"), ("UnstructuredAddress", "Unstructured Address"),
            ("UnstructuredName", "Unstructured Name"));
        internal static readonly Options Alternatives = new Options(
            ("Email", "Email Address"), ("Upn", "User Principal Name"), ("Dns", "DNS Name"),
            ("Ip", "IP Address"), ("Uri", "URI"));
        internal static readonly Options Encodings = new Options(
            ("utf8", "UTF-8 String"), ("ia5", "IA5 String (ASCII)"), ("octets", "Octet String"), ("der", "Raw DER"));

        internal static readonly Options KeyUsageOperations = new Options(("set", "Set"), ("add", "Add"),
            ("remove", "Remove"));
        internal static readonly Options PolicyOperations = new Options(("add", "Add"), ("remove", "Remove"));
        internal static readonly Options PolicyTypes = new Options(("application", "Windows Application Policies"),
            ("issuance", "Issuance Policies"));
        internal static readonly (X509KeyUsageFlags Value, string Label)[] KeyUsages =
        {
            (X509KeyUsageFlags.DigitalSignature, "Digital Signature"),
            (X509KeyUsageFlags.NonRepudiation, "Content Commitment"),
            (X509KeyUsageFlags.KeyEncipherment, "Key Encipherment"),
            (X509KeyUsageFlags.DataEncipherment, "Data Encipherment"),
            (X509KeyUsageFlags.KeyAgreement, "Key Agreement"),
            (X509KeyUsageFlags.KeyCertSign, "Certificate Signing"),
            (X509KeyUsageFlags.CrlSign, "CRL Signing"),
            (X509KeyUsageFlags.EncipherOnly, "Encipher Only"),
            (X509KeyUsageFlags.DecipherOnly, "Decipher Only")
        };

        internal static IEnumerable<string> KeyUsageLabels(X509KeyUsageFlags flags) =>
            KeyUsages.Where(usage => (flags & usage.Value) != 0).Select(usage => usage.Label);

        internal static string Operator(XAttribute comparison) => comparison.Name == "exists"
            ? ((bool)comparison ? "present" : "absent") : comparison.Name.LocalName;

        internal static string Summary(XElement rule, bool conditions)
        {
            if (!conditions && rule.Attribute("script") != null)
                return string.Join(", ", ExitActions.Words((string)rule.Attribute("events"))) +
                    " · " + (string)rule.Attribute("script");
            var elements = rule.Elements().Where(e => (e.Name == "When") == conditions).Select(Describe);
            string joiner = conditions ? ((string)rule.Attribute("match") == "any" ? " or " : " and ") :
                Environment.NewLine;
            string text = string.Join(joiner, elements);
            if (!conditions && RuleFile.IsAuditRule(rule))
                return "Audit Only · " + text;
            return conditions && text.Length == 0 ? (rule.Attribute("script") == null &&
                !CertificateRules.SelectsTemplate(rule) ? "All Eligible Accounts" : "All Requests") : text;
        }

        internal static string Describe(XElement item)
        {
            string type = item.Name.LocalName;
            string attribute = (string)item.Attribute("attribute");
            string template = (string)item.Attribute("templateAttribute");
            string property = attribute != null ? "Account " + attribute : template != null ?
                "Template " + template : "Request property “" + (string)item.Attribute("requestProperty") + "”";
            string source = item.Attribute("value") == null ? property : "“" + (string)item.Attribute("value") + "”";
            if (item.Attribute("pattern") != null)
                source += " (regex “" + (string)item.Attribute("pattern") + "” → “" +
                    (string)item.Attribute("replacement") + "”)";
            switch (type)
            {
                case "When":
                    var comparison = CertificateRules.Comparisons(item).Single();
                    if (comparison.Name == "inChain")
                        return "Member of “" + comparison.Value + "” (including nested groups)";
                    string op = Comparisons.Label(Operator(comparison)).ToLowerInvariant();
                    return property + " " + op + (comparison.Name == "exists" ? "" : " “" + comparison.Value + "”");
                case "Subject": return SubjectFields.Label((string)item.Attribute("name")) + " ← " + source;
                case "MaxValidity": return "Limit validity to " + (string)item.Attribute("days") + " days";
                case "SubjectAlternativeName":
                case "AddSubjectAlternativeName":
                case "RemoveSubjectAlternativeName":
                    string action = type == "SubjectAlternativeName" ? "Replace SAN with " :
                        type == "AddSubjectAlternativeName" ? "Add to SAN: " : "Remove from SAN: ";
                    return action + string.Join(", ", item.Elements().Select(Describe));
                case "KeyUsage":
                    return KeyUsageOperations.Label((string)item.Attribute("operation")) + " Key Usage: " +
                        string.Join(", ", KeyUsageLabels(CertificateRules.KeyUsageFlags(item)));
                case "ChangePolicyOid":
                    return PolicyOperations.Label((string)item.Attribute("operation")) + " " +
                        (string)item.Attribute("oid") + " · " + PolicyTypes.Label((string)item.Attribute("policy"));
                case "Extension": return "Set " + (string)item.Attribute("oid") + " ← " + source;
                case "AddExtendedKeyUsage": return "Add EKU " + (string)item.Attribute("oid");
                case "RemoveExtendedKeyUsage": return "Remove EKU " + (string)item.Attribute("oid");
                case "RemoveExtension": return "Remove " + (string)item.Attribute("oid");
                case "UseTemplate": return "Use template " + RuleFile.Key(item, "id");
                case "Script":
                    var inputs = new[] { "requestProperties", "userAttributes", "templateAttributes" }
                        .SelectMany(a => ExitActions.Words((string)item.Attribute(a))).ToArray();
                    return "Run PowerShell script" + (inputs.Length == 0 ? "" : " with " + string.Join(", ", inputs));
                case "NotBefore":
                case "NotAfter": return Actions.Label(type) + " ← " + source;
                default: return Alternatives.Label(type) + " ← " + source;
            }
        }
    }

    internal enum EntryKind { Condition, Transformation, AlternativeName }

    internal sealed class EntryDialog : EditDialog
    {
        private readonly EntryKind mode;
        private readonly Options kinds;
        private readonly ComboBox kind;
        private readonly Fields fields = new Fields();
        private readonly ComboBox attribute = Ui.OpenChoice(Ui.Attributes);
        private readonly ComboBox templateAttribute = Ui.OpenChoice(RuleText.TemplateAttributes);
        private readonly ComboBox requestProperty = Ui.Options(RequestProperties.Names);
        private readonly ComboBox matchSource = Ui.Options("Target Account Attribute", "Certificate Template Attribute",
            "Certificate Request Property", "Nested Group Membership");
        private readonly ComboBox source = Ui.Options("Active Directory Attribute", "Fixed Value",
            "Certificate Template Attribute");
        private readonly ComboBox textOperation = Ui.Options("Use Original Value", "Regex Replace");
        private readonly TextBox pattern = new TextBox(), replacement = new TextBox();
        private readonly TextBlock regexHelp = Ui.Note("Use $1 or ${name} to insert captured text.");
        private readonly TextBox literal = new TextBox();
        private readonly ComboBox subject = RuleText.SubjectFields.Picker();
        private readonly ComboBox encoding = RuleText.Encodings.Picker();
        private readonly ComboBox critical = Ui.Options("Preserve Existing", "Critical", "Noncritical");
        private readonly TextBox oid = new TextBox();
        private readonly ComboBox keyUsageOperation = RuleText.KeyUsageOperations.Picker();
        private readonly ComboBox policyOperation = RuleText.PolicyOperations.Picker();
        private readonly ComboBox policyType = RuleText.PolicyTypes.Picker();
        private readonly WrapPanel usageFlags = new WrapPanel { ItemWidth = 172 * Ui.Scale };
        private readonly TextBox days = new TextBox { Text = "90" };
        private readonly DockPanel daysField =
            new DockPanel { Width = 112 * Ui.Scale, HorizontalAlignment = HorizontalAlignment.Left };
        private readonly TextBox scriptText = new TextBox
        {
            AcceptsReturn = true, AcceptsTab = true, FontFamily = new FontFamily("Consolas"),
            Padding = new Thickness(8), FontSize = 14 * Ui.Scale,
            TextWrapping = TextWrapping.NoWrap, VerticalContentAlignment = VerticalAlignment.Top,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto
        };
        private readonly TextBox requestNames = new TextBox(), userNames = new TextBox(), templateNames = new TextBox();
        private readonly TextBox timeout =
            new TextBox { Width = 85 * Ui.Scale, HorizontalAlignment = HorizontalAlignment.Left };
        private readonly TextBlock scriptHelp = Ui.Note("Separate names with spaces. The script receives $Request " +
            "with Properties, User, Template and MatchedGroups, and returns a hashtable of changes.");
        private readonly ComboBox templateId = Ui.OpenChoice(Array.Empty<string>());
        private readonly Button templateBrowser;
        private readonly TextBlock templateHelp = Ui.Note("The selected template replaces the requested one before " +
            "the CA checks permissions. The CA must offer it, and the requester needs Enroll permission on it.");
        private readonly ElementList alternatives;
        private DirectoryLookup directory;
        internal XElement Result { get; private set; }

        internal static XElement Edit(Window owner, EntryKind mode, XElement original, DirectoryLookup directory = null)
        {
            var dialog = new EntryDialog(mode, original) { Owner = owner, directory = directory };
            return dialog.ShowDialog() == true ? dialog.Result : null;
        }

        internal EntryDialog(EntryKind mode, XElement original)
            : base((original == null ? "Add " : "Edit ") + (mode == EntryKind.Condition ? "Match Criterion" :
                mode == EntryKind.Transformation ? "Transformation" : "Alternative Name"),
                mode == EntryKind.Transformation ? 620 : 550)
        {
            this.mode = mode;
            MinWidth = Ui.ScaledWidth(460);
            kinds = mode == EntryKind.Condition ? RuleText.Comparisons :
                mode == EntryKind.Transformation ? RuleText.Actions : RuleText.Alternatives;
            kind = kinds.Picker();
            var scroll = new ScrollViewer { Content = fields, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            Frame.Put(scroll, 0, 0);

            // Offer common LDAP attributes and allow additional schema attributes in the same field.
            string defaultAttribute = mode == EntryKind.Condition ? "department" :
                mode == EntryKind.AlternativeName ? "mail" : "displayName";
            attribute.Text = (string)original?.Attribute("attribute") ?? defaultAttribute;
            templateAttribute.Text = (string)original?.Attribute("templateAttribute") ?? "displayName";
            if (mode == EntryKind.Condition)
            {
                fields.Add("Match _Source", matchSource);
                fields.Add("_AD Attribute", attribute);
                fields.Add("Template _Attribute", templateAttribute);
                fields.Add("_Request Property", requestProperty);
                fields.Add("_Comparison", kind);
                fields.Add("_Value", literal);
                fields.Reserve(literal, "Group _Distinguished Name");
                if (original != null)
                {
                    var comparison = CertificateRules.Comparisons(original).Single();
                    string property = (string)original.Attribute("requestProperty");
                    matchSource.SelectedIndex = comparison.Name == "inChain" ? 3 : property != null ? 2 :
                        original.Attribute("templateAttribute") != null ? 1 : 0;
                    if (property != null)
                        requestProperty.SelectedItem = RequestProperties.Canonical(property);
                    if (comparison.Name != "inChain")
                        kinds.Select(kind, RuleText.Operator(comparison));
                    literal.Text = comparison.Name == "exists" ? "" : comparison.Value;
                }
            }
            else
            {
                fields.Add(mode == EntryKind.Transformation ? "_Transformation" : "Name _Type", kind);
                if (mode == EntryKind.Transformation)
                {
                    fields.Add("Subject _Field", subject);
                    fields.Add("_Policy Type", policyType);
                    fields.Add("_Operation", policyOperation);
                    fields.Add("Extension _OID", oid);
                    fields.Reserve(oid, "EKU _OID", "Policy O_ID");
                    fields.Add("_Encoding", encoding);
                    fields.Add("_Operation", keyUsageOperation);
                    foreach (var usage in RuleText.KeyUsages)
                        usageFlags.Children.Add(new CheckBox { Content = usage.Label, Tag = usage.Value,
                            Margin = new Thickness(2, 3, 0, 3) });
                    fields.Add("Usage Flags", usageFlags).VerticalAlignment = VerticalAlignment.Top;
                    BuildDaysInput();
                    fields.Add("Maximum _Days", daysField, days);
                    fields.Add("_Criticality", critical);
                    fields.Add("_Script", scriptText, editorHeight: 226);
                    fields.Add("_Request Properties", requestNames);
                    fields.Add("Acco_unt Attributes", userNames);
                    fields.Add("Template _Attributes", templateNames);
                    fields.Add("Time_out (Seconds)", timeout);
                    fields.Add("", scriptHelp);
                    fields.Add("Template _Name or OID", templateId);
                    templateBrowser = Ui.TemplateBrowser(templateId, () => directory);
                    fields.Add("", templateBrowser);
                    fields.Add("", templateHelp);
                    bool isScript = original?.Name == "Script";
                    scriptText.Text = isScript ? original.Value : "param($Request)\r\n\r\n" +
                        "# Return a hashtable of changes, or nothing to\r\n" +
                        "# leave the certificate unchanged. For example:\r\n" +
                        "# @{ Subject = @{ CommonName = 'Name' } }\r\n";
                    requestNames.Text = (string)original?.Attribute("requestProperties") ?? "";
                    userNames.Text = (string)original?.Attribute("userAttributes") ?? "";
                    templateNames.Text = (string)original?.Attribute("templateAttributes") ?? "";
                    timeout.Text = ((int?)original?.Attribute("timeoutSeconds") ?? PolicyScript.DefaultTimeoutSeconds)
                        .ToString(CultureInfo.InvariantCulture);
                    var entries = original?.Elements() ?? Enumerable.Empty<XElement>();
                    alternatives = new ElementList("Alternative Names", entries,
                        e => Edit(this, EntryKind.AlternativeName, e), true);
                    alternatives.EmptyHint.Text = "Add at least one alternative name.";
                    fields.Add("Alternative Names", alternatives, editorHeight: 210);
                }
                fields.Add("Value _Source", source);
                fields.Add("_AD Attribute", attribute);
                fields.Add("Template _Attribute", templateAttribute);
                fields.Add("Fixed _Value", literal);
                if (mode == EntryKind.Transformation)
                    fields.Reserve(literal, "Base64 _Value", "_UTC Date or File Time");
                fields.Add("Te_xt Operation", textOperation);
                fields.Add("Regex _Pattern", pattern);
                fields.Add("_Replacement", replacement);
                fields.Add("", regexHelp);
                if (original != null)
                {
                    kinds.Select(kind, original.Name.LocalName);
                    source.SelectedIndex = original.Attribute("value") != null ? 1 :
                        original.Attribute("templateAttribute") != null ? 2 : 0;
                    textOperation.SelectedIndex = original.Attribute("pattern") != null ? 1 : 0;
                    pattern.Text = (string)original.Attribute("pattern") ?? "";
                    replacement.Text = (string)original.Attribute("replacement") ?? "";
                    literal.Text = (string)original.Attribute("value") ?? "";
                    oid.Text = (string)original.Attribute("oid") ?? "";
                    templateId.Text = (string)original.Attribute("id") ?? "";
                    if (original.Name == "KeyUsage")
                    {
                        RuleText.KeyUsageOperations.Select(keyUsageOperation, (string)original.Attribute("operation"));
                        var flags = CertificateRules.KeyUsageFlags(original);
                        foreach (CheckBox check in usageFlags.Children)
                            check.IsChecked = (flags & (X509KeyUsageFlags)check.Tag) != 0;
                    }
                    if (original.Name == "ChangePolicyOid")
                    {
                        RuleText.PolicyOperations.Select(policyOperation, (string)original.Attribute("operation"));
                        RuleText.PolicyTypes.Select(policyType, (string)original.Attribute("policy"));
                    }
                    days.Text = ((int?)original.Attribute("days") ?? 90).ToString(CultureInfo.InvariantCulture);
                    if (original.Attribute("name") != null)
                        RuleText.SubjectFields.Select(subject, (string)original.Attribute("name"));
                    if (original.Attribute("encoding") != null)
                        RuleText.Encodings.Select(encoding, (string)original.Attribute("encoding"));
                    bool? flag = (bool?)original.Attribute("critical");
                    critical.SelectedIndex = flag.HasValue ? (flag.Value ? 1 : 2) : 0;
                }
            }
            foreach (var choice in new[] { kind, source, encoding, matchSource, textOperation })
                choice.SelectionChanged += (s, e) => ArrangeFields();
            ArrangeFields();
            Loaded += (s, e) =>
            {
                ArrangeFields();
                (mode == EntryKind.Condition ? matchSource : kind).Focus();
            };
        }

        private void BuildDaysInput()
        {
            void Step(int delta)
            {
                int.TryParse(days.Text, NumberStyles.None, CultureInfo.InvariantCulture, out int value);
                long next = Math.Max(1, Math.Min(int.MaxValue, (long)value + delta));
                days.Text = next.ToString(CultureInfo.InvariantCulture);
            }

            // The arrows span the text box height and draw shapes, so they stay aligned at any text size.
            var arrows = new UniformGrid { Columns = 1, Margin = new Thickness(0, 3, 2, 3) };
            foreach (int delta in new[] { 1, -1 })
            {
                var glyph = new Path { Data = Geometry.Parse(delta > 0 ? "M0,4 L4,0 L8,4 Z" : "M0,0 L8,0 L4,4 Z") };
                glyph.SetResourceReference(Shape.FillProperty, SystemColors.ControlTextBrushKey);
                var arrow = new RepeatButton { Content = glyph, Width = 18, Padding = new Thickness(0),
                    Focusable = false };
                AutomationProperties.SetName(arrow, delta > 0 ? "Increase Days" : "Decrease Days");
                arrow.Click += (s, e) => Step(delta);
                arrows.Children.Add(arrow);
            }
            DockPanel.SetDock(arrows, Dock.Right);
            days.Margin = new Thickness(2, 3, 0, 3);
            daysField.Children.Add(arrows);
            daysField.Children.Add(days);
            days.PreviewKeyDown += (s, e) =>
            {
                if (e.Key != Key.Up && e.Key != Key.Down)
                    return;
                Step(e.Key == Key.Up ? 1 : -1);
                e.Handled = true;
            };
        }

        private void ArrangeFields()
        {
            string type = kinds.Key(kind);
            bool san = CertificateRules.IsAlternativeNames(type);
            bool extension = type == "Extension";
            if (mode == EntryKind.Condition)
            {
                bool group = matchSource.SelectedIndex == 3;
                fields.ShowField(attribute, matchSource.SelectedIndex == 0);
                fields.ShowField(templateAttribute, matchSource.SelectedIndex == 1);
                fields.ShowField(requestProperty, matchSource.SelectedIndex == 2);
                fields.ShowField(kind, !group);
                fields.Caption(literal, group ? "Group _Distinguished Name" : "_Value");
                fields.ShowField(literal, group || (type != "present" && type != "absent"));
            }
            else
            {
                bool script = type == "Script";
                bool eku = type == "AddExtendedKeyUsage" || type == "RemoveExtendedKeyUsage";
                bool policy = type == "ChangePolicyOid";
                bool keyUsage = type == "KeyUsage";
                bool selection = type == "UseTemplate";
                bool needsValue = !san && !script && !eku && !policy && !keyUsage && !selection &&
                    type != "RemoveExtension" && type != "MaxValidity";
                fields.ShowField(source, needsValue);
                fields.ShowField(literal, needsValue && source.SelectedIndex == 1);
                fields.ShowField(attribute, needsValue && source.SelectedIndex == 0);
                fields.ShowField(templateAttribute, needsValue && source.SelectedIndex == 2);
                bool text = needsValue && (!extension || encoding.SelectedIndex < 2);
                bool replace = text && textOperation.SelectedIndex == 1;
                fields.ShowField(textOperation, text);
                fields.ShowField(pattern, replace);
                fields.ShowField(replacement, replace);
                fields.ShowField(regexHelp, replace);
                fields.Caption(literal, (extension && encoding.SelectedIndex >= 2) ? "Base64 _Value" :
                    (type == "NotBefore" || type == "NotAfter") ? "_UTC Date or File Time" : "Fixed _Value");
                if (mode == EntryKind.Transformation)
                {
                    fields.ShowField(subject, type == "Subject");
                    fields.Caption(oid, eku ? "EKU _OID" : policy ? "Policy O_ID" : "Extension _OID");
                    fields.ShowField(oid, extension || eku || policy || type == "RemoveExtension");
                    fields.ShowField(policyType, policy);
                    fields.ShowField(policyOperation, policy);
                    fields.ShowField(keyUsageOperation, keyUsage);
                    fields.ShowField(usageFlags, keyUsage);
                    fields.ShowField(encoding, extension);
                    fields.ShowField(critical, extension || san || keyUsage);
                    fields.ShowField(daysField, type == "MaxValidity");
                    foreach (var input in new FrameworkElement[]
                        { scriptText, requestNames, userNames, templateNames, timeout, scriptHelp })
                        fields.ShowField(input, script);
                    foreach (var input in new FrameworkElement[] { templateId, templateBrowser, templateHelp })
                        fields.ShowField(input, selection);
                    fields.ShowField(alternatives, san);
                }
            }
        }

        protected override void Commit()
        {
            string type = kinds.Key(kind);
            XElement item;
            if (mode == EntryKind.Condition)
            {
                bool presence = type == "present" || type == "absent";
                bool group = matchSource.SelectedIndex == 3;
                if (!group && !presence && type != "equals" && literal.Text.Length == 0)
                    throw new ArgumentException("Enter a comparison value or choose a presence check.");
                var comparison = group ? new XAttribute("inChain", Ui.Required(literal.Text, "a group DN")) :
                    presence ? new XAttribute("exists", type == "present") : new XAttribute(type, literal.Text);
                var property = matchSource.SelectedIndex == 1 ?
                    new XAttribute("templateAttribute", Ui.Required(templateAttribute.Text, "a template attribute")) :
                    matchSource.SelectedIndex == 2 ? new XAttribute("requestProperty", requestProperty.Text) :
                    new XAttribute("attribute", group ? "memberOf" : Ui.Required(attribute.Text, "an AD attribute"));
                item = new XElement("When", property, comparison);
            }
            else
            {
                item = new XElement(type);
                if (type == "Subject")
                    item.SetAttributeValue("name", RuleText.SubjectFields.Key(subject));
                if (type == "Extension" || type == "RemoveExtension")
                    item.SetAttributeValue("oid", Ui.Required(oid.Text, "an extension OID"));
                if (type == "Extension")
                    item.SetAttributeValue("encoding", RuleText.Encodings.Key(encoding));
                bool san = CertificateRules.IsAlternativeNames(type);
                if ((type == "Extension" || san || type == "KeyUsage") && critical.SelectedIndex != 0)
                    item.SetAttributeValue("critical", critical.SelectedIndex == 1);
                if (type == "AddExtendedKeyUsage" || type == "RemoveExtendedKeyUsage")
                    item.SetAttributeValue("oid", Ui.Required(oid.Text, "an EKU OID"));
                else if (type == "ChangePolicyOid")
                {
                    item.SetAttributeValue("oid", Ui.Required(oid.Text, "a policy OID"));
                    item.SetAttributeValue("operation", RuleText.PolicyOperations.Key(policyOperation));
                    item.SetAttributeValue("policy", RuleText.PolicyTypes.Key(policyType));
                }
                else if (type == "KeyUsage")
                {
                    var flags = usageFlags.Children.OfType<CheckBox>().Where(check => check.IsChecked == true)
                        .Select(check => check.Tag.ToString());
                    item.SetAttributeValue("flags", Ui.Required(string.Join(" ", flags), "at least one usage flag"));
                    item.SetAttributeValue("operation", RuleText.KeyUsageOperations.Key(keyUsageOperation));
                }
                else if (type == "MaxValidity")
                {
                    if (!int.TryParse(days.Text, NumberStyles.None, CultureInfo.InvariantCulture, out int count) ||
                        count < 1)
                        throw new ArgumentException("Enter a positive whole number of days.");
                    item.SetAttributeValue("days", count);
                }
                else if (san)
                {
                    if (!alternatives.Values.Any())
                        throw new ArgumentException("Add at least one alternative name.");
                    item.Add(alternatives.Values.Select(e => new XElement(e)));
                }
                else if (type == "UseTemplate")
                    item.SetAttributeValue("id", Ui.Required(templateId.Text, "a template common name or OID"));
                else if (type == "Script")
                {
                    item.Add(new XCData(scriptText.Text));
                    foreach (var (name, box) in new[] { ("requestProperties", requestNames),
                        ("userAttributes", userNames), ("templateAttributes", templateNames) })
                    {
                        string list = string.Join(" ", ExitActions.Words(box.Text)
                            .Select(n => box == requestNames ? RequestProperties.Canonical(n) : n));
                        item.SetAttributeValue(name, list.Length == 0 ? null : list);
                    }
                    if (!int.TryParse(timeout.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture,
                        out int seconds) || seconds < 1 || seconds > int.MaxValue / 1000)
                        throw new ArgumentException("Enter a timeout between 1 and 2147483 seconds.");
                    item.SetAttributeValue("timeoutSeconds",
                        seconds == PolicyScript.DefaultTimeoutSeconds ? (int?)null : seconds);
                }
                else if (type != "RemoveExtension")
                {
                    if (source.SelectedIndex == 2)
                        item.SetAttributeValue("templateAttribute",
                            Ui.Required(templateAttribute.Text, "a template attribute"));
                    else if (source.SelectedIndex == 0)
                        item.SetAttributeValue("attribute", Ui.Required(attribute.Text, "an AD attribute"));
                    else
                        item.SetAttributeValue("value", literal.Text);
                    if (textOperation.SelectedIndex == 1 && (type != "Extension" || encoding.SelectedIndex < 2))
                    {
                        item.SetAttributeValue("pattern", pattern.Text);
                        item.SetAttributeValue("replacement", replacement.Text);
                    }
                }
            }

            // Use the policy's own syntax and literal-value checks for each newly entered criterion or action.
            var rule = new XElement("Rule", new XAttribute("name", "Entry"));
            rule.Add(mode == EntryKind.AlternativeName ? new XElement("SubjectAlternativeName", item) : item);
            if (mode == EntryKind.Condition)
                rule.Add(new XElement("MaxValidity", new XAttribute("days", 1)));
            RuleFile.Bind(new XDocument(new XElement("CertificateRules", rule)));
            Result = item;
        }
    }

    internal sealed class RuleDialog : EditDialog
    {
        private readonly TextBox name = new TextBox();
        private readonly CheckBox auditOnly;
        private readonly ComboBox match = Ui.Options("All Conditions", "Any Condition");
        private readonly ElementList conditions;
        private readonly ElementList actions;
        private readonly TextBox script;
        private readonly TextBox timeout;
        private readonly WrapPanel events = new WrapPanel();
        private readonly HashSet<string> otherNames;
        private readonly XElement original;
        internal DirectoryLookup Directory { get; set; }
        internal XElement Result { get; private set; }

        internal RuleDialog(XElement original, IEnumerable<string> otherNames, IEnumerable<string> assignedTo,
            bool exit = false)
            : base(original == null ? "New Rule" : "Edit Rule", 720, exit ? 474 : 582)
        {
            this.original = original;
            this.otherNames = new HashSet<string>(otherNames, RuleFile.Names);
            MinWidth = Ui.ScaledWidth(560);
            MinHeight = Ui.ScaledHeight(460);
            var body = exit ? Ui.Grid(new[] { 1d }, 0, 1) : Ui.Grid(new[] { 1d }, 0, 45, 55);
            var fields = new Fields();
            fields.Add("Rule _Name", name);
            name.Text = (string)original?.Attribute("name") ?? "";
            string usage = string.Join(", ", assignedTo);
            if (usage.Length != 0)
            {
                var ids = new TextBox
                    { IsReadOnly = true, Text = usage, ToolTip = usage, BorderThickness = new Thickness(0),
                        IsTabStop = false };
                ids.SetResourceReference(ForegroundProperty, "SecondaryText");
                fields.Add("Assigned Templates", ids);
            }
            AutomationProperties.SetName(match, "Match Mode");
            match.SelectedIndex = (string)original?.Attribute("match") == "any" ? 1 : 0;
            var elements = original?.Elements() ?? Enumerable.Empty<XElement>();
            conditions = new ElementList("Match Criteria", elements.Where(e => e.Name == "When"),
                e => EntryDialog.Edit(this, EntryKind.Condition, e), false, alternateKeys: true, match);
            if (exit)
            {
                script = new TextBox { Text = (string)original?.Attribute("script") ?? "",
                    ToolTip = "PowerShell file name in the installed Scripts directory." };
                fields.Add("_Script File", script);
                timeout = new TextBox { Width = 85 * Ui.Scale, HorizontalAlignment = HorizontalAlignment.Left,
                    Text = ((int?)original?.Attribute("timeoutSeconds") ?? ExitActions.DefaultTimeoutSeconds)
                        .ToString(CultureInfo.InvariantCulture) };
                fields.Add("_Timeout (Seconds)", timeout);
                foreach (string kind in ExitActions.Events)
                    events.Children.Add(new CheckBox { Content = kind, Margin = new Thickness(3, 3, 10, 3),
                        IsChecked = original == null ? kind == "Issued" : ExitActions.Handles(original, kind) });
                fields.Add("_Events", events, (CheckBox)events.Children[0]);
                AutomationProperties.SetName(events.Children[0], ExitActions.Events[0]);
            }
            else
            {
                // The rule's setting applies to every assignment and survives a policy-wide audit.
                auditOnly = new CheckBox { Content = "Audi_t Only", IsChecked = RuleFile.IsAuditRule(original),
                    VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(3, 3, 10, 3) };
                var mode = new DockPanel();
                mode.Children.Add(auditOnly);
                mode.Children.Add(Ui.Note("Log proposals and skip this rule's scripts on all templates."));
                fields.Add("", mode, auditOnly);
                AutomationProperties.SetName(auditOnly, "Audit Only");
                actions = new ElementList("Transformations", elements.Where(e => e.Name != "When"),
                    e => EntryDialog.Edit(this, EntryKind.Transformation, e, Directory), true);
                actions.EmptyHint.Text = "Add at least one transformation.";
                body.Put(new GroupBox { Header = "Transformations", Content = actions }, 0, 2);
            }
            Action update = () =>
            {
                // All and Any differ only when there are at least two conditions.
                int count = conditions.Values.Count();
                Ui.Show(match, count > 1);
                bool requests = exit || actions.Values.Any(action => action.Name == "UseTemplate");
                conditions.EmptyHint.Text = requests ? "Without criteria, this rule applies to all requests." :
                    "Without criteria, this rule applies to all eligible accounts.";
            };
            conditions.Changed += (s, e) => update();
            if (actions != null)
                actions.Changed += (s, e) => update();
            update();
            body.Put(fields, 0, 0);
            body.Put(new GroupBox { Header = "Match Criteria", Content = conditions }, 0, 1);
            Frame.Put(body, 0, 0);
            Loaded += (s, e) => { name.Focus(); name.SelectAll(); };
        }

        protected override void Commit()
        {
            string id = Ui.Required(name.Text, "a rule name");
            if (otherNames.Contains(id))
                throw new ArgumentException($"A rule named '{id}' already exists.");
            if (actions != null && !actions.Values.Any())
                throw new ArgumentException("Add at least one transformation.");
            // Keep comments and other non-element nodes when a rule is renamed or its entries are edited.
            var result = original == null ? new XElement("Rule") : new XElement(original);
            result.SetAttributeValue("name", id);
            result.SetAttributeValue("match", match.SelectedIndex == 1 ? "any" : null);
            if (auditOnly != null)
                result.SetAttributeValue("auditOnly", auditOnly.IsChecked == true ? "true" : null);
            if (script != null)
            {
                result.SetAttributeValue("script", Ui.Required(script.Text, "a PowerShell script file name"));
                if (!int.TryParse(timeout.Text.Trim(), out int seconds) ||
                    seconds < 1 || seconds > int.MaxValue / 1000)
                    throw new ArgumentException("Enter a timeout between 1 and 2147483 seconds.");
                result.SetAttributeValue("timeoutSeconds", seconds == ExitActions.DefaultTimeoutSeconds ?
                    (int?)null : seconds);
                var selected = events.Children.Cast<CheckBox>().Where(c => c.IsChecked == true);
                result.SetAttributeValue("events", string.Join(" ", selected.Select(c => (string)c.Content)));
            }
            var values = actions == null ? conditions.Values : conditions.Values.Concat(actions.Values);
            var entries = new Queue<XElement>(values.Select(e => new XElement(e)));
            foreach (var entry in result.Elements().ToArray())
            {
                if (entries.Count == 0)
                    entry.Remove();
                else
                    entry.ReplaceWith(entries.Dequeue());
            }
            result.Add(entries);
            RuleFile.BindForEditor(new XDocument(new XElement(script == null ? "CertificateRules" : "ExitRules",
                new XElement(result))));
            Result = result;
        }
    }

    internal sealed class MetadataDialog : EditDialog
    {
        private readonly XElement root;
        private readonly TextBox user = new TextBox(), template = new TextBox(), account = new TextBox();

        internal MetadataDialog(XElement root) : base("Script Settings", 550)
        {
            this.root = root;
            MinWidth = Ui.ScaledWidth(420);
            var fields = new Fields();
            user.Text = (string)root.Attribute("userAttributes") ?? "";
            template.Text = (string)root.Attribute("templateAttributes") ?? "";
            account.Text = (string)root.Attribute("serviceAccount") ?? "";
            account.ToolTip = "Group or standalone managed service account that this CA may use.";
            fields.Add("Acco_unt Attributes", user);
            fields.Add("_Template Attributes", template);
            fields.Add("", Ui.Note("Separate additional AD attribute names with spaces."));
            fields.Add("_Service Account", account);
            fields.Add("", Ui.Note(@"Enter DOMAIN\name$, or leave blank to run scripts as Local Service."));
            Frame.Put(new ScrollViewer { Content = fields, VerticalScrollBarVisibility = ScrollBarVisibility.Auto },
                0, 0);
            Loaded += (s, e) => user.Focus();
        }

        protected override void Commit()
        {
            var draft = new XElement("ExitRules");
            foreach (var field in new[] { ("userAttributes", user), ("templateAttributes", template) })
            {
                string names = string.Join(" ", ExitActions.Words(field.Item2.Text));
                draft.SetAttributeValue(field.Item1, names.Length == 0 ? null : names);
            }
            draft.SetAttributeValue("serviceAccount", account.Text.Trim().Length == 0 ? null : account.Text.Trim());
            RuleFile.BindDocument(new XDocument(draft), true);
            foreach (string name in new[] { "userAttributes", "templateAttributes", "serviceAccount" })
                root.SetAttributeValue(name, (string)draft.Attribute(name));
        }
    }
}
