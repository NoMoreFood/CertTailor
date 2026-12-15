using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using Microsoft.Win32;

namespace CertTailor
{
    internal sealed class CertificateRules
    {
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);
        private static readonly HashSet<string> ProtectedExtensions = new HashSet<string>
        {
            "1.3.6.1.4.1.311.20.2", "1.3.6.1.4.1.311.21.7", // Template identity
            "1.3.6.1.4.1.311.25.2",                       // AD object SID binding
            "2.5.29.10", "2.5.29.19"                      // CA basic constraints
        };
        private readonly Dictionary<string, PolicySet> templates, selections;
        private readonly Dictionary<XElement, string> targets;
        private readonly DirectoryLookup directory;
        internal readonly bool AuditOnly, EnforcesSelection, EnforcesRules;
        internal readonly int AuditRuleCount;

        internal sealed class PolicySet
        {
            internal readonly Template Main;
            internal readonly (int Index, Template Rule)[] Trials;
            internal IEnumerable<string> RequestFields =>
                Main.RequestFields.Union(Trials.SelectMany(t => t.Rule.RequestFields));

            internal PolicySet(IEnumerable<XElement> assigned, XElement binding, bool selection, bool auditAll)
            {
                Template Prepare(XElement[] rules, bool audit)
                {
                    // Selection needs the configured lookup only if the criteria read account data.
                    if (selection && binding != null)
                    {
                        var criteria = new Template(rules, null);
                        if (!criteria.NeedsUser)
                            return criteria;
                    }
                    return new Template(rules, rules.Length == 0 ? null : binding, audit);
                }

                // Give each trial its own inputs. An audit lookup must never become an issuance requirement.
                var stage = assigned.Where(r => SelectsTemplate(r) == selection).ToArray();
                Main = Prepare(auditAll ? stage : stage.Where(r => !RuleFile.IsAuditRule(r)).ToArray(), auditAll);
                Trials = auditAll ? Array.Empty<(int, Template)>() : stage.Select((rule, i) => (rule, i))
                    .Where(t => RuleFile.IsAuditRule(t.rule)).Select(t => (t.i, Prepare(new[] { t.rule }, true)))
                    .ToArray();
            }
        }

        internal sealed class Template
        {
            internal readonly XElement[] Rules;
            internal readonly XElement Binding;
            internal readonly string[] RequestFields;
            private readonly string[] attributes, templateAttributes, groups;
            private readonly string lookupProperty, lookupAttribute;

            internal Template(XElement[] rules, XElement binding, bool auditOnly = false)
            {
                Rules = rules;
                Binding = binding;
                var entries = rules.SelectMany(r => r.Descendants()).Where(e => !auditOnly || e.Name != "Script")
                    .ToArray();
                lookupProperty = (string)binding?.Attribute("lookupRequestProperty");
                lookupAttribute = (string)binding?.Attribute("lookupUserAttribute");
                attributes = entries.Where(e => e.Attribute("inChain") == null).Attributes("attribute")
                    .Select(a => a.Value)
                    .Concat(ExitActions.Words((string)binding?.Parent?.Attribute("userAttributes")))
                    .Concat(entries.SelectMany(e => ExitActions.Words((string)e.Attribute("userAttributes"))))
                    .Distinct(RuleFile.Names).ToArray();
                templateAttributes = entries.Attributes("templateAttribute").Select(a => a.Value)
                    .Concat(ExitActions.Words((string)binding?.Parent?.Attribute("templateAttributes")))
                    .Concat(entries.SelectMany(e => ExitActions.Words((string)e.Attribute("templateAttributes"))))
                    .Distinct(RuleFile.Names).ToArray();
                RequestFields = RequestNames(entries, binding);
                groups = entries.Attributes("inChain").Select(a => a.Value).Distinct(RuleFile.Names).ToArray();
            }

            internal bool NeedsUser => attributes.Length != 0 || groups.Length != 0 || lookupProperty != null;

            private static string[] RequestNames(IEnumerable<XElement> entries, XElement binding) =>
                entries.Attributes("requestProperty").Select(a => a.Value)
                    .Concat(entries.SelectMany(s => ExitActions.Words((string)s.Attribute("requestProperties"))))
                    .Concat(new[] { (string)binding?.Attribute("lookupRequestProperty") }).Where(p => p != null)
                    .Select(RequestProperties.Canonical).Distinct(RuleFile.Names).ToArray();

            internal RuleInputs ReadInputs(DirectoryLookup directory, string id, DirectoryLookup.DirectoryUser account,
                Func<string, string> readRequest, out string source)
            {
                // Materialize each referenced property once for all assigned rules in this evaluation.
                var inputs = new RuleInputs();
                string lookupValue = null;
                foreach (string name in RequestFields)
                {
                    var values = RequestProperties.Split(name, readRequest(name));
                    inputs.Request.Add(name, values.Select(Utf8.GetBytes).ToArray());
                    if (RuleFile.Names.Equals(name, lookupProperty))
                    {
                        if (values.Length != 1 || string.IsNullOrWhiteSpace(values[0]) || values[0].IndexOf('\0') >= 0)
                            throw new InvalidDataException($"Account lookup requires one value for '{name}'.");
                        lookupValue = values[0];
                        if (name == "RequesterName" && RuleFile.Names.Equals(lookupAttribute, "sAMAccountName"))
                            lookupValue = lookupValue.Substring(lookupValue.IndexOf('\\') + 1);
                    }
                }
                source = null;
                if (account != null || NeedsUser)
                    inputs.User = directory.ReadRuleUser(account, attributes, lookupAttribute, lookupValue,
                        groups, inputs.Groups, out source);
                if (templateAttributes.Length != 0)
                    inputs.Template = directory.TemplateValues(id, templateAttributes);
                return inputs;
            }
        }

        private CertificateRules(Dictionary<string, PolicySet> templates, Dictionary<string, PolicySet> selections,
            Dictionary<XElement, string> targets, DirectoryLookup directory, bool auditOnly, int auditRuleCount)
        {
            AuditOnly = auditOnly;
            AuditRuleCount = auditRuleCount;
            EnforcesSelection = !auditOnly && selections.Values.Any(s => s.Main.Rules.Length != 0);
            EnforcesRules = EnforcesSelection || !auditOnly && templates.Values.Any(t => t.Main.Rules.Length != 0);
            this.templates = templates;
            this.selections = selections;
            this.targets = targets;
            this.directory = directory;
        }
        internal bool IsEmpty => templates.Count == 0 && selections.Count == 0;
        internal bool SelectsTemplates => selections.Count != 0;
        internal static bool SelectsTemplate(XElement rule) => rule.Element("UseTemplate") != null;

        internal static CertificateRules Load(string path)
        {
            using (var stream = File.OpenRead(path))
            {
                // Resolve and preflight only the templates and fields that participate in issuance.
                var document = RuleFile.Read(stream);
                var bindings = RuleFile.Bind(document);
                var directory = new DirectoryLookup(RuleFile.UsesGlobalCatalog(document));
                bool auditOnly = RuleFile.AuditOnly(document);
                var assigned = bindings.Values.SelectMany(rules => rules).Distinct().ToArray();
                ValidateSubjectTemplate(assigned.Where(r => !SelectsTemplate(r)), true);
                var targets = assigned.Where(SelectsTemplate).ToDictionary(r => r, r => ReadTarget(r, directory));

                // Resolve both names and OIDs for each stage, including templates with only audit rules.
                Dictionary<string, PolicySet> Configure(bool selection) => directory.IndexTemplates(
                    document.Root.Elements("Template").Select(t => (Id: RuleFile.Key(t, "id"), Binding: t))
                        .Where(t => bindings[t.Id].Any(r => SelectsTemplate(r) == selection))
                        .ToDictionary(t => t.Id, t => new PolicySet(bindings[t.Id], t.Binding, selection, auditOnly),
                            RuleFile.Names));
                return new CertificateRules(Configure(false), Configure(true), targets, directory, auditOnly,
                    assigned.Count(RuleFile.IsAuditRule));
            }
        }

        internal static string ReadTarget(XElement rule, DirectoryLookup directory)
        {
            string id = RuleFile.Key(rule.Element("UseTemplate"), "id");
            try { return directory.ReadTemplate(id).Name; }
            catch (Exception error)
            {
                throw new InvalidDataException($"Cannot find certificate template '{id}' for rule " +
                    $"'{(string)rule.Attribute("name") ?? "Inline rule"}'. {error.Message}", error);
            }
        }

        internal static void ValidateContents(XElement rule)
        {
            // Validate value sources and fixed encodings for both assigned rules and the editable library.
            foreach (var item in rule.Descendants())
            {
                string name = item.Name.LocalName;
                if (name == "When")
                {
                    if (item.Attributes().Count(a => IsPropertySource(a)) != 1)
                        throw Invalid(item, "Choose one account, template, or request property.");
                    if (item.Attribute("requestProperty") != null)
                        RequestProperties.Canonical((string)item.Attribute("requestProperty"));
                    var comparisons = Comparisons(item).ToArray();
                    if (comparisons.Length != 1)
                        throw Invalid(item, "Choose one comparison per condition.");
                    if (comparisons[0].Name != "equals" && comparisons[0].Value.Length == 0)
                        throw Invalid(item, "The comparison requires a value.");
                    if (comparisons[0].Name == "inChain" &&
                        (!RuleFile.Names.Equals((string)item.Attribute("attribute"), "memberOf") ||
                        string.IsNullOrWhiteSpace(comparisons[0].Value)))
                        throw Invalid(item, "Nested membership requires memberOf and a group distinguished name.");
                    continue;
                }
                if (IsAlternativeNames(name))
                    continue;
                if (name == "UseTemplate")
                {
                    if (rule.Elements().Count(e => e.Name != "When") != 1)
                        throw Invalid(item, "Put Use Template in a rule without other transformations.");
                    continue;
                }
                if (name == "Script")
                {
                    foreach (string property in ExitActions.Words((string)item.Attribute("requestProperties")))
                        RequestProperties.Canonical(property);
                    if (string.IsNullOrWhiteSpace(item.Value))
                        throw Invalid(item, "Enter the PowerShell script.");
                    System.Management.Automation.Language.Parser.ParseInput(item.Value, out _, out var errors);
                    if (errors.Length != 0)
                    {
                        string ruleName = (string)rule.Attribute("name") ?? "Inline Rule";
                        throw new PowerShellScriptException($"PowerShell script in rule '{ruleName}', " +
                            $"line {errors[0].Extent.StartLineNumber}: {errors[0].Message}");
                    }
                    continue;
                }
                if (name == "AddExtendedKeyUsage" || name == "RemoveExtendedKeyUsage" || name == "ChangePolicyOid")
                {
                    ExtensionEdit.EncodeOid(UsageOrPolicyExtension(item), (string)item.Attribute("oid"));
                    continue;
                }
                if (name == "KeyUsage")
                {
                    if ((string)item.Attribute("operation") == "set")
                        ExtensionEdit.ValidateKeyUsage(KeyUsageFlags(item));
                    continue;
                }
                if (ProtectedExtensions.Contains((string)item.Attribute("oid")))
                    throw Invalid(item, "The CA controls this extension.");
                if (name == "RemoveExtension")
                    continue;
                if ((string)item.Attribute("oid") == ExtensionEdit.KeyUsageOid &&
                    (string)item.Attribute("encoding") != "der")
                    throw Invalid(item, "The Key Usage extension requires a DER bit string.");
                if (name == "MaxValidity")
                {
                    XmlConvert.ToInt32((string)item.Attribute("days"));
                    continue;
                }
                if (item.Attributes().Count(a => a.Name == "value" || IsPropertySource(a)) != 1)
                    throw Invalid(item, "Choose one literal, account attribute, or template attribute.");
                var pattern = item.Attribute("pattern");
                if ((pattern == null) != (item.Attribute("replacement") == null))
                    throw Invalid(item, "Supply both the regular expression and its replacement.");
                item.RemoveAnnotations<Regex>();
                if (pattern != null)
                {
                    string encoding = (string)item.Attribute("encoding");
                    if (pattern.Value.Length == 0 || encoding == "der" || encoding == "octets")
                        throw Invalid(item, "Regex replacement requires a pattern and a text value.");
                    var regex = new Regex(pattern.Value, RegexOptions.CultureInvariant, RegexTimeout);
                    item.AddAnnotation(regex);
                }
                if (item.Attribute("value") == null)
                    continue;
                if (name == "Extension")
                    EncodeExtension(item, null);
                else if (name == "NotBefore" || name == "NotAfter")
                    ReadDate(item, null);
                else if (IsAlternativeNames(item.Parent.Name.LocalName))
                    AddNames(new SubjectAlternativeNameBuilder(), item, null);
                else
                    SubjectValue(item, null);
            }
        }

        internal static void ValidateSubjectTemplate(IEnumerable<XElement> rules, bool requireLocalCa)
        {
            // AD CS accepts writes to omitted RDNs but drops them when constructing the signed subject.
            var required = new HashSet<string>(rules.SelectMany(r => r.Elements("Subject")).Attributes("name")
                .Select(a => a.Value), StringComparer.OrdinalIgnoreCase);
            if (required.Count == 0)
                return;
            const string root = @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration";
            var ca = (string)Registry.GetValue(root, "Active", null);
            if (!requireLocalCa && string.IsNullOrEmpty(ca))
                return;
            string caKey = root + "\\" + ca;
            var names = Registry.GetValue(caKey, "SubjectTemplate", null) as string[];
            if (names == null)
                throw new InvalidDataException("The issuing CA's SubjectTemplate could not be read.");
            var enabled = new HashSet<string>(names.Select(n => n.Trim().Replace("-", "").Replace(" ", ""))
                .Select(n => n.StartsWith("Subject.", StringComparison.OrdinalIgnoreCase) ? n.Substring(8) : n),
                StringComparer.OrdinalIgnoreCase);
            string[] groups =
            {
                "CommonName CN 2.5.4.3", "Country C 2.5.4.6", "DeviceSerialNumber 2.5.4.5",
                "DomainComponent DC 0.9.2342.19200300.100.1.25", "EMail E 1.2.840.113549.1.9.1",
                "GivenName G 2.5.4.42", "Initials I 2.5.4.43", "Locality L 2.5.4.7",
                "Organization Org O 2.5.4.10", "OrgUnit OrganizationUnit OrganizationalUnit OU 2.5.4.11",
                "State ST S 2.5.4.8", "StreetAddress Street 2.5.4.9", "SurName SN 2.5.4.4", "Title T 2.5.4.12",
                "UnstructuredAddress 1.2.840.113549.1.9.8", "UnstructuredName 1.2.840.113549.1.9.2"
            };
            foreach (string group in groups)
            {
                string[] aliases = group.Split(' ');
                if (enabled.Overlaps(aliases))
                    required.Remove(aliases[0]);
            }
            if (required.Count != 0)
                throw new InvalidDataException("The CA SubjectTemplate omits configured fields: " +
                    string.Join(", ", required) + ".");
        }

        private (XElement[] Rules, RuleInputs Inputs) Match(Template template, string id, bool selection,
            CertificateRequestContext request, OperationLog log)
        {
            // Certificate changes always require the approved account, even for unconditional rules.
            string requester = null;
            DirectoryLookup.DirectoryUser account = null;
            if (!selection || template.NeedsUser)
            {
                log.Step = "ResolveRequester";
                requester = RequestProperties.Read(request, "RequesterName");
                account = directory.ResolveRequester(requester);
            }
            log.Step = "ReadRuleInputs";
            var inputs = template.ReadInputs(directory, id, account, name => name == "RequesterName" &&
                requester != null ? requester : RequestProperties.Read(request, name), out string source);
            log.Inputs(105, inputs, source, directory.UseGlobalCatalog);
            return (template.Rules.Where(rule => EvaluateRule(rule, inputs, log, 106)).ToArray(), inputs);
        }

        private void AuditRules(PolicySet set, string id, bool selection, CertificateRequestContext request,
            OperationLog verification)
        {
            // Evaluate each trial against the original request or the Windows-approved certificate.
            foreach (var (_, trial) in set.Trials)
            {
                var rule = trial.Rules[0];
                string name = (string)rule.Attribute("name") ?? "Inline rule";
                var log = verification.ForAudit(name);
                try
                {
                    var (matches, inputs) = Match(trial, id, selection, request, log);
                    if (matches.Length == 0)
                        continue;
                    if (selection)
                    {
                        log.Info(113, $"Audit proposed template '{targets[rule]}'.",
                            "ProposedTemplate=" + targets[rule], "Rule=" + name);
                        continue;
                    }
                    log.Step = "PlanTransformations";
                    AuditPlan(BuildPlan(matches, inputs, true, log), id, request, log);
                }
                catch (Exception error) { log.AuditFailure(error); }
            }
        }

        internal string SelectTemplate(CertificateRequestContext request, OperationLog log, out string evaluated)
        {
            log.Step = "ReadRequestedTemplate";
            evaluated = RequestTemplate.Read(request);
            if (evaluated == null || !selections.TryGetValue(evaluated, out var template))
                return null;

            log.Template = evaluated;
            AuditRules(template, evaluated, true, request, log);
            if (template.Main.Rules.Length == 0)
                return null;
            var (matches, _) = Match(template.Main, evaluated, true, request, log);
            RuleConflict.Report(log, RuleConflict.Selections(matches, rule => targets[rule]));
            var selected = matches.LastOrDefault();
            if (selected == null)
                return null;

            // The last matching rule wins, as it does for certificate fields.
            log.Step = "SelectTemplate";
            evaluated = targets[selected];
            string name = (string)selected.Attribute("name") ?? "Inline rule";
            if (AuditOnly)
                log.Info(113, $"Audit proposed template '{evaluated}'. Windows will evaluate the original request.",
                    "ProposedTemplate=" + evaluated, "Rule=" + name);
            else
            {
                RequestTemplate.DisableExtensions(request);
                log.Info(111, "Certificate template selected.", "Selected=" + evaluated, "Rule=" + name);
            }
            return evaluated;
        }

        internal void Apply(string id, string evaluated, CertificateRequestContext request, OperationLog log)
        {
            if (string.IsNullOrWhiteSpace(id))
                throw new InvalidDataException("The CA did not identify the certificate template.");

            // A template identity that only Windows recognized must not bypass that template's selection rules.
            if (selections.TryGetValue(id, out var selection) && selection.Main.Rules.Length != 0 &&
                (evaluated == null || !selections.TryGetValue(evaluated, out var applied) || applied != selection))
                throw new InvalidDataException("The CA used a template whose selection rules were not evaluated.");
            if (!templates.TryGetValue(id, out var template))
            {
                log.Info(104, "No policy rules assigned to the template.");
                return;
            }

            AuditRules(template, id, false, request, log);
            if (template.Main.Rules.Length == 0)
                return;
            var (matches, inputs) = Match(template.Main, id, false, request, log);
            log.Step = "PlanTransformations";
            var plan = BuildPlan(matches, inputs, AuditOnly, log);
            RuleConflict.Report(log, RuleConflict.InPlan(plan));
            if (AuditOnly)
            {
                AuditPlan(plan, id, request, log);
                return;
            }

            // Resolve the final dates before applying any changes to the candidate certificate.
            (DateTime Start, DateTime End) original = default, window = default;
            log.Step = "EvaluateValidity";
            log.Target = null;
            if (plan.HasValidity)
            {
                original.Start = (DateTime)request.Server.GetCertificateProperty("NotBefore", 2);
                original.End = (DateTime)request.Server.GetCertificateProperty("NotAfter", 2);
                window = plan.Validity(original.Start, original.End);
            }
            foreach (var field in plan.Fields)
            {
                log.Step = "WriteCertificateField";
                log.Target = field.Key;
                if (field.Value is string subject)
                    request.SetProperty(field.Key, 4, subject);
                else if (field.Value is ExtensionEdit edit)
                    request.EditExtension(field.Key, edit, field.Critical);
                else
                    request.SetExtension(field.Key, (byte[])field.Value, field.Critical);
                log.Info(107, "Certificate field processed.", "Field=" + field.Key, "Operation=" + field.Action.Name,
                    "Rule=" + ((string)field.Action.Parent.Attribute("name") ?? "Inline rule"));
            }
            if (window.Start != original.Start)
            {
                log.Target = "NotBefore";
                log.Step = "WriteValidity";
                request.SetProperty("NotBefore", 2, window.Start);
            }
            if (window.End != original.End)
            {
                log.Target = "NotAfter";
                log.Step = "WriteValidity";
                request.SetProperty("NotAfter", 2, window.End);
            }
            if (plan.HasValidity)
                log.Info(108, "Certificate validity evaluated.", "NotBeforeChanged=" + (window.Start != original.Start),
                    "NotAfterChanged=" + (window.End != original.End));
        }

        private void AuditPlan(CertificatePlan plan, string id, CertificateRequestContext request, OperationLog log)
        {
            // A proposed template was never run through Windows. Its initial extensions and dates are unknown.
            bool original = templates.TryGetValue(log.Template ?? "", out var approved) && approved == templates[id];
            string candidate = "ProposedTemplate=" + id;
            foreach (string name in plan.SkippedScripts)
                log.Info(113, "Audit skipped a matching PowerShell script.", candidate, "Rule=" + name,
                    "Operation=Script", "Executed=False");

            // Apply ordered edits to local copies so that invalid removals and key usages surface during a trial.
            var extensions = new Dictionary<string, byte[]>();
            log.Step = "AuditCertificateField";
            foreach (var field in plan.Fields)
            {
                log.Target = field.Key;
                log.Info(113, $"Audit proposed a change to {field.Key}.", candidate, "Field=" + field.Key,
                    "Operation=" + field.Action.Name, "Edit=" + (string)field.Action.Attribute("operation"),
                    "Rule=" + ((string)field.Action.Parent.Attribute("name") ?? "Inline rule"));
                if (!original || field.Value is string)
                    continue;
                byte[] value = field.Value as byte[];
                if (field.Value is ExtensionEdit edit)
                {
                    if (!extensions.TryGetValue(field.Key, out var previous))
                        previous = request.ReadExtension(field.Key, false, out _);
                    value = edit.Apply(field.Key, previous);
                }
                if (field.Key == ExtensionEdit.KeyUsageOid)
                    request.ValidateKeyUsage(value);
                extensions[field.Key] = value;
            }
            if (!plan.HasValidity)
                return;

            log.Step = "AuditValidity";
            log.Target = null;
            var start = original ? (DateTime)request.Server.GetCertificateProperty("NotBefore", 2) : DateTime.MinValue;
            var end = original ? (DateTime)request.Server.GetCertificateProperty("NotAfter", 2) : DateTime.MaxValue;
            var window = plan.Validity(start, end);
            log.Info(113, "Audit evaluated proposed validity limits.", candidate, "MaxDays=" + plan.MaxDays,
                "NotBeforeChanged=" + (original ? (window.Start != start).ToString() : "Unknown"),
                "NotAfterChanged=" + (original ? (window.End != end).ToString() : "Unknown"));
        }

        internal static CertificatePlan BuildPlan(IEnumerable<XElement> matches, RuleInputs inputs,
            bool auditOnly, OperationLog log = null)
        {
            // Both issuance and preview resolve the same ordered, fully encoded operations, including script changes.
            var plan = new CertificatePlan();
            foreach (var rule in matches)
            {
                string ruleName = (string)rule.Attribute("name") ?? "Inline rule";
                if (log != null)
                    log.Target = ruleName;
                try
                {
                    foreach (var item in rule.Elements().SelectMany(e => !auditOnly && e.Name == "Script" ?
                        PolicyScript.Run(e, inputs) : new[] { e }))
                    {
                        switch (item.Name.LocalName)
                        {
                            case "Script":
                                plan.SkippedScripts.Add(ruleName);
                                break;
                            case "Subject":
                                plan.Fields.Add(new CertificateField(item, SubjectValue(item, inputs)));
                                break;
                            case "SubjectAlternativeName":
                            case "AddSubjectAlternativeName":
                            case "RemoveSubjectAlternativeName":
                                var builder = new SubjectAlternativeNameBuilder();
                                foreach (var alternative in item.Elements())
                                    AddNames(builder, alternative, inputs);
                                var names = builder.Build().RawData;
                                object san = item.Name == "SubjectAlternativeName" ? (object)names :
                                    new ExtensionEdit(names, item.Name == "RemoveSubjectAlternativeName");
                                plan.Fields.Add(new CertificateField(item, san));
                                break;
                            case "AddExtendedKeyUsage":
                            case "RemoveExtendedKeyUsage":
                            case "ChangePolicyOid":
                                string oid = UsageOrPolicyExtension(item);
                                var usages = ExtensionEdit.EncodeOid(oid, (string)item.Attribute("oid"));
                                bool remove = item.Name == "RemoveExtendedKeyUsage" ||
                                    (string)item.Attribute("operation") == "remove";
                                plan.Fields.Add(new CertificateField(item, new ExtensionEdit(usages, remove)));
                                break;
                            case "KeyUsage":
                                var flags = new X509KeyUsageExtension(KeyUsageFlags(item), false).RawData;
                                string operation = (string)item.Attribute("operation");
                                object keyUsage = operation == "set" ? (object)flags :
                                    new ExtensionEdit(flags, operation == "remove");
                                plan.Fields.Add(new CertificateField(item, keyUsage));
                                break;
                            case "Extension":
                            case "RemoveExtension":
                                var data = item.Name == "Extension" ? EncodeExtension(item, inputs) : null;
                                plan.Fields.Add(new CertificateField(item, data));
                                break;
                            case "NotBefore":
                                var start = ReadDate(item, inputs);
                                if (!plan.EarliestStart.HasValue || start > plan.EarliestStart)
                                {
                                    plan.EarliestStart = start;
                                    plan.StartRule = item.Parent;
                                }
                                break;
                            case "NotAfter":
                                var end = ReadDate(item, inputs);
                                if (!plan.LatestEnd.HasValue || end < plan.LatestEnd)
                                {
                                    plan.LatestEnd = end;
                                    plan.EndRule = item.Parent;
                                }
                                break;
                            case "MaxValidity":
                                plan.MaxDays = Math.Min(plan.MaxDays ?? int.MaxValue, (int)item.Attribute("days"));
                                break;
                        }
                    }
                }
                catch (Exception error)
                {
                    throw new InvalidDataException($"Rule '{ruleName}'. {error.Message}", error);
                }
            }
            return plan;
        }

        internal static bool IsAlternativeNames(string name) => name == "SubjectAlternativeName" ||
            name == "AddSubjectAlternativeName" || name == "RemoveSubjectAlternativeName";

        internal static string UsageOrPolicyExtension(XElement item) =>
            item.Name != "ChangePolicyOid" ? ExtensionEdit.ExtendedKeyUsageOid :
            (string)item.Attribute("policy") == "application" ? ExtensionEdit.ApplicationPoliciesOid :
            ExtensionEdit.IssuancePoliciesOid;

        internal static X509KeyUsageFlags KeyUsageFlags(XElement item) =>
            ExitActions.Words((string)item.Attribute("flags")).Aggregate(X509KeyUsageFlags.None,
                (flags, name) => flags | (X509KeyUsageFlags)Enum.Parse(typeof(X509KeyUsageFlags), name));

        private static bool IsPropertySource(XAttribute a) =>
            a.Name == "attribute" || a.Name == "requestProperty" || a.Name == "templateAttribute";

        internal static IEnumerable<XAttribute> Comparisons(XElement condition) =>
            condition.Attributes().Where(a => !a.IsNamespaceDeclaration && !IsPropertySource(a));

        internal static bool MatchesRule(XElement rule, RuleInputs inputs) => EvaluateRule(rule, inputs, null, 0);

        internal static bool EvaluateRule(XElement rule, RuleInputs inputs, OperationLog log, int id)
        {
            // Record only the conditions actually evaluated by the short-circuit matcher.
            string ruleName = (string)rule.Attribute("name") ?? "Inline rule";
            if (log != null)
            {
                log.Step = "MatchRule";
                log.Target = ruleName;
            }
            var checkedConditions = log == null ? null : new List<string>();
            bool Check(XElement condition)
            {
                bool passed = Matches(condition, inputs);
                if (checkedConditions != null)
                {
                    var field = condition.Attributes().First(IsPropertySource);
                    string comparison = Comparisons(condition).Single().Name.LocalName;
                    checkedConditions.Add($"{field.Name}:{field.Value} {comparison}={passed}");
                }
                return passed;
            }
            var conditions = rule.Elements("When");
            bool any = (string)rule.Attribute("match") == "any" && rule.Element("When") != null;
            bool matched = any ? conditions.Any(Check) : conditions.All(Check);
            log?.Info(id, "Rule evaluated.", "Rule=" + ruleName,
                "Matched=" + matched, "MatchMode=" + (any ? "Any" : "All"),
                "Conditions=" + string.Join(", ", checkedConditions));
            return matched;
        }

        private static bool Matches(XElement condition, RuleInputs inputs)
        {
            // Presence also supports binary attributes. Text comparisons use the complete multivalued attribute.
            var comparison = Comparisons(condition).Single();
            if (comparison.Name == "inChain")
                return inputs.Groups.Contains(comparison.Value);
            byte[][] values = inputs.Values(condition, out _);
            bool present = values != null && values.Length != 0;
            if (comparison.Name == "exists")
                return present == (bool)comparison;
            if (!present)
                return false;
            var texts = values.Select(v => Utf8.GetString(v));
            const StringComparison mode = StringComparison.OrdinalIgnoreCase;
            string text = comparison.Value;
            switch (comparison.Name.LocalName)
            {
                case "equals": return texts.Any(v => v.Equals(text, mode));
                case "notEquals": return texts.All(v => !v.Equals(text, mode));
                case "contains": return texts.Any(v => v.IndexOf(text, mode) >= 0);
                case "startsWith": return texts.Any(v => v.StartsWith(text, mode));
                case "endsWith": return texts.Any(v => v.EndsWith(text, mode));
                default: throw Invalid(condition, "Unknown comparison.");
            }
        }

        private static byte[][] Attribute(XElement item, RuleInputs inputs)
        {
            byte[][] values = inputs.Values(item, out string name);
            if (values == null || values.Length == 0)
                throw Invalid(item, $"Directory attribute '{name}' has no value.");
            return values;
        }

        private static IEnumerable<string> Text(XElement item, RuleInputs inputs)
        {
            var literal = item.Attribute("value");
            var values = literal == null
                ? Attribute(item, inputs).Select(v => Utf8.GetString(v)) : new[] { literal.Value };
            var regex = item.Annotation<Regex>();
            string replacement = (string)item.Attribute("replacement");
            foreach (string value in values)
            {
                string text = value;
                if (regex != null)
                {
                    // Bound capture expansion as well as regex execution inside the CA process.
                    int emitted = 0, end = 0;
                    text = regex.Replace(value, m =>
                    {
                        string part = m.Result(replacement);
                        emitted = checked(emitted + (m.Index - end) + part.Length);
                        end = m.Index + m.Length;
                        if (emitted > 65536)
                            throw Invalid(item, "The regex result exceeds 65,536 characters.");
                        return part;
                    });
                    if (text.Length > 65536)
                        throw Invalid(item, "The regex result exceeds 65,536 characters.");
                }
                if (string.IsNullOrWhiteSpace(text) || text.IndexOf('\0') >= 0)
                    throw Invalid(item, "A nonempty text value is required.");
                yield return text;
            }
        }

        private static string SubjectValue(XElement item, RuleInputs inputs)
        {
            // The CA treats each line as a separate RDN, including values returned together by a script.
            string value = string.Join("\n", Text(item, inputs));
            if (value.IndexOf('\n') >= 0 && value.Split('\n').Any(string.IsNullOrWhiteSpace))
                throw Invalid(item, "Each subject value must be nonempty.");
            if ((string)item.Attribute("name") == "Country" && !Regex.IsMatch(value, @"\A[A-Za-z]{2}\z"))
                throw Invalid(item, "Country requires a single two-letter code.");
            return value;
        }

        private static string Scalar(XElement item, RuleInputs inputs)
        {
            var values = Text(item, inputs).ToArray();
            if (values.Length != 1)
                throw Invalid(item, "A single directory value is required.");
            return values[0];
        }

        private static void AddNames(SubjectAlternativeNameBuilder builder, XElement item,
            RuleInputs inputs)
        {
            foreach (string name in Text(item, inputs))
            {
                switch (item.Name.LocalName)
                {
                    case "Dns": builder.AddDnsName(name); break;
                    case "Email": builder.AddEmailAddress(name); break;
                    case "Ip":
                        // IPAddress accepts octal and shorthand IPv4. A SAN cannot retain a port or scope ID.
                        if (name.Contains("%") || name.Contains("]:") || !IPAddress.TryParse(name, out var ip) ||
                            (ip.AddressFamily == AddressFamily.InterNetwork && ip.ToString() != name))
                            throw Invalid(item, "Invalid IP address. Use dotted-decimal IPv4 or IPv6 without " +
                                "a port or scope ID.");
                        builder.AddIpAddress(ip);
                        break;
                    case "Upn": builder.AddUserPrincipalName(name); break;
                    case "Uri": builder.AddUri(new Uri(name, UriKind.Absolute)); break;
                }
            }
        }

        internal static DateTime ReadDate(XElement item, RuleInputs inputs)
        {
            // Accept an explicit UTC timestamp, LDAP generalized time or an AD Windows file time.
            string value = Scalar(item, inputs);
            long fileTime;
            if (long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out fileTime))
            {
                if (item.Name == "NotAfter" && (fileTime == 0 || fileTime == long.MaxValue) &&
                    string.Equals((string)item.Attribute("attribute"), "accountExpires",
                        StringComparison.OrdinalIgnoreCase))
                    return DateTime.MaxValue;
                return DateTime.FromFileTimeUtc(fileTime);
            }
            return DateTime.ParseExact(value, new[] { "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'", "yyyyMMddHHmmss.FFFFFFF'Z'" },
                CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);
        }

        private static byte[] EncodeExtension(XElement item, RuleInputs inputs)
        {
            string encoding = (string)item.Attribute("encoding");
            byte[] bytes;
            if (encoding == "der" || encoding == "octets")
            {
                var literal = item.Attribute("value");
                var values = literal == null
                    ? Attribute(item, inputs) : new[] { Convert.FromBase64String(literal.Value) };
                if (values.Length != 1 || (encoding == "der" && values[0].Length == 0))
                    throw Invalid(item, "The extension requires one encoded value.");
                bytes = values[0];
                if (encoding == "der")
                {
                    if ((string)item.Attribute("oid") == ExtensionEdit.KeyUsageOid)
                    {
                        var flags = ExtensionEdit.ReadKeyUsage(bytes);
                        ExtensionEdit.ValidateKeyUsage(flags);
                        if (!new X509KeyUsageExtension(flags, false).RawData.SequenceEqual(bytes))
                            throw Invalid(item, "Invalid DER key usage flags.");
                    }
                    else if (!Der.IsValue(bytes))
                        throw Invalid(item, "DER requires one complete, definite-length encoded value.");
                    return bytes;
                }
            }
            else
            {
                bytes = Utf8.GetBytes(Scalar(item, inputs));
                if (encoding == "ia5" && bytes.Any(b => b > 127))
                    throw Invalid(item, "IA5 strings require ASCII characters.");
            }

            byte tag = encoding == "octets" ? (byte)4 : encoding == "utf8" ? (byte)12 : (byte)22;
            return Der.Wrap(tag, bytes);
        }

        private static InvalidDataException Invalid(XElement item, string message)
        {
            var location = (IXmlLineInfo)item;
            return new InvalidDataException(location.HasLineInfo()
                ? $"Rules.xml line {location.LineNumber} ({item.Name}). {message}" : $"{item.Name}. {message}");
        }
    }
}
