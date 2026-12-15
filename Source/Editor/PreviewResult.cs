using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml.Linq;

namespace CertTailor.Editor
{
    internal sealed class PreviewResult
    {
        internal readonly List<RuleConflict> Conflicts = new List<RuleConflict>();
        internal readonly List<string[]> Matches = new List<string[]>();
        internal readonly List<string[]> Values = new List<string[]>();
        internal readonly List<string[]> Proposals = new List<string[]>();
        internal string[] RequestFields { get; private set; } = Array.Empty<string>();
        internal string Status { get; private set; }
        internal string Outcome { get; private set; } = "Completed";

        internal static PreviewResult Read(XDocument document, string id, DirectoryLookup.DirectoryUser selected,
            DirectoryLookup directory, Dictionary<string, string> samples, string eventName = "Issued")
        {
            // A draft template can be previewed even before its lifetime is available in the local forest.
            bool exit = document.Root.Name == "ExitRules";
            var bindings = RuleFile.BindForEditor(document);
            if (exit && !bindings.Values.SelectMany(rules => rules).Any(rule => ExitActions.Handles(rule, eventName)))
                return EvaluateRules(Array.Empty<XElement>(), null, DateTime.UtcNow, null, eventName);
            (string Name, string Oid, TimeSpan? Lifetime) info = (id, null, null);
            string warning = null;
            try { info = directory.ReadTemplate(id); }
            catch (Exception error) when (bindings.ContainsKey(id))
            {
                warning = "Template lookup failed. " + error.Message;
            }

            var result = ReadTemplate(document, bindings, info, selected, directory, samples,
                exit ? eventName : null, !exit);
            if (warning != null)
            {
                if (result.Outcome == "Completed")
                    result.Outcome = "TemplateLookupWarning";
                result.Status += " " + warning;
            }
            if (result.Proposals.Count != 0)
                result.Status += " See Audit Proposals for individual trial results.";
            return result;
        }

        private static PreviewResult ReadTemplate(XDocument document, Dictionary<string, XElement[]> bindings,
            (string Name, string Oid, TimeSpan? Lifetime) info, DirectoryLookup.DirectoryUser selected,
            DirectoryLookup directory, Dictionary<string, string> samples, string eventName, bool select)
        {
            // Reuse the validated rules and resolved template for both stages of a preview.
            bool exit = eventName != null;
            string id = info.Name;
            var assigned = new[] { info.Name, info.Oid }
                .Where(key => key != null && bindings.TryGetValue(key, out var rules) && rules.Length != 0)
                .Distinct(RuleFile.Names).ToArray();
            if (assigned.Length > 1)
                throw new InvalidDataException($"Template '{id}' has assignments under both its common name and OID.");
            string keyName = assigned.FirstOrDefault();
            var binding = document.Root.Elements("Template").FirstOrDefault(t =>
                RuleFile.Names.Equals(RuleFile.Key(t, "id"), keyName));
            var rulesForTemplate = keyName == null ? Array.Empty<XElement>() : bindings[keyName];
            string ReadSample(string name) => name == "RequesterName" ? selected.AccountName : samples[name];
            bool auditOnly = RuleFile.AuditOnly(document);
            RuleInputs TrialInputs(CertificateRules.Template trial)
            {
                var needed = FindMissingSample(trial, samples);
                if (needed != null)
                    throw new InvalidDataException(needed.Status);
                CertificateRules.ValidateSubjectTemplate(trial.Rules, false);
                bool account = !CertificateRules.SelectsTemplate(trial.Rules[0]) || trial.NeedsUser;
                return trial.ReadInputs(directory, id, account ? selected : null, ReadSample, out _);
            }
            if (select)
            {
                // Choose the template first, then preview the rules and lifetime of the one that the CA would use.
                var selection = new CertificateRules.PolicySet(rulesForTemplate, binding, true, auditOnly);
                var criteria = selection.Main;
                if (criteria.Rules.Length != 0 || selection.Trials.Length != 0)
                {
                    var needed = FindMissingSample(criteria, samples);
                    if (needed != null)
                        return needed;
                    var choice = new PreviewResult { RequestFields = SampleFields(criteria) };
                    var choiceInputs = criteria.ReadInputs(directory, id, criteria.NeedsUser ? selected : null,
                        ReadSample, out _);
                    var matches = choice.Match(criteria.Rules, r => choiceInputs);
                    var rule = matches.LastOrDefault();
                    if (choice.Outcome == "MatchFailed")
                        return choice;
                    var targets = matches.ToDictionary(r => r, r => CertificateRules.ReadTarget(r, directory));
                    var target = rule == null ? info : targets[rule];
                    string name = target.Name;
                    choice.AddTrials(selection, TrialInputs, directory, DateTime.UtcNow, null);
                    var final = ReadTemplate(document, bindings, target, selected, directory, samples, null, false);
                    final.Matches.InsertRange(0, choice.Matches);
                    final.Proposals.InsertRange(0, choice.Proposals);
                    final.Conflicts.InsertRange(0, RuleConflict.Selections(matches, r => targets[r].Name));
                    final.RequestFields = choice.RequestFields.Union(final.RequestFields).ToArray();
                    if (rule != null && final.Values.Count != 0)
                        final.Values.Insert(0, new[] { "Certificate Template", name,
                            (string)rule.Attribute("name") ?? "Inline Rule" });
                    final.Status = (criteria.Rules.Length == 0 ? "" :
                        rule == null ? "No template selection rule matched. " :
                        auditOnly ? $"Template '{name}' was proposed. " :
                        $"Template '{name}' was selected. ") + final.Status;
                    return final;
                }
            }
            var policy = exit ? null : new CertificateRules.PolicySet(rulesForTemplate, binding, false, auditOnly);
            var template = exit ? ExitActions.ForEvent(rulesForTemplate, binding, eventName) : policy.Main;
            if (template == null)
                return EvaluateRules(Array.Empty<XElement>(), null, DateTime.UtcNow, null, eventName);
            var fields = SampleFields(template);
            try { CertificateRules.ValidateSubjectTemplate(template.Rules, false); }
            catch (Exception error)
            {
                return new PreviewResult { RequestFields = fields, Outcome = "PreflightFailed",
                    Status = "Local CA preflight failed. " + error.Message };
            }
            var missing = FindMissingSample(template, samples);
            if (missing != null)
                return missing;
            string source = null;
            RuleInputs ReadInputs(CertificateRules.Template criteria) => criteria.ReadInputs(directory, id,
                exit && !criteria.NeedsUser ? null : selected, ReadSample, out source);
            Exception inputWarning = null;
            var inputsFor = exit ? ExitActions.ResolveInputs(template, ReadInputs, out inputWarning) : null;
            var inputs = exit || template.Rules.Length == 0 ? null : ReadInputs(template);
            var now = DateTime.UtcNow;
            var result = EvaluateRules(template.Rules, inputs, now, info.Lifetime, eventName, inputsFor, auditOnly,
                policy?.Trials.Length > 0);
            if (inputWarning != null)
                result.Status += " Shared input lookup failed. Each rule was evaluated independently.";
            result.RequestFields = fields;
            if (!exit)
                result.AddTrials(policy, TrialInputs, directory, now, info.Lifetime);
            if (source != null)
                result.Status += " " + source + " supplied the account data.";
            return result;
        }

        private static string[] SampleFields(CertificateRules.Template template) =>
            template.RequestFields.Where(n => n != "RequesterName").ToArray();

        private static PreviewResult FindMissingSample(CertificateRules.Template template,
            Dictionary<string, string> samples)
        {
            var fields = SampleFields(template);
            string missing = fields.FirstOrDefault(n => !samples.ContainsKey(n));
            return missing == null ? null : new PreviewResult { RequestFields = fields,
                Outcome = "NeedsRequestProperties",
                Status = $"Enter a preview value for '{missing}' in Request Properties." };
        }

        internal static PreviewResult Evaluate(XElement[] rules, RuleInputs inputs, DateTime now,
            TimeSpan? lifetime)
        {
            var document = rules.FirstOrDefault()?.Document;
            bool audit = document != null && RuleFile.AuditOnly(document);
            var policy = new CertificateRules.PolicySet(rules, null, false, audit);
            var result = EvaluateRules(policy.Main.Rules, inputs, now, lifetime, null, null, audit,
                policy.Trials.Length > 0);
            result.AddTrials(policy, _ => inputs, null, now, lifetime);
            return result;
        }

        private void AddTrials(CertificateRules.PolicySet set, Func<CertificateRules.Template, RuleInputs> read,
            DirectoryLookup directory, DateTime now, TimeSpan? lifetime)
        {
            // A trial may propose a different template, but it never determines the preview's next stage.
            foreach (var (index, trial) in set.Trials)
            {
                var rule = trial.Rules[0];
                string name = (string)rule.Attribute("name") ?? "Inline Rule";
                string outcome;
                try
                {
                    var inputs = read(trial);
                    bool matched = CertificateRules.MatchesRule(rule, inputs);
                    outcome = matched ? "Matched" : "No Match";
                    if (matched && CertificateRules.SelectsTemplate(rule))
                        Proposals.Add(new[] { "Certificate Template",
                            CertificateRules.ReadTarget(rule, directory).Name, name });
                    else if (matched)
                    {
                        // Keep every field, limit and skipped script associated with the rule being tested.
                        var plan = CertificateRules.BuildPlan(trial.Rules, inputs, true);
                        var proposal = new PreviewResult();
                        proposal.AddValues(plan, now, lifetime, true);
                        foreach (var row in proposal.Values)
                            Proposals.Add(new[] { row[0], row[1], name });
                    }
                }
                catch (Exception error)
                {
                    outcome = "Error";
                    Proposals.Add(new[] { "Audit Error", error.Message, name });
                }
                Matches.Insert(index, new[] { name, outcome + Environment.NewLine + "Audit Only",
                    RuleText.Summary(rule, true) });
            }
            if (set.Trials.Length != 0)
                RequestFields = set.RequestFields.Where(n => n != "RequesterName").ToArray();
        }

        private static PreviewResult EvaluateRules(XElement[] rules, RuleInputs inputs, DateTime now,
            TimeSpan? lifetime, string eventName, Func<XElement, RuleInputs> inputsFor = null,
            bool auditOnly = false, bool hasTrials = false)
        {
            var result = new PreviewResult();
            var matched = result.Match(rules, inputsFor ?? (rule => inputs));
            bool failed = result.Outcome == "MatchFailed";
            if (failed && eventName == null)
                return result;

            string noun = rules.Length == 1 ? "rule" : "rules";
            if (eventName != null)
            {
                foreach (var rule in matched)
                    result.Values.Add(new[] { eventName, (string)rule.Attribute("script"),
                        RuleFile.Key(rule, "name") });
                result.Status = $"{matched.Count} of {rules.Length} {noun} matched the {eventName} event.";
                if (failed)
                    result.Status += " See Rule Matches for errors.";
                return result;
            }

            // Publish values only after all transformations and the estimated validity window resolve.
            try
            {
                var plan = CertificateRules.BuildPlan(matched, inputs, auditOnly);
                result.Conflicts.AddRange(RuleConflict.InPlan(plan).Take(200));
                result.AddValues(plan, now, lifetime);
                string scope = hasTrials ? "enforced" : "assigned";
                result.Status = rules.Length == 0 ? $"No {scope} rules change the certificate." :
                    $"{matched.Count} of {rules.Length} {scope} {noun} matched.";
                if (auditOnly)
                    result.Status += " Audit only. Policy scripts and certificate writes are skipped.";
            }
            catch (Exception error)
            {
                result.Values.Clear();
                result.Outcome = "TransformationFailed";
                result.Status = "Cannot calculate certificate values. " + error.Message;
            }
            return result;
        }

        private List<XElement> Match(XElement[] rules, Func<XElement, RuleInputs> inputsFor)
        {
            var matched = new List<XElement>();
            foreach (var rule in rules)
            {
                string name = (string)rule.Attribute("name") ?? "Inline Rule";
                string outcome;
                try
                {
                    bool match = CertificateRules.MatchesRule(rule, inputsFor(rule));
                    outcome = match ? "Matched" : "No Match";
                    if (match)
                        matched.Add(rule);
                }
                catch (Exception error)
                {
                    outcome = "Error — " + error.Message;
                    Outcome = "MatchFailed";
                    Status = "A match criterion could not be evaluated. See Rule Matches.";
                }
                Matches.Add(new[] { name, outcome, RuleText.Summary(rule, true) });
            }
            return matched;
        }

        private void AddValues(CertificatePlan plan, DateTime now, TimeSpan? lifetime, bool trial = false)
        {
            // Replacements share a key, including SAN written via the generic extension action.
            foreach (var group in plan.Fields.GroupBy(field => field.Key, StringComparer.Ordinal))
            {
                var field = group.Last();
                string label = field.Key, value;
                if (field.Value is string subject)
                {
                    label = "Subject / " + RuleText.SubjectFields.Label((string)field.Action.Attribute("name"));
                    value = subject.Replace("\r\n", "\n").Replace("\n", Environment.NewLine);
                }
                else
                {
                    if (field.Value is ExtensionEdit || field.Key == ExtensionEdit.SubjectAlternativeNameOid ||
                        field.Action.Name == "KeyUsage")
                        label = ExtensionLabel(field.Key);
                    value = PreviewExtension(group, label);
                }
                Values.Add(new[] { label, value, (string)field.Action.Parent.Attribute("name") ?? "Inline Rule" });
            }

            foreach (string name in plan.SkippedScripts)
                Values.Add(new[] { "PowerShell Script", "Skipped in audit-only mode", name });
            if (trial && !plan.HasValidity)
                return;

            // AD supplies the template lifetime. The issuer, request and actual issue time can further limit it.
            string source = plan.HasValidity ? "Template and matching rules" : "Template";
            if (lifetime.HasValue)
            {
                var end = now.AddTicks(Math.Min(lifetime.Value.Ticks, DateTime.MaxValue.Ticks - now.Ticks));
                var window = plan.Validity(now, end);
                Values.Add(new[] { "Valid From (Estimated UTC)", Date(window.Start), source });
                Values.Add(new[] { "Valid Until (Estimated UTC)", Date(window.End), source });
            }
            else
            {
                plan.Validity(now, DateTime.MaxValue);
                Values.Add(new[] { "Validity Dates", "Template lifetime unavailable", "Issuing CA" });
            }
            var limits = new List<string>();
            if (plan.EarliestStart.HasValue)
                limits.Add("Starts on or after " + Date(plan.EarliestStart.Value));
            if (plan.LatestEnd.HasValue && plan.LatestEnd != DateTime.MaxValue)
                limits.Add("Ends on or before " + Date(plan.LatestEnd.Value));
            if (plan.MaxDays.HasValue)
                limits.Add("At most " + plan.MaxDays.Value + " days");
            if (limits.Count != 0)
                Values.Add(new[] { "Validity Limits", string.Join(Environment.NewLine, limits), "Matching rules" });
        }

        private static string Date(DateTime value) => value.ToString("yyyy-MM-dd HH:mm:ss 'UTC'",
            CultureInfo.InvariantCulture);

        private static string ExtensionLabel(string oid)
        {
            switch (oid)
            {
                case ExtensionEdit.SubjectAlternativeNameOid: return "Subject Alternative Names";
                case ExtensionEdit.KeyUsageOid: return "Key Usage";
                case ExtensionEdit.ExtendedKeyUsageOid: return "Extended Key Usage";
                case ExtensionEdit.ApplicationPoliciesOid: return "Windows Application Policies";
                case ExtensionEdit.IssuancePoliciesOid: return "Issuance Policies";
                default: return oid;
            }
        }

        private static string PreviewExtension(IGrouping<string, CertificateField> fields, string label)
        {
            // A disabled extension retains its flag. Editing an absent entry cannot change it.
            bool known = false;
            bool? critical = null;
            byte[] bytes = null;
            foreach (var field in fields)
            {
                if (field.Value is ExtensionEdit edit)
                {
                    if (known)
                        bytes = edit.Apply(fields.Key, bytes);
                }
                else
                {
                    known = true;
                    bytes = (byte[])field.Value;
                }
                if (!known || bytes != null)
                    critical = field.Critical ?? critical;
            }
            if (known && bytes == null)
                return "Removed if present";
            var last = fields.Last();
            string value = !known ? PendingEdits(fields, label) : last.Value is ExtensionEdit ?
                string.Join(Environment.NewLine, ExtensionEntries(fields.Key, bytes)) : ExtensionValue(last);
            return value + Environment.NewLine + (critical == true ? "Critical" : critical == false ? "Noncritical" :
                "Inherit criticality (noncritical if new)");
        }

        private static string PendingEdits(IGrouping<string, CertificateField> fields, string label)
        {
            string oid = fields.Key;
            var edits = fields.Select(field => (ExtensionEdit)field.Value).ToArray();
            if (edits.All(edit => !edit.Remove))
            {
                string heading = oid == ExtensionEdit.ExtendedKeyUsageOid ? "Add to Existing EKUs" :
                    "Add to Existing " + label;
                return heading + Environment.NewLine + string.Join(Environment.NewLine,
                    edits.SelectMany(edit => ExtensionEntries(oid, edit.Value)).Distinct());
            }
            return string.Join(Environment.NewLine, edits.SelectMany(edit => ExtensionEntries(oid, edit.Value)
                .Select(value => (edit.Remove ? "Remove " : "Add ") + value)));
        }

        private static IEnumerable<string> ExtensionEntries(string oid, byte[] bytes)
        {
            if (oid == ExtensionEdit.SubjectAlternativeNameOid)
                return new[] { new X509Extension(oid, bytes, false).Format(true).TrimEnd() };
            if (oid == ExtensionEdit.KeyUsageOid)
                return RuleText.KeyUsageLabels(ExtensionEdit.ReadKeyUsage(bytes));
            return ExtensionEdit.ReadOids(oid, bytes);
        }

        private static string ExtensionValue(CertificateField field)
        {
            var bytes = (byte[])field.Value;
            if (field.Action.Name == "SubjectAlternativeName" || field.Action.Name == "KeyUsage")
                return string.Join(Environment.NewLine, ExtensionEntries(field.Key, bytes));
            string encoding = (string)field.Action.Attribute("encoding");
            if (encoding == "der")
                return "DER (Base64)  " + Convert.ToBase64String(bytes);

            // These primitive DER values come directly from the policy encoder.
            int offset = bytes[1] < 128 ? 2 : 2 + (bytes[1] & 127);
            return encoding == "octets" ? "Octets (Base64)  " + Convert.ToBase64String(bytes, offset,
                bytes.Length - offset) : Encoding.UTF8.GetString(bytes, offset, bytes.Length - offset);
        }
    }
}
