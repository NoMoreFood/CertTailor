using System;
using System.Collections.Generic;
using System.Linq;
using System.Xml.Linq;

namespace CertTailor
{
    internal sealed class RuleConflict
    {
        internal readonly string Earlier, Later, Reason;

        private RuleConflict(XElement earlier, XElement later, string reason)
        {
            Earlier = (string)earlier.Attribute("name") ?? "Inline rule";
            Later = (string)later.Attribute("name") ?? "Inline rule";
            Reason = reason;
        }

        internal static void Report(OperationLog log, IEnumerable<RuleConflict> conflicts)
        {
            // Diagnostics cannot change the CA disposition. Bound the number of warnings per request phase.
            try
            {
                foreach (var conflict in conflicts.Take(20))
                    log.Warn(115, "Matching rules conflict. " + conflict.Reason,
                        "EarlierRule=" + conflict.Earlier, "LaterRule=" + conflict.Later);
            }
            catch (Exception) { /* Leave the policy decision to the matcher and the certificate plan. */ }
        }

        internal static IEnumerable<RuleConflict> Selections(IEnumerable<XElement> matches,
            Func<XElement, string> target)
        {
            // Compare the resolved template names, including assignments made by OID.
            XElement previous = null;
            foreach (var rule in matches)
            {
                if (previous != null && !RuleFile.Names.Equals(target(previous), target(rule)))
                    yield return new RuleConflict(previous, rule, $"Template '{target(rule)}' replaces " +
                        $"'{target(previous)}'.");
                previous = rule;
            }
        }

        internal static IEnumerable<RuleConflict> InPlan(CertificatePlan plan)
        {
            // The final limits include directory values and the results of any scripts that ran.
            if (plan.EarliestStart >= plan.LatestEnd)
                yield return new RuleConflict(plan.StartRule, plan.EndRule, "The validity window is empty.");
            foreach (var conflict in Fields(plan.Fields, false))
                yield return conflict;
        }

        internal static IEnumerable<RuleConflict> Potential(IEnumerable<XElement> rules)
        {
            // Check draft assignments without querying AD or executing scripts.
            var actions = rules.SelectMany(r => r.Elements()).ToArray();
            var choices = actions.Where(a => a.Name == "UseTemplate").ToArray();
            for (int i = 0; i < choices.Length; ++i)
                for (int j = 0; j < i; ++j)
                {
                    var first = choices[j];
                    var last = choices[i];
                    string before = RuleFile.Key(first, "id"), after = RuleFile.Key(last, "id");
                    if (!RuleFile.Names.Equals(before, after) && MayOverlap(first.Parent, last.Parent))
                        yield return new RuleConflict(first.Parent, last.Parent,
                            $"Template '{after}' takes precedence over '{before}'.");
                }

            var dates = actions.Where(a => (a.Name == "NotBefore" || a.Name == "NotAfter") &&
                a.Attribute("value") != null && a.Attribute("pattern") == null)
                .Select(a => (Action: a, Date: CertificateRules.ReadDate(a, null))).ToArray();
            foreach (var start in dates.Where(d => d.Action.Name == "NotBefore"))
                foreach (var end in dates.Where(d => d.Action.Name == "NotAfter"))
                    if (start.Date >= end.Date && MayOverlap(start.Action.Parent, end.Action.Parent))
                        yield return new RuleConflict(start.Action.Parent, end.Action.Parent,
                            "The validity window is empty.");

            var fields = actions.Select(a => new CertificateField(a, null)).Where(f => f.Key != null);
            foreach (var conflict in Fields(fields, true))
                yield return conflict;
        }

        private static IEnumerable<RuleConflict> Fields(IEnumerable<CertificateField> fields, bool potential)
        {
            foreach (var group in fields.GroupBy(field => field.Key))
            {
                var previous = new List<CertificateField>();
                foreach (var field in group)
                {
                    var action = field.Action;
                    foreach (var prior in previous)
                    {
                        var before = prior.Action;
                        string reason = null;
                        if (prior.Critical.HasValue && field.Critical.HasValue && prior.Critical != field.Critical)
                            reason = "Conflicting criticality for " + field.Key + ".";
                        else if (Edit(action) == null)
                        {
                            if (!XNode.DeepEquals(before, action))
                                reason = "The later action replaces " + field.Key + ".";
                        }
                        else if (OppositeEdits(prior, field))
                            reason = "The same entry is added and removed in " + field.Key + ".";
                        if (reason != null && (!potential || MayOverlap(before.Parent, action.Parent)))
                            yield return new RuleConflict(before.Parent, action.Parent, reason);
                    }
                    if (!potential && Edit(action) == null)
                        previous.Clear();
                    previous.Add(field);
                }
            }
        }

        private static string Edit(XElement action)
        {
            switch (action.Name.LocalName)
            {
                case "AddSubjectAlternativeName":
                case "AddExtendedKeyUsage": return "add";
                case "RemoveSubjectAlternativeName":
                case "RemoveExtendedKeyUsage": return "remove";
                case "ChangePolicyOid":
                case "KeyUsage":
                    var operation = (string)action.Attribute("operation");
                    return operation == "set" ? null : operation;
                default: return null;
            }
        }

        private static bool OppositeEdits(CertificateField first, CertificateField second)
        {
            var a = first.Action;
            var b = second.Action;
            if (Edit(a) == null || Edit(a) == Edit(b))
                return false;
            if (first.Key == ExtensionEdit.KeyUsageOid)
                return (CertificateRules.KeyUsageFlags(a) & CertificateRules.KeyUsageFlags(b)) != 0;
            if (first.Key != ExtensionEdit.SubjectAlternativeNameOid)
                return (string)a.Attribute("oid") == (string)b.Attribute("oid");

            // In a live plan compare resolved SAN entries using the same identities as the extension editor.
            if (first.Value is ExtensionEdit one && second.Value is ExtensionEdit two)
                return Der.ReadSequence(one.Value).Select(e => ExtensionEdit.Identity(first.Key, e))
                    .Intersect(Der.ReadSequence(two.Value).Select(e => ExtensionEdit.Identity(second.Key, e))).Any();
            return a.Elements().Any(x => b.Elements().Any(y => XNode.DeepEquals(x, y) ||
                (x.Name == "Dns" && y.Name == "Dns" && x.Attribute("value") != null &&
                x.Attribute("pattern") == null && y.Attribute("pattern") == null &&
                RuleFile.Names.Equals((string)x.Attribute("value"), (string)y.Attribute("value")))));
        }

        private static bool MayOverlap(XElement a, XElement b)
        {
            // Each alternative in an Any rule needs to be compatible with all mandatory conditions.
            if (a == b || a.Element("When") == null || b.Element("When") == null)
                return true;
            bool anyA = (string)a.Attribute("match") == "any", anyB = (string)b.Attribute("match") == "any";
            if (anyB && !anyA)
                return MayOverlap(b, a);
            bool Compatible(XElement x) => anyB ? b.Elements("When").Any(y => !Exclusive(x, y)) :
                b.Elements("When").All(y => !Exclusive(x, y));
            return anyA ? a.Elements("When").Any(Compatible) : a.Elements("When").All(Compatible);
        }

        private static readonly HashSet<string> SingleValues = new HashSet<string>(RuleFile.Names)
        {
            "accountExpires", "cn", "company", "department", "displayName", "distinguishedName", "dNSHostName",
            "employeeID", "employeeNumber", "mail", "manager", "objectCategory", "objectGUID", "operatingSystem",
            "operatingSystemVersion", "primaryGroupID", "sAMAccountName", "sAMAccountType", "userPrincipalName"
        };

        private static bool Exclusive(XElement x, XElement y)
        {
            var source = x.Attribute("attribute") ?? x.Attribute("templateAttribute") ?? x.Attribute("requestProperty");
            if (!RuleFile.Names.Equals(source.Value, (string)y.Attribute(source.Name)) ||
                x.Attribute("inChain") != null || y.Attribute("inChain") != null)
                return false;
            if ((bool?)x.Attribute("exists") == false || (bool?)y.Attribute("exists") == false)
                return (bool?)x.Attribute("exists") != (bool?)y.Attribute("exists");

            // Distinct equality tests can both match different values of the same multivalued attribute.
            string left = (string)x.Attribute("equals"), right = (string)y.Attribute("equals");
            if (left != null && RuleFile.Names.Equals(left, (string)y.Attribute("notEquals")) ||
                right != null && RuleFile.Names.Equals(right, (string)x.Attribute("notEquals")))
                return true;
            bool scalar = source.Name == "requestProperty" ?
                !source.Value.StartsWith("Subject.", StringComparison.OrdinalIgnoreCase) :
                SingleValues.Contains(source.Value);
            return scalar && left != null && right != null && !RuleFile.Names.Equals(left, right);
        }
    }
}
