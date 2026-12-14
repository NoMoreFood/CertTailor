using System;
using System.Collections.Generic;
using System.IO;
using System.Xml.Linq;

namespace CertTailor
{
    internal sealed class CertificateField
    {
        internal readonly XElement Action;
        internal readonly string Key;
        internal readonly object Value;
        internal bool? Critical => (bool?)Action.Attribute("critical");

        internal CertificateField(XElement action, object value)
        {
            Action = action;
            Key = FieldKey(action);
            Value = value;
        }

        private static string FieldKey(XElement action)
        {
            switch (action.Name.LocalName)
            {
                case "Subject": return "Subject." + (string)action.Attribute("name");
                case "Extension":
                case "RemoveExtension": return (string)action.Attribute("oid");
                case "KeyUsage": return ExtensionEdit.KeyUsageOid;
                case "AddExtendedKeyUsage":
                case "RemoveExtendedKeyUsage":
                case "ChangePolicyOid": return CertificateRules.UsageOrPolicyExtension(action);
                default: return CertificateRules.IsAlternativeNames(action.Name.LocalName) ?
                    ExtensionEdit.SubjectAlternativeNameOid : null;
            }
        }
    }

    internal sealed class CertificatePlan
    {
        internal readonly List<CertificateField> Fields = new List<CertificateField>();
        internal readonly List<string> SkippedScripts = new List<string>();
        internal XElement StartRule, EndRule;
        internal DateTime? EarliestStart, LatestEnd;
        internal int? MaxDays;
        internal bool HasValidity => EarliestStart.HasValue || LatestEnd.HasValue || MaxDays.HasValue;

        internal (DateTime Start, DateTime End) Validity(DateTime start, DateTime end)
        {
            // Intersect the supplied certificate window with every matching rule's limits.
            if (EarliestStart > start)
                start = EarliestStart.Value;
            if (LatestEnd < end)
                end = LatestEnd.Value;
            if (end <= start)
                throw new InvalidDataException("The validity rules leave no valid certificate lifetime.");
            if (MaxDays.HasValue && (end - start).TotalDays > MaxDays.Value)
                end = start.AddDays(MaxDays.Value);
            return (start, end);
        }
    }
}
