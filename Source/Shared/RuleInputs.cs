using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Xml.Linq;

namespace CertTailor
{
    internal sealed class RuleInputs
    {
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        internal Dictionary<string, byte[][]> User;
        internal Dictionary<string, byte[][]> Template;
        internal readonly Dictionary<string, byte[][]> Request = new Dictionary<string, byte[][]>(RuleFile.Names);
        internal readonly HashSet<string> Groups = new HashSet<string>(RuleFile.Names);

        internal byte[][] Values(XElement item, out string name)
        {
            // LDAP names can appear on both AD objects. Keep the three input namespaces independent.
            var attribute = item.Attribute("attribute") ?? item.Attribute("templateAttribute") ??
                item.Attribute("requestProperty");
            name = attribute.Value;
            var properties = attribute.Name == "attribute" ? User : attribute.Name == "templateAttribute" ?
                Template : Request;
            return properties.TryGetValue(name, out var values) ? values : null;
        }

        internal static Dictionary<string, object[]> Describe(IEnumerable<KeyValuePair<string, byte[][]>> attributes) =>
            attributes?.ToDictionary(p => p.Key, p => p.Value.Select(bytes =>
            {
                string text = null;
                try { text = Utf8.GetString(bytes); } catch (DecoderFallbackException) { }
                return (object)new { Text = text, Base64 = Convert.ToBase64String(bytes) };
            }).ToArray(), RuleFile.Names);
    }

    internal static class RequestProperties
    {
        private const string UtcFormat = "yyyy-MM-ddTHH:mm:ss'Z'";
        internal static readonly string[] Names =
        {
            "RequesterName", "Subject.CommonName", "Subject.EMail", "RequestID", "RequestType", "SubmittedWhen",
            "RequestAttributes", "Subject.Country", "Subject.DeviceSerialNumber", "Subject.DomainComponent",
            "Subject.GivenName", "Subject.Initials", "Subject.Locality", "Subject.Organization", "Subject.OrgUnit",
            "Subject.State", "Subject.StreetAddress", "Subject.SurName", "Subject.Title", "Subject.UnstructuredAddress",
            "Subject.UnstructuredName"
        };

        internal static string Canonical(string name) => Names.FirstOrDefault(n => RuleFile.Names.Equals(n, name)) ??
            throw new InvalidDataException($"Unknown certificate request property '{name}'.");

        internal static string Read(CertificateRequestContext request, string name) =>
            ReadProperty(request.Server.GetRequestProperty, name);

        internal static string ReadProperty(Func<string, int, object> read, string name)
        {
            // Ask the CA for the original request, before any candidate certificate fields have been rewritten.
            int type = name == "RequestID" || name == "RequestType" ? 1 : name == "SubmittedWhen" ? 2 : 4;
            try
            {
                object value = read(name, type);
                if (value == null)
                    return null;
                // AD CS returns UTC in an Automation DATE with no time-zone marker.
                return value is DateTime date ? date.ToString(UtcFormat, CultureInfo.InvariantCulture) :
                    Convert.ToString(value, CultureInfo.InvariantCulture);
            }
            catch (COMException error) when (error.HResult == unchecked((int)0x80094004))
            {
                return null; // CERTSRV_E_PROPERTY_EMPTY
            }
        }

        internal static string Sample(string name, string value)
        {
            if (string.IsNullOrEmpty(value))
                return null;
            if (name == "RequestID" || name == "RequestType")
            {
                if (!int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int number))
                    throw new FormatException($"Enter a whole number for '{name}'.");
                return number.ToString(CultureInfo.InvariantCulture);
            }
            if (name != "SubmittedWhen")
                return value;
            if (!DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal,
                out var submitted))
                throw new FormatException("Enter a submission time in UTC or with a time-zone offset.");
            return submitted.UtcDateTime.ToString(UtcFormat, CultureInfo.InvariantCulture);
        }

        internal static string[] Split(string name, string value) => string.IsNullOrEmpty(value) ?
            Array.Empty<string>() : name.StartsWith("Subject.", StringComparison.Ordinal) ?
            value.Replace("\r\n", "\n").Split('\n') : new[] { value };
    }
}
