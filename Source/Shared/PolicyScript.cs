using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Web.Script.Serialization;
using System.Xml;
using System.Xml.Linq;
using System.Xml.Schema;

namespace CertTailor
{
    // The editor preview shows this message. CA logs record only the type, since scripts can echo request values.
    internal sealed class PowerShellScriptException : Exception
    {
        internal PowerShellScriptException(string message) : base(message) { }
    }

    internal static class PolicyScript
    {
        internal const int DefaultTimeoutSeconds = 30;
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false);
        private static readonly string[] Changes =
            { "Subject", "SubjectAlternativeName", "Extensions", "RemoveExtensions", "NotBefore", "NotAfter",
                "MaxValidityDays" };
        private static readonly string[] SubjectNames = RequestProperties.Names
            .Where(n => n.StartsWith("Subject.", StringComparison.Ordinal)).Select(n => n.Substring(8)).ToArray();
        private static readonly string[] AlternativeNames = { "Email", "Upn", "Dns", "Ip", "Uri" };
        private static readonly string[] ExtensionFields = { "Oid", "Encoding", "Value", "Critical" };

        // The host reads one UTF-8 JSON job from stdin and writes its reply after a marker, past any script output.
        private static readonly string Host = Convert.ToBase64String(Encoding.Unicode.GetBytes(@"
$ErrorActionPreference = 'Stop'
$utf8 = [Text.UTF8Encoding]::new($false)
$job = [IO.StreamReader]::new([Console]::OpenStandardInput(), $utf8).ReadToEnd() | ConvertFrom-Json
$reply = @{}
try
{
    & ([ScriptBlock]::Create($job.Script)) $job.Request | ForEach-Object {
        if ($reply.ContainsKey('Changes')) { throw 'The script returned more than one object.' }
        $reply.Changes = $_
    }
}
catch { $reply.Error = $_.Exception.Message }
$bytes = $utf8.GetBytes($job.Marker + (ConvertTo-Json $reply -Depth 10 -Compress))
$stdout = [Console]::OpenStandardOutput()
$stdout.Write($bytes, 0, $bytes.Length)
$stdout.Flush()
"));

        internal static IEnumerable<XElement> Run(XElement script, RuleInputs inputs)
        {
            // Send only the inputs the script declares.
            string name = (string)script.Parent.Attribute("name") ?? "Inline rule";
            var users = new HashSet<string>(ExitActions.Words((string)script.Attribute("userAttributes")),
                RuleFile.Names);
            var templates = new HashSet<string>(ExitActions.Words((string)script.Attribute("templateAttributes")),
                RuleFile.Names);
            var request = new Dictionary<string, object>
            {
                ["Rule"] = name,
                ["Properties"] = ExitActions.Words((string)script.Attribute("requestProperties"))
                    .Select(RequestProperties.Canonical).Distinct().ToDictionary(n => n, n =>
                    inputs.Request.TryGetValue(n, out var values) && values.Length != 0 ?
                    string.Join("\n", values.Select(Utf8.GetString)) : null),
                ["User"] = RuleInputs.Describe(inputs.User?.Where(p => users.Contains(p.Key))),
                ["Template"] = RuleInputs.Describe(inputs.Template?.Where(p => templates.Contains(p.Key))),
                ["MatchedGroups"] = inputs.Groups
            };
            string marker = Guid.NewGuid().ToString("N");
            var serializer = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
            byte[] job = Utf8.GetBytes(serializer.Serialize(new Dictionary<string, object>
                { ["Marker"] = marker, ["Script"] = script.Value, ["Request"] = request }));

            // Contain the host before submitting the job and read only its bounded, marked reply.
            int timeout = (int?)script.Attribute("timeoutSeconds") ?? DefaultTimeoutSeconds;
            int? exitCode = ScriptProcess.Run("-EncodedCommand " + Host, job, timeout, marker, out string text, out _);
            if (!exitCode.HasValue)
                throw new InvalidDataException($"The PowerShell script exceeded its {timeout} second timeout.");
            if (text == null)
                throw new InvalidDataException($"The PowerShell script ended without a result. Exit code {exitCode}.");
            var reply = (Dictionary<string, object>)serializer.DeserializeObject(text);
            if (reply.TryGetValue("Error", out object error))
                throw new PowerShellScriptException(Convert.ToString(error, CultureInfo.InvariantCulture));
            if (!reply.TryGetValue("Changes", out object changes) || changes == null)
                return Enumerable.Empty<XElement>();

            // Express the reply as ordinary actions so it passes the same schema, encoders and CA checks.
            var rule = new XElement("Rule", new XAttribute("name", name + " (Script)"));
            foreach (var change in Table("The script result", changes))
            {
                string key = Name(change.Key, Changes);
                switch (key)
                {
                    case "Subject":
                        foreach (var field in Table(key, change.Value))
                            rule.Add(new XElement("Subject", new XAttribute("name", Name(field.Key, SubjectNames)),
                                new XAttribute("value", string.Join("\n", Texts(field.Key, field.Value)))));
                        break;
                    case "SubjectAlternativeName":
                        rule.Add(new XElement(key, Table(key, change.Value).SelectMany(n => Texts(n.Key, n.Value)
                            .Select(v => new XElement(Name(n.Key, AlternativeNames), new XAttribute("value", v))))));
                        break;
                    case "Extensions":
                        foreach (object extension in change.Value as object[] ?? new[] { change.Value })
                            rule.Add(new XElement("Extension", Table(key, extension).Select(p => new XAttribute(
                                Name(p.Key, ExtensionFields).ToLowerInvariant(), Text(p.Key, p.Value)))));
                        break;
                    case "RemoveExtensions":
                        rule.Add(Texts(key, change.Value).Select(oid =>
                            new XElement("RemoveExtension", new XAttribute("oid", oid))));
                        break;
                    case "MaxValidityDays":
                        rule.Add(new XElement("MaxValidity", new XAttribute("days", Text(key, change.Value))));
                        break;
                    default:
                        rule.Add(new XElement(key, new XAttribute("value", Text(key, change.Value))));
                        break;
                }
            }
            if (!rule.HasElements)
                return Enumerable.Empty<XElement>();
            try { RuleFile.Bind(new XDocument(new XElement("CertificateRules", rule))); }
            catch (XmlSchemaException invalid)
            {
                throw new PowerShellScriptException("The script returned an invalid change. " + invalid.Message);
            }
            CertificateRules.ValidateSubjectTemplate(new[] { rule }, false);
            return rule.Elements();
        }

        private static Dictionary<string, object> Table(string key, object value) => value as
            Dictionary<string, object> ?? throw new PowerShellScriptException($"'{key}' requires a hashtable.");

        private static string Name(string key, string[] names) => names.FirstOrDefault(n =>
            RuleFile.Names.Equals(n, key)) ??
            throw new PowerShellScriptException($"The script result contains unknown name '{key}'.");

        private static IEnumerable<string> Texts(string key, object value) =>
            (value as object[] ?? new[] { value }).Select(v => Text(key, v));

        private static string Text(string key, object value) => value is DateTime date ?
            date.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'", CultureInfo.InvariantCulture) :
            value is bool flag ? XmlConvert.ToString(flag) : value is string || value is ValueType ?
            Convert.ToString(value, CultureInfo.InvariantCulture) :
            throw new PowerShellScriptException($"'{key}' requires a text, number, date or Boolean value.");
    }
}
