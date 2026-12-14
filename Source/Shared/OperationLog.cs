using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

namespace CertTailor
{
    internal sealed class OperationLog
    {
        internal static readonly OperationLog Editor = new OperationLog("Editor", "SessionId=" + Guid.NewGuid());
        private readonly string component, actorSid;
        private readonly string[] context;
        private readonly Stopwatch elapsed = Stopwatch.StartNew();
        internal string RequestId, Template, Step, Target;
        internal bool? AuditOnly;
        private string auditRule;

        internal OperationLog ForAudit(string name)
        {
            // Share the verification ID and clock without changing the policy's diagnostic state.
            var log = (OperationLog)MemberwiseClone();
            log.AuditOnly = true;
            log.auditRule = name;
            return log;
        }

        internal void AuditFailure(Exception error) =>
            Warn(114, "Audit could not evaluate the proposed policy. " + Reason(error),
                "Step=" + Step, "Target=" + Target, "Outcome=AuditFailed");

        internal OperationLog(string component, params string[] context)
        {
            this.component = component;
            this.context = context;
            try
            {
                using (var actor = WindowsIdentity.GetCurrent(TokenAccessLevels.Query))
                    actorSid = actor.User?.Value;
            }
            catch (Exception) { /* Caller identity is optional diagnostic metadata. */ }
        }

        internal void Info(int id, string message, params string[] fields) =>
            Write(id, EventLogEntryType.Information, message, fields);

        internal void Warn(int id, string message, params string[] fields) =>
            Write(id, EventLogEntryType.Warning, message, fields);

        internal void Error(int id, string message, Exception error, params string[] fields) =>
            Write(id, EventLogEntryType.Error, message, fields, error);

        internal void Inputs(int id, RuleInputs inputs, string source, bool useCatalog) =>
            Info(id, "Rule inputs resolved.", "Directory=" + source, "RequestFields=" + inputs.Request.Count,
                "UserAttributes=" + (inputs.User?.Count ?? 0), "TemplateAttributes=" + (inputs.Template?.Count ?? 0),
                "MatchedGroups=" + inputs.Groups.Count,
                "DirectoryMode=" + (useCatalog ? "GlobalCatalog" : "DomainController"));

        internal int ManagementProperty(int id, string property, string name, string description, out object value)
        {
            // Each COM server reports the version of its own assembly.
            switch (property?.ToUpperInvariant())
            {
                case "NAME": value = name; break;
                case "DESCRIPTION": value = description; break;
                case "FILE VERSION":
                case "PRODUCT VERSION": value = typeof(OperationLog).Assembly.GetName().Version.ToString(); break;
                case "ISMULTITHREADED": value = 1; break;
                default: value = null; break;
            }
            Info(id, "Module property queried.", "Property=" + property, "Supported=" + (value != null));
            return value != null ? 0 : 1;
        }

        internal int Unsupported(int id, string operation, string property)
        {
            Info(id, "Unsupported module management operation.", "Operation=" + operation, "Property=" + property);
            return 1; // S_FALSE
        }

        internal static string Reason(Exception error)
        {
            // Framework parsing exceptions can quote certificate or directory values verbatim.
            if (error.GetBaseException() is System.Xml.Schema.XmlSchemaException schema)
                return $"XML schema error at line {schema.LineNumber}, column {schema.LinePosition}.";
            if (error.GetBaseException() is System.Xml.XmlException xml)
                return $"XML error at line {xml.LineNumber}, column {xml.LinePosition}.";
            if (error is System.IO.InvalidDataException &&
                (error.InnerException == null || error.GetBaseException() is System.IO.InvalidDataException))
                return error.Message;
            return error.GetBaseException().GetType().Name;
        }

        private void Write(int id, EventLogEntryType level, string message, string[] fields, Exception error = null)
        {
            // Keep each value on one line and bound the insertion string accepted by the Windows event service.
            try
            {
                var text = new StringBuilder();
                void Line(string value)
                {
                    if (string.IsNullOrEmpty(value) || text.Length >= 14000)
                        return;
                    if (text.Length != 0)
                        text.AppendLine();
                    for (int i = 0; i < Math.Min(value.Length, 1024); i++)
                        text.Append(char.IsControl(value[i]) || value[i] == '\u2028' || value[i] == '\u2029'
                            ? ' ' : value[i]);
                    if (value.Length > 1024)
                        text.Append("…");
                }

                Line(message);
                Line("Component=" + component);
                if (actorSid != null)
                    Line("ActorSid=" + actorSid);
                foreach (string field in context)
                    Line(field);
                if (AuditOnly.HasValue)
                    Line("AuditOnly=" + AuditOnly);
                if (auditRule != null)
                    Line("AuditRule=" + auditRule);
                if (RequestId != null)
                    Line("RequestId=" + RequestId);
                if (Template != null)
                    Line("Template=" + Template);
                foreach (string field in fields)
                    Line(field);
                if (error != null)
                {
                    if (Step != null)
                        Line("Step=" + Step);
                    if (Target != null)
                        Line("Target=" + Target);
                    Line("ErrorType=" + error.GetBaseException().GetType().Name);
                    Line("HResult=0x" + error.GetBaseException().HResult.ToString("X8"));
                }
                Line((component == "Editor" ? "SessionElapsedMs=" : "ElapsedMs=") + elapsed.ElapsedMilliseconds);

                // A portable editor can report to Application before an administrator registers its source.
                string source = component == "Exit" ? "CertTailorExit" : "CertTailor";
                IntPtr handle = RegisterEventSource(null, source);
                if (handle != IntPtr.Zero)
                {
                    try
                    {
                        if (ReportEvent(handle, (ushort)level, 0, id, IntPtr.Zero, 1, 0,
                            new[] { text.ToString() }, IntPtr.Zero))
                            return;
                    }
                    finally { DeregisterEventSource(handle); }
                }
                Trace.WriteLine(text.ToString(), source);
            }
            catch (Exception) { /* Logging is best effort in every callback and under every caller identity. */ }
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr RegisterEventSource(string server, string source);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern bool ReportEvent(IntPtr handle, ushort type, ushort category, int id, IntPtr user,
            ushort count, uint size, [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.LPWStr)]
            string[] strings, IntPtr data);

        [DllImport("advapi32.dll")]
        private static extern bool DeregisterEventSource(IntPtr handle);
    }
}
