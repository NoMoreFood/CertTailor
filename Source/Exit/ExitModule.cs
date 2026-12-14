using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Web.Script.Serialization;
using System.Xml.Linq;

namespace CertTailor
{
    [ComImport, ComVisible(true), Guid("E19AE1A0-7364-11D0-8816-00A0C903B83C")]
    [InterfaceType(ComInterfaceType.InterfaceIsDual)]
    public interface ICertExit
    {
        int Initialize(string config);
        void Notify(int eventCode, int context);
        string GetDescription();
    }

    [ComImport, ComVisible(true), Guid("0ABF484B-D049-464D-A7ED-552E7529B0FF")]
    [InterfaceType(ComInterfaceType.InterfaceIsDual)]
    public interface ICertExit2
    {
        int Initialize(string config);
        void Notify(int eventCode, int context);
        string GetDescription();
        [DispId(0x60030000)] ICertManageModule GetManageModule();
    }

    [ComVisible(true), Guid("F75A7207-6950-4A9D-B550-0C0113FAEDDB"), ProgId("CertTailor.Exit")]
    [ClassInterface(ClassInterfaceType.None), ComDefaultInterface(typeof(ICertExit2))]
    public sealed class ExitModule : ICertExit2, ICertExit, ICertManageModule
    {
        private static readonly string Install = Path.GetDirectoryName(typeof(ExitModule).Assembly.Location);
        private Dictionary<string, Dictionary<ExitActions.Event, CertificateRules.Template>> templates;
        private DirectoryLookup directory;
        private string authority;

        [ComVisible(false)]
        public static void ValidateRules(string path, string scripts)
        {
            var log = new OperationLog("Exit");
            try
            {
                ExitActions.Load(path, scripts, out _, out _);
                ExitActions.Worker((string)XDocument.Load(path).Root.Attribute("serviceAccount"));
            }
            catch (Exception error)
            {
                log.Error(227, "Exit configuration validation failed. " + OperationLog.Reason(error), error);
                throw;
            }
            log.Info(226, "Exit configuration validated.");
        }

        // Registration runs the dispatcher as the account named by the published rules.
        [ComVisible(false)]
        public static void ConfigureDispatcher(string install, string taskXml, Action activate) =>
            ExitActions.ApplyAccount(install,
                (string)XDocument.Load(Path.Combine(install, "ExitRules.xml")).Root.Attribute("serviceAccount"),
                taskXml, activate);

        [ComVisible(false)]
        public static bool IsScriptName(string name) => ExitActions.IsScriptName(name);

        // Only dispatcher-generated identifiers are passed on the PowerShell command line.
        [ComVisible(false)]
        public static int? RunAction(string json, Guid attempt, int seconds, out int pid)
        {
            if (attempt == Guid.Empty || seconds < 1 || seconds > int.MaxValue / 1000)
                throw new ArgumentException("Invalid dispatch attempt or timeout.");
            string worker = Path.Combine(Install, "Invoke-CertTailorExit.ps1");
            return ScriptProcess.Run($"-File \"{worker}\" -AttemptId {attempt}",
                Encoding.UTF8.GetBytes(json), seconds, null, out _, out pid);
        }

        public int Initialize(string config)
        {
            authority = config;
            var log = new OperationLog("Exit", "Authority=" + config);
            try
            {
                int mask = ExitActions.Load(Path.Combine(Install, "ExitRules.xml"), Path.Combine(Install, "Scripts"),
                    out directory, out templates);
                log.Info(220, "Exit module initialized.", "SubscribedEvents=" + (ExitActions.Event)mask,
                    "EventMask=" + mask);
                return mask;
            }
            catch (Exception error)
            {
                log.Error(201, "Exit actions are suspended until the next CA restart. " + OperationLog.Reason(error),
                    error);
                return 0;
            }
        }

        public void Notify(int eventCode, int context)
        {
            var kind = (ExitActions.Event)eventCode;
            var eventId = Guid.NewGuid();
            var utc = DateTime.UtcNow;
            var log = new OperationLog("Exit", "Authority=" + authority, "Event=" + kind, "EventId=" + eventId);
            try
            {
                log.Step = "ReadNotification";
                using (var request = new ExitRequest(context))
                {
                    string template = log.Template = request.Template(out string templateSource);
                    if (template == null || !templates.TryGetValue(template, out var events) ||
                        !events.TryGetValue(kind, out var binding))
                    {
                        try { log.RequestId = request.Property("RequestID"); }
                        catch (Exception) { /* Unassigned notifications may have no request data. */ }
                        log.Info(221, "No exit rules assigned to this template and event.",
                            "TemplateSource=" + templateSource);
                        return;
                    }

                    // Freeze the inputs while this callback owns the native request context.
                    log.RequestId = request.Property("RequestID");
                    log.Info(222, "Exit notification received.", "TemplateSource=" + templateSource,
                        "AssignedRules=" + binding.Rules.Length);
                    var account = new Lazy<DirectoryLookup.DirectoryUser>(
                        () => directory.ResolveRequester(request.Property("RequesterName")));
                    string source = null;
                    RuleInputs Read(CertificateRules.Template criteria)
                    {
                        log.Step = "ReadRuleInputs";
                        var inputs = criteria.ReadInputs(directory, template, criteria.NeedsUser ? account.Value : null,
                            request.Property, out source);
                        log.Inputs(223, inputs, source, directory.UseGlobalCatalog);
                        return inputs;
                    }

                    var inputsFor = ExitActions.ResolveInputs(binding, Read, out Exception warning);
                    if (warning != null)
                        log.Warn(204, "Shared input lookup failed. Retrying each rule independently.",
                            "Reason=" + OperationLog.Reason(warning));

                    int queued = 0, failed = 0;
                    Dictionary<string, object> common = null;
                    for (int i = 0; i < binding.Rules.Length; i++)
                    {
                        var rule = binding.Rules[i];
                        string ruleName = RuleFile.Key(rule, "name"), script = (string)rule.Attribute("script");
                        string actionId = eventId.ToString("N") + "-" + i.ToString("D4");
                        try
                        {
                            var inputs = inputsFor(rule);
                            if (!CertificateRules.EvaluateRule(rule, inputs, log, 224))
                                continue;
                            log.Step = "CaptureMetadata";
                            var data = common ?? request.Metadata(kind, inputs, account.IsValueCreated ?
                                account.Value : null, source, template, templateSource);
                            if (warning == null)
                                common = data;
                            data["SchemaVersion"] = 1;
                            data["Authority"] = authority;
                            data["AuthorityHost"] = Environment.MachineName;
                            data["Event"] = kind.ToString();
                            data["EventId"] = eventId;
                            data["OccurredUtc"] = utc.ToString("o");
                            data["MetadataWarning"] = warning?.Message;
                            data["ActionId"] = actionId;
                            data["Rule"] = ruleName;
                            data["Script"] = script;
                            data["TimeoutSeconds"] = (int?)rule.Attribute("timeoutSeconds") ??
                                ExitActions.DefaultTimeoutSeconds;
                            log.Step = "WritePendingJob";
                            Enqueue(utc.Ticks.ToString("D19") + "-" + actionId, data);
                            queued++;
                            log.Info(225, "Exit action queued.", "ActionId=" + actionId, "Rule=" + ruleName,
                                "Script=" + script, "TimeoutSeconds=" + data["TimeoutSeconds"]);
                        }
                        catch (Exception error)
                        {
                            failed++;
                            log.Error(201, "Exit action could not be queued. " + OperationLog.Reason(error), error,
                                "ActionId=" + actionId, "Rule=" + ruleName, "Script=" + script);
                        }
                    }

                    // Only a published job should wake the event-triggered dispatcher.
                    log.Info(queued != 0 ? 200 : 228, "Exit notification processed.", "Queued=" + queued,
                        "Failed=" + failed, "Unmatched=" + (binding.Rules.Length - queued - failed));
                }
            }
            catch (Exception error)
            {
                log.Error(201, "Exit notification failed. " + OperationLog.Reason(error), error);
            }
        }

        private static void Enqueue(string name, Dictionary<string, object> data)
        {
            // Publish by rename only after the complete job reaches disk.
            var serializer = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
            byte[] bytes = Encoding.UTF8.GetBytes(serializer.Serialize(data));
            string target = Path.Combine(Install, "Queue", "Pending", name + ".json");
            string temp = Path.ChangeExtension(target, ".tmp");
            try
            {
                using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    file.Write(bytes, 0, bytes.Length);
                    file.Flush(true);
                }
                File.Move(temp, target);
            }
            finally { File.Delete(temp); }
        }

        public string GetDescription() => "CertTailor PowerShell Exit Module";
        public ICertManageModule GetManageModule() => this;

        public int GetProperty(string config, string storage, string name, int flags, out object value) =>
            new OperationLog("Exit", "Authority=" + config).ManagementProperty(229, name, "CertTailor Exit",
                GetDescription(), out value);

        public int SetProperty(string config, string storage, string name, int flags, ref object value) =>
            new OperationLog("Exit", "Authority=" + config).Unsupported(229, "SetProperty", name);
        public int Configure(string config, string storage, int flags) =>
            new OperationLog("Exit", "Authority=" + config).Unsupported(229, "Configure", null);
    }
}
