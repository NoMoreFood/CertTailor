using System;
using System.IO;
using System.Runtime.InteropServices;

namespace CertTailor
{
    [ComVisible(true), Guid("68707DFC-E2B4-4EE3-9D7A-EA5971786723"), ProgId("CertTailor.Policy")]
    [ClassInterface(ClassInterfaceType.None), ComDefaultInterface(typeof(ICertPolicy2))]
    public sealed class PolicyModule : ICertPolicy2, ICertPolicy, ICertManageModule
    {
        private ICertPolicy windows;
        private CertificateRules rules;
        private ServerPolicyFactory factory;
        private OperationLog lifecycle;

        public void Initialize(string config)
        {
            lifecycle = new OperationLog("Policy", "Authority=" + config);

            // Bind the rule file to the registered installation and initialize the Windows policy once.
            try
            {
                string directory = Path.GetDirectoryName(typeof(PolicyModule).Assembly.Location);
                rules = CertificateRules.Load(Path.Combine(directory, "Rules.xml"));
                windows = (ICertPolicy)Activator.CreateInstance(
                    Type.GetTypeFromProgID("CertificateAuthority_MicrosoftDefault.Policy", true));
                windows.Initialize(config);
                if (rules.EnforcesSelection)
                    factory = new ServerPolicyFactory();
                lifecycle.Info(100, "Policy initialized.", "HasAssignments=" + !rules.IsEmpty,
                    "SelectsTemplates=" + rules.SelectsTemplates, "AuditOnly=" + rules.AuditOnly,
                    "AuditRuleCount=" + rules.AuditRuleCount);
            }
            catch (Exception error)
            {
                lifecycle.Error(1, "Policy initialization failed. " + OperationLog.Reason(error), error);
                throw;
            }
        }

        public int VerifyRequest(string config, int context, int newRequest, int flags)
        {
            var log = new OperationLog("Policy", "Authority=" + config, "VerificationId=" + Guid.NewGuid(),
                "Submission=" + (newRequest != 0 ? "New" : "Resubmission")) { AuditOnly = rules.AuditOnly };
            string evaluated = null, selected = null;
            bool selectionFailed = false;
            if (rules.SelectsTemplates)
                try
                {
                    using (var request = new CertificateRequestContext(context))
                    {
                        log.RequestId = ((int)request.Server.GetRequestProperty("RequestID", 1)).ToString();
                        selected = rules.SelectTemplate(request, log, out evaluated);
                    }
                    log.Step = log.Target = null;
                }
                catch (Exception error)
                {
                    if (rules.EnforcesSelection)
                        return Deny(error, log);
                    log.ForAudit(null).AuditFailure(error);
                    selectionFailed = rules.AuditOnly;
                }

            // Pass the exact callback through, including resubmissions and native denial HRESULTs.
            int disposition;
            try
            {
                ServerPolicyFactory.Selected = rules.AuditOnly ? null : selected;
                disposition = windows.VerifyRequest(config, context, newRequest, flags);
            }
            catch (Exception error)
            {
                ReadIdentityForLog(context, log);
                log.Error(1, "Windows policy verification failed.", error);
                throw;
            }
            finally { ServerPolicyFactory.Selected = null; }
            if (disposition != 1 || rules.IsEmpty || selectionFailed)
            {
                ReadIdentityForLog(context, log);
                log.Info(103, "Windows policy disposition returned.", "Disposition=" + disposition,
                    "Outcome=" + (disposition == 0 ? "Pending" : disposition == 1 ? "Approved" : "Denied"),
                    "Reason=" + (disposition != 1 ? "WindowsPolicy" :
                        selectionFailed ? "AuditFailed" : "NoAssignments"));
                return disposition;
            }

            try
            {
                using (var request = new CertificateRequestContext(context))
                {
                    log.Step = "ReadRequestMetadata";
                    log.RequestId = ((int)request.Server.GetRequestProperty("RequestID", 1)).ToString();
                    log.Template = (string)request.Server.GetCertificateProperty("CertificateTemplate", 4);
                    log.Info(102, "Windows policy approved the request for rule evaluation.",
                        "Disposition=" + disposition);
                    rules.Apply(rules.AuditOnly && selected != null ? selected : log.Template, evaluated, request, log);
                }
                log.Info(103, rules.AuditOnly ? "Audit completed. Windows approval retained." :
                    "Policy verification completed.", "Outcome=Approved", "Disposition=" + disposition);
            }
            catch (Exception error)
            {
                if (rules.EnforcesRules)
                    return Deny(error, log);
                log.ForAudit(null).AuditFailure(error);
                log.Info(103, "Windows approval retained.", "Outcome=Approved", "Disposition=" + disposition,
                    "Reason=AuditFailed");
            }
            return disposition;
        }

        private static int Deny(Exception error, OperationLog log)
        {
            // A failed lookup or partial CA write must never produce an issued certificate.
            const int denied = unchecked((int)0x80094011); // CERTSRV_E_ENROLL_DENIED
            log.Error(1, $"Request {log.RequestId}, template '{log.Template}' was denied. " +
                OperationLog.Reason(error), error, "Outcome=Denied", "Disposition=" + denied);
            return denied;
        }

        private static void ReadIdentityForLog(int context, OperationLog log)
        {
            // Some native dispositions have no certificate yet. Metadata cannot change the Windows decision.
            try
            {
                using (var request = new CertificateRequestContext(context))
                {
                    log.RequestId = request.Server.GetRequestProperty("RequestID", 1)?.ToString();
                    log.Template = (string)request.Server.GetCertificateProperty("CertificateTemplate", 4);
                }
            }
            catch (Exception) { }
        }

        public void ShutDown()
        {
            if (windows == null)
                return;

            try
            {
                windows.ShutDown();
                lifecycle.Info(101, "Policy shut down.");
            }
            catch (Exception error)
            {
                lifecycle.Error(1, "Windows policy shutdown failed.", error);
                throw;
            }
            finally
            {
                factory?.Dispose();
                factory = null;
                Marshal.ReleaseComObject(windows);
                windows = null;
            }
        }

        public string GetDescription() => "CertTailor Directory Policy";
        public ICertManageModule GetManageModule() => this;

        [ComVisible(false)]
        public static void ValidateRules(string path)
        {
            var log = new OperationLog("Policy");
            try { CertificateRules.Load(path); }
            catch (Exception error)
            {
                log.Error(110, "Policy configuration validation failed. " + OperationLog.Reason(error), error);
                throw;
            }
            log.Info(109, "Policy configuration validated.");
        }

        public int GetProperty(string config, string storage, string name, int flags, out object value) =>
            new OperationLog("Policy", "Authority=" + config).ManagementProperty(112, name, "CertTailor",
                GetDescription(), out value);

        public int SetProperty(string config, string storage, string name, int flags, ref object value) =>
            new OperationLog("Policy", "Authority=" + config).Unsupported(112, "SetProperty", name);
        public int Configure(string config, string storage, int flags) =>
            new OperationLog("Policy", "Authority=" + config).Unsupported(112, "Configure", null);

    }
}
