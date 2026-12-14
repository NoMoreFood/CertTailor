using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace CertTailor
{
    internal static class ExitActions
    {
        // These values are the certificate notifications defined by ICertExit.
        [Flags]
        internal enum Event { Issued = 1, Pending = 2, Denied = 4, Revoked = 8, Retrieved = 16, Imported = 512 }
        internal const int DefaultTimeoutSeconds = 120;
        internal const string DispatcherTask = "CertTailor Exit Actions";
        internal static readonly string[] Events = Enum.GetNames(typeof(Event));

        // Without a configured managed service account, the dispatcher runs as Local Service.
        internal static SecurityIdentifier Worker(string account) => string.IsNullOrEmpty(account) ?
            new SecurityIdentifier(WellKnownSidType.LocalServiceSid, null) :
            (SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier));

        internal static void ApplyAccount(string install, string account, string taskXml, Action publish)
        {
            // Snapshot the task and queue while the caller holds the dispatcher lock.
            var sid = Worker(account);
            bool local = sid.IsWellKnown(WellKnownSidType.LocalServiceSid);
            dynamic scheduler = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service", true));
            scheduler.Connect();
            dynamic folder = scheduler.GetFolder(@"\");
            dynamic previous = null;
            try { previous = folder.GetTask(DispatcherTask); }
            catch (Exception error) when (taskXml != null && error.HResult == unchecked((int)0x80070002)) { }
            string oldXml = previous?.Xml, oldUser = previous?.Definition.Principal.UserId;
            int oldLogon = previous == null ? 0 : (int)previous.Definition.Principal.LogonType;
            string oldSecurity = previous?.GetSecurityDescriptor(7);
            string queue = Path.Combine(install, "Queue");
            string[] dirs = { queue, Path.Combine(queue, "Pending"), Path.Combine(queue, "Failed") };
            const AccessControlSections sections = AccessControlSections.Access | AccessControlSections.Owner;
            var original = dirs.Select(dir => Directory.GetAccessControl(dir, sections)
                .GetSecurityDescriptorBinaryForm()).ToArray();
            int changed = 0;
            bool registered = false;
            try
            {
                // Queue files inherit Modify rights. Only administrators can change executables or rules.
                var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                foreach (string dir in dirs)
                {
                    var acl = new DirectorySecurity();
                    acl.SetAccessRuleProtection(true, false);
                    acl.SetOwner(admins);
                    foreach (var owner in new[] { admins, system })
                        acl.AddAccessRule(new FileSystemAccessRule(owner, FileSystemRights.FullControl,
                            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None,
                            AccessControlType.Allow));
                    bool jobs = dir != queue;
                    acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.ReadAndExecute |
                        (jobs ? FileSystemRights.WriteData : 0), AccessControlType.Allow));
                    if (jobs)
                        acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.Modify,
                            InheritanceFlags.ObjectInherit, PropagationFlags.InheritOnly, AccessControlType.Allow));
                    changed++;
                    Directory.SetAccessControl(dir, acl);
                }

                // Task Scheduler retrieves managed service account credentials from the domain.
                const int createOrUpdate = 6, password = 1, service = 5;
                folder.RegisterTask(DispatcherTask, taskXml ?? oldXml, createOrUpdate,
                    local ? sid.Value : sid.Translate(typeof(NTAccount)).Value, null, local ? service : password);
                registered = true;
                publish();
            }
            catch (Exception failure)
            {
                var errors = new List<Exception> { failure };
                if (registered)
                    try
                    {
                        if (oldXml == null)
                            folder.DeleteTask(DispatcherTask, 0);
                        else
                        {
                            // Passing an ACL to RegisterTask also writes it into the task's XML.
                            dynamic restored = folder.RegisterTask(DispatcherTask, oldXml, 6, oldUser, null, oldLogon);
                            if ((string)restored.GetSecurityDescriptor(7) != oldSecurity)
                                restored.SetSecurityDescriptor(oldSecurity, 0x10); // Keep the saved principal ACEs.
                        }
                    }
                    catch (Exception error) { errors.Add(error); }
                for (int i = 0; i < changed; i++)
                    try
                    {
                        var acl = new DirectorySecurity();
                        acl.SetSecurityDescriptorBinaryForm(original[i], sections);
                        Directory.SetAccessControl(dirs[i], acl);
                    }
                    catch (Exception error) { errors.Add(error); }
                if (errors.Count > 1)
                    throw new AggregateException("Could not completely restore the dispatcher configuration.", errors);
                throw;
            }
        }

        internal static string[] Words(string value) =>
            (value ?? "").Split((char[])null, StringSplitOptions.RemoveEmptyEntries);

        internal static bool Handles(XElement rule, string eventName) =>
            Words((string)rule.Attribute("events")).Contains(eventName, StringComparer.OrdinalIgnoreCase);

        internal static CertificateRules.Template ForEvent(IEnumerable<XElement> assigned, XElement binding,
            string eventName)
        {
            var rules = assigned.Where(r => Handles(r, eventName)).ToArray();
            return rules.Length == 0 ? null : new CertificateRules.Template(rules, binding);
        }

        internal static Func<XElement, RuleInputs> ResolveInputs(CertificateRules.Template binding,
            Func<CertificateRules.Template, RuleInputs> read, out Exception warning)
        {
            // An optional metadata lookup must not suppress rules that can evaluate their own criteria.
            try
            {
                var shared = read(binding);
                warning = null;
                return rule => shared;
            }
            catch (Exception error)
            {
                warning = error;
                var required = new XElement(binding.Binding.Name, binding.Binding.Attributes());
                return rule => read(new CertificateRules.Template(new[] { rule }, required));
            }
        }

        internal static int Load(string path, string scripts, out DirectoryLookup directory,
            out Dictionary<string, Dictionary<Event, CertificateRules.Template>> templates)
        {
            XDocument doc;
            using (var stream = File.OpenRead(path))
                doc = RuleFile.Read(stream);
            var bindings = RuleFile.BindDocument(doc, true);
            foreach (var rule in doc.Root.Elements("Rule"))
            {
                string script = Path.Combine(scripts, (string)rule.Attribute("script"));
                if (!File.Exists(script) || (File.GetAttributes(script) & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidDataException($"Missing or linked PowerShell script '{script}'.");
            }

            // Resolve only assigned templates and subscribe to their selected native notifications.
            directory = new DirectoryLookup(RuleFile.UsesGlobalCatalog(doc));
            var configured = new Dictionary<string, Dictionary<Event, CertificateRules.Template>>(
                RuleFile.Names);
            int mask = 0;
            foreach (var binding in doc.Root.Elements("Template"))
            {
                string id = RuleFile.Key(binding, "id");
                var byEvent = new Dictionary<Event, CertificateRules.Template>();
                foreach (Event kind in Enum.GetValues(typeof(Event)))
                {
                    var criteria = ForEvent(bindings[id], binding, kind.ToString());
                    if (criteria == null)
                        continue;
                    byEvent.Add(kind, criteria);
                    mask |= (int)kind;
                }
                if (byEvent.Count != 0)
                    configured.Add(id, byEvent);
            }
            templates = directory.IndexTemplates(configured);
            return mask;
        }

        internal static bool IsScriptName(string name)
        {
            // A single Win32 file name can contain spaces and Unicode, but cannot select a directory or device.
            return !string.IsNullOrWhiteSpace(name) && name.Length > 4 && name.Length <= 255 && name == name.Trim() &&
                name.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase) &&
                name.IndexOfAny(Path.GetInvalidFileNameChars()) < 0 &&
                !Regex.IsMatch(name, @"\A(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³]) *\.",
                    RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        }

        internal static void Validate(XElement rule)
        {
            if (!IsScriptName((string)rule.Attribute("script")))
                throw new InvalidDataException("Enter a .ps1 file name from the installed Scripts directory.");
            var seen = new HashSet<string>(RuleFile.Names);
            foreach (string name in Words((string)rule.Attribute("events")))
                if (!Events.Contains(name, RuleFile.Names) || !seen.Add(name))
                    throw new InvalidDataException($"Unknown or repeated certificate event '{name}'.");
            if (seen.Count == 0)
                throw new InvalidDataException("Select at least one certificate event.");
        }
    }
}
