using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using Microsoft.Win32;

internal static class ModuleSetup
{
    private static int Main(string[] args)
    {
        try
        {
            // Leave workstations and standalone CAs with the administration tools only.
            const string config = @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration";
            var ca = Registry.GetValue(config, "Active", null) as string;
            if (string.IsNullOrEmpty(ca))
                return 0;
            var type = Registry.GetValue(config + "\\" + ca, "CAType", null);
            if (!(type is int kind) || (kind != 0 && kind != 1))
                return 0;

            // Never run elevated code from the user-selected tools folder.
            var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "CertTailor");
            if ((Directory.CreateDirectory(root).Attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("The installation folder is a link.");
            var stage = Directory.CreateDirectory(Path.Combine(root, Guid.NewGuid().ToString("N")));
            try
            {
                var setup = Assembly.GetExecutingAssembly();
                foreach (string name in setup.GetManifestResourceNames())
                {
                    using (var input = setup.GetManifestResourceStream(name))
                    using (var output = File.Create(Path.Combine(stage.FullName, name)))
                        input.CopyTo(output);
                }

                // Let the registration script validate the policy and recover from startup failures.
                string engine = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
                string mode;
                switch (args[0])
                {
                    case "install": mode = "-Activate"; break;
                    case "change": mode = "-ChangeExit"; break;
                    case "remove": mode = "-RestorePolicy"; break;
                    default: return 1;
                }
                if (args.Length == 2 && args[1] == "enable" && args[0] != "remove")
                    mode += " -EnableExit";
                var start = new ProcessStartInfo(engine,
                    "-NoProfile -NonInteractive -File Register-CertTailor.ps1 " + mode)
                {
                    WorkingDirectory = stage.FullName, UseShellExecute = false, CreateNoWindow = true
                };
                using (var process = Process.Start(start))
                {
                    process.WaitForExit();
                    return process.ExitCode;
                }
            }
            finally
            {
                foreach (string name in Assembly.GetExecutingAssembly().GetManifestResourceNames())
                    File.Delete(Path.Combine(stage.FullName, name));
                stage.Delete();
            }
        }
        catch (Exception error)
        {
            try { EventLog.WriteEntry("CertTailor", error.Message, EventLogEntryType.Error, 303); }
            catch (Exception) { /* The event source might not have been created yet. */ }
            return 1;
        }
    }
}
