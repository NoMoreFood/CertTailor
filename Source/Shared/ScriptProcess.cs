using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace CertTailor
{
    internal static class ScriptProcess
    {
        // The PowerShell host waits for stdin until its entire process tree belongs to this job.
        [StructLayout(LayoutKind.Sequential)]
        private struct JobLimits
        {
            public long ProcessTime, JobTime;
            public uint Flags;
            public UIntPtr MinimumWorkingSet, MaximumWorkingSet;
            public uint ActiveProcesses;
            public UIntPtr Affinity;
            public uint Priority, Scheduling;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ExtendedLimits
        {
            public JobLimits Basic;
            public ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes;
            public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
        }

        [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateJobObject(IntPtr attributes, string name);
        [DllImport("kernel32", SetLastError = true)]
        private static extern bool SetInformationJobObject(SafeFileHandle job, int kind, ref ExtendedLimits limits,
            uint size);
        [DllImport("kernel32", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(SafeFileHandle job, IntPtr process);

        internal static int? Run(string arguments, byte[] input, int seconds, string marker, out string reply,
            out int pid)
        {
            reply = null;
            string engine = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
            var start = new ProcessStartInfo(engine, "-NoLogo -NoProfile -NonInteractive " + arguments)
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true,
                RedirectStandardOutput = true, RedirectStandardError = true
            };
            using (var job = CreateJobObject(IntPtr.Zero, null))
            {
                var limits = new ExtendedLimits { Basic = new JobLimits { Flags = 0x2000 } }; // KILL_ON_JOB_CLOSE
                if (job.IsInvalid || !SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf(limits)))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                using (var process = Process.Start(start))
                using (var stdout = process.StandardOutput.BaseStream)
                using (var stderr = process.StandardError.BaseStream)
                {
                    pid = process.Id;
                    if (!AssignProcessToJobObject(job, process.Handle))
                    {
                        var error = new Win32Exception(Marshal.GetLastWin32Error());
                        if (!process.HasExited)
                            process.Kill();
                        throw error;
                    }

                    // Drain output while the script runs. Closing the job also releases pipes held by descendants.
                    var timer = Stopwatch.StartNew();
                    var output = ReadReply(stdout, marker);
                    var streams = Task.WhenAll(output, stderr.CopyToAsync(Stream.Null),
                        SendInput(process.StandardInput.BaseStream, input));
                    int timeout = checked(seconds * 1000);
                    try
                    {
                        if (!process.WaitForExit(timeout))
                            return null;
                    }
                    finally { job.Dispose(); }
                    if (Task.WaitAny(new[] { streams }, (int)Math.Max(0, timeout - timer.ElapsedMilliseconds)) < 0)
                        return null;
                    streams.GetAwaiter().GetResult();
                    reply = output.Result;
                    return process.ExitCode;
                }
            }
        }

        private static async Task SendInput(Stream stream, byte[] input)
        {
            using (stream)
                try { await stream.WriteAsync(input, 0, input.Length).ConfigureAwait(false); }
                catch (IOException) { /* A host that exited early reports its status through the process. */ }
        }

        private static async Task<string> ReadReply(Stream stream, string marker)
        {
            if (marker == null)
            {
                await stream.CopyToAsync(Stream.Null).ConfigureAwait(false);
                return null;
            }

            // Keep only a partial marker between reads. A structured reply has a separate byte limit.
            const int capacity = 1024 * 1024, chunk = 8192;
            byte[] prefix = Encoding.ASCII.GetBytes(marker), buffer = new byte[chunk + prefix.Length];
            using (var result = new MemoryStream())
            {
                int keep = 0, read;
                bool found = false, overflow = false;
                while ((read = await stream.ReadAsync(buffer, keep, chunk).ConfigureAwait(false)) > 0)
                {
                    int length = keep + read, offset = 0;
                    if (!found)
                    {
                        int last = length - prefix.Length;
                        for (; offset <= last; offset++)
                        {
                            int i = 0;
                            while (i < prefix.Length && buffer[offset + i] == prefix[i])
                                i++;
                            if (i == prefix.Length)
                            {
                                found = true;
                                offset += i;
                                break;
                            }
                        }
                        if (!found)
                        {
                            keep = Math.Min(length, prefix.Length - 1);
                            Buffer.BlockCopy(buffer, length - keep, buffer, 0, keep);
                            continue;
                        }
                        keep = 0;
                    }
                    overflow |= result.Length + length - offset > capacity;
                    if (!overflow)
                        result.Write(buffer, offset, length - offset);
                }
                if (overflow)
                    throw new InvalidDataException("The PowerShell result exceeds the 1 MiB limit.");
                return found ? Encoding.UTF8.GetString(result.GetBuffer(), 0, (int)result.Length) : null;
            }
        }
    }
}
