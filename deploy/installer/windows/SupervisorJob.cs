using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace RemoteMcpSupervisor
{
    public static class Job
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct BasicLimit
        {
            public long PerProcessTime, PerJobTime;
            public uint Flags;
            public UIntPtr MinimumWorkingSet, MaximumWorkingSet;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass, SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IoCounters
        {
            public ulong ReadOperations, WriteOperations, OtherOperations;
            public ulong ReadBytes, WriteBytes, OtherBytes;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ExtendedLimit
        {
            public BasicLimit Basic;
            public IoCounters Io;
            public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemory, PeakJobMemory;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateJobObject(IntPtr attributes, string name);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(IntPtr job, int infoClass, ref ExtendedLimit limits, uint size);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool QueryInformationJobObject(IntPtr job, int infoClass, IntPtr info, uint size, IntPtr length);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool assigned);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryFullProcessImageName(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref uint lpdwSize);

        [StructLayout(LayoutKind.Sequential)]
        private struct RecoveryFileInfo
        {
            public FileAttributes Attributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
            public uint Volume, SizeHigh, SizeLow, LinkCount, IndexHigh, IndexLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share, IntPtr security,
            FileMode disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle file, out RecoveryFileInfo info);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint length, uint flags);

        [DllImport("advapi32.dll")]
        private static extern uint GetSecurityInfo(SafeFileHandle handle, uint type, uint info, IntPtr owner,
            IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr descriptor);

        [DllImport("advapi32.dll")]
        private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr allocation);

        private static IntPtr owner;

        // Keep the validated install path pinned until the supervisor starts the
        // restored Agent. The recovery executable is trusted installation code.
        public static IDisposable PinRecoveryExecutable(string path)
        {
            if (!Path.IsPathFullyQualified(path) || path.Length < 4 || path[1] != ':' || path[2] != '\\' ||
                !String.Equals(path, Path.GetFullPath(path), StringComparison.OrdinalIgnoreCase) ||
                !String.Equals(Path.GetFileName(path), "ha1bara-remote-mcp-agent-recovery.exe", StringComparison.Ordinal))
                throw new IOException("Invalid Agent recovery executable path");
            string directory = Path.GetDirectoryName(path);
            var ancestors = new Stack<string>();
            for (string parent = directory; parent != null; parent = Path.GetDirectoryName(parent))
                ancestors.Push(parent);

            var pins = new RecoveryPins();
            try
            {
                while (ancestors.Count > 0)
                {
                    string parent = ancestors.Pop();
                    bool isInstall = ancestors.Count == 0;
                    var handle = pins.Open(parent, true, isInstall);
                    if (isInstall)
                        CheckRecoveryACL(handle, "Agent installation directory");
                }
                var executable = pins.Open(path, false, true);
                CheckRecoveryACL(executable, "Agent recovery executable");
                var canonical = new StringBuilder(32768);
                uint count = GetFinalPathNameByHandleW(executable, canonical, (uint)canonical.Capacity, 0);
                if (count == 0)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Resolve the checked Agent recovery executable");
                if (count >= (uint)canonical.Capacity || !String.Equals(canonical.ToString(), @"\\?\" + path, StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Agent recovery executable does not match the installed path");
                return pins;
            }
            catch
            {
                pins.Dispose();
                throw;
            }
        }

        private sealed class RecoveryPins : IDisposable
        {
            private readonly List<SafeFileHandle> handles = new List<SafeFileHandle>();

            public SafeFileHandle Open(string path, bool directory, bool checkAcl)
            {
                const uint readData = 0x0001, readAttributes = 0x0080, readControl = 0x00020000;
                const uint backupSemantics = 0x02000000, openReparsePoint = 0x00200000;
                uint access = readData | readAttributes | (checkAcl ? readControl : 0);
                var share = directory ? FileShare.ReadWrite : FileShare.Read;
                var handle = CreateFileW(@"\\?\" + path, access, share, IntPtr.Zero, FileMode.Open,
                    backupSemantics | openReparsePoint, IntPtr.Zero);
                if (handle.IsInvalid)
                {
                    int error = Marshal.GetLastWin32Error();
                    handle.Dispose();
                    throw new Win32Exception(error, "Open the Agent recovery installation path: " + path);
                }
                handles.Add(handle);
                RecoveryFileInfo info;
                if (!GetFileInformationByHandle(handle, out info))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Inspect the Agent recovery installation path: " + path);
                if ((info.Attributes & (FileAttributes.ReparsePoint | FileAttributes.Device)) != 0 ||
                    ((info.Attributes & FileAttributes.Directory) != 0) != directory || (!directory && info.LinkCount != 1))
                    throw new IOException("Invalid Agent recovery installation path: " + path);
                return handle;
            }

            public void Dispose()
            {
                for (int i = handles.Count - 1; i >= 0; i--)
                    handles[i].Dispose();
                handles.Clear();
            }
        }

        private static void CheckRecoveryACL(SafeFileHandle handle, string role)
        {
            const uint fileObject = 1, ownerAndDacl = 5;
            IntPtr descriptor;
            uint status = GetSecurityInfo(handle, fileObject, ownerAndDacl, IntPtr.Zero, IntPtr.Zero,
                IntPtr.Zero, IntPtr.Zero, out descriptor);
            if (status != 0)
                throw new Win32Exception((int)status, "Inspect the permissions of the " + role);
            try
            {
                var bytes = new byte[checked((int)GetSecurityDescriptorLength(descriptor))];
                Marshal.Copy(descriptor, bytes, 0, bytes.Length);
                var security = new RawSecurityDescriptor(bytes, 0);
                using (var identity = WindowsIdentity.GetCurrent())
                {
                    if (!IsRecoveryPrincipal(security.Owner, identity.User) || security.DiscretionaryAcl == null)
                        throw new IOException("Expected a private ACL and trusted owner for the " + role);
                    foreach (GenericAce ace in security.DiscretionaryAcl)
                    {
                        var access = ace as CommonAce;
                        if (access == null || access.IsCallback ||
                            (access.AceQualifier != AceQualifier.AccessDenied &&
                             (access.AceQualifier != AceQualifier.AccessAllowed || !IsRecoveryPrincipal(access.SecurityIdentifier, identity.User))))
                            throw new IOException("Expected a private ACL for the " + role);
                    }
                }
            }
            finally { LocalFree(descriptor); }
        }

        private static bool IsRecoveryPrincipal(SecurityIdentifier sid, SecurityIdentifier user)
        {
            return sid != null && (sid.Equals(user) || sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));
        }

        private static string ProcessImagePath(Process process)
        {
            const int errorInsufficientBuffer = 122;
            const int errorPartialCopy = 299;
            for (int attempt = 0; attempt < 3; attempt++)
            {
                try
                {
                    for (int capacity = 260; capacity <= 32768; capacity *= 2)
                    {
                        var buffer = new StringBuilder(capacity);
                        uint size = (uint)capacity;
                        if (QueryFullProcessImageName(process.Handle, 0, buffer, ref size))
                            return buffer.ToString();
                        int error = Marshal.GetLastWin32Error();
                        if (error == errorInsufficientBuffer)
                            continue;
                        throw new Win32Exception(error, "Query Agent process executable path");
                    }
                    throw new Win32Exception(errorInsufficientBuffer, "Agent process executable path exceeds limit");
                }
                catch (Win32Exception ex) when (ex.NativeErrorCode == errorPartialCopy && !process.HasExited && attempt < 2)
                {
                    Thread.Sleep(20);
                }
            }
            return null;
        }

        // Inspect this launcher's Job only. Keep the actual process handles open
        // so the returned agents can be watched or stopped without PID reuse.
        public static Process[] FindAgents(string executable)
        {
            var found = new List<Process>();
            string name = Path.GetFileNameWithoutExtension(executable);
            try
            {
                foreach (int pid in ProcessIds())
                {
                    Process process;
                    try { process = Process.GetProcessById(pid); }
                    catch (ArgumentException) { continue; }

                    try
                    {
                        if (process.HasExited || !String.Equals(process.ProcessName, name, StringComparison.OrdinalIgnoreCase))
                            continue;
                        bool assigned;
                        if (!IsProcessInJob(process.Handle, owner, out assigned))
                            throw new Win32Exception(Marshal.GetLastWin32Error(), "Verify Agent supervisor job membership");
                        if (assigned && String.Equals(ProcessImagePath(process), executable, StringComparison.OrdinalIgnoreCase) && !process.HasExited)
                        {
                            found.Add(process);
                            process = null;
                        }
                    }
                    catch (InvalidOperationException) when (process.HasExited) { }
                    catch (Win32Exception ex) when (process.HasExited || ex.NativeErrorCode == 299 || ex.NativeErrorCode == 31) { }
                    finally { if (process != null) process.Dispose(); }
                }
                return found.ToArray();
            }
            catch
            {
                foreach (Process process in found) process.Dispose();
                throw;
            }
        }

        private static int[] ProcessIds()
        {
            if (owner == IntPtr.Zero)
                throw new InvalidOperationException("Agent supervisor job is not bound");
            // JOBOBJECT_BASIC_PROCESS_ID_LIST has two DWORDs followed by ULONG_PTR IDs.
            const int headerSize = 8;
            for (int capacity = 16; ; capacity = checked(capacity * 2))
            {
                int size = checked(headerSize + capacity * IntPtr.Size);
                IntPtr buffer = Marshal.AllocHGlobal(size);
                try
                {
                    if (QueryInformationJobObject(owner, 3, buffer, (uint)size, IntPtr.Zero))
                    {
                        var ids = new int[Marshal.ReadInt32(buffer, 4)];
                        for (int i = 0; i < ids.Length; i++)
                            ids[i] = Marshal.ReadIntPtr(buffer, headerSize + i * IntPtr.Size).ToInt32();
                        return ids;
                    }
                    int error = Marshal.GetLastWin32Error();
                    if (error != 234) // ERROR_MORE_DATA
                        throw new Win32Exception(error, "List Agent supervisor job processes");
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
        }

        public static void BindCurrentProcess()
        {
            if (owner != IntPtr.Zero)
            {
                return;
            }
            IntPtr job = CreateJobObject(IntPtr.Zero, null);
            if (job == IntPtr.Zero)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Create Agent supervisor job");
            }
            try
            {
                var limits = new ExtendedLimit();
                limits.Basic.Flags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                if (!SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf(typeof(ExtendedLimit))))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Configure Agent supervisor job");
                }
                if (!AssignProcessToJobObject(job, GetCurrentProcess()))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Bind Agent supervisor job");
                }
                // The supervisor owns the non-inheritable handle until it exits.
                owner = job;
                job = IntPtr.Zero;
            }
            finally
            {
                if (job != IntPtr.Zero)
                {
                    CloseHandle(job);
                }
            }
        }
    }
}
