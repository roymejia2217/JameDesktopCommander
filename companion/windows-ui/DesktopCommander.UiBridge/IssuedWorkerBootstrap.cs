using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace DesktopCommander.UiBridge;

// Startup-only bootstrap. The channel identifier is not a secret or a grant.
// No selection or consent may be inferred from the foreground window alone.
internal static partial class IssuedWorkerBootstrap
{
    internal readonly record struct Grant(int ProcessId, nint Window, long CreationTime, TimeSpan Duration);

    internal static string PipeName(string[] args)
    {
        if (args.Length != 2 || args[0] != "--issued-worker" ||
            args[1].Length != 32 || args[1].Any(c => !char.IsAsciiHexDigitLower(c)) ||
            args[1].All(c => c == '0'))
            throw new InvalidDataException("Invalid worker channel.");
        return "RDesktopCommander.Interaction.v1." + args[1];
    }

    internal static Grant DecodeGrant(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != 28 || !bytes[..4].SequenceEqual("RDI1"u8))
            throw new InvalidDataException("Invalid worker grant.");
        var pid = BinaryPrimitives.ReadUInt32BigEndian(bytes[4..]);
        var hwnd = BinaryPrimitives.ReadUInt64BigEndian(bytes[8..]);
        var created = BinaryPrimitives.ReadInt64BigEndian(bytes[16..]);
        var seconds = BinaryPrimitives.ReadUInt32BigEndian(bytes[24..]);
        if (pid is 0 or > int.MaxValue || hwnd == 0 || created <= 0 || seconds is 0 or > 3600)
            throw new InvalidDataException("Invalid worker scope.");
        return new((int)pid, unchecked((nint)hwnd), created, TimeSpan.FromSeconds(seconds));
    }

    internal static int Run(string[] args, CancellationToken shutdown)
    {
        try
        {
            using var startup = CancellationTokenSource.CreateLinkedTokenSource(shutdown);
            startup.CancelAfter(TimeSpan.FromSeconds(10));
            using var pipe = new NamedPipeClientStream(".", PipeName(args),
                PipeAccessRights.ReadData | PipeAccessRights.WriteData | PipeAccessRights.ReadAttributes | PipeAccessRights.Synchronize,
                PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None);
            pipe.ConnectAsync(startup.Token).GetAwaiter().GetResult();
            using var peer = ServicePeer.Bind(pipe.SafePipeHandle);
            if (!peer.IsCurrent()) return 1;
            pipe.WriteAsync(new byte[] { (byte)'R' }, startup.Token).AsTask().GetAwaiter().GetResult();
            var bytes = new byte[28];
            pipe.ReadExactlyAsync(bytes, startup.Token).AsTask().GetAwaiter().GetResult();
            var grant = DecodeGrant(bytes);
            using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(shutdown);
            lifetime.CancelAfter(grant.Duration);
            startup.Token.ThrowIfCancellationRequested();
            if (!peer.IsCurrent()) return 1;
            using var selected = Process.GetProcessById(grant.ProcessId);
            if (!Native.GetProcessTimes(selected.SafeHandle, out var created, out _, out _, out _) ||
                created != grant.CreationTime || Native.WaitForSingleObject(selected.SafeHandle, 0) != 258)
                return 1;
            bool Current() => !lifetime.IsCancellationRequested && peer.IsCurrent();
            using var owner = new SemanticWindowActionOwner(selected, grant.Window, Current, TimeProvider.System);
            if (!Current()) return 1;
            pipe.WriteAsync(new byte[] { (byte)'A' }, startup.Token).AsTask().GetAwaiter().GetResult();
            new SemanticActionStream(owner.CreateProtocol(), authorityCurrent: Current)
                .Serve(pipe, pipe, lifetime.Token);
            return 0;
        }
        catch (Exception)
        {
            // No fallback, retries, grant details, or legacy listener.
            return 1;
        }
    }

    private sealed class ScmHandle(nint value) : IDisposable
    {
        internal nint Value { get; } = value;
        public void Dispose() { if (Value != 0) Native.CloseServiceHandle(Value); }
    }

    private sealed class ServicePeer : IDisposable
    {
        private const string Service = "RDesktopCommanderInteractionLauncher";
        private readonly SafePipeHandle _pipe;
        private readonly ScmHandle _manager;
        private readonly ScmHandle _service;
        private readonly SafeProcessHandle _process;
        private readonly uint _pid;
        private bool _retired;

        private ServicePeer(SafePipeHandle pipe, ScmHandle manager, ScmHandle service,
            SafeProcessHandle process, uint pid)
        {
            _pipe = pipe;
            _manager = manager;
            _service = service;
            _process = process;
            _pid = pid;
        }

        internal static ServicePeer Bind(SafePipeHandle pipe)
        {
            var manager = new ScmHandle(Native.OpenSCManagerW(null, null, 1)); // SC_MANAGER_CONNECT
            ScmHandle? service = null;
            SafeProcessHandle? process = null;
            try
            {
                if (manager.Value == 0) throw new InvalidDataException("Issuer unavailable.");
                service = new ScmHandle(Native.OpenServiceW(manager.Value, Service, 4)); // SERVICE_QUERY_STATUS
                if (service.Value == 0 || !Observe(service.Value, out var pid) ||
                    !Native.GetNamedPipeServerProcessId(pipe, out var server) || server != pid ||
                    !Native.GetNamedPipeServerSessionId(pipe, out var session) || session != 0)
                    throw new InvalidDataException("Issuer unavailable.");
                process = Native.OpenProcess(0x00101000, false, pid); // SYNCHRONIZE | QUERY_LIMITED_INFORMATION
                if (process.IsInvalid) throw new InvalidDataException("Issuer unavailable.");
                var peer = new ServicePeer(pipe, manager, service, process, pid);
                if (!peer.IsCurrent()) throw new InvalidDataException("Issuer unavailable.");
                return peer;
            }
            catch
            {
                process?.Dispose();
                service?.Dispose();
                manager.Dispose();
                throw;
            }
        }

        private static bool Observe(nint service, out uint pid)
        {
            pid = 0;
            // SCM documents the PID as unreliable in START_PENDING or STOP_PENDING.
            if (!Native.QueryServiceStatusEx(service, 0, out var status, 36, out _) ||
                status.Type != 0x10 || status.State != 4 || status.ProcessId == 0)
                return false;
            pid = status.ProcessId;
            return true;
        }

        internal bool IsCurrent()
        {
            if (_retired) return false;
            try
            {
                if (Native.WaitForSingleObject(_process, 0) == 258 &&
                    Native.GetProcessId(_process) == _pid &&
                    Observe(_service.Value, out var pid) && pid == _pid &&
                    Native.GetNamedPipeServerProcessId(_pipe, out var server) && server == _pid &&
                    Native.GetNamedPipeServerSessionId(_pipe, out var session) && session == 0 &&
                    Native.WaitForSingleObject(_process, 0) == 258)
                    return true;
            }
            catch { }
            _retired = true;
            return false;
        }

        public void Dispose()
        {
            _retired = true;
            _process.Dispose();
            _service.Dispose();
            _manager.Dispose();
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        internal uint Type, State, Controls, Win32Exit, ServiceExit, CheckPoint, WaitHint, ProcessId, Flags;
    }

    private static partial class Native
    {
        [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
        internal static partial nint OpenSCManagerW(string? machine, string? database, uint access);
        [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
        internal static partial nint OpenServiceW(nint manager, string name, uint access);
        [LibraryImport("advapi32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool CloseServiceHandle(nint handle);
        [LibraryImport("advapi32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool QueryServiceStatusEx(nint service, int level, out ServiceStatus status, uint size, out uint needed);
        [LibraryImport("kernel32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
        [LibraryImport("kernel32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool GetNamedPipeServerSessionId(SafePipeHandle pipe, out uint session);
        [LibraryImport("kernel32.dll")]
        internal static partial SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint pid);
        [LibraryImport("kernel32.dll")]
        internal static partial uint GetProcessId(SafeProcessHandle process);
        [LibraryImport("kernel32.dll")]
        internal static partial uint WaitForSingleObject(SafeProcessHandle process, uint milliseconds);
        [LibraryImport("kernel32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool GetProcessTimes(SafeProcessHandle process, out long created, out long exited, out long kernel, out long user);
    }
}
