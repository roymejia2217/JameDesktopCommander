using System.Diagnostics;
using System.Runtime.InteropServices;
using FlaUI.Core.AutomationElements;
using FlaUI.UIA3;

namespace DesktopCommander.UiBridge;

/// <summary>
/// In-process owner of an operator-selected window. The trusted caller transfers
/// the pinned Process and an independently maintained, revocable grant.
/// This is not a pipe authentication mechanism or a public MCP entry point.
/// All calls must run on the owner's dedicated UIA worker.
/// </summary>
internal sealed partial class SemanticWindowActionOwner : IDisposable
{
    private readonly Process _process;
    private readonly nint _window;
    private readonly int _session;
    private readonly Func<bool> _grantCurrent;
    private readonly UIA3Automation _automation;
    private readonly AutomationElement _root;
    private readonly int[] _rootIdentity;
    private readonly SemanticActionSession _actions;
    private readonly int _thread = Environment.CurrentManagedThreadId;
    private bool _disposed;
    private int _revoked;

    internal SemanticWindowActionOwner(Process selectedProcess, nint selectedWindow,
        Func<bool> grantCurrent, TimeProvider clock)
    {
        _process = selectedProcess;
        _window = selectedWindow;
        _grantCurrent = grantCurrent;
        try
        {
            using var current = Process.GetCurrentProcess();
            _session = current.SessionId;
            // Obtain and retain a real process handle, not a PID string from MCP.
            if (_process.SafeHandle.IsInvalid || !WindowCurrent())
                throw new InvalidOperationException("Selected window is not admitted.");
            _automation = new UIA3Automation();
            try
            {
                _root = _automation.FromHandle(_window);
                if (_root.Properties.ProcessId.Value != _process.Id)
                    throw new InvalidOperationException("Selected window identity changed.");
                _rootIdentity = (int[])_root.Properties.RuntimeId.Value.Clone();
                if (_rootIdentity.Length is < 1 or > 64 || !ScopeCurrent())
                    throw new InvalidOperationException("Selected root identity changed.");
                _actions = new SemanticActionSession(_process.Id, ScopeCurrent, clock);
            }
            catch
            {
                _automation.Dispose();
                throw;
            }
        }
        catch
        {
            _process.Dispose();
            throw;
        }
    }

    internal SemanticActionProtocol CreateProtocol() => new(Capture, Execute);

    internal SnapshotDto Capture(BridgeRequest request, CancellationToken cancellation)
    {
        RequireWorker();
        cancellation.ThrowIfCancellationRequested();
        if (!ScopeCurrent())
        {
            _actions.Revoke();
            throw new InvalidOperationException("Selected window is no longer admitted.");
        }
        var captured = new UiSnapshotService().CaptureBound(request, _automation, _root, _session);
        cancellation.ThrowIfCancellationRequested();
        return _actions.PublishCapture(captured);
    }

    internal SemanticActionStatus Execute(SemanticActionRequest request, CancellationToken cancellation)
    {
        RequireWorker();
        return _actions.Execute(request, cancellation);
    }

    // Revocation is observable before and after provider entry, without
    // waiting on a provider that might be blocked in COM.
    internal void Revoke()
    {
        Interlocked.Exchange(ref _revoked, 1);
        _actions.Revoke();
    }

    private bool WindowCurrent()
    {
        try
        {
            return !_disposed && Volatile.Read(ref _revoked) == 0 && Environment.UserInteractive && _session > 0 &&
                _window != nint.Zero && _grantCurrent() && !_process.HasExited &&
                _process.SessionId == _session && NativeMethods.GetForegroundWindow() == _window &&
                NativeMethods.GetWindowThreadProcessId(_window, out var pid) != 0 &&
                pid == (uint)_process.Id;
        }
        catch
        {
            return false;
        }
    }

    private bool ScopeCurrent()
    {
        try
        {
            if (!WindowCurrent()) return false;
            var currentRoot = _automation.FromHandle(_window);
            return currentRoot.Properties.ProcessId.Value == _process.Id &&
                currentRoot.Properties.RuntimeId.Value.AsSpan().SequenceEqual(_rootIdentity) &&
                _root.Properties.RuntimeId.Value.AsSpan().SequenceEqual(_rootIdentity) &&
                WindowCurrent();
        }
        catch
        {
            return false;
        }
    }

    private void RequireWorker()
    {
        if (_disposed || _thread != Environment.CurrentManagedThreadId)
            throw new InvalidOperationException("Action owner is not on its live UIA worker.");
    }

    public void Dispose()
    {
        if (_disposed) return;
        RequireWorker();
        Revoke();
        _disposed = true;
        try { _automation.Dispose(); }
        finally { _process.Dispose(); }
    }

    private static partial class NativeMethods
    {
        [LibraryImport("user32.dll")]
        internal static partial nint GetForegroundWindow();

        [LibraryImport("user32.dll")]
        internal static partial uint GetWindowThreadProcessId(nint window, out uint processId);
    }
}
