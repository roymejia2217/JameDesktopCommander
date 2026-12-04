using FlaUI.Core.AutomationElements;
using FlaUI.UIA3;

namespace DesktopCommander.UiBridge;

internal enum SemanticActionKind { Invoke, SetValue, Focus, Select, Toggle, Expand, Collapse, ScrollIntoView }

internal enum SemanticActionStatus { Applied, InvalidRequest, StaleSnapshot, Denied, Unsupported, Cancelled, OutcomeUnknown }

internal sealed record SemanticActionRequest(Guid SnapshotId, string ElementId, SemanticActionKind Kind, string? Value = null);

internal sealed record SemanticTargetState(int ProcessId, int[] RuntimeId, bool Enabled, bool Offscreen, bool Password, bool KeyboardFocusable);

internal interface ISemanticActionTarget
{
    SemanticTargetState Observe();
    bool Supports(SemanticActionKind kind);
    void Perform(SemanticActionKind kind, string? value);
}

/// <summary>
/// Internal action owner. The caller must own the selected window, pinned process,
/// UIA lifetime and live operator grant. Never construct this owner from pipe input.
/// Applied means UIA returned, not that a downstream application effect succeeded.
/// </summary>
internal sealed class SemanticActionSession(int processId, Func<bool> scopeCurrent, TimeProvider clock)
{
    private static readonly TimeSpan SnapshotLifetime = TimeSpan.FromSeconds(30);
    private readonly object _gate = new();
    private Dictionary<string, Entry> _targets = new(StringComparer.Ordinal);
    private Guid _snapshot;
    private long _issuedAt;
    private int _revoked;
    private bool _uncertain;
    private sealed record Entry(ISemanticActionTarget Target, int[] RuntimeId);

    public void Revoke() => Interlocked.Exchange(ref _revoked, 1);

    internal SnapshotDto PublishCapture(BoundSemanticSnapshot captured) =>
        captured.Snapshot with { SnapshotId = Publish(captured.Targets).ToString("N") };

    public Guid Publish(IReadOnlyDictionary<string, ISemanticActionTarget> targets)
    {
        lock (_gate)
        {
            Invalidate();
            if (_uncertain || !CheckScope())
                throw new InvalidOperationException("Action owner unavailable.");
            if (targets.Count is < 1 or > 500)
                throw new ArgumentException("Invalid target count.", nameof(targets));
            var next = new Dictionary<string, Entry>(StringComparer.Ordinal);
            foreach (var (id, target) in targets)
            {
                if (!ValidId(id))
                    throw new ArgumentException("Invalid element reference.", nameof(targets));
                SemanticTargetState state;
                try { state = target.Observe(); }
                catch { continue; } // inaccessible or detached UIA element is not actionable
                if (state.ProcessId != processId || state.RuntimeId.Length is < 1 or > 64)
                    continue;
                next.Add(id, new Entry(target, (int[])state.RuntimeId.Clone()));
            }
            if (!CheckScope())
                throw new InvalidOperationException("Action scope changed.");
            _targets = next;
            _issuedAt = clock.GetTimestamp();
            return _snapshot = Guid.NewGuid();
        }
    }

    public SemanticActionStatus Execute(SemanticActionRequest request, CancellationToken cancellation)
    {
        lock (_gate)
        {
            if (_uncertain) return SemanticActionStatus.OutcomeUnknown;
            if (!CheckScope()) return SemanticActionStatus.Denied;
            if (cancellation.IsCancellationRequested) return SemanticActionStatus.Cancelled;
            if (!ValidRequest(request)) return SemanticActionStatus.InvalidRequest;
            if (_snapshot == Guid.Empty || request.SnapshotId != _snapshot)
                return SemanticActionStatus.StaleSnapshot;
            if (clock.GetElapsedTime(_issuedAt) >= SnapshotLifetime)
            {
                Invalidate();
                return SemanticActionStatus.StaleSnapshot;
            }
            if (!_targets.TryGetValue(request.ElementId, out var entry))
                return SemanticActionStatus.Denied;
            try
            {
                var state = entry.Target.Observe();
                if (state.ProcessId != processId || !state.RuntimeId.AsSpan().SequenceEqual(entry.RuntimeId) ||
                    !state.Enabled || (state.Offscreen && request.Kind != SemanticActionKind.ScrollIntoView) || state.Password)
                {
                    Invalidate();
                    return SemanticActionStatus.Denied;
                }
                if ((request.Kind == SemanticActionKind.Focus && !state.KeyboardFocusable) ||
                    !entry.Target.Supports(request.Kind))
                    return SemanticActionStatus.Unsupported;
            }
            catch
            {
                Invalidate();
                return SemanticActionStatus.Denied;
            }

            if (cancellation.IsCancellationRequested) return SemanticActionStatus.Cancelled;
            if (!CheckScope()) return SemanticActionStatus.Denied;
            // A provider may have changed the UI before returning or throwing.
            // Consume the generation before entering it, and never auto-retry.
            Invalidate();
            try
            {
                entry.Target.Perform(request.Kind, request.Value);
                if (!cancellation.IsCancellationRequested && CheckScope())
                    return SemanticActionStatus.Applied;
            }
            catch
            {
                // A provider exception is not proof that the action had no effect.
            }
            _uncertain = true;
            return SemanticActionStatus.OutcomeUnknown;
        }
    }

    private bool CheckScope()
    {
        if (Volatile.Read(ref _revoked) != 0)
        {
            Invalidate();
            return false;
        }
        try
        {
            if (processId > 0 && scopeCurrent() && Volatile.Read(ref _revoked) == 0) return true;
        }
        catch
        {
            // Failed observation never grants action authority.
        }
        Revoke();
        Invalidate();
        return false;
    }

    private void Invalidate()
    {
        _snapshot = Guid.Empty;
        _targets.Clear();
    }

    private static bool ValidId(string? id) =>
        id is { Length: >= 2 and <= 4 } && id[0] == 'e' && id.AsSpan(1).IndexOfAnyExceptInRange('0', '9') < 0;

    private static bool ValidRequest(SemanticActionRequest request) =>
        request.SnapshotId != Guid.Empty && ValidId(request.ElementId) && Enum.IsDefined(request.Kind) &&
        (request.Kind == SemanticActionKind.SetValue
            ? request.Value is { Length: <= 4096 } && !request.Value.Contains('\0')
            : request.Value is null);
}

/// <summary>Executes only supported UI Automation patterns on a retained element.</summary>
internal sealed class FlaUiSemanticTarget(UIA3Automation automation, AutomationElement root, AutomationElement element) : ISemanticActionTarget
{
    private readonly int[] _rootRuntimeId = (int[])root.Properties.RuntimeId.Value.Clone();
    private readonly int _rootProcessId = root.Properties.ProcessId.Value;

    private void RequireRootMembership()
    {
        if (root.Properties.ProcessId.Value != _rootProcessId ||
            !root.Properties.RuntimeId.Value.AsSpan().SequenceEqual(_rootRuntimeId) ||
            element.Properties.ProcessId.Value != _rootProcessId)
            throw new InvalidOperationException("Selected UIA root changed.");

        var walker = automation.TreeWalkerFactory.GetControlViewWalker();
        AutomationElement? current = element;
        // The exposed snapshot has depth <=8. A deeper/reparented element
        // cannot escape the chosen window merely because its PID matches.
        for (var depth = 0; current is not null && depth <= 8; depth++)
        {
            if (current.Properties.ProcessId.Value == _rootProcessId &&
                current.Properties.RuntimeId.Value.AsSpan().SequenceEqual(_rootRuntimeId))
                return;
            current = walker.GetParent(current);
        }
        throw new InvalidOperationException("Element is outside the selected UIA root.");
    }

    public SemanticTargetState Observe()
    {
        RequireRootMembership();
        return new(
            element.Properties.ProcessId.Value,
            element.Properties.RuntimeId.Value,
            element.Properties.IsEnabled.Value,
            element.Properties.IsOffscreen.Value,
            element.Properties.IsPassword.Value,
            element.Properties.IsKeyboardFocusable.Value);
    }

    public bool Supports(SemanticActionKind kind) => kind switch
    {
        SemanticActionKind.Invoke => element.Patterns.Invoke.IsSupported,
        SemanticActionKind.SetValue => element.Patterns.Value.IsSupported && !element.Patterns.Value.Pattern.IsReadOnly.Value,
        SemanticActionKind.Focus => element.Properties.IsKeyboardFocusable.Value,
        SemanticActionKind.Select => element.Patterns.SelectionItem.IsSupported,
        SemanticActionKind.Toggle => element.Patterns.Toggle.IsSupported,
        SemanticActionKind.Expand or SemanticActionKind.Collapse => element.Patterns.ExpandCollapse.IsSupported,
        SemanticActionKind.ScrollIntoView => element.Patterns.ScrollItem.IsSupported,
        _ => false,
    };

    public void Perform(SemanticActionKind kind, string? value)
    {
        RequireRootMembership();
        switch (kind)
        {
            case SemanticActionKind.Invoke: element.Patterns.Invoke.Pattern.Invoke(); break;
            case SemanticActionKind.SetValue: element.Patterns.Value.Pattern.SetValue(value!); break;
            case SemanticActionKind.Focus: element.Focus(); break;
            case SemanticActionKind.Select: element.Patterns.SelectionItem.Pattern.Select(); break;
            case SemanticActionKind.Toggle: element.Patterns.Toggle.Pattern.Toggle(); break;
            case SemanticActionKind.Expand: element.Patterns.ExpandCollapse.Pattern.Expand(); break;
            case SemanticActionKind.Collapse: element.Patterns.ExpandCollapse.Pattern.Collapse(); break;
            case SemanticActionKind.ScrollIntoView: element.Patterns.ScrollItem.Pattern.ScrollIntoView(); break;
            default: throw new InvalidOperationException("Unsupported semantic action.");
        }
    }
}
