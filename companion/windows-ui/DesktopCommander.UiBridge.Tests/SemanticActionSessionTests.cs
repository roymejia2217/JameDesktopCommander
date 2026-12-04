using Microsoft.VisualStudio.TestTools.UnitTesting;
using DesktopCommander.UiBridge;

[assembly: DoNotParallelize]

namespace DesktopCommander.UiBridge.Tests;

[TestClass]
public sealed class SemanticActionSessionTests
{
    private sealed class Target : ISemanticActionTarget
    {
        public SemanticTargetState State { get; set; } = new(42, [1, 7], true, false, false, true);
        public bool Supported { get; set; } = true;
        public int Calls { get; private set; }
        public string? LastValue { get; private set; }
        public Action? OnPerform { get; set; }
        public SemanticTargetState Observe() => State;
        public bool Supports(SemanticActionKind kind) => Supported;
        public void Perform(SemanticActionKind kind, string? value)
        {
            Calls++;
            LastValue = value;
            OnPerform?.Invoke();
        }
    }

    private sealed class Clock : TimeProvider
    {
        public long Stamp { get; set; }
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Stamp;
    }

    [TestMethod]
    public void AppliesSemanticValueOnceAndInvalidatesPriorSnapshot()
    {
        var target = new Target();
        var owner = new SemanticActionSession(42, () => true, new Clock());
        var snapshot = owner.Publish(new Dictionary<string, ISemanticActionTarget> { ["e1"] = target });
        var command = new SemanticActionRequest(snapshot, "e1", SemanticActionKind.SetValue, "Hello");
        Assert.AreEqual(SemanticActionStatus.Applied, owner.Execute(command, CancellationToken.None));
        Assert.AreEqual("Hello", target.LastValue);
        Assert.AreEqual(SemanticActionStatus.StaleSnapshot, owner.Execute(command, CancellationToken.None));
        Assert.AreEqual(1, target.Calls);
    }

    [TestMethod]
    public void DeniesWrongProcessChangedIdentityPasswordDisabledAndOffscreen()
    {
        foreach (var invalid in new SemanticTargetState[]
        {
            new(43, [1, 7], true, false, false, true),
            new(42, [1, 8], true, false, false, true),
            new(42, [1, 7], true, false, true, true),
            new(42, [1, 7], false, false, false, true),
            new(42, [1, 7], true, true, false, true),
        })
        {
            var target = new Target();
            var owner = new SemanticActionSession(42, () => true, new Clock());
            var snapshot = owner.Publish(new Dictionary<string, ISemanticActionTarget> { ["e1"] = target });
            target.State = invalid;
            Assert.AreEqual(SemanticActionStatus.Denied, owner.Execute(new(snapshot, "e1", SemanticActionKind.Invoke), CancellationToken.None));
            Assert.AreEqual(0, target.Calls);
        }
    }

    [TestMethod]
    public void RejectsExpiredSnapshotUnsupportedPatternAndInvalidPayload()
    {
        var clock = new Clock();
        var target = new Target { Supported = false };
        var owner = new SemanticActionSession(42, () => true, clock);
        var snapshot = owner.Publish(new Dictionary<string, ISemanticActionTarget> { ["e1"] = target });
        Assert.AreEqual(SemanticActionStatus.InvalidRequest, owner.Execute(new(snapshot, "e1", SemanticActionKind.SetValue), CancellationToken.None));
        Assert.AreEqual(SemanticActionStatus.InvalidRequest, owner.Execute(new(snapshot, "e1", SemanticActionKind.Invoke, "extra"), CancellationToken.None));
        Assert.AreEqual(SemanticActionStatus.Unsupported, owner.Execute(new(snapshot, "e1", SemanticActionKind.Invoke), CancellationToken.None));
        clock.Stamp = TimeSpan.FromMinutes(1).Ticks;
        Assert.AreEqual(SemanticActionStatus.StaleSnapshot, owner.Execute(new(snapshot, "e1", SemanticActionKind.Invoke), CancellationToken.None));
        Assert.AreEqual(0, target.Calls);
    }

    [TestMethod]
    public void RevocationAndCancellationDenyWithoutProviderEntry()
    {
        bool allowed = true;
        var target = new Target();
        var owner = new SemanticActionSession(42, () => allowed, new Clock());
        var snapshot = owner.Publish(new Dictionary<string, ISemanticActionTarget> { ["e1"] = target });
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        Assert.AreEqual(SemanticActionStatus.Cancelled, owner.Execute(new(snapshot, "e1", SemanticActionKind.Invoke), cancellation.Token));
        allowed = false;
        Assert.AreEqual(SemanticActionStatus.Denied, owner.Execute(new(snapshot, "e1", SemanticActionKind.Invoke), CancellationToken.None));
        allowed = true;
        Assert.AreEqual(SemanticActionStatus.Denied, owner.Execute(new(snapshot, "e1", SemanticActionKind.Invoke), CancellationToken.None));
        Assert.AreEqual(0, target.Calls);
    }

    [TestMethod]
    public void OldReferenceDoesNotRevokeNewerSnapshot()
    {
        var target = new Target();
        var owner = new SemanticActionSession(42, () => true, new Clock());
        var targets = new Dictionary<string, ISemanticActionTarget> { ["e1"] = target };
        var old = owner.Publish(targets);
        var current = owner.Publish(targets);
        Assert.AreEqual(SemanticActionStatus.StaleSnapshot, owner.Execute(new(old, "e1", SemanticActionKind.Invoke), CancellationToken.None));
        Assert.AreEqual(SemanticActionStatus.Applied, owner.Execute(new(current, "e1", SemanticActionKind.Invoke), CancellationToken.None));
        Assert.AreEqual(1, target.Calls);
    }

    [TestMethod]
    public void RevocationDuringProviderReturnsUnknownAndNeverRepeats()
    {
        bool allowed = true;
        var target = new Target { OnPerform = () => allowed = false };
        var owner = new SemanticActionSession(42, () => allowed, new Clock());
        var snapshot = owner.Publish(new Dictionary<string, ISemanticActionTarget> { ["e1"] = target });
        var command = new SemanticActionRequest(snapshot, "e1", SemanticActionKind.Invoke);
        Assert.AreEqual(SemanticActionStatus.OutcomeUnknown, owner.Execute(command, CancellationToken.None));
        allowed = true;
        Assert.AreEqual(SemanticActionStatus.OutcomeUnknown, owner.Execute(command, CancellationToken.None));
        Assert.AreEqual(1, target.Calls);
    }

    [TestMethod]
    public void PublishedCaptureUsesTheActionGenerationAndRevocationIsTerminal()
    {
        var target = new Target();
        var owner = new SemanticActionSession(42, () => true, new Clock());
        var metadata = new SnapshotDto(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow,
            1, 42, null, null, new RectDto(0, 0, 1, 1), false, [], null);
        var captured = new BoundSemanticSnapshot(metadata,
            new Dictionary<string, ISemanticActionTarget> { ["e1"] = target });
        var snapshot = owner.PublishCapture(captured);
        Assert.AreNotEqual(metadata.SnapshotId, snapshot.SnapshotId);
        var generation = Guid.ParseExact(snapshot.SnapshotId, "N");
        owner.Revoke();
        Assert.AreEqual(SemanticActionStatus.Denied, owner.Execute(new(generation, "e1", SemanticActionKind.Invoke), CancellationToken.None));
        Assert.ThrowsExactly<InvalidOperationException>(() => owner.PublishCapture(captured));
        Assert.AreEqual(0, target.Calls);
    }

    [TestMethod]
    public void OffscreenElementCanOnlyBeBroughtIntoViewByItsNativePattern()
    {
        var target = new Target { State = new(42, [1, 7], true, true, false, true) };
        var owner = new SemanticActionSession(42, () => true, new Clock());
        var targets = new Dictionary<string, ISemanticActionTarget> { ["e1"] = target };
        var snapshot = owner.Publish(targets);
        Assert.AreEqual(SemanticActionStatus.Denied, owner.Execute(new(snapshot, "e1", SemanticActionKind.Invoke), CancellationToken.None));
        snapshot = owner.Publish(targets);
        Assert.AreEqual(SemanticActionStatus.Applied, owner.Execute(new(snapshot, "e1", SemanticActionKind.ScrollIntoView), CancellationToken.None));
        Assert.AreEqual(1, target.Calls);
    }

    [TestMethod]
    public void WireContractRejectsExtraFieldsDuplicatesAndMalformedReferences()
    {
        var target = new Target();
        var owner = new SemanticActionSession(42, () => true, new Clock());
        var snapshot = owner.Publish(new Dictionary<string, ISemanticActionTarget> { ["e1"] = target });
        var protocol = new SemanticActionProtocol((_, _) => throw new InvalidOperationException(), owner.Execute);
        var id = snapshot.ToString("N");
        foreach (var json in new[]
        {
            $$"""{"method":"act","snapshotId":"{{id}}","elementId":"e1","kind":"invoke","x":12}""",
            $$"""{"method":"act","snapshotId":"{{id}}","elementId":"e1","kind":"invoke","kind":"toggle"}""",
            $$"""{"method":"act","snapshotId":"{{id}}","elementId":"e1","kind":"setValue"}""",
            $$"""{"method":"act","snapshotId":"{{id}}","elementId":"../e1","kind":"invoke"}""",
            """{"method":"inspect","maxDepth":99,"maxElements":500}""",
            """{"method":"inspect","maxDepth":6,"maxElements":300,"includeScreenshot":true}"""
        })
        {
            Assert.AreEqual("invalidRequest", protocol.Dispatch(System.Text.Encoding.UTF8.GetBytes(json), CancellationToken.None).Status);
        }
        Assert.AreEqual(0, target.Calls);
        var valid = $$"""{"method":"act","snapshotId":"{{id}}","elementId":"e1","kind":"invoke"}""";
        Assert.AreEqual("applied", protocol.Dispatch(System.Text.Encoding.UTF8.GetBytes(valid), CancellationToken.None).Status);
        Assert.AreEqual("staleSnapshot", protocol.Dispatch(System.Text.Encoding.UTF8.GetBytes(valid), CancellationToken.None).Status);
        Assert.AreEqual(1, target.Calls);
    }

    [TestMethod]
    public void ProviderFailureLatchesUnknownOutcomeWithoutRetry()
    {
        var target = new Target { OnPerform = () => throw new InvalidOperationException("fixture provider failed") };
        var owner = new SemanticActionSession(42, () => true, new Clock());
        var snapshot = owner.Publish(new Dictionary<string, ISemanticActionTarget> { ["e1"] = target });
        var command = new SemanticActionRequest(snapshot, "e1", SemanticActionKind.Invoke);
        Assert.AreEqual(SemanticActionStatus.OutcomeUnknown, owner.Execute(command, CancellationToken.None));
        Assert.AreEqual(SemanticActionStatus.OutcomeUnknown, owner.Execute(command, CancellationToken.None));
        Assert.ThrowsExactly<InvalidOperationException>(() => owner.Publish(new Dictionary<string, ISemanticActionTarget> { ["e1"] = target }));
        Assert.AreEqual(1, target.Calls);
    }
}
