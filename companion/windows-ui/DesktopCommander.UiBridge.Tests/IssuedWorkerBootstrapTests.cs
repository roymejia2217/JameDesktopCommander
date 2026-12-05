using System.Buffers.Binary;
using System.IO.Pipes;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace DesktopCommander.UiBridge.Tests;

[TestClass]
public sealed class IssuedWorkerBootstrapTests
{
    [TestMethod]
    public void BootstrapAcceptsOnlyCanonicalChannelAndWindowGrant()
    {
        var id = new string('a', 32);
        Assert.AreEqual("RDesktopCommander.Interaction.v1." + id,
            IssuedWorkerBootstrap.PipeName(["--issued-worker", id]));
        foreach (var args in new string[][] {
            [], ["--issued-worker", id.ToUpperInvariant()],
            ["--issued-worker", "../" + id], ["--issued-worker", id, "extra"],
            ["--other", id], ["--issued-worker", new string('0', 32)]
        })
            Assert.ThrowsExactly<InvalidDataException>(() => IssuedWorkerBootstrap.PipeName(args));

        var wire = new byte[28];
        "RDI1"u8.CopyTo(wire);
        BinaryPrimitives.WriteUInt32BigEndian(wire.AsSpan(4), 42);
        BinaryPrimitives.WriteUInt64BigEndian(wire.AsSpan(8), 123);
        BinaryPrimitives.WriteInt64BigEndian(wire.AsSpan(16), 133_000_000_000_000_000);
        BinaryPrimitives.WriteUInt32BigEndian(wire.AsSpan(24), 60);
        var grant = IssuedWorkerBootstrap.DecodeGrant(wire);
        Assert.AreEqual(42, grant.ProcessId);
        Assert.AreEqual((nint)123, grant.Window);
        Assert.AreEqual(TimeSpan.FromSeconds(60), grant.Duration);
        Assert.ThrowsExactly<InvalidDataException>(() => IssuedWorkerBootstrap.DecodeGrant(wire[..27]));
        Assert.ThrowsExactly<InvalidDataException>(() => IssuedWorkerBootstrap.DecodeGrant([..wire, 0]));
        foreach (uint ttl in new uint[] { 0, 3601, uint.MaxValue })
        {
            BinaryPrimitives.WriteUInt32BigEndian(wire.AsSpan(24), ttl);
            Assert.ThrowsExactly<InvalidDataException>(() => IssuedWorkerBootstrap.DecodeGrant(wire));
        }
    }

    [TestMethod]
    [Timeout(15000, CooperativeCancellation = true)]
    public async Task RealOrdinaryPipeServerIsNotTheRegisteredIssuer()
    {
        using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var id = Guid.NewGuid().ToString("N");
        using var server = new NamedPipeServerStream(IssuedWorkerBootstrap.PipeName(["--issued-worker", id]),
            PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var connected = server.WaitForConnectionAsync(lifetime.Token);
        // The worker must retire without sending its readiness byte or
        // consuming any grant bytes from this unrelated actual pipe.
        var run = Task.Run(() => IssuedWorkerBootstrap.Run(["--issued-worker", id], lifetime.Token));
        await connected;
        Assert.AreEqual(1, await run.WaitAsync(lifetime.Token));
        var observed = new byte[1];
        Assert.AreEqual(0, await server.ReadAsync(observed.AsMemory(), lifetime.Token));
    }

    [TestMethod]
    [TestCategory("PublishedWorker")]
    [Timeout(20000, CooperativeCancellation = true)]
    public async Task PublishedWorkerRejectsOrdinaryPipeServer()
    {
        using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var exe = Environment.GetEnvironmentVariable("RDC_ISSUED_WORKER_EXE");
        Assert.IsTrue(Path.IsPathFullyQualified(exe ?? ""));
        Assert.AreEqual("RDesktopCommander.InteractionWorker.exe", Path.GetFileName(exe));
        Assert.IsTrue(File.Exists(exe));
        var id = Guid.NewGuid().ToString("N");
        using var server = new NamedPipeServerStream(IssuedWorkerBootstrap.PipeName(["--issued-worker", id]),
            PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var start = new System.Diagnostics.ProcessStartInfo(exe!) { UseShellExecute = false };
        start.ArgumentList.Add("--issued-worker");
        start.ArgumentList.Add(id);
        var connected = server.WaitForConnectionAsync(lifetime.Token);
        using var worker = System.Diagnostics.Process.Start(start)!;
        try
        {
            await connected;
            await worker.WaitForExitAsync(lifetime.Token);
            Assert.AreEqual(1, worker.ExitCode);
            Assert.AreEqual(0, await server.ReadAsync(new byte[1], lifetime.Token));
        }
        finally
        {
            if (!worker.HasExited)
            {
                worker.Kill();
                await worker.WaitForExitAsync(CancellationToken.None);
            }
        }
    }
}
