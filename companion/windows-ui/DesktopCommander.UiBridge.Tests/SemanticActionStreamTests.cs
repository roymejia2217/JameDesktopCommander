using System.Buffers.Binary;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace DesktopCommander.UiBridge.Tests;

[TestClass]
public sealed class SemanticActionStreamTests
{
    private static readonly TimeSpan FrameDeadline = TimeSpan.FromMilliseconds(250);
    private static readonly byte[] Request = Encoding.UTF8.GetBytes(
        """{"method":"act","snapshotId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","elementId":"e1","kind":"invoke"}""");

    private static SemanticActionStream Stream(Action observed) =>
        new(new SemanticActionProtocol((_, _) => throw new InvalidOperationException(),
            (_, _) => { observed(); return SemanticActionStatus.Applied; }), FrameDeadline);

    private static async Task<(NamedPipeServerStream Server, NamedPipeClientStream Client)> Connect(CancellationToken signal)
    {
        var name = "rdc-semantic-test-" + Guid.NewGuid().ToString("N");
        var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            await Task.WhenAll(server.WaitForConnectionAsync(signal), client.ConnectAsync(signal));
            return (server, client);
        }
        catch
        {
            client.Dispose();
            server.Dispose();
            throw;
        }
    }

    [TestMethod]
    public async Task IdleChannelSurvivesFrameDeadlineAndProcessesNextRequest()
    {
        using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var (server, client) = await Connect(lifetime.Token);
        using (server)
        using (client)
        {
            int calls = 0;
            var owner = Stream(() => Interlocked.Increment(ref calls));
            var worker = Task.Run(() => owner.Serve(server, server, lifetime.Token));
            try
            {
                // Intentional idle interval, not an operation polling loop.
                await Task.Delay(FrameDeadline * 3, lifetime.Token);
                Assert.IsFalse(worker.IsCompleted, "Idle time must not consume a frame deadline.");
                var header = new byte[4];
                BinaryPrimitives.WriteUInt32BigEndian(header, (uint)Request.Length);
                await client.WriteAsync(header, lifetime.Token);
                await client.WriteAsync(Request, lifetime.Token);
                await client.ReadExactlyAsync(header, lifetime.Token);
                var length = BinaryPrimitives.ReadUInt32BigEndian(header);
                Assert.IsTrue(length is > 0 and <= 1024);
                var reply = new byte[(int)length];
                await client.ReadExactlyAsync(reply, lifetime.Token);
                using var json = JsonDocument.Parse(reply);
                Assert.AreEqual("applied", json.RootElement.GetProperty("status").GetString());
                Assert.AreEqual(1, Volatile.Read(ref calls));
                client.Dispose();
                await worker.WaitAsync(lifetime.Token);
            }
            finally
            {
                lifetime.Cancel();
                try { await worker; } catch (OperationCanceledException) { }
            }
        }
    }

    [TestMethod]
    public async Task PartialFrameTimesOutWithoutProviderEntry()
    {
        using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var (server, client) = await Connect(lifetime.Token);
        using (server)
        using (client)
        {
            int calls = 0;
            var owner = Stream(() => Interlocked.Increment(ref calls));
            var worker = Task.Run(() => owner.Serve(server, server, lifetime.Token));
            await client.WriteAsync(new byte[] { 0 }, lifetime.Token);
            await Assert.ThrowsAsync<OperationCanceledException>(() => worker.WaitAsync(lifetime.Token));
            Assert.IsFalse(lifetime.IsCancellationRequested, "Frame deadline, not session expiry, must stop partial data.");
            Assert.AreEqual(0, Volatile.Read(ref calls));
        }
    }

    [TestMethod]
    public async Task RevocationStopsAnIdleChannelWithoutProviderEntry()
    {
        using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var (server, client) = await Connect(lifetime.Token);
        using (server)
        using (client)
        {
            int calls = 0;
            var owner = Stream(() => Interlocked.Increment(ref calls));
            var worker = Task.Run(() => owner.Serve(server, server, lifetime.Token));
            lifetime.Cancel();
            await Assert.ThrowsAsync<OperationCanceledException>(() => worker.WaitAsync(TimeSpan.FromSeconds(2)));
            Assert.AreEqual(0, Volatile.Read(ref calls));
        }
    }

    [TestMethod]
    public void AuthorityRetirementBeforeOrAfterProviderPreventsDisclosure()
    {
        foreach (var beforeProvider in new[] { true, false })
        {
            var frame = new byte[4 + Request.Length];
            BinaryPrimitives.WriteUInt32BigEndian(frame, (uint)Request.Length);
            Request.CopyTo(frame.AsSpan(4));
            using var input = new MemoryStream(frame);
            using var output = new MemoryStream();
            var calls = 0;
            var owner = new SemanticActionStream(new SemanticActionProtocol(
                (_, _) => throw new InvalidOperationException(),
                (_, _) => { calls++; return SemanticActionStatus.Applied; }),
                authorityCurrent: () => !beforeProvider && calls == 0);
            Assert.ThrowsExactly<IOException>(() => owner.Serve(input, output, CancellationToken.None));
            Assert.AreEqual(beforeProvider ? 0 : 1, calls);
            Assert.AreEqual(0, output.ToArray().Length);
        }
    }
}
