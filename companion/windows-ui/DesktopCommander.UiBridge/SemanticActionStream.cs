using System.Buffers.Binary;
using System.Text.Json;

namespace DesktopCommander.UiBridge;

/// <summary>
/// Framing for a preconnected, independently issued channel. Run on the
/// session's UIA worker. Stream ownership and authenticated peer custody
/// remain the responsibility of the protected launcher.
/// </summary>
internal sealed class SemanticActionStream(SemanticActionProtocol protocol, TimeSpan? frameDeadline = null, Func<bool>? authorityCurrent = null)
{
    private const int MaxRequest = 32 * 1024;
    private const int MaxReply = 8 * 1024 * 1024;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private bool _retired;

    internal void Serve(Stream input, Stream output, CancellationToken cancellation)
    {
        if (_retired) throw new InvalidOperationException("Retired action stream.");
        _retired = true; // A stream owner can never be restarted.
        try
        {
            var header = new byte[4];
            while (true)
            {
                // Idle is bounded by the independently owned session grant;
                // only an entered frame consumes its transmission deadline.
                var first = input.ReadAsync(header.AsMemory(0, 1), cancellation).AsTask().GetAwaiter().GetResult();
                if (first == 0) return;
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
                deadline.CancelAfter(frameDeadline ?? TimeSpan.FromSeconds(15));
                var signal = deadline.Token;
                input.ReadExactlyAsync(header.AsMemory(1), signal).AsTask().GetAwaiter().GetResult();
                var length = BinaryPrimitives.ReadUInt32BigEndian(header);
                if (length is < 1 or > MaxRequest) throw new InvalidDataException("Invalid semantic frame.");
                var request = new byte[(int)length];
                input.ReadExactlyAsync(request.AsMemory(), signal).AsTask().GetAwaiter().GetResult();
                if (authorityCurrent is not null && !authorityCurrent())
                    throw new IOException("Worker authority retired.");
                var result = protocol.Dispatch(request, signal);
                if (authorityCurrent is not null && !authorityCurrent())
                    throw new IOException("Worker authority retired.");
                signal.ThrowIfCancellationRequested();
                var reply = JsonSerializer.SerializeToUtf8Bytes(result, Json);
                if (reply.Length > MaxReply) throw new InvalidDataException("Semantic reply too large.");
                BinaryPrimitives.WriteUInt32BigEndian(header, (uint)reply.Length);
                output.WriteAsync(header.AsMemory(), signal).AsTask().GetAwaiter().GetResult();
                output.WriteAsync(reply.AsMemory(), signal).AsTask().GetAwaiter().GetResult();
                output.FlushAsync(signal).GetAwaiter().GetResult();
                if (result.Status == "outcomeUnknown") return;
            }
        }
        finally
        {
            try { output.Dispose(); }
            finally { input.Dispose(); }
        }
    }
}
