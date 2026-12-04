using System.Text.Json;
using System.Text.Json.Serialization;

namespace DesktopCommander.UiBridge;

internal sealed record SemanticWireReply(string Status,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] SnapshotDto? Snapshot = null);

/// <summary>Versioned, bounded message contract for an already issued session.
/// No listener, peer authentication, policy selection or authority acquisition
/// happens here. The owner invokes this only on its dedicated UIA worker.
/// </summary>
internal sealed class SemanticActionProtocol(
    Func<BridgeRequest, CancellationToken, SnapshotDto> capture,
    Func<SemanticActionRequest, CancellationToken, SemanticActionStatus> execute)
{
    private const int MaxBytes = 32 * 1024;

    internal SemanticWireReply Dispatch(ReadOnlyMemory<byte> bytes, CancellationToken cancellation)
    {
        if (cancellation.IsCancellationRequested) return new("cancelled");
        if (bytes.Length is < 1 or > MaxBytes) return new("invalidRequest");
        BridgeRequest? inspection = null;
        SemanticActionRequest? action = null;
        try
        {
            using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 4 });
            if (document.RootElement.ValueKind != JsonValueKind.Object) return new("invalidRequest");
            var fields = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var property in document.RootElement.EnumerateObject())
            {
                if (fields.Count >= 5 || !fields.TryAdd(property.Name, property.Value))
                    return new("invalidRequest");
            }
            if (!Text(fields, "method", out var method)) return new("invalidRequest");
            if (method == "inspect")
            {
                if (fields.Count != 3 ||
                    !Integer(fields, "maxDepth", 1, 8, out var depth) ||
                    !Integer(fields, "maxElements", 1, 500, out var elements))
                    return new("invalidRequest");
                inspection = new BridgeRequest { MaxDepth = depth, MaxElements = elements, IncludeScreenshot = false };
            }
            else if (method == "act")
            {
                if (!Text(fields, "snapshotId", out var id) || id.Length != 32 ||
                    id.Any(c => !char.IsAsciiHexDigitLower(c)) ||
                    !Guid.TryParseExact(id, "N", out var generation) || generation == Guid.Empty ||
                    !Text(fields, "elementId", out var element) ||
                    element.Length is < 2 or > 4 || element[0] != 'e' ||
                    element.AsSpan(1).IndexOfAnyExceptInRange('0', '9') >= 0 ||
                    !Text(fields, "kind", out var operation) ||
                    !TryKind(operation, out var kind))
                    return new("invalidRequest");
                string? value = null;
                if (kind == SemanticActionKind.SetValue)
                {
                    if (fields.Count != 5 || !Text(fields, "value", out var text) ||
                        text.Length > 4096 || text.Contains('\0')) return new("invalidRequest");
                    value = text;
                }
                else if (fields.Count != 4) return new("invalidRequest");
                action = new SemanticActionRequest(generation, element, kind, value);
            }
            else return new("invalidRequest");
        }
        catch (JsonException) { return new("invalidRequest"); }
        catch (InvalidOperationException) { return new("invalidRequest"); }

        if (cancellation.IsCancellationRequested) return new("cancelled");
        if (inspection is not null)
        {
            try
            {
                var result = capture(inspection, cancellation);
                return cancellation.IsCancellationRequested ? new("cancelled") : new("snapshot", result);
            }
            catch (OperationCanceledException) { return new("cancelled"); }
            catch { return new("denied"); }
        }
        try
        {
            return new(execute(action!, cancellation) switch
            {
                SemanticActionStatus.Applied => "applied",
                SemanticActionStatus.InvalidRequest => "invalidRequest",
                SemanticActionStatus.StaleSnapshot => "staleSnapshot",
                SemanticActionStatus.Denied => "denied",
                SemanticActionStatus.Unsupported => "unsupported",
                SemanticActionStatus.Cancelled => "cancelled",
                _ => "outcomeUnknown",
            });
        }
        catch
        {
            // After provider entry an exception is not a denial verdict.
            return new("outcomeUnknown");
        }
    }

    private static bool Text(Dictionary<string, JsonElement> fields, string key, out string value)
    {
        value = "";
        if (!fields.TryGetValue(key, out var field) || field.ValueKind != JsonValueKind.String) return false;
        value = field.GetString()!;
        return true;
    }

    private static bool Integer(Dictionary<string, JsonElement> fields, string key, int min, int max, out int value)
    {
        value = 0;
        return fields.TryGetValue(key, out var field) && field.ValueKind == JsonValueKind.Number &&
            field.TryGetInt32(out value) && value >= min && value <= max;
    }

    private static bool TryKind(string name, out SemanticActionKind kind)
    {
        kind = name switch
        {
            "invoke" => SemanticActionKind.Invoke,
            "setValue" => SemanticActionKind.SetValue,
            "focus" => SemanticActionKind.Focus,
            "select" => SemanticActionKind.Select,
            "toggle" => SemanticActionKind.Toggle,
            "expand" => SemanticActionKind.Expand,
            "collapse" => SemanticActionKind.Collapse,
            "scrollIntoView" => SemanticActionKind.ScrollIntoView,
            _ => (SemanticActionKind)(-1),
        };
        return Enum.IsDefined(kind);
    }
}
