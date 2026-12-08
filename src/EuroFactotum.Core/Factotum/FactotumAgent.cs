using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using EuroFactotum.Core.Credentials;
using EuroFactotum.Core.Crypto;
using EuroFactotum.Core.Did;

namespace EuroFactotum.Core.Factotum;

/// <summary>
/// A Plan 9 Factotum-style isolated capability agent. Sandboxed applications
/// talk to it through a tiny virtual filesystem; private key material is never
/// part of that filesystem.
/// </summary>
/// <remarks>
/// <para>The mount table is:</para>
/// <list type="table">
///   <item><term>/did</term><description>read-only W3C DID document (JSON)</description></item>
///   <item><term>/handles</term><description>read-only bound social handles (JSON)</description></item>
///   <item><term>/sign</term><description>write a signing request, read the hybrid signature</description></item>
///   <item><term>/present</term><description>write a disclosure request, read the SD-JWT presentation</description></item>
///   <item><term>/trace</term><description>read-only audit log of every capability request</description></item>
/// </list>
/// </remarks>
public sealed class FactotumAgent
{
    private readonly object _gate = new();
    private readonly HybridIdentity _identity;
    private readonly DidDocument _didDocument;
    private readonly SdJwtIssued? _credential;
    private readonly List<string> _handles;
    private readonly List<FactotumTraceEntry> _trace = new();

    private string? _signResultJson;
    private string? _presentation;
    private long _sequence;
    private long _version;

    /// <summary>Creates a Factotum capability agent.</summary>
    public FactotumAgent(
        string name,
        HybridIdentity identity,
        DidDocument didDocument,
        SdJwtIssued? credential = null,
        IEnumerable<string>? handles = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(didDocument);
        if (string.IsNullOrWhiteSpace(didDocument.Id))
        {
            throw new ArgumentException("DID document must have an id.", nameof(didDocument));
        }

        Name = name;
        _identity = identity;
        _didDocument = didDocument;
        _credential = credential;
        _handles = handles is null
            ? new List<string>(didDocument.AlsoKnownAs)
            : handles.Where(h => !string.IsNullOrWhiteSpace(h)).Distinct(StringComparer.Ordinal).ToList();

        if (_handles.Count == 0)
        {
            _handles.Add(didDocument.Id);
        }
    }

    /// <summary>Agent / principal name.</summary>
    public string Name { get; }

    /// <summary>The agent's DID.</summary>
    public string Did => _didDocument.Id;

    /// <summary>Read-only audit trail of all capability requests.</summary>
    public IReadOnlyList<FactotumTraceEntry> Trace
    {
        get
        {
            lock (_gate)
            {
                return _trace.ToArray();
            }
        }
    }

    /// <summary>Reads a capability file. Private key paths never resolve.</summary>
    public FactotumEntry Read(string path, string caller = "sandbox")
    {
        ArgumentNullException.ThrowIfNull(path);
        lock (_gate)
        {
            try
            {
                var normalized = Normalize(path);
                RejectPrivatePath(normalized);

                switch (normalized)
                {
                    case "/":
                        throw new FactotumException(
                            FactotumError.IsDirectory,
                            "'/' is a directory; use List().");

                    case "/did":
                        var did = new FactotumEntry(normalized, _didDocument.ToJson(), false, _version);
                        Audit("read", normalized, caller, true, "did-document");
                        return did;

                    case "/handles":
                        var handles = new FactotumEntry(
                            normalized,
                            JsonSerializer.Serialize(new Dictionary<string, object>
                            {
                                ["handles"] = _handles,
                            }),
                            false,
                            _version);
                        Audit("read", normalized, caller, true, "handles");
                        return handles;

                    case "/sign":
                        var sign = new FactotumEntry(normalized, _signResultJson ?? string.Empty, false, _version);
                        Audit("read", normalized, caller, true, _signResultJson is null ? "empty" : "signature");
                        return sign;

                    case "/present":
                        var present = new FactotumEntry(normalized, _presentation ?? string.Empty, false, _version);
                        Audit("read", normalized, caller, true, _presentation is null ? "empty" : "presentation");
                        return present;

                    case "/trace":
                        Audit("read", normalized, caller, true, "trace");
                        var trace = new FactotumEntry(normalized, TraceJson(), false, _version);
                        return trace;

                    default:
                        throw new FactotumException(
                            FactotumError.NotFound,
                            $"No such capability file: '{normalized}'.");
                }
            }
            catch (FactotumException ex)
            {
                Audit("read", path, caller, false, ex.Code + ": " + ex.Message);
                throw;
            }
        }
    }

    /// <summary>
    /// Writes a capability request to <c>/sign</c> or <c>/present</c>.
    /// </summary>
    public FactotumEntry Write(string path, string content, string caller = "sandbox")
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(content);
        lock (_gate)
        {
            try
            {
                var normalized = Normalize(path);
                RejectPrivatePath(normalized);

                switch (normalized)
                {
                    case "/sign":
                        WriteSignRequest(content);
                        _version++;
                        Audit("write", normalized, caller, true, "hybrid-signature");
                        return new FactotumEntry(normalized, _signResultJson!, false, _version);

                    case "/present":
                        WritePresentRequest(content);
                        _version++;
                        Audit("write", normalized, caller, true, "sd-jwt-presentation");
                        return new FactotumEntry(normalized, _presentation!, false, _version);

                    case "/did":
                    case "/handles":
                    case "/trace":
                        throw new FactotumException(
                            FactotumError.ReadOnly,
                            $"'{normalized}' is read-only.");

                    case "/":
                        throw new FactotumException(
                            FactotumError.IsDirectory,
                            "'/' is a directory.");

                    default:
                        throw new FactotumException(
                            FactotumError.NotFound,
                            $"No such capability file: '{normalized}'.");
                }
            }
            catch (FactotumException ex)
            {
                Audit("write", path, caller, false, ex.Code + ": " + ex.Message);
                throw;
            }
        }
    }

    /// <summary>Lists the virtual filesystem, one level at a time.</summary>
    public IReadOnlyList<FactotumEntry> List(string path = "/", string caller = "sandbox")
    {
        ArgumentNullException.ThrowIfNull(path);
        lock (_gate)
        {
            try
            {
                var normalized = Normalize(path);
                RejectPrivatePath(normalized);

                if (normalized != "/")
                {
                    throw new FactotumException(
                        FactotumError.IsNotDirectory,
                        $"'{normalized}' is not a directory.");
                }

                var entries = new[]
                {
                    new FactotumEntry("/did", null, false, _version),
                    new FactotumEntry("/handles", null, false, _version),
                    new FactotumEntry("/sign", null, false, _version),
                    new FactotumEntry("/present", null, false, _version),
                    new FactotumEntry("/trace", null, false, _version),
                };

                Audit("list", normalized, caller, true, $"{entries.Length} entries");
                return entries;
            }
            catch (FactotumException ex)
            {
                Audit("list", path, caller, false, ex.Code + ": " + ex.Message);
                throw;
            }
        }
    }

    /// <summary>Serializes the audit log as JSON.</summary>
    public string TraceJson()
    {
        lock (_gate)
        {
            var payload = new Dictionary<string, object>
            {
                ["entries"] = _trace,
                ["privateKeysExposed"] = false,
            };
            return JsonSerializer.Serialize(payload);
        }
    }

    private void WriteSignRequest(string content)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(content);
        }
        catch (JsonException)
        {
            throw new FactotumException(FactotumError.InvalidRequest, "Sign request is not valid JSON.");
        }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("protocol", out var protocolElement) ||
                !root.TryGetProperty("payload", out var payloadElement))
            {
                throw new FactotumException(
                    FactotumError.InvalidRequest,
                    "Sign request requires 'protocol' and 'payload'.");
            }

            var protocol = protocolElement.GetString();
            if (protocol is not ("activitypub" or "atproto" or "matrix"))
            {
                throw new FactotumException(
                    FactotumError.InvalidRequest,
                    "'protocol' must be activitypub, atproto or matrix.");
            }

            if (payloadElement.ValueKind != JsonValueKind.String)
            {
                throw new FactotumException(FactotumError.InvalidRequest, "'payload' must be a string.");
            }

            var payloadText = payloadElement.GetString() ?? string.Empty;
            var encoding = root.TryGetProperty("payloadEncoding", out var encodingElement)
                ? encodingElement.GetString()
                : "utf8";

            byte[] payloadBytes;
            try
            {
                payloadBytes = encoding switch
                {
                    null or "utf8" => Encoding.UTF8.GetBytes(payloadText),
                    "base64url" => Base64Url.Decode(payloadText),
                    _ => throw new FactotumException(
                        FactotumError.InvalidRequest,
                        "'payloadEncoding' must be utf8 or base64url."),
                };
            }
            catch (FormatException)
            {
                throw new FactotumException(
                    FactotumError.InvalidRequest,
                    "'payload' is not valid base64url.");
            }

            // Bind the protocol into the signed message so a signature cannot
            // be replayed on a different social protocol.
            var signed = Combine(Encoding.UTF8.GetBytes(protocol + "\0"), payloadBytes);
            var signature = _identity.Sign(signed);

            _signResultJson = JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["protocol"] = protocol,
                ["algorithm"] = "Ed25519+ML-DSA-65",
                ["payloadSha256"] = Base64Url.Encode(SHA256.HashData(payloadBytes)),
                ["signedPayloadBase64Url"] = Base64Url.Encode(signed),
                ["signature"] = new Dictionary<string, string>
                {
                    ["ed25519"] = signature.Ed25519Base64Url,
                    ["mlDsa65"] = signature.MlDsa65Base64Url,
                },
            });
        }
    }

    private void WritePresentRequest(string content)
    {
        if (_credential is null)
        {
            throw new FactotumException(
                FactotumError.NoCredential,
                "This agent has no SD-JWT credential configured.");
        }

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(content);
        }
        catch (JsonException)
        {
            throw new FactotumException(
                FactotumError.InvalidRequest,
                "Presentation request is not valid JSON.");
        }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("reveal", out var revealElement) ||
                revealElement.ValueKind != JsonValueKind.Array)
            {
                throw new FactotumException(
                    FactotumError.InvalidRequest,
                    "Presentation request requires a 'reveal' array.");
            }

            var reveal = new List<string>();
            foreach (var item in revealElement.EnumerateArray())
            {
                var name = item.GetString();
                if (string.IsNullOrWhiteSpace(name))
                {
                    throw new FactotumException(
                        FactotumError.InvalidRequest,
                        "'reveal' entries must be non-empty strings.");
                }

                reveal.Add(name);
            }

            try
            {
                var presentation = SdJwtWallet.Present(_credential, reveal);
                _presentation = presentation.Serialized;
            }
            catch (ArgumentException ex)
            {
                throw new FactotumException(FactotumError.InvalidRequest, ex.Message);
            }
        }
    }

    private void Audit(string operation, string path, string caller, bool success, string detail)
    {
        _trace.Add(new FactotumTraceEntry(
            ++_sequence,
            DateTimeOffset.UtcNow,
            operation,
            path,
            string.IsNullOrWhiteSpace(caller) ? "sandbox" : caller,
            success,
            detail));
    }

    private static string Normalize(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new FactotumException(FactotumError.NotFound, "Path must not be empty.");
        }

        var trimmed = path.Trim();
        if (!trimmed.StartsWith('/'))
        {
            throw new FactotumException(FactotumError.NotFound, "Path must be absolute.");
        }

        if (trimmed.Length > 1)
        {
            trimmed = trimmed.TrimEnd('/');
        }

        return trimmed.Length == 0 ? "/" : trimmed;
    }

    private static void RejectPrivatePath(string path)
    {
        var lower = path.ToLowerInvariant();
        if (lower.Contains("private", StringComparison.Ordinal) ||
            lower.Contains("seed", StringComparison.Ordinal) ||
            lower.Contains("secret", StringComparison.Ordinal))
        {
            throw new FactotumException(
                FactotumError.NotFound,
                $"'{path}' does not exist; private key material is never exported.");
        }
    }

    private static byte[] Combine(byte[] first, byte[] second)
    {
        var combined = new byte[first.Length + second.Length];
        Buffer.BlockCopy(first, 0, combined, 0, first.Length);
        Buffer.BlockCopy(second, 0, combined, first.Length, second.Length);
        return combined;
    }
}

/// <summary>A file or directory entry in the Factotum virtual filesystem.</summary>
public sealed record FactotumEntry(
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("content")] string? Content,
    [property: JsonPropertyName("isDirectory")] bool IsDirectory,
    [property: JsonPropertyName("version")] long Version);

/// <summary>One audited capability request.</summary>
public sealed record FactotumTraceEntry(
    [property: JsonPropertyName("seq")] long Sequence,
    [property: JsonPropertyName("time")] DateTimeOffset Timestamp,
    [property: JsonPropertyName("operation")] string Operation,
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("caller")] string Caller,
    [property: JsonPropertyName("success")] bool Success,
    [property: JsonPropertyName("detail")] string Detail);

/// <summary>Stable error codes raised by <see cref="FactotumAgent"/>.</summary>
public static class FactotumError
{
    /// <summary>The requested capability file does not exist.</summary>
    public const string NotFound = "not_found";

    /// <summary>The operation is not permitted on this file.</summary>
    public const string ReadOnly = "read_only";

    /// <summary>The path refers to a directory.</summary>
    public const string IsDirectory = "is_directory";

    /// <summary>The path does not refer to a directory.</summary>
    public const string IsNotDirectory = "is_not_directory";

    /// <summary>The request JSON is malformed or incomplete.</summary>
    public const string InvalidRequest = "invalid_request";

    /// <summary>No SD-JWT credential is configured for this agent.</summary>
    public const string NoCredential = "no_credential";
}

/// <summary>Exception raised when a Factotum capability request is refused.</summary>
public sealed class FactotumException : Exception
{
    /// <summary>Creates an exception with a stable <see cref="Code"/>.</summary>
    public FactotumException(string code, string message)
        : base(message)
    {
        Code = code;
    }

    /// <summary>Stable machine-readable error code.</summary>
    public string Code { get; }
}
