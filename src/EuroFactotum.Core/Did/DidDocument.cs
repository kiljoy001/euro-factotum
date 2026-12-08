using System.Net;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using EuroFactotum.Core.Crypto;

namespace EuroFactotum.Core.Did;

/// <summary>
/// A W3C DID Core document for EuroFactotum identities. Supports
/// <c>did:9mint</c>, <c>did:web</c> and <c>did:key</c> identifiers, hybrid
/// Ed25519 + ML-DSA-65 verification methods, cross-protocol
/// <see cref="AlsoKnownAs"/> bindings, and dual-homed HTTPS / Yggdrasil
/// (<c>200::/7</c>) service endpoints.
/// </summary>
public sealed class DidDocument
{
    /// <summary>The W3C DID Core JSON-LD context.</summary>
    public const string DidContext = "https://www.w3.org/ns/did/v1";

    /// <summary>The JSON Web Signature 2020 security context.</summary>
    public const string JwsContext = "https://w3id.org/security/suites/jws-2020/v1";

    /// <summary>The service type used for Factotum agent endpoints.</summary>
    public const string AgentServiceType = "EuroFactotumAgent";

    /// <summary>The DID subject identifier.</summary>
    [JsonPropertyName("id")]
    public required string Id { get; init; }

    /// <summary>JSON-LD context(s).</summary>
    [JsonPropertyName("@context")]
    public List<object> Context { get; init; } = new() { DidContext, JwsContext };

    /// <summary>Cross-protocol bindings (ActivityPub, ATProto, Matrix, ...).</summary>
    [JsonPropertyName("alsoKnownAs")]
    public List<string> AlsoKnownAs { get; init; } = new();

    /// <summary>Verification methods, including the hybrid Ed25519 and ML-DSA-65 keys.</summary>
    [JsonPropertyName("verificationMethod")]
    public List<DidVerificationMethod> VerificationMethod { get; init; } = new();

    /// <summary>Verification method ids usable for authentication.</summary>
    [JsonPropertyName("authentication")]
    public List<string> Authentication { get; init; } = new();

    /// <summary>Verification method ids usable for assertions / credentials.</summary>
    [JsonPropertyName("assertionMethod")]
    public List<string> AssertionMethod { get; init; } = new();

    /// <summary>Service endpoints (HTTPS and Yggdrasil mesh).</summary>
    [JsonPropertyName("service")]
    public List<DidService> Service { get; init; } = new();

    /// <summary>Serializes this document to <c>application/did+json</c>.</summary>
    public string ToJson(bool indented = true) => JsonSerializer.Serialize(this, JsonOptions(indented));

    /// <summary>Parses a DID document and verifies that it has an <c>id</c>.</summary>
    public static DidDocument FromJson(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        DidDocument? document;
        try
        {
            document = JsonSerializer.Deserialize<DidDocument>(json, JsonOptions(false));
        }
        catch (JsonException ex)
        {
            throw new FormatException("DID document is not valid JSON.", ex);
        }

        if (document is null || string.IsNullOrWhiteSpace(document.Id))
        {
            throw new FormatException("DID document is missing the 'id' property.");
        }

        return document;
    }

    /// <summary>
    /// Produces RFC 8785-style canonical JSON: object keys sorted ordinally,
    /// no insignificant whitespace. This is the byte sequence that is signed.
    /// </summary>
    public string CanonicalJson() => JsonCanonicalizer.Serialize(this);

    /// <summary>Canonical UTF-8 bytes for signing.</summary>
    public byte[] CanonicalBytes() => Encoding.UTF8.GetBytes(CanonicalJson());

    /// <summary>Signs the canonical document with a hybrid PQ signature.</summary>
    public HybridSignature SignCanonical(HybridIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        return identity.Sign(CanonicalBytes());
    }

    /// <summary>Verifies a canonical document signature.</summary>
    public bool VerifyCanonical(HybridPublicKey publicKey, HybridSignature signature) =>
        HybridIdentity.Verify(publicKey, CanonicalBytes(), signature);

    /// <summary>Starts a <c>did:9mint:&lt;fingerprint&gt;</c> document.</summary>
    public static DidDocumentBuilder ForNineMint(string fingerprint) =>
        DidDocumentBuilder.ForNineMint(fingerprint);

    /// <summary>Starts a <c>did:web:&lt;domain&gt;</c> document.</summary>
    public static DidDocumentBuilder ForWeb(string domain) => DidDocumentBuilder.ForWeb(domain);

    /// <summary>Starts a <c>did:key</c> document for a hybrid public key.</summary>
    public static DidDocumentBuilder ForKey(HybridPublicKey publicKey) =>
        DidDocumentBuilder.ForKey(publicKey);

    internal static string DidKeyFor(HybridPublicKey publicKey)
    {
        // Multicodec 0xed01 = ed25519-pub, multibase 'z' = base58btc.
        var ed = publicKey.Ed25519Bytes;
        var multicodec = new byte[2 + ed.Length];
        multicodec[0] = 0xed;
        multicodec[1] = 0x01;
        Buffer.BlockCopy(ed, 0, multicodec, 2, ed.Length);
        return "did:key:z" + Base58.Encode(multicodec);
    }

    internal static JsonSerializerOptions JsonOptions(bool indented) => new()
    {
        WriteIndented = indented,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };
}

/// <summary>A W3C verification method.</summary>
public sealed class DidVerificationMethod
{
    /// <summary>Full verification method id, e.g. <c>did:9mint:...#key-1</c>.</summary>
    [JsonPropertyName("id")]
    public required string Id { get; init; }

    /// <summary>Verification method type.</summary>
    [JsonPropertyName("type")]
    public string Type { get; init; } = "JsonWebKey2020";

    /// <summary>The DID that controls this key.</summary>
    [JsonPropertyName("controller")]
    public required string Controller { get; init; }

    /// <summary>JWK representation of the public key.</summary>
    [JsonPropertyName("publicKeyJwk")]
    public Dictionary<string, string>? PublicKeyJwk { get; init; }
}

/// <summary>A W3C DID service endpoint.</summary>
public sealed class DidService
{
    /// <summary>Service id, e.g. <c>did:9mint:...#https</c>.</summary>
    [JsonPropertyName("id")]
    public required string Id { get; init; }

    /// <summary>Service type.</summary>
    [JsonPropertyName("type")]
    public string Type { get; init; } = DidDocument.AgentServiceType;

    /// <summary>Absolute endpoint URI.</summary>
    [JsonPropertyName("serviceEndpoint")]
    public required string ServiceEndpoint { get; init; }
}

/// <summary>Fluent builder for <see cref="DidDocument"/>.</summary>
public sealed class DidDocumentBuilder
{
    private readonly string _id;
    private readonly List<object> _context = new() { DidDocument.DidContext, DidDocument.JwsContext };
    private readonly List<string> _alsoKnownAs = new();
    private readonly List<DidVerificationMethod> _verificationMethods = new();
    private readonly List<string> _authentication = new();
    private readonly List<string> _assertionMethod = new();
    private readonly List<DidService> _services = new();

    private DidDocumentBuilder(string id)
    {
        _id = id;
    }

    /// <summary>Starts a <c>did:9mint:&lt;fingerprint&gt;</c> document.</summary>
    public static DidDocumentBuilder ForNineMint(string fingerprint)
    {
        RequireMethodSpecificId(fingerprint, nameof(fingerprint));
        return new DidDocumentBuilder("did:9mint:" + fingerprint);
    }

    /// <summary>Starts a <c>did:web:&lt;domain&gt;</c> document.</summary>
    public static DidDocumentBuilder ForWeb(string domain)
    {
        RequireMethodSpecificId(domain, nameof(domain));
        if (domain.Contains("://", StringComparison.Ordinal))
        {
            throw new ArgumentException("did:web expects a domain, not a URL.", nameof(domain));
        }

        return new DidDocumentBuilder("did:web:" + domain);
    }

    /// <summary>Starts a <c>did:key</c> document for a hybrid public key.</summary>
    public static DidDocumentBuilder ForKey(HybridPublicKey publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        return new DidDocumentBuilder(DidDocument.DidKeyFor(publicKey));
    }

    /// <summary>Adds both hybrid verification methods and marks them for authentication and assertions.</summary>
    public DidDocumentBuilder WithHybridKeys(HybridPublicKey publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);

        var edId = _id + "#key-1";
        var mlId = _id + "#key-2";

        _verificationMethods.Add(new DidVerificationMethod
        {
            Id = edId,
            Type = "JsonWebKey2020",
            Controller = _id,
            PublicKeyJwk = new Dictionary<string, string>
            {
                ["kty"] = "OKP",
                ["crv"] = "Ed25519",
                ["x"] = publicKey.Ed25519Base64Url,
            },
        });

        _verificationMethods.Add(new DidVerificationMethod
        {
            Id = mlId,
            Type = "JsonWebKey2020",
            Controller = _id,
            PublicKeyJwk = new Dictionary<string, string>
            {
                ["kty"] = "AKP",
                ["alg"] = "ML-DSA-65",
                ["pub"] = publicKey.MlDsa65Base64Url,
            },
        });

        AddUnique(_authentication, edId);
        AddUnique(_authentication, mlId);
        AddUnique(_assertionMethod, edId);
        AddUnique(_assertionMethod, mlId);
        return this;
    }

    /// <summary>Binds an ActivityPub handle such as <c>acct:alice@mastodon.eu</c>.</summary>
    public DidDocumentBuilder WithActivityPub(string handle)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(handle);
        var normalized = handle.StartsWith("acct:", StringComparison.Ordinal)
            ? handle
            : "acct:" + handle.TrimStart('@');
        AddUnique(_alsoKnownAs, normalized);
        return this;
    }

    /// <summary>Binds an ATProto / Eurosky identity such as <c>did:plc:abc123</c>.</summary>
    public DidDocumentBuilder WithAtProto(string did)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(did);
        var normalized = did.StartsWith("did:", StringComparison.Ordinal)
            ? did
            : "did:plc:" + did;
        AddUnique(_alsoKnownAs, normalized);
        return this;
    }

    /// <summary>Binds a Matrix id such as <c>@alice:matrix.eu</c>.</summary>
    public DidDocumentBuilder WithMatrix(string matrixId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(matrixId);
        var normalized = matrixId.StartsWith('@') ? matrixId : "@" + matrixId;
        AddUnique(_alsoKnownAs, normalized);
        return this;
    }

    /// <summary>Adds an arbitrary alsoKnownAs binding.</summary>
    public DidDocumentBuilder WithAlsoKnownAs(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        AddUnique(_alsoKnownAs, value);
        return this;
    }

    /// <summary>Adds an HTTPS service endpoint.</summary>
    public DidDocumentBuilder WithHttpsService(string endpoint)
    {
        var uri = RequireAbsoluteUri(endpoint);
        if (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp)
        {
            throw new ArgumentException("HTTPS service endpoint must use http or https.", nameof(endpoint));
        }

        AddService("#https", endpoint);
        return this;
    }

    /// <summary>
    /// Adds a Yggdrasil mesh service endpoint. The IPv6 host must fall inside
    /// the Yggdrasil <c>200::/7</c> prefix.
    /// </summary>
    public DidDocumentBuilder WithYggdrasilService(string endpoint)
    {
        var uri = RequireAbsoluteUri(endpoint);
        var host = uri.Host.Trim('[', ']');
        if (!IPAddress.TryParse(host, out var address) || !IsYggdrasilAddress(address))
        {
            throw new ArgumentException(
                "Yggdrasil endpoint host must be an IPv6 address in 200::/7.",
                nameof(endpoint));
        }

        AddService("#yggdrasil", endpoint);
        return this;
    }

    /// <summary>Adds a custom service endpoint.</summary>
    public DidDocumentBuilder WithService(string fragment, string type, string endpoint)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fragment);
        ArgumentException.ThrowIfNullOrWhiteSpace(type);
        RequireAbsoluteUri(endpoint);
        AddService(fragment.StartsWith('#') ? fragment : "#" + fragment, endpoint, type);
        return this;
    }

    /// <summary>Builds the immutable document.</summary>
    public DidDocument Build()
    {
        return new DidDocument
        {
            Id = _id,
            Context = new List<object>(_context),
            AlsoKnownAs = new List<string>(_alsoKnownAs),
            VerificationMethod = new List<DidVerificationMethod>(_verificationMethods),
            Authentication = new List<string>(_authentication),
            AssertionMethod = new List<string>(_assertionMethod),
            Service = new List<DidService>(_services),
        };
    }

    /// <summary>Returns true when the address is inside Yggdrasil's 200::/7 prefix.</summary>
    public static bool IsYggdrasilAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            return false;
        }

        var bytes = address.GetAddressBytes();
        return (bytes[0] & 0xFE) == 0x02;
    }

    private void AddService(string fragment, string endpoint, string type = DidDocument.AgentServiceType)
    {
        var id = _id + fragment;
        if (_services.Exists(service => string.Equals(service.Id, id, StringComparison.Ordinal)))
        {
            throw new InvalidOperationException($"Service '{id}' is already defined.");
        }

        _services.Add(new DidService
        {
            Id = id,
            Type = type,
            ServiceEndpoint = endpoint,
        });
    }

    private static Uri RequireAbsoluteUri(string endpoint)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(endpoint);
        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri))
        {
            throw new ArgumentException("Service endpoint must be an absolute URI.", nameof(endpoint));
        }

        return uri;
    }

    private static void RequireMethodSpecificId(string value, string parameterName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value, parameterName);
        foreach (var c in value)
        {
            if (!(char.IsLetterOrDigit(c) || c is '.' or '-' or '_' or '%' or ':' or '~' or '/'))
            {
                throw new ArgumentException(
                    $"Invalid DID method-specific id character '{c}'.",
                    parameterName);
            }
        }
    }

    private static void AddUnique(List<string> list, string value)
    {
        if (!list.Contains(value, StringComparer.Ordinal))
        {
            list.Add(value);
        }
    }
}

/// <summary>RFC 8785-style deterministic JSON canonicalization.</summary>
public static class JsonCanonicalizer
{
    /// <summary>Canonicalizes a JSON element (sorted object keys, no whitespace).</summary>
    public static string Serialize(JsonElement element)
    {
        var sb = new StringBuilder();
        Write(element, sb);
        return sb.ToString();
    }

    /// <summary>Canonicalizes an object by serializing it first.</summary>
    public static string Serialize<T>(T value)
    {
        using var document = JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(value));
        return Serialize(document.RootElement);
    }

    private static void Write(JsonElement element, StringBuilder sb)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                sb.Append('{');
                var firstProperty = true;
                foreach (var property in element.EnumerateObject()
                             .OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    if (!firstProperty)
                    {
                        sb.Append(',');
                    }

                    firstProperty = false;
                    sb.Append(JsonSerializer.Serialize(property.Name));
                    sb.Append(':');
                    Write(property.Value, sb);
                }

                sb.Append('}');
                break;

            case JsonValueKind.Array:
                sb.Append('[');
                var firstItem = true;
                foreach (var item in element.EnumerateArray())
                {
                    if (!firstItem)
                    {
                        sb.Append(',');
                    }

                    firstItem = false;
                    Write(item, sb);
                }

                sb.Append(']');
                break;

            case JsonValueKind.String:
                sb.Append(JsonSerializer.Serialize(element.GetString()));
                break;

            case JsonValueKind.Number:
            case JsonValueKind.True:
            case JsonValueKind.False:
            case JsonValueKind.Null:
                sb.Append(element.GetRawText());
                break;

            default:
                throw new FormatException($"Unsupported JSON value kind: {element.ValueKind}.");
        }
    }
}
