using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using EuroFactotum.Core.Crypto;

namespace EuroFactotum.Core.Credentials;

/// <summary>
/// A claim that can either be selectively disclosable or always visible in the
/// SD-JWT payload.
/// </summary>
public sealed class SdJwtClaim
{
    private SdJwtClaim(string name, JsonElement value, bool disclosable)
    {
        Name = name;
        Value = value;
        Disclosable = disclosable;
    }

    /// <summary>Claim name.</summary>
    public string Name { get; }

    /// <summary>Claim value.</summary>
    public JsonElement Value { get; }

    /// <summary>True when the claim is hidden behind an <c>_sd</c> digest.</summary>
    public bool Disclosable { get; }

    /// <summary>Creates a selectively disclosable claim.</summary>
    public static SdJwtClaim Disclosed(string name, object? value) =>
        Create(name, value, disclosable: true);

    /// <summary>Creates an always-visible claim.</summary>
    public static SdJwtClaim Public(string name, object? value) =>
        Create(name, value, disclosable: false);

    /// <summary>Creates a claim from an existing JSON element.</summary>
    public static SdJwtClaim FromJson(string name, JsonElement value, bool disclosable = true)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("Claim name must not be empty.", nameof(name));
        }

        return new SdJwtClaim(name, value.Clone(), disclosable);
    }

    private static SdJwtClaim Create(string name, object? value, bool disclosable)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("Claim name must not be empty.", nameof(name));
        }

        var element = value is JsonElement json
            ? json.Clone()
            : JsonSerializer.SerializeToElement(value);
        return new SdJwtClaim(name, element, disclosable);
    }
}

/// <summary>
/// An RFC 9901 salted disclosure: <c>[salt, claim_name, claim_value]</c>
/// encoded as base64url JSON.
/// </summary>
public sealed class SdJwtDisclosure
{
    private SdJwtDisclosure(string saltBase64Url, string name, JsonElement value, string encoded)
    {
        SaltBase64Url = saltBase64Url;
        Name = name;
        Value = value;
        Encoded = encoded;
        Digest = Base64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(encoded)));
    }

    /// <summary>Base64url salt (at least 128 bits).</summary>
    public string SaltBase64Url { get; }

    /// <summary>Disclosed claim name.</summary>
    public string Name { get; }

    /// <summary>Disclosed claim value.</summary>
    public JsonElement Value { get; }

    /// <summary>The base64url encoded <c>[salt, name, value]</c> array.</summary>
    public string Encoded { get; }

    /// <summary>base64url(SHA-256(ASCII(Encoded))) — the value placed in <c>_sd</c>.</summary>
    public string Digest { get; }

    /// <summary>Creates a disclosure with a fresh 128-bit salt.</summary>
    public static SdJwtDisclosure Create(string name, object? value)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("Claim name must not be empty.", nameof(name));
        }

        var salt = RandomNumberGenerator.GetBytes(16);
        var element = value is JsonElement json
            ? json.Clone()
            : JsonSerializer.SerializeToElement(value);
        return Create(name, salt, element);
    }

    /// <summary>Parses a base64url encoded disclosure.</summary>
    public static SdJwtDisclosure Parse(string encoded)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(encoded);

        var bytes = Base64Url.Decode(encoded);
        using var document = JsonDocument.Parse(bytes);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Array || root.GetArrayLength() != 3)
        {
            throw new FormatException("A disclosure must be a three-element JSON array.");
        }

        var salt = root[0].GetString()
            ?? throw new FormatException("Disclosure salt must be a string.");
        var name = root[1].GetString()
            ?? throw new FormatException("Disclosure claim name must be a string.");
        if (name.Length == 0)
        {
            throw new FormatException("Disclosure claim name must not be empty.");
        }

        // RFC 9901 requires a salt of at least 128 bits.
        if (Base64Url.Decode(salt).Length < 16)
        {
            throw new FormatException("Disclosure salt must be at least 128 bits.");
        }

        return new SdJwtDisclosure(salt, name, root[2].Clone(), encoded);
    }

    internal static SdJwtDisclosure Create(string name, byte[] salt, JsonElement value)
    {
        var array = new object?[]
        {
            Base64Url.Encode(salt),
            name,
            value,
        };
        var encoded = Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(array));
        return new SdJwtDisclosure(Base64Url.Encode(salt), name, value, encoded);
    }
}

/// <summary>An issued SD-JWT plus its complete set of disclosures.</summary>
public sealed class SdJwtIssued
{
    internal SdJwtIssued(string jwt, IReadOnlyList<SdJwtDisclosure> disclosures)
    {
        Jwt = jwt;
        Disclosures = disclosures;
    }

    /// <summary>The compact JWT (<c>header.payload.signature</c>) without disclosures.</summary>
    public string Jwt { get; }

    /// <summary>All disclosures created by the issuer.</summary>
    public IReadOnlyList<SdJwtDisclosure> Disclosures { get; }

    /// <summary>Serializes the issuer's complete SD-JWT (<c>jwt~disc~...~</c>).</summary>
    public string Serialize()
    {
        var sb = new StringBuilder(Jwt);
        sb.Append('~');
        foreach (var disclosure in Disclosures)
        {
            sb.Append(disclosure.Encoded);
            sb.Append('~');
        }

        return sb.ToString();
    }

    /// <inheritdoc />
    public override string ToString() => Serialize();
}

/// <summary>A holder presentation revealing only a chosen subset of claims.</summary>
public sealed class SdJwtPresentation
{
    internal SdJwtPresentation(string serialized, IReadOnlyList<string> revealedClaims)
    {
        Serialized = serialized;
        RevealedClaims = revealedClaims;
    }

    /// <summary>The SD-JWT presentation string.</summary>
    public string Serialized { get; }

    /// <summary>Names of the claims that were revealed.</summary>
    public IReadOnlyList<string> RevealedClaims { get; }

    /// <inheritdoc />
    public override string ToString() => Serialized;
}

/// <summary>Result of verifying an SD-JWT presentation.</summary>
public sealed class SdJwtVerificationResult
{
    private SdJwtVerificationResult(
        bool isValid,
        string? error,
        IReadOnlyDictionary<string, JsonElement> verifiedClaims,
        IReadOnlyDictionary<string, JsonElement> payloadClaims,
        IReadOnlyList<string> revealedClaimNames)
    {
        IsValid = isValid;
        Error = error;
        VerifiedClaims = verifiedClaims;
        PayloadClaims = payloadClaims;
        RevealedClaimNames = revealedClaimNames;
    }

    /// <summary>True when the issuer signature and every disclosure digest are valid.</summary>
    public bool IsValid { get; }

    /// <summary>Human-readable failure reason, or <see langword="null"/>.</summary>
    public string? Error { get; }

    /// <summary>Only the disclosed claims that actually verified.</summary>
    public IReadOnlyDictionary<string, JsonElement> VerifiedClaims { get; }

    /// <summary>Always-visible payload claims (excluding SD-JWT bookkeeping).</summary>
    public IReadOnlyDictionary<string, JsonElement> PayloadClaims { get; }

    /// <summary>Names of the claims that were disclosed.</summary>
    public IReadOnlyList<string> RevealedClaimNames { get; }

    internal static SdJwtVerificationResult Success(
        IReadOnlyDictionary<string, JsonElement> verifiedClaims,
        IReadOnlyDictionary<string, JsonElement> payloadClaims,
        IReadOnlyList<string> revealedClaimNames) =>
        new(true, null, verifiedClaims, payloadClaims, revealedClaimNames);

    internal static SdJwtVerificationResult Failure(string error) =>
        new(
            false,
            error,
            new Dictionary<string, JsonElement>(),
            new Dictionary<string, JsonElement>(),
            Array.Empty<string>());
}

/// <summary>
/// eIDAS 2.0 style SD-JWT (RFC 9901) issuance, selective disclosure and
/// verification. Issuer signatures are hybrid <b>Ed25519 + ML-DSA-65</b>.
/// </summary>
public static class SdJwtWallet
{
    /// <summary>The hybrid JOSE algorithm identifier used in SD-JWT headers.</summary>
    public const string Algorithm = "Ed25519+ML-DSA-65";

    /// <summary>The selective-disclosure digest algorithm.</summary>
    public const string SdAlg = "sha-256";

    private static readonly HashSet<string> ReservedClaims = new(StringComparer.Ordinal)
    {
        "iss", "sub", "aud", "iat", "nbf", "exp", "jti", "_sd", "_sd_alg", "cnf", "status",
    };

    /// <summary>
    /// Issues an SD-JWT. Claims marked <see cref="SdJwtClaim.Disclosable"/> are
    /// salted, hashed into <c>_sd</c>, and never appear in the signed payload.
    /// </summary>
    public static SdJwtIssued Issue(
        HybridIdentity issuer,
        string issuerId,
        string subjectId,
        IEnumerable<SdJwtClaim> claims,
        DateTimeOffset? issuedAt = null,
        DateTimeOffset? expires = null)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        ArgumentException.ThrowIfNullOrWhiteSpace(issuerId);
        ArgumentException.ThrowIfNullOrWhiteSpace(subjectId);
        ArgumentNullException.ThrowIfNull(claims);

        var issued = issuedAt ?? DateTimeOffset.UtcNow;
        var expiry = expires ?? issued.AddHours(1);

        var payload = new Dictionary<string, object?>
        {
            ["iss"] = issuerId,
            ["sub"] = subjectId,
            ["iat"] = issued.ToUnixTimeSeconds(),
            ["exp"] = expiry.ToUnixTimeSeconds(),
            ["_sd_alg"] = SdAlg,
        };

        var digests = new List<string>();
        var disclosures = new List<SdJwtDisclosure>();
        var names = new HashSet<string>(StringComparer.Ordinal);

        foreach (var claim in claims)
        {
            if (ReservedClaims.Contains(claim.Name))
            {
                throw new ArgumentException($"Claim name '{claim.Name}' is reserved.", nameof(claims));
            }

            if (!names.Add(claim.Name))
            {
                throw new ArgumentException($"Duplicate claim '{claim.Name}'.", nameof(claims));
            }

            if (claim.Disclosable)
            {
                var disclosure = SdJwtDisclosure.Create(claim.Name, claim.Value);
                disclosures.Add(disclosure);
                digests.Add(disclosure.Digest);
            }
            else
            {
                payload[claim.Name] = claim.Value;
            }
        }

        payload["_sd"] = digests;

        var header = new Dictionary<string, object>
        {
            ["alg"] = Algorithm,
            ["typ"] = "sd+jwt",
            ["kid"] = issuerId + "#key-1",
        };

        var jwt = CreateJwt(header, payload, issuer);
        return new SdJwtIssued(jwt, disclosures);
    }

    /// <summary>
    /// Builds a presentation revealing only <paramref name="reveal"/>.
    /// Hidden disclosures are omitted entirely, so their names and values
    /// never occur in the serialized output.
    /// </summary>
    public static SdJwtPresentation Present(SdJwtIssued issued, IEnumerable<string> reveal)
    {
        ArgumentNullException.ThrowIfNull(issued);
        ArgumentNullException.ThrowIfNull(reveal);

        var requested = new HashSet<string>(reveal, StringComparer.Ordinal);
        var available = issued.Disclosures.ToDictionary(d => d.Name, StringComparer.Ordinal);

        foreach (var name in requested)
        {
            if (!available.ContainsKey(name))
            {
                throw new ArgumentException(
                    $"Claim '{name}' is not selectively disclosable in this credential.",
                    nameof(reveal));
            }
        }

        var selected = issued.Disclosures
            .Where(disclosure => requested.Contains(disclosure.Name))
            .ToList();

        var sb = new StringBuilder(issued.Jwt);
        sb.Append('~');
        foreach (var disclosure in selected)
        {
            sb.Append(disclosure.Encoded);
            sb.Append('~');
        }

        return new SdJwtPresentation(
            sb.ToString(),
            selected.Select(d => d.Name).ToArray());
    }

    /// <summary>
    /// Verifies the issuer's hybrid PQ signature and every disclosed claim
    /// digest. Only claims that pass both checks are returned.
    /// </summary>
    public static SdJwtVerificationResult VerifyPresentation(
        string presentation,
        HybridPublicKey issuerPublicKey)
    {
        if (string.IsNullOrWhiteSpace(presentation))
        {
            return SdJwtVerificationResult.Failure("Presentation is empty.");
        }

        if (issuerPublicKey is null)
        {
            return SdJwtVerificationResult.Failure("Issuer public key is required.");
        }

        try
        {
            var segments = presentation.Split('~');
            var jwt = segments[0];
            var jwtParts = jwt.Split('.');
            if (jwtParts.Length != 3)
            {
                return SdJwtVerificationResult.Failure("JWT must have three segments.");
            }

            var headerJson = Base64Url.Decode(jwtParts[0]);
            var payloadJson = Base64Url.Decode(jwtParts[1]);
            var signatureBytes = Base64Url.Decode(jwtParts[2]);

            using (var headerDocument = JsonDocument.Parse(headerJson))
            {
                var alg = headerDocument.RootElement.TryGetProperty("alg", out var algElement)
                    ? algElement.GetString()
                    : null;
                if (!string.Equals(alg, Algorithm, StringComparison.Ordinal))
                {
                    return SdJwtVerificationResult.Failure(
                        $"Unsupported SD-JWT algorithm '{alg}'.");
                }
            }

            var signingInput = Encoding.ASCII.GetBytes(jwtParts[0] + "." + jwtParts[1]);
            HybridSignature signature;
            try
            {
                signature = HybridSignature.FromBytes(signatureBytes);
            }
            catch (FormatException)
            {
                return SdJwtVerificationResult.Failure("Malformed hybrid signature.");
            }

            if (!HybridIdentity.Verify(issuerPublicKey, signingInput, signature))
            {
                return SdJwtVerificationResult.Failure(
                    "Issuer hybrid Ed25519 + ML-DSA-65 signature did not verify.");
            }

            using var payloadDocument = JsonDocument.Parse(payloadJson);
            var payloadRoot = payloadDocument.RootElement;

            if (!payloadRoot.TryGetProperty("_sd_alg", out var sdAlgElement) ||
                !string.Equals(sdAlgElement.GetString(), SdAlg, StringComparison.Ordinal))
            {
                return SdJwtVerificationResult.Failure("Missing or unsupported '_sd_alg'.");
            }

            if (!payloadRoot.TryGetProperty("_sd", out var sdElement) ||
                sdElement.ValueKind != JsonValueKind.Array)
            {
                return SdJwtVerificationResult.Failure("Missing '_sd' digest array.");
            }

            var expectedDigests = new HashSet<string>(StringComparer.Ordinal);
            foreach (var digest in sdElement.EnumerateArray())
            {
                var value = digest.GetString();
                if (string.IsNullOrEmpty(value))
                {
                    return SdJwtVerificationResult.Failure("Malformed digest in '_sd'.");
                }

                expectedDigests.Add(value);
            }

            if (payloadRoot.TryGetProperty("exp", out var expElement) &&
                expElement.TryGetInt64(out var exp))
            {
                if (DateTimeOffset.UtcNow.ToUnixTimeSeconds() > exp)
                {
                    return SdJwtVerificationResult.Failure("Credential has expired.");
                }
            }

            var verifiedClaims = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            var revealedNames = new List<string>();

            for (var i = 1; i < segments.Length; i++)
            {
                var encoded = segments[i];
                if (encoded.Length == 0)
                {
                    // Trailing '~' separator.
                    continue;
                }

                SdJwtDisclosure disclosure;
                try
                {
                    disclosure = SdJwtDisclosure.Parse(encoded);
                }
                catch (Exception ex) when (ex is FormatException or JsonException or ArgumentException)
                {
                    return SdJwtVerificationResult.Failure("Malformed disclosure.");
                }

                if (!expectedDigests.Remove(disclosure.Digest))
                {
                    return SdJwtVerificationResult.Failure(
                        $"Disclosure for '{disclosure.Name}' does not match any '_sd' digest.");
                }

                if (verifiedClaims.ContainsKey(disclosure.Name) ||
                    payloadRoot.TryGetProperty(disclosure.Name, out _))
                {
                    return SdJwtVerificationResult.Failure(
                        $"Duplicate or conflicting claim '{disclosure.Name}'.");
                }

                verifiedClaims[disclosure.Name] = disclosure.Value.Clone();
                revealedNames.Add(disclosure.Name);
            }

            var payloadClaims = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var property in payloadRoot.EnumerateObject())
            {
                if (property.Name is "_sd" or "_sd_alg")
                {
                    continue;
                }

                payloadClaims[property.Name] = property.Value.Clone();
            }

            return SdJwtVerificationResult.Success(
                verifiedClaims,
                payloadClaims,
                revealedNames);
        }
        catch (Exception ex) when (ex is FormatException or JsonException or ArgumentException)
        {
            return SdJwtVerificationResult.Failure("Malformed presentation: " + ex.Message);
        }
    }

    private static string CreateJwt(
        IReadOnlyDictionary<string, object> header,
        IReadOnlyDictionary<string, object?> payload,
        HybridIdentity issuer)
    {
        var headerSegment = Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(header));
        var payloadSegment = Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(payload));
        var signingInput = Encoding.ASCII.GetBytes(headerSegment + "." + payloadSegment);
        var signature = issuer.Sign(signingInput);
        return headerSegment + "." + payloadSegment + "." + Base64Url.Encode(signature.ToBytes());
    }
}
