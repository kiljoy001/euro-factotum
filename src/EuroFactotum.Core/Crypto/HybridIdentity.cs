using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace EuroFactotum.Core.Crypto;

/// <summary>
/// BSI TR-02102 style hybrid post-quantum identity: <b>Ed25519 + ML-DSA-65</b>
/// for signatures and <b>X25519 + ML-KEM-768</b> for key encapsulation.
/// </summary>
/// <remarks>
/// A hybrid signature is only accepted when <em>both</em> the classical
/// (Ed25519) and the post-quantum (ML-DSA-65) signature verify. The two
/// primitives sign the same domain-separated message, so a compromise of one
/// primitive alone does not forge a signature.
/// </remarks>
public sealed class HybridIdentity
{
    internal static readonly byte[] SignatureDomain =
        Encoding.ASCII.GetBytes("EuroFactotum/HybridSignature/v1\0");

    private static readonly SecureRandom Random = new();

    private readonly Ed25519PrivateKeyParameters _ed25519Private;
    private readonly MLDsaPrivateKeyParameters _mlDsa65Private;

    private HybridIdentity(
        Ed25519PrivateKeyParameters ed25519Private,
        MLDsaPrivateKeyParameters mlDsa65Private)
    {
        _ed25519Private = ed25519Private;
        _mlDsa65Private = mlDsa65Private;
        PublicKey = new HybridPublicKey(
            ed25519Private.GeneratePublicKey().GetEncoded(),
            mlDsa65Private.GetPublicKeyEncoded());
    }

    /// <summary>The matching hybrid public key.</summary>
    public HybridPublicKey PublicKey { get; }

    /// <summary>Generates a fresh random hybrid identity.</summary>
    public static HybridIdentity Generate()
    {
        var master = new byte[32];
        Random.NextBytes(master);
        return FromSeed(master);
    }

    /// <summary>
    /// Deterministically derives an identity from a 32-byte master seed.
    /// The Ed25519 and ML-DSA-65 seeds are produced with independent
    /// SHA-256 domain separation.
    /// </summary>
    public static HybridIdentity FromSeed(ReadOnlySpan<byte> masterSeed)
    {
        if (masterSeed.Length < 32)
        {
            throw new ArgumentException("Master seed must be at least 32 bytes.", nameof(masterSeed));
        }

        var seed = masterSeed.ToArray();
        var ed25519Seed = DeriveSeed(seed, "ed25519");
        var mlDsa65Seed = DeriveSeed(seed, "ml-dsa-65");

        var ed25519Private = new Ed25519PrivateKeyParameters(ed25519Seed, 0);
        var mlDsa65Private = MLDsaPrivateKeyParameters.FromSeed(
            MLDsaParameters.ml_dsa_65,
            mlDsa65Seed);

        return new HybridIdentity(ed25519Private, mlDsa65Private);
    }

    /// <summary>
    /// Signs <paramref name="payload"/> with both Ed25519 and ML-DSA-65.
    /// </summary>
    public HybridSignature Sign(byte[] payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        var message = BuildMessage(payload);

        var edSigner = new Ed25519Signer();
        edSigner.Init(true, _ed25519Private);
        edSigner.BlockUpdate(message, 0, message.Length);
        var edSignature = edSigner.GenerateSignature();

        var mlSigner = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: true);
        mlSigner.Init(true, _mlDsa65Private);
        mlSigner.BlockUpdate(message, 0, message.Length);
        var mlSignature = mlSigner.GenerateSignature();

        return new HybridSignature(edSignature, mlSignature);
    }

    /// <summary>
    /// Signs <paramref name="payload"/> directly with Ed25519 and pure FIPS 204
    /// ML-DSA-65 without adding an extra domain prefix (for wire protocols such
    /// as <c>secstorechain-tx-v2</c> that supply their own domain separator).
    /// </summary>
    public HybridSignature SignRaw(byte[] payload)
    {
        ArgumentNullException.ThrowIfNull(payload);

        var edSigner = new Ed25519Signer();
        edSigner.Init(true, _ed25519Private);
        edSigner.BlockUpdate(payload, 0, payload.Length);
        var edSignature = edSigner.GenerateSignature();

        var mlSigner = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: true);
        mlSigner.Init(true, _mlDsa65Private);
        mlSigner.BlockUpdate(payload, 0, payload.Length);
        var mlSignature = mlSigner.GenerateSignature();

        return new HybridSignature(edSignature, mlSignature);
    }

    /// <summary>
    /// Verifies a hybrid signature. Returns <see langword="true"/> only when
    /// both Ed25519 and ML-DSA-65 verify. Malformed keys or signatures are
    /// treated as verification failures.
    /// </summary>
    public static bool Verify(HybridPublicKey publicKey, byte[] payload, HybridSignature signature)
    {
        if (publicKey is null || payload is null || signature is null)
        {
            return false;
        }

        try
        {
            var message = BuildMessage(payload);

            var edSigner = new Ed25519Signer();
            edSigner.Init(false, publicKey.Ed25519Key);
            edSigner.BlockUpdate(message, 0, message.Length);
            var edValid = edSigner.VerifySignature(signature.Ed25519Bytes);

            var mlSigner = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: true);
            mlSigner.Init(false, publicKey.MlDsa65Key);
            mlSigner.BlockUpdate(message, 0, message.Length);
            var mlValid = mlSigner.VerifySignature(signature.MlDsa65Bytes);

            // Non-short-circuiting on purpose: both checks always run.
            return edValid & mlValid;
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// Serializes the private key material as JSON (base64url encoded seeds).
    /// Callers are responsible for protecting this value.
    /// </summary>
    public string ExportPrivateKeysJson()
    {
        var material = new Dictionary<string, string>
        {
            ["type"] = "hybrid-signature-v1",
            ["ed25519Seed"] = Base64Url.Encode(_ed25519Private.GetEncoded()),
            ["mlDsa65Seed"] = Base64Url.Encode(_mlDsa65Private.GetSeed()),
        };
        return JsonSerializer.Serialize(material);
    }

    /// <summary>Imports key material previously produced by <see cref="ExportPrivateKeysJson"/>.</summary>
    public static HybridIdentity ImportPrivateKeysJson(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;

        RequireType(root, "hybrid-signature-v1");
        var edSeed = Base64Url.Decode(root.GetProperty("ed25519Seed").GetString()!);
        var mlSeed = Base64Url.Decode(root.GetProperty("mlDsa65Seed").GetString()!);

        if (edSeed.Length != 32)
        {
            throw new FormatException("Ed25519 seed must be 32 bytes.");
        }

        if (mlSeed.Length != 32)
        {
            throw new FormatException("ML-DSA-65 seed must be 32 bytes.");
        }

        var edPrivate = new Ed25519PrivateKeyParameters(edSeed, 0);
        var mlPrivate = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, mlSeed);
        return new HybridIdentity(edPrivate, mlPrivate);
    }

    internal static byte[] BuildMessage(byte[] payload)
    {
        var message = new byte[SignatureDomain.Length + payload.Length];
        Buffer.BlockCopy(SignatureDomain, 0, message, 0, SignatureDomain.Length);
        Buffer.BlockCopy(payload, 0, message, SignatureDomain.Length, payload.Length);
        return message;
    }

    internal static byte[] DeriveSeed(byte[] masterSeed, string label)
    {
        var labelBytes = Encoding.ASCII.GetBytes("EuroFactotum/Seed/" + label + "\0");
        var input = new byte[labelBytes.Length + masterSeed.Length];
        Buffer.BlockCopy(labelBytes, 0, input, 0, labelBytes.Length);
        Buffer.BlockCopy(masterSeed, 0, input, labelBytes.Length, masterSeed.Length);
        return SHA256.HashData(input);
    }

    internal static void RequireType(JsonElement root, string expected)
    {
        if (!root.TryGetProperty("type", out var type) ||
            !string.Equals(type.GetString(), expected, StringComparison.Ordinal))
        {
            throw new FormatException($"Expected key material type '{expected}'.");
        }
    }
}

/// <summary>
/// Hybrid signature containing one Ed25519 and one ML-DSA-65 signature,
/// each base64url encoded.
/// </summary>
public sealed class HybridSignature
{
    /// <summary>Ed25519 signature size in bytes.</summary>
    public const int Ed25519Size = 64;

    /// <summary>ML-DSA-65 signature size in bytes (FIPS 204).</summary>
    public const int MlDsa65Size = 3309;

    /// <summary>Creates a signature from base64url components.</summary>
    public HybridSignature(string ed25519Base64Url, string mlDsa65Base64Url)
    {
        Ed25519Base64Url = RequireSize(ed25519Base64Url, Ed25519Size, nameof(ed25519Base64Url));
        MlDsa65Base64Url = RequireSize(mlDsa65Base64Url, MlDsa65Size, nameof(mlDsa65Base64Url));
    }

    /// <summary>Creates a signature from raw components.</summary>
    public HybridSignature(byte[] ed25519, byte[] mlDsa65)
        : this(Base64Url.Encode(ed25519 ?? throw new ArgumentNullException(nameof(ed25519))),
               Base64Url.Encode(mlDsa65 ?? throw new ArgumentNullException(nameof(mlDsa65))))
    {
    }

    /// <summary>Base64url encoded Ed25519 signature.</summary>
    public string Ed25519Base64Url { get; }

    /// <summary>Base64url encoded ML-DSA-65 signature.</summary>
    public string MlDsa65Base64Url { get; }

    /// <summary>Decoded Ed25519 signature bytes.</summary>
    public byte[] Ed25519Bytes => Base64Url.Decode(Ed25519Base64Url);

    /// <summary>Decoded ML-DSA-65 signature bytes.</summary>
    public byte[] MlDsa65Bytes => Base64Url.Decode(MlDsa65Base64Url);

    /// <summary>Concatenates both signatures as <c>ed25519 || ml-dsa-65</c>.</summary>
    public byte[] ToBytes()
    {
        var ed = Ed25519Bytes;
        var ml = MlDsa65Bytes;
        var combined = new byte[ed.Length + ml.Length];
        Buffer.BlockCopy(ed, 0, combined, 0, ed.Length);
        Buffer.BlockCopy(ml, 0, combined, ed.Length, ml.Length);
        return combined;
    }

    /// <summary>Parses the concatenated <c>ed25519 || ml-dsa-65</c> representation.</summary>
    public static HybridSignature FromBytes(ReadOnlySpan<byte> combined)
    {
        if (combined.Length != Ed25519Size + MlDsa65Size)
        {
            throw new FormatException(
                $"Hybrid signature must be {Ed25519Size + MlDsa65Size} bytes.");
        }

        return new HybridSignature(
            combined[..Ed25519Size].ToArray(),
            combined[Ed25519Size..].ToArray());
    }

    /// <summary>Serializes the signature as JSON.</summary>
    public string ToJson() => JsonSerializer.Serialize(new Dictionary<string, string>
    {
        ["ed25519"] = Ed25519Base64Url,
        ["mlDsa65"] = MlDsa65Base64Url,
    });

    /// <summary>Deserializes a signature from JSON.</summary>
    public static HybridSignature FromJson(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        return new HybridSignature(
            root.GetProperty("ed25519").GetString()!,
            root.GetProperty("mlDsa65").GetString()!);
    }

    private static string RequireSize(string value, int expectedSize, string parameterName)
    {
        ArgumentNullException.ThrowIfNull(value, parameterName);
        var bytes = Base64Url.Decode(value);
        if (bytes.Length != expectedSize)
        {
            throw new ArgumentException(
                $"Expected {expectedSize} bytes for {parameterName}, got {bytes.Length}.",
                parameterName);
        }

        return value;
    }
}

/// <summary>
/// Hybrid public key: base64url encoded Ed25519 and ML-DSA-65 components.
/// </summary>
public sealed class HybridPublicKey
{
    /// <summary>Ed25519 public key size in bytes.</summary>
    public const int Ed25519Size = 32;

    /// <summary>ML-DSA-65 public key size in bytes (FIPS 204).</summary>
    public const int MlDsa65Size = 1952;

    private readonly Ed25519PublicKeyParameters _ed25519Key;
    private readonly MLDsaPublicKeyParameters _mlDsa65Key;
    private string? _fingerprint;

    /// <summary>Creates a public key from base64url components.</summary>
    public HybridPublicKey(string ed25519Base64Url, string mlDsa65Base64Url)
        : this(
            DecodeChecked(ed25519Base64Url, Ed25519Size, nameof(ed25519Base64Url)),
            DecodeChecked(mlDsa65Base64Url, MlDsa65Size, nameof(mlDsa65Base64Url)))
    {
    }

    /// <summary>Creates a public key from raw components.</summary>
    public HybridPublicKey(byte[] ed25519, byte[] mlDsa65)
    {
        ArgumentNullException.ThrowIfNull(ed25519);
        ArgumentNullException.ThrowIfNull(mlDsa65);
        if (ed25519.Length != Ed25519Size)
        {
            throw new ArgumentException($"Ed25519 public key must be {Ed25519Size} bytes.", nameof(ed25519));
        }

        if (mlDsa65.Length != MlDsa65Size)
        {
            throw new ArgumentException($"ML-DSA-65 public key must be {MlDsa65Size} bytes.", nameof(mlDsa65));
        }

        Ed25519Base64Url = Base64Url.Encode(ed25519);
        MlDsa65Base64Url = Base64Url.Encode(mlDsa65);
        _ed25519Key = new Ed25519PublicKeyParameters(ed25519, 0);
        _mlDsa65Key = MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, mlDsa65);
    }

    /// <summary>Base64url encoded Ed25519 public key.</summary>
    public string Ed25519Base64Url { get; }

    /// <summary>Base64url encoded ML-DSA-65 public key.</summary>
    public string MlDsa65Base64Url { get; }

    /// <summary>Decoded Ed25519 public key bytes.</summary>
    public byte[] Ed25519Bytes => Base64Url.Decode(Ed25519Base64Url);

    /// <summary>Decoded ML-DSA-65 public key bytes.</summary>
    public byte[] MlDsa65Bytes => Base64Url.Decode(MlDsa65Base64Url);

    /// <summary>
    /// Stable <c>did:9mint</c> fingerprint: base64url(SHA-256(domain || keys)).
    /// </summary>
    public string Fingerprint => _fingerprint ??= ComputeFingerprint();

    internal Ed25519PublicKeyParameters Ed25519Key => _ed25519Key;

    internal MLDsaPublicKeyParameters MlDsa65Key => _mlDsa65Key;

    /// <summary>Serializes the public key as JSON.</summary>
    public string ToJson() => JsonSerializer.Serialize(new Dictionary<string, string>
    {
        ["ed25519"] = Ed25519Base64Url,
        ["mlDsa65"] = MlDsa65Base64Url,
    });

    /// <summary>Deserializes a public key from JSON.</summary>
    public static HybridPublicKey FromJson(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        return new HybridPublicKey(
            root.GetProperty("ed25519").GetString()!,
            root.GetProperty("mlDsa65").GetString()!);
    }

    private string ComputeFingerprint()
    {
        var label = Encoding.ASCII.GetBytes("EuroFactotum/HybridPublicKey/v1\0");
        var bytes = new byte[label.Length + Ed25519Size + MlDsa65Size];
        Buffer.BlockCopy(label, 0, bytes, 0, label.Length);
        Buffer.BlockCopy(Ed25519Bytes, 0, bytes, label.Length, Ed25519Size);
        Buffer.BlockCopy(MlDsa65Bytes, 0, bytes, label.Length + Ed25519Size, MlDsa65Size);
        return Base64Url.Encode(SHA256.HashData(bytes));
    }

    private static byte[] DecodeChecked(string value, int expectedSize, string parameterName)
    {
        ArgumentNullException.ThrowIfNull(value, parameterName);
        var bytes = Base64Url.Decode(value);
        if (bytes.Length != expectedSize)
        {
            throw new ArgumentException(
                $"Expected {expectedSize} bytes for {parameterName}.", parameterName);
        }

        return bytes;
    }
}

/// <summary>
/// Hybrid KEM key pair: X25519 + ML-KEM-768. Used for key agreement and
/// envelope encryption, separate from the signing identity.
/// </summary>
public sealed class HybridKemKeyPair
{
    internal static readonly byte[] KemDomain =
        Encoding.ASCII.GetBytes("EuroFactotum/HybridKEM/v1\0");

    private readonly X25519PrivateKeyParameters _x25519Private;
    private readonly MLKemPrivateKeyParameters _mlKem768Private;

    private HybridKemKeyPair(
        X25519PrivateKeyParameters x25519Private,
        MLKemPrivateKeyParameters mlKem768Private)
    {
        _x25519Private = x25519Private;
        _mlKem768Private = mlKem768Private;
        PublicKey = new HybridKemPublicKey(
            x25519Private.GeneratePublicKey().GetEncoded(),
            mlKem768Private.GetPublicKeyEncoded());
    }

    /// <summary>The matching hybrid KEM public key.</summary>
    public HybridKemPublicKey PublicKey { get; }

    internal X25519PrivateKeyParameters X25519Private => _x25519Private;

    internal MLKemPrivateKeyParameters MlKem768Private => _mlKem768Private;

    /// <summary>Generates a fresh random hybrid KEM key pair.</summary>
    public static HybridKemKeyPair Generate()
    {
        var random = new SecureRandom();
        return new HybridKemKeyPair(
            new X25519PrivateKeyParameters(random),
            GenerateMlKemPrivate());
    }

    /// <summary>
    /// Deterministically derives a hybrid KEM key pair from a master seed.
    /// </summary>
    public static HybridKemKeyPair FromSeed(ReadOnlySpan<byte> masterSeed)
    {
        if (masterSeed.Length < 32)
        {
            throw new ArgumentException("Master seed must be at least 32 bytes.", nameof(masterSeed));
        }

        var seed = masterSeed.ToArray();
        var x25519Seed = HybridIdentity.DeriveSeed(seed, "x25519");
        var mlKemSeed = DeriveMlKemSeed(seed);
        return new HybridKemKeyPair(
            new X25519PrivateKeyParameters(x25519Seed, 0),
            MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_768, mlKemSeed));
    }

    /// <summary>Encapsulates a shared secret to the supplied public key.</summary>
    public HybridKemEncapsulation Encapsulate() => HybridKem.Encapsulate(PublicKey);

    /// <summary>Decapsulates a shared secret from the supplied ciphertext.</summary>
    public byte[] Decapsulate(HybridKemCiphertext ciphertext) =>
        HybridKem.Decapsulate(this, ciphertext);

    /// <summary>
    /// Serializes the private key material as JSON (base64url encoded seeds).
    /// Callers are responsible for protecting this value.
    /// </summary>
    public string ExportPrivateKeysJson()
    {
        var material = new Dictionary<string, string>
        {
            ["type"] = "hybrid-kem-v1",
            ["x25519Seed"] = Base64Url.Encode(_x25519Private.GetEncoded()),
            ["mlKem768Seed"] = Base64Url.Encode(_mlKem768Private.GetSeed()),
        };
        return JsonSerializer.Serialize(material);
    }

    /// <summary>Imports key material previously produced by <see cref="ExportPrivateKeysJson"/>.</summary>
    public static HybridKemKeyPair ImportPrivateKeysJson(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;

        HybridIdentity.RequireType(root, "hybrid-kem-v1");
        var xSeed = Base64Url.Decode(root.GetProperty("x25519Seed").GetString()!);
        var mlSeed = Base64Url.Decode(root.GetProperty("mlKem768Seed").GetString()!);

        if (xSeed.Length != 32)
        {
            throw new FormatException("X25519 seed must be 32 bytes.");
        }

        if (mlSeed.Length != 64)
        {
            throw new FormatException("ML-KEM-768 seed must be 64 bytes.");
        }

        return new HybridKemKeyPair(
            new X25519PrivateKeyParameters(xSeed, 0),
            MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_768, mlSeed));
    }

    private static MLKemPrivateKeyParameters GenerateMlKemPrivate()
    {
        var generator = new MLKemKeyPairGenerator();
        generator.Init(new MLKemKeyGenerationParameters(
            new SecureRandom(),
            MLKemParameters.ml_kem_768));
        return (MLKemPrivateKeyParameters)generator.GenerateKeyPair().Private;
    }

    private static byte[] DeriveMlKemSeed(byte[] masterSeed)
    {
        var label = Encoding.ASCII.GetBytes("EuroFactotum/Seed/ml-kem-768\0");
        var input = new byte[label.Length + masterSeed.Length];
        Buffer.BlockCopy(label, 0, input, 0, label.Length);
        Buffer.BlockCopy(masterSeed, 0, input, label.Length, masterSeed.Length);
        return SHA512.HashData(input);
    }
}

/// <summary>
/// Hybrid KEM public key: base64url encoded X25519 and ML-KEM-768 components.
/// </summary>
public sealed class HybridKemPublicKey
{
    /// <summary>X25519 public key size in bytes.</summary>
    public const int X25519Size = 32;

    /// <summary>ML-KEM-768 public key size in bytes (FIPS 203).</summary>
    public const int MlKem768Size = 1184;

    private readonly X25519PublicKeyParameters _x25519Key;
    private readonly MLKemPublicKeyParameters _mlKem768Key;

    /// <summary>Creates a KEM public key from base64url components.</summary>
    public HybridKemPublicKey(string x25519Base64Url, string mlKem768Base64Url)
        : this(
            DecodeChecked(x25519Base64Url, X25519Size, nameof(x25519Base64Url)),
            DecodeChecked(mlKem768Base64Url, MlKem768Size, nameof(mlKem768Base64Url)))
    {
    }

    /// <summary>Creates a KEM public key from raw components.</summary>
    public HybridKemPublicKey(byte[] x25519, byte[] mlKem768)
    {
        ArgumentNullException.ThrowIfNull(x25519);
        ArgumentNullException.ThrowIfNull(mlKem768);
        if (x25519.Length != X25519Size)
        {
            throw new ArgumentException($"X25519 public key must be {X25519Size} bytes.", nameof(x25519));
        }

        if (mlKem768.Length != MlKem768Size)
        {
            throw new ArgumentException(
                $"ML-KEM-768 public key must be {MlKem768Size} bytes.", nameof(mlKem768));
        }

        X25519Base64Url = Base64Url.Encode(x25519);
        MlKem768Base64Url = Base64Url.Encode(mlKem768);
        _x25519Key = new X25519PublicKeyParameters(x25519, 0);
        _mlKem768Key = MLKemPublicKeyParameters.FromEncoding(
            MLKemParameters.ml_kem_768,
            mlKem768);
    }

    /// <summary>Base64url encoded X25519 public key.</summary>
    public string X25519Base64Url { get; }

    /// <summary>Base64url encoded ML-KEM-768 public key.</summary>
    public string MlKem768Base64Url { get; }

    /// <summary>Decoded X25519 public key bytes.</summary>
    public byte[] X25519Bytes => Base64Url.Decode(X25519Base64Url);

    /// <summary>Decoded ML-KEM-768 public key bytes.</summary>
    public byte[] MlKem768Bytes => Base64Url.Decode(MlKem768Base64Url);

    internal X25519PublicKeyParameters X25519Key => _x25519Key;

    internal MLKemPublicKeyParameters MlKem768Key => _mlKem768Key;

    /// <summary>Serializes the public key as JSON.</summary>
    public string ToJson() => JsonSerializer.Serialize(new Dictionary<string, string>
    {
        ["x25519"] = X25519Base64Url,
        ["mlKem768"] = MlKem768Base64Url,
    });

    /// <summary>Deserializes a public key from JSON.</summary>
    public static HybridKemPublicKey FromJson(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        return new HybridKemPublicKey(
            root.GetProperty("x25519").GetString()!,
            root.GetProperty("mlKem768").GetString()!);
    }

    private static byte[] DecodeChecked(string value, int expectedSize, string parameterName)
    {
        ArgumentNullException.ThrowIfNull(value, parameterName);
        var bytes = Base64Url.Decode(value);
        if (bytes.Length != expectedSize)
        {
            throw new ArgumentException(
                $"Expected {expectedSize} bytes for {parameterName}.", parameterName);
        }

        return bytes;
    }
}

/// <summary>
/// Hybrid KEM ciphertext: the ephemeral X25519 public key plus the
/// ML-KEM-768 ciphertext.
/// </summary>
public sealed class HybridKemCiphertext
{
    /// <summary>ML-KEM-768 ciphertext size in bytes (FIPS 203).</summary>
    public const int MlKem768Size = 1088;

    /// <summary>Creates a ciphertext from base64url components.</summary>
    public HybridKemCiphertext(string x25519EphemeralBase64Url, string mlKem768Base64Url)
        : this(
            DecodeChecked(x25519EphemeralBase64Url, HybridKemPublicKey.X25519Size, nameof(x25519EphemeralBase64Url)),
            DecodeChecked(mlKem768Base64Url, MlKem768Size, nameof(mlKem768Base64Url)))
    {
    }

    /// <summary>Creates a ciphertext from raw components.</summary>
    public HybridKemCiphertext(byte[] x25519Ephemeral, byte[] mlKem768)
    {
        ArgumentNullException.ThrowIfNull(x25519Ephemeral);
        ArgumentNullException.ThrowIfNull(mlKem768);
        if (x25519Ephemeral.Length != HybridKemPublicKey.X25519Size)
        {
            throw new ArgumentException(
                $"X25519 ephemeral key must be {HybridKemPublicKey.X25519Size} bytes.",
                nameof(x25519Ephemeral));
        }

        if (mlKem768.Length != MlKem768Size)
        {
            throw new ArgumentException(
                $"ML-KEM-768 ciphertext must be {MlKem768Size} bytes.",
                nameof(mlKem768));
        }

        X25519EphemeralBase64Url = Base64Url.Encode(x25519Ephemeral);
        MlKem768Base64Url = Base64Url.Encode(mlKem768);
    }

    /// <summary>Base64url encoded ephemeral X25519 public key.</summary>
    public string X25519EphemeralBase64Url { get; }

    /// <summary>Base64url encoded ML-KEM-768 ciphertext.</summary>
    public string MlKem768Base64Url { get; }

    /// <summary>Decoded ephemeral X25519 public key bytes.</summary>
    public byte[] X25519EphemeralBytes => Base64Url.Decode(X25519EphemeralBase64Url);

    /// <summary>Decoded ML-KEM-768 ciphertext bytes.</summary>
    public byte[] MlKem768Bytes => Base64Url.Decode(MlKem768Base64Url);

    /// <summary>Serializes the ciphertext as JSON.</summary>
    public string ToJson() => JsonSerializer.Serialize(new Dictionary<string, string>
    {
        ["x25519"] = X25519EphemeralBase64Url,
        ["mlKem768"] = MlKem768Base64Url,
    });

    /// <summary>Deserializes a ciphertext from JSON.</summary>
    public static HybridKemCiphertext FromJson(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        return new HybridKemCiphertext(
            root.GetProperty("x25519").GetString()!,
            root.GetProperty("mlKem768").GetString()!);
    }

    private static byte[] DecodeChecked(string value, int expectedSize, string parameterName)
    {
        ArgumentNullException.ThrowIfNull(value, parameterName);
        var bytes = Base64Url.Decode(value);
        if (bytes.Length != expectedSize)
        {
            throw new ArgumentException(
                $"Expected {expectedSize} bytes for {parameterName}.", parameterName);
        }

        return bytes;
    }
}

/// <summary>Result of a hybrid KEM encapsulation.</summary>
public sealed class HybridKemEncapsulation
{
    internal HybridKemEncapsulation(HybridKemCiphertext ciphertext, byte[] sharedSecret)
    {
        Ciphertext = ciphertext;
        SharedSecret = sharedSecret;
    }

    /// <summary>The ciphertext to transmit to the recipient.</summary>
    public HybridKemCiphertext Ciphertext { get; }

    /// <summary>The 32-byte SHA-256 derived shared secret.</summary>
    public byte[] SharedSecret { get; }
}

/// <summary>
/// Hybrid key encapsulation combining X25519 and ML-KEM-768 with a
/// SHA-256 KDF over both shared secrets and the full transcript.
/// </summary>
public static class HybridKem
{
    /// <summary>
    /// Encapsulates a fresh shared secret to <paramref name="publicKey"/>.
    /// </summary>
    public static HybridKemEncapsulation Encapsulate(HybridKemPublicKey publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);

        var ephemeral = new X25519PrivateKeyParameters(new SecureRandom());
        var ephemeralPublic = ephemeral.GeneratePublicKey().GetEncoded();
        var xSecret = new byte[X25519PrivateKeyParameters.SecretSize];
        ephemeral.GenerateSecret(publicKey.X25519Key, xSecret, 0);

        var encapsulator = new MLKemEncapsulator(MLKemParameters.ml_kem_768);
        encapsulator.Init(publicKey.MlKem768Key);
        var mlCiphertext = new byte[encapsulator.EncapsulationLength];
        var mlSecret = new byte[encapsulator.SecretLength];
        encapsulator.Encapsulate(mlCiphertext, mlSecret);

        var sharedSecret = DeriveKey(xSecret, mlSecret, ephemeralPublic, mlCiphertext);
        return new HybridKemEncapsulation(
            new HybridKemCiphertext(ephemeralPublic, mlCiphertext),
            sharedSecret);
    }

    /// <summary>
    /// Decapsulates the shared secret from <paramref name="ciphertext"/>.
    /// A modified ciphertext produces a different secret (or an exception for
    /// malformed encodings), never the original secret.
    /// </summary>
    public static byte[] Decapsulate(HybridKemKeyPair keyPair, HybridKemCiphertext ciphertext)
    {
        ArgumentNullException.ThrowIfNull(keyPair);
        ArgumentNullException.ThrowIfNull(ciphertext);

        var ephemeralPublic = new X25519PublicKeyParameters(ciphertext.X25519EphemeralBytes, 0);
        var xSecret = new byte[X25519PrivateKeyParameters.SecretSize];
        keyPair.X25519Private.GenerateSecret(ephemeralPublic, xSecret, 0);

        var decapsulator = new MLKemDecapsulator(MLKemParameters.ml_kem_768);
        decapsulator.Init(keyPair.MlKem768Private);
        var mlCiphertext = ciphertext.MlKem768Bytes;
        var mlSecret = new byte[decapsulator.SecretLength];
        decapsulator.Decapsulate(mlCiphertext, 0, mlCiphertext.Length, mlSecret, 0, mlSecret.Length);

        return DeriveKey(
            xSecret,
            mlSecret,
            ciphertext.X25519EphemeralBytes,
            mlCiphertext);
    }

    private static byte[] DeriveKey(
        byte[] xSecret,
        byte[] mlSecret,
        byte[] ephemeralPublic,
        byte[] mlCiphertext)
    {
        var domain = HybridKemKeyPair.KemDomain;
        var input = new byte[
            domain.Length +
            xSecret.Length +
            mlSecret.Length +
            ephemeralPublic.Length +
            mlCiphertext.Length];

        var offset = 0;
        Buffer.BlockCopy(domain, 0, input, offset, domain.Length);
        offset += domain.Length;
        Buffer.BlockCopy(xSecret, 0, input, offset, xSecret.Length);
        offset += xSecret.Length;
        Buffer.BlockCopy(mlSecret, 0, input, offset, mlSecret.Length);
        offset += mlSecret.Length;
        Buffer.BlockCopy(ephemeralPublic, 0, input, offset, ephemeralPublic.Length);
        offset += ephemeralPublic.Length;
        Buffer.BlockCopy(mlCiphertext, 0, input, offset, mlCiphertext.Length);

        return SHA256.HashData(input);
    }
}
