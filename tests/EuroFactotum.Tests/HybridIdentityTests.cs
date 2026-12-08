using System.Text;
using EuroFactotum.Core.Crypto;

namespace EuroFactotum.Tests;

public sealed class HybridIdentityTests
{
    private static byte[] Flip(byte[] data, int index = 0)
    {
        var copy = (byte[])data.Clone();
        copy[index] ^= 0x01;
        return copy;
    }

    [Fact]
    public void Sign_And_Verify_RoundTrips()
    {
        var identity = HybridIdentity.Generate();
        var payload = Encoding.UTF8.GetBytes("eidas-2.0 attestation");

        var signature = identity.Sign(payload);

        Assert.Equal(64, signature.Ed25519Bytes.Length);
        Assert.Equal(3309, signature.MlDsa65Bytes.Length);
        Assert.True(HybridIdentity.Verify(identity.PublicKey, payload, signature));
    }

    [Fact]
    public void Empty_Payload_RoundTrips()
    {
        var identity = HybridIdentity.Generate();
        var signature = identity.Sign(Array.Empty<byte>());

        Assert.True(HybridIdentity.Verify(identity.PublicKey, Array.Empty<byte>(), signature));
    }

    [Fact]
    public void Tampered_Payload_Fails()
    {
        var identity = HybridIdentity.Generate();
        var payload = Encoding.UTF8.GetBytes("pay Alice 10 EUR");
        var signature = identity.Sign(payload);

        Assert.False(HybridIdentity.Verify(
            identity.PublicKey,
            Encoding.UTF8.GetBytes("pay Alice 100 EUR"),
            signature));
    }

    [Fact]
    public void Tampered_Ed25519_Only_Fails()
    {
        var identity = HybridIdentity.Generate();
        var payload = Encoding.UTF8.GetBytes("tamper the classical half");
        var signature = identity.Sign(payload);

        var tampered = new HybridSignature(
            Flip(signature.Ed25519Bytes),
            signature.MlDsa65Bytes);

        Assert.False(HybridIdentity.Verify(identity.PublicKey, payload, tampered));
    }

    [Fact]
    public void Tampered_MlDsa65_Only_Fails()
    {
        var identity = HybridIdentity.Generate();
        var payload = Encoding.UTF8.GetBytes("tamper the post-quantum half");
        var signature = identity.Sign(payload);

        var tampered = new HybridSignature(
            signature.Ed25519Bytes,
            Flip(signature.MlDsa65Bytes, 100));

        Assert.False(HybridIdentity.Verify(identity.PublicKey, payload, tampered));
    }

    [Fact]
    public void Both_Signatures_Tampered_Fails()
    {
        var identity = HybridIdentity.Generate();
        var payload = Encoding.UTF8.GetBytes("tamper everything");

        var signature = identity.Sign(payload);
        var tampered = new HybridSignature(
            Flip(signature.Ed25519Bytes),
            Flip(signature.MlDsa65Bytes, 7));

        Assert.False(HybridIdentity.Verify(identity.PublicKey, payload, tampered));
    }

    [Fact]
    public void Wrong_Public_Key_Fails()
    {
        var signer = HybridIdentity.Generate();
        var other = HybridIdentity.Generate();
        var payload = Encoding.UTF8.GetBytes("wrong key");

        var signature = signer.Sign(payload);

        Assert.False(HybridIdentity.Verify(other.PublicKey, payload, signature));
    }

    [Fact]
    public void Signature_And_PublicKey_Json_RoundTrip()
    {
        var identity = HybridIdentity.Generate();
        var payload = Encoding.UTF8.GetBytes("serialize me");
        var signature = identity.Sign(payload);

        var signature2 = HybridSignature.FromJson(signature.ToJson());
        var publicKey2 = HybridPublicKey.FromJson(identity.PublicKey.ToJson());

        Assert.Equal(signature.Ed25519Base64Url, signature2.Ed25519Base64Url);
        Assert.Equal(signature.MlDsa65Base64Url, signature2.MlDsa65Base64Url);
        Assert.True(HybridIdentity.Verify(publicKey2, payload, signature2));
    }

    [Fact]
    public void Signature_Byte_Envelope_RoundTrips()
    {
        var identity = HybridIdentity.Generate();
        var payload = Encoding.UTF8.GetBytes("byte envelope");
        var signature = identity.Sign(payload);

        var restored = HybridSignature.FromBytes(signature.ToBytes());

        Assert.True(HybridIdentity.Verify(identity.PublicKey, payload, restored));
    }

    [Fact]
    public void Private_Key_Export_Import_Preserves_Identity()
    {
        var identity = HybridIdentity.Generate();
        var payload = Encoding.UTF8.GetBytes("exported key");
        var signature = identity.Sign(payload);

        var restored = HybridIdentity.ImportPrivateKeysJson(identity.ExportPrivateKeysJson());

        Assert.Equal(identity.PublicKey.Ed25519Base64Url, restored.PublicKey.Ed25519Base64Url);
        Assert.Equal(identity.PublicKey.MlDsa65Base64Url, restored.PublicKey.MlDsa65Base64Url);
        Assert.True(HybridIdentity.Verify(restored.PublicKey, payload, signature));
    }

    [Fact]
    public void FromSeed_Is_Deterministic()
    {
        var seed = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();

        var a = HybridIdentity.FromSeed(seed);
        var b = HybridIdentity.FromSeed(seed);

        Assert.Equal(a.PublicKey.Fingerprint, b.PublicKey.Fingerprint);
    }

    [Fact]
    public void Fingerprint_Is_Stable_And_Url_Safe()
    {
        var identity = HybridIdentity.Generate();
        var fingerprint = identity.PublicKey.Fingerprint;

        Assert.Equal(fingerprint, identity.PublicKey.Fingerprint);
        Assert.DoesNotContain('+', fingerprint);
        Assert.DoesNotContain('/', fingerprint);
        Assert.DoesNotContain('=', fingerprint);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(100)]
    public void Malformed_Signature_Length_Is_Rejected(int length)
    {
        Assert.Throws<ArgumentException>(() => new HybridSignature(new byte[length], new byte[3309]));
        Assert.Throws<ArgumentException>(() => new HybridSignature(new byte[64], new byte[length]));
    }
}
