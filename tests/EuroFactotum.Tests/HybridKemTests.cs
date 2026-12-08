using System.Text;
using EuroFactotum.Core.Crypto;

namespace EuroFactotum.Tests;

public sealed class HybridKemTests
{
    private static byte[] Flip(byte[] data, int index = 0)
    {
        var copy = (byte[])data.Clone();
        copy[index] ^= 0x01;
        return copy;
    }

    [Fact]
    public void Encapsulate_Decapsulate_RoundTrips()
    {
        var keyPair = HybridKemKeyPair.Generate();

        var encapsulation = HybridKem.Encapsulate(keyPair.PublicKey);
        var decapsulated = HybridKem.Decapsulate(keyPair, encapsulation.Ciphertext);

        Assert.Equal(32, encapsulation.SharedSecret.Length);
        Assert.Equal(32, decapsulated.Length);
        Assert.Equal(encapsulation.SharedSecret, decapsulated);
        Assert.Equal(32, encapsulation.Ciphertext.X25519EphemeralBytes.Length);
        Assert.Equal(1088, encapsulation.Ciphertext.MlKem768Bytes.Length);
    }

    [Fact]
    public void Instance_Convenience_Methods_Match_Static_Api()
    {
        var keyPair = HybridKemKeyPair.Generate();
        var encapsulation = keyPair.Encapsulate();

        Assert.Equal(
            encapsulation.SharedSecret,
            keyPair.Decapsulate(encapsulation.Ciphertext));
    }

    [Fact]
    public void Every_Encapsulation_Produces_A_Fresh_Secret()
    {
        var keyPair = HybridKemKeyPair.Generate();

        var first = HybridKem.Encapsulate(keyPair.PublicKey);
        var second = HybridKem.Encapsulate(keyPair.PublicKey);

        Assert.NotEqual(first.SharedSecret, second.SharedSecret);
        Assert.NotEqual(first.Ciphertext.MlKem768Base64Url, second.Ciphertext.MlKem768Base64Url);
    }

    [Fact]
    public void Tampered_MlKem_Ciphertext_Does_Not_Recover_The_Secret()
    {
        var keyPair = HybridKemKeyPair.Generate();
        var encapsulation = HybridKem.Encapsulate(keyPair.PublicKey);

        var tampered = new HybridKemCiphertext(
            encapsulation.Ciphertext.X25519EphemeralBytes,
            Flip(encapsulation.Ciphertext.MlKem768Bytes, 42));

        var recovered = HybridKem.Decapsulate(keyPair, tampered);

        Assert.NotEqual(encapsulation.SharedSecret, recovered);
    }

    [Fact]
    public void Tampered_X25519_Ephemeral_Does_Not_Recover_The_Secret()
    {
        var keyPair = HybridKemKeyPair.Generate();
        var encapsulation = HybridKem.Encapsulate(keyPair.PublicKey);

        var tampered = new HybridKemCiphertext(
            Flip(encapsulation.Ciphertext.X25519EphemeralBytes, 3),
            encapsulation.Ciphertext.MlKem768Bytes);

        var recovered = HybridKem.Decapsulate(keyPair, tampered);

        Assert.NotEqual(encapsulation.SharedSecret, recovered);
    }

    [Fact]
    public void Wrong_Private_Key_Does_Not_Recover_The_Secret()
    {
        var keyPair = HybridKemKeyPair.Generate();
        var other = HybridKemKeyPair.Generate();
        var encapsulation = HybridKem.Encapsulate(keyPair.PublicKey);

        var recovered = HybridKem.Decapsulate(other, encapsulation.Ciphertext);

        Assert.NotEqual(encapsulation.SharedSecret, recovered);
    }

    [Fact]
    public void Malformed_Ciphertext_Length_Is_Rejected()
    {
        Assert.Throws<ArgumentException>(() => new HybridKemCiphertext(new byte[31], new byte[1088]));
        Assert.Throws<ArgumentException>(() => new HybridKemCiphertext(new byte[32], new byte[1087]));
    }

    [Fact]
    public void Ciphertext_Json_RoundTrips()
    {
        var keyPair = HybridKemKeyPair.Generate();
        var encapsulation = HybridKem.Encapsulate(keyPair.PublicKey);

        var restored = HybridKemCiphertext.FromJson(encapsulation.Ciphertext.ToJson());

        Assert.Equal(
            encapsulation.SharedSecret,
            HybridKem.Decapsulate(keyPair, restored));
    }

    [Fact]
    public void PublicKey_Json_RoundTrips()
    {
        var keyPair = HybridKemKeyPair.Generate();
        var restored = HybridKemPublicKey.FromJson(keyPair.PublicKey.ToJson());

        var encapsulation = HybridKem.Encapsulate(restored);

        Assert.Equal(
            encapsulation.SharedSecret,
            HybridKem.Decapsulate(keyPair, encapsulation.Ciphertext));
    }

    [Fact]
    public void Private_Key_Export_Import_Preserves_Key()
    {
        var keyPair = HybridKemKeyPair.Generate();
        var restored = HybridKemKeyPair.ImportPrivateKeysJson(keyPair.ExportPrivateKeysJson());

        var encapsulation = HybridKem.Encapsulate(keyPair.PublicKey);

        Assert.Equal(
            encapsulation.SharedSecret,
            HybridKem.Decapsulate(restored, encapsulation.Ciphertext));
    }

    [Fact]
    public void FromSeed_Is_Deterministic()
    {
        var seed = Encoding.UTF8.GetBytes("a 32 byte master seed for ml-kem!!");

        var a = HybridKemKeyPair.FromSeed(seed);
        var b = HybridKemKeyPair.FromSeed(seed);

        Assert.Equal(a.PublicKey.X25519Base64Url, b.PublicKey.X25519Base64Url);
        Assert.Equal(a.PublicKey.MlKem768Base64Url, b.PublicKey.MlKem768Base64Url);
    }
}
