using System.Net;
using System.Text;
using System.Text.Json;
using EuroFactotum.Core.Crypto;
using EuroFactotum.Core.Did;

namespace EuroFactotum.Tests;

public sealed class DidDocumentTests
{
    private static DidDocument BuildNineMint(HybridIdentity identity)
    {
        return DidDocument.ForNineMint(identity.PublicKey.Fingerprint)
            .WithHybridKeys(identity.PublicKey)
            .WithActivityPub("alice@mastodon.eu")
            .WithAtProto("did:plc:abc123")
            .WithMatrix("@alice:matrix.eu")
            .WithHttpsService("https://id.alice.eu/did")
            .WithYggdrasilService("http://[200:1234:5678::1]:9009/did")
            .Build();
    }

    [Fact]
    public void NineMint_Document_Contains_Hybrid_Keys_And_Bindings()
    {
        var identity = HybridIdentity.Generate();
        var document = BuildNineMint(identity);

        Assert.Equal("did:9mint:" + identity.PublicKey.Fingerprint, document.Id);
        Assert.Contains("acct:alice@mastodon.eu", document.AlsoKnownAs);
        Assert.Contains("did:plc:abc123", document.AlsoKnownAs);
        Assert.Contains("@alice:matrix.eu", document.AlsoKnownAs);

        Assert.Equal(2, document.VerificationMethod.Count);
        Assert.Contains(document.VerificationMethod, method =>
            method.PublicKeyJwk is not null &&
            method.PublicKeyJwk.TryGetValue("crv", out var crv) && crv == "Ed25519" &&
            method.PublicKeyJwk.TryGetValue("x", out var x) && x == identity.PublicKey.Ed25519Base64Url);
        Assert.Contains(document.VerificationMethod, method =>
            method.PublicKeyJwk is not null &&
            method.PublicKeyJwk.TryGetValue("alg", out var alg) && alg == "ML-DSA-65" &&
            method.PublicKeyJwk.TryGetValue("pub", out var pub) && pub == identity.PublicKey.MlDsa65Base64Url);

        Assert.Equal(2, document.Authentication.Count);
        Assert.Equal(2, document.AssertionMethod.Count);
    }

    [Fact]
    public void NineMint_Document_Has_Https_And_Yggdrasil_Services()
    {
        var identity = HybridIdentity.Generate();
        var document = BuildNineMint(identity);

        Assert.Equal(2, document.Service.Count);
        Assert.Contains(document.Service, service =>
            service.ServiceEndpoint == "https://id.alice.eu/did");
        var yggdrasil = document.Service.Single(service =>
            service.Id.EndsWith("#yggdrasil", StringComparison.Ordinal));
        Assert.Equal("http://[200:1234:5678::1]:9009/did", yggdrasil.ServiceEndpoint);
        Assert.StartsWith("did:9mint:", yggdrasil.Id);
    }

    [Fact]
    public void Yggdrasil_Endpoint_Must_Be_In_200_Colon_Colon_7()
    {
        var identity = HybridIdentity.Generate();

        Assert.Throws<ArgumentException>(() =>
            DidDocument.ForNineMint(identity.PublicKey.Fingerprint)
                .WithYggdrasilService("http://[fd00::1]:9009/did"));

        Assert.Throws<ArgumentException>(() =>
            DidDocument.ForNineMint(identity.PublicKey.Fingerprint)
                .WithYggdrasilService("https://id.alice.eu/did"));
    }

    [Fact]
    public void Yggdrasil_Prefix_Check_Matches_200_Colon_Colon_7()
    {
        Assert.True(DidDocumentBuilder.IsYggdrasilAddress(IPAddress.Parse("200::1")));
        Assert.True(DidDocumentBuilder.IsYggdrasilAddress(IPAddress.Parse("3ff:ffff::1")));
        Assert.False(DidDocumentBuilder.IsYggdrasilAddress(IPAddress.Parse("400::1")));
        Assert.False(DidDocumentBuilder.IsYggdrasilAddress(IPAddress.Parse("fd00::1")));
        Assert.False(DidDocumentBuilder.IsYggdrasilAddress(IPAddress.Parse("192.0.2.1")));
    }

    [Fact]
    public void DidWeb_Document_Uses_Domain()
    {
        var identity = HybridIdentity.Generate();
        var document = DidDocument.ForWeb("alice.example.eu")
            .WithHybridKeys(identity.PublicKey)
            .WithHttpsService("https://alice.example.eu")
            .Build();

        Assert.Equal("did:web:alice.example.eu", document.Id);
        Assert.StartsWith("did:web:alice.example.eu#key-", document.VerificationMethod[0].Id);
    }

    [Fact]
    public void DidKey_Document_Is_A_Multibase_Did_Key()
    {
        var identity = HybridIdentity.Generate();
        var document = DidDocument.ForKey(identity.PublicKey)
            .WithHybridKeys(identity.PublicKey)
            .Build();

        Assert.StartsWith("did:key:z", document.Id);
        Assert.DoesNotContain("=", document.Id);
        Assert.Equal(document.Id + "#key-1", document.VerificationMethod[0].Id);
    }

    [Fact]
    public void Document_Json_RoundTrips()
    {
        var identity = HybridIdentity.Generate();
        var document = BuildNineMint(identity);

        var json = document.ToJson();
        using (var parsed = JsonDocument.Parse(json))
        {
            Assert.Equal("did:9mint:" + identity.PublicKey.Fingerprint,
                parsed.RootElement.GetProperty("id").GetString());
            Assert.Equal(2, parsed.RootElement.GetProperty("service").GetArrayLength());
        }

        var restored = DidDocument.FromJson(json);
        Assert.Equal(document.Id, restored.Id);
        Assert.Equal(document.AlsoKnownAs, restored.AlsoKnownAs);
        Assert.Equal(document.Service.Count, restored.Service.Count);
        Assert.Equal(document.VerificationMethod.Count, restored.VerificationMethod.Count);
    }

    [Fact]
    public void Canonical_Signing_Verifies_And_Detects_Tampering()
    {
        var identity = HybridIdentity.Generate();
        var document = BuildNineMint(identity);

        var signature = document.SignCanonical(identity);
        Assert.True(document.VerifyCanonical(identity.PublicKey, signature));

        var tampered = DidDocument.FromJson(document.ToJson());
        tampered.AlsoKnownAs.Add("acct:mallory@evil.example");

        Assert.False(tampered.VerifyCanonical(identity.PublicKey, signature));
    }

    [Fact]
    public void Canonical_Json_Is_Deterministic_And_Sorted()
    {
        var identity = HybridIdentity.Generate();
        var document = BuildNineMint(identity);

        var first = document.CanonicalJson();
        var second = document.CanonicalJson();

        Assert.Equal(first, second);
        Assert.DoesNotContain("\n", first);
        Assert.True(first.IndexOf("\"alsoKnownAs\"", StringComparison.Ordinal) <
                    first.IndexOf("\"id\"", StringComparison.Ordinal));
    }

    [Fact]
    public void FromJson_Rejects_Document_Without_Id()
    {
        Assert.Throws<FormatException>(() => DidDocument.FromJson("{\"alsoKnownAs\":[]}"));
    }
}
