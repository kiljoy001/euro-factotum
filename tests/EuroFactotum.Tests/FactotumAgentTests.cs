using System.Text;
using System.Text.Json;
using EuroFactotum.Core.Credentials;
using EuroFactotum.Core.Crypto;
using EuroFactotum.Core.Did;
using EuroFactotum.Core.Factotum;

namespace EuroFactotum.Tests;

public sealed class FactotumAgentTests
{
    private sealed record Fixture(
        HybridIdentity Identity,
        DidDocument Did,
        SdJwtIssued Credential,
        FactotumAgent Agent,
        string[] Handles);

    private static Fixture CreateFixture(bool withCredential = true)
    {
        var identity = HybridIdentity.Generate();
        var did = DidDocument.ForNineMint(identity.PublicKey.Fingerprint)
            .WithHybridKeys(identity.PublicKey)
            .WithActivityPub("alice@mastodon.eu")
            .WithAtProto("did:plc:alice")
            .WithMatrix("@alice:matrix.eu")
            .WithHttpsService("https://id.alice.eu/did")
            .WithYggdrasilService("http://[200:dead:beef::1]:9009/did")
            .Build();

        var credential = SdJwtWallet.Issue(
            identity,
            did.Id,
            "did:9mint:holder",
            new[]
            {
                SdJwtClaim.Disclosed("given_name", "Alice"),
                SdJwtClaim.Disclosed("family_name", "Smith"),
                SdJwtClaim.Disclosed("birth_date", "1990-01-01"),
                SdJwtClaim.Disclosed("age_over_18", true),
                SdJwtClaim.Disclosed("eu_resident", true),
            });

        var handles = new[]
        {
            "acct:alice@mastodon.eu",
            "did:plc:alice",
            "@alice:matrix.eu",
        };

        var agent = new FactotumAgent(
            "alice-agent",
            identity,
            did,
            withCredential ? credential : null,
            handles);

        return new Fixture(identity, did, credential, agent, handles);
    }

    private static (string Ed25519Seed, string MlDsa65Seed) PrivateSeeds(HybridIdentity identity)
    {
        using var document = JsonDocument.Parse(identity.ExportPrivateKeysJson());
        return (
            document.RootElement.GetProperty("ed25519Seed").GetString()!,
            document.RootElement.GetProperty("mlDsa65Seed").GetString()!);
    }

    [Fact]
    public void Read_Did_Returns_The_W3c_Document()
    {
        var fixture = CreateFixture();

        var entry = fixture.Agent.Read("/did");

        Assert.False(entry.IsDirectory);
        using var document = JsonDocument.Parse(entry.Content!);
        Assert.Equal(fixture.Did.Id, document.RootElement.GetProperty("id").GetString());
        Assert.Contains("acct:alice@mastodon.eu",
            document.RootElement.GetProperty("alsoKnownAs").EnumerateArray()
                .Select(value => value.GetString()));

        var (edSeed, mlSeed) = PrivateSeeds(fixture.Identity);
        Assert.DoesNotContain(edSeed, entry.Content!);
        Assert.DoesNotContain(mlSeed, entry.Content!);
    }

    [Fact]
    public void Read_Handles_Returns_Bound_Social_Handles()
    {
        var fixture = CreateFixture();

        var entry = fixture.Agent.Read("/handles");
        using var document = JsonDocument.Parse(entry.Content!);
        var handles = document.RootElement.GetProperty("handles")
            .EnumerateArray()
            .Select(value => value.GetString())
            .ToArray();

        Assert.Equal(fixture.Handles, handles);
    }

    [Fact]
    public void Sign_Request_Produces_A_Verifiable_Hybrid_Signature()
    {
        var fixture = CreateFixture();

        var response = fixture.Agent.Write(
            "/sign",
            """{"protocol":"activitypub","payload":"Hello Mastodon from a PQ identity"}""");

        using var document = JsonDocument.Parse(response.Content!);
        var root = document.RootElement;
        Assert.Equal("activitypub", root.GetProperty("protocol").GetString());
        Assert.Equal("Ed25519+ML-DSA-65", root.GetProperty("algorithm").GetString());

        var signature = new HybridSignature(
            root.GetProperty("signature").GetProperty("ed25519").GetString()!,
            root.GetProperty("signature").GetProperty("mlDsa65").GetString()!);

        var signedPayload = Base64Url.Decode(
            root.GetProperty("signedPayloadBase64Url").GetString()!);

        Assert.True(HybridIdentity.Verify(fixture.Identity.PublicKey, signedPayload, signature));

        // The protocol is bound into the signed message.
        Assert.Equal("activitypub\0", Encoding.UTF8.GetString(signedPayload[..12]));

        var read = fixture.Agent.Read("/sign");
        Assert.Equal(response.Content, read.Content);
    }

    [Theory]
    [InlineData("activitypub")]
    [InlineData("atproto")]
    [InlineData("matrix")]
    public void Sign_Request_Works_For_Every_Social_Protocol(string protocol)
    {
        var fixture = CreateFixture();

        var response = fixture.Agent.Write(
            "/sign",
            "{\"protocol\":\"" + protocol + "\",\"payload\":\"payload-for-" + protocol + "\"}");

        using var document = JsonDocument.Parse(response.Content!);
        var root = document.RootElement;
        var signature = new HybridSignature(
            root.GetProperty("signature").GetProperty("ed25519").GetString()!,
            root.GetProperty("signature").GetProperty("mlDsa65").GetString()!);
        var signedPayload = Base64Url.Decode(
            root.GetProperty("signedPayloadBase64Url").GetString()!);

        Assert.True(HybridIdentity.Verify(fixture.Identity.PublicKey, signedPayload, signature));
        Assert.Equal(protocol + "\0", Encoding.UTF8.GetString(signedPayload[..(protocol.Length + 1)]));
    }

    [Fact]
    public void Sign_Request_Supports_Base64Url_Payloads()
    {
        var fixture = CreateFixture();
        var raw = Base64Url.Encode(Encoding.UTF8.GetBytes("binary-ish payload"));

        var response = fixture.Agent.Write(
            "/sign",
            "{\"protocol\":\"atproto\",\"payload\":\"" + raw + "\",\"payloadEncoding\":\"base64url\"}");

        using var document = JsonDocument.Parse(response.Content!);
        var signature = new HybridSignature(
            document.RootElement.GetProperty("signature").GetProperty("ed25519").GetString()!,
            document.RootElement.GetProperty("signature").GetProperty("mlDsa65").GetString()!);
        var signedPayload = Base64Url.Decode(
            document.RootElement.GetProperty("signedPayloadBase64Url").GetString()!);

        Assert.True(HybridIdentity.Verify(fixture.Identity.PublicKey, signedPayload, signature));
    }

    [Fact]
    public void Present_Request_Returns_Selective_Disclosure_Presentation()
    {
        var fixture = CreateFixture();

        var response = fixture.Agent.Write(
            "/present",
            """{"reveal":["age_over_18","eu_resident"]}""");

        var result = SdJwtWallet.VerifyPresentation(response.Content!, fixture.Identity.PublicKey);

        Assert.True(result.IsValid, result.Error);
        Assert.Equal(2, result.VerifiedClaims.Count);
        Assert.True(result.VerifiedClaims["age_over_18"].GetBoolean());
        Assert.True(result.VerifiedClaims["eu_resident"].GetBoolean());
        Assert.False(result.VerifiedClaims.ContainsKey("given_name"));
        Assert.False(result.VerifiedClaims.ContainsKey("family_name"));

        Assert.DoesNotContain("given_name", response.Content!);
        Assert.DoesNotContain("Smith", response.Content!);
        Assert.DoesNotContain("1990-01-01", response.Content!);

        Assert.Equal(response.Content, fixture.Agent.Read("/present").Content);
    }

    [Fact]
    public void Present_Without_Credential_Fails_With_NoCredential()
    {
        var fixture = CreateFixture(withCredential: false);

        var exception = Assert.Throws<FactotumException>(() =>
            fixture.Agent.Write("/present", """{"reveal":["age_over_18"]}"""));

        Assert.Equal(FactotumError.NoCredential, exception.Code);
    }

    [Fact]
    public void Present_Unknown_Claim_Fails_With_InvalidRequest()
    {
        var fixture = CreateFixture();

        var exception = Assert.Throws<FactotumException>(() =>
            fixture.Agent.Write("/present", """{"reveal":["not_a_claim"]}"""));

        Assert.Equal(FactotumError.InvalidRequest, exception.Code);
    }

    [Theory]
    [InlineData("/did")]
    [InlineData("/handles")]
    [InlineData("/trace")]
    public void ReadOnly_Files_Reject_Writes(string path)
    {
        var fixture = CreateFixture();

        var exception = Assert.Throws<FactotumException>(() =>
            fixture.Agent.Write(path, "{}"));

        Assert.Equal(FactotumError.ReadOnly, exception.Code);
    }

    [Fact]
    public void Unknown_And_Private_Paths_Are_Not_Found()
    {
        var fixture = CreateFixture();

        Assert.Equal(
            FactotumError.NotFound,
            Assert.Throws<FactotumException>(() => fixture.Agent.Read("/etc/passwd")).Code);
        Assert.Equal(
            FactotumError.NotFound,
            Assert.Throws<FactotumException>(() => fixture.Agent.Read("/private/ed25519")).Code);
        Assert.Equal(
            FactotumError.NotFound,
            Assert.Throws<FactotumException>(() => fixture.Agent.Read("/keys/seed")).Code);
        Assert.Equal(
            FactotumError.NotFound,
            Assert.Throws<FactotumException>(() => fixture.Agent.Write("/secret", "{}")).Code);
    }

    [Fact]
    public void Root_Is_A_Directory_And_List_Returns_All_Capabilities()
    {
        var fixture = CreateFixture();

        Assert.Equal(
            FactotumError.IsDirectory,
            Assert.Throws<FactotumException>(() => fixture.Agent.Read("/")).Code);

        var entries = fixture.Agent.List("/");
        var paths = entries.Select(entry => entry.Path).ToArray();

        Assert.Equal(new[] { "/did", "/handles", "/sign", "/present", "/trace" }, paths);
        Assert.All(entries, entry => Assert.False(entry.IsDirectory));

        Assert.Equal(
            FactotumError.IsNotDirectory,
            Assert.Throws<FactotumException>(() => fixture.Agent.List("/did")).Code);
    }

    [Fact]
    public void Audit_Trace_Records_Every_Request_With_Caller()
    {
        var fixture = CreateFixture();

        fixture.Agent.Read("/did", "chat-app");
        fixture.Agent.Write("/sign",
            """{"protocol":"matrix","payload":"hello"}""", "chat-app");
        fixture.Agent.Write("/present",
            """{"reveal":["age_over_18"]}""", "wallet-app");
        _ = fixture.Agent.List("/", "chat-app");

        var trace = fixture.Agent.Trace;

        Assert.Contains(trace, entry =>
            entry.Operation == "read" && entry.Path == "/did" && entry.Caller == "chat-app" && entry.Success);
        Assert.Contains(trace, entry =>
            entry.Operation == "write" && entry.Path == "/sign" && entry.Caller == "chat-app" && entry.Success);
        Assert.Contains(trace, entry =>
            entry.Operation == "write" && entry.Path == "/present" && entry.Caller == "wallet-app" && entry.Success);
        Assert.Contains(trace, entry =>
            entry.Operation == "list" && entry.Caller == "chat-app" && entry.Success);

        // Sequence numbers are strictly increasing.
        Assert.Equal(
            trace.Select(entry => entry.Sequence).OrderBy(sequence => sequence),
            trace.Select(entry => entry.Sequence));
    }

    [Fact]
    public void Audit_Trace_Includes_Failed_Requests()
    {
        var fixture = CreateFixture();

        Assert.Throws<FactotumException>(() =>
            fixture.Agent.Read("/private/ed25519", "malicious-app"));

        Assert.Contains(fixture.Agent.Trace, entry =>
            entry.Operation == "read" &&
            entry.Path == "/private/ed25519" &&
            entry.Caller == "malicious-app" &&
            !entry.Success);
    }

    [Fact]
    public void Audit_Trace_Proves_Zero_Private_Key_Exposure()
    {
        var fixture = CreateFixture();

        fixture.Agent.Read("/did");
        fixture.Agent.Write("/sign", """{"protocol":"activitypub","payload":"audit me"}""");
        fixture.Agent.Write("/present", """{"reveal":["age_over_18"]}""");

        var traceJson = fixture.Agent.Read("/trace").Content!;
        using var trace = JsonDocument.Parse(traceJson);

        Assert.False(trace.RootElement.GetProperty("privateKeysExposed").GetBoolean());
        Assert.True(trace.RootElement.GetProperty("entries").GetArrayLength() >= 4);

        var (edSeed, mlSeed) = PrivateSeeds(fixture.Identity);
        Assert.DoesNotContain(edSeed, traceJson);
        Assert.DoesNotContain(mlSeed, traceJson);

        var did = fixture.Agent.Read("/did").Content!;
        var sign = fixture.Agent.Read("/sign").Content!;
        var present = fixture.Agent.Read("/present").Content!;

        foreach (var readable in new[] { traceJson, did, sign, present })
        {
            Assert.DoesNotContain(edSeed, readable);
            Assert.DoesNotContain(mlSeed, readable);
            Assert.DoesNotContain("ed25519Seed", readable);
            Assert.DoesNotContain("mlDsa65Seed", readable);
        }
    }

    [Fact]
    public void Invalid_Sign_Requests_Are_Rejected_And_Audited()
    {
        var fixture = CreateFixture();

        Assert.Equal(
            FactotumError.InvalidRequest,
            Assert.Throws<FactotumException>(() =>
                fixture.Agent.Write("/sign", "not-json")).Code);
        Assert.Equal(
            FactotumError.InvalidRequest,
            Assert.Throws<FactotumException>(() =>
                fixture.Agent.Write("/sign", """{"protocol":"telegram","payload":"x"}""")).Code);
        Assert.Equal(
            FactotumError.InvalidRequest,
            Assert.Throws<FactotumException>(() =>
                fixture.Agent.Write("/sign", """{"protocol":"matrix"}""")).Code);
        Assert.Equal(
            FactotumError.InvalidRequest,
            Assert.Throws<FactotumException>(() =>
                fixture.Agent.Write("/sign",
                    """{"protocol":"matrix","payload":"@@@","payloadEncoding":"base64url"}""")).Code);

        Assert.Equal(4, fixture.Agent.Trace.Count(entry => !entry.Success));
    }

    [Fact]
    public void Version_Increases_After_Writes()
    {
        var fixture = CreateFixture();

        var before = fixture.Agent.Read("/sign").Version;
        fixture.Agent.Write("/sign", """{"protocol":"matrix","payload":"v"}""");
        var after = fixture.Agent.Read("/sign").Version;

        Assert.True(after > before);
    }
}
