using System.Text;
using System.Text.Json;
using EuroFactotum.Core.Credentials;
using EuroFactotum.Core.Crypto;

namespace EuroFactotum.Tests;

public sealed class SdJwtTests
{
    private static SdJwtIssued IssueSample(HybridIdentity issuer)
    {
        return SdJwtWallet.Issue(
            issuer,
            "did:9mint:issuer",
            "did:9mint:holder",
            new[]
            {
                SdJwtClaim.Disclosed("given_name", "Alice"),
                SdJwtClaim.Disclosed("family_name", "Smith"),
                SdJwtClaim.Disclosed("birth_date", "1990-01-01"),
                SdJwtClaim.Disclosed("age_over_18", true),
                SdJwtClaim.Disclosed("eu_resident", true),
                SdJwtClaim.Public("issuing_country", "DE"),
            });
    }

    private static string[] DisclosedNames(string presentation)
    {
        return presentation
            .Split('~')
            .Skip(1)
            .Where(segment => segment.Length > 0)
            .Select(segment => SdJwtDisclosure.Parse(segment).Name)
            .ToArray();
    }

    [Fact]
    public void Issue_Creates_Signed_Jwt_And_All_Disclosures()
    {
        var issuer = HybridIdentity.Generate();
        var issued = IssueSample(issuer);

        Assert.Equal(5, issued.Disclosures.Count);
        Assert.Equal(2, issued.Jwt.Split('.').Length - 1); // header.payload.signature

        var headerJson = Base64Url.Decode(issued.Jwt.Split('.')[0]);
        using var header = JsonDocument.Parse(headerJson);
        Assert.Equal(SdJwtWallet.Algorithm, header.RootElement.GetProperty("alg").GetString());
        Assert.Equal("sd+jwt", header.RootElement.GetProperty("typ").GetString());

        var payloadJson = Base64Url.Decode(issued.Jwt.Split('.')[1]);
        using var payload = JsonDocument.Parse(payloadJson);
        Assert.Equal("sha-256", payload.RootElement.GetProperty("_sd_alg").GetString());
        Assert.Equal(5, payload.RootElement.GetProperty("_sd").GetArrayLength());
        Assert.Equal("DE", payload.RootElement.GetProperty("issuing_country").GetString());

        // Disclosable values must not leak into the signed payload.
        Assert.False(payload.RootElement.TryGetProperty("given_name", out _));
        Assert.False(payload.RootElement.TryGetProperty("age_over_18", out _));
    }

    [Fact]
    public void Presentation_Reveals_Only_The_Requested_Claims()
    {
        var issuer = HybridIdentity.Generate();
        var issued = IssueSample(issuer);

        var presentation = SdJwtWallet.Present(issued, new[] { "age_over_18", "eu_resident" });

        Assert.Equal(new[] { "age_over_18", "eu_resident" }, presentation.RevealedClaims);
        Assert.Equal(new[] { "age_over_18", "eu_resident" }, DisclosedNames(presentation.Serialized));

        // The hidden claims are not merely encoded: their disclosures are absent.
        Assert.DoesNotContain("given_name", DisclosedNames(presentation.Serialized));
        Assert.DoesNotContain("family_name", DisclosedNames(presentation.Serialized));
        Assert.DoesNotContain("birth_date", DisclosedNames(presentation.Serialized));
        Assert.DoesNotContain("given_name", presentation.Serialized);
        Assert.DoesNotContain("Smith", presentation.Serialized);
        Assert.DoesNotContain("1990-01-01", presentation.Serialized);
    }

    [Fact]
    public void VerifyPresentation_Returns_Only_Verified_Disclosed_Claims()
    {
        var issuer = HybridIdentity.Generate();
        var issued = IssueSample(issuer);
        var presentation = SdJwtWallet.Present(issued, new[] { "age_over_18", "eu_resident" });

        var result = SdJwtWallet.VerifyPresentation(presentation.Serialized, issuer.PublicKey);

        Assert.True(result.IsValid, result.Error);
        Assert.Equal(2, result.VerifiedClaims.Count);
        Assert.True(result.VerifiedClaims["age_over_18"].GetBoolean());
        Assert.True(result.VerifiedClaims["eu_resident"].GetBoolean());
        Assert.False(result.VerifiedClaims.ContainsKey("given_name"));
        Assert.False(result.VerifiedClaims.ContainsKey("family_name"));
        Assert.False(result.VerifiedClaims.ContainsKey("birth_date"));
        Assert.Equal(new[] { "age_over_18", "eu_resident" }, result.RevealedClaimNames);

        // Non-disclosed, always-visible claims remain visible.
        Assert.Equal("DE", result.PayloadClaims["issuing_country"].GetString());
        Assert.Equal("did:9mint:issuer", result.PayloadClaims["iss"].GetString());
    }

    [Fact]
    public void Full_Issuance_Serialization_Verifies()
    {
        var issuer = HybridIdentity.Generate();
        var issued = IssueSample(issuer);

        var result = SdJwtWallet.VerifyPresentation(issued.Serialize(), issuer.PublicKey);

        Assert.True(result.IsValid, result.Error);
        Assert.Equal(5, result.VerifiedClaims.Count);
        Assert.Equal("Alice", result.VerifiedClaims["given_name"].GetString());
    }

    [Fact]
    public void Revealing_A_NonDisclosable_Claim_Throws()
    {
        var issuer = HybridIdentity.Generate();
        var issued = IssueSample(issuer);

        Assert.Throws<ArgumentException>(() =>
            SdJwtWallet.Present(issued, new[] { "issuing_country" }));
        Assert.Throws<ArgumentException>(() =>
            SdJwtWallet.Present(issued, new[] { "does_not_exist" }));
    }

    [Fact]
    public void Tampered_Disclosure_Is_Rejected()
    {
        var issuer = HybridIdentity.Generate();
        var issued = IssueSample(issuer);
        var presentation = SdJwtWallet.Present(issued, new[] { "age_over_18" });

        var parts = presentation.Serialized.Split('~').ToList();
        var original = SdJwtDisclosure.Parse(parts[1]);
        var forged = Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(new object?[]
        {
            original.SaltBase64Url,
            original.Name,
            false,
        }));
        parts[1] = forged;

        var result = SdJwtWallet.VerifyPresentation(
            string.Join('~', parts),
            issuer.PublicKey);

        Assert.False(result.IsValid);
        Assert.Contains("digest", result.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Replaced_Disclosure_With_Unknown_Digest_Is_Rejected()
    {
        var issuer = HybridIdentity.Generate();
        var issued = IssueSample(issuer);
        var presentation = SdJwtWallet.Present(issued, new[] { "age_over_18" });

        var forged = SdJwtDisclosure.Create("age_over_18", true);
        var parts = presentation.Serialized.Split('~').ToList();
        parts[1] = forged.Encoded;

        var result = SdJwtWallet.VerifyPresentation(
            string.Join('~', parts),
            issuer.PublicKey);

        Assert.False(result.IsValid);
    }

    [Fact]
    public void Tampered_Jwt_Signature_Is_Rejected()
    {
        var issuer = HybridIdentity.Generate();
        var issued = IssueSample(issuer);
        var presentation = SdJwtWallet.Present(issued, new[] { "age_over_18" });

        var parts = presentation.Serialized.Split('~');
        var jwt = parts[0].Split('.');
        var signature = Base64Url.Decode(jwt[2]);
        signature[0] ^= 0x01;
        jwt[2] = Base64Url.Encode(signature);
        parts[0] = string.Join('.', jwt);

        var result = SdJwtWallet.VerifyPresentation(
            string.Join('~', parts),
            issuer.PublicKey);

        Assert.False(result.IsValid);
        Assert.Contains("signature", result.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Wrong_Issuer_Key_Is_Rejected()
    {
        var issuer = HybridIdentity.Generate();
        var attacker = HybridIdentity.Generate();
        var issued = IssueSample(issuer);
        var presentation = SdJwtWallet.Present(issued, new[] { "age_over_18" });

        var result = SdJwtWallet.VerifyPresentation(presentation.Serialized, attacker.PublicKey);

        Assert.False(result.IsValid);
    }

    [Fact]
    public void Expired_Credential_Is_Rejected()
    {
        var issuer = HybridIdentity.Generate();
        var issued = SdJwtWallet.Issue(
            issuer,
            "did:9mint:issuer",
            "did:9mint:holder",
            new[] { SdJwtClaim.Disclosed("age_over_18", true) },
            issuedAt: DateTimeOffset.UtcNow.AddHours(-2),
            expires: DateTimeOffset.UtcNow.AddHours(-1));

        var result = SdJwtWallet.VerifyPresentation(issued.Serialize(), issuer.PublicKey);

        Assert.False(result.IsValid);
        Assert.Contains("expired", result.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Malformed_Presentation_Is_Rejected()
    {
        var issuer = HybridIdentity.Generate();

        Assert.False(SdJwtWallet.VerifyPresentation("not-a-jwt", issuer.PublicKey).IsValid);
        Assert.False(SdJwtWallet.VerifyPresentation("a.b.c", issuer.PublicKey).IsValid);
        Assert.False(SdJwtWallet.VerifyPresentation(string.Empty, issuer.PublicKey).IsValid);
    }

    [Fact]
    public void Duplicate_And_Reserved_Claims_Are_Rejected()
    {
        var issuer = HybridIdentity.Generate();

        Assert.Throws<ArgumentException>(() => SdJwtWallet.Issue(
            issuer,
            "did:9mint:issuer",
            "did:9mint:holder",
            new[]
            {
                SdJwtClaim.Disclosed("age_over_18", true),
                SdJwtClaim.Disclosed("age_over_18", false),
            }));

        Assert.Throws<ArgumentException>(() => SdJwtWallet.Issue(
            issuer,
            "did:9mint:issuer",
            "did:9mint:holder",
            new[] { SdJwtClaim.Public("iss", "attacker") }));
    }

    [Fact]
    public void Disclosure_Salt_Is_At_Least_128_Bits()
    {
        var disclosure = SdJwtDisclosure.Create("age_over_18", true);

        Assert.True(Base64Url.Decode(disclosure.SaltBase64Url).Length >= 16);
        Assert.Equal(disclosure.Encoded, SdJwtDisclosure.Parse(disclosure.Encoded).Encoded);
        Assert.Equal(disclosure.Digest, SdJwtDisclosure.Parse(disclosure.Encoded).Digest);
    }

    [Fact]
    public void Disclosure_With_Short_Salt_Is_Rejected()
    {
        var shortSalt = Base64Url.Encode(Encoding.UTF8.GetBytes("too-short"));
        var encoded = Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(new object?[]
        {
            shortSalt,
            "age_over_18",
            true,
        }));

        Assert.Throws<FormatException>(() => SdJwtDisclosure.Parse(encoded));
    }
}
