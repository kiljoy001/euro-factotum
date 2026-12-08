using System.Text;
using EuroFactotum.Core.Credentials;
using EuroFactotum.Core.Crypto;
using EuroFactotum.Core.Did;
using EuroFactotum.Core.Factotum;

namespace EuroFactotum.Tests;

/// <summary>
/// Executable trace-refinement tests connecting the real C# implementation
/// (FactotumAgent, HybridIdentity, SdJwtWallet) directly to the formal
/// TLA+ (specs/EuroFactotum.tla) and Z3 (specs/invariants.smt2) invariants.
/// </summary>
public sealed class TlaRefinementTests
{
    private static readonly string[] AdversarialPaths =
    [
        "/private",
        "/private/ed25519",
        "/private/mldsa65",
        "/keys",
        "/seed",
        "/secret",
        "/did/../private",
        "/sign/../keys",
        "//private",
        "/PRIVATE",
        "/Ed25519",
        "/MLDSA65",
        "/../etc/passwd",
        "/unknown",
    ];

    [Fact]
    public void Factotum_RandomTrace_Preserves_Tla_And_Z3_Invariants()
    {
        var issuer = HybridIdentity.Generate();
        var holder = HybridIdentity.Generate();
        var doc = DidDocument.ForNineMint(holder.PublicKey.Fingerprint)
            .WithHybridKeys(holder.PublicKey)
            .WithActivityPub("alice@mastodon.eu")
            .WithAtProto("did:plc:eurosky77")
            .WithMatrix("@alice:matrix.eu")
            .WithHttpsService("https://mastodon.eu/users/alice")
            .WithYggdrasilService("http://[200:ab5a:efcf:14eb:70fb:a6a0:198d:b95a]:9009/did")
            .Build();

        var hiddenPiiValues = new[] { "Elena-Secret-Name-991", "1991-04-12-DOB" };
        var issued = SdJwtWallet.Issue(
            issuer,
            "did:9mint:eu-issuer",
            doc.Id,
            new[]
            {
                SdJwtClaim.Disclosed("age_over_18", true),
                SdJwtClaim.Disclosed("eu_resident", true),
                SdJwtClaim.Disclosed("given_name", hiddenPiiValues[0]),
                SdJwtClaim.Disclosed("birth_date", hiddenPiiValues[1]),
            });
        var agent = new FactotumAgent("alice", holder, doc, issued);

        var rng = new Random(20261208);
        int prevTraceCount = 0;

        for (int step = 0; step < 60; step++)
        {
            int op = rng.Next(5);
            switch (op)
            {
                case 0: // Read /did
                {
                    var entry = agent.Read("/did", "disvm-applet");
                    Assert.NotNull(entry.Content);
                    Assert.Contains("did:9mint:", entry.Content);
                    AssertNoPrivateMaterial(entry.Content!, hiddenPiiValues);
                    break;
                }
                case 1: // Read /handles
                {
                    var entry = agent.Read("/handles", "disvm-applet");
                    Assert.NotNull(entry.Content);
                    Assert.Contains("alice@mastodon.eu", entry.Content);
                    AssertNoPrivateMaterial(entry.Content!, hiddenPiiValues);
                    break;
                }
                case 2: // Sign via /sign
                {
                    var payload = $"post-{step}";
                    agent.Write("/sign", $"{{\"protocol\":\"activitypub\",\"payload\":\"{payload}\"}}", "disvm-applet");
                    var sigEntry = agent.Read("/sign", "disvm-applet");
                    Assert.NotNull(sigEntry.Content);
                    AssertNoPrivateMaterial(sigEntry.Content!, hiddenPiiValues);
                    break;
                }
                case 3: // Selective disclosure via /present (never reveal given_name or birth_date)
                {
                    agent.Write("/present", "{\"reveal\":[\"age_over_18\",\"eu_resident\"]}", "disvm-applet");
                    var presEntry = agent.Read("/present", "disvm-applet");
                    Assert.NotNull(presEntry.Content);
                    // Z3 SdJwtNonLeakage invariant: hidden PII must never appear in presentation
                    AssertNoPrivateMaterial(presEntry.Content!, hiddenPiiValues);
                    var verified = SdJwtWallet.VerifyPresentation(presEntry.Content!, issuer.PublicKey);
                    Assert.True(verified.IsValid);
                    Assert.True(verified.VerifiedClaims.ContainsKey("age_over_18"));
                    Assert.False(verified.VerifiedClaims.ContainsKey("given_name"));
                    Assert.False(verified.VerifiedClaims.ContainsKey("birth_date"));
                    break;
                }
                case 4: // Adversarial read/write on forbidden paths
                {
                    var badPath = AdversarialPaths[rng.Next(AdversarialPaths.Length)];
                    Assert.Throws<FactotumException>(() => agent.Read(badPath, "adversary"));
                    Assert.Throws<FactotumException>(() => agent.Write(badPath, "{}", "adversary"));
                    break;
                }
            }

            // TLA+ audit monotonicity invariant
            Assert.True(agent.Trace.Count > prevTraceCount,
                $"Step {step}: Factotum audit trace must strictly grow on every capability/adversarial action.");
            prevTraceCount = agent.Trace.Count;
        }
    }

    private static void AssertNoPrivateMaterial(string output, string[] hiddenPii)
    {
        foreach (var secret in hiddenPii)
        {
            Assert.DoesNotContain(secret, output, StringComparison.Ordinal);
        }
        Assert.DoesNotContain("private", output, StringComparison.OrdinalIgnoreCase);
    }
}
