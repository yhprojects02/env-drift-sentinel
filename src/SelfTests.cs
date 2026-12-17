namespace EnvDriftSentinel;

/// <summary>
/// Built-in 16-assertion verification suite invoked via `dotnet run -- --test`.
/// </summary>
public static class SelfTests
{
    private static int _passed;
    private static int _failed;

    private static void Check(string name, bool condition)
    {
        if (condition)
        {
            Console.WriteLine($"[PASS] {name}");
            _passed++;
        }
        else
        {
            Console.WriteLine($"[FAIL] {name}");
            _failed++;
        }
    }

    public static int RunAll()
    {
        _passed = 0;
        _failed = 0;

        var parsedEnv = ConfigParser.Parse("# comment\nexport PORT=8080\nNAME=\"EasyFlow\" # inline\nEMPTY=\n");
        Check("ConfigParser parses export prefix and strips comments", parsedEnv.GetValueOrDefault("PORT") == "8080");
        Check("ConfigParser unquotes double-quoted .env values", parsedEnv.GetValueOrDefault("NAME") == "EasyFlow");

        var parsedJson = ConfigParser.Parse("{\"Database\":{\"Host\":\"db.local\",\"Port\":5432}}");
        Check("ConfigParser flattens nested JSON keys with __", parsedJson.GetValueOrDefault("Database__Host") == "db.local");
        Check("ConfigParser preserves numeric JSON properties", parsedJson.GetValueOrDefault("Database__Port") == "5432");

        var presets = Presets.All();
        Check("Presets.All returns 4 realistic scenarios", presets.Count == 4);

        var engine = new DriftEngine();

        var p1 = presets[0];
        var r1 = engine.Analyze(p1.Label, p1.TemplateText, p1.StagingText, p1.ProductionText);
        Check("MY/SG E-Invoice scenario triggers BLOCK_DEPLOY", r1.Verdict == "BLOCK_DEPLOY");
        Check("Detects committed credential leaks in .env.example", r1.Counts.SecretLeaks >= 2);
        Check("Detects missing required keys in Production", r1.Counts.MissingKeys >= 1);
        Check("Catches DEBUG_MODE=true and invalid numeric port/timeout", r1.Findings.Any(f => f.Rule == "DEBUG_MODE_IN_PRODUCTION") && r1.Findings.Any(f => f.Rule == "INVALID_NUMERIC_VALUE"));
        Check("Catches shared Staging/Production webhook signing key", r1.Findings.Any(f => f.Rule == "SHARED_STAGING_PROD_SECRET"));
        Check("Generates masked .env patch for missing Production keys", r1.DotEnvPatch.Contains("LHDN_CLIENT_SECRET=<SET_FROM_SECRET_MANAGER>"));

        var p2 = presets[1];
        var r2 = engine.Analyze(p2.Label, p2.TemplateText, p2.StagingText, p2.ProductionText);
        Check("JSON appsettings catches localhost URL in Production", r2.Findings.Any(f => f.Rule == "LOCALHOST_IN_PRODUCTION"));
        Check("JSON appsettings catches weak placeholder secret in Production", r2.Findings.Any(f => f.Rule == "WEAK_PRODUCTION_SECRET"));

        var p3 = presets[2];
        var r3 = engine.Analyze(p3.Label, p3.TemplateText, p3.StagingText, p3.ProductionText);
        Check("Staging parity gap returns WARN_DRIFT", r3.Verdict == "WARN_DRIFT");
        Check("Flags undocumented Production key", r3.Counts.UndocumentedKeys >= 1);

        var p4 = presets[3];
        var r4 = engine.Analyze(p4.Label, p4.TemplateText, p4.StagingText, p4.ProductionText);
        Check("Clean synced production returns CONFIG_SYNCED with 0 leaks", r4.Verdict == "CONFIG_SYNCED" && r4.Counts.SecretLeaks == 0);

        Console.WriteLine($"\nSummary: {_passed} passed, {_failed} failed");
        return _failed == 0 ? 0 : 1;
    }
}
