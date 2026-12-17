using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace EnvDriftSentinel;

/// <summary>
/// Analyzes multi-environment config drift, detects secret leaks (regex + Shannon entropy),
/// validates production safety invariants, and generates masked deployment patches.
/// </summary>
public sealed partial class DriftEngine
{
    private static readonly string[] SensitiveKeyHints =
    [
        "SECRET", "PASSWORD", "PASS", "TOKEN", "API_KEY", "APIKEY", "PRIVATE_KEY",
        "CLIENT_SECRET", "DATABASE_URL", "CONNECTIONSTRING", "JWT", "SIGNING_KEY", "ACCESS_KEY"
    ];

    private static readonly string[] WeakPlaceholders =
    [
        "changeme", "change_me", "your_secret_here", "replace_me", "password", "password123",
        "admin123", "test1234", "secret", "example", "todo", "xxx", "placeholder"
    ];

    private static readonly (string Rule, string Label, Regex Pattern)[] SecretPatterns =
    [
        ("AWS_ACCESS_KEY_LEAK", "AWS Access Key ID", new Regex(@"AKIA[0-9A-Z]{16}", RegexOptions.Compiled)),
        ("GITHUB_PAT_LEAK", "GitHub Personal Access Token", new Regex(@"(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})", RegexOptions.Compiled)),
        ("STRIPE_LIVE_KEY_LEAK", "Stripe Live Secret Key", new Regex(@"sk_live_[0-9a-zA-Z]{16,}", RegexOptions.Compiled)),
        ("PRIVATE_KEY_LEAK", "PEM Private Key Block", new Regex(@"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", RegexOptions.Compiled)),
        ("JWT_TOKEN_LEAK", "Hardcoded JWT Credential", new Regex(@"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", RegexOptions.Compiled)),
        ("POSTGRES_CRED_LEAK", "Embedded PostgreSQL Password", new Regex(@"postgres(?:ql)?://[^:\s/]+:([^@\s/]{6,})@", RegexOptions.Compiled | RegexOptions.IgnoreCase))
    ];

    public ScanResult Analyze(
        string projectLabel,
        string? templateRaw,
        string? stagingRaw,
        string? productionRaw,
        string storageMode = "memory")
    {
        var template = ConfigParser.Parse(templateRaw);
        var staging = ConfigParser.Parse(stagingRaw);
        var prod = ConfigParser.Parse(productionRaw);

        var allKeys = template.Keys
            .Union(staging.Keys, StringComparer.Ordinal)
            .Union(prod.Keys, StringComparer.Ordinal)
            .OrderBy(k => k, StringComparer.Ordinal)
            .ToList();

        var findings = new List<DriftFinding>();
        var matrix = new List<MatrixRow>();
        var missingProdKeys = new List<string>();

        int secretLeaks = 0;
        int missingKeys = 0;
        int driftWarnings = 0;
        int undocumentedKeys = 0;

        foreach (var key in allKeys)
        {
            bool inTpl = template.TryGetValue(key, out var tplVal);
            bool inStg = staging.TryGetValue(key, out var stgVal);
            bool inPrd = prod.TryGetValue(key, out var prdVal);

            bool isSensitive = IsSensitiveKey(key);
            string rowStatus = "synced";

            if (inTpl && !string.IsNullOrWhiteSpace(tplVal))
            {
                var leak = DetectSecretLeak(key, tplVal);
                if (leak is not null)
                {
                    secretLeaks++;
                    rowStatus = "leak";
                    findings.Add(new DriftFinding(
                        "critical",
                        leak.Value.Rule,
                        key,
                        "Template (.env.example)",
                        MaskValue(tplVal, true),
                        $"{leak.Value.Label} detected inside committed template config. Anyone cloning the repository can harvest this credential.",
                        $"Rotate the exposed credential immediately and replace `{key}` in `.env.example` with a safe placeholder like `<SET_IN_VAULT>`."
                    ));
                }
            }

            if (inTpl && !inPrd)
            {
                missingKeys++;
                missingProdKeys.Add(key);
                if (rowStatus == "synced") rowStatus = "missing";
                findings.Add(new DriftFinding(
                    "critical",
                    "MISSING_IN_PRODUCTION",
                    key,
                    "Production",
                    "(missing)",
                    $"Key `{key}` is declared in `.env.example`{(inStg ? " and present in Staging" : "")}, but absent in Production. Deployment may crash on startup or fail silently.",
                    $"Inject `{key}` into Production environment variables (Dokploy / Vault / K8s Secret) before promoting this release."
                ));
            }
            else if (inTpl && !inStg)
            {
                driftWarnings++;
                if (rowStatus == "synced") rowStatus = "drift";
                findings.Add(new DriftFinding(
                    "warning",
                    "MISSING_IN_STAGING",
                    key,
                    "Staging",
                    "(missing)",
                    $"Key `{key}` exists in template and Production, but is missing in Staging, reducing pre-release test parity.",
                    $"Add a non-production value for `{key}` in Staging so integration tests match Production config shape."
                ));
            }

            if (!inTpl && (inPrd || inStg))
            {
                undocumentedKeys++;
                if (rowStatus == "synced") rowStatus = "undocumented";
                var envName = inPrd && inStg ? "Staging & Production" : (inPrd ? "Production" : "Staging");
                var sample = inPrd ? prdVal! : stgVal!;
                findings.Add(new DriftFinding(
                    "info",
                    "UNDOCUMENTED_KEY",
                    key,
                    envName,
                    MaskValue(sample, isSensitive),
                    $"Key `{key}` is active in {envName} but missing from `.env.example`, causing onboarding friction and hidden runtime dependencies.",
                    $"Document `{key}=<placeholder>` in `.env.example` or remove it if deprecated."
                ));
            }

            if (inPrd)
            {
                var prdTrim = prdVal?.Trim() ?? "";
                if (string.IsNullOrEmpty(prdTrim))
                {
                    missingKeys++;
                    missingProdKeys.Add(key);
                    if (rowStatus == "synced") rowStatus = "missing";
                    findings.Add(new DriftFinding(
                        "critical",
                        "EMPTY_PRODUCTION_VALUE",
                        key,
                        "Production",
                        "(empty)",
                        $"Key `{key}` is declared in Production with an empty string value.",
                        $"Populate `{key}` with a valid production value before deploy."
                    ));
                }
                else
                {
                    if (isSensitive && IsWeakPlaceholder(prdTrim))
                    {
                        secretLeaks++;
                        rowStatus = "leak";
                        findings.Add(new DriftFinding(
                            "critical",
                            "WEAK_PRODUCTION_SECRET",
                            key,
                            "Production",
                            MaskValue(prdTrim, true),
                            $"Production secret `{key}` still uses a weak or placeholder value.",
                            $"Generate a 32-byte cryptographically random secret for `{key}` and update Production."
                        ));
                    }

                    if ((key.Contains("URL", StringComparison.OrdinalIgnoreCase) ||
                         key.Contains("HOST", StringComparison.OrdinalIgnoreCase) ||
                         key.Contains("ENDPOINT", StringComparison.OrdinalIgnoreCase)) &&
                        (prdTrim.Contains("localhost", StringComparison.OrdinalIgnoreCase) ||
                         prdTrim.Contains("127.0.0.1", StringComparison.OrdinalIgnoreCase)))
                    {
                        driftWarnings++;
                        if (rowStatus == "synced") rowStatus = "drift";
                        findings.Add(new DriftFinding(
                            "warning",
                            "LOCALHOST_IN_PRODUCTION",
                            key,
                            "Production",
                            MaskValue(prdTrim, isSensitive),
                            $"Production endpoint `{key}` points to a loopback address (`localhost` / `127.0.0.1`).",
                            $"Update `{key}` to the live production hostname or internal cluster service DNS."
                        ));
                    }

                    if (key.Contains("DATABASE_URL", StringComparison.OrdinalIgnoreCase) &&
                        prdTrim.StartsWith("postgres", StringComparison.OrdinalIgnoreCase) &&
                        !prdTrim.Contains("sslmode=require", StringComparison.OrdinalIgnoreCase) &&
                        !prdTrim.Contains("sslmode=verify", StringComparison.OrdinalIgnoreCase))
                    {
                        driftWarnings++;
                        if (rowStatus == "synced") rowStatus = "drift";
                        findings.Add(new DriftFinding(
                            "warning",
                            "POSTGRES_TLS_MISSING",
                            key,
                            "Production",
                            MaskValue(prdTrim, true),
                            $"Production `{key}` does not enforce `sslmode=require`, risking plaintext database traffic.",
                            $"Append `?sslmode=require` to `{key}` in Production."
                        ));
                    }

                    if ((key.Contains("DEBUG", StringComparison.OrdinalIgnoreCase) ||
                         key.Equals("ASPNETCORE_ENVIRONMENT", StringComparison.OrdinalIgnoreCase)) &&
                        (prdTrim.Equals("true", StringComparison.OrdinalIgnoreCase) ||
                         prdTrim.Equals("Development", StringComparison.OrdinalIgnoreCase)))
                    {
                        driftWarnings++;
                        if (rowStatus == "synced") rowStatus = "drift";
                        findings.Add(new DriftFinding(
                            "warning",
                            "DEBUG_MODE_IN_PRODUCTION",
                            key,
                            "Production",
                            prdTrim,
                            $"Key `{key}` is set to `{prdTrim}` in Production, which can expose stack traces and developer diagnostics.",
                            $"Set `{key}` to `false` or `Production` before deployment."
                        ));
                    }

                    if (isSensitive && inStg && !string.IsNullOrWhiteSpace(stgVal) &&
                        string.Equals(stgVal.Trim(), prdTrim, StringComparison.Ordinal) &&
                        !IsWeakPlaceholder(prdTrim))
                    {
                        driftWarnings++;
                        if (rowStatus == "synced") rowStatus = "drift";
                        findings.Add(new DriftFinding(
                            "warning",
                            "SHARED_STAGING_PROD_SECRET",
                            key,
                            "Staging & Production",
                            MaskValue(prdTrim, true),
                            $"Staging and Production share the exact same credential for `{key}`. A staging compromise would grant production access.",
                            $"Issue distinct credentials for Staging and Production for `{key}`."
                        ));
                    }

                    if ((key.EndsWith("PORT", StringComparison.OrdinalIgnoreCase) ||
                         key.EndsWith("_MS", StringComparison.OrdinalIgnoreCase) ||
                         key.EndsWith("_SECONDS", StringComparison.OrdinalIgnoreCase)) &&
                        (!int.TryParse(prdTrim, out var num) || num <= 0))
                    {
                        driftWarnings++;
                        if (rowStatus == "synced") rowStatus = "drift";
                        findings.Add(new DriftFinding(
                            "warning",
                            "INVALID_NUMERIC_VALUE",
                            key,
                            "Production",
                            prdTrim,
                            $"Expected positive integer for `{key}`, but Production has `{prdTrim}`.",
                            $"Correct `{key}` to a valid positive integer (e.g. `8080` or `5000`)."
                        ));
                    }
                }
            }

            matrix.Add(new MatrixRow(
                key,
                inTpl,
                inStg,
                inPrd,
                inTpl ? MaskValue(tplVal!, isSensitive) : "—",
                inStg ? MaskValue(stgVal!, isSensitive) : "—",
                inPrd ? MaskValue(prdVal!, isSensitive) : "—",
                rowStatus
            ));
        }

        findings.Sort((a, b) => SeverityRank(a.Severity).CompareTo(SeverityRank(b.Severity)));

        string verdict = (secretLeaks > 0 || missingKeys > 0) ? "BLOCK_DEPLOY"
            : (driftWarnings > 0 ? "WARN_DRIFT" : "CONFIG_SYNCED");

        var counts = new ScanCounts(allKeys.Count, secretLeaks, missingKeys, driftWarnings, undocumentedKeys);
        var (dotEnvPatch, dockerFlags, appSettingsPatch) = BuildPatches(missingProdKeys.Distinct().ToList(), template);

        return new ScanResult(
            projectLabel,
            verdict,
            counts,
            findings,
            matrix,
            dotEnvPatch,
            dockerFlags,
            appSettingsPatch,
            storageMode
        );
    }

    private static int SeverityRank(string sev) => sev switch
    {
        "critical" => 0,
        "warning" => 1,
        _ => 2
    };

    public static bool IsSensitiveKey(string key) =>
        SensitiveKeyHints.Any(h => key.Contains(h, StringComparison.OrdinalIgnoreCase));

    private static bool IsWeakPlaceholder(string val)
    {
        var lower = val.Trim().ToLowerInvariant();
        if (lower.StartsWith('<') && lower.EndsWith('>')) return true;
        return WeakPlaceholders.Any(w => lower == w) || lower.StartsWith("your_", StringComparison.Ordinal) || lower.Contains("changeme", StringComparison.Ordinal) || lower.Contains("placeholder", StringComparison.Ordinal) || lower.Contains("replace_me", StringComparison.Ordinal);
    }

    private static (string Rule, string Label)? DetectSecretLeak(string key, string value)
    {
        if (IsWeakPlaceholder(value)) return null;
        if (value.Contains("username:password@", StringComparison.OrdinalIgnoreCase)) return null;

        foreach (var (rule, label, regex) in SecretPatterns)
        {
            if (regex.IsMatch(value))
            {
                return (rule, label);
            }
        }

        if (IsSensitiveKey(key) && value.Length >= 24 && ShannonEntropy(value) >= 3.85)
        {
            return ("HIGH_ENTROPY_SECRET", "High-entropy credential");
        }

        return null;
    }

    public static double ShannonEntropy(string input)
    {
        if (string.IsNullOrEmpty(input)) return 0;
        var freq = new Dictionary<char, int>();
        foreach (var c in input) freq[c] = freq.GetValueOrDefault(c) + 1;
        double len = input.Length;
        double entropy = 0;
        foreach (var count in freq.Values)
        {
            double p = count / len;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    public static string MaskValue(string val, bool sensitive)
    {
        if (string.IsNullOrEmpty(val)) return "(empty)";
        if (!sensitive) return val.Length > 38 ? val[..35] + "..." : val;
        if (val.Length <= 6) return "••••••";
        return $"{val[..3]}••••{val[^3..]}";
    }

    private static (string DotEnv, string Docker, string JsonPatch) BuildPatches(
        List<string> missingProdKeys, Dictionary<string, string> template)
    {
        if (missingProdKeys.Count == 0)
        {
            return (
                "# All template keys are present in Production.\n# No missing-key patch required.",
                "# Production environment variables match .env.example.",
                "{\n  \"_status\": \"All required keys present in Production\"\n}"
            );
        }

        var envSb = new StringBuilder("# Missing Production keys detected against .env.example\n");
        var dockerSb = new StringBuilder("# Append these runtime flags to docker run / Dokploy Env\n");
        var jsonMap = new Dictionary<string, string>();

        foreach (var k in missingProdKeys)
        {
            var hint = IsSensitiveKey(k) ? "<SET_FROM_SECRET_MANAGER>"
                : (template.TryGetValue(k, out var tv) && !string.IsNullOrWhiteSpace(tv) ? tv : "<SET_VALUE>");
            envSb.Append(k).Append('=').AppendLine(hint);
            dockerSb.Append("  -e ").Append(k).Append("=\"").Append(hint).AppendLine("\" \\");
            jsonMap[k] = hint;
        }

        var jsonPatch = JsonSerializer.Serialize(jsonMap, new JsonSerializerOptions { WriteIndented = true });
        return (envSb.ToString().TrimEnd(), dockerSb.ToString().TrimEnd(), jsonPatch);
    }
}
