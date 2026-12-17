using System.Text.Json;
using EnvDriftSentinel;

if (args.Contains("--test"))
{
    Environment.Exit(SelfTests.RunAll());
}

var envFile = Path.Combine(Directory.GetCurrentDirectory(), ".env");
if (File.Exists(envFile))
{
    foreach (var raw in File.ReadAllLines(envFile))
    {
        var line = raw.Trim();
        if (string.IsNullOrEmpty(line) || line.StartsWith('#')) continue;
        var eq = line.IndexOf('=');
        if (eq <= 0) continue;
        var k = line[..eq].Trim();
        var v = line[(eq + 1)..].Trim().Trim('"', '\'');
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable(k)))
        {
            Environment.SetEnvironmentVariable(k, v);
        }
    }
}

var port = Environment.GetEnvironmentVariable("PORT") ?? "8080";
var dbUrl = Environment.GetEnvironmentVariable("DATABASE_URL");
var migrationPath = Path.Combine(Directory.GetCurrentDirectory(), "migrations", "001_init.sql");

var engine = new DriftEngine();
var store = new AuditStore(dbUrl, migrationPath);

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls($"http://0.0.0.0:{port}");
builder.Services.ConfigureHttpJsonOptions(opts =>
{
    opts.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
});

var app = builder.Build();

app.UseDefaultFiles();
app.UseStaticFiles();

app.MapGet("/api/health", () => Results.Ok(new
{
    status = "ok",
    storageMode = store.StorageMode,
    schema = AuditStore.SchemaName,
    engine = "dotnet8-env-drift-sentinel"
}));

app.MapGet("/api/presets", () => Results.Ok(new
{
    presets = Presets.All()
}));

app.MapPost("/api/scan", (ScanRequest req) =>
{
    var label = string.IsNullOrWhiteSpace(req.ProjectLabel) ? "Custom Config Scan" : req.ProjectLabel.Trim();
    var presetId = string.IsNullOrWhiteSpace(req.PresetId) ? "custom" : req.PresetId.Trim();
    var result = engine.Analyze(label, req.TemplateText, req.StagingText, req.ProductionText, store.StorageMode);

    if (req.Save ?? true)
    {
        store.SaveAudit(presetId, result);
    }

    return Results.Ok(result);
});

app.MapGet("/api/history", () => Results.Ok(new
{
    storageMode = store.StorageMode,
    audits = store.ListRecent(15)
}));

Console.WriteLine($"Env Drift Sentinel (.NET 8) listening on http://0.0.0.0:{port} (storageMode={store.StorageMode})");
app.Run();
