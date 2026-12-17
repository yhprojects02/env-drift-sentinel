using System.Text.Json;

namespace EnvDriftSentinel;

/// <summary>
/// Parses both standard .env key-value files (with comments, export prefixes, quoted values)
/// and nested JSON config files (such as ASP.NET Core appsettings.json) into flattened key maps.
/// </summary>
public static class ConfigParser
{
    public static Dictionary<string, string> Parse(string? raw)
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(raw)) return map;

        var trimmed = raw.Trim();
        if (trimmed.StartsWith('{'))
        {
            try
            {
                using var doc = JsonDocument.Parse(trimmed);
                FlattenJson(doc.RootElement, "", map);
                return map;
            }
            catch
            {
                // Fall through to .env line parser if JSON is malformed
            }
        }

        foreach (var rawLine in trimmed.Split('\n'))
        {
            var line = rawLine.Trim();
            if (string.IsNullOrEmpty(line) || line.StartsWith('#')) continue;
            if (line.StartsWith("export ", StringComparison.Ordinal))
            {
                line = line["export ".Length..].Trim();
            }

            var eq = line.IndexOf('=');
            if (eq <= 0) continue;

            var key = line[..eq].Trim();
            var val = line[(eq + 1)..].Trim();

            if (val.Length >= 2 && (val.StartsWith('"') || val.StartsWith('\'')))
            {
                char quote = val[0];
                int closeIdx = val.IndexOf(quote, 1);
                if (closeIdx > 0)
                {
                    val = val[1..closeIdx];
                }
            }
            else
            {
                var hashIdx = val.IndexOf(" #", StringComparison.Ordinal);
                if (hashIdx >= 0) val = val[..hashIdx].Trim();
            }

            if (!string.IsNullOrEmpty(key))
            {
                map[key] = val;
            }
        }

        return map;
    }

    private static void FlattenJson(JsonElement el, string prefix, Dictionary<string, string> map)
    {
        switch (el.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var prop in el.EnumerateObject())
                {
                    var key = string.IsNullOrEmpty(prefix) ? prop.Name : $"{prefix}__{prop.Name}";
                    FlattenJson(prop.Value, key, map);
                }
                break;
            case JsonValueKind.Array:
                int idx = 0;
                foreach (var item in el.EnumerateArray())
                {
                    FlattenJson(item, $"{prefix}__{idx++}", map);
                }
                break;
            case JsonValueKind.String:
                map[prefix] = el.GetString() ?? "";
                break;
            case JsonValueKind.Null:
                map[prefix] = "";
                break;
            default:
                map[prefix] = el.ToString();
                break;
        }
    }
}
