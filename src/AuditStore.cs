using Npgsql;

namespace EnvDriftSentinel;

/// <summary>
/// Persists masked audit metadata into PostgreSQL schema `env_drift_sentinel`
/// via Npgsql, with graceful in-memory fallback when DATABASE_URL is unreachable.
/// </summary>
public sealed class AuditStore
{
    public const string SchemaName = "env_drift_sentinel";
    private readonly string? _connectionString;
    private volatile string _storageMode = "memory";
    private readonly object _memLock = new();
    private readonly LinkedList<AuditRow> _memoryRows = new();
    private int _memSeq = 1;

    public AuditStore(string? databaseUrl, string migrationPath)
    {
        _connectionString = ConvertToNpgsqlConnectionString(databaseUrl);
        if (!string.IsNullOrEmpty(_connectionString))
        {
            TryInitializePostgres(migrationPath);
        }
    }

    public string StorageMode => _storageMode;

    private static string? ConvertToNpgsqlConnectionString(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        if (!raw.StartsWith("postgres://", StringComparison.OrdinalIgnoreCase) &&
            !raw.StartsWith("postgresql://", StringComparison.OrdinalIgnoreCase))
        {
            return raw;
        }

        try
        {
            var uri = new Uri(raw);
            var builder = new NpgsqlConnectionStringBuilder
            {
                Host = uri.Host,
                Port = uri.Port > 0 ? uri.Port : 5432,
                Database = uri.AbsolutePath.TrimStart('/'),
                Timeout = 4,
                CommandTimeout = 8,
                MaxPoolSize = 4
            };

            if (!string.IsNullOrEmpty(uri.UserInfo))
            {
                var parts = uri.UserInfo.Split(':', 2);
                builder.Username = Uri.UnescapeDataString(parts[0]);
                if (parts.Length > 1) builder.Password = Uri.UnescapeDataString(parts[1]);
            }

            if (!string.IsNullOrEmpty(uri.Query))
            {
                var q = uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries);
                foreach (var pair in q)
                {
                    var kv = pair.Split('=', 2);
                    if (kv.Length == 2 && kv[0].Equals("sslmode", StringComparison.OrdinalIgnoreCase))
                    {
                        if (Enum.TryParse<SslMode>(kv[1], true, out var mode))
                        {
                            builder.SslMode = mode;
                        }
                    }
                }
            }

            return builder.ConnectionString;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[AuditStore] Invalid DATABASE_URL, falling back to memory: {ex.Message}");
            return null;
        }
    }

    private void TryInitializePostgres(string migrationPath)
    {
        try
        {
            using var conn = new NpgsqlConnection(_connectionString);
            conn.Open();
            if (File.Exists(migrationPath))
            {
                var sql = File.ReadAllText(migrationPath);
                using var cmd = new NpgsqlCommand(sql, conn);
                cmd.ExecuteNonQuery();
            }
            _storageMode = "postgres";
            Console.WriteLine($"[AuditStore] Connected to PostgreSQL schema: {SchemaName}");
        }
        catch (Exception ex)
        {
            _storageMode = "memory";
            Console.Error.WriteLine($"[AuditStore] PostgreSQL unreachable, using memory fallback: {ex.Message}");
        }
    }

    public void SaveAudit(string presetId, ScanResult result)
    {
        if (_storageMode == "postgres" && !string.IsNullOrEmpty(_connectionString))
        {
            try
            {
                using var conn = new NpgsqlConnection(_connectionString);
                conn.Open();
                const string sql = """
                    INSERT INTO env_drift_sentinel.drift_audits
                    (preset_id, project_label, verdict, total_keys, secret_leaks, missing_keys, drift_warnings, undocumented_keys)
                    VALUES (@preset, @label, @verdict, @total, @leaks, @missing, @warnings, @undoc)
                    """;
                using var cmd = new NpgsqlCommand(sql, conn);
                cmd.Parameters.AddWithValue("preset", presetId);
                cmd.Parameters.AddWithValue("label", result.ProjectLabel);
                cmd.Parameters.AddWithValue("verdict", result.Verdict);
                cmd.Parameters.AddWithValue("total", result.Counts.TotalKeys);
                cmd.Parameters.AddWithValue("leaks", result.Counts.SecretLeaks);
                cmd.Parameters.AddWithValue("missing", result.Counts.MissingKeys);
                cmd.Parameters.AddWithValue("warnings", result.Counts.DriftWarnings);
                cmd.Parameters.AddWithValue("undoc", result.Counts.UndocumentedKeys);
                cmd.ExecuteNonQuery();
                return;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[AuditStore] Write failed, falling back to memory: {ex.Message}");
            }
        }

        lock (_memLock)
        {
            _memoryRows.AddFirst(new AuditRow(
                _memSeq++,
                presetId,
                result.ProjectLabel,
                result.Verdict,
                result.Counts.TotalKeys,
                result.Counts.SecretLeaks,
                result.Counts.MissingKeys,
                result.Counts.DriftWarnings,
                result.Counts.UndocumentedKeys,
                DateTime.UtcNow.ToString("O")
            ));
            while (_memoryRows.Count > 25) _memoryRows.RemoveLast();
        }
    }

    public List<AuditRow> ListRecent(int limit = 15)
    {
        int safeLimit = Math.Clamp(limit, 1, 50);
        if (_storageMode == "postgres" && !string.IsNullOrEmpty(_connectionString))
        {
            try
            {
                var list = new List<AuditRow>();
                using var conn = new NpgsqlConnection(_connectionString);
                conn.Open();
                const string sql = """
                    SELECT id, preset_id, project_label, verdict, total_keys, secret_leaks,
                           missing_keys, drift_warnings, undocumented_keys, created_at
                    FROM env_drift_sentinel.drift_audits
                    ORDER BY created_at DESC
                    LIMIT @lim
                    """;
                using var cmd = new NpgsqlCommand(sql, conn);
                cmd.Parameters.AddWithValue("lim", safeLimit);
                using var r = cmd.ExecuteReader();
                while (r.Read())
                {
                    list.Add(new AuditRow(
                        r.GetInt32(0),
                        r.GetString(1),
                        r.GetString(2),
                        r.GetString(3),
                        r.GetInt32(4),
                        r.GetInt32(5),
                        r.GetInt32(6),
                        r.GetInt32(7),
                        r.GetInt32(8),
                        r.GetFieldValue<DateTimeOffset>(9).UtcDateTime.ToString("O")
                    ));
                }
                return list;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[AuditStore] Read failed, returning memory fallback: {ex.Message}");
            }
        }

        lock (_memLock)
        {
            return _memoryRows.Take(safeLimit).ToList();
        }
    }
}
