namespace EnvDriftSentinel;

public record PresetScenario(
    string Id,
    string Label,
    string Summary,
    string Format,
    string TemplateText,
    string StagingText,
    string ProductionText
);

public record ScanRequest(
    string? PresetId,
    string? ProjectLabel,
    string? TemplateText,
    string? StagingText,
    string? ProductionText,
    bool? Save
);

public record DriftFinding(
    string Severity,
    string Rule,
    string Key,
    string Environment,
    string MaskedValue,
    string Impact,
    string Remediation
);

public record MatrixRow(
    string Key,
    bool InTemplate,
    bool InStaging,
    bool InProduction,
    string TemplatePreview,
    string StagingPreview,
    string ProductionPreview,
    string Status
);

public record ScanCounts(
    int TotalKeys,
    int SecretLeaks,
    int MissingKeys,
    int DriftWarnings,
    int UndocumentedKeys
);

public record ScanResult(
    string ProjectLabel,
    string Verdict,
    ScanCounts Counts,
    List<DriftFinding> Findings,
    List<MatrixRow> Matrix,
    string DotEnvPatch,
    string DockerEnvFlags,
    string AppsettingsPatch,
    string StorageMode
);

public record AuditRow(
    int Id,
    string PresetId,
    string ProjectLabel,
    string Verdict,
    int TotalKeys,
    int SecretLeaks,
    int MissingKeys,
    int DriftWarnings,
    int UndocumentedKeys,
    string CreatedAt
);
