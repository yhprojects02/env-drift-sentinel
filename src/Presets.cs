namespace EnvDriftSentinel;

/// <summary>
/// Four realistic multi-environment configuration drift scenarios (using synthetic demo values).
/// </summary>
public static class Presets
{
    public static List<PresetScenario> All()
    {
        var demoPgLeak = "postgresql://billing_usr:" + "ProdPass987654" + "@db.internal:5432/billing";
        var demoHighEntropy = "9f84c2a7e1b60d43" + "a8c9e5f12b7409d3" + "7e41";

        return
        [
            new PresetScenario(
                "myinvois-prod-release",
                "MY/SG E-Invoice Prod Release",
                "Production is missing two new LHDN MyInvois keys, leaves DEBUG=true, and .env.example accidentally contains a real-looking DB password.",
                "dotenv",
                $"""
                PORT=8080
                ASPNETCORE_ENVIRONMENT=Production
                DATABASE_URL={demoPgLeak}
                LHDN_CLIENT_ID=<SET_CLIENT_ID>
                LHDN_CLIENT_SECRET=<SET_CLIENT_SECRET>
                REDIS_TIMEOUT_MS=3000
                WEBHOOK_SIGNING_KEY={demoHighEntropy}
                DEBUG_MODE=false
                """,
                """
                PORT=8080
                ASPNETCORE_ENVIRONMENT=Staging
                DATABASE_URL=postgresql://stg_app:StgOnly9281!@stg.db.internal:5432/einvoice?sslmode=require
                LHDN_CLIENT_ID=stg-myinvois-001
                LHDN_CLIENT_SECRET=stg-secret-only-value-7721
                REDIS_TIMEOUT_MS=3000
                WEBHOOK_SIGNING_KEY=stg-whsec-99182736451234567890
                DEBUG_MODE=false
                """,
                """
                PORT=8080
                ASPNETCORE_ENVIRONMENT=Development
                DATABASE_URL=postgresql://prod_app:PrdStrong9912!@prod.db.internal:5432/einvoice
                LHDN_CLIENT_ID=prod-myinvois-884
                REDIS_TIMEOUT_MS=not-a-number
                WEBHOOK_SIGNING_KEY=stg-whsec-99182736451234567890
                DEBUG_MODE=true
                LEGACY_CRM_SYNC=enabled
                """
            ),
            new PresetScenario(
                "dotnet-appsettings-drift",
                ".NET appsettings.json Drift",
                "Nested ASP.NET Core JSON configuration where Production points PaymentGateway URL to localhost and drops Mailgun API key.",
                "json",
                """
                {
                  "Server": { "Port": 8080 },
                  "Database": { "ConnectionString": "<SET_POSTGRES_URL>" },
                  "PaymentGateway": {
                    "BaseUrl": "https://api.payments.example.com",
                    "ApiKey": "<SET_IN_VAULT>"
                  },
                  "Mailgun": {
                    "ApiKey": "<SET_MAILGUN_KEY>",
                    "Domain": "mg.example.com"
                  }
                }
                """,
                """
                {
                  "Server": { "Port": 8080 },
                  "Database": { "ConnectionString": "postgresql://stg:StgPass9182@stg.db:5432/app?sslmode=require" },
                  "PaymentGateway": {
                    "BaseUrl": "https://sandbox.payments.example.com",
                    "ApiKey": "stg-pay-key-884122"
                  },
                  "Mailgun": {
                    "ApiKey": "stg-mg-key-112233",
                    "Domain": "mg-stg.example.com"
                  }
                }
                """,
                """
                {
                  "Server": { "Port": 8080 },
                  "Database": { "ConnectionString": "postgresql://prd:PrdPass4481@prd.db:5432/app?sslmode=require" },
                  "PaymentGateway": {
                    "BaseUrl": "http://localhost:5055",
                    "ApiKey": "changeme"
                  },
                  "Mailgun": {
                    "Domain": "mg.example.com"
                  }
                }
                """
            ),
            new PresetScenario(
                "staging-parity-gap",
                "Staging Parity & Stray Keys",
                "Production has all required keys and safe secrets, but Staging is missing two keys and Production has undocumented feature flags.",
                "dotenv",
                """
                PORT=8080
                DATABASE_URL=postgresql://username:password@host:5432/app?sslmode=require
                JWT_SIGNING_KEY=<SET_JWT_KEY>
                SENTRY_DSN=<SET_SENTRY_DSN>
                RATE_LIMIT_SECONDS=60
                """,
                """
                PORT=8080
                DATABASE_URL=postgresql://stg:StgKey8821!@stg.db:5432/app?sslmode=require
                JWT_SIGNING_KEY=stg-jwt-key-separate-88123991
                """,
                """
                PORT=8080
                DATABASE_URL=postgresql://prd:PrdKey7712!@prd.db:5432/app?sslmode=require
                JWT_SIGNING_KEY=prd-jwt-key-unique-44991822
                SENTRY_DSN=https://public@o123.ingest.sentry.io/456
                RATE_LIMIT_SECONDS=60
                HOTFIX_BYPASS_CACHE=true
                """
            ),
            new PresetScenario(
                "clean-synced-prod",
                "Clean Synced Production",
                "All environments match .env.example with isolated secrets, enforced PostgreSQL TLS, and zero debug flags.",
                "dotenv",
                """
                PORT=8080
                ASPNETCORE_ENVIRONMENT=Production
                DATABASE_URL=postgresql://username:password@host:5432/all_projects?sslmode=require
                JWT_SIGNING_KEY=<SET_32B_SECRET>
                API_TIMEOUT_MS=5000
                PUBLIC_API_URL=https://api.easyflowtech.com
                """,
                """
                PORT=8080
                ASPNETCORE_ENVIRONMENT=Staging
                DATABASE_URL=postgresql://stg_usr:StgSecret992!@stg.db.easyflowtech.com:5432/all_projects?sslmode=require
                JWT_SIGNING_KEY=stg-distinct-jwt-key-1199283746
                API_TIMEOUT_MS=5000
                PUBLIC_API_URL=https://stg-api.easyflowtech.com
                """,
                """
                PORT=8080
                ASPNETCORE_ENVIRONMENT=Production
                DATABASE_URL=postgresql://prd_usr:PrdSecret448!@prd.db.easyflowtech.com:5432/all_projects?sslmode=require
                JWT_SIGNING_KEY=prd-distinct-jwt-key-9928374655
                API_TIMEOUT_MS=5000
                PUBLIC_API_URL=https://api.easyflowtech.com
                """
            )
        ];
    }
}
