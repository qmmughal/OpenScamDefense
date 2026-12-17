# OpenScamDefense .NET SDK (`sdk/dotnet/`)

Zero-dependency official `.NET` (`net10.0`) client library and `OpenScamGuardPlugin` for Semantic Kernel / enterprise `.NET` applications.

## Features
- Async `HttpClient` wrapper with `CancellationToken` and configurable `Timeout`.
- `X-OSD-API-Key`, `Authorization: Bearer`, and `X-OSD-Client-Version` headers.
- `AnalyzeTextAsync`, `AnalyzeUrlAsync`, `AnalyzeEmailAsync`, `AnalyzeBatchAsync`, `LookupIntelAsync`, `ListCountriesAsync`, and `CallGuardToolAsync`.
- Consistent `OpenScamDefenseException` error handling and `OpenScamGuardPlugin` agent guard wrapper.

## Build & Test Locally
```bash
dotnet run --project sdk/dotnet/OpenScamDefense.Sdk.Tests
```
