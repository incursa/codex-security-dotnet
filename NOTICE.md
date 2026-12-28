# NOTICE

Incursa.OpenAI.CodexSecurity  
Copyright 2026 Incursa

This distribution includes an independent .NET translation and adaptations of
[OpenAI's Codex Security](https://github.com/openai/codex-security) TypeScript SDK
and CLI, package `@openai/codex-security` 0.17.0. The upstream project is
distributed under the Apache License, Version 2.0. See [LICENSE](LICENSE)
and the [upstream baseline](docs/upstream-baseline.md) for the source revision,
modifications and scope of the translation.

The package icon, build conventions and header settings follow the Incursa
`codex-dotnet` and `openai-mcp-dotnet` projects.

## Direct NuGet dependencies

| Package | Version | Usage | License |
| --- | --- | --- | --- |
| Microsoft.Extensions.DependencyInjection.Abstractions | 10.0.15 | Extensions | MIT |
| Microsoft.Extensions.Options | 10.0.15 | Extensions | MIT |
| Microsoft.Extensions.DependencyInjection | 10.0.15 | Tests | MIT |
| Microsoft.NET.Test.Sdk | 18.3.0 | Tests | MIT |
| xunit | 2.9.3 | Tests | Apache-2.0 |
| xunit.runner.visualstudio | 3.1.5 | Test adapter | Apache-2.0 |
| StyleCop.Analyzers | 1.3.180 | Build analysis | MIT |

The core library and CLI use .NET 10 framework APIs. The optional upstream
executable and Git are supplied separately by the caller.
