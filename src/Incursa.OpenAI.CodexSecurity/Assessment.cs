// Copyright (c) Incursa
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

using System.Text.Json.Serialization;

namespace Incursa.OpenAI.CodexSecurity;

public sealed record SeverityRubricSnapshot(string Markdown, int Revision, string Sha256)
{
    public static SeverityRubricSnapshot Create(string markdown, int revision = 1) => new(markdown, revision, RecordHash.Sha256(markdown));

    public void Validate()
    {
        if (Revision < 1 || string.IsNullOrWhiteSpace(Markdown) || Sha256 != RecordHash.Sha256(Markdown))
        {
            throw new ContractValidationException("Invalid severity rubric or digest.");
        }
    }
}

public sealed record SeverityAssessment(string FindingId, string OccurrenceId, SeverityLevel Level,
    string Rationale, string Source, string InputSha256, string Decision = "assessed");

public sealed record SeverityRubric(decimal Low = 0.1m, decimal Medium = 4, decimal High = 7, decimal Critical = 9,
    IReadOnlyDictionary<string, SeverityLevel>? Rules = null)
{
    public SeverityAssessment ClassifySeverity(Finding finding)
    {
        finding.Validate();
        if (Low <= 0 || Low >= Medium || Medium >= High || High >= Critical || Critical > 10)
        {
            throw new ConfigurationException("Severity thresholds must be increasing in (0, 10].");
        }

        var level = finding.Severity.Level;
        var source = "rubric";
        string rationale;
        if (Rules != null && Rules.TryGetValue(finding.RuleId, out var rule))
        {
            level = rule;
            rationale = $"Override for rule {finding.RuleId}.";
        }
        else if (finding.Severity.Score is decimal score)
        {
            level = score switch
            {
                _ when score >= Critical => SeverityLevel.Critical,
                _ when score >= High => SeverityLevel.High,
                _ when score >= Medium => SeverityLevel.Medium,
                _ when score >= Low => SeverityLevel.Low,
                _ => SeverityLevel.Informational,
            };
            rationale = FormattableString.Invariant($"Score {score} on the 0–10 scale.");
        }
        else
        {
            source = "existing-severity";
            rationale = finding.Severity.Rationale ?? "Retained reported severity.";
        }

        return new(finding.FindingId, finding.OccurrenceId, level, rationale, source, RecordHash.Compute(finding));
    }
}

public sealed record ScanTokenUsage(
    [property: JsonPropertyName("input_tokens")] long InputTokens,
    [property: JsonPropertyName("output_tokens")] long OutputTokens,
    [property: JsonPropertyName("cached_input_tokens")] long CachedInputTokens = 0,
    [property: JsonPropertyName("cache_write_input_tokens")] long CacheWriteInputTokens = 0,
    [property: JsonPropertyName("cache_write_input_tokens_reported")] bool CacheWriteInputTokensReported = true,
    [property: JsonPropertyName("reasoning_output_tokens")] long ReasoningOutputTokens = 0);

public sealed record TokenPrices(decimal Input, decimal CacheRead, decimal CacheWrite, decimal Output);

public sealed record ScanPricingContext(TokenPrices UsdPerMillionTokens, TokenPrices? LongContextUsdPerMillionTokens = null,
    string? Source = null, string? AsOf = null);

public sealed record CostRange(decimal Min, decimal? Max, string Context = "unknown");

public sealed record ScanCost(long InputTokens, long CachedInputTokens, long CacheWriteInputTokens,
    long OutputTokens, decimal EstimatedUsd, CostRange? EstimatedUsdRange = null, ScanPricingContext? Pricing = null,
    bool CacheWriteInputTokensReported = true) : OpenContract;

public static class CostEstimator
{
    public static ScanCost? EstimateScanCost(ScanTokenUsage usage, ScanPricingContext? pricing)
    {
        if (pricing == null)
        {
            return null;
        }

        var (input, output, cached, writes, reported, reasoning) = usage;
        if (input < 0 || output < 0 || cached < 0 || cached > input || writes < 0 || writes > input - cached
            || reasoning < 0 || reasoning > output)
        {
            throw new ContractValidationException("Invalid token usage.");
        }

        decimal Price(TokenPrices rates, bool upper)
        {
            if (rates.Input < 0 || rates.CacheRead < 0 || rates.CacheWrite < 0 || rates.Output < 0)
            {
                throw new ConfigurationException("Token prices cannot be negative.");
            }

            var uncachedRate = upper && !reported ? Math.Max(rates.Input, rates.CacheWrite) : rates.Input;
            return (((input - cached - writes) * uncachedRate) + (cached * rates.CacheRead)
                + (writes * rates.CacheWrite) + (output * rates.Output)) / 1_000_000m;
        }

        var estimate = Price(pricing.UsdPerMillionTokens, false);
        decimal? max = pricing.LongContextUsdPerMillionTokens is { } upper ? Price(upper, true) : null;
        if (max < estimate)
        {
            throw new ConfigurationException("Upper cost estimate cannot be below the baseline.");
        }

        return new(input, cached, writes, output, estimate, new(estimate, max), pricing, reported);
    }
}
