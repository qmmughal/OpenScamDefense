using System.Text.Json.Serialization;

namespace OpenScamDefense.Sdk;

public sealed class OpenScamDefenseException : Exception
{
    public int StatusCode { get; }

    public OpenScamDefenseException(int statusCode, string message)
        : base($"OpenScamDefense HTTP {statusCode}: {message}")
    {
        StatusCode = statusCode;
    }
}

public sealed record IndicatorRecord
{
    [JsonPropertyName("id")]
    public string Id { get; init; } = string.Empty;

    [JsonPropertyName("detector")]
    public string Detector { get; init; } = string.Empty;

    [JsonPropertyName("category")]
    public string Category { get; init; } = string.Empty;

    [JsonPropertyName("severity")]
    public string Severity { get; init; } = string.Empty;

    [JsonPropertyName("weight")]
    public double Weight { get; init; }

    [JsonPropertyName("title")]
    public string Title { get; init; } = string.Empty;

    [JsonPropertyName("explanation")]
    public string Explanation { get; init; } = string.Empty;
}

public sealed record AnalysisResult
{
    [JsonPropertyName("analysis_id")]
    public string AnalysisId { get; init; } = string.Empty;

    [JsonPropertyName("input_type")]
    public string InputType { get; init; } = string.Empty;

    [JsonPropertyName("risk_category")]
    public string RiskCategory { get; init; } = "low";

    [JsonPropertyName("risk_score")]
    public double RiskScore { get; init; }

    [JsonPropertyName("summary")]
    public string Summary { get; init; } = string.Empty;

    [JsonPropertyName("indicators")]
    public List<IndicatorRecord> Indicators { get; init; } = new();

    [JsonPropertyName("recommended_actions")]
    public List<string> RecommendedActions { get; init; } = new();
}

public sealed record GuardToolDecision
{
    [JsonPropertyName("tool")]
    public string Tool { get; init; } = string.Empty;

    [JsonPropertyName("decision")]
    public string Decision { get; init; } = "require_approval";

    [JsonPropertyName("allowed_to_proceed")]
    public bool AllowedToProceed { get; init; }

    [JsonPropertyName("requires_human_approval")]
    public bool RequiresHumanApproval { get; init; }

    [JsonPropertyName("mandatory_approval_reason")]
    public string? MandatoryApprovalReason { get; init; }

    [JsonPropertyName("risk_category")]
    public string RiskCategory { get; init; } = "low";

    [JsonPropertyName("risk_score")]
    public double RiskScore { get; init; }

    [JsonPropertyName("sensitive_data_detected")]
    public bool SensitiveDataDetected { get; init; }

    [JsonPropertyName("reasons")]
    public List<string> Reasons { get; init; } = new();
}

public sealed record BatchItemRequest(string? Text = null, string? Url = null, string? LanguageHint = null);

public sealed record OpenScamDefenseClientOptions
{
    public string BaseUrl { get; init; } = "http://127.0.0.1:8000";
    public string? ApiKey { get; init; }
    public string? BearerToken { get; init; }
    public string ClientVersion { get; init; } = "0.9.0";
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(15);
}
