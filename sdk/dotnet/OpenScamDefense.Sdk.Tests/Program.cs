using System.Net;
using System.Text;
using System.Text.Json;
using OpenScamDefense.Sdk;

var handler = new MockHandler();
using var http = new HttpClient(handler);
using var client = new OpenScamDefenseClient(
    new OpenScamDefenseClientOptions
    {
        BaseUrl = "http://127.0.0.1:8000",
        ApiKey = "dotnet-secret-key",
        ClientVersion = "0.9.0",
    },
    http);

var textRes = await client.AnalyzeTextAsync("Send OTP code immediately");
if (textRes.RiskCategory != "high" || textRes.RiskScore < 70)
{
    throw new Exception("Unexpected text analysis result.");
}

var batchRes = await client.AnalyzeBatchAsync(new[]
{
    new BatchItemRequest(Text: "Claim lottery prize"),
    new BatchItemRequest(Text: "Verify invoice urgent"),
});
if (batchRes.Count != 2)
{
    throw new Exception("Batch count mismatch.");
}

var firstHdrs = handler.Recorded[0].Headers;
if (!firstHdrs.TryGetValue("X-OSD-API-Key", out var k) || k != "dotnet-secret-key")
{
    throw new Exception("Missing X-OSD-API-Key header.");
}
if (!firstHdrs.TryGetValue("X-OSD-Client-Version", out var v) || v != "0.9.0")
{
    throw new Exception("Missing X-OSD-Client-Version header.");
}

var plugin = new OpenScamGuardPlugin(client);
var guardRes = await plugin.CheckPaymentRequestAsync("Wire USD 5000", recipient: "Vendor", amount: "5000");
if (!guardRes.RequiresHumanApproval || guardRes.AllowedToProceed)
{
    throw new Exception("Payment guard failed mandatory approval check.");
}

bool threwApiError = false;
try
{
    await client.AnalyzeUrlAsync("invalid-url");
}
catch (OpenScamDefenseException ex) when (ex.StatusCode == 422)
{
    threwApiError = true;
}
if (!threwApiError)
{
    throw new Exception("Expected OpenScamDefenseException on HTTP 422.");
}

Console.WriteLine("OpenScamDefense .NET SDK tests PASSED (5/5 scenarios verified).");

sealed class MockHandler : HttpMessageHandler
{
    public List<(string Path, Dictionary<string, string> Headers)> Recorded { get; } = new();

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var hdrs = request.Headers.ToDictionary(h => h.Key, h => string.Join(",", h.Value));
        var path = request.RequestUri?.PathAndQuery ?? "";
        Recorded.Add((path, hdrs));

        if (path == "/api/v1/analyze/url" && request.Method == HttpMethod.Post)
        {
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.UnprocessableEntity)
            {
                Content = new StringContent("{\"detail\":\"Invalid URL format\"}", Encoding.UTF8, "application/json")
            });
        }

        if (path.StartsWith("/api/v1/guard/tools/", StringComparison.Ordinal))
        {
            var payload = JsonSerializer.Serialize(new
            {
                tool = "check_payment_request",
                decision = "require_approval",
                allowed_to_proceed = false,
                requires_human_approval = true,
                mandatory_approval_reason = "Financial payments never auto-execute.",
                risk_category = "low",
                risk_score = 0.0,
                sensitive_data_detected = false,
                reasons = new[] { "Human verification required" },
            });
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(payload, Encoding.UTF8, "application/json")
            });
        }

        var analysisPayload = JsonSerializer.Serialize(new
        {
            analysis_id = "osd_dotnet_test_1",
            input_type = "text",
            risk_category = "high",
            risk_score = 78.5,
            summary = "High risk phishing cue",
            indicators = Array.Empty<object>(),
            recommended_actions = new[] { "Verify via official channel" },
        });
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(analysisPayload, Encoding.UTF8, "application/json")
        });
    }
}
