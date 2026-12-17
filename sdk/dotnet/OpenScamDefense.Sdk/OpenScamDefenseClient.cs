using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace OpenScamDefense.Sdk;

public sealed class OpenScamDefenseClient : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly HttpClient _http;
    private readonly bool _ownsHttpClient;
    private readonly string _baseUrl;

    public OpenScamDefenseClient(
        OpenScamDefenseClientOptions? options = null,
        HttpClient? httpClient = null)
    {
        var cfg = options ?? new OpenScamDefenseClientOptions();
        _baseUrl = cfg.BaseUrl.TrimEnd('/');
        _ownsHttpClient = httpClient is null;
        _http = httpClient ?? new HttpClient();
        _http.Timeout = cfg.Timeout;
        _http.DefaultRequestHeaders.Remove("X-OSD-Client-Version");
        _http.DefaultRequestHeaders.Add("X-OSD-Client-Version", cfg.ClientVersion);
        if (!string.IsNullOrWhiteSpace(cfg.ApiKey))
        {
            _http.DefaultRequestHeaders.Remove("X-OSD-API-Key");
            _http.DefaultRequestHeaders.Add("X-OSD-API-Key", cfg.ApiKey);
        }
        if (!string.IsNullOrWhiteSpace(cfg.BearerToken))
        {
            _http.DefaultRequestHeaders.Authorization =
                new AuthenticationHeaderValue("Bearer", cfg.BearerToken);
        }
    }

    private async Task<T> SendJsonAsync<T>(
        HttpMethod method,
        string path,
        object? payload,
        CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(method, $"{_baseUrl}{path}");
        if (payload is not null)
        {
            var json = JsonSerializer.Serialize(payload, JsonOptions);
            request.Content = new StringContent(json, Encoding.UTF8, "application/json");
        }

        using var response = await _http.SendAsync(request, cancellationToken).ConfigureAwait(false);
        var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            string message = response.ReasonPhrase ?? "Request failed";
            try
            {
                using var doc = JsonDocument.Parse(body);
                if (doc.RootElement.TryGetProperty("detail", out var detailProp))
                {
                    message = detailProp.GetString() ?? message;
                }
            }
            catch (JsonException)
            {
                // Preserve default reason phrase for non-JSON error responses
            }
            throw new OpenScamDefenseException((int)response.StatusCode, message);
        }

        var parsed = JsonSerializer.Deserialize<T>(body, JsonOptions);
        return parsed ?? throw new InvalidOperationException($"Empty JSON response for {path}.");
    }

    public Task<AnalysisResult> AnalyzeTextAsync(
        string text,
        string? languageHint = null,
        bool saveToHistory = false,
        CancellationToken cancellationToken = default) =>
        SendJsonAsync<AnalysisResult>(
            HttpMethod.Post,
            "/api/v1/analyze/text",
            new { text, language_hint = languageHint, save_to_history = saveToHistory },
            cancellationToken);

    public Task<AnalysisResult> AnalyzeUrlAsync(
        string url,
        bool saveToHistory = false,
        CancellationToken cancellationToken = default) =>
        SendJsonAsync<AnalysisResult>(
            HttpMethod.Post,
            "/api/v1/analyze/url",
            new { url, save_to_history = saveToHistory },
            cancellationToken);

    public Task<AnalysisResult> AnalyzeEmailAsync(
        string rawEmail,
        string? languageHint = null,
        bool saveToHistory = false,
        CancellationToken cancellationToken = default) =>
        SendJsonAsync<AnalysisResult>(
            HttpMethod.Post,
            "/api/v1/analyze/email",
            new { raw_email = rawEmail, language_hint = languageHint, save_to_history = saveToHistory },
            cancellationToken);

    public async Task<IReadOnlyList<AnalysisResult>> AnalyzeBatchAsync(
        IEnumerable<BatchItemRequest> items,
        bool saveToHistory = false,
        CancellationToken cancellationToken = default)
    {
        var results = new List<AnalysisResult>();
        foreach (var item in items)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!string.IsNullOrWhiteSpace(item.Url) && string.IsNullOrWhiteSpace(item.Text))
            {
                results.Add(await AnalyzeUrlAsync(item.Url, saveToHistory, cancellationToken).ConfigureAwait(false));
            }
            else
            {
                results.Add(await AnalyzeTextAsync(item.Text ?? string.Empty, item.LanguageHint, saveToHistory, cancellationToken).ConfigureAwait(false));
            }
        }
        return results;
    }

    public Task<JsonElement> LookupIntelAsync(
        string value,
        CancellationToken cancellationToken = default) =>
        SendJsonAsync<JsonElement>(
            HttpMethod.Get,
            $"/api/v1/intel/lookup?value={Uri.EscapeDataString(value)}",
            null,
            cancellationToken);

    public Task<JsonElement> ListCountriesAsync(
        CancellationToken cancellationToken = default) =>
        SendJsonAsync<JsonElement>(
            HttpMethod.Get,
            "/api/v1/countries",
            null,
            cancellationToken);

    public Task<GuardToolDecision> CallGuardToolAsync(
        string toolName,
        IDictionary<string, object?>? arguments = null,
        CancellationToken cancellationToken = default) =>
        SendJsonAsync<GuardToolDecision>(
            HttpMethod.Post,
            $"/api/v1/guard/tools/{Uri.EscapeDataString(toolName)}",
            arguments ?? new Dictionary<string, object?>(),
            cancellationToken);

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _http.Dispose();
        }
    }
}
