namespace OpenScamDefense.Sdk;

/// <summary>
/// Framework-agnostic OpenScamGuard adapter compatible with Semantic Kernel .NET plugins
/// and enterprise agent orchestration pipelines without extra third-party package dependencies.
/// </summary>
public sealed class OpenScamGuardPlugin
{
    private readonly OpenScamDefenseClient _client;

    public OpenScamGuardPlugin(OpenScamDefenseClient client)
    {
        _client = client ?? throw new ArgumentNullException(nameof(client));
    }

    public Task<GuardToolDecision> CheckUrlAsync(string url, CancellationToken cancellationToken = default) =>
        _client.CallGuardToolAsync(
            "check_url",
            new Dictionary<string, object?> { ["url"] = url },
            cancellationToken);

    public Task<GuardToolDecision> CheckMessageAsync(string message, CancellationToken cancellationToken = default) =>
        _client.CallGuardToolAsync(
            "check_message",
            new Dictionary<string, object?> { ["message"] = message },
            cancellationToken);

    public Task<GuardToolDecision> CheckPaymentRequestAsync(
        string instructionText,
        string? recipient = null,
        string? amount = null,
        CancellationToken cancellationToken = default) =>
        _client.CallGuardToolAsync(
            "check_payment_request",
            new Dictionary<string, object?>
            {
                ["instruction_text"] = instructionText,
                ["recipient"] = recipient,
                ["amount"] = amount,
            },
            cancellationToken);

    public Task<GuardToolDecision> CheckToolActionAsync(
        string toolName,
        IDictionary<string, object?> arguments,
        bool humanApproved = false,
        CancellationToken cancellationToken = default) =>
        _client.CallGuardToolAsync(
            "check_tool_action",
            new Dictionary<string, object?>
            {
                ["tool_name"] = toolName,
                ["arguments"] = arguments,
                ["human_approved"] = humanApproved,
            },
            cancellationToken);
}
