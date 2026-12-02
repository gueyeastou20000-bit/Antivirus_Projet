using System.Net.Http.Json;
using System.Text.Json;

namespace KeySecurityAI.Services;

public sealed class GeminiAnalysisService
{
    private readonly HttpClient _httpClient = new() { Timeout = TimeSpan.FromSeconds(30) };
    private readonly GeminiSecretStore _secrets = new();
    private const string Model = "gemini-4-hydrogen";

    public bool IsConfigured => !string.IsNullOrWhiteSpace(_secrets.GetKey());

    public async Task<string> AnalyzeSecurityEventsAsync(string securityEvidence, CancellationToken ct = default)
    {
        var key = _secrets.GetKey();
        if (string.IsNullOrWhiteSpace(key)) throw new InvalidOperationException("Aucune clé Gemini configurée.");
        if (string.IsNullOrWhiteSpace(securityEvidence)) throw new ArgumentException("Aucun événement de sécurité à analyser.", nameof(securityEvidence));

        var prompt = "Tu es l’analyste de sécurité de KEYSECURITY AI. Analyse uniquement les événements de sécurité ci-dessous. " +
            "Explique les faits observés, les risques, les gestes de remédiation recommandés et les limites de l’inférence. " +
            "Ne déduis jamais l’identité, les intentions ou la vie privée de l’utilisateur et ne prétends pas observer des actions absentes des données. " +
            "Réponds en français avec des titres courts.\n\nÉVÉNEMENTS TRANSMIS (télémétrie sécurité sélectionnée par l’utilisateur) :\n" + securityEvidence;

        using var request = new HttpRequestMessage(HttpMethod.Post,
            $"https://generativelanguage.googleapis.com/v1beta/models/{Model}:generateContent");
        request.Headers.Add("x-goog-api-key", key);
        request.Content = JsonContent.Create(new { contents = new[] { new { parts = new[] { new { text = prompt } } } } });

        using var response = await _httpClient.SendAsync(request, ct);
        var body = await response.Content.ReadAsStringAsync(ct);
        if (!response.IsSuccessStatusCode)
            throw new InvalidOperationException($"Gemini a refusé la requête ({(int)response.StatusCode}) : {body[..Math.Min(body.Length, 300)]}");

        using var json = JsonDocument.Parse(body);
        var text = json.RootElement.GetProperty("candidates")[0]
            .GetProperty("content").GetProperty("parts")[0].GetProperty("text").GetString();
        return string.IsNullOrWhiteSpace(text) ? "Gemini n’a retourné aucun texte." : text;
    }
}
