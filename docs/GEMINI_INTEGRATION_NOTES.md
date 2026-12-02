# Intégration Gemini

KEYSECURITY AI utilise l’endpoint REST `POST /v1beta/models/{model}:generateContent` de l’API Gemini. Le modèle par défaut est `gemini-4-hydrogen`, configurable dans `GeminiAnalysisService`.

La clé est lue en priorité depuis `GEMINI_API_KEY` ou `GOOGLE_API_KEY`. Si elle est saisie dans Paramètres, elle est protégée par Windows DPAPI dans `%LOCALAPPDATA%\\KeySecurityAI\\gemini.key.dpapi`; elle n’est jamais écrite dans le dépôt.

L’appel n’est effectué que lorsque l’utilisateur active explicitement l’option Gemini et demande une analyse. Seuls les événements de sécurité sélectionnés (processus, sockets d’écoute, CVE et alertes) sont transmis. L’application ne collecte ni historique privé, ni contenu de fichiers, ni frappes clavier, et n’infère pas les intentions de l’utilisateur.

Sources officielles consultées le 2 décembre 2026 :
- https://ai.google.dev/api/generate-content
- https://ai.google.dev/gemini-api/docs/api-key
- https://ai.google.dev/gemini-api/docs/latest-model
