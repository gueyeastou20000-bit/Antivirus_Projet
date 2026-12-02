# Points ouverts de la répartition (proposition de M3)

Ces points ne sont attribués à personne dans la répartition initiale. Chacun a un responsable proposé, à valider en équipe.

| # | Sujet | Responsable proposé | État |
|---|-------|---------------------|------|
| 1 | Brancher M3 dans l'Agent (bus + injection de dépendances) : bloc de code prêt dans `docs/interfaces-m3.md` | M1 | à faire |
| 2 | Tests d'intégration inter-modules (téléchargement → M3 → cache M2 → proposition M4 → décision M1). Modèle côté M3 : `IntegrationChainTests` | M1 avec M2, M3, M4 | modèle fourni |
| 3 | Environnement d'isolation : activer Windows Sandbox (Windows Pro/Entreprise/Éducation) ou préparer la VM VMware (instantané « clean », réseau déconnecté) | M3 | à tester sur machine réelle |
| 4 | Évaluation des faux positifs sur de vrais installateurs légitimes (navigateur, éditeur, utilitaires) | M3 pour les scores M3, M2 pour les scores M2 | à faire |
| 5 | Affichage du rapport M3 (indicateurs, résumé, confiance KDI) dans l'interface et l'historique | membre en charge de l'interface WPF | à faire |
| 6 | Exécution réelle de la quarantaine / suppression avec restauration possible (M3 ne fait que signaler) | M1 (décision) et M4 (proposition) | à confirmer |
| 7 | Intégration continue : `.github/workflows/ci.yml` (compilation + tests sur Windows à chaque PR). Le `.gitignore` exclut déjà `bin/` et `obj/` | M1 | fourni |
| 8 | Packaging : installateur, démarrage en service, droits administrateur | à décider | non planifié |

## Contrat à respecter entre modules (rappel)
- M2 n'utilise que les événements M3 avec `phase=final` pour son cache indexé par SHA-256 ; `early_warning` est un avertissement provisoire.
- `phase=abandoned` (fichier supprimé ou jamais terminé) ne doit produire aucun verdict.
- Un verdict `Unknown` n'est jamais traité comme sain.
- M3 ne supprime rien et ne décide rien.
