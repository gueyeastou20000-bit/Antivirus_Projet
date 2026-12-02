# M4 — Intelligence, EDR et XDR

Ce dossier contient le périmètre du membre 4.

## Projets
- `KeySecurity.Intelligence` : modèles internes M4, Security Researcher, Security Remediator, explications et intégration.
- `KeySecurity.EDR` : traitement et corrélation de télémétrie endpoint.
- `KeySecurity.XDR` : corrélation entre plusieurs sources.

## Règle de sécurité non négociable
M4 analyse et propose. M4 ne modifie jamais directement le système. Toute proposition est transmise à M1,
qui applique sa politique, demande le consentement requis et exécute éventuellement l'action.

## État de cette première base
Cette livraison est un squelette fonctionnel minimal avec corrélation déterministe et rapports initiaux.
Elle n'intègre pas encore de collecte Windows native, d'IA générative, de flux M1/M2/M3, de base CVE
ou de données MITRE ATT&CK en direct.

## Contrats
Les modèles de ce scaffold sont des modèles internes provisoires à M4. Ils ne remplacent pas
`KeySecurity.Contracts` ni le contrat commun validé par M1. Les adaptateurs seront ajustés après validation
de `INTERFACES.md`.

## Cible
Les projets ciblent `net10.0`, conformément aux projets bibliothèques existants visibles dans la solution
au moment de la préparation de cette base. Vérifier la cible commune avec l'équipe avant intégration.
