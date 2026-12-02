# ProcessMonitoring

Ce dossier accueillera les sources de télémétrie endpoint (processus, parent/enfant, démarrage/arrêt, etc.).

Règles :
- collecte en lecture seule ;
- pas de terminaison de processus ni de modification système depuis M4 ;
- privilégier des événements normalisés fournis par M1 ;
- documenter les permissions Windows nécessaires avant toute collecte locale.
