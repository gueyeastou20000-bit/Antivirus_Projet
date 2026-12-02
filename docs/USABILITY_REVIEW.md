# Audit d’utilisabilité de KEYSECURITY AI

## Clarification sur « Android 17 »

Android 17 n’est pas une norme juridique d’intuitivité et ne s’applique pas directement à cette application WPF Windows. Les exigences officielles Android 17 concernent surtout les applications Android ciblant l’API 37 : elles doivent supporter les fenêtres redimensionnables et les différentes tailles d’écran, en particulier les grands écrans.

Pour une application desktop, l’évaluation de l’utilisabilité doit plutôt s’appuyer sur une démarche de conception centrée utilisateur telle que l’ISO 9241-210:2019, complétée par des tests utilisateurs réels.

## Vérification de l’implémentation actuelle

- **Navigation compréhensible : conforme partiellement.** Le menu utilise des libellés explicites et toutes les destinations du dashboard sont affichées dans la zone centrale, sans fenêtre modale.
- **Retour visuel : conforme partiellement.** La vue d’inventaire affiche l’état d’analyse, le nombre de logiciels, le nombre de vulnérabilités et l’état de la base CVE.
- **Prévention des actions dangereuses : conforme pour le prototype.** Le dashboard décrit les actions sensibles comme supervisées et n’exécute pas d’action système depuis les vues génériques.
- **Redimensionnement : conforme au minimum desktop.** La fenêtre possède une taille minimale et le contenu principal occupe l’espace disponible. Un test manuel doit encore être réalisé avec une largeur proche de 1050 px et avec une fenêtre agrandie.
- **Accessibilité clavier : à compléter.** Les contrôles sont des boutons WPF, mais les raccourcis, le focus initial, les indications d’accès et les propriétés Automation ne sont pas encore définis explicitement.
- **État vide et erreurs : à améliorer.** L’absence de CVE est distinguée de l’indisponibilité de la base, mais les vues Notifications, Alertes et Incidents restent des vues de prototype avec contenu informatif.

## Test utilisateur demandé à l’utilisateur

Ces essais doivent être effectués par une personne devant l’application, et non considérés comme remplacés par un test automatique :

1. Ouvrir l’application et atteindre l’inventaire en un seul clic.
2. Identifier sans aide le bouton permettant de relancer l’audit.
3. Redimensionner la fenêtre, puis vérifier que les boutons et le tableau restent utilisables.
4. Provoquer un résultat sans correspondance CVE et vérifier que l’écran ne le présente pas comme une vulnérabilité.
5. Déposer le fichier EICAR de test sans l’exécuter et vérifier visuellement le blocage ou la mise en quarantaine.
6. Déposer ensuite un fichier inoffensif à double extension et vérifier qu’un indicateur suspect est distingué d’un malware confirmé.

Le résultat attendu doit être noté par l’utilisateur : temps nécessaire, hésitation, message compris ou non, et action réalisée. Cette observation humaine est indispensable pour conclure sur l’intuitivité.

## Conclusion

L’interface respecte actuellement une base d’utilisation cohérente : menu stable, vues intégrées, libellés explicites et retours d’état. Elle ne peut pas encore être déclarée pleinement conforme à une norme d’utilisabilité sur la seule base du code. Il faut compléter les tests clavier, les tests de redimensionnement et l’évaluation par un utilisateur.

## Références

- [1] https://developer.android.com/about/versions/17 "Android 17 | Android Developers"
- [2] https://android-developers.googleblog.com/2026/02/prepare-your-app-for-resizability-and.html "Prepare your app for the resizability and orientation changes in Android 17"
- [3] https://www.iso.org/standard/77520.html "ISO 9241-210:2019 — Human-centred design for interactive systems"
