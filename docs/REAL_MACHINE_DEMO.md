# Démonstration en cas réel : audit de la machine Windows

Le dashboard n’utilise plus uniquement les données de démonstration. À chaque affichage, il lance une collecte locale en lecture seule et la renouvelle toutes les 20 secondes.

## Données affichées

- processus Windows visibles : PID, nom, chemin quand Windows l’autorise, heure de démarrage et état ;
- connexions TCP obtenues depuis `netstat.exe -ano -p TCP` ;
- PID et nom du processus associés à chaque ligne réseau quand la correspondance est disponible ;
- ports en écoute sur `0.0.0.0` ou `[::]`, présentés comme **À examiner**, jamais comme malware confirmé ;
- filtres instantanés par nom, PID, chemin, adresse, état ou processus.

La collecte ne termine aucun processus, ne modifie pas le pare-feu et ne bloque pas une connexion automatiquement.

## Présentation devant le jury

1. Lancer l’application et rester sur **Tableau de bord**. L’analyse commence automatiquement.
2. Montrer les compteurs **Processus**, **Connexions TCP**, **Ports exposés** et **Points à examiner**.
3. Ouvrir l’onglet **Processus** et filtrer par `svchost`, `chrome`, `dotnet` ou un PID visible dans la liste.
4. Ouvrir l’onglet **Réseau TCP** et filtrer par `LISTENING`, `ESTABLISHED` ou un numéro de port comme `5432`.
5. Sélectionner l’onglet **Analyse et filtres** et expliquer qu’un port exposé est un point d’investigation, pas une preuve de compromission.
6. Cliquer sur **Actualiser maintenant**, puis montrer que l’heure de dernier audit et les compteurs sont actualisés.
7. Attendre 20 secondes pour démontrer l’actualisation automatique.
8. Ouvrir les autres vues : elles conservent leur contenu et leur état grâce au cache de navigation.

## Observation effectuée sur le poste de développement

Un contrôle Windows indépendant a observé environ 477 processus visibles, 57 lignes TCP et plusieurs ports en écoute, dont 135, 445, 902, 912, 5040, 5357 et 5432. Ces valeurs dépendent de la machine et peuvent changer ; elles ne constituent pas à elles seules une conclusion de sécurité.

Pour établir une conclusion réelle, il faut ensuite vérifier le propriétaire du PID, le service associé, la règle pare-feu, l’adresse d’exposition et la légitimité du logiciel.

## Limites à présenter clairement

- un processus protégé peut masquer son chemin ou son heure de démarrage sans être malveillant ;
- `netstat` montre l’état des sockets mais ne remplace pas une analyse des règles pare-feu, des services Windows et des journaux de sécurité ;
- l’application observe et signale. Elle ne prend pas automatiquement de décision destructive ;
- l’analyse CVE des logiciels reste séparée de l’audit processus/réseau et utilise la base SQLite locale.
