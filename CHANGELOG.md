# Changelog

Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), versions
[SemVer](https://semver.org/lang/fr/).

## [Unreleased]

## [0.38.0] - 2027-01-01

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- **Un message au premier échec de lecture d'une connexion**, avec la raison et la date de la dernière lecture réussie.
  Une seule fois par panne : le suivant part après une lecture réussie, puis un nouvel échec. Destinataires et texte
  dans **Configuration > Notifications** (« Lecture d’une connexion Docker en échec ») ; à l'installation, les profils
  qui modifient la configuration de GLPI. Rien ne part si les notifications de GLPI sont désactivées.

## [0.37.0] - 2026-12-31

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Changed

- **Première connexion guidée.** Les types de connexion sont groupés par usage, avec celui par lequel commencer. La
  fiche d'une connexion s'ouvre sur l'état de sa dernière lecture, la raison d'un échec, « Tester la connexion », le
  menu où voir le résultat et le guide. Pour une adresse de réseau privé (GLPI 12), un lien mène à la ligne à ajouter.
- **Lectures en échec annoncées** en haut de la liste des services et de l'onglet « Connexions Docker », avec la raison
  et la date de la dernière lecture réussie.
- **Le résultat d'abord.** Les options rares d'une connexion (secrets en clair, dimensionnement, tickets), les
  formulaires d'import et le mode hors ligne sont repliés ; une option activée reste ouverte.
- **Un seul mot par notion** : « lecture » pour les plateformes, « import » pour les fichiers déposés. Les « Bancs de
  conformité » deviennent « Rapports de conformité » ; les messages renvoient au guide de l'administrateur.
- **Une suppression pose une question** : analyse, SBOM, import Nuclei, rapport de conformité, exception, déclaration
  de sauvegarde, correspondances cochées, retour aux valeurs par défaut du score.

### Fixed

- Une connexion ou un réglage refusé garde la saisie, sauf la clé, le jeton ou le mot de passe, à saisir de nouveau.
  Une règle d'environnement ou une licence refusée est nommée dans le message.
- Nouvelle connexion : le délai avant la fin de support est proposé à 90 jours, comme prévu, et non à 0.
- Icône de Kubernetes absente, dates d'exception dans le format de la personne, noms d'image coupés lettre à lettre
  dans les tableaux des versions et de Harbor, étapes de l'assistant et champs obligatoires mieux présentés.

## [0.36.0] - 2026-12-31

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Changed

- **Écrans plus faciles à utiliser au clavier, sur petit écran et avec un lecteur d'écran.** Sur les écrans et les
  onglets du plugin, sans toucher aux pages de GLPI :
  - à 320 px de large (ou zoom de 400 %), les tableaux défilent dans leur cadre et la page ne dépasse plus ; les
    adresses et les noms d'image longs sont coupés ;
  - les infobulles des pastilles et des empreintes s'atteignent avec la touche Tab, s'affichent aussi au clavier,
    restent visibles quand la page défile et se ferment avec Échap ;
  - les aides des champs sont reliées aux champs, et un champ refusé à l'envoi est signalé sous lui ;
  - les liens d'un texte ou d'un tableau sont soulignés ;
  - chaque écran porte son propre nom en titre (Licences, Constats Nuclei...), et chaque onglet des réglages et
    chaque type de nouvelle connexion a son titre de navigateur.
- **Pages vides plus claires.** Tant qu'aucune connexion n'existe, la liste des services dit quoi faire ; les
  écrans concernés proposent « Ajouter une connexion » à qui en a le droit ; une liste vide sans filtre ne parle plus
  de filtres.

### Security

- Dépendance de développement `twig/twig` en version 3.32.1 (avis publiés sur la version 3.30.0). L'archive publiée
  utilise le Twig de GLPI.

## [0.35.2] - 2026-12-31

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Changed

- Contrôles communs de l'intégration continue en version 1.20.0 (glpi-plugin-security).

### Fixed

- **Textes illisibles dans les palettes sombres de GLPI** (#256). Aide des formulaires, textes et boutons de
  couleur, étiquettes et fonds clairs des écrans du plugin suivent maintenant le thème, en palette sombre
  comme en palette claire. Les écrans de GLPI ne sont pas modifiés.
- Sous GLPI 12, les noms de la revue des accès mènent de nouveau à la fiche du compte pour les personnes qui ont
  le droit de le lire, sans attendre la ressaisie du mot de passe (la fiche, elle, la demande toujours).

## [0.35.1] - 2026-12-30

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Fixed

- **Podman à travers Portainer** (#249). Un hôte Podman est reconnu comme en connexion directe (`/version`), avec le
  même nom et la même version, et lu comme un hôte autonome alors qu'il répond « 404 » à la liste des services Swarm.
  L'identifiant de moteur que Podman change n'est plus gardé : un hôte déjà importé est repris, pas créé une seconde
  fois.

## [0.35.0] - 2026-12-30

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- **Docker Engine sans Portainer** (#79). Nouveau type de connexion **Docker Engine** : hôte seul ou gestionnaire
  Swarm, en TLS avec certificat client ou derrière un proxy en lecture. Mêmes services, images, nœuds, écarts de
  configuration et consommation qu'avec Portainer ; uniquement des GET, toutes les heures (`dockerimport`). La clé
  privée est chiffrée, jamais réaffichée ni écrite sur disque en clair, et liée à l'adresse de la connexion. HTTP
  refusé sauf choix explicite. L'accès à cette API vaut un accès administrateur à l'hôte : le guide donne un exemple
  de proxy limité aux lectures utiles.
- **Podman** (#79), par la même connexion : son service d'API est compatible avec celui de Docker. Il est nommé dans
  l'inventaire (« Podman 6.2.1 ») et n'est pas comparé au calendrier de fin de support de Docker Engine ; le
  conteneur technique de chaque pod n'est pas compté comme un service.
- **GitLab Container Registry et GitHub Container Registry (GHCR)** (#79). Deux nouveaux types de connexion : la
  dernière version des images de ces registres est lue sans WUD, avec un jeton en lecture (`read_registry`,
  `read:packages`) ou sans compte pour les images publiques. Le compte n'est envoyé qu'au serveur qui délivre les
  jetons, jamais au registre. Aucun appel tant qu'aucune connexion n'est déclarée.

## [0.34.0] - 2026-12-30

### Added

- **Licences des composants des images** (#77). Nouvel écran **Parc > Inventaire Docker > Analyses importées >
  Licences des composants** : composants et licences de chaque image, d'après un SBOM SPDX 2 ou CycloneDX 1 (JSON)
  déposé, ou produit par Harbor (option « Lire les SBOM des images déployées » de la connexion, désactivée par
  défaut, droit « Artifact Addition : Read »). Licences de votre liste signalées, expressions composées comprises
  (« au choix » pour un OR) ; une licence absente du SBOM reste « inconnue ». Liste dans **Configuration > Plugins >
  Inventaire Docker > Connexions Docker**, bouton **Licences à surveiller** (`AGPL-*` par défaut). Aucun avis
  juridique. Preuve A.5.32 lisible par GRC Manager (`Evidence::imageLicenses()`).
- **Alertes d'exécution de Falco** (#202). Nouveau type de connexion **Falco (Falcosidekick-UI)** : les alertes sont
  lues toutes les heures dans l'interface web qui les garde, GLPI ne reçoit rien et n'ouvre aucun point d'entrée.
  Écran **Parc > Inventaire Docker > Exposition > Alertes d'exécution** et onglet du même nom sur la fiche du
  service : priorité, règle, occurrences, première et dernière vue, filtre par priorité. Rattachement par
  conteneur, tâche Swarm ou pod et namespace ; une alerte ambiguë reste sans service. Sur la connexion : priorité
  minimale, conservation (30 jours), priorité à partir de laquelle un ticket est proposé (jamais par défaut, et
  jamais créé tout seul). Combinaison à risque « Exposé avec une alerte d'exécution grave » ; critère du score de
  santé de poids 0 par défaut. Le texte des alertes et les lignes de commande ne sont pas enregistrés. Preuve A.8.16
  lisible par GRC Manager (`Evidence::runtimeAlerts()`).

## [0.33.0] - 2026-12-30

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- **Vulnérabilités corrigibles et CVSS v4** (#92). **Parc > Inventaire Docker > Images Harbor et
  vulnérabilités** : bouton « Corrigibles maintenant » (images déployées dont une version corrigée existe).
  Avec l'option « Lire le détail des vulnérabilités » de la connexion Harbor, désactivée par défaut : version
  corrigée et score CVSS de chaque vulnérabilité, version de CVSS toujours indiquée. Le score v4 n'apparaît que
  si le rapport le donne, jamais déduit d'un score v3 ; Harbor et son adaptateur Trivy ne le transmettent pas
  aujourd'hui. Droit de plus pour le compte robot : lecture d'« Artifact Addition ».
- **Dimensionnement des services** (#93). **Parc > Inventaire Docker > Services** et fiche du service :
  réservations et limites de processeur et de mémoire comparées à la consommation mesurée (metrics.k8s.io pour
  Kubernetes, statistiques de Docker pour un hôte autonome). Option « Mesurer la consommation » de la connexion,
  désactivée par défaut ; historique de 14 jours, période et nombre de mesures affichés, rien n'est conclu sous
  un minimum. Seuils dans **Configuration > Plugins > Inventaire Docker > Connexions Docker**, bouton
  **Dimensionnement**. Rapport seulement ; une API de mesures absente ne fait pas échouer l'import. Services
  Swarm : consommation non mesurée.

### Fixed

- **Bibliothèque YAML chargée par le plugin** : la dérive (fichiers de stack) et la comparaison des charts Helm
  lisent de nouveau leurs fichiers. Sans elle, une stack restait « Non vérifiée ».

## [0.32.0] - 2026-12-30

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- **Releases Helm** (#88). Dans **Versions des images**, chaque chart déployé par Helm dans un cluster
  Kubernetes, avec sa version et celle de l'application, comparé si vous le voulez aux versions publiées
  par les dépôts de charts indiqués sur la connexion (aucun par défaut, lecture seule d'`index.yaml` une
  fois par jour). Aucun droit de plus dans le cluster : les Secrets de Helm, qui peuvent contenir des mots
  de passe, ne sont jamais lus, et la révision est donc « Non disponible ».
- **Récapitulatif périodique par e-mail** (#86). Un message par entité (jour, semaine ou mois) avec les
  nouvelles vulnérabilités critiques et hautes, les versions majeures disponibles, les fins de support et
  les services retirés, au lieu d'un ticket par service. Désactivé par défaut ; périodicité, rubriques et
  aperçu dans la configuration du plugin (bouton **Récapitulatif périodique**), destinataires et modèle
  dans **Configuration > Notifications**. Seuls les comptes qui peuvent lire les services de l'entité le
  reçoivent ; rien n'est envoyé sans nouveauté ni en double.
- **Conteneurs LXC de Proxmox VE** (#82). Nouveau type de connexion, en lecture seule avec un jeton au rôle
  PVEAuditor : nœud, état, ressources, adresses IP et étiquettes de chaque conteneur dans **Parc >
  Inventaire Docker > Services**, conteneurs absents de GLPI, réglages à risque (privilégié, répertoire de
  l'hôte monté, imbrication, arrêté mais démarré avec l'hôte), fin de support des systèmes et des modèles,
  dernière sauvegarde connue de GRC Manager. Un nœud hors ligne ou un droit manquant ne retire aucun
  conteneur. Les machines virtuelles ne sont pas lues.

## [0.31.0] - 2026-12-30

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- **Provenance et signature des images** (#76). Fiche du service et sous-page **Images Harbor et
  vulnérabilités** : image hors registre maîtrisé, tag mobile (« latest » ou sans numéro de version),
  empreinte déployée, et signature cosign ou Notation lue dans Harbor (accessoires des artefacts, mêmes
  droits du compte robot). Compteurs et filtre par constat. Une signature qui n'a pas pu être lue, ou une
  image dont l'empreinte n'est pas celle de Harbor, est « non vérifiée », jamais « sans signature ». Preuve
  `Evidence::imageProvenance()` (A.5.21, A.8.30).
- **Dérive entre la stack déclarée et ce qui tourne** (#87). À chaque import, le fichier de chaque stack
  gérée par Portainer est comparé aux services en place : image, tag, empreinte si elle est déclarée,
  réplicas. Badge et détail sur la fiche du service, colonne et filtres dans **Parc > Inventaire Docker >
  Services**, services déclarés mais absents signalés. Ce qui ne peut pas être lu (accès refusé, variable
  inconnue, stack hors Portainer) est « Non vérifié » avec la raison, jamais conforme.

## [0.30.0] - 2026-12-30

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- **Constats Nuclei** (#74). Import du fichier JSONL d'un scan
  [Nuclei](https://github.com/projectdiscovery/nuclei) lancé par vos soins (**Exposition > Constats
  Nuclei**, rappel dans l'onglet **Exposition** du service) : gravité, modèle, CVE, adresse et dates,
  rattachés au service par la route, le port publié ou le nom d'hôte. Un constat sans service reste
  visible. Un constat disparu n'est clos que si le même modèle a été relancé sur la même cible
  (`-matcher-status`) ou si vous déclarez ce que le scan a couvert. Requêtes, réponses et valeurs
  extraites ne sont pas enregistrées. Ajout à GRC Manager sur clic, preuve
  `Evidence::nucleiFindings()` (A.8.8). Rien n'est lancé.

## [0.29.0] - 2026-12-30

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- **Score de santé A à F** des services et des applications (#83), calculé localement à partir des
  données déjà relevées : vulnérabilités, fin de support, écart de version, registre maîtrisé, tag.
  Colonne et résumé dans **Parc > Inventaire Docker > Services**, détail sur la fiche du service (points
  perdus et quoi faire), note de l'application (celle de son service le moins bien noté) dans son onglet
  **Services**. Une donnée absente sort du calcul ; sans données suffisantes, « Non évalué », jamais A.
  Sans analyse de vulnérabilités récente, la note est au mieux B, et la fiche dit pourquoi.
  Poids et seuils réglables depuis la configuration (bouton **Score de santé**).

## [0.28.2] - 2026-12-30

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Changed

- Connexions : le secret enregistré reste lié à son serveur ; le saisir de nouveau quand l'hôte, le port ou
  le protocole change. Les connexions existantes continuent sans nouvelle saisie.

## [0.28.1] - 2026-12-30

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Changed

- Affichage des éléments liés (tickets, utilisateurs) aligné sur les droits de GLPI.

## [0.28.0] - 2026-12-29

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- **Bancs de conformité** (#75). Import des sorties JSON de
  [Docker Bench for Security](https://github.com/docker/docker-bench-security),
  [kube-bench](https://github.com/aquasecurity/kube-bench) et
  [Kubescape](https://github.com/kubescape/kubescape), rattachées à un hôte, un nœud ou un cluster
  inventorié (**Configuration à risque > Bancs de conformité**, et onglet du nœud sur l'ordinateur) :
  taux, contrôles en échec par section, écart avec l'import précédent, historique. Les contrôles
  manuels, ignorés ou informatifs ne comptent ni comme conformes ni comme en échec. Droits des
  analyses importées, preuve `Evidence::benchmarks()` (A.8.9). Rien n'est lancé.

## [0.27.0] - 2026-12-29

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- **Politiques réseau et Pod Security par namespace Kubernetes** (#199). Lecture seule des
  [NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/) et des
  étiquettes [Pod Security Admission](https://kubernetes.io/docs/concepts/security/pod-security-admission/) :
  par namespace, nombre de politiques, refus par défaut en entrée et en sortie, niveaux imposé,
  audité et averti, charges non couvertes (bloc de **Configuration à risque**). Quatre écarts avec
  exceptions datées et **gravité réglable** (bouton **Gravité des écarts de namespace** de la
  configuration), combinaison à risque « service exposé dans un namespace sans politique réseau »,
  preuve pour GRC Manager
  (`Evidence::network()`, A.8.20 et A.8.22). **Droit à ajouter** au ClusterRole : `list` sur
  `networkpolicies` ; sans lui l'import continue et l'état est « Non lu ». L'effet des politiques
  dépend du plugin réseau du cluster, qui n'est pas vérifié.

## [0.26.0] - 2026-12-29

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- **Fin de support de la plateforme et API retirées** (#201). La sous-page **Fin de support des
  images** montre la version du serveur Kubernetes, des kubelets, du runtime des nœuds et de Docker
  Engine, avec leur fin de support (module existant, désactivé par défaut), et le **décalage de
  version** hors de la
  [politique officielle](https://kubernetes.io/releases/version-skew-policy/). Les Deployments,
  StatefulSets, DaemonSets, ReplicaSets, CronJobs et Ingress qui utilisent une **API retirée**
  ([guide officiel](https://kubernetes.io/docs/reference/using-api/deprecation-guide/)) sont
  listés, sans requête de plus vers le cluster (repérage partiel : `managedFields` et dernier
  manifeste appliqué). Les nœuds sont aussi détaillés sur l'ordinateur rattaché. Les connexions
  dont les **tickets de fin de support** sont activés reçoivent en plus un ticket par connexion
  pour la plateforme. Preuve pour GRC Manager : `Evidence::platform()`.

## [0.25.0] - 2026-12-28

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- **Secrets en clair dans les variables d'environnement** (#200). Option « Signaler les secrets en
  clair dans les variables » des connexions Portainer et Kubernetes, **désactivée par défaut**. Un mot
  de passe, un jeton ou une clé écrits en clair donnent un écart de gravité haute dans
  **Configuration à risque** (page et onglet du service), avec le nom de la variable, la raison et la
  correction conseillée. **La valeur n'est jamais conservée**, ni une partie, ni sa longueur, ni une
  empreinte. Reconnus sans alerte : références `valueFrom` (`secretKeyRef`), secrets Docker, variables
  `*_FILE`, références `${VAR}`, valeurs vides ou booléennes, noms de réglage (`TOKEN_TTL`). Aucun
  droit de plus, aucun accès aux objets `Secret`. Désactiver l'option retire les constats. L'écart suit
  les exceptions datées, entre dans les combinaisons à risque d'un service exposé et donne un ticket
  par service quand les tickets de vulnérabilité sont activés au seuil « critiques et hautes ».

## [0.24.0] - 2026-12-28

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Security

- **Contrôles de sécurité communs v1.18.1** (parime/glpi-plugin-security#62) : images Docker de la
  CI tirées avec miroir et relances (action `docker-pull`), et seuil du cliquet de couverture
  (`.github/coverage-baseline.txt`, 92,4 %).
- **CI : tests unitaires exécutables sans GLPI** : le job SonarQube Cloud les lance avec
  `tests/bootstrap-unit.php`, qui charge des doublures minimales du cœur GLPI. Ils n'y échouent
  plus, et le cliquet de couverture devient bloquant au lieu d'indicatif.
- **Contrôles de sécurité communs v1.17.0** (depuis v1.16.1, parime/glpi-plugin-security#62) :
  cliquet de couverture des tests (la couverture globale, tests unitaires et d'intégration, ne peut
  plus passer de plus de 0,5 point sous le seuil `.github/coverage-baseline.txt`, qui ne fait que
  monter), OpenSSF Scorecard (`.github/workflows/scorecard.yml`), rapport qualité joint à chaque
  version publiée (couverture, notes SonarQube Cloud, PHPStan, tests, Scorecard, contrôles du
  commit), badges OpenSSF Scorecard et niveau PHPStan dans les README.
- **Contrôles de sécurité communs v1.16.1** (depuis v1.15.6) : règle Semgrep bloquante contre un
  secret déchiffré par `GLPIKey::decrypt()` écrit dans un fichier ou un journal, essai CSRF de la
  matrice d'accès commune valable sous GLPI 12 (en-têtes `Origin` et `Sec-Fetch-Site`
  d'un autre site), téléchargement d'axe-core fiable pour le parcours des pages (registre npm,
  jsDelivr puis unpkg, empreinte vérifiée).

### Added

- **Rapports de Trivy Operator lus dans le cluster par l'API Kubernetes** (#89). Sous-page
  **Analyses importées**, nouveau bloc « Rapports de Trivy Operator » : pour chaque connexion
  Kubernetes, dernière lecture et « Lire maintenant ». Chaque
  [VulnerabilityReport](https://aquasecurity.github.io/trivy-operator/latest/docs/crds/vulnerability-report/)
  devient une analyse importée (une par image, tag et empreinte, la plus récente), dans l'entité de
  la connexion, marquée du nom du cluster et traitée comme un rapport déposé (gravités, CISA KEV,
  EPSS, rattachement aux services) ; l'analyse d'une image sans rapport est retirée après une
  lecture complète, jamais un rapport déposé à la main. ConfigAuditReport, ExposedSecretReport et
  RbacAssessmentReport : compteurs par gravité et ressources les plus touchées, sans jamais lire le
  contenu des secrets. Lecture seule (GET, pages de 50 rapports) ; cluster sans l'opérateur (404) ou
  rapport refusé (403) dits dans la page. Option de la connexion « Lire aussi les rapports de Trivy
  Operator » (désactivée par défaut) pour lire à chaque import automatique. Le ClusterRole du guide
  gagne une règle de lecture sur `aquasecurity.github.io`.
- **Sauvegarde des données du plugin avant la désinstallation et avant chaque mise à jour, avec
  restauration** (#179). Composant commun du modèle de plugin (parime/glpi-plugin-template#41),
  repris tel quel : export complet sous `files/_plugins/dockerinventory/backups/` avant la
  désinstallation (arrêtée avant toute suppression si l'export échoue), copie
  `pre-update-<version>` avant chaque migration (jamais écrasée après un échec ; mise à jour non
  lancée si la copie échoue), commandes console `plugins:dockerinventory:backup:list`, `create`,
  `restore` et `rollback`, simulées sans `--apply`. Fichiers signés avec la clé de GLPI, hors de la
  racine web, jamais servis par une page ; clés d'API des connexions copiées chiffrées. Deux
  adaptations : les colonnes d'inventaire au nom de secret qui n'en contiennent pas (noms des
  secrets Docker d'un service, nombre de jetons Portainer) sont gardées, et les actions
  automatiques, retirées par le cœur avant l'appel du plugin, sont réenregistrées quand la
  désinstallation est refusée. Procédure SQL documentée pour lancer le retour arrière quand le
  plugin ne s'active plus.
- **Assistant de première configuration avec l'état de chaque étape** (#180). Nouvel écran
  « Assistant de configuration » de **Configuration > Plugins > Inventaire Docker** (composant
  commun de glpi-plugin-template, charte section 9 quater), ouvert par l'encadré placé sous
  « Version du plugin » ; ni menu ni onglet de plus (la barre d'onglets reste sur une ligne). Huit étapes :
  moteur de conteneurs (Portainer, Kubernetes ou agent GLPI, avec la clé d'API), registres Harbor et
  What's Up Docker, tâches planifiées de lecture, droits des profils, fin de support, exploitation
  connue, certificats TLS, notifications de GLPI. L'état de chaque étape (« Fait », « À faire »,
  « Facultatif », « En erreur ») est calculé à chaque affichage depuis la configuration réelle,
  dans les entités actives seulement : une connexion dont la dernière lecture a échoué, ou une
  tâche horaire qui n'a pas tourné depuis un jour (cron de GLPI arrêté), passe « En erreur ».
  Chaque étape explique le réglage, donne le chemin complet du menu et un bouton « Ouvrir » ; les
  onglets ouverts depuis l'assistant affichent « Retour à l'assistant de configuration ».
  L'assistant s'ouvre seul à la première visite de la page de configuration (une fois par session)
  tant qu'une étape reste à faire ; « Passer l'assistant » ou « Terminer » l'en empêchent, et
  l'encadré placé sous « Version du plugin » y ramène. Il ne modifie aucun réglage : seul son état
  (étapes passées, assistant terminé) est gardé, retiré à la désinstallation. Actions en POST avec
  jeton CSRF, droit de configuration de GLPI ; l'étape des droits n'apparaît qu'avec le droit de
  lecture des profils.
- **Sauvegarde : version des données de la copie d'avant mise à jour** (#197). Reprise du modèle
  (parime/glpi-plugin-template#46) : le cœur inscrivant la nouvelle version avant la migration, le
  plugin garde lui-même la version des données (réglage `data_version` du contexte
  `plugin:dockerinventory:backup`, écrit à la fin de l'installation et après une restauration,
  retiré à la désinstallation). L'en-tête d'une copie `pre-update-<version>` porte la version des
  données et, à part, la version cible ; `backup:list` affiche les deux colonnes (« Version des
  données », « Avant la mise à jour vers ») ; une copie restaurée sur le code de ses données n'est
  plus marquée « à mettre à jour ». Annotations `nosemgrep` justifiées sur la suppression du
  fichier temporaire.

## [0.23.0] - 2026-12-27

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- **Source « Inventaire de l'agent GLPI » : conteneurs Docker déjà remontés par l'agent** (#184).
  Nouveau type de connexion, sans adresse ni compte : le plugin lit les machines virtuelles de type
  « docker » que l'agent GLPI envoie et que le cœur range dans l'onglet Virtualisation des
  ordinateurs (`glpi_itemvirtualmachines`, mêmes table et colonnes sous GLPI 11 et 12). Chaque
  ordinateur qui porte des conteneurs devient un hôte Docker rattaché à cet ordinateur, chaque
  conteneur une fiche de service repérée par l'hôte et le nom (un conteneur recréé reste le même) ;
  un conteneur déjà connu d'une autre source sur le même ordinateur n'est pas dupliqué ; un
  conteneur absent après un inventaire complet est marqué « retiré », jamais supprimé, et rien
  n'est retiré si l'option « Importer les machines virtuelles » est désactivée. Contrôle proposé,
  jamais appliqué : ordinateurs créés pour des conteneurs (option « Créer un ordinateur pour les
  machines virtuelles ») listés sous la connexion, avec la règle d'import native qui l'évite.
  Limites affichées : GLPI ne garde pas l'image, donc ni versions ni vulnérabilités pour ces
  conteneurs. Tâche automatique horaire `agentimport`, « Lire maintenant » dans le bloc Sources.

### Changed

- **CI : une PR de documentation seule ne lance plus les jobs lourds** (glpi-plugin-security
  v1.15.6). README et autres `.md` de la racine, `.md` et captures de `docs/`, fragments de
  CHANGELOG, formulaires d'issue et fiche du catalogue : installations dans un vrai GLPI, PHPUnit,
  parcours des pages, mise à jour et tests d'intégration sont sautés (« skipped », accepté pour un
  contrôle exigé). Tout autre fichier, même inconnu, lance tout ; push, nuit et lancement manuel
  aussi. Les contrôles légers (charte, fiche du catalogue par xmllint, archive, secrets, Semgrep,
  CodeQL) et l'analyse SonarQube Cloud tournent toujours. « Quality Gate » échoue désormais si un
  job attendu échoue ou est annulé : avant, il était sauté, ce que GitHub compte comme réussi.

### Documentation

- **Fiche du catalogue : section « Avec nos autres plugins »** (`dockerinventory.xml`). La phrase
  sur GRC Manager devient une liste qui dit ce que GRC Manager reprend (preuves ISO 27001, images
  vulnérables, comptes Portainer et Kubernetes dans les revues des accès, routes exposées, matrice
  des flux), ce que Configuration GLPI Auto prépare (connexions déclarées et testées), et présente
  AssetSign et FinOps en complément. La mention « Logiciel libre (GPL), auto-hébergé. » est
  retirée : elle n'apprenait rien.
- **Présentation du plugin revue** (catalogue des plugins GLPI et README). La description longue du
  catalogue était indentée de 16 espaces, ce que le rendu Markdown du catalogue affiche en bloc de
  code à police fixe : elle est réécrite sans indentation, en sections avec de vraies listes, et
  cite les fonctions livrées qu'elle omettait (analyses importées et CVE exploitées connues,
  combinaisons à risque, certificats TLS, revue des droits, sauvegardes des volumes). Mots-clés :
  15 par langue, alignés FR/EN. README : accroche et paragraphe complémentaire.
- **Badge de traduction retiré des README** : le badge Weblate s'affichait cassé en tête de
  `README.md` et `README.en.md`. Il quitte la ligne des badges et la section des traductions, qui
  garde son lien texte vers Hosted Weblate.

### Changed

- CI : contrôles de sécurité communs passés à v1.15.5 (parime/glpi-plugin-security#80) : le badge
  Weblate sort du jeu commun de badges du README et donne un avertissement s'il revient. Aucun
  changement du plugin.

## [0.22.2] - 2026-12-23

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Fixed

- Archive publiée sans consignes des assistants de code : `AGENTS.md`, destiné aux assistants de
  code qui travaillent sur le dépôt, est un fichier de développement ; il est exclu de l'archive
  (`export-ignore`). Aucun changement du plugin.

### Changed

- CI : contrôles de sécurité communs passés à v1.15.3 : l'archive publiée est contrôlée aussi pour
  les documents et scripts internes (`composer.lock` de dev, `CHARTE.md`, `tools/`, brouillons sous
  `docs/`), et un contrôle dans un vrai GLPI vérifie que tout secret chiffré par GLPIKey est déclaré
  à GLPI. Aucun changement du plugin.
- CI : contrôles de sécurité communs passés à v1.15.4 : le contrôle de l'archive publiée refuse aussi
  les consignes destinées aux assistants de code (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`).

## [0.22.1] - 2026-12-16

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Fixed

- Archive publiée sans fichiers de développement : `composer.lock` (qui ne liste que les dépendances
  de développement, le dossier `vendor/` de production étant ajouté par la publication) et le
  brouillon d'annonce du forum (`docs/forum-announcement.md`) sont exclus de l'archive
  (`export-ignore`). Aucun changement du plugin.

## [0.22.0] - 2026-12-16

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Fixed

- Tickets de mise à jour, de fin de support et de vulnérabilités
  ([#161](https://github.com/parime/glpi-docker-inventory/issues/161)) : depuis GLPI 11.0.x
  (glpi-project/glpi#26375), un ticket créé par un import lancé depuis la page d'une connexion ou par
  le bouton « Exécuter » des actions automatiques perdait le groupe chargé du ticket (groupe non visible
  dans l'entité du ticket) ou le demandeur du modèle de ticket (sans utilisateur connecté). Le ticket
  est désormais créé comme action du système : le groupe et le modèle choisis sur la connexion
  s'appliquent de la même façon, quel que soit le déclenchement.

### Security

- **Contrôles de sécurité communs v1.15.2** (parime/glpi-plugin-security#71) : la règle Semgrep
  sur la liste d'adresses autorisées ne signale plus `Toolbox::callCurl()` appelé avec
  `check_url_safeness` à `true`, déjà contrôlé par GLPI lui-même.
- **Contrôles de sécurité communs v1.15.0** : règles Semgrep sur les exports CSV (formules
  neutralisées) et sur la liste d'adresses autorisées de GLPI pour les appels HTTP sortants ;
  analyse SonarQube Cloud par le même workflow commun ; `sonar-project.properties` exclu de
  l'archive publiée.
- Appels sortants : chaque requête du plugin (Portainer, Kubernetes, WUD, Traefik, Harbor, registres,
  fin de support, catalogues KEV et EPSS, version du plugin) respecte la liste
  GLPI_SERVERSIDE_URL_ALLOWLIST de GLPI 11 (protocole et hôte ; le port n'est pas contrôlé, pour ne
  pas couper les connecteurs existants), comme les webhooks et flux RSS du cœur (`Toolbox::isUrlSafe()`).
  Une adresse refusée l'est avant toute connexion, avec un message explicite à l'écran et dans le
  journal des actions automatiques. Ce contrôle s'ajoute aux contrôles existants (HTTPS,
  identifiants, réseaux privés) ; les redirections restent non suivies. GLPI 12 a retiré cette liste :
  rien ne change sous GLPI 12. Le plugin n'a aucun export CSV (seul l'import des scores EPSS lit un
  CSV) : pas d'injection de formule possible.
- Alerte SonarQube Cloud ([#159](https://github.com/parime/glpi-docker-inventory/issues/159)) : la
  seule alerte de sécurité encore ouverte (php:S4790, sha1 dans `PortainerMapper`) est un faux positif
  justifié dans le code : l'empreinte ne sert qu'à garder unique l'identifiant d'un service dont la clé
  dépasse 255 caractères, sans secret ni contrôle d'intégrité. Test ajouté sur cet identifiant.

### Changed

- CI : gettext et les autres paquets sont installés même quand un dépôt tiers du runner GitHub
  (packages.microsoft.com, 403 sur Ubuntu 26.04) fait échouer `apt-get update` ; contrôles communs
  passés à v1.15.1 (même correctif dans les tests d'intégration).
- **CI : analyse SonarQube Cloud** (parime/glpi-plugin-security#62) : fiabilité, sécurité,
  maintenabilité et couverture des tests unitaires, réglages dans `sonar-project.properties`,
  badges qualité dans les README.
- **CI : couverture des tests d'intégration dans SonarQube Cloud** : le job GLPI 12 mesure la
  couverture (pcov) des tests unitaires et d'intégration lancés dans un vrai GLPI et transmet le
  rapport clover au job `sonar`, désormais dans `ci.yml` (le workflow `sonar.yml` séparé est
  supprimé). Sans secret `SONAR_TOKEN`, le job passe en vert avec un avis.
- **CI : couverture mesurée aussi sur GLPI 11** : le job GLPI 12 devient une matrice GLPI 11 et 12
  (le nom du contrôle requis GLPI 12 ne change pas) ; SonarQube Cloud fusionne les deux rapports, ce
  qui mesure les branches propres à GLPI 11 (liste `GLPI_SERVERSIDE_URL_ALLOWLIST`, client Guzzle).
- **Codes d'erreur des sources factorisés** : Portainer, WUD, Traefik, registres et cycle de vie
  traduisent l'échec du client HTTP par une seule fonction (`Compat\Http::failureCode()`, trait
  `HttpFailureCodes`) au lieu de cinq copies ; mêmes codes qu'avant, couverts par des tests
  unitaires (ordre d'examen, refus de la liste de GLPI, réseau privé, texte d'origine jamais repris).
- **Tests** : comptes rendus des lectures et « Tester la connexion » WUD et Traefik (transport
  simulé), certificats d'autorité collés dans une connexion, onglet « Services du nœud » des
  ordinateurs, onglet « Inventaire Docker » des profils et correspondances de fin de support des
  images, avec leurs refus sans droit et le
  cloisonnement des entités.

### Added

- Âge des images ([#91](https://github.com/parime/glpi-docker-inventory/issues/91)) : une image
  peut porter un tag à jour sans avoir été reconstruite depuis longtemps, donc sans les correctifs de
  son image de base. Sous la version déployée, **Parc > Inventaire Docker > Versions des images**,
  la sous-page **Fin de support des images** et l'onglet **Versions** des services et des
  applications affichent « Construite il y a N j », ou la pastille « **Image ancienne** » au-delà du
  seuil ; un compteur « **Non reconstruites depuis plus de N jours** » filtre ces images. Seuil réglable
  dans **Configuration > Plugins > Inventaire Docker**, onglet **Fin de support des images** (90 jours
  par défaut, 0 pour ne jamais signaler). Date de construction lue dans les réponses déjà reçues,
  sans aucun appel de plus : `image.created` des conteneurs WUD, `Created` de `/images/json` (API
  Docker Engine relayée par Portainer, hôtes autonomes), `extra_attrs.created` des artefacts Harbor.
  Sans date connue (services Swarm et Kubernetes sans WUD ni Harbor), l'âge reste inconnu, jamais
  deviné. Lecture seule : aucune action automatique, rien n'est envoyé. Nouvelle colonne
  `image_created` (services, versions, artefacts Harbor), ajoutée à la mise à jour et remplie au
  prochain import.

## [0.21.0] - 2026-12-05

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- Combinaisons à risque ([#85](https://github.com/parime/glpi-docker-inventory/issues/85)) : un
  service exposé qui cumule une vulnérabilité critique ou exploitée activement (CISA KEV) de son image
  et/ou un écart de configuration dangereux est signalé par une alerte « **Combinaisons à risque** »
  et un filtre dans **Parc > Inventaire Docker > Exposition**, la même alerte dans l'onglet
  **Exposition** du service et un badge sur sa fiche. Six combinaisons expliquées à l'écran, avec
  gravité, raisons et correction conseillée : exposé, vulnérable et mal configuré ; exposé avec une
  vulnérabilité exploitée activement ; exposé avec une vulnérabilité critique ; exposé avec la main
  sur l'hôte (mode privilégié, socket du moteur) ; exposé avec un isolement affaibli ; exposé et
  exécuté en root. Calcul local à partir des données déjà relevées (exposition, analyses importées
  et catalogue KEV, vulnérabilités Harbor, configuration à risque et ses exceptions) : aucun service
  tiers, rien n'est envoyé ni modifié. Réglage « Exposition prise en compte » (Internet seulement par
  défaut, ou aussi les ports publiés sur toutes les adresses de l'hôte) dans l'onglet **Exploitation
  connue** de la configuration. API de lecture : nouvelle méthode `Evidence::riskCombinations()`
  (version de l'API inchangée). Les variables d'environnement n'étant pas lues par l'import, un
  secret en clair n'entre pas dans le calcul.

## [0.20.0] - 2026-12-04

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- Revue des accès Portainer ([#81](https://github.com/parime/glpi-docker-inventory/issues/81)) :
  nouvel écran **Utilisateurs Portainer**, rangé sous l'onglet **Accès et activité** de **Parc >
  Inventaire Docker** (sous-navigation « Droits Kubernetes | Utilisateurs Portainer », ISO 27001,
  A.5.18 et A.8.2). « Lire les accès maintenant » lit en lecture seule (GET) les utilisateurs, les
  équipes et leurs membres, les groupes d'environnements, les accès par environnement et les jetons
  d'API de chaque utilisateur (nombre et dernière utilisation, jamais leur valeur), et la méthode
  d'authentification de l'instance. Une ligne par utilisateur : rôle, compte local ou d'annuaire,
  équipes, environnements atteints (directement, par une équipe, par un groupe), écarts du plus grave
  au moins grave (personne désactivée ou supprimée dans GLPI, administrateur Portainer, compte local
  de secours de l'administrateur initial, accès à tous les environnements, jeton d'API inutilisé
  depuis 90 jours, sans utilisateur GLPI, aucun environnement, compte local). Les utilisateurs sont
  rapprochés des utilisateurs de GLPI (identifiant ou courriel). Un jeton qui n'est pas celui d'un
  administrateur est signalé dans l'écran (Portainer refuse la liste des utilisateurs à un
  utilisateur standard et la filtre pour un chef d'équipe) ; la revue précédente est gardée.
  Portainer CE ne publie ni dernière connexion ni journal d'activité (réservé à Portainer Business,
  non lu) : l'écran le dit. Aucun réglage nouveau : la connexion Portainer existante sert ; faux
  serveur `tests/mock-portainer` étendu (utilisateurs, équipes, groupes, jetons, jeton standard).
- API de lecture : `Evidence::accessReview()` donne les comptes Portainer et les sujets Kubernetes à
  revoir (plateforme, source, rôle, portée, écarts, gravité, utilisateur GLPI rapproché et s'il est
  actif), pour la reprise dans les revues des accès de GRC Manager. Clé ajoutée : `VERSION` reste 1.

## [0.19.0] - 2026-12-04

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- Revue des droits Kubernetes ([#90](https://github.com/parime/glpi-docker-inventory/issues/90)) :
  nouvelle sous-page **Accès et activité** de **Parc > Inventaire Docker** (ISO 27001, A.5.18 et
  A.8.2). « Lire les droits maintenant » lit en lecture seule les ClusterRole, Role,
  ClusterRoleBinding, RoleBinding et ServiceAccount du cluster
  ([RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)) et montre une ligne par
  liaison et par sujet : niveau du rôle (administrateur du cluster, à privilèges, limité) et
  pouvoirs relevés (joker `*`, lecture des secrets, exec, création de charges, `bind`, `escalate`,
  `impersonate`), écarts du plus grave au moins grave (compte de service `cluster-admin`, sujet trop
  large, utilisateur ou groupe `cluster-admin`, compte de service à privilèges, sujet inconnu,
  compte de service `default` avec droits, jeton longue durée, rôle introuvable). Les objets par
  défaut de Kubernetes (`kubernetes.io/bootstrapping`) sont reconnus et cachés sauf avec « Tout » ;
  les sujets de type utilisateur sont rapprochés des utilisateurs de GLPI (identifiant ou courriel).
  Aucun réglage nouveau : la connexion Kubernetes existante sert ; les secrets ne sont jamais lus.
  Si le compte du plugin n'a pas le droit de lire une liste RBAC, la page nomme les listes refusées
  et la règle à ajouter au ClusterRole ; une perte de droits garde la revue précédente. ClusterRole
  du guide complété (rbac, serviceaccounts) ; faux serveur `tests/mock-kubernetes` étendu aux objets
  RBAC. La reprise dans GRC Manager (revues des accès) viendra avec la revue Portainer (#81).

### Changed

- Navigation de **Parc > Inventaire Docker** (charte commune : 7 onglets au plus) : **Fin de support
  des images** est rangée sous l'onglet **Versions**, avec une sous-navigation « Versions des images
  | Fin de support des images » ; l'adresse de la page ne change pas.

## [0.18.0] - 2026-12-04

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Fixed

- Pare-feu applicatif ([#143](https://github.com/parime/glpi-docker-inventory/issues/143)) : un
  FortiGate (signature 20000008) bloquait l'enregistrement d'une source Harbor, car le champ
  « Adresse » envoyait `https://...`, motif d'inclusion de fichier distant. Le formulaire de toutes
  les sources (Harbor, Portainer, What's Up Docker, Traefik, Kubernetes) envoie désormais l'**hôte**
  (nom ou adresse IP), le **port** et, si besoin, le **chemin de base**, sans URL ; le serveur
  ajoute `https://` (ou `http://` si « Utiliser HTTP » est choisi, jamais pour Kubernetes) et
  contrôle strictement l'hôte (nom, IPv4, IPv6), le port (1 à 65535) et le chemin. Même correction
  que FinOps 0.3.0 (glpi-finops#48). L'adresse complète reste acceptée par les appels directs.
- Mise à jour : l'hôte, le port et le chemin des connexions existantes sont déduits de leur adresse
  enregistrée (relancer la mise à jour ne change plus rien) ; « Autoriser HTTP » devient « Utiliser
  HTTP » et ne reste coché que pour une adresse en `http://`.

### Changed

- Outils de développement : php-cs-fixer 3.95.32 (Dependabot).

## [0.17.2] - 2026-11-27

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Fixed

- Harbor sans compte robot ([#134](https://github.com/parime/glpi-docker-inventory/issues/134)) : les
  projets publics étaient refusés (401, « non vérifiée »), faute de jeton Bearer anonyme. Sur un 401
  portant le défi `WWW-Authenticate: Bearer realm=…,service=…,scope=…`, le client du registre demande
  un jeton au `realm` (anonyme sans compte ; le compte robot n'y est envoyé que sur le même serveur
  que le registre) puis rejoue la requête une fois, comme le prévoit
  [l'authentification par jeton du registre](https://distribution.github.io/distribution/spec/auth/token/).
  « Tester la connexion » sans compte réussit sur un Harbor joignable, et un refus invite à
  renseigner un compte robot au lieu de « Compte refusé ».

## [0.17.1] - 2026-11-27

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Fixed

- Vérification des registres sans résultat ([#129](https://github.com/parime/glpi-docker-inventory/issues/129)) :
  « Registres lus : 0 versions trouvées, 0 non suivables, 0 non vérifiées, 0 requêtes » ne disait
  pas pourquoi rien n'avait été vérifié. La vérification ne lit que les tags des images des services
  inventoriés (Portainer, Docker, Kubernetes) qu'aucune connexion WUD ne suit ; une connexion Harbor
  seule ne crée aucun service. Le message le dit désormais : aucun service avec une image (ajouter
  et lire une connexion Portainer, Docker ou Kubernetes ; images et vulnérabilités de Harbor avec
  « Lire Harbor maintenant »), ou tous les services suivis par WUD, avec le nombre de services
  laissés à WUD. Connexion Harbor qu'aucune image de service n'utilise : son hôte attendu est cité
  (« Hôte dans les images », entité de la connexion), dans le message et sur la fiche de la
  connexion.

## [0.17.0] - 2026-11-24

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- Volumes sans sauvegarde connue ([#78](https://github.com/parime/glpi-docker-inventory/issues/78)) :
  onglet **Volumes et sauvegarde** des services, avec les volumes nommés (Docker, désormais aussi
  ceux des services Swarm) et persistants (Kubernetes). Pour chaque volume, « Déclarer la
  sauvegarde » : ce qui le sauvegarde et la date de la dernière vérification, avec historique (droit
  **Sauvegardes des volumes**, enregistrer et supprimer, accordé aux administrateurs de la
  configuration). Volume sans déclaration signalé ; filtre « Sans sauvegarde déclarée » et nombre de
  volumes déclarés sauvegardés au-dessus de la liste des **Services**. Le plugin ne lance ni ne
  contrôle aucune sauvegarde. Preuve A.8.13 : `Evidence::backups()`.
- Certificats TLS des routes d'entrée (#78) : pour chaque route HTTPS avec un nom d'hôte (Traefik,
  ingress), le certificat présenté sur le port 443 (poignée de main TLS, certificat public seulement,
  sans validation) : émetteur, sujet, date d'expiration, auto-signé. Bloc **Certificats TLS** et
  « Lire les certificats maintenant » dans **Parc > Inventaire Docker > Exposition**, état du
  certificat dans la colonne « Chiffrement » des expositions. Délai d'alerte dans le nouvel onglet
  **Certificats TLS** de la configuration (30 jours par défaut) ; action automatique quotidienne
  `certificatecheck`, désactivée à l'installation, avec la notification « Certificat TLS qui expire
  bientôt » (une fois par date d'expiration, aucun renouvellement). Ni l'API de Traefik (qui ne
  donne pas les certificats) ni les secrets Kubernetes (qui contiennent la clé privée) ne sont lus.
  Preuve A.8.24 : `Evidence::certificates()`.

- Encadré « Version du plugin » ([#121](https://github.com/parime/glpi-docker-inventory/issues/121)),
  composant commun du modèle : en tête de **Configuration > Plugins > Inventaire Docker**, version
  installée, dernière version publiée sur GitHub (« À jour », « Mise à jour disponible », « Dernière
  version inconnue » avec la raison : GitHub injoignable, limite de requêtes, délai de 3 s dépassé,
  aucune version publiée). Résultat gardé 12 h dans le cache de GLPI, dernier résultat réussi
  réutilisé si GitHub ne répond pas, client HTTP du cœur (proxy de GLPI). Vérification désactivable
  pour un serveur sans accès à Internet ; rien n'est envoyé sur l'instance.

### Changed

- Contrôles de sécurité communs v1.11.3 : l'encadré « Version du plugin » est vérifié comme premier
  bloc de la page de configuration (écart `config-version-premier`, parime/glpi-plugin-template#18) ;
  il l'était déjà, en tête du premier onglet.

- CI : contrôles de sécurité communs v1.11.2 ; contrôles lourds sautés pour une PR de documentation
  seule (`heavy-paths`) ; un nouveau commit sur une PR annule l'exécution précédente, jamais un push
  de `main`. Barres d'onglets du plugin avec les rôles ARIA `tablist` et `tab`.

- Navigation ([#118](https://github.com/parime/glpi-docker-inventory/issues/118)) : les lectures sur
  clic quittent la page de configuration pour les écrans d'usage de **Parc > Inventaire Docker**, à
  côté de leur résultat. Bloc « Sources » sous la liste des **Services** (une ligne par connexion :
  type, dernière lecture, résultat, « Lire maintenant ») ; « Lecture de Harbor » dans **Images
  Harbor et vulnérabilités** ; routes Traefik et « Lire Traefik maintenant » dans **Exposition** ;
  « Mettre à jour maintenant » dans **Fin de support des images** ; téléchargement et dépôt hors
  ligne des catalogues KEV et EPSS dans **Analyses importées**. Les boutons ne sont montrés qu'à qui
  a le droit de mise à jour de la configuration, comme avant. La configuration ne garde que les
  réglages, « Tester la connexion » et la date de la dernière lecture, sans lien vers un écran
  d'usage ; son onglet de fin de support s'appelle « Correspondances de fin de support ». Les
  anciens boutons (`import`, `harbor_import`, `refresh`, `download_exploits`, `import_exploits`)
  restent acceptés une version : la lecture est faite, puis l'écran d'usage s'ouvre avec un message.
- CI : contrôles d'ergonomie et parcours de toutes les pages bloquants (fin du mode avertissement).

- CI : contrôles de sécurité communs glpi-plugin-security v1.10.1 (secrets, dépendances, CodeQL,
  test de mise à jour depuis la version publiée, tests d'intégration en français, parcours de toutes
  les pages) ; le faux serveur Kubernetes des tests exige TLS 1.2 au moins.

### Fixed

- Tests : l'en-tête `Link` du faux serveur Harbor n'utilise plus aucune donnée de la requête (alerte CodeQL `py/http-response-splitting` encore présente après le premier correctif).
- Tests : le faux serveur Harbor encode le chemin repris dans l'en-tête `Link` (alerte CodeQL `py/http-response-splitting` relevée par les contrôles communs v1.10.1).

- Tests de mise à jour du schéma ([#113](https://github.com/parime/glpi-docker-inventory/issues/113)) :
  `InstallerTest` copie les tables du plugin (structure et lignes), ses tâches automatiques et sa
  configuration avant chaque test et les remet telles quelles après, même en cas d'échec ; une
  copie laissée par un test interrompu est rendue au lancement suivant. Une instance partagée ne
  perd plus de colonnes (`kind`, `compose_project`), de clé (`unicity`) ni de données.

## [0.16.0] - 2026-11-22

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- Rappel avant l'expiration d'une exception de configuration
  ([#99](https://github.com/parime/glpi-docker-inventory/issues/99)) : une exception qui finit dans
  les 30 jours porte un badge orange « Expire dans N jours : à renouveler ou à corriger », est
  comptée sur la carte **Avec une exception** et listée par le nouveau filtre **Expire bientôt**.
  Nouvelle tâche automatique quotidienne `hardeningexpiry` : notification GLPI **Exception de
  configuration qui expire bientôt**, créée à l'installation et adressée à l'auteur de l'exception
  (destinataires réglables dans Configuration > Notifications, réservés aux comptes qui lisent les
  services de l'entité), envoyée une seule fois par date de fin, jamais pour un écart corrigé ou un
  service retiré. Champ `expiring` dans `Evidence::hardening()`.

### Changed

- Configuration à risque ([#99](https://github.com/parime/glpi-docker-inventory/issues/99)) : la
  gravité **haute** a sa propre couleur orange, distincte du jaune de la gravité moyenne (badges,
  filtres, analyses importées et images Harbor), comme les badges de GRC Manager, en thème clair
  comme sombre. La carte **Sans écart critique ni haut** passe en premier et en avant ; la carte
  « Services sans écart ouvert » précise que les écarts de gravité basse comptent.

### Fixed

- Documentation des réseaux privés sous GLPI 12
  ([#99](https://github.com/parime/glpi-docker-inventory/issues/99)) : GLPI lit
  `config/local_define.php` dans le dossier `config/` de son installation (pages, ligne de commande
  et tâches automatiques), pas dans `GLPI_CONFIG_DIR` (sauf paquet de distribution qui le prévoit
  dans `inc/downstream.php`) : en cas de doute, le placer dans `config/` du dossier de GLPI.

## [0.15.0] - 2026-11-21

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- Priorisation par exploitation connue ([#84](https://github.com/parime/glpi-docker-inventory/issues/84)) :
  les CVE des analyses importées sont enrichies par le catalogue **CISA KEV** (vulnérabilités exploitées
  activement, échéance CISA, usage par des rançongiciels) et, en option, par les scores **FIRST EPSS**
  (probabilité d'exploitation, seuil « EPSS élevé » réglable, 10 % par défaut). Nouvel onglet
  **Exploitation connue** de la page de configuration : téléchargement sur clic des fichiers publics
  complets depuis une adresse fixe (rien n'est envoyé), ou par l'action automatique `exploitsignals`,
  **désactivée à l'installation** ; fichiers gardés en cache dans le dossier des données du plugin ;
  mode hors ligne par dépôt du fichier KEV (JSON) ou EPSS (CSV, compressé ou non). Les images sont
  classées : exploitées activement d'abord, puis gravité, puis exposition des services (badge de
  portée à côté de chaque service) ; vulnérabilités détaillées dans le même ordre. Pastilles
  « exploitée activement », « rançongiciel » et « EPSS élevé » sur les analyses et la carte de l'onglet
  Versions du service, filtre **Exploitées activement** de la sous-page Analyses importées. Adresses
  changeables par `PLUGIN_DOCKERINVENTORY_KEV_URL` et `PLUGIN_DOCKERINVENTORY_EPSS_URL` (miroir interne).

## [0.14.0] - 2026-11-21

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

## [0.13.0] - 2026-11-21

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- Source Traefik en lecture seule ([#80](https://github.com/parime/glpi-docker-inventory/issues/80)) :
  nouveau type de connexion **Traefik** (adresse de l'API, utilisateur et mot de passe `basicAuth` ou
  jeton porteur, chiffré et jamais réaffiché). « Lire Traefik maintenant » (lecture sur clic, aucune
  tâche automatique) lit les routes HTTP et TCP, points d'entrée, services et middlewares
  réellement appliqués, par des GET sur des chemins fixes sous la seule adresse enregistrée, et les
  compare aux routes des étiquettes des services inventoriés (conformes, différentes, service non
  inventorié, hors étiquettes Docker, déclarées mais non appliquées). Signalements sans correction :
  tableau de bord ou API de Traefik sans authentification (`api.insecure`), route publique sans TLS
  ni redirection HTTPS, route d'administration sans authentification, route publique sans en-têtes
  de sécurité. Faux Traefik `tests/mock-traefik` pour les tests.
- Analyses d'images importées ([#73](https://github.com/parime/glpi-docker-inventory/issues/73)) :
  sous-page **Analyses importées** de Parc > Inventaire Docker pour déposer le rapport JSON de Trivy
  ou de Grype, ou un SARIF (Docker Scout, Trivy, Grype), des images qui ne sont pas dans Harbor.
  Lecture sûre (20 Mo au plus, profondeur JSON et nombre de vulnérabilités bornés, valeurs typées et
  tronquées), une analyse par entité, image, tag et empreinte, remplacée au dépôt suivant. Rattachement
  aux services par empreinte, sinon par tag ; vulnérabilités par gravité, corrigeables, analyse de plus
  de 30 jours signalée, taux de services couverts, détail des 500 plus graves ; carte dans l'onglet
  Versions du service. Droit propre (importer, supprimer), accordé aux administrateurs. Aucune
  analyse lancée, rien n'est modifié sur les plateformes. Rapports d'exemple fictifs
  dans `tests/fixtures/scans`.

### Changed

- Marketplace et forum : logo du plugin (`logo.svg`, `logo.png`, `logo-40.png`), captures d'écran
  (`docs/screenshots/`) dans la fiche du catalogue et les README, descriptions et étiquettes du
  catalogue à jour (exposition, configuration à risque, Kubernetes), installation depuis le
  marketplace, annonce du forum GLPI en anglais et en français (`docs/forum-announcement.md`).
- Fiche du catalogue : logo et captures d'écran (`<logo>`, `<screenshots>`), une fois les images
  présentes sur `main`.

## [0.12.0] - 2026-11-21

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- Configuration à risque des conteneurs ([#71](https://github.com/parime/glpi-docker-inventory/issues/71)) :
  à chaque import, le plugin lit les réglages de sécurité des conteneurs (détail des conteneurs d'un
  hôte autonome, spécification des services Swarm, modèle de pod des charges Kubernetes) : mode
  privilégié, socket d'un moteur de conteneurs monté, réseau, processus ou mémoire partagée de l'hôte,
  capacités ajoutées (dangereuses à part), exécution en root, absence de limite de mémoire ou de
  processeur, système de fichiers en écriture, répertoires sensibles de l'hôte montés. Chaque écart a
  une gravité (critique, haute, moyenne, basse), une explication et une correction conseillée. Jamais
  les variables d'environnement, les commandes ni le contenu des secrets ; aucune requête de plus.
- Onglet **Configuration à risque** de chaque service et sous-page du même nom de **Parc > Inventaire
  Docker** : carte de synthèse (part des services sans écart ouvert, sans écart critique ni haut),
  filtres par gravité et « Avec une exception ».
- Exceptions justifiées et datées (366 jours au plus, à renouveler) : **Accepter le risque** sur un
  écart, avec la raison et la date de fin ; une exception expirée ne couvre plus l'écart. Nouveau
  droit **Exceptions de configuration** (enregistrer, supprimer) dans l'onglet **Inventaire Docker**
  des profils, accordé à l'installation aux profils qui modifient la configuration de GLPI. Le plugin
  ne corrige jamais rien sur les plateformes.
- API de lecture : `Evidence::hardening()` (preuve A.8.9 : taux de services sans écart ouvert,
  répartition par gravité, écarts et exceptions ; clé ajoutée, version de l'API inchangée).

## [0.11.0] - 2026-11-21

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- Exposition des services ([#72](https://github.com/parime/glpi-docker-inventory/issues/72)) : à chaque
  import, le plugin relève les routes Traefik déclarées par les étiquettes des services Swarm et des
  conteneurs (hôtes, chemins, TLS, point d'entrée), les ingress Kubernetes (hôtes, chemins, TLS) et les
  services Kubernetes NodePort ou LoadBalancer, rattachés aux charges par leurs sélecteurs ; les ports
  publiés étaient déjà relevés. Onglet **Exposition** de chaque service et sous-page **Exposition** de
  **Parc > Inventaire Docker** : portée de chaque exposition (Internet probable, réseau de l'hôte, réseau
  interne, hôte seul), filtre « Exposés sur Internet ». Lecture seule : uniquement des GET,
  `GET /api/v1/services` et `GET /apis/networking.k8s.io/v1/ingresses` en plus pour Kubernetes (droits
  `get`, `list`, `watch` à ajouter au ClusterRole ; sans eux, avertissement et routes gardées).
- Avec GRC Manager : chaque exposition est comparée aux flux actifs de la matrice des flux (application
  du service ou libellé de destination, port, protocole). Une exposition sans flux documenté est
  signalée (filtre « Sans flux documenté ») et le bouton **Proposer le flux** ouvre le formulaire d'un
  nouveau flux de GRC (« publié sur Internet » ou « interne », service en destination), les valeurs
  proposées étant aussi affichées : rien n'est créé sans la personne. Sans GRC Manager, l'onglet
  fonctionne seul.
- API de lecture : `Evidence::exposure()` (services exposés et portée de chaque exposition ; clé
  ajoutée, version de l'API inchangée).

### Changed

- CI : contrôles de sécurité communs glpi-plugin-security v1.9.0 (charte commune et contrôle des menus bloquants par défaut).

## [0.10.0] - 2026-11-17

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Changed

- Documentation par rôle ([#44](https://github.com/parime/glpi-docker-inventory/issues/44)) : les README
  (français et anglais) donnent un parcours en quelques étapes pour l'administrateur, le technicien et le
  responsable sécurité ou l'auditeur, avec les chemins des menus de la 0.9.0 (**Parc > Inventaire Docker**,
  **Configuration > Plugins > Inventaire Docker**). Le détail passe dans des guides par rôle :
  `docs/administrateur.md`, `docs/technicien.md`, `docs/securite.md` et leur traduction dans `docs/en/`.

### Fixed

- Accessibilité, audit initial ([#42](https://github.com/parime/glpi-docker-inventory/issues/42)) : axe-core
  et contrôle manuel (clavier, libellés, contraste, icônes, titres, tableaux) sur 18 écrans et onglets du plugin,
  rapport dans `docs/ACCESSIBILITE.md`. Badges et textes colorés au contraste de 4,5:1
  (`bg-*-subtle text-*-emphasis` au lieu de `bg-*-lt` et `bg-* text-white`), boutons de filtre neutres,
  titre de niveau 1 sur chaque page et niveaux de titres sans saut, en-tête de colonne vide nommé, icône
  décorative masquée, liens distinguables sans la couleur. Les points du cœur de GLPI sont listés dans le
  rapport, sans correction.

## [0.9.0] - 2026-11-16

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Changed

- Une seule entrée de menu, réglages dans la page du plugin ([#35](https://github.com/parime/glpi-docker-inventory/issues/35),
  charte commune section 9) : **Parc > Inventaire Docker** remplace les quatre entrées précédentes et regroupe
  en onglets les sous-pages Services, Versions des images, Images Harbor et vulnérabilités, et une nouvelle
  sous-page **Fin de support des images** en lecture seule (services à surveiller d'abord). Les connexions,
  les registres maîtrisés et la fin de support (source et correspondances) se règlent dans
  **Configuration > Plugins > Inventaire Docker**, en onglets, avec le droit de configuration comme avant.
  Les anciennes adresses (`front/connection.php`, `front/lifecycle.php`) redirigent vers les nouvelles :
  les favoris restent valables. Droits par écran et onglets des ordinateurs et applications inchangés.
- CI : contrôles de sécurité communs v1.8.2 (scripts communs bien pris à la version appelée).
- CI : contrôles de sécurité communs v1.8.1 ([parime/glpi-plugin-security#15](https://github.com/parime/glpi-plugin-security/issues/15)). Les points d'entrée,
  la couverture de la matrice d'accès (toujours bloquante, `access-matrix-file`) et les exigences marketplace
  sont vérifiés par le job commun ; les trois copies de `.github/scripts/` sont retirées.

### Added

- Encadré « À quoi sert cette page ? » en tête des pages d'usage ([#39](https://github.com/parime/glpi-docker-inventory/issues/39)) :
  Services de conteneurs, Versions des images, Images Harbor et vulnérabilités, Fin de support des images et
  Connexions Docker expliquent ce que fait la page et ce qui est attendu (repliable, choix mémorisé ; charte commune).
- Langue des chaînes sources ([#37](https://github.com/parime/glpi-docker-inventory/issues/37)) : règle écrite
  (msgid en français, sans mélange, `.pot` source unique de Hosted Weblate) et plan de migration vers
  l'anglais dans `ROADMAP.md`, à engager seulement sur retour des traducteurs. Rapport en lecture
  seule `tools/msgid-report.php` (chaînes, traductions anglaises manquantes, collisions), affiché par
  le job « Traductions complètes ».

## [0.8.0] - 2026-11-16

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- Source Kubernetes en lecture seule ([#31](https://github.com/parime/glpi-docker-inventory/issues/31)) :
  nouveau type de connexion « Kubernetes » (adresse de l'API en HTTPS, jeton d'un compte de service
  chiffré avec la clé de GLPI, certificat d'autorité facultatif, namespaces ignorés, plusieurs
  clusters). « Tester la connexion » affiche la version du cluster et le nombre de namespaces
  visibles, et un avertissement, non un succès, si le compte ne voit rien ou ne peut pas lire une
  ressource. Import (bouton et action automatique horaire `kubernetesimport`) : chaque namespace
  qui a des charges devient une Application native, chaque conteneur d'un Deployment, StatefulSet,
  DaemonSet ou CronJob une fiche Service (image, tag, empreinte lue dans le statut des pods,
  réplicas prêts et voulus, état), nœuds rattachés aux ordinateurs par nom ou adresse IP. Charges
  disparues « retirées », jamais supprimées ; un import vide ne vide jamais l'inventaire ;
  pagination (`limit`/`continue`) et limite de requêtes (429) non bloquantes. Mêmes versions
  (déployée, dernière, écart) et vulnérabilités Harbor que les services Swarm ; tickets réglés sur
  la connexion Kubernetes comme sur Portainer (désactivés par défaut). Manifeste du ServiceAccount
  et du ClusterRole en lecture seule dans les README. Faux serveur `tests/mock-kubernetes`
  (données fictives). Mise à jour automatique depuis la 0.7.0.

### Changed

- Écritures communes des imports (stacks, applications, services, nœuds, retraits) regroupées dans
  `InventoryStore`, partagé par Portainer et Kubernetes ; le rattachement d'un nœud à un ordinateur
  sait aussi chercher par adresse IP.

## [0.7.0] - 2026-11-16

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- Preuves pour GRC Manager ([#10](https://github.com/parime/glpi-docker-inventory/issues/10)) :
  API de lecture publique `GlpiPlugin\Dockerinventory\Api\Evidence` (version 1, lecture seule),
  qui ne renvoie que ce que l'utilisateur voit dans le plugin (droit de lecture des services,
  entités actives ; connexions réservées au droit « Configuration ») : inventaire (services, stacks,
  nœuds, dernier import réussi de chaque connexion), écarts de version, vulnérabilités Harbor des
  images déployées, configuration et provenance des images, changements de version. Journal des
  changements de version (autre image, autre tag, image reconstruite sous le même tag) écrit par
  l'import Portainer, et date du dernier import réussi de chaque connexion (nouvelle table et
  nouvelle colonne, créées à la mise à jour du plugin).

## [0.6.0] - 2026-11-15

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Fixed

- Portainer : un compte sans droits ne donne plus un import « Réussi » avec 0 élément
  ([#46](https://github.com/parime/glpi-docker-inventory/issues/46)). « Tester la connexion » et
  l'import affichent un avertissement (nouveau statut « Avertissement ») quand le compte ne voit
  aucun environnement, ou quand les instantanés de Portainer annoncent des services ou des
  conteneurs qu'il ne voit pas ; rien n'est alors retiré. Un import qui ne trouve plus rien alors que
  des services étaient actifs ne retire rien : une perte de droits ne vide jamais l'inventaire.
  Les piles Swarm déployées hors Portainer deviennent des Applications, comme les projets Compose ;
  les volumes anonymes s'affichent « volume anonyme » suivi de 12 caractères. README : droits
  minimaux du compte Portainer et limites de CE (pas de rôle en lecture seule).

### Added

- Harbor : projets, dépôts, artefacts et analyses de vulnérabilités
  ([#9](https://github.com/parime/glpi-docker-inventory/issues/9)), lus en lecture seule par l'API
  REST de Harbor 2.x avec le compte robot de la connexion Harbor (pagination, erreurs et limite de
  requêtes non bloquantes, artefacts disparus « retirés », jamais supprimés). Artefact rattaché à
  chaque service par l'empreinte de l'image qui tourne (sinon par le tag ; empreinte d'index multi-plateforme absente de
  Harbor signalée sans conclure à une reconstruction),
  carte « Vulnérabilités de l'image (Harbor) » dans l'onglet « Versions » des services, onglet
  « Images Harbor et vulnérabilités » de la page des versions (compteurs par gravité, filtres par
  gravité, projet et provenance), sans nouvelle entrée de menu. Registres maîtrisés réglables sur la
  page de configuration du plugin (par défaut : les hôtes des connexions Harbor) ; images déployées
  hors de ces registres signalées. Tickets de vulnérabilité facultatifs sur la connexion Portainer
  (seuil critique, ou critique et haute ; **désactivés par défaut**), un par service avec des
  suivis, jamais de changement de statut. Bouton « Lire Harbor maintenant » et action automatique
  horaire `harborimport`. Faux Harbor `tests/mock-harbor` (données fictives). Mise à jour
  automatique depuis la 0.5.0.

### Changed

- Traductions collaboratives sur Hosted Weblate : section « Traductions » des README avec le badge
  d'avancement et le lien pour contribuer.
- Documentation : lien vers la charte commune des plugins ([CHARTE.md](https://github.com/parime/glpi-plugin-template/blob/main/CHARTE.md))
  dans `AGENTS.md` et les README ; contrôles de sécurité communs v1.7.0 (charte commune et
  menus, en avertissement) ; `SECURITY.md` (signalement privé des vulnérabilités).

### Security

- Registres maîtrisés cloisonnés par entité ([#48](https://github.com/parime/glpi-docker-inventory/issues/48)) :
  l'onglet « Images Harbor », la carte Harbor des services et la page des connexions n'affichent
  plus que les hôtes des connexions Harbor des entités actives (ils montraient ceux de toutes les
  entités) ; la provenance des images reste évaluée avec tous les registres maîtrisés. Cas ajouté à
  la matrice d'accès (objet d'une autre entité).
- Contrôles d'accès et échappement imposés en CI ([#43](https://github.com/parime/glpi-docker-inventory/issues/43),
  [#38](https://github.com/parime/glpi-docker-inventory/issues/38)) : chaque page de `front/` doit
  appeler un contrôle de droits (`check-entrypoints-auth.sh`) et figurer dans la matrice d'accès
  PHPUnit (`check-security-matrix-coverage.sh`), qui ouvre chaque page et chaque action avec un
  profil sans droit, un profil en lecture seule et un objet d'une autre entité (refus attendu,
  y compris pour les pages et actions Harbor) ; test XSS : noms piégés (`<script>`,
  `"><img onerror>`) importés depuis Portainer, WUD et Harbor, restitués échappés sur chaque page et
  chaque onglet, aucun `|raw` dans les gabarits. Messages d'erreur des formulaires échappés comme
  les autres. Charte commune bloquante (`charter-mode: error`).

## [0.5.0] - 2026-11-15

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- Images déployées en fin de support ([#26](https://github.com/parime/glpi-docker-inventory/issues/26)) :
  branche de chaque image comparée aux dates de fin de support publiées par
  [endoflife.date](https://endoflife.date) (appel sortant **désactivé par défaut**, seul le nom du
  produit est envoyé, une lecture par produit et par jour, données en cache gardées si la source
  ne répond pas). Page *Configuration > Fin de support des images* : activation, seuil de
  « bientôt en fin de support » (90 jours), mise à jour immédiate, correspondance image → produit
  fournie (33 images officielles) et modifiable, images en service sans correspondance (jamais
  devinées : « support inconnu »). Badges « fin de support », « bientôt », « maintenue »,
  « inconnue » dans l'onglet « Versions » et la page des versions (compteurs et filtre). Tickets de
  fin de support facultatifs sur la connexion Portainer (délai en jours, désactivés par défaut), un
  par service avec des suivis. Action automatique quotidienne `lifecyclecheck`. Fausse source
  `tests/mock-lifecycle` (cycles fictifs). Mise à jour automatique depuis la 0.4.0.

## [0.4.0] - 2026-11-14

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- Hôtes Docker autonomes et stacks Compose gérés par Portainer
  ([#25](https://github.com/parime/glpi-docker-inventory/issues/25)), en lecture seule, dans la même
  connexion que les environnements Swarm : hôte rattaché à l'ordinateur du même nom (onglet
  « Services du nœud », conteneurs arrêtés compris) ; stacks Compose de Portainer et projets
  Compose déployés hors Portainer en Applications ; services Compose et conteneurs hors Compose en
  services (nature, image, tag, empreinte, état des conteneurs, politique de redémarrage, ports,
  réseaux, volumes et secrets par leur nom, jamais les valeurs des variables d'environnement) ;
  conteneur ou projet disparu « retiré », jamais supprimé. Les conteneurs vus par WUD sont
  rattachés à ces services par leur identifiant ou leur nom : même tableau des versions, même
  repli par les registres et mêmes tickets de mise à jour que les services Swarm. Faux Portainer
  complété (hôte `docker-recette-01.exemple.test`). Mise à jour automatique depuis la 0.3.0.

### Changed

- Conteneurs WUD non rattachés : « Conteneurs sans service importé » (au lieu de « sans service
  Swarm ») ; libellés des onglets et du compte rendu d'import étendus aux hôtes autonomes.

- Fichiers de citation et d'attribution : `CITATION.cff`, `NOTICE`, `AGENTS.md` (consignes de licence
  pour les assistants de code) et section « Réutilisation et citation » des README.

## [0.3.0] - 2026-11-13

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- Repli sans WUD par les registres ([#5](https://github.com/parime/glpi-docker-inventory/issues/5)) :
  connexions de type Harbor (compte robot en lecture seule facultatif, mot de passe chiffré, hôte du
  registre dans les images, « Tester la connexion »), lecture des tags de Docker Hub (anonyme, une
  fois par jour et par image au plus) et de l'API v2 de Harbor pour les services qu'aucune connexion
  WUD ne couvre ; même tableau des versions (source « Registre de l'image »), même comparaison
  (préversions ignorées sauf si déployées) ; registre inconnu ou privé sans identifiants « non
  vérifié » avec la raison ; tâche automatique horaire `registrycheck` et bouton « Vérifier les
  registres maintenant » ; faux registre `tests/mock-registry`.
- Tickets de mise à jour selon des seuils ([#7](https://github.com/parime/glpi-docker-inventory/issues/7)),
  désactivés par défaut : réglés sur la connexion Portainer (seuil majeure, mineure ou correctif,
  catégorie, groupe, modèle de ticket) ; « Mettre à jour le service X de la stack Y : 1.2 → 1.4 »
  après chaque lecture de WUD ou des registres, un ticket par service puis des suivis quand la
  situation change, jamais de doublon ni de changement de statut, de priorité ou d'affectation ;
  lien vers le ticket dans l'onglet Versions du service ; déclencheur « vulnérabilité critique »
  prévu pour le lot 3.

## [0.2.0] - 2026-11-08

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- Lot 2 : versions des images depuis What's Up Docker (WUD), en lecture seule.
  - Connexions de type WUD ([#2](https://github.com/parime/glpi-docker-inventory/issues/2)) : à la
    création, choix du type (Portainer ou WUD) ; adresse, utilisateur et mot de passe facultatifs
    (chiffré avec la clé de GLPI, jamais réaffiché), HTTPS obligatoire sauf autorisation, contexte
    réseau `WudContext` pour GLPI 12, « Tester la connexion » (version de WUD, conteneurs suivis),
    « Lire WUD maintenant » et tâche automatique horaire `wudimport`. Seuls `GET /api/app` et
    `GET /api/containers` sont appelés. Correspondance à valider sur une vraie instance WUD 8.x.
  - Rattachement des conteneurs WUD aux services Swarm
    ([#3](https://github.com/parime/glpi-docker-inventory/issues/3)) : empreinte de l'image, puis nom
    du service Swarm, puis image et tag ; une ligne par service, réplicas désynchronisés signalés,
    conteneurs sans service (hors Swarm, ambigus) listés à part.
  - Comparaison des versions ([#4](https://github.com/parime/glpi-docker-inventory/issues/4)) :
    table `glpi_plugin_dockerinventory_imageversions` ; écart de WUD repris tel quel (version
    majeure, mineure, correctif, préversion, empreinte seule) ; `latest` ou tag non versionné « non
    suivable ».
  - Tableau des versions ([#6](https://github.com/parime/glpi-docker-inventory/issues/6)) : onglet
    « Versions » des services et des applications, page *Parc > Versions des images* (compteurs
    cliquables, filtres par écart et par environnement, badges colorés avec icônes, lien vers la
    page de l'image sur Docker Hub), recherche GLPI sur les colonnes (vues enregistrées, exports).
  - Faux WUD et jeu de données fictif ([#8](https://github.com/parime/glpi-docker-inventory/issues/8))
    dans `tests/mock-wud` ; deux services ajoutés au faux Portainer.
  - Colonnes par défaut de la liste des connexions : type, adresse, état, dernier import.

### Changed

- README : installation depuis l'archive de la dernière version publiée.
- « Connexions Portainer » devient « Connexions Docker » (Portainer et WUD).

### Fixed

- Mise à jour du plugin : l'installation ne réinsère plus le droit du plugin s'il existe déjà
  (doublon refusé par la base, qui faisait échouer la mise à jour).

## [0.1.0] - 2026-11-08

- Publiée dans le catalogue de la marketplace GLPI (`dockerinventory.xml`).

### Added

- Lot 1 : import Portainer en lecture seule ([#1](https://github.com/parime/glpi-docker-inventory/issues/1)).
  - Connexions Portainer (Configuration > Connexions Portainer) : clé d'API chiffrée avec la clé de
    GLPI et jamais réaffichée, HTTPS obligatoire sauf autorisation explicite, bouton « Tester la
    connexion ».
  - Import toutes les heures (tâche automatique) et bouton « Importer maintenant » : stacks Swarm en
    Applications GLPI (avec l'environnement choisi, seulement à la création), services (image, tag,
    empreinte, réplicas voulus et en cours, ports publiés, réseaux, noms des secrets), nœuds
    rattachés aux ordinateurs par nom d'hôte.
  - Service, stack ou nœud disparu marqué « retiré », jamais supprimé.
  - Liste des services (Parc > Services de conteneurs), fiche en lecture seule, onglet « Services »
    des applications, onglet « Services du nœud » des ordinateurs, droit de lecture dans les profils.
  - Traductions : français, anglais, allemand, espagnol, italien, portugais (Brésil), polonais.
  - CI : CI officielle GLPI 11, installation et tests sur GLPI 12, chargement des classes sur PHP
    8.2 à 8.5, traductions complètes, contrôles de sécurité communs.
- Chaîne de publication : tag automatique à chaque nouvelle version de `setup.php`, archive
  `glpi-docker-inventory-X.Y.Z.zip` testée sur une vraie instance GLPI, somme SHA-256, attestation
  de provenance et PR de mise à jour du catalogue de la marketplace (`dockerinventory.xml`).
- Contrôles de sécurité communs v1.6.1 (actionlint 1.7.12).
- Documentation du dépôt : README (français, anglais), ARCHITECTURE, ROADMAP, modèles d'issues et
  de PR.
- Nom du plugin : « Inventaire Docker » (dépôt glpi-docker-inventory, clé dockerinventory), plus parlant
  que « containers ».
