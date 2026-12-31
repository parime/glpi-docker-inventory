# Inventaire Docker pour GLPI

[![Licence: GPLv3](https://img.shields.io/badge/licence-GPLv3-blue)](LICENSE) [![PHP 8.2+](https://img.shields.io/badge/PHP-8.2%2B-777bb4)](composer.json) [![GLPI 11 | 12](https://img.shields.io/badge/GLPI-11%20%7C%2012-green)](setup.php) [![CI](https://img.shields.io/github/actions/workflow/status/parime/glpi-docker-inventory/ci.yml?branch=main&label=CI)](https://github.com/parime/glpi-docker-inventory/actions/workflows/ci.yml) [![Version](https://img.shields.io/github/v/release/parime/glpi-docker-inventory?label=version)](https://github.com/parime/glpi-docker-inventory/releases/latest) [![Téléchargements](https://img.shields.io/github/downloads/parime/glpi-docker-inventory/total?label=t%C3%A9l%C3%A9chargements)](https://github.com/parime/glpi-docker-inventory/releases) [![PHPStan niveau 6](https://img.shields.io/badge/PHPStan-niveau%206-brightgreen)](phpstan.neon) [![Barrière qualité](https://sonarcloud.io/api/project_badges/measure?project=parime_glpi-docker-inventory&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=parime_glpi-docker-inventory) [![Couverture](https://sonarcloud.io/api/project_badges/measure?project=parime_glpi-docker-inventory&metric=coverage)](https://sonarcloud.io/summary/new_code?id=parime_glpi-docker-inventory) [![Sécurité](https://sonarcloud.io/api/project_badges/measure?project=parime_glpi-docker-inventory&metric=security_rating)](https://sonarcloud.io/summary/new_code?id=parime_glpi-docker-inventory) [![Fiabilité](https://sonarcloud.io/api/project_badges/measure?project=parime_glpi-docker-inventory&metric=reliability_rating)](https://sonarcloud.io/summary/new_code?id=parime_glpi-docker-inventory) [![Maintenabilité](https://sonarcloud.io/api/project_badges/measure?project=parime_glpi-docker-inventory&metric=sqale_rating)](https://sonarcloud.io/summary/new_code?id=parime_glpi-docker-inventory) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/parime/glpi-docker-inventory/badge)](https://scorecard.dev/viewer/?uri=github.com/parime/glpi-docker-inventory)

<p align="center"><img src="logo.png" alt="Logo d'Inventaire Docker" width="140"></p>

🇫🇷 **Français** | [🇬🇧 English](README.en.md)

<p align="center"><strong>Sachez enfin ce qui tourne dans vos conteneurs, en quelle version, à jour ou non, vulnérable ou exposé.</strong></p>

Plugin GLPI qui donne une vue sur les applications en conteneurs, **en lecture seule** :

- **Portainer** : stacks et services Docker Swarm, nœuds du cluster ; hôtes Docker autonomes, leurs
  stacks Compose et leurs conteneurs ;
- **Docker Engine** et **Podman**, sans Portainer : hôte seul ou gestionnaire Swarm, en TLS avec
  certificat client ou derrière un proxy en lecture ;
- **What's Up Docker (WUD)** : version déployée et dernière version disponible de chaque image ;
- **Harbor** : projets, dépôts, artefacts et résumé d'analyse de vulnérabilités des images ;
- **Kubernetes** : namespaces, charges de travail, nœuds, services exposés et ingress.

Il relève aussi l'**exposition** des services (ports publiés, routes Traefik, ingress) et leur
**configuration à risque** (mode privilégié, socket Docker monté, exécution en root...), et importe les
**analyses d'images** de Trivy, Grype ou Docker Scout faites en CI pour les images hors de Harbor,
ou lit celles de Trivy Operator dans les clusters Kubernetes.
Il garde les résultats de Docker Bench for Security, kube-bench et Kubescape (rapports de conformité).
Il compare les stacks déclarées dans Portainer à ce qui tourne, et les versions entre environnements.
Il croise ces analyses avec les CVE exploitées connues (CISA KEV, FIRST EPSS), met en tête les
services exposés qui cumulent une vulnérabilité grave et une configuration dangereuse, surveille
l'expiration des certificats TLS des routes d'entrée, et aide à revoir les droits Portainer et
Kubernetes et les sauvegardes déclarées des volumes.

Il répond à la question « qu'est-ce qui tourne, en quelle version, est-ce à jour, est-ce
vulnérable, est-ce exposé ? », que GLPI ne sait pas traiter seul : son onglet « Virtualisation » liste des
conteneurs isolés, sans stack, sans service, sans réplicas ni version.

> **État** : disponible sur la [marketplace GLPI](https://plugins.glpi-project.org/#/plugin/dockerinventory)
> depuis la version 0.11.0 : Portainer (Swarm et hôtes Docker autonomes), Kubernetes, versions des
> images par What's Up Docker ou les registres, Harbor (artefacts et vulnérabilités), fin de support
> des images, tickets selon des seuils, exposition des services, configuration à risque, preuves pour
> GRC Manager. Voir [CHANGELOG.md](CHANGELOG.md) et [ROADMAP.md](ROADMAP.md).

## Principes

- **Lecture seule.** Le plugin ne redéploie, ne redémarre et ne supprime jamais rien. La mise à jour
  automatique de WUD n'est pas utilisée.
- **Rien n'est modifié automatiquement dans GLPI non plus.** Un service disparu est marqué
  « retiré », pas supprimé. Les écarts de version donnent lieu à un ticket proposé selon des seuils
  choisis, jamais à un changement de statut, de priorité ou d'affectation.
- **Comptes aux droits minimaux.** Utilisateur dédié en lecture seule côté Portainer, WUD et Harbor ;
  clés d'API chiffrées avec la clé de GLPI ; noms des secrets Docker importés, jamais leur contenu.
- **Données fictives** dans les tests, les captures et la documentation.

## Ce que fait le plugin

| Source | Import | Dans GLPI |
| --- | --- | --- |
| Portainer | Stacks Swarm et Compose, services Swarm, services Compose et conteneurs autonomes (image, tag, empreinte, réplicas ou conteneurs, état, politique de redémarrage, ports publiés, réseaux, volumes nommés, noms des secrets), nœuds Swarm et hôtes autonomes | Stack = Application native (analyse d'impact) ; fiche Service ; nœuds et hôtes rattachés aux ordinateurs inventoriés |
| Docker Engine, Podman | API du moteur, sans Portainer (TLS avec certificat client, ou proxy en lecture) : services Compose et Swarm, conteneurs, images, nœuds | Comme Portainer, sauf la dérive des stacks et la revue des accès |
| WUD | Conteneurs suivis : tag et empreinte locaux, dernière version, type d'écart | Version déployée, dernière version, écart (correctif, mineure, majeure, empreinte seule, non suivable) par service ; conteneurs sans service listés à part |
| Consommation (facultatif) | API metrics.k8s.io de Kubernetes, statistiques des conteneurs d'un hôte Docker autonome | Services surdimensionnés, au-dessus de leur réservation ou sans limite, avec la période et le nombre de mesures ; rapport seulement |
| Registres (sans WUD) | Docker Hub ; API v2 de Harbor, de GitLab Container Registry et de GHCR | Même tableau des versions, calculé par le plugin |
| Cycles de vie (endoflife.date, désactivé par défaut) | Dates de fin de support des produits des images (correspondance explicite) | Fin de support, bientôt, maintenue ou inconnue par service ; aussi pour la plateforme (Kubernetes, kubelets, runtime, Docker Engine), avec le décalage de version et les API retirées ; tickets de fin de support facultatifs |
| Harbor | Projets, dépôts, artefacts, résumé d'analyse de vulnérabilités (détail facultatif : version corrigée, score CVSS), signatures cosign et Notation, SBOM (facultatif) | Vulnérabilités par image, filtre « corrigibles maintenant », images hors registre maîtrisé, à tag mobile ou sans signature signalées |
| Kubernetes | Namespaces, Deployments, StatefulSets, DaemonSets et CronJobs (image, tag, empreinte, réplicas prêts et voulus, état), nœuds, services NodePort et LoadBalancer, ingress, politiques réseau et niveaux Pod Security, releases Helm (par les étiquettes, jamais les Secrets) | Namespace = Application native ; fiche Service par conteneur ; nœuds rattachés aux ordinateurs (nom ou adresse IP) ; mêmes versions et vulnérabilités Harbor |
| Traefik (lecture sur clic) | API de Traefik : routes HTTP et TCP appliquées, points d'entrée, services, middlewares | Routes comparées aux étiquettes (conformes, différentes, hors étiquettes, déclarées non appliquées) ; signalements : tableau de bord exposé, route publique sans TLS ou sans en-têtes de sécurité, administration sans authentification |
| Inventaire de l'agent GLPI (sans connexion) | Conteneurs Docker que l'agent GLPI a déjà remontés comme machines virtuelles de type « docker » (nom, identifiant, état) | Hôte rattaché à l'ordinateur, fiche Service par conteneur, conteneurs déjà connus d'une autre source non dupliqués ; ordinateurs créés pour des conteneurs signalés avec la règle d'import native qui l'évite ; ni image ni version (non gardées par GLPI) |
| Falco (par Falcosidekick-UI) | Alertes d'exécution des conteneurs : priorité, règle, conteneur ou pod, processus ; ni texte de l'alerte ni ligne de commande | Alertes comptées et rattachées aux services, filtre par priorité, ticket proposé, combinaison à risque ; aucun point d'entrée ouvert dans GLPI |
| Proxmox VE | Conteneurs LXC par nœud (état, ressources, adresses IP, étiquettes, réglages) et modèles de conteneurs, avec un jeton en lecture seule (PVEAuditor) | Fiche Service par conteneur, rattachée à l'ordinateur du même nom ou de la même adresse IP ; conteneurs absents de GLPI, réglages à risque et fin de support des systèmes signalés |

## Aperçu

| | |
| --- | --- |
| ![Services de conteneurs](docs/screenshots/services.png) | ![Exposition des services](docs/screenshots/exposition.png) |
| **Services** : stacks, services, image, tag et réplicas de chaque plateforme | **Exposition** : ports publiés, routes et ingress, portée et flux documentés dans GRC Manager |
| ![Configuration à risque](docs/screenshots/configuration-risque.png) | ![Fiche d'un service](docs/screenshots/fiche-service.png) |
| **Configuration à risque** : écarts par gravité, correction conseillée, exceptions datées | **Fiche d'un service** : image, empreinte, réplicas, ports, réseaux, nœuds et onglets |
| ![Versions des images](docs/screenshots/versions-images.png) | ![Réglages](docs/screenshots/reglages.png) |
| **Versions des images** : version déployée, dernière version et écart | **Réglages** : connexions, registres maîtrisés et fin de support, dans la page du plugin |

Captures prises sur une instance de test avec des données fictives.

## Compatibilité

- GLPI 11.0 et 12.x
- PHP 8.2 à 8.5 (GLPI 11), 8.3 à 8.5 (GLPI 12)
- Portainer CE ou BE (API 2.x), WUD 8.x, Harbor 2.x, Kubernetes 1.24 et plus (API `apps/v1`, `batch/v1`)

Le compte à utiliser dans chaque source (Portainer BE ou CE, WUD, Harbor, Kubernetes) est décrit
dans le [guide de l'administrateur](docs/administrateur.md#droits-minimaux-dans-les-sources).

## Installation

**Prérequis** : GLPI 11.0 ou 12.x, PHP 8.2 ou plus (8.3 ou plus avec GLPI 12), et au moins une
source accessible depuis le serveur GLPI (Portainer, Kubernetes, WUD ou Harbor) avec un compte en
lecture seule. L'archive contient déjà ses dépendances : aucun Composer n'est nécessaire.

**Depuis le marketplace** (le plus simple) : **Configuration > Plugins > Marketplace**, cherchez
« Inventaire Docker » ou `dockerinventory`, puis **Installer** et **Activer**. Fiche du catalogue :
[plugins.glpi-project.org](https://plugins.glpi-project.org/#/plugin/dockerinventory).

**Depuis les releases** : téléchargez l'archive `glpi-docker-inventory-X.Y.Z.zip` de la [dernière version](https://github.com/parime/glpi-docker-inventory/releases/latest) (son
empreinte SHA-256 est publiée à côté), puis décompressez-la dans le dossier `plugins` de GLPI :

```sh
cd /var/www/glpi/plugins
unzip glpi-docker-inventory-X.Y.Z.zip   # crée le dossier dockerinventory/
```

Puis **Configuration > Plugins**, installer et activer « Inventaire Docker ».

**Où trouver le plugin** (une seule entrée de menu, pour ne pas alourdir GLPI) :

| Écran | Chemin | Droit |
| --- | --- | --- |
| Consultation | **Parc > Inventaire Docker** : sous-pages **Services**, **Versions des images**, **Images Harbor et vulnérabilités**, **Analyses importées** (avec les **Licences des composants**), **Fin de support des images** (sous l'onglet Versions), **Exposition** (avec les **Constats Nuclei** et les **Alertes d'exécution**), **Configuration à risque**, **Accès et activité** | **Lire** (Administration > Profils, onglet « Inventaire Docker ») |
| Réglages | **Configuration > Plugins > Inventaire Docker** : onglets **Connexions Docker** (Portainer, Kubernetes, WUD, Harbor), **Registres maîtrisés**, **Fin de support des images**, **Exploitation connue** | Configuration de GLPI en modification |

Les anciennes adresses (*Configuration > Connexions Docker*, *Configuration > Fin de support des
images*, jusqu'à la version 0.8.0) redirigent vers les nouvelles : les favoris restent valables.

**Sauvegarde des données** : avant une désinstallation et avant chaque mise à jour, le plugin
sauvegarde ses données sous `files/_plugins/dockerinventory/backups/` (si la sauvegarde échoue, rien
n'est supprimé ni migré). Restauration en console, toujours simulée d'abord :
`php bin/console plugins:dockerinventory:backup:restore <fichier> [--apply]`. Détails, retour
arrière après une mise à jour ratée et conservation : [guide de l'administrateur](docs/administrateur.md#sauvegarde-des-données-du-plugin).

## Utilisation par rôle

Chaque rôle a son parcours ci-dessous et son guide détaillé dans [`docs/`](docs/).

### Administrateur GLPI : première configuration

Guide complet : [docs/administrateur.md](docs/administrateur.md) (droits minimaux, chaque
connexion, manifeste Kubernetes, tickets, actions automatiques, réseaux privés sous GLPI 12).

Après l'activation, l'**Assistant de configuration** de la page du plugin s'ouvre seul et
montre l'état réel de chaque étape (Fait, À faire, Facultatif, En erreur), avec un bouton vers
chaque réglage.

1. **Configuration > Plugins** : installer et activer « Inventaire Docker ».
2. Dans Portainer (ou Kubernetes), créer un **compte dédié en lecture seule** et son jeton.
3. **Configuration > Plugins > Inventaire Docker**, onglet **Connexions Docker** : « Ajouter une
   connexion », **Portainer** (ou **Kubernetes**), adresse, jeton, environnement des applications.
4. Sur la connexion : « **Tester la connexion** ». Lecture toutes les heures, ou tout de suite par
   « **Lire maintenant** » dans **Parc > Inventaire Docker > Services**, bloc « Sources ».
5. Facultatif : connexions **What's Up Docker** et **Harbor** (versions, vulnérabilités), onglets
   **Registres maîtrisés** et **Fin de support des images** (désactivée par défaut), tickets
   automatiques sur la connexion Portainer ou Kubernetes (désactivés par défaut).
6. **Administration > Profils**, onglet **Inventaire Docker** : droit **Lire** pour les techniciens
   et les responsables sécurité.

### Technicien : suivre les services et les mises à jour

Guide complet : [docs/technicien.md](docs/technicien.md) (sens des badges, règles de comparaison
des versions, onglets des applications et des ordinateurs, fonctionnement des tickets).

1. **Parc > Inventaire Docker**, sous-page **Services** : ce qui tourne, avec image, tag, réplicas,
   état et **score de santé** de A à F (ce qui fait perdre des points et quoi faire).
2. Sous-page **Versions des images** : filtrer sur « Version majeure » ou « Version mineure ».
3. Sous-page **Images Harbor et vulnérabilités** : images aux vulnérabilités critiques ou hautes.
4. Sous-page **Fin de support des images** : branches qui ne reçoivent plus de correctifs.
5. **Assistance > Tickets** : traiter les tickets de mise à jour, de fin de support et de
   vulnérabilité créés par le plugin (un par service, jamais modifiés automatiquement).

### Responsable sécurité ou auditeur : preuves et écarts

Guide complet : [docs/securite.md](docs/securite.md) (preuves par mesure, garanties de l'API de
lecture, ce que l'auditeur peut vérifier).

1. **GRC & Conformité > Conformité** (GRC Manager), mesures **A.5.9**, **A.8.8**, **A.8.9** et
   **A.8.32** : section « **Preuves de l'inventaire Docker** », lue en direct.
2. **GRC & Conformité > Sécurité technique > Vulnérabilités du parc** : services dont l'image a
   des vulnérabilités critiques ou hautes.
3. **Parc > Inventaire Docker**, sous-page **Fin de support des images** : images dont la branche
   n'est plus maintenue.
4. Sous-page **Images Harbor et vulnérabilités**, filtre « **Hors registre maîtrisé** » :
   images venues d'un registre non autorisé.
5. Sous-page **Exposition** : ports publiés, routes Traefik et ingress ; filtres « Exposés sur
   Internet » et, avec GRC Manager, « Sans flux documenté » (bouton **Proposer le flux** vers la
   matrice des flux, jamais de création automatique).
6. Sous-page **Configuration à risque** : conteneurs privilégiés, en root, avec le socket Docker, le
   réseau de l'hôte ou sans limites ; secrets en clair dans les variables d'environnement (option
   désactivée par défaut, le nom seulement, jamais la valeur) ; exception justifiée et datée pour un écart voulu, jamais de
   correction automatique.
7. Sous-page **Accès et activité** : revue des droits des clusters Kubernetes (liaisons
   `cluster-admin` et à privilèges, comptes de service, jetons longue durée, sujets rapprochés des
   utilisateurs de GLPI), lue sur clic ; rien n'est modifié dans les clusters. Écran **Utilisateurs
   Portainer** du même onglet : administrateurs, comptes locaux, accès par environnement, jetons
   d'API inutilisés, comptes rapprochés des utilisateurs de GLPI (désactivés signalés).

## Liens avec les autres plugins

- **GRC Manager** ([glpi-iso27001-management](https://github.com/parime/glpi-iso27001-management)) :
  preuves pour les mesures A.5.9 (inventaire), A.8.8 (vulnérabilités techniques), A.8.9
  (configuration) et A.8.32 (changements) ; vulnérabilités des images Harbor dans la corrélation
  des vulnérabilités ([#10](https://github.com/parime/glpi-docker-inventory/issues/10)). GRC lit
  ces preuves par l'**API de lecture** `GlpiPlugin\Dockerinventory\Api\Evidence` (version 1,
  lecture seule) : chaque méthode ne renvoie que ce que l'utilisateur voit dans ce plugin (droit de
  lecture des services, entités actives), et rien sans ce droit. Les dates d'import des connexions
  ne sont données qu'aux personnes qui peuvent voir les connexions (droit « Configuration »).
- **Changements de version** : chaque import Portainer note, pour chaque service, le passage à une
  autre image, à un autre tag, ou à une autre empreinte sous le même tag (image reconstruite). Ce
  journal, en lecture seule et jamais purgé automatiquement, sert de preuve de gestion des
  changements (A.8.32). Chaque connexion garde aussi la **date de son dernier import réussi**
  (réussi, même en partie ; un échec ou un avertissement ne la change pas).
- **Configuration GLPI Auto** ([Configuration-glpi-auto](https://github.com/parime/Configuration-glpi-auto)) :
  étape de l'assistant pour déclarer les connexions Portainer, WUD et Harbor.

## Documentation

Règles communes à tous les plugins de parime, à lire avant de contribuer : [charte commune des plugins](https://github.com/parime/glpi-plugin-template/blob/main/CHARTE.md).

- [Guide de l'administrateur](docs/administrateur.md) : installation, connexions, droits, réglages
- [Guide du technicien](docs/technicien.md) : services, versions, vulnérabilités, tickets
- [Guide du responsable sécurité et de l'auditeur](docs/securite.md) : preuves GRC Manager, fin de
  support, images hors registre maîtrisé
- [Accessibilité](docs/ACCESSIBILITE.md) : audit des écrans du plugin, corrections et points restants
- [ARCHITECTURE.md](ARCHITECTURE.md) : arborescence, classes, tests
- [ROADMAP.md](ROADMAP.md) : lots et issues
- [CHANGELOG.md](CHANGELOG.md)

**Liens** : [dépôt](https://github.com/parime/glpi-docker-inventory) ·
[releases](https://github.com/parime/glpi-docker-inventory/releases) ·
[signaler un problème ou proposer une idée](https://github.com/parime/glpi-docker-inventory/issues) ·
[fiche du marketplace](https://plugins.glpi-project.org/#/plugin/dockerinventory)

## Traductions

Le plugin est traduit en français, anglais, allemand, espagnol, italien, polonais et portugais
(Brésil). **Les contributions de traduction sont bienvenues sur [Hosted Weblate](https://hosted.weblate.org/engage/glpi-docker-inventory/)** :
corriger un terme, améliorer le vocabulaire métier ou ajouter une langue se fait directement dans
le navigateur, sans Git. Weblate propose ensuite les traductions par une Pull Request, relue avant
d'être fusionnée.

## Réutilisation et citation

Ce projet est sous licence **GPL-3.0-or-later**. Si vous reprenez du code, même partiellement, sans
forker le dépôt : conservez les en-têtes de copyright et le fichier [NOTICE](NOTICE), gardez la même
licence avec le code source, indiquez vos modifications et citez le projet d'origine
(https://github.com/parime/glpi-docker-inventory). Pour citer le projet, voir [CITATION.cff](CITATION.cff) (bouton « Cite this repository »
de GitHub). Les assistants de code trouveront ces consignes dans [AGENTS.md](AGENTS.md).

## Licence

GPL-3.0-or-later, voir [LICENSE](LICENSE).
