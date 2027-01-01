# Guide de l'administrateur

[🇬🇧 English](en/administrator.md) · [Retour au README](../README.md)

Pour la personne qui installe le plugin, déclare les sources (Portainer, Docker Engine, What's Up
Docker, Harbor, GitLab, GHCR, Kubernetes) et donne les droits. Tous les réglages sont dans **Configuration > Plugins >
Inventaire Docker** (droit de configuration de GLPI), en cinq onglets : **Connexions Docker**,
**Registres maîtrisés**, **Correspondances de fin de support**, **Exploitation connue**
et **Certificats TLS**. Les poids du **score de santé** s'ouvrent depuis l'onglet des connexions. Il n'y a pas d'autre menu de réglage, et rien de l'exploitation :
les lectures sur clic (« Lire maintenant », « Mettre à jour maintenant »,
« Télécharger maintenant ») sont dans **Parc > Inventaire Docker**, à côté de leur résultat.
En tête de la page, l'encadré **Version du plugin** indique la version installée et la dernière version publiée sur GitHub (vérification désactivable pour un serveur sans
accès à Internet).

- [Première configuration (8 étapes)](#première-configuration-8-étapes)
- [Installation](#installation)
- [Droits minimaux dans les sources](#droits-minimaux-dans-les-sources)
- [Connexion Portainer](#connexion-portainer)
- [Connexion Docker Engine](#connexion-docker-engine)
- [Connexion What's Up Docker](#connexion-whats-up-docker)
- [Connexion Harbor (versions et vulnérabilités)](#connexion-harbor-versions-et-vulnérabilités)
- [Connexions GitLab Container Registry et GHCR](#connexions-gitlab-container-registry-et-ghcr)
- [Connexion Kubernetes](#connexion-kubernetes)
- [Registres maîtrisés](#registres-maîtrisés)
- [Fin de support des images](#fin-de-support-des-images)
- [Score de santé](#score-de-santé)
- [Dérive et environnements](#dérive-et-environnements)
- [Dimensionnement : ressources réservées et consommées](#dimensionnement--ressources-réservées-et-consommées)
- [Tickets de mise à jour, de fin de support et de vulnérabilité](#tickets-de-mise-à-jour-de-fin-de-support-et-de-vulnérabilité)
- [Récapitulatif périodique par e-mail](#récapitulatif-périodique-par-e-mail)
- [Droits des utilisateurs de GLPI](#droits-des-utilisateurs-de-glpi)
- [Actions automatiques](#actions-automatiques)
- [Sauvegarde des données du plugin](#sauvegarde-des-données-du-plugin)
- [Adresses autorisées par GLPI 11 (GLPI_SERVERSIDE_URL_ALLOWLIST)](#adresses-autorisées-par-glpi-11-glpi_serverside_url_allowlist)
- [Réseaux privés sous GLPI 12, miroirs](#réseaux-privés-sous-glpi-12-miroirs)

## Première configuration (8 étapes)

**Assistant de configuration** : à la première visite de **Configuration > Plugins > Inventaire
Docker**, l'**Assistant de configuration** s'ouvre seul. Il liste ce qui est indispensable
(moteur de conteneurs, tâches planifiées, droits des profils) et ce qui est facultatif (registres,
fin de support, exploitation connue, certificats, notifications), avec l'état réel de chaque étape :
**Fait**, **À faire**, **Facultatif** ou **En erreur** (lecture d'une connexion en échec, cron de
GLPI arrêté). « **Ouvrir** » mène au réglage, « **Retour à l'assistant de configuration** » y
ramène. L'assistant ne modifie rien lui-même ; « Passer l'assistant » ou « Terminer » l'empêchent de
se rouvrir seul, et l'encadré sous « Version du plugin » (onglet Connexions Docker) y ramène.

1. Installer et activer le plugin : **Configuration > Plugins**, « Inventaire Docker »
   ([Installation](#installation)).
2. Dans Portainer (ou Kubernetes), créer un **compte dédié en lecture seule** et son jeton
   ([droits minimaux](#droits-minimaux-dans-les-sources)).
3. **Configuration > Plugins > Inventaire Docker**, onglet **Connexions Docker** : « Ajouter une
   connexion », choisir **Portainer** (ou **Kubernetes**), saisir l'adresse et le jeton, choisir
   l'environnement des applications créées, puis « Ajouter ».
4. En haut de la fiche de la connexion : **« Tester la connexion »**. Un avertissement (et non un succès) signale
   un compte qui ne voit rien ; en cas d'échec, la raison est écrite au même endroit, avec un lien vers la ligne
   à ajouter pour une adresse de réseau privé (GLPI 12). Pour lire sans attendre la tâche automatique : **Parc > Inventaire Docker > Services**, bloc « Sources »,
   « **Lire maintenant** » (la configuration ne garde que les réglages, #118).
5. Facultatif : ajouter une connexion **What's Up Docker** ou **Harbor** pour les versions et les
   vulnérabilités.
6. Facultatif : onglet **Registres maîtrisés** (d'où les images doivent venir) et onglet **Fin de
   support des images** (désactivé par défaut).
7. **Administration > Profils**, onglet **Inventaire Docker** : donner le droit **Lire** aux
   profils des techniciens et des responsables sécurité.
8. Vérifier le résultat dans **Parc > Inventaire Docker** : sous-page **Services**, puis **Versions
   des images**. Les imports tournent ensuite seuls toutes les heures.

## Installation

Téléchargez l'archive `glpi-docker-inventory-X.Y.Z.zip` de la
[dernière version](https://github.com/parime/glpi-docker-inventory/releases/latest) (son empreinte
SHA-256 est publiée à côté), puis décompressez-la dans le dossier `plugins` de GLPI :

```sh
cd /var/www/glpi/plugins
unzip glpi-docker-inventory-X.Y.Z.zip   # crée le dossier dockerinventory/
```

Puis **Configuration > Plugins**, installer et activer « Inventaire Docker ».

Où se trouve quoi (depuis la version 0.9.0) :

| Écran | Chemin | Droit |
| --- | --- | --- |
| Consultation | **Parc > Inventaire Docker** : sous-pages **Services**, **Versions des images**, **Images Harbor et vulnérabilités**, **Analyses importées** (avec les **Licences des composants**), **Fin de support des images**, **Exposition** (avec les **Constats Nuclei** et les **Alertes d'exécution**), **Configuration à risque** | Lire (profil, onglet « Inventaire Docker ») |
| Lectures sur clic | **Parc > Inventaire Docker** : bloc « Sources » des **Services**, « Lecture de Harbor », « Mettre à jour maintenant » (fin de support), catalogues KEV et EPSS et rapports de Trivy Operator (**Analyses importées**), « Lire Traefik maintenant » (**Exposition**) | Configuration de GLPI en modification |
| Réglages | **Configuration > Plugins > Inventaire Docker** : onglets **Connexions Docker**, **Registres maîtrisés**, **Correspondances de fin de support**, **Exploitation connue**, **Certificats TLS** ; bouton **Score de santé** dans l'onglet des connexions | Configuration de GLPI en modification |
| Droits | **Administration > Profils**, onglet **Inventaire Docker** | Profils de GLPI |

Les anciennes adresses (*Configuration > Connexions Docker*, *Configuration > Fin de support des
images*, jusqu'à la version 0.8.0) redirigent vers les nouvelles : les favoris restent valables.

## Droits minimaux dans les sources

Le plugin n'envoie que des requêtes de lecture (`GET`). Utilisez toujours un compte dédié à GLPI :

| Source | Compte conseillé |
| --- | --- |
| Portainer BE | Rôle **Read-only user** sur chaque environnement à inventorier (*Environments > Manage access*), puis jeton d'accès (*My account > Access tokens*) |
| Portainer CE | Pas de rôle en lecture seule : voir ci-dessous |
| Docker Engine | Pas de compte en lecture seule : proxy limité aux lectures utiles, ou certificat client propre à GLPI ([Connexion Docker Engine](#connexion-docker-engine)) |
| What's Up Docker | Utilisateur et mot de passe seulement si WUD demande une authentification |
| Harbor | **Compte robot** en lecture seule : lecture des projets, dépôts et artefacts, *pull* pour la liste des tags ; aucun droit d'écriture, de suppression ni de lancement d'analyse. Pour le [détail des vulnérabilités](#connexion-harbor-versions-et-vulnérabilités) (facultatif) : lecture d'« Artifact Addition » en plus |
| GitLab, GHCR | Jeton de portée `read_registry` (GitLab) ou `read:packages` (GHCR) ; aucun pour des images publiques |
| Falco | Compte de Falcosidekick-UI ; elle n'en a qu'un, sans rôle de lecture seule : voir [Connexion Falco](#connexion-falco-alertes-dexécution) |
| Kubernetes | Compte de service limité à `get`, `list`, `watch` ([manifeste](#connexion-kubernetes)) ; une règle de plus pour mesurer la [consommation](#dimensionnement--ressources-réservées-et-consommées) (facultatif) |

Les clés, mots de passe et jetons sont chiffrés avec la clé de GLPI et ne sont jamais réaffichés.

**Portainer CE.** Un utilisateur standard doit d'abord recevoir l'accès aux environnements
(*Environments > Manage access*). Même alors, il ne voit que les ressources dont le contrôle
d'accès est « Public » ou qui lui sont attribuées (à lui ou à son équipe) : les stacks, services et
conteneurs déployés par un administrateur, ou hors de Portainer, lui restent invisibles, et l'API
répond par des listes vides sans erreur. Pour un inventaire complet sous CE : passer les ressources
en accès « Public » ou les attribuer à l'équipe du compte dédié, ou utiliser le jeton d'un **compte
administrateur dédié** à GLPI (à garder secret et à révoquer au moindre doute).

Le plugin détecte un compte qui ne voit rien : « Tester la connexion » et l'import affichent alors
un **avertissement**, et non un succès, quand le compte ne voit aucun environnement, ou quand
Portainer annonce des services ou des conteneurs que le compte ne voit pas. Rien n'est alors retiré
de l'inventaire : une perte de droits ne vide jamais l'inventaire.

## Adresse d'une source

L'adresse de chaque source se saisit en trois champs : **hôte** (nom ou adresse IP, sans
`https://`), **port** (vide : port standard) et, seulement si la source est publiée sous un chemin,
**chemin de base** (`/portainer`, `/k8s/clusters/c-ab12`). Le plugin ajoute lui-même `https://`
(ou `http://` si « Utiliser HTTP » est choisi, déconseillé et impossible pour Kubernetes) : le
formulaire n'envoie aucune URL, que certains pare-feu applicatifs (FortiGate, FortiWeb) bloquent
comme une inclusion de fichier distant
([#143](https://github.com/parime/glpi-docker-inventory/issues/143)).

## Connexion Portainer

1. **Configuration > Plugins > Inventaire Docker**, onglet **Connexions Docker** : « Ajouter une
   connexion », choisir **Portainer**.
2. Saisir l'hôte et le port (`portainer.example.org`, `9443`) et la clé, choisir l'**environnement**
   (Production, Préproduction...) à donner aux applications que l'import créera, « Ajouter ».
3. « **Tester la connexion** ». L'import tourne ensuite toutes les heures (action automatique
   `portainerimport`) ; « **Lire maintenant** » dans **Parc > Inventaire Docker > Services**, bloc « Sources » le lance tout de suite.

Une même connexion peut mêler environnements Swarm et hôtes Docker autonomes (stacks Compose et
conteneurs hors Compose). Ce que le plugin écrit hors de ses propres tables : uniquement la
création, une fois, de l'**Application** d'une stack quand aucune application de ce nom n'existe
dans l'entité de la connexion. Une application existante, un ordinateur ou un environnement ne
sont jamais modifiés ni créés. Le contenu des secrets n'est jamais lu, et les variables
d'environnement ne sont pas examinées, sauf si l'option suivante est activée.

### Signaler les secrets en clair dans les variables (facultatif)

Connexions **Portainer** et **Kubernetes**, bloc repliable « **Secrets en clair** » de la connexion :
« **Signaler les secrets en clair dans les variables** », désactivée par défaut.

- **Ce qui est lu** : à chaque import, les variables écrites dans la configuration des services
  (Docker) ou des charges (Kubernetes), en mémoire seulement. **Aucun droit de plus** : la lecture
  des spécifications, déjà nécessaire à l'import, suffit. N'accordez pas la lecture des objets
  `Secret` de Kubernetes, le plugin ne la demande jamais.
- **Ce qui est gardé** : le **nom** de la variable et la **raison** (nom évocateur, format connu de
  clé, mot de passe dans une adresse de connexion). Jamais la valeur, ni une partie, ni sa longueur,
  ni une empreinte.
- **Résultat** : écart de gravité haute dans **Configuration à risque**
  ([détail et limites](securite.md#secrets-en-clair-dans-les-variables-denvironnement)). Les noms sont
  visibles des personnes qui voient les services.
- **Désactiver l'option** retire aussitôt les constats de cette connexion.
- **Ticket** : si les tickets de vulnérabilité sont activés avec le seuil « critiques et hautes », un
  secret en clair donne aussi un ticket par service, puis des suivis.

### Revue des accès Portainer (lecture sur clic)

**Parc > Inventaire Docker > Accès et activité > Utilisateurs Portainer**, « **Lire les accès
maintenant** » : utilisateurs, équipes, groupes d'environnements, accès par environnement et jetons
d'API (nombre, dernière utilisation), en GET seulement (`/api/settings/public`, `/api/users/me`,
`/api/users`, `/api/teams`, `/api/team_memberships`, `/api/endpoint_groups`, `/api/endpoints`,
`/api/users/{id}/tokens`). Aucun réglage nouveau : la connexion Portainer sert.

Portainer refuse la liste des utilisateurs à un **utilisateur standard** (403) et la filtre pour un
**chef d'équipe** ; Portainer CE n'a pas de rôle en lecture seule. Pour une revue complète, créer un
**administrateur Portainer dédié** (par exemple `glpi-revue`), sans autre usage, avec un mot de passe
long gardé au coffre, et lui créer un jeton d'API (**My account > Access tokens**) ; le plugin
n'envoie que des GET. On peut garder une connexion avec le jeton d'un utilisateur standard pour
l'inventaire et en ajouter une seconde, même adresse, avec ce jeton administrateur pour la revue.
Avec un jeton insuffisant, l'écran le dit et garde la revue précédente.

## Connexion Docker Engine

Pour un hôte Docker sans Portainer, ou un gestionnaire Swarm : le plugin interroge directement l'API de
[Docker Engine](https://docs.docker.com/reference/api/engine/) (#79). Mêmes données qu'avec Portainer (services
Compose et Swarm, conteneurs, images, nœuds, configuration à risque, consommation), sauf ce que seul Portainer
connaît : fichiers des stacks (dérive) et accès des utilisateurs.

> **L'accès à cette API vaut un accès administrateur à l'hôte.** Qui peut l'appeler peut lancer un conteneur
> privilégié et lire tout le disque ; Docker n'a pas de compte en lecture seule. Le plugin n'envoie que des `GET`,
> mais le certificat qui lui est confié permettrait tout. Recommandé : un **proxy limité aux lectures utiles**
> devant le moteur, et non l'ouverture du moteur lui-même. Voir
> [Protéger l'accès au démon Docker](https://docs.docker.com/engine/security/protect-access/).

**1. Sur l'hôte, un proxy en lecture (recommandé).** Exemple avec nginx, qui exige un certificat client et ne
laisse passer que les chemins lus par le plugin :

```nginx
# Dans le bloc http de nginx, dont le compte peut lire le socket Docker
upstream docker { server unix:/var/run/docker.sock; }
server {
    listen 2376 ssl;
    ssl_certificate         /etc/nginx/tls/cert.pem;
    ssl_certificate_key     /etc/nginx/tls/key.pem;
    ssl_client_certificate  /etc/nginx/tls/ca-glpi.pem;   # autorité du certificat remis à GLPI
    ssl_verify_client       on;

    # Gestionnaire Swarm : ajouter services|nodes|tasks|networks à la liste
    location ~ ^/(version|info|containers/json|images/json|containers/[0-9a-f]+/(json|stats))$ {
        limit_except GET { deny all; }
        proxy_pass http://docker;
    }
    location / { return 403; }
}
```

Un proxy de socket prêt à l'emploi convient aussi, par exemple
[docker-socket-proxy](https://github.com/Tecnativa/docker-socket-proxy) avec `CONTAINERS=1`, `IMAGES=1` et `INFO=1`
(gestionnaire Swarm : `SERVICES=1`, `NODES=1`, `TASKS=1`, `NETWORKS=1` en plus), en gardant `POST=0`. Il parle HTTP
sans chiffrement ni authentification et laisse lire, avec `CONTAINERS=1`, les journaux et les fichiers des
conteneurs : ne l'exposer qu'à GLPI, sur un réseau isolé, ou derrière un proxy HTTPS.

**2. Ou le moteur lui-même en TLS avec certificat client** (`dockerd --tlsverify`, port 2376) : suivre la
[documentation de Docker](https://docs.docker.com/engine/security/protect-access/#use-tls-https-to-protect-the-docker-daemon-socket)
et créer un certificat propre à GLPI. Sa clé est à protéger comme un mot de passe administrateur de l'hôte.

**3. Dans GLPI** : **Configuration > Plugins > Inventaire Docker**, onglet **Connexions Docker**, « Ajouter une
connexion », choisir **Docker Engine / Podman**.

- **Adresse** : nom ou adresse IP et port ; pour un cluster Swarm, un gestionnaire.
- **Certificat d'autorité** (`ca.pem`), **certificat client** (`cert.pem`) et **clé privée** (`key.pem`, sans phrase
  secrète) : coller le contenu PEM. La clé est chiffrée avec la clé de GLPI, jamais réaffichée, jamais écrite sur
  disque en clair, et oubliée si l'adresse de la connexion change.
- **Utiliser HTTP** : refusé par défaut ; à n'activer que pour un proxy en lecture sur un réseau isolé.
- « **Tester la connexion** » : version du moteur, conteneurs ou services vus. L'import tourne ensuite toutes les
  heures (`dockerimport`), ou tout de suite par « **Lire maintenant** » dans **Parc > Inventaire Docker > Services**.

Sous GLPI 12, une adresse privée est à autoriser avec `DockerContext`
([réseaux privés](#réseaux-privés-sous-glpi-12-miroirs)).

- **Un hôte, une source.** Ne pas déclarer ici un hôte déjà lu par Portainer : ses services apparaîtraient deux fois.
- **Swarm.** Une connexion à un gestionnaire suffit pour tout le cluster ; ses conteneurs hors Swarm ne sont pas lus,
  comme avec Portainer. Un nœud qui n'est pas gestionnaire ne donne que ses propres conteneurs.

### Podman

Un hôte Podman lu à travers une connexion **Portainer** est reconnu de la même façon (composant « Podman Engine » de
`/version`) : même nom, même version, et l'hôte déjà importé est conservé.

[Podman](https://docs.podman.io/en/latest/markdown/podman-system-service.1.html) sert une API compatible avec celle de
Docker : même type de connexion, mêmes réglages, mêmes précautions (l'accès à cette API permet de tout faire avec les
droits du compte qui la lance). Le même proxy convient, avec le socket de Podman (`/run/podman/podman.sock`, ou
`$XDG_RUNTIME_DIR/podman/podman.sock` pour un compte sans privilège). Podman peut aussi écouter lui-même en TLS
avec certificat client ; vérifier que `podman system service --help` propose ces options :

```sh
podman system service --time=0 --tls-cert=cert.pem --tls-key=key.pem --tls-client-ca=ca-glpi.pem tcp://192.0.2.10:8443
```

- Podman ne montre que les conteneurs du compte qui lance le service : une connexion par compte à inventorier.
- Pas de Swarm. Les projets Compose sont reconnus par les mêmes étiquettes. Les conteneurs d'un pod sont lus un par
  un, sans le conteneur technique « infra » ; le pod lui-même n'est pas affiché.
- La version est affichée « Podman x.y.z », sans date de fin de support. Un conteneur lancé sans cgroup n'a pas de
  consommation mesurée.

## Connexion What's Up Docker

[What's Up Docker](https://github.com/getwud/wud) (WUD) connaît la dernière version publiée de
chaque image. Le plugin lit ce résultat sans rien modifier dans WUD.

1. Importer d'abord Portainer : les conteneurs vus par WUD sont rattachés aux services importés.
2. Onglet **Connexions Docker** : « Ajouter une connexion », choisir **What's Up Docker**, saisir l'hôte
   et le port (`wud.example.org`, `3000`) et, si besoin, l'utilisateur et le mot de passe.
3. « Tester la connexion » (version de WUD, nombre de conteneurs suivis). Lecture toutes les
   heures (`wudimport`), ou tout de suite par « **Lire maintenant** » dans **Parc > Inventaire Docker > Services**, bloc « Sources ».

> La correspondance avec l'API de WUD suit la documentation publique de WUD 8.x et un faux WUD
> (`tests/mock-wud`) ; elle reste à valider sur une vraie instance
> ([#2](https://github.com/parime/glpi-docker-inventory/issues/2)).

**Sans WUD**, le plugin lit lui-même la liste des tags dans le registre de l'image, en lecture
seule : **Docker Hub** sans compte (au plus une lecture par image et par jour, arrêt dès une limite
de requêtes ; seuls les noms des images publiques sont envoyés) et **Harbor** par une connexion
Harbor. Un registre inconnu ou privé sans identifiants donne une version « non vérifiée », sans
erreur. Pour ne jamais interroger Docker Hub, désactiver l'action automatique `registrycheck`.

## Connexion Traefik (routes appliquées, lecture sur clic)

L'API de [Traefik](https://doc.traefik.io/traefik/operations/api/) donne la configuration
**réellement appliquée** : routes HTTP et TCP, points d'entrée, services et middlewares, y compris
les routes définies hors des étiquettes Docker (fichiers, Kubernetes, Consul). Le plugin la lit
**en lecture seule** et la compare aux routes des étiquettes relevées à l'import (#72).

1. Activer l'API de Traefik **sans** `api.insecure` : la publier par un routeur protégé
   (middleware `basicAuth` ou `forwardAuth`), par exemple `https://traefik.example.org`.
2. Onglet **Connexions Docker** : « Ajouter une connexion », choisir **Traefik**, saisir l'hôte
   et le port (sans `/api`), puis l'utilisateur et le mot de passe du `basicAuth`. Sans utilisateur, le secret
   est envoyé comme jeton (`Authorization: Bearer`). Le secret est chiffré et jamais réaffiché.
3. « Tester la connexion » (version de Traefik, nombre de routes HTTP). Il n'y a pas de tâche
   automatique : « **Lire Traefik maintenant** » est dans **Parc > Inventaire Docker > Exposition**,
   qui affiche aussi les routes lues (ou « Lire maintenant » dans le bloc « Sources » des services).

Seuls des GET sont envoyés, uniquement sous l'adresse de la connexion (`/api/version`,
`/api/entrypoints`, `/api/http/routers`, `/api/http/services`, `/api/http/middlewares`,
`/api/tcp/routers`) ; les redirections ne sont pas suivies et les adresses des serveurs des
services ne sont jamais appelées. Au plus 100 routes sont affichées.

> La correspondance avec l'API suit la documentation publique de Traefik 3.x et un faux Traefik
> (`tests/mock-traefik`) ; elle reste à valider sur une vraie instance.

## Connexion Harbor (versions et vulnérabilités)

1. Onglet **Connexions Docker** : « Ajouter une connexion », choisir **Harbor**, saisir l'hôte
   (`harbor.example.org`), le compte robot en lecture seule et, s'il diffère, l'hôte tel
   qu'il est écrit dans les images (`registry.example.org:5000`). La connexion couvre les services
   de son entité et de ses sous-entités.
2. « Tester la connexion » (nombre de projets visibles). Lectures toutes les heures
   (`registrycheck`, `harborimport`), ou tout de suite : « **Lire maintenant** » dans le bloc
   « Sources » des services (versions) et dans **Parc > Inventaire Docker > Images Harbor et
   vulnérabilités**, bloc « Lecture de Harbor » (projets, dépôts, artefacts et résumé d'analyse).

Le plugin ne lance aucune analyse et ne modifie rien dans Harbor. Pagination par pages de 100
(20 pages au plus par liste) ; un artefact, un dépôt ou un projet absent d'une liste lue en entier
est « retiré », jamais supprimé, et une liste en erreur ne retire rien. Une erreur sur un dépôt
n'empêche pas la lecture des autres ; une limite de requêtes (429) arrête les appels jusqu'à la
lecture suivante.

**Signatures** : lues avec les artefacts, sans droit de plus pour le compte robot. Selon la version de
Harbor :

| Harbor | Signatures reconnues |
| --- | --- |
| avant 2.5 | aucune : toutes les images sont « non vérifié » |
| 2.5 à 2.8 | cosign ; sans signature cosign, une image qui a un tag reste « non vérifié » (Notary v1 n'est pas lu) |
| 2.9 à 2.14 | cosign et Notation ; le nouveau format de cosign (bundle Sigstore) reste « non vérifié » |
| 2.15 et plus | cosign (les deux formats) et Notation |

**Détail des vulnérabilités** (facultatif) : option « **Lire le détail des vulnérabilités** » de la
connexion, désactivée par défaut. Elle ajoute, pour les images déployées seulement, la version corrigée et
le score CVSS de chaque vulnérabilité.

- Droit de plus pour le compte robot : lecture d'« **Artifact Addition** ». Sans lui, la lecture reste
  « réussie » et le message dit ce qui manque.
- Un appel par image dont l'analyse a changé, 25 au plus par lecture ; les autres suivent à la lecture
  suivante. 500 vulnérabilités gardées par image, les plus graves d'abord.
- La version de CVSS est toujours écrite. Un score **CVSS v4** n'apparaît que si le rapport le donne ; il
  n'est jamais calculé à partir d'un score v3. L'[API de Harbor](https://github.com/goharbor/harbor/blob/main/api/v2.0/swagger.yaml)
  n'a pas de champ pour la v4, et l'[adaptateur Trivy officiel](https://github.com/goharbor/harbor-scanner-trivy)
  ne la transmet pas aujourd'hui : la plupart des images afficheront donc un score v3. Le plugin lit la v4
  dans `vendor_attributes`, au format de [Trivy](https://github.com/aquasecurity/trivy-db/blob/main/pkg/types/types.go).

**Licences des composants** (facultatif) : option « **Lire les SBOM des images déployées** » de la connexion,
désactivée par défaut. Le plugin lit le SBOM que Harbor a déjà produit (Harbor 2.11 et plus) pour les images
déployées, 25 au plus par lecture, avec le même droit « **Artifact Addition** ». Il ne demande jamais à Harbor
d'en produire un. Limite : pour une image multi-plateforme, Harbor attache le SBOM à l'image de chaque
plateforme, pas à l'index ; elle reste « sans SBOM ». La liste des licences à surveiller se règle dans l'onglet
**Connexions Docker**, bouton **Licences à surveiller** (`AGPL-*` par défaut).

Le filtre « **Corrigibles maintenant** » de la page n'a pas besoin de cette option : il utilise le nombre de
vulnérabilités corrigibles du résumé d'analyse.

> Écrit d'après la documentation publique de l'API de Harbor 2.x et un faux Harbor
> (`tests/mock-harbor`) ; à valider sur un vrai Harbor 2.x.

## Connexions GitLab Container Registry et GHCR

Dernières versions des images de vos projets GitLab ou de GitHub, sans What's Up Docker (#79) : le plugin lit la liste
des tags des images qui tournent, par la même API que les autres registres, et remplit **Versions des images**.

1. **Un jeton en lecture**, inutile si les images sont publiques :
   - **GitLab** : un [jeton de déploiement](https://docs.gitlab.com/user/project/deploy_tokens/), de projet ou de groupe,
     de seule portée `read_registry`
     ([authentification](https://docs.gitlab.com/user/packages/container_registry/authenticate_with_container_registry/)) ;
   - **GHCR** : un jeton personnel « classic » de seule portée `read:packages`
     ([documentation de GitHub](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry)).
2. **Configuration > Plugins > Inventaire Docker**, onglet **Connexions Docker**, « Ajouter une connexion », choisir
   **GitLab Container Registry** ou **GitHub Container Registry**.
   - GitLab : **Adresse de GitLab** (`gitlab.example.org`) et **Hôte dans les images** (`registry.example.org`, ou
     `gitlab.example.org:5050`). GitLab.com : `gitlab.com` et `registry.gitlab.com`.
   - GHCR : `ghcr.io`, ou `containers.` suivi du nom de votre GitHub Enterprise.
   - **Utilisateur** (nom du jeton de déploiement, ou compte GitHub) et **jeton**, chiffré et jamais réaffiché.
3. « **Tester la connexion** ». Lecture toutes les heures (`registrycheck`), ou tout de suite par « **Lire maintenant** »
   dans **Parc > Inventaire Docker > Services**.

- Le compte n'est envoyé qu'à GitLab (ou à GHCR), qui délivre un jeton court de lecture ; il n'est jamais envoyé au
  registre lui-même, ni à un autre serveur que l'adresse saisie.
- Rien n'est lu sur `ghcr.io` ou GitLab.com tant qu'aucune connexion n'est déclarée, même pour une image publique.
- Non lus, car ces registres ne les donnent pas par cette API ou demandent un jeton bien plus large : dates de
  publication, vulnérabilités, signatures, empreinte de la dernière version.
- Une image de plus de 10 000 tags n'est pas comparée : la liste serait incomplète, et la dernière version fausse.

## Connexion Kubernetes

Pour les applications qui tournent sur un cluster Kubernetes (sans Portainer) ; une connexion par
cluster.

1. **Dans le cluster**, créer le compte de service et son ClusterRole en lecture seule :

```yaml
# glpi-inventaire-lecture.yaml : compte de service en lecture seule pour GLPI
apiVersion: v1
kind: Namespace
metadata:
  name: glpi-inventaire
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: glpi-lecture
  namespace: glpi-inventaire
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: glpi-inventaire-lecture
rules:
  - apiGroups: [""]
    resources: ["namespaces", "nodes", "pods", "services"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["apps"]
    resources: ["deployments", "statefulsets", "daemonsets", "replicasets"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["batch"]
    resources: ["cronjobs"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["networking.k8s.io"]
    resources: ["ingresses", "networkpolicies"]
    verbs: ["get", "list", "watch"]
  # Revue des droits (Accès et activité) : rôles, liaisons et comptes de service, en lecture.
  - apiGroups: [""]
    resources: ["serviceaccounts"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["clusterroles", "clusterrolebindings", "roles", "rolebindings"]
    verbs: ["get", "list", "watch"]
  # Rapports de Trivy Operator (Analyses importées), en lecture ; sans effet si l'opérateur est absent.
  - apiGroups: ["aquasecurity.github.io"]
    resources: ["vulnerabilityreports", "configauditreports", "exposedsecretreports", "rbacassessmentreports"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: glpi-inventaire-lecture
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: glpi-inventaire-lecture
subjects:
  - kind: ServiceAccount
    name: glpi-lecture
    namespace: glpi-inventaire
---
# Jeton longue durée du compte de service (Kubernetes 1.24 et plus).
apiVersion: v1
kind: Secret
metadata:
  name: glpi-lecture-jeton
  namespace: glpi-inventaire
  annotations:
    kubernetes.io/service-account.name: glpi-lecture
type: kubernetes.io/service-account-token
```

   Puis récupérer le jeton, le certificat d'autorité et l'adresse de l'API, et vérifier que le
   compte ne peut rien modifier (la dernière commande doit répondre `no`) :

```sh
kubectl apply -f glpi-inventaire-lecture.yaml
kubectl -n glpi-inventaire get secret glpi-lecture-jeton -o jsonpath='{.data.token}' | base64 -d
kubectl -n glpi-inventaire get secret glpi-lecture-jeton -o jsonpath='{.data.ca\.crt}' | base64 -d
kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}'
kubectl auth can-i create deployments -A --as=system:serviceaccount:glpi-inventaire:glpi-lecture
```

2. Onglet **Connexions Docker** : « Ajouter une connexion », choisir **Kubernetes**, saisir l'hôte et le port de l'API
   (`k8s.example.org`, `6443`, toujours en HTTPS), le jeton et, si le cluster a sa propre
   autorité, le contenu de `ca.crt`. Les namespaces `kube-system`, `kube-public` et
   `kube-node-lease` sont ignorés par défaut (liste modifiable, `*` accepté : `cattle-*`).
3. « **Tester la connexion** » affiche la version du cluster et le nombre de namespaces visibles,
   ou un avertissement qui nomme les ressources illisibles.
4. Import toutes les heures (`kubernetesimport`), ou tout de suite par « **Lire maintenant** »
   dans **Parc > Inventaire Docker > Services**, bloc « Sources ». Chaque namespace qui a
   des charges devient une Application, chaque conteneur d'un Deployment, StatefulSet, DaemonSet ou
   CronJob une fiche Service ; les nœuds sont rattachés aux ordinateurs par nom ou adresse IP.

Limites connues : init containers, Jobs isolés et pods sans contrôleur ne sont pas inventoriés ;
aucun « watch » n'est ouvert, chaque import est une lecture ponctuelle.

**Revue des droits du cluster** (sous-page **Accès et activité**, « Lire les droits maintenant ») :
aucun réglage en plus, la connexion Kubernetes sert telle quelle ; le ClusterRole ci-dessus lit
aussi, en lecture seule, les rôles, les liaisons de rôles et les comptes de service
([RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)). Les secrets ne sont jamais
lus : les jetons longue durée sont vus par le champ `secrets` des comptes de service
([comptes de service](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/)).
Pour un compte créé avant cette version, ajouter les deux dernières règles au ClusterRole ; sinon la
page **Accès et activité** nomme les listes refusées (`clusterroles`, `rolebindings`...) au lieu
d'échouer. Vérification :

```bash
kubectl auth can-i list clusterrolebindings --as=system:serviceaccount:glpi-inventaire:glpi-lecture   # yes
kubectl auth can-i list secrets -A --as=system:serviceaccount:glpi-inventaire:glpi-lecture            # no
```

**Rancher.** Pas de connexion propre : [Rancher relaie l'API de chaque
cluster](https://ranchermanager.docs.rancher.com/reference-guides/rancher-manager-architecture/communicating-with-downstream-user-clusters) sous `/k8s/clusters/<identifiant>`. Créer
le compte de service en lecture seule dans le cluster, puis déclarer une connexion Kubernetes, à l'adresse directe de
l'API du cluster ou, par Rancher, avec ce chemin comme **chemin de base** (jeton : celui que Rancher accepte pour ce
cluster). L'API propre de Rancher n'ajouterait que son organisation interne (projets, modèles), pas de service, d'image
ni de version de plus.

### Releases Helm

Carte **Releases Helm** de **Parc > Inventaire Docker > Versions des images** : release, namespace,
chart, version déployée, version de l'application. **Aucun droit de plus** : le plugin lit les
étiquettes des objets que l'import lit déjà.

**Pourquoi pas les Secrets de Helm ?** Helm range ses releases dans des Secrets du cluster
([stockage](https://helm.sh/docs/topics/advanced/)), avec les valeurs de déploiement,
donc parfois des mots de passe. Kubernetes ne permet pas de n'autoriser que ces Secrets-là par leur
type : il faudrait ouvrir la lecture de tous. Le plugin ne les lit donc jamais, même en option, et la
**révision** est affichée « Non disponible ». Sont utilisées à la place :

- l'étiquette `app.kubernetes.io/managed-by: Helm` et les annotations `meta.helm.sh/release-name` et
  `meta.helm.sh/release-namespace`, que Helm pose lui-même
  ([documentation](https://helm.sh/docs/topics/advanced/)) ;
- les étiquettes `helm.sh/chart` et `app.kubernetes.io/version`,
  [recommandées aux auteurs de charts](https://helm.sh/docs/chart_best_practices/labels/) : un chart
  qui ne les pose pas est affiché sans version.

**Comparer aux versions publiées (facultatif, désactivé par défaut)** : dans la connexion Kubernetes,
champ **Dépôts de charts Helm**, une adresse HTTPS par ligne, 10 au plus (celle de `helm repo add`).

- Un GET de `index.yaml` ([format](https://helm.sh/docs/topics/chart_repository/)) par dépôt, une fois
  par jour ou quand une version déployée change ; aucun nom de release, de chart ni de version n'est
  envoyé. 20 Mio et 30 secondes au plus.
- Le certificat doit être reconnu par les autorités du système : le certificat d'autorité du cluster
  ne sert pas ici. Aucune redirection n'est suivie : indiquer l'adresse finale.
- Dépôt interne : voir [réseaux privés](#réseaux-privés-sous-glpi-12-miroirs), contexte `HelmContext`.
- Les étiquettes ne disent pas de quel dépôt vient un chart : la comparaison se fait avec le premier
  dépôt de la liste qui publie la version déployée ; sinon l'écart reste « Non vérifié ».

Limites : une ligne par chart (un sous-chart a la sienne) ; une release sans charge, service, ingress
ni politique réseau n'est pas vue ; dépôts à mot de passe et registres OCI (sans `index.yaml`) non
lus. Si une liste du cluster n'a pas pu être lue, les releases non revues sont gardées avec leur
ancienne date.

### Politiques réseau et Pod Security par namespace

À chaque import, sans réglage à activer : le plugin lit, en lecture seule, les
[NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
(`networking.k8s.io/v1`) et les étiquettes
[`pod-security.kubernetes.io/{enforce,audit,warn}`](https://kubernetes.io/docs/concepts/security/pod-security-admission/)
des namespaces. Rien n'est créé ni modifié dans le cluster.

**Droit de plus** : `list` sur `networkpolicies` (groupe `networking.k8s.io`), déjà dans le
ClusterRole ci-dessus. Pour un compte créé avant cette version, ajouter `networkpolicies` à la règle
`ingresses`. Sans ce droit, l'import continue, avec un avertissement, et l'état du namespace est
**Non lu** (jamais « aucune politique »). Vérification :

```bash
kubectl auth can-i list networkpolicies -A --as=system:serviceaccount:glpi-inventaire:glpi-lecture   # yes
```

- **Où lire** : **Parc > Inventaire Docker > Configuration à risque**, bloc « Namespaces
  Kubernetes » (nombre de politiques, refus par défaut en entrée et en sortie, niveaux Pod
  Security, charges non couvertes).
- **Écarts** (par service, avec les exceptions datées) : namespace sans politique réseau, trafic
  entrant non restreint, trafic sortant non restreint, Pod Security non imposé. Leur gravité se
  règle dans **Configuration > Plugins > Inventaire Docker**, bouton « Gravité des écarts de namespace ».
- **Combinaison à risque** : service exposé dans un namespace sans politique réseau.
- **Limites** : l'effet d'une NetworkPolicy dépend du
  [plugin réseau du cluster](https://kubernetes.io/docs/concepts/services-networking/network-policies/#prerequisites),
  que le plugin ne vérifie pas. La couverture est calculée sur les étiquettes du modèle de pod (pas
  sur celles que les contrôleurs ajoutent aux pods) ; le comportement des pods `hostNetwork` n'est
  pas défini par Kubernetes. Un niveau Pod Security par défaut posé dans la configuration du serveur
  d'API n'est pas lisible : « Aucun niveau imposé par étiquette » ne l'exclut pas. Les politiques
  propres à un plugin réseau (Cilium, Calico...) ne sont pas lues.

**Rapports de Trivy Operator** (sous-page **Analyses importées**, bloc « Rapports de Trivy
Operator », « Lire maintenant ») : si [Trivy Operator](https://aquasecurity.github.io/trivy-operator/latest/)
tourne déjà dans le cluster, le plugin lit ses rapports par l'API Kubernetes, en lecture seule,
sans rien y lancer ni modifier. Aucun réglage d'accès en plus : la connexion Kubernetes sert telle
quelle, avec la dernière règle du ClusterRole ci-dessus. Ressources lues (groupe
`aquasecurity.github.io/v1alpha1`, [documentation des CRD](https://aquasecurity.github.io/trivy-operator/latest/docs/crds/)) :

- [VulnerabilityReport](https://aquasecurity.github.io/trivy-operator/latest/docs/crds/vulnerability-report/) :
  une analyse importée par image, tag et empreinte (la plus récente si plusieurs charges utilisent
  la même image), dans l'entité de la connexion, comme un rapport déposé : mêmes gravités, mêmes
  pastilles CISA KEV et EPSS, même rattachement aux services. L'analyse d'une image qui n'a plus de
  rapport est retirée à la lecture suivante (seulement si la liste a été lue en entier). Un rapport
  déposé à la main n'est jamais retiré par cette lecture ;
- [ConfigAuditReport](https://aquasecurity.github.io/trivy-operator/latest/docs/crds/configaudit-report/),
  [ExposedSecretReport](https://aquasecurity.github.io/trivy-operator/latest/docs/crds/exposedsecret-report/) et
  [RbacAssessmentReport](https://aquasecurity.github.io/trivy-operator/latest/docs/crds/rbacassessment-report/) :
  compteurs par gravité (champ `report.summary`) et dix ressources les plus touchées, affichés sous
  le cluster. Le contenu des secrets trouvés (`report.secrets[].match`) n'est jamais lu ni gardé.

Option **Lire aussi les rapports de Trivy Operator** de la connexion (désactivée par défaut) : la
lecture suit chaque import automatique (`kubernetesimport`). Cluster sans Trivy Operator : la page
le dit (ressource absente, 404) ; rapport refusé (403) : la page nomme la ressource à ajouter au
ClusterRole. Vérification :

```bash
kubectl get vulnerabilityreports -A                      # rapports présents
kubectl auth can-i list vulnerabilityreports.aquasecurity.github.io -A \
  --as=system:serviceaccount:glpi-inventaire:glpi-lecture                                      # yes
```

## Source « Inventaire de l'agent GLPI » (sans connexion)

Pour les hôtes Docker isolés, sans Portainer, Kubernetes ni WUD, déjà inventoriés par l'agent GLPI.
L'agent (module `Virtualization::Docker`) envoie chaque conteneur de `docker ps -a` comme machine
virtuelle de type `docker` ; le cœur de GLPI la range dans l'onglet **Virtualisation** de
l'ordinateur (table `glpi_itemvirtualmachines`, GLPI 11 et 12). Le plugin lit ces lignes : aucune
adresse, aucun compte, aucun appel extérieur, rien n'est modifié dans l'inventaire de GLPI.

1. **Administration > Inventaire** : l'option « Importer les machines virtuelles » doit être active
   (c'est le réglage par défaut). Sinon le cœur n'enregistre aucun conteneur, et le plugin ne
   retire rien.
2. **Configuration > Plugins > Inventaire Docker**, onglet **Connexions Docker** : « Ajouter une
   connexion », choisir **Inventaire de l'agent GLPI** ; un nom et une entité, « Ajouter ». Seuls les ordinateurs de cette entité et de ses sous-entités sont
   lus.
3. Lecture toutes les heures (`agentimport`), ou sans attendre avec « **Lire maintenant** » dans
   **Parc > Inventaire Docker > Services**, bloc « Sources ». « Tester la connexion »,
   en haut de la fiche, donne le nombre de conteneurs et d'ordinateurs trouvés.

Ce que donne la lecture :

- chaque ordinateur qui porte des conteneurs devient un hôte Docker autonome rattaché à cet
  ordinateur (onglet « Services du nœud ») ; chaque conteneur, une fiche de service (conteneur
  autonome), avec son état (en cours ou arrêté) ;
- un conteneur est repéré par son hôte et son nom : recréé sous le même nom (nouvel identifiant
  Docker), il reste le même élément ;
- un conteneur déjà connu d'une autre source (Portainer...) sur le même ordinateur, par son
  identifiant, son nom ou sa tâche Swarm, n'est pas créé une seconde fois ;
- le cœur ne supprime un conteneur qu'après un inventaire complet de son hôte : il est alors
  marqué « retiré », jamais supprimé, et redevient actif s'il réapparaît.

Contrôle, jamais appliqué par le plugin : avec l'option « Créer un ordinateur pour les machines
virtuelles », chaque conteneur peut devenir un ordinateur, ce qui fausse le parc et les licences.
Ces ordinateurs (UUID égal à l'identifiant d'un conteneur) sont listés sous la connexion, avec la
règle native qui l'évite : **Administration > Règles > Règles d'import et de liaison des
équipements**, en tête, critères « Type d'élément est Ordinateur » et « Type de machine virtuelle
est docker », action « Refuser l'import ». Les conteneurs restent dans l'onglet Virtualisation de
leur hôte, donc dans le plugin.

Limites : le cœur de GLPI ne garde pas l'image envoyée par l'agent. Ces services n'ont ni image, ni
tag, ni empreinte : pas de suivi des versions, des vulnérabilités ni des tickets. Pour ce suivi,
ajouter Portainer (ou l'API Docker directe, #79) : ses conteneurs remplacent ceux de l'agent sur le
même hôte.

## Connexion Proxmox VE (conteneurs LXC)

Le plugin lit les conteneurs **LXC** d'un nœud ou d'un cluster
[Proxmox VE](https://pve.proxmox.com/pve-docs/api-viewer/), **en lecture seule**. Les machines
virtuelles et les hôtes eux-mêmes ne sont pas suivis ici.

1. Créer un compte et un jeton au rôle **PVEAuditor** (lecture seule), sur un nœud du cluster. Les
   droits d'un jeton séparé (`-privsep 1`) sont ceux que le compte **et** le jeton ont tous les deux :

   ```sh
   pveum user add glpi@pve
   pveum user token add glpi@pve inventaire -privsep 1
   pveum acl modify /vms -user glpi@pve -role PVEAuditor
   pveum acl modify /vms -token 'glpi@pve!inventaire' -role PVEAuditor
   pveum acl modify /storage -user glpi@pve -role PVEAuditor
   pveum acl modify /storage -token 'glpi@pve!inventaire' -role PVEAuditor
   ```

   `/storage` ne sert qu'à lire la liste des modèles de conteneurs.
2. Onglet **Connexions Docker** : « Ajouter une connexion », choisir **Proxmox VE**, saisir un nœud du
   cluster (port 8006, HTTPS seulement), l'identifiant du jeton (`glpi@pve!inventaire`) et son secret,
   chiffré et jamais réaffiché. Une autre adresse demande de saisir le secret de nouveau.
3. Certificat d'origine de Proxmox VE : coller `/etc/pve/pve-root-ca.pem` dans « Certificat d'autorité
   du cluster ». Le certificat est toujours vérifié.
4. « Tester la connexion » (version, nœuds, conteneurs visibles). Lecture toutes les heures
   (`proxmoximport`), ou tout de suite par « **Lire maintenant** » dans **Parc > Inventaire Docker >
   Services**, bloc « Sources ».

Ce que donne la lecture :

- chaque conteneur devient une fiche de service (nature **Conteneur LXC**) : nœud, état, ressources,
  adresses IP, étiquettes, ponts réseau. Déplacé vers un autre nœud, il reste le même élément ;
- il est rattaché à l'ordinateur GLPI du même nom, sinon de la même adresse IP, s'il est unique. Le
  bouton **Absents de GLPI**, au-dessus de la liste des services, donne les autres ;
- réglages à risque dans **Configuration à risque** : conteneur privilégié, répertoire de l'hôte monté,
  imbrication, démarrage automatique d'un conteneur vu arrêté depuis 30 jours ;
- fin de support des systèmes et des modèles dans **Fin de support des images**. Proxmox VE ne donne pas
  la version du système : elle vient de l'ordinateur GLPI rattaché, sinon elle reste « inconnue » ;
- avec GRC Manager, la dernière sauvegarde connue de l'ordinateur rattaché est sur la fiche.

Proxmox VE ne liste que les conteneurs que le jeton peut lire, sans signaler les autres. Un nœud hors
ligne ou un droit perdu ne retire donc aucun conteneur : un conteneur absent est relu un par un, et
marqué « retiré » seulement si Proxmox VE ne le connaît plus. Les notes et les variables
d'environnement des conteneurs ne sont ni enregistrées ni affichées.

> La lecture suit la documentation officielle de Proxmox VE 9 et un faux serveur
> (`tests/mock-proxmox`) ; elle reste à valider sur une vraie instance.

## Connexion Falco (alertes d'exécution)

[Falco](https://falco.org/docs/) signale les comportements anormaux pendant l'exécution des conteneurs : un
terminal ouvert, un fichier sensible lu, une connexion inattendue. Le plugin lit ces alertes, sans en recevoir :
aucun point d'entrée n'est ouvert dans GLPI.

La seule source possible est [Falcosidekick-UI](https://github.com/falcosecurity/falcosidekick-ui), l'interface
web qui garde les alertes de Falco et les donne par une API. Falco lui-même n'a pas d'API de lecture ; son
fichier de sortie et la base Redis de l'interface ne sont pas lus.

1. Installer [Falcosidekick](https://github.com/falcosecurity/falcosidekick) avec son interface web, si ce n'est
   pas déjà fait. Port par défaut : 2802.
2. Onglet **Connexions Docker** : « Ajouter une connexion », choisir **Falco**, saisir l'adresse, l'utilisateur et
   le mot de passe (`FALCOSIDEKICK_UI_USER`).
3. Régler la **priorité minimale** (« Avertissement » par défaut), la **conservation** (30 jours, 365 au plus)
   et, si vous le voulez, la priorité à partir de laquelle **proposer un ticket** (jamais par défaut).
4. « Tester la connexion ». Lecture toutes les heures (`falcoimport`), ou tout de suite par « **Lire
   maintenant** » dans **Parc > Inventaire Docker > Exposition > Alertes d'exécution**.

- **Compte.** Falcosidekick-UI n'a qu'un utilisateur, sans rôle de lecture seule. Le plugin n'envoie que des
  `GET` ; placez l'interface derrière un proxy HTTPS qui n'accepte que cette méthode depuis GLPI si vous
  voulez l'imposer.
- **Volume.** 10 000 alertes au plus par lecture, les plus récentes d'abord, et 5 000 alertes regroupées gardées
  par connexion. Au-delà, la lecture est « partielle » : relevez la priorité minimale.
- **Durée.** Falcosidekick-UI efface ses alertes selon son propre réglage : une alerte effacée avant la lecture
  suivante n'est jamais vue.
- **Secrets.** Le texte des alertes et les lignes de commande peuvent contenir un mot de passe : ils sont ignorés à
  la lecture, jamais enregistrés. Le détail reste dans Falcosidekick-UI.

> Écrit d'après la documentation et le code publics de Falco et de Falcosidekick-UI 2.3, et un faux serveur
> (`tests/mock-falco`) ; à valider sur une vraie instance.

## Registres maîtrisés

**Configuration > Plugins > Inventaire Docker**, onglet **Registres maîtrisés** : liste des hôtes
d'où les images doivent venir (`registry.example.org:5000`, `docker.io` pour Docker Hub). Liste
vide : les hôtes des connexions Harbor. Une image déployée venant d'ailleurs est signalée **« Hors
registre maîtrisé »** aux techniciens et aux responsables sécurité. C'est la liste des registres
autorisés : elle ne bloque aucun déploiement.

## Fin de support des images

**Désactivé par défaut : aucun appel sortant tant que la source n'est pas activée.** Onglet
**Correspondances de fin de support** de la page de configuration :

1. Cocher « **Lire les cycles de vie (fin de support)** », choisir le seuil de « bientôt en fin de
   support » (90 jours par défaut), « Enregistrer ».
2. Attendre l'action automatique quotidienne `lifecyclecheck`, ou « **Mettre à jour maintenant** »
   dans **Parc > Inventaire Docker > Fin de support des images**.
   Seul le nom du produit (`postgresql`, `nodejs`...) est envoyé à
   [endoflife.date](https://endoflife.date), au plus une fois par jour et par produit.
3. Vérifier la **correspondance image → produit** : 33 images officielles courantes sont fournies,
   modifiables. Les images en service sans correspondance sont listées avec « **Ajouter une
   correspondance** ». Le produit n'est jamais deviné : sans correspondance, « Support inconnu ».

**Âge des images** (même formulaire) : « **Signaler une image non reconstruite depuis (jours)** »,
90 par défaut, 0 pour ne jamais signaler. Calcul local, sans appel sortant, actif même quand la
source des cycles de vie est désactivée : la date de construction est celle que les imports
relèvent déjà (WUD, hôtes Docker autonomes lus par Portainer, artefacts Harbor). Sans date connue,
l'âge reste inconnu, jamais deviné.

## Plateforme : versions et API retirées

La sous-page **Fin de support des images** montre aussi la plateforme elle-même, sans aucune
requête de plus vers vos serveurs :

- version du serveur Kubernetes, des kubelets et du runtime des nœuds, version de Docker Engine des
  nœuds Swarm et des hôtes lus par Portainer. Les dates de fin de support demandent la source des
  cycles de vie (produits `kubernetes`, `containerd`, `docker-engine` ; aucun calendrier pour
  CRI-O). Une version de distribution (`+k3s1`, `-eks-...`, `-gke....`) est comparée au calendrier
  du projet, avec un avertissement : le fournisseur peut avoir le sien ;
- **décalage de version** selon la
  [politique officielle](https://kubernetes.io/releases/version-skew-policy/) : le kubelet n'est
  jamais plus récent que le serveur et a au plus trois versions mineures de retard (deux avant la
  1.25) ;
- **API retirées** selon le
  [guide officiel](https://kubernetes.io/docs/reference/using-api/deprecation-guide/), pour les
  Deployments, StatefulSets, DaemonSets, ReplicaSets, CronJobs et Ingress : `apiVersion` du dernier
  manifeste appliqué par `kubectl` ou d'un gestionnaire de champs (`managedFields`). Repérage
  partiel : un manifeste jamais appliqué au cluster n'est pas visible.

La version du serveur et les objets à migrer apparaissent au premier import après la mise à jour.
Sur un ordinateur rattaché à un nœud, l'onglet « Services du nœud » indique la fin de support de
ses versions. Avec les **tickets de fin de support** de la connexion (et la source activée), un
ticket par connexion signale la plateforme, puis des suivis.

## Exploitation connue (CISA KEV, EPSS)

**Rien n'est téléchargé à l'installation.** Onglet **Exploitation connue** de la page de
configuration :

1. Choisir de « **Télécharger aussi les scores EPSS (facultatif)** » et le seuil « EPSS élevé »
   (10 % par défaut), « Enregistrer ».
2. « **Télécharger maintenant** », dans **Parc > Inventaire Docker > Analyses importées**, bloc
   « Catalogues KEV et EPSS » : le plugin lit les fichiers publics complets, à une adresse fixe,
   sans rien envoyer (aucune CVE, image ni hôte). Catalogue CISA KEV
   (`known_exploited_vulnerabilities.json`, environ 1 Mo) et, si retenus, scores EPSS du jour
   (`epss_scores-current.csv.gz`, quelques Mo). Les fichiers sont gardés dans
   `files/_plugins/dockerinventory/exploits` ; les analyses importées ensuite sont enrichies sans
   nouveau téléchargement.
3. Mise à jour quotidienne : activer l'action automatique `exploitsignals` (désactivée par défaut).
4. **Mode hors ligne** : télécharger le même fichier sur un autre poste, puis le déposer dans
   « Mode hors ligne » (JSON du KEV, CSV de l'EPSS compressé ou non, 64 Mo au plus).

Le tableau **Catalogues chargés** donne, pour chaque catalogue, la date, l'origine (téléchargement ou
fichier déposé), le nombre de CVE et la dernière erreur ; une panne de la source garde les données
déjà en cache.

Le même onglet porte le réglage des **combinaisons à risque** (« Exposition prise en compte ») :
services exposés sur Internet (probable) seulement, par défaut, ou aussi les ports publiés sur
toutes les adresses de l'hôte. Le résultat s'affiche dans **Parc > Inventaire Docker > Exposition**
(voir le guide du responsable sécurité).

## Certificats TLS des routes d'entrée

Onglet **Certificats TLS** de la page de configuration : délai d'alerte avant l'expiration (30 jours
par défaut, de 1 à 365). Pour chaque route HTTPS qui a un nom d'hôte (route Traefik avec TLS,
ingress dont l'hôte figure dans `spec.tls`), le plugin ouvre une connexion TLS sur le port 443 de
cet hôte, lit le certificat que le serveur présente à tout client, puis ferme : aucune requête HTTP,
aucun identifiant, rien n'est renouvelé. Le serveur GLPI doit pouvoir joindre ces hôtes.

- Lecture sur clic : **Parc > Inventaire Docker > Exposition**, « **Lire les certificats
  maintenant** » (droit **Configuration** en modification), services des entités actives.
- Lecture et rappel quotidiens : action automatique `certificatecheck`, **désactivée à
  l'installation** (elle se connecte aux hôtes des routes).
- Rappel : notification **Certificat TLS qui expire bientôt**, créée à l'installation pour les
  profils qui modifient la configuration de GLPI, réglable dans **Configuration > Notifications** ;
  un destinataire ne la reçoit que s'il lit les services dans l'entité du certificat.

Ni l'API de Traefik ni les secrets Kubernetes ne sont lus pour cela : l'API de Traefik ne donne pas
les certificats, et un secret TLS contient la clé privée.

## Message quand une connexion ne répond plus

Au premier échec de lecture d'une connexion active, la notification **Lecture d’une connexion Docker en échec** donne
son nom, la raison, la date de la dernière lecture réussie et le lien vers sa fiche (jamais l'adresse de la plateforme).

- **Une seule fois par panne** : tant que la connexion reste en échec, aucun autre message. Après une lecture réussie,
  même en partie, l'échec suivant prévient de nouveau.
- **Destinataires** : créés à l'installation (profils qui modifient la configuration de GLPI), réglables dans
  **Configuration > Notifications**. Un compte ne reçoit le message que s'il peut ouvrir la connexion.
- Les notifications par courriel de GLPI doivent être actives ; pour ne rien recevoir, désactivez celle-ci.

## Score de santé

Chaque service actif reçoit une note de A à F, et chaque application celle de son service le moins
bien noté. Les notes se lisent dans **Parc > Inventaire Docker > Services**, sur la fiche du service
et dans l'onglet **Services** des applications. Le calcul est local, fait à chaque affichage à partir
de ce que le plugin a déjà relevé : aucun appel extérieur, aucune action sur les plateformes.

**Règle.** Le score est la part des poids conservée, sur 100, en ne comptant que les critères connus :

`score = 100 × (1 - somme des poids perdus / somme des poids des critères connus)`

| Critère | Poids par défaut | Part du poids perdue |
| --- | --- | --- |
| Vulnérabilités | 40 | exploitée activement (CISA KEV) ou critique 100 %, haute 70 %, moyenne 25 %, basse 10 % |
| Fin de support | 25 | atteinte 100 %, proche 40 % |
| Écart de version | 15 | majeure 100 %, mineure 50 %, correctif ou empreinte seule 25 % |
| Registre | 10 | hors registre maîtrisé 100 % |
| Tag de l'image | 10 | `latest` 100 %, autre tag sans numéro de version 50 % |
| Alertes d'exécution (Falco) | 0 (ignoré) | sur 7 jours : urgence, alerte ou critique 100 %, erreur 70 %, avertissement 40 %, remarque 10 % |

Pourquoi ces poids : une faille connue est un risque immédiat ; une image sans support ne recevra
plus de correctif ; le retard de version, le registre et le tag disent surtout si le parc est maîtrisé.

| Note | A | B | C | D | E | F |
| --- | --- | --- | --- | --- | --- | --- |
| Score minimal par défaut | 95 | 80 | 65 | 50 | 35 | 0 |

Avec tous les critères connus, une image sans support et rien d'autre donne C (75), une faille
critique seule D (60), les deux E (35).

**Données absentes.** Un critère sans donnée n'est ni bon ni mauvais : il sort du calcul et la fiche
le signale. Si les critères connus pèsent moins de la moitié du total (réglable), le service est
« **Non évalué** », jamais A. Une analyse de vulnérabilités de plus de 30 jours ne compte que si elle
montre une faille haute, critique ou exploitée. Pour noter la plupart des services : importer des
analyses ou connecter Harbor, et activer la source des fins de support.

**Note limitée à B.** Sans analyse de vulnérabilités, ou si la dernière est trop ancienne pour compter,
la note est au mieux B : une image jamais analysée n'est pas une image sans faille. Le score chiffré ne
change pas, et la fiche dit pourquoi et quoi faire (importer une analyse ou lire Harbor). La limite ne
s'applique pas si le poids du critère Vulnérabilités est 0.

**Application.** Elle a la note de son service actif le moins bien noté, limite à B comprise. Elle n'a un A que si tous ses
services actifs sont évalués ; sinon elle est « Non évaluée ». Seuls les services que la personne
connectée peut lire comptent : deux personnes de droits différents peuvent donc voir deux notes.

**Réglages.** Bouton **Score de santé** de l'onglet **Connexions Docker** (page de configuration), ou **Poids et seuils** au-dessus de la liste des services : poids (0 pour ignorer un critère), score
minimal de chaque note, part minimale des critères connus, retour aux valeurs par défaut.

La colonne **Score de santé** est ajoutée une fois à l'affichage par défaut de la liste ; une personne
qui a sa propre vue l'ajoute par la clé à molette de la liste. La note étant calculée pour chaque
personne, elle ne peut ni trier ni filtrer la liste : le bloc au-dessus donne le nombre de services par
note et les cinq moins bien notés.

## Dérive et environnements

**Stack déclarée et services en place.** Rien à activer : à chaque import, le plugin lit dans Portainer
le fichier de chaque stack Swarm ou Compose (`GET /api/stacks/{id}/file`) et le compare à ce qui tourne.
Le compte de la connexion doit avoir accès à la stack ; sinon ses services sont « Non vérifié ».

- Comparés : image, tag, empreinte si le fichier en donne une, réplicas voulus et en cours.
- Variables (`${TAG:-1.2}`) : remplacées par celles de la stack dans Portainer. Une variable sans valeur
  connue donne « Non vérifié ».
- Non vérifiables : stack déployée hors de Portainer, stack en plusieurs fichiers, image construite sur
  place, valeur héritée (`extends`), conteneur arrêté sans redémarrage automatique (tâche terminée ou
  arrêt), Kubernetes, inventaire de l'agent GLPI.
- Avec un tag mobile (`latest`), le même tag ne prouve pas la même image : déclarez une empreinte.

Le fichier peut contenir des secrets : il reste en mémoire le temps de la lecture. Seuls image, tag,
empreinte, réplicas et nom des services absents sont enregistrés ; rien d'autre n'est affiché ni journalisé.

**Environnements.** Pour comparer une application entre production et recette, le plugin cherche
l'environnement de chaque service, dans cet ordre :

1. une étiquette Docker du service (`environment`, `env`, `deployment.environment.name`,
   `deployment.environment` ; liste réglable, prise en compte au prochain import) ;
2. la première règle qui convient, par exemple `*-recette = Recette`, comparée au nom de la stack, de
   l'environnement Portainer et de la connexion ; une règle renomme aussi une étiquette (`prod = Production`) ;
3. l'environnement de l'application GLPI.

Les règles se saisissent dans **Configuration > Plugins > Inventaire Docker > Connexions Docker**, bouton
**Environnements** ; le tableau du bas montre l'environnement reconnu pour chaque stack. Deux stacks sont
la même application si elles sont dans la même entité et portent le même nom une fois l'environnement
retiré (`boutique-prod` et `boutique-recette`).

## Dimensionnement : ressources réservées et consommées

Le plugin lit à chaque import les réservations et les limites de processeur et de mémoire de chaque service.
Avec l'option « **Mesurer la consommation** » de la connexion (désactivée par défaut), il les compare à ce qui
est consommé. C'est un **rapport** : rien n'est modifié dans le cluster ni sur les hôtes.

| Connexion | Ce qui est lu | À prévoir |
| --- | --- | --- |
| Kubernetes | la liste des pods de l'[API metrics.k8s.io](https://kubernetes.io/docs/tasks/debug/debug-cluster/resource-metrics-pipeline/), un appel par import | metrics-server dans le cluster, et la règle ci-dessous |
| Portainer, hôte Docker autonome | les [statistiques](https://docs.docker.com/reference/api/engine/version/v1.47/) de chaque conteneur en marche | aucun droit de plus ; 15 secondes et 200 conteneurs au plus par import, les autres au suivant |
| Portainer, Swarm | réservations et limites seulement | consommation non mesurée : Docker ne la donne que nœud par nœud |

Règle à ajouter au ClusterRole de la [connexion Kubernetes](#connexion-kubernetes), puis vérification :

```yaml
  - apiGroups: ["metrics.k8s.io"]
    resources: ["pods"]
    verbs: ["get", "list"]
```

```bash
kubectl top pods -A                                                                                   # metrics-server répond
kubectl auth can-i list pods.metrics.k8s.io -A --as=system:serviceaccount:glpi-inventaire:glpi-lecture   # yes
```

Si metrics-server est absent, en panne, ou si le droit manque, l'import réussit quand même et son message dit
pourquoi rien n'a été mesuré.

**Ce qui est gardé** : un résumé par service et par jour (nombre de mesures, moyenne, maximum), 14 jours.
Deux mesures d'un service sont espacées d'au moins 10 minutes. Désactiver l'option efface l'historique.

**Comment le constat est fait** : le maximum mesuré de l'instance la plus chargée est comparé à la
réservation, sinon à la limite. Seuils dans **Configuration > Plugins > Inventaire Docker > Connexions
Docker**, bouton **Dimensionnement** :

| Réglage | Par défaut | Effet |
| --- | --- | --- |
| Seuil de surdimensionnement | 50 % | « Surdimensionné » si le maximum reste sous cette part de la réservation |
| Nombre minimal de mesures | 48 | en dessous, « Mesures insuffisantes » |
| Durée minimale | 7 jours | en dessous, « Mesures insuffisantes » |

Un écart de moins de 0,05 cœur et 64 Mio n'est pas signalé. Une mesure est un instantané : une pointe entre
deux imports n'est pas vue. Vérifiez une période chargée (paie, clôture) avant de réduire une réservation.

> Vérifié avec un faux cluster et un faux Portainer (`tests/mock-kubernetes`, `tests/mock-portainer`)
> bâtis sur ces documentations.

## Tickets de mise à jour, de fin de support et de vulnérabilité

**Désactivés par défaut.** Ils se règlent sur la connexion **Portainer** ou **Kubernetes** des
services, bloc repliable « **Tickets créés automatiquement** », parties « Tickets de mise à jour », « Tickets de fin
de support » et « Tickets de vulnérabilité » :

| Ticket | Réglage | Déclencheur |
| --- | --- | --- |
| Mise à jour | « Créer des tickets de mise à jour » et le seuil (majeure seulement, mineure ou majeure, tout écart) | Lecture de WUD ou des registres |
| Fin de support | « Créer des tickets de fin de support » et le délai (90 jours par défaut) | Lecture des cycles de vie |
| Vulnérabilité | « Créer des tickets de vulnérabilité » et le seuil (critiques, ou critiques et hautes) | Lecture de Harbor |
| Secret en clair | Mêmes réglages, seuil « critiques et hautes », et l'option « Signaler les secrets en clair dans les variables » de la connexion | Import de Portainer ou de Kubernetes |

Catégorie, **groupe chargé du ticket** et **modèle de ticket** sont communs aux quatre. Un seul
ticket par service, des suivis quand la situation change, jamais de doublon ni de changement de
statut, de priorité ou d'affectation. Le détail, côté technicien, est dans le
[guide du technicien](technicien.md#tickets).

## Récapitulatif périodique par e-mail

Bouton **Récapitulatif périodique** de l'onglet **Connexions Docker**. Un message par entité, au lieu
d'un ticket par service, avec les rubriques choisies : nouvelles vulnérabilités critiques et hautes,
versions majeures disponibles, fins de support, services retirés. **Désactivé par défaut.**

1. **Voir l'aperçu** montre ce qui partirait maintenant pour vos entités actives ; rien n'est envoyé.
2. Choisissez la périodicité (jour, semaine, mois) et les rubriques, puis cochez **Envoyer le
   récapitulatif**.
3. Dans **Configuration > Notifications**, vérifiez que les notifications par courriel sont actives et
   choisissez les destinataires de « Récapitulatif périodique des conteneurs » (à l'installation : les
   profils qui modifient la configuration de GLPI). Le modèle s'y modifie aussi.

- **Droits** : un compte ne reçoit le récapitulatif d'une entité que s'il peut y lire les services,
  quelle que soit la cible. Une adresse sans compte GLPI ne reçoit rien.
- **Contenu** : le premier récapitulatif décrit l'état actuel ; les suivants, seulement ce qui n'a pas
  encore été annoncé. Sans nouveauté, aucun message. Relancer la tâche n'envoie rien en double.
- **Vulnérabilités** : une par une avec l'analyse importée de l'image ; à défaut, les nombres de Harbor,
  annoncés quand ils augmentent.
- **Envoi** : par la messagerie de GLPI seulement. Si les notifications sont désactivées, rien n'est
  considéré comme annoncé : le récapitulatif part une fois qu'elles sont actives.

## Droits des utilisateurs de GLPI

- **Administration > Profils**, onglet **Inventaire Docker** : droit **Lire** sur les services de
  conteneurs. Il donne accès à **Parc > Inventaire Docker** et à ses sous-pages, aux onglets
  des applications et des ordinateurs, et aux preuves lues par GRC Manager.
- Même onglet, ligne **Exceptions de configuration** : **Enregistrer une exception** (accepter un
  écart de configuration avec une raison et une date de fin) et **Supprimer une exception**.
  Accordés à l'installation aux profils qui modifient la configuration de GLPI ; à donner au
  responsable sécurité.
- Même onglet, ligne **Sauvegardes des volumes** : **Déclarer une sauvegarde** (indiquer ce qui
  sauvegarde un volume et la date de la dernière vérification) et **Supprimer une déclaration de
  sauvegarde**. Accordés à l'installation aux profils qui modifient la configuration de GLPI.
- Les connexions, registres maîtrisés et réglages de fin de support demandent le droit
  **Configuration** de GLPI en modification.
- Tout est filtré sur les entités actives de l'utilisateur.

## Actions automatiques

**Configuration > Actions automatiques** :

| Action | Fréquence | Rôle |
| --- | --- | --- |
| `portainerimport` | toutes les heures | Import Portainer |
| `dockerimport` | toutes les heures | Import des moteurs Docker joints directement |
| `kubernetesimport` | toutes les heures | Import Kubernetes |
| `agentimport` | toutes les heures | Conteneurs déjà inventoriés par l'agent GLPI (base de GLPI seulement) |
| `proxmoximport` | toutes les heures | Conteneurs LXC de Proxmox VE |
| `falcoimport` | toutes les heures | Alertes d'exécution de Falco |
| `wudimport` | toutes les heures | Lecture de WUD |
| `registrycheck` | toutes les heures | Versions par Docker Hub, Harbor, GitLab et GHCR (sans WUD) |
| `harborimport` | toutes les heures | Projets, artefacts et vulnérabilités Harbor |
| `lifecyclecheck` | une fois par jour | Fin de support (si activée) |
| `exploitsignals` | une fois par jour | Catalogue CISA KEV et scores EPSS (désactivée par défaut) |
| `hardeningexpiry` | une fois par jour | Rappel des exceptions de configuration qui expirent dans les 30 jours (notification) |
| `certificatecheck` | une fois par jour | Certificats TLS des routes HTTPS et rappel avant l'expiration (désactivée par défaut) |
| `servicedigest` | une fois par jour | Récapitulatif périodique (notification), sans effet tant qu'il n'est pas activé et que la période n'est pas écoulée |

## Sauvegarde des données du plugin

Le plugin sauvegarde ses données avant de les modifier ou de les supprimer : une désinstallation
faite par erreur ou une mise à jour qui échoue à mi-chemin ne coûte pas les données. Composant
commun à tous nos plugins (modèle `glpi-plugin-template`).

**Ce qui est sauvegardé** : toutes les tables du plugin (structure et lignes : connexions,
services, versions, exceptions, analyses importées...), ses réglages (**Configuration > Plugins >
Inventaire Docker**) et ses droits dans chaque profil. Les applications et les tickets créés par le
plugin sont des objets de GLPI : la désinstallation ne les supprime pas, ils ne sont donc pas dans
la sauvegarde. Les réglages des actions automatiques non plus : le cœur de GLPI les retire avant
d'appeler le plugin, la réinstallation les recrée avec leurs valeurs par défaut.

**Quand** :

- **avant la désinstallation** : export complet. Si l'export échoue (disque plein, dossier non
  inscriptible), la désinstallation s'arrête avec un message, **rien n'est supprimé** et le plugin
  reste installé ;
- **avant chaque mise à jour** : copie `pre-update-<version>.jsonl.gz`. Elle n'est **jamais
  écrasée** : si la mise à jour échoue puis est relancée, la copie garde l'état d'avant la première
  tentative. Si la copie échoue, la mise à jour n'est pas lancée ;
- **à la demande** : `plugins:dockerinventory:backup:create`.

**Où** : `files/_plugins/dockerinventory/backups/` (sous le dossier des fichiers de GLPI, hors de
la racine web), dossier lisible par le seul compte du serveur web. Aucune page de GLPI ne liste ni
ne télécharge ces fichiers : tout passe par la console du serveur.

**Restaurer** (console, dans le dossier de GLPI, avec le compte du serveur web) :

```sh
php bin/console plugins:dockerinventory:backup:list                        # sauvegardes présentes
php bin/console plugins:dockerinventory:backup:restore <fichier>           # simulation : rien n'est écrit
php bin/console plugins:dockerinventory:backup:restore <fichier> --apply   # restauration
php bin/console plugins:dockerinventory:backup:rollback [--apply]          # copie d'avant la dernière mise à jour
```

- Après une désinstallation, **réinstallez et activez d'abord le plugin** (les commandes n'existent
  que pour un plugin activé), puis restaurez le fichier `uninstall-<date>-<heure>.jsonl.gz`.
- La simulation affiche, table par table, le nombre de lignes de la sauvegarde et le nombre de
  lignes actuelles qu'elles remplaceraient. Avec `--apply`, l'état remplacé est d'abord sauvegardé
  (`pre-restore-<date>-<heure>.jsonl.gz`).
- `backup:list` affiche la **version des données** de chaque sauvegarde et, pour une copie d'avant
  mise à jour, la version **vers laquelle** la mise à jour allait (colonne « Avant la mise à jour
  vers »). Version des données « Inconnu » : copie prise avant que le plugin ne l'enregistre (mise
  à jour depuis une version sans sauvegarde).
- Des données plus anciennes que le plugin installé (ou une copie d'avant mise à jour de version
  inconnue) repassent le plugin **à mettre à jour** : lancez sa mise à jour (**Configuration > Plugins**) pour rejouer
  la migration, puis activez-le. Des données d'une version plus récente sont refusées.
- Les fichiers sont signés avec la clé de chiffrement de GLPI (`config/glpicrypt.key`) : un fichier
  modifié, tronqué ou venu d'une autre instance de GLPI est refusé avant toute écriture. Pour
  restaurer sur un autre serveur, il faut la même clé.

**Si le plugin ne s'active plus après une mise à jour ratée** : GLPI ne charge les commandes que
d'un plugin activé. Pour lancer le retour arrière, remettez le plugin à l'état « activé » pour la
version de ses fichiers (version affichée dans **Configuration > Plugins**), sur une base
sauvegardée :

```sql
UPDATE glpi_plugins SET state = 1, version = '<version des fichiers>' WHERE directory = 'dockerinventory';
```

puis `php bin/console plugins:dockerinventory:backup:rollback` (simulation) et
`php bin/console plugins:dockerinventory:backup:rollback --apply`. Le plugin repasse « à mettre à
jour » ; corrigez la cause de l'échec, puis relancez la mise à jour.

**Secrets** : la clé d'API ou le mot de passe des connexions, chiffrés par la clé de GLPI, restent
chiffrés dans la sauvegarde ; à la restauration, ils sont relus avec cette même clé. Une valeur dont
le nom évoque un secret sans être chiffrée n'est pas copiée. Les noms des secrets Docker d'un
service, le nombre de jetons d'API d'un utilisateur Portainer et la date de leur dernière
utilisation sont gardés : ce ne sont pas des secrets.

**Données personnelles, conservation** : une sauvegarde contient les données du plugin, dont des
noms d'utilisateurs (Portainer, Kubernetes) et des comptes de GLPI. Traitez ces fichiers comme la
base de GLPI : accès limité, mention dans le registre des traitements, durée de conservation de
votre politique. Le plugin ne supprime jamais une sauvegarde : retirez à la main celles qui ne
servent plus.

## Adresses autorisées par GLPI 11 (GLPI_SERVERSIDE_URL_ALLOWLIST)

Sous GLPI 11, chaque appel sortant du plugin (Portainer, Kubernetes, WUD, Traefik, Harbor, registres,
fin de support, catalogues KEV et EPSS, version du plugin) respecte la liste des adresses autorisées
de GLPI, la constante `GLPI_SERVERSIDE_URL_ALLOWLIST` de `config/local_define.php`, comme les
webhooks, flux RSS et calendriers externes du cœur. Le protocole, l'hôte, le chemin et la requête
sont contrôlés ; le port et les identifiants ne le sont pas, pour ne pas couper les connexions
existantes sur un port explicite (Portainer sur 9443, API Kubernetes sur 6443). Une adresse refusée
l'est avant toute connexion, avec le message « Adresse refusée par GLPI : son protocole ou son hôte
ne figure pas dans la liste GLPI_SERVERSIDE_URL_ALLOWLIST… » (test de connexion, import, journal des
actions automatiques). Ce contrôle s'ajoute aux autres (HTTPS, identifiants, réseaux privés) sans
les remplacer. Les redirections ne sont jamais suivies.

Pour restreindre les serveurs joignables, redéfinir la constante dans `config/local_define.php`
(mêmes règles de dossier que ci-dessous). Elle remplace la liste par défaut, qu'il faut donc
reprendre (copier l'expression par défaut depuis `src/Glpi/Application/SystemConfigurator.php` de
GLPI) si les flux RSS ou les webhooks doivent rester libres. Les expressions s'écrivent sans port :

```php
define('GLPI_SERVERSIDE_URL_ALLOWLIST', [
    // Serveurs autorisés (adresses fictives), port quelconque.
    '#^https://portainer\.exemple\.test(/.*)?$#',
    '#^https://k8s\.exemple\.test(/.*)?$#',
]);
```

GLPI 12 a retiré cette constante : seule la règle des réseaux privés ci-dessous s'y applique.

## Réseaux privés sous GLPI 12, miroirs

GLPI 12 refuse par défaut les appels vers une adresse privée. Pour les autoriser pour ces sources
seulement, ajouter dans `config/local_define.php` les contextes utiles. GLPI lit ce fichier dans le
dossier `config/` de son installation (par exemple `/var/www/glpi/config/local_define.php`), pour
les pages comme pour la ligne de commande et les tâches automatiques, et non dans le dossier
désigné par `GLPI_CONFIG_DIR` (sauf si le paquet de la distribution le prévoit dans
`inc/downstream.php`). En cas de doute, placer le fichier dans `config/` du dossier de GLPI, même
si la configuration est rangée ailleurs (`/etc/glpi`). Les tests automatisés de GLPI (constante
`TU_USER`) ne le lisent pas.

```php
define('GLPI_SERVERSIDE_URL_ALLOWED_PRIVATE_NETWORKS_CONTEXTS', [
    \GlpiPlugin\Dockerinventory\Portainer\PortainerContext::class,
    \GlpiPlugin\Dockerinventory\Docker\DockerContext::class,
    \GlpiPlugin\Dockerinventory\Wud\WudContext::class,
    \GlpiPlugin\Dockerinventory\Registry\RegistryContext::class,
    \GlpiPlugin\Dockerinventory\Kubernetes\KubernetesContext::class,
    \GlpiPlugin\Dockerinventory\Proxmox\ProxmoxContext::class,
    \GlpiPlugin\Dockerinventory\Falco\FalcoContext::class,
    \GlpiPlugin\Dockerinventory\Helm\HelmContext::class,
    \GlpiPlugin\Dockerinventory\Lifecycle\LifecycleContext::class,
    \GlpiPlugin\Dockerinventory\ExploitSignal::class,
]);
```

Miroirs : `PLUGIN_DOCKERINVENTORY_DOCKER_HUB_URL` (Docker Hub) et
`PLUGIN_DOCKERINVENTORY_LIFECYCLE_URL` (endoflife.date, modèle avec `{product}`),
`PLUGIN_DOCKERINVENTORY_KEV_URL` et `PLUGIN_DOCKERINVENTORY_EPSS_URL` (catalogue CISA KEV, scores
EPSS), dans le même fichier.
