# Guide du technicien

[🇬🇧 English](en/technician.md) · [Retour au README](../README.md)

Pour la personne qui suit les applications en conteneurs au quotidien : ce qui tourne, en quelle
version, s'il faut mettre à jour, si l'image est vulnérable, et les tickets qui en découlent. Tout
se trouve dans **Parc > Inventaire Docker** (droit **Lire** du plugin, donné par l'administrateur).
Le plugin est en lecture seule : il ne redéploie, ne redémarre et ne met à jour rien lui-même.

- [Parcours en 5 étapes](#parcours-en-5-étapes)
- [Services](#services)
- [Versions des images](#versions-des-images)
- [Images Harbor et vulnérabilités](#images-harbor-et-vulnérabilités)
- [Fin de support des images](#fin-de-support-des-images)
- [Onglets des applications, ordinateurs et services](#onglets-des-applications-ordinateurs-et-services)
- [Tickets](#tickets)

## Parcours en 5 étapes

1. Ouvrir **Parc > Inventaire Docker** : la sous-page **Services** liste tous les services avec
   leur image, leur tag, leurs réplicas et leur état. L'encadré « À quoi sert cette page ? »
   rappelle ce qui est attendu.
2. Onglet **Versions des images** : filtrer sur l'écart « Version majeure » ou « Version mineure »
   pour voir ce qui est en retard.
3. Onglet **Images Harbor et vulnérabilités** : repérer les images aux vulnérabilités critiques ou
   hautes.
4. Onglet **Fin de support des images** : planifier d'abord les images dont la branche n'est plus
   maintenue.
5. Traiter les **tickets** créés par le plugin (si l'administrateur les a activés) dans
   **Assistance > Tickets** : chacun pointe vers le service concerné.

## Services

**Parc > Inventaire Docker**, sous-page **Services** : un service Swarm, un service Compose, un
conteneur autonome ou un conteneur Kubernetes par ligne, avec image, tag, empreinte, réplicas (ou
conteneurs), état, application et connexion d'origine. Un service disparu de la source est
« **retiré** », jamais supprimé : son historique reste consultable. La fiche d'un service montre
aussi ses ports publiés, réseaux, volumes nommés et le nom de ses secrets (jamais leur contenu).

**Score de santé** : chaque service actif a une note de **A** (rien à signaler) à **F** (à traiter en
premier). Le bloc au-dessus de la liste donne le nombre de services par note et les cinq moins bien
notés. Sur la fiche du service, le tableau « Score de santé » dit ce qui fait perdre des points
(vulnérabilités, fin de support, écart de version, registre, tag) et quoi faire. « **Non évalué** »
veut dire qu'il manque des données : ce n'est ni bon ni mauvais. Sans analyse de vulnérabilités
récente, la note est au mieux **B** : importer une analyse ou lire Harbor lève cette limite. Règle de calcul et réglages :
[guide de l'administrateur](administrateur.md#score-de-santé).

**Dérive** : ce qui tourne est comparé au fichier de la stack dans Portainer (image, tag, réplicas).
« **Dérive** » : une valeur diffère, le tableau de la fiche dit laquelle. « **Non vérifié** » : une valeur
n'a pas pu être lue, la raison est indiquée. Les boutons au-dessus de la liste filtrent les services ; les
services déclarés mais absents y sont aussi cités. Le plugin ne corrige rien lui-même :
[guide de l'administrateur](administrateur.md#dérive-et-environnements).

**Dimensionnement** : si l'administrateur a activé la mesure, les boutons au-dessus de la liste comptent les
services par constat, et la fiche montre réservation, limite, moyenne et maximum mesurés, avec la période et le
nombre de mesures.

| Constat | Ce que cela veut dire | Que faire |
| --- | --- | --- |
| Surdimensionné | le maximum mesuré est loin sous la réservation | en parler à l'équipe de l'application avant de réduire |
| Au-dessus de la réservation | le service a consommé plus que prévu | augmenter la réservation |
| Bien dimensionné | réservation et consommation sont proches | rien |
| Mesures insuffisantes | trop peu de mesures pour conclure | attendre |
| Pas de mesure | service arrêté, Swarm, ou mesure désactivée | voir l'explication de la fiche |
| Ni réservation ni limite | rien à comparer ; le service peut prendre toute la machine | fixer une limite |

Réglages : [guide de l'administrateur](administrateur.md#dimensionnement--ressources-réservées-et-consommées).

## Versions des images

Sous le tableau, **Même application selon l'environnement** montre les applications dont la version
diffère entre production et recette (aussi sur la fiche du service).

**Parc > Inventaire Docker**, sous-page **Versions des images** : pour chaque service, version
déployée, dernière version et **écart**, avec un badge coloré :

| Badge | Sens |
| --- | --- |
| Version majeure | une version majeure plus récente existe |
| Version mineure | une version mineure plus récente existe |
| Correctif | seul un correctif plus récent existe |
| Empreinte seule | même tag, mais l'image publiée a changé |
| Non suivable | tag mobile (`latest`, `stable`) ou sans numéro de version : seule l'empreinte dit si l'image a changé |
| À jour | rien de plus récent |

- **Releases Helm** (clusters Kubernetes) : chart, version déployée et, si l'administrateur a indiqué
  des dépôts de charts, dernière version et écart. « Non vérifié » donne la raison ; la révision n'est
  pas disponible (elle n'est que dans des Secrets que le plugin ne lit pas).
- Filtres par écart, par environnement de l'application et par fin de support ; compteurs
  cliquables.
- **Âge de l'image** sous la version déployée : « Construite il y a N j », ou la pastille
  « **Image ancienne** » au-delà du seuil réglé (90 jours par défaut). Un tag à jour ne dit pas que
  l'image a été reconstruite : sans reconstruction, les correctifs de l'image de base n'y sont pas.
  Le compteur « **Non reconstruites depuis plus de N jours** » filtre ces images. La date vient de
  WUD, de l'hôte Docker (Portainer) ou de Harbor ; sans date connue, rien n'est affiché.
- « **Recherche avancée et export** » ouvre la recherche de GLPI sur les mêmes colonnes (export
  CSV, PDF...).
- « **Vérifier les registres maintenant** » relance la lecture des registres (Docker Hub, Harbor)
  pour les services que WUD ne couvre pas.
- Les conteneurs que WUD suit sans service correspondant sont listés à part, avec la raison.
- Des réplicas dans des versions différentes (mise à jour en cours ou bloquée) sont signalés.
- Comparaison des versions : même nombre de composantes que le tag déployé (`16` suit `17`, pas
  `16.4`), même variante (`-alpine`), préversions (`-rc1`) ignorées sauf si une préversion est
  déployée.

## Images Harbor et vulnérabilités

**Parc > Inventaire Docker**, sous-page **Images Harbor et vulnérabilités** : projets, dépôts et
artefacts de Harbor avec le résumé de leur analyse (critiques, hautes, moyennes, basses,
corrigibles). Un service est rattaché à son artefact par l'**empreinte** de l'image qui tourne,
seule preuve que l'analyse porte sur l'image déployée, sinon par le **tag**. « Empreinte
différente de celle de Harbor » signale une image reconstruite, ou un index multi-plateforme dont
Harbor n'a reçu qu'une plateforme. Une analyse « en cours » ou « en attente » est affichée comme
telle.

Le bouton « **Corrigibles maintenant** » ne garde que les images déployées dont au moins une vulnérabilité a une
version corrigée : ce sont celles qu'une mise à jour améliore tout de suite. Si l'administrateur a activé la
lecture du détail, chaque image liste ses vulnérabilités avec la version corrigée et le score CVSS, version de
CVSS comprise. Pas de score v4 affiché : le rapport ne le donne pas.

Les compteurs et le filtre « **Provenance** » montrent les images à reprendre, aussi signalées sur la
fiche du service (ligne « Provenance de l'image ») :

| Constat | Ce que cela veut dire | Que faire |
| --- | --- | --- |
| Hors registre maîtrisé | l'image ne vient d'aucun registre autorisé par l'administrateur | la copier dans un registre maîtrisé et la déployer de là |
| Tag « latest » ou sans numéro de version | le même tag peut désigner une autre image demain | déployer un numéro de version précis |
| Sans signature | Harbor ne connaît aucune signature cosign ou Notation pour cette image | la faire signer par l'équipe qui la publie |
| Signature : non vérifié | la signature n'a pas pu être lue ; ce n'est pas un défaut constaté | voir l'explication affichée à côté |

L'**empreinte** affichée sous l'image est celle de l'image qui tourne, quand la source la donne.

## Fin de support des images

**Parc > Inventaire Docker**, sous-page **Fin de support des images** (si l'administrateur a activé
la source) : services dont la branche déployée n'est plus, ou bientôt plus, maintenue, à surveiller
d'abord.

| Badge | Sens |
| --- | --- |
| Fin de support (rouge) | la branche ne reçoit plus de correctifs |
| Bientôt en fin de support (orange) | fin de support dans N jours |
| Maintenue (vert) | branche maintenue |
| Support inconnu (gris) | pas de correspondance image → produit, tag `latest`, produit ou branche inconnus, source pas encore lue (la raison est affichée) |

Une image sans correspondance n'est jamais « Maintenue » par défaut : demandez à l'administrateur
d'ajouter la correspondance. Branche d'un tag : la plus précise qui commence la version (`1.24` pour
`1.24.0-alpine`, `13` pour `13.4`) ; un tag moins précis (`7`) suit la branche la plus récente
(`7.4`) ; un nom de code (`bookworm-slim`) donne la branche de ce nom.

## Rapports de conformité

**Parc > Inventaire Docker**, onglet **Configuration à risque**, écran **Rapports de conformité** :
résultats de Docker Bench for Security, de kube-bench et de Kubescape, que vous lancez vous-même.
Le plugin ne lance rien.

| Outil | Commande | Se rattache à |
| --- | --- | --- |
| Docker Bench for Security | `sh docker-bench-security.sh -l rapport.log` (fichier `rapport.log.json`) | un hôte ou un nœud |
| kube-bench | `kube-bench run --json --outputfile rapport.json` | un hôte ou un nœud |
| Kubescape | `kubescape scan --format json --output rapport.json` | un cluster Kubernetes |

1. Choisissez le fichier (JSON, 20 Mo au plus) et l'hôte, le nœud ou le cluster analysé, puis
   **Importer** (droit « Importer une analyse »). La liste propose les nœuds et les clusters des
   connexions de vos entités actives.
2. Lisez le taux et, par section, les contrôles en échec (avec les ressources concernées pour
   Kubescape, dix au plus par contrôle).
3. Corrigez, relancez l'outil et importez le nouveau rapport : la carte indique l'écart de taux, les
   nouveaux échecs et les contrôles corrigés. Les anciens rapports restent dans l'**Historique**.

Le **taux** est la part des contrôles conformes parmi les conformes et les en échec. Un contrôle
manuel, ignoré ou seulement informatif n'est ni l'un ni l'autre : `INFO`, `NOTE` et les contrôles
« (Manual) » de Docker Bench ; `WARN` et `INFO` de kube-bench ; `skipped` et « irrelevant » de
Kubescape. Le `WARN` de Docker Bench, lui, est un échec. Un rapport d'un autre format est refusé
sans rien enregistrer. Les libellés des contrôles sont ceux du rapport importé. L'onglet **Services du
nœud** de l'ordinateur rattaché rappelle les derniers résultats de l'hôte.

## Constats Nuclei

**Parc > Inventaire Docker**, onglet **Exposition**, écran **Constats Nuclei** : ce qu'un scan
[Nuclei](https://github.com/projectdiscovery/nuclei) a trouvé sur les services exposés. Vous lancez le scan vous-même ;
le plugin ne lance rien et ne contacte aucune cible.

### Lancer le scan, avec un accord

N'analysez que votre propre périmètre : des adresses dont vous avez la charge, avec l'accord écrit de
leur responsable (et de l'hébergeur s'il l'exige), à une heure convenue. Scanner le système d'un tiers
sans accord est illégal. Prévenez l'équipe de supervision, et limitez le débit (`-rate-limit`) sur un
service fragile.

```sh
# cibles.txt : une adresse par ligne, par exemple https://boutique.example.com
nuclei -list cibles.txt -jsonl -omit-raw -matcher-status -o resultats.jsonl
```

- `-jsonl -o` : le format attendu, un résultat par ligne ([exemple fictif](https://github.com/parime/glpi-docker-inventory/blob/main/tests/fixtures/scans/nuclei.jsonl)).
- `-omit-raw` : n'écrit pas les requêtes et réponses HTTP, qui peuvent contenir des secrets. Le plugin
  ne les enregistre jamais, mais le fichier, lui, resterait sur votre poste.
- `-matcher-status` : écrit aussi les modèles relancés sans résultat. C'est ce qui permet de clore un
  constat corrigé. Le fichier est plus gros : 20 Mo et 200 000 lignes au plus ; au-delà, découpez la
  liste de cibles.

### Importer et traiter

1. Déposez le fichier, puis **Importer** (droit « Importer une analyse »). Les constats rejoignent
   l'entité active. Une ligne illisible est ignorée et comptée.
2. Chaque constat est rangé sous le service qui répond à cette adresse : par la **route** (hôte et
   chemin), par le **port publié** sur un nœud, ou par le seul **nom d'hôte** (« à vérifier »).
3. Les adresses inconnues de l'inventaire restent visibles sous **Constats sans service rattaché** :
   mettez la connexion à jour, ou cherchez une machine hors conteneurs.
4. Corrigez, relancez le même scan et importez le nouveau fichier.

### Quand un constat est-il clos ?

Nuclei n'écrit que ce qu'il trouve : l'absence d'un constat ne prouve rien à elle seule.

| Situation | État affiché |
| --- | --- |
| Le même modèle a été relancé plus tard sur la même cible, sans résultat (`-matcher-status`) | **Plus constaté** |
| Vous avez déclaré les cibles et confirmé des modèles et filtres identiques | **Plus constaté** |
| Absent du dernier import, sans l'une de ces preuves | reste ouvert, **Non revu dans le dernier import** |
| La cible n'a pas répondu | reste ouvert |
| Constaté de nouveau | rouvert |

La déclaration se fait sous **Fichier produit sans -matcher-status**. Elle sert aussi à un scan sans
aucun constat : Nuclei laisse alors un fichier vide, et il faut indiquer la date du scan. Un service
sans constat n'est jamais présenté comme sain. Supprimer un import supprime les constats qu'il est
seul à montrer et rouvre ceux qu'il avait clos.

### Avec GRC Manager

Le bouton **Ajouter à GRC** (GRC Manager 2.109.0 ou plus récent) crée un constat de test de sécurité, une
seule fois et seulement sur clic. Placez-vous d'abord dans l'entité du constat. Une simple information
ne s'ajoute pas. Ensuite, chaque outil suit son constat : le clore dans GRC se fait dans GRC. GRC
Manager sait aussi importer un fichier Nuclei : choisissez l'une des deux voies pour éviter les
doublons.

## Licences des composants

**Parc > Inventaire Docker**, onglet **Analyses importées**, écran **Licences des composants** : les composants de
chaque image et leur licence, d'après un SBOM (la liste des composants d'une image).

1. Produisez le SBOM avec votre outil, au format JSON [SPDX 2](https://spdx.github.io/spdx-spec/v2.3/) ou
   [CycloneDX 1](https://cyclonedx.org/docs/1.6/json/), par exemple `trivy image --format cyclonedx -o sbom.json
   registre.example.com/web:1.4`. Ou laissez le plugin lire ceux de Harbor (option de la connexion).
2. Déposez le fichier (20 Mo au plus, droit « Importer une analyse »). Si l'image n'y est pas nommée, indiquez-la.
3. Ouvrez l'image pour voir ses composants, chercher un nom ou filtrer.

| Affichage | Sens |
| --- | --- |
| Surveillée | une licence de la liste choisie par l'administrateur est donnée pour le composant |
| Au choix | elle est l'une des licences proposées (`MIT OR AGPL-3.0-only`) |
| À vérifier | le texte du SBOM n'est pas une expression SPDX complète et cite une licence de la liste |
| Inconnue | le SBOM ne donne pas de licence ; le plugin ne la devine jamais |

L'écran rapporte ce qu'écrit le SBOM, sans avis juridique. Les formats SPDX 3, SPDX « tag-value » et CycloneDX XML
sont refusés.

## Alertes d'exécution

**Parc > Inventaire Docker**, onglet **Exposition**, écran **Alertes d'exécution**, et onglet du même nom sur la
fiche d'un service : ce que [Falco](https://falco.org/docs/) a signalé pendant l'exécution des conteneurs. Les
alertes de même règle, même priorité et même origine forment une seule ligne, avec leur nombre et leurs dates.

1. Filtrez par priorité, en commençant par les plus graves.
2. Lisez le détail dans Falcosidekick-UI : GLPI ne garde ni le texte de l'alerte ni la ligne de commande, qui
   peuvent contenir un secret.
3. Si l'administrateur l'a réglé, le bouton **Créer un ticket** ouvre un incident dans l'entité de l'alerte (droit de
   créer un ticket). Un seul ticket par ligne ; aucun n'est créé tout seul.

Une alerte est rattachée par le conteneur, la tâche Swarm, ou le pod et son namespace ; à défaut par l'image, si un
seul service l'utilise (« à vérifier »). S'il reste plusieurs services possibles, elle est « **Sans service** ».
L'absence d'alerte ne prouve rien : Falco ne surveille peut-être pas cet hôte.

## Onglets des applications, ordinateurs et services

| Objet | Onglet | Contenu |
| --- | --- | --- |
| Application (stack ou namespace) | **Services**, **Versions** | score de santé de l'application (celui de son service le moins bien noté) et services de la stack, leurs versions |
| Ordinateur (nœud Swarm, hôte Docker, nœud Kubernetes) | **Services du nœud** | services qui tournent sur la machine |
| Service | **Versions** | versions, fin de support, carte « Vulnérabilités de l'image (Harbor) », liens vers les tickets |
| Service | **Exposition** | ports, routes et portée, constats Nuclei du service |
| Service | **Alertes d'exécution** | alertes de Falco du service, si une connexion Falco existe |
| Service | **Volumes et sauvegarde** | volumes nommés ou persistants, sauvegarde déclarée (« sauvegardé par… », dernière vérification), volumes sans sauvegarde déclarée |
| Service | **Configuration à risque** | écarts de sécurité (privilégié, root, socket Docker, réseau de l'hôte, limites, noms des variables qui contiennent un secret en clair si l'option est activée…), gravité, correction conseillée, exceptions en cours |

## Tickets

Si l'administrateur les a activés, le plugin crée quatre sortes de tickets, rattachés à
l'application de la stack :

- **mise à jour** : « Mettre à jour le service X de la stack Y : 1.2 → 1.4 », avec l'image, les
  versions, l'écart et un lien vers le service ;
- **fin de support** : la branche déployée arrive en fin de support ;
- **vulnérabilité** : l'image qui tourne a des vulnérabilités au-delà du seuil ;
- **secret en clair** : des variables d'environnement du service semblent contenir un secret (noms
  seulement, lien dans l'onglet **Configuration à risque**).

Règles communes :

- **un ticket par service** : tant qu'il est ouvert, un **suivi** est ajouté quand la situation
  change (nouvelle version, autre image, écart résolu), jamais un second ticket ;
- **rien n'est changé automatiquement** sur un ticket existant : ni statut (ni réouverture, ni
  clôture quand l'écart est résolu), ni priorité, ni affectation. C'est à vous de résoudre le
  ticket une fois la mise à jour faite ;
- ticket résolu ou clos : un nouveau ticket seulement pour une nouvelle dernière version, une autre
  branche ou une autre image ;
- le lien vers le ticket apparaît dans l'onglet **Versions** du service.
