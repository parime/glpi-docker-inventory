# Guide du responsable sécurité et de l'auditeur

[🇬🇧 English](en/security.md) · [Retour au README](../README.md)

Pour la personne qui doit prouver que les applications en conteneurs sont inventoriées, à jour,
non vulnérables et construites à partir d'images maîtrisées : RSSI, responsable de la conformité,
auditeur interne ou externe. Le droit **Lire** du plugin suffit (donné par l'administrateur dans
**Administration > Profils**, onglet **Inventaire Docker**) ; rien de ce qui suit ne modifie quoi
que ce soit.

- [Parcours en 5 étapes](#parcours-en-5-étapes)
- [Preuves dans GRC Manager](#preuves-dans-grc-manager)
- [Fin de support](#fin-de-support)
- [Images hors registre maîtrisé](#images-hors-registre-maîtrisé)
- [Vulnérabilités](#vulnérabilités)
- [Changements de version](#changements-de-version)
- [Ce que l'auditeur peut vérifier](#ce-que-lauditeur-peut-vérifier)

## Parcours en 5 étapes

1. Dans **GRC & Conformité > Conformité** (plugin
   [GRC Manager](https://github.com/parime/glpi-iso27001-management)), ouvrir la mesure **A.8.8** :
   la section « **Preuves de l'inventaire Docker** » donne les écarts de version et les
   vulnérabilités, lus en direct.
2. Faire de même pour **A.5.9** (inventaire), **A.8.9** (configuration et provenance des images)
   et **A.8.32** (changements de version des 90 derniers jours).
3. **Parc > Inventaire Docker**, sous-page **Fin de support des images** : relever les images dont
   la branche n'est plus maintenue.
4. Sous-page **Images Harbor et vulnérabilités**, filtre « **Hors registre maîtrisé** » :
   relever les images qui ne viennent d'aucun registre autorisé ; de même pour « **Tag mobile** » et
   « **Sans signature** ».
5. Exporter si besoin par « **Recherche avancée et export** » (sous-page **Versions des images**),
   et suivre les écarts par les tickets du plugin ou par des non-conformités dans GRC Manager.

## Preuves dans GRC Manager

Avec GRC Manager installé, la fiche de quatre mesures de l'Annexe A d'ISO 27001 affiche une section
« **Preuves de l'inventaire Docker** », lue en direct par l'API de lecture du plugin
(`GlpiPlugin\Dockerinventory\Api\Evidence`, version 1) :

| Mesure | Preuve |
| --- | --- |
| A.5.9 Inventaire des informations et autres actifs associés | Services, stacks, nœuds ; date du dernier import réussi de chaque connexion (fraîcheur de l'inventaire) |
| A.8.8 Gestion des vulnérabilités techniques | Écarts de version (majeure, mineure, correctif) ; vulnérabilités Harbor des images déployées ; analyses importées de Trivy, Grype ou Docker Scout, ou lues dans le cluster (Trivy Operator) |
| A.5.21 Chaîne d'approvisionnement TIC, A.8.30 Développement externalisé | `Evidence::imageProvenance()` : images par registre, à tag mobile, signées, sans signature ou non vérifiées (à reprendre dans GRC Manager) |
| A.8.9 Gestion de la configuration | Configuration des services et provenance des images (registre maîtrisé ou non) |
| A.8.32 Gestion des changements | Changements de version des 90 derniers jours (autre image, autre tag, image reconstruite sous le même tag) |

Les services dont l'image a des vulnérabilités critiques ou hautes apparaissent aussi dans **GRC &
Conformité > Sécurité technique > Vulnérabilités du parc**.

Ce que l'API garantit :

- elle ne renvoie que ce que la personne voit dans le plugin (droit **Lire**, entités actives), et
  rien sans ce droit ;
- les dates d'import des connexions ne sont données qu'aux personnes qui peuvent voir les
  connexions (droit **Configuration**) ;
- sans le plugin, ou sans ce droit, la section est simplement absente de GRC Manager.

## Fin de support

Une image peut être « à jour » dans sa branche alors que cette branche ne reçoit plus de correctifs
(une base de données en 13.x quand la branche 13 n'est plus maintenue). La sous-page **Fin de
support des images** de **Parc > Inventaire Docker** compare la branche déployée aux dates
publiées par [endoflife.date](https://endoflife.date) : **Fin de support**, **Bientôt en fin de
support**, **Maintenue** ou **Support inconnu**, avec le produit, la branche et la date.

- La source est **désactivée par défaut** ; seul le nom du produit (`postgresql`) lui est envoyé.
- Le produit n'est **jamais deviné** : une image sans correspondance reste « Support inconnu »,
  jamais « Maintenue ». Un nombre élevé de « Support inconnu » est donc un point d'attention, pas
  une bonne nouvelle.
- Hors ligne, les cycles déjà lus restent utilisés et la date de leur dernière mise à jour est
  affichée.

## Images hors registre maîtrisé

L'administrateur déclare dans l'onglet **Registres maîtrisés** de la configuration du plugin les
hôtes d'où les images doivent venir (par défaut, les hôtes des connexions Harbor). Toute image
déployée venant d'ailleurs est signalée « **Hors registre maîtrisé** » :

- compteur et filtre de la sous-page **Images Harbor et vulnérabilités** ;
- alerte sur la fiche du service ;
- provenance dans la preuve A.8.9 de GRC Manager.

### Tag mobile et signature

Un registre maîtrisé ne suffit pas à dire d'où vient une image. Le plugin signale aussi, au même
endroit :

- le **tag mobile** (« latest » ou sans numéro de version) : il peut désigner une autre image demain ;
- l'absence de **signature** cosign ou Notation, lue dans Harbor (accessoires de l'artefact).

Lecture prudente du résultat :

- « **Signée** » veut dire qu'une signature est présente dans Harbor pour l'empreinte qui tourne. Le
  plugin ne contrôle ni la clé ni l'identité du signataire : pour l'imposer, activer dans le projet Harbor
  la règle de déploiement cosign ou Notation ;
- « **Non vérifié** » n'est ni bon ni mauvais : image absente de Harbor, empreinte déployée inconnue ou
  différente, image d'un index multi-plateforme non signé, ou signature que Harbor n'a pas reconnue ;
- les rapports importés (Trivy, Grype, Docker Scout) ne disent pas si une image est signée.

## Vulnérabilités

Les vulnérabilités viennent de l'analyse faite par **Harbor** (le plugin ne lance aucune analyse).
Un service n'est rattaché à une analyse que par l'**empreinte** de l'image qui tourne, sinon par
son tag, avec la mention « empreinte différente de celle de Harbor » : c'est ce qui permet de dire
que l'analyse porte bien sur l'image déployée. Une image non analysée ou dont l'analyse a échoué
est affichée comme telle, jamais comme « sans vulnérabilité ».

### Images hors de Harbor : analyses importées

Pour les images qui viennent d'un autre registre, **Parc > Inventaire Docker**, sous-page
**Analyses importées** : déposez le rapport produit par votre outil, en CI par exemple.

| Outil | Commande qui produit le rapport |
|-------|---------------------------------|
| Trivy | `trivy image --format json --output rapport.json IMAGE` |
| Grype | `grype IMAGE --output json --file rapport.json` |
| Docker Scout | `docker scout cves --format sarif --output rapport.sarif IMAGE` |

Tout rapport SARIF 2.1.0 est aussi accepté. Le SARIF de Docker Scout ne nomme pas l'image : saisissez
alors « nom:tag » dans le champ **Image analysée**. Le fichier est lu puis oublié : taille de 20 Mo
au plus, profondeur JSON et nombre de vulnérabilités bornés, aucun contenu exécuté. Une analyse par
image, tag et empreinte : un nouveau dépôt remplace l'ancien (historique gardé).

L'analyse est rattachée aux services comme celle de Harbor : par l'empreinte, sinon par le tag. La
page donne les vulnérabilités par gravité, les corrigeables, la date de l'analyse (signalée au-delà
de 30 jours ou si elle est inconnue), le taux de services couverts et le détail des 500
vulnérabilités les plus graves. L'onglet **Versions** du service affiche la même carte. Droit
**Analyses d'images importées** du profil : importer, supprimer (accordé aux administrateurs).

**Avec Trivy Operator dans un cluster Kubernetes**, rien à déposer : le bloc **Rapports de Trivy
Operator** de la même page lit ses rapports
([VulnerabilityReport](https://aquasecurity.github.io/trivy-operator/latest/docs/crds/vulnerability-report/))
par l'API Kubernetes, sur clic (« Lire maintenant ») ou à chaque import si la connexion le demande.
Chaque image analysée devient une analyse importée, marquée du nom du cluster, traitée comme un
rapport déposé. Le même bloc compte les écarts de configuration des charges, les secrets trouvés
dans les images (jamais leur contenu) et les écarts des rôles relevés par l'opérateur. Réglages et
droits du compte : guide de l'administrateur, section Kubernetes.

### Exploitées activement d'abord (CISA KEV, EPSS)

Une fois le catalogue **CISA KEV** chargé (onglet **Exploitation connue** de la page de
configuration, voir le guide de l'administrateur), chaque vulnérabilité d'une analyse importée qui y
figure porte la pastille **Exploitée activement**, avec l'échéance de correction fixée par la CISA et,
le cas échéant, **Rançongiciel**. Si les scores **EPSS** sont aussi chargés, la probabilité
d'exploitation dans les 30 jours s'affiche, en orange au-dessus du seuil choisi (10 % par défaut).

La sous-page **Analyses importées** classe les images dans l'ordre de traitement : exploitées
activement d'abord, puis gravité, puis exposition des services (Internet, réseau de l'hôte, réseau
interne, hôte seul : badge à côté de chaque service). Le filtre **Exploitées activement** ne garde que
ces images ; la carte de l'onglet **Versions** du service affiche les mêmes pastilles. Seules les 500
vulnérabilités les plus graves de chaque analyse sont détaillées et donc rapprochées du catalogue.

## Changements de version

Chaque import Portainer note, pour chaque service, le passage à une autre image, à un autre tag, ou
à une autre empreinte sous le même tag (image reconstruite). Ce journal est en lecture seule et
jamais purgé automatiquement : il sert de preuve de gestion des changements (A.8.32).

## Exposition et matrice des flux

**Parc > Inventaire Docker**, sous-page **Exposition** (et onglet **Exposition** de chaque service) :
ports publiés, routes Traefik, ingress et services Kubernetes exposés, relevés à chaque import, avec
leur portée (Internet probable, réseau de l'hôte, réseau interne, hôte seul). Le filtre « **Exposés
sur Internet** » donne la liste des services publiés.

Avec GRC Manager, chaque exposition est comparée aux flux actifs de la **matrice des flux** : une
exposition sans flux documenté est signalée (filtre « **Sans flux documenté** »). Le bouton
**Proposer le flux** ouvre le formulaire d'un nouveau flux dans GRC (« publié sur Internet » ou
« interne », service en destination) : la personne relit, complète la justification et le
propriétaire, puis enregistre. Le plugin n'écrit jamais dans GRC.

La portée est déduite du nom d'hôte ou de l'adresse : un nom public n'est pas forcément joignable
(pare-feu, DNS interne). À vérifier avec l'équipe réseau.

### Routes réellement appliquées par Traefik

Avec une connexion **Traefik** (voir le guide de l'administrateur), « Lire Traefik maintenant »
(**Parc > Inventaire Docker > Exposition**) liste les routes appliquées et les rapproche des étiquettes : **conforme**, **différente** (autres
noms d'hôte), **service non inventorié**, **hors étiquettes Docker** (fichier, Kubernetes...),
**interne à Traefik**. Les routes déclarées dans les étiquettes mais absentes de Traefik sont
listées à part. Signalements, jamais corrigés par le plugin : tableau de bord ou API de Traefik
sans authentification (`api.insecure`), route publique sans TLS ni redirection vers HTTPS, route
d'administration sans authentification, route publique sans middleware d'en-têtes de sécurité.

## Configuration à risque (A.8.9)

**Parc > Inventaire Docker**, sous-page **Configuration à risque** (et onglet du même nom de chaque
service) : réglages de sécurité relevés à chaque import, sans requête de plus que l'inventaire.

| Gravité | Écarts |
| --- | --- |
| Critique | Mode privilégié ; socket d'un moteur de conteneurs monté (`docker.sock`, `containerd.sock`…) |
| Haute | Secret en clair dans une variable d'environnement (option) ; réseau ou processus de l'hôte partagés ; capacités dangereuses (`SYS_ADMIN`, `NET_ADMIN`…) ; répertoire sensible de l'hôte monté (`/etc`, `/`, `/var/lib/docker`…) |
| Moyenne | Mémoire partagée (IPC) de l'hôte ; autres capacités ajoutées ; exécution en root (aucun utilisateur défini) |
| Basse | Aucune limite de mémoire ; aucune limite de processeur ; système de fichiers en écriture |

Swarm ne connaît ni le mode privilégié ni le partage des processus de l'hôte : ces écarts ne
concernent que les hôtes autonomes et Kubernetes. Un conteneur sans utilisateur défini est compté en
root : l'image peut en définir un, à vérifier.

Pour un écart voulu (agent de supervision qui lit le socket, par exemple), **Accepter le risque**
enregistre une exception : la raison et une date de fin (366 jours au plus). Après cette date,
l'écart compte de nouveau ; **Renouveler l'exception** prolonge après réexamen. Droit
**Exceptions de configuration** (enregistrer, supprimer) dans **Administration > Profils**, onglet
**Inventaire Docker**. Le plugin ne modifie jamais rien sur les plateformes.

**Rappel avant l'expiration** : une exception qui finit dans les 30 jours porte un badge orange
« Expire dans N jours : à renouveler ou à corriger », est comptée sur la carte **Avec une exception**
et se retrouve par le filtre **Expire bientôt**. La tâche automatique `hardeningexpiry` (une fois par
jour) envoie alors la notification **Exception de configuration qui expire bientôt** à l'auteur de
l'exception, une seule fois par date de fin (une exception renouvelée sera rappelée de nouveau) ; rien
n'est envoyé si l'écart a été corrigé entre-temps ou si le service est retiré. Destinataires réglables
dans **Configuration > Notifications** (profils, groupes, administrateurs) ; un destinataire ne reçoit
le rappel que s'il peut lire les services dans l'entité de l'exception. Les notifications de GLPI
doivent être activées (**Configuration > Notifications**, suivi par courriel).

La carte de synthèse met en avant la part des services analysés **sans écart critique ni haut** :
les écarts de gravité basse (limites de mémoire, par exemple), très fréquents, ne la font pas tomber
à 0 %. La part sans aucun écart ouvert, écarts bas compris, vient ensuite. Les écarts couverts par
une exception en cours ne comptent pas. Gravité haute en orange, distincte du jaune de la gravité
moyenne, comme dans GRC Manager. GRC Manager peut lire cette synthèse par `Evidence::hardening()`
comme preuve de la mesure A.8.9 (champ `expiring` : exceptions qui expirent bientôt).

### Conteneurs LXC de Proxmox VE

Avec une connexion **Proxmox VE** (voir le guide de l'administrateur) : conteneur privilégié (haute),
répertoire de l'hôte monté (moyenne, haute pour un répertoire sensible), imbrication (basse), conteneur
vu arrêté depuis 30 jours mais démarré avec l'hôte (basse). Mêmes exceptions datées que pour Docker ;
rien n'est corrigé par le plugin.

### Secrets en clair dans les variables d'environnement

Option de chaque connexion Portainer ou Kubernetes, **désactivée par défaut**
([réglage](administrateur.md#signaler-les-secrets-en-clair-dans-les-variables-facultatif)). Sans elle,
aucune variable n'est examinée ; la page et l'onglet du service le disent.

**La valeur n'est jamais conservée.** Elle est examinée en mémoire pendant l'import, puis oubliée :
elle n'est écrite ni en base, ni dans un journal, un message, un ticket ou un historique, et il n'en
reste ni une partie, ni la longueur, ni une empreinte. Seuls sont gardés le nom de la variable et la
raison du signalement :

| Raison | Exemple de variable signalée |
| --- | --- |
| Nom évocateur, valeur écrite en clair | `DB_PASSWORD`, `API_KEY`, `CLIENT_SECRET` |
| Format connu de clé ou de jeton | clé privée PEM, identifiant de clé AWS, jeton GitHub, GitLab ou Slack, jeton JWT |
| Mot de passe dans une adresse de connexion | `DATABASE_URL` de la forme `postgres://utilisateur:motdepasse@hote/base` |

Ne sont pas signalés : une référence `valueFrom` (`secretKeyRef`…), une variable `*_FILE` ou un chemin
sous `/run/secrets`, une référence `${VARIABLE}`, une valeur vide ou booléenne, un nom qui décrit un
réglage (`TOKEN_TTL`, `PASSWORD_MIN_LENGTH`).

Limites à connaître : l'analyse repose sur des noms et des formats connus, un secret au nom anodin peut
donc lui échapper et un signalement reste à vérifier. Les conteneurs d'initialisation de Kubernetes,
les arguments de commande et les variables chargées en bloc (`envFrom`) ne sont pas examinés. Une
exception vaut pour l'écart entier du service : elle couvre aussi une variable ajoutée ensuite.

Correction : déplacer le secret dans un [secret Docker](https://docs.docker.com/engine/swarm/secrets/)
ou [Kubernetes](https://kubernetes.io/docs/concepts/configuration/secret/), puis le renouveler, car il
a pu être lu.

## Rapports de conformité (A.8.9)

Les rapports de Docker Bench for Security, de kube-bench et de Kubescape déposés dans **Bancs de
conformité** sont tous conservés, avec leur date d'import et la personne : ils prouvent que le
durcissement est mesuré et suivi d'une mesure à l'autre. Le plugin ne garde pas le fichier, seulement
les numéros, libellés et états des contrôles. Le rapport est traité comme non fiable : taille,
profondeur et nombre de contrôles bornés, texte échappé, aucune adresse lue. Preuve :
`Evidence::benchmarks()` (dernier rapport de chaque outil par hôte, nœud ou cluster).

## Constats Nuclei (A.8.8)

**Exposition > Constats Nuclei** montre, par service exposé, ce qu'un scan Nuclei de votre équipe a
trouvé : gravité, modèle, CVE, adresse, première et dernière observation. Un constat n'est « plus
constaté » que sur preuve (même modèle relancé sur la même cible sans résultat) ou sur déclaration
d'une personne ; l'origine de la clôture est affichée. Sinon il reste ouvert, et un constat sans
service rattaché reste visible.

Le fichier est traité comme non fiable : taille, lignes et profondeur bornées, texte échappé, liens
http et https seulement. Il n'est pas conservé ; les requêtes, réponses, commandes `curl` et valeurs
extraites, qui peuvent contenir des secrets, ne sont jamais enregistrées, ni les paramètres des
adresses. Preuve : `Evidence::nucleiFindings()`. Le mode d'emploi, avec les précautions d'un scan
autorisé, est dans le [guide du technicien](technicien.md#constats-nuclei).

## Licences des composants (A.5.32)

**Analyses importées > Licences des composants** donne la licence de chaque composant des images, d'après un SBOM
déposé ou lu dans Harbor, et signale celles de la liste à surveiller. Une licence absente du SBOM est « inconnue »,
et un service sans SBOM est compté à part, jamais comme conforme. Aucun avis juridique : faites examiner les
licences signalées par la personne compétente. Le fichier est traité comme non fiable (taille, profondeur et nombre
bornés, texte échappé) et n'est pas conservé. Preuve : `Evidence::imageLicenses()`.

## Alertes d'exécution (A.8.16)

**Exposition > Alertes d'exécution** montre ce que Falco a signalé, par service : priorité, règle, occurrences,
première et dernière vue. GLPI lit Falcosidekick-UI avec des requêtes `GET`, n'ouvre aucun point d'entrée et
n'agit sur aucun conteneur. Le texte des alertes et les lignes de commande, qui peuvent contenir un secret, ne sont
jamais enregistrés ; les autres champs viennent des conteneurs et sont échappés. Une alerte est supprimée quand
elle ne s'est plus produite depuis la durée de conservation : elle ne remplace pas vos journaux. Preuve :
`Evidence::runtimeAlerts()`, avec la dernière lecture de chaque connexion.

## Combinaisons à risque (A.8.8, A.8.9)

Un service exposé qui cumule une faille grave et une configuration dangereuse est bien plus
risqué que chacun de ces signaux pris seul. **Parc > Inventaire Docker > Exposition** affiche une
alerte « **Combinaisons à risque** » (et un filtre du même nom), l'onglet **Exposition** du service
la même alerte, et la fiche du service un badge. Chaque combinaison donne sa gravité, une
explication lisible, les raisons (signaux qui la composent) et la correction conseillée.

| Combinaison | Sur Internet | Réseau de l'hôte (si retenu) |
| --- | --- | --- |
| Exposé, vulnérable (critique ou CISA KEV) et mal configuré (écart critique ou haut) | Critique | Haute |
| Exposé avec une alerte d'exécution de priorité critique ou plus grave depuis moins de 7 jours (Falco) | Critique | Haute |
| Exposé avec une vulnérabilité exploitée activement (CISA KEV) | Critique | Haute |
| Exposé avec une vulnérabilité critique | Haute | Moyenne |
| Exposé avec la main sur l'hôte (mode privilégié, socket du moteur) | Critique | Haute |
| Exposé avec un isolement affaibli (réseau ou processus de l'hôte, capacités dangereuses, montage sensible) | Haute | Moyenne |
| Exposé avec un secret en clair dans ses variables (option) | Haute | Moyenne |
| Exposé et exécuté en root | Moyenne | Basse |

La combinaison triple remplace les autres ; sinon une combinaison « vulnérabilité » et une
combinaison « configuration » au plus. Celle des alertes d'exécution s'ajoute toujours. Le calcul est local, à chaque affichage, à partir de ce que
le plugin a déjà relevé : exposition, analyses importées et catalogue KEV, vulnérabilités Harbor,
configuration à risque. Rien n'est modifié, rien n'est envoyé, aucune action automatique. Un écart
couvert par une exception en cours ne compte pas. Un secret en clair n'entre dans le calcul que si
l'option de la connexion est activée. Par défaut, seuls les services
exposés sur Internet (probable) comptent ; l'onglet **Exploitation connue** de la configuration
permet d'y ajouter les ports publiés sur toutes les adresses de l'hôte. GRC Manager peut lire ces
combinaisons par `Evidence::riskCombinations()`.

## Sauvegarde des volumes (A.8.13)

Onglet **Volumes et sauvegarde** de chaque service : volumes nommés (Docker, Swarm) ou persistants
(Kubernetes) relevés à chaque import. Pour chacun, **Déclarer la sauvegarde** enregistre ce qui le
sauvegarde (outil, tâche ou procédure) et, si elle est connue, la date de la dernière vérification
(restauration testée, rapport relu). Un volume sans déclaration porte le badge « **Sans sauvegarde
déclarée** » ; la liste des **Services** propose le filtre du même nom. Le plugin ne lance ni ne
contrôle aucune sauvegarde : c'est une déclaration, avec historique. Les répertoires de l'hôte
montés dans un conteneur ne sont pas relevés. Preuve : `Evidence::backups()` (volumes, volumes
déclarés sauvegardés, services avec un volume sans déclaration).

## Certificats TLS des routes d'entrée (A.8.24)

**Parc > Inventaire Docker > Exposition**, bloc **Certificats TLS** (et colonne « Chiffrement » de
l'onglet **Exposition** des services) : pour chaque route HTTPS qui a un nom d'hôte, le certificat
présenté sur le port 443, son émetteur, sa date d'expiration et son état (valide, expire bientôt,
expiré, auto-signé, non lu). Le délai d'alerte se règle dans la configuration du plugin ; la tâche
`certificatecheck` (désactivée par défaut) relit les certificats chaque jour et envoie la
notification **Certificat TLS qui expire bientôt**, une fois par date d'expiration. Rien n'est
renouvelé par le plugin. Preuve : `Evidence::certificates()`.

## Droits Kubernetes (A.5.18, A.8.2)

**Parc > Inventaire Docker > Accès et activité** : revue des droits de chaque cluster Kubernetes,
lue sur clic (« Lire les droits maintenant », droit **Configuration**) à partir des objets RBAC du
cluster (ClusterRole, Role, ClusterRoleBinding, RoleBinding, ServiceAccount), en lecture seule.
Une ligne par liaison et par sujet (utilisateur, groupe, compte de service), avec le niveau du rôle
et ses pouvoirs :

| Niveau | Rôle |
| --- | --- |
| Administrateur du cluster | `cluster-admin`, ou règle `*` sur `*` dans tous les groupes d'API |
| À privilèges | joker dans les verbes ou les ressources ; lecture des secrets ; `pods/exec`, `attach`, `port-forward` ; création de pods ou de charges ; verbes `bind`, `escalate`, `impersonate` ou écriture des rôles et liaisons |
| Limité | aucun de ces pouvoirs |

Écarts signalés, du plus grave au moins grave : **compte de service administrateur du cluster**
(critique), **sujet trop large** (`system:authenticated`, `system:unauthenticated`,
`system:serviceaccounts`, critique), **utilisateur ou groupe administrateur du cluster** et **compte
de service à privilèges** (haute), **sujet inconnu** (liaison vers un compte de service qui n'existe
plus), **compte de service par défaut avec droits** (compte `default` lié à un rôle : tout pod du
namespace en hérite) et **jeton longue durée** (moyenne ; haute pour un compte à privilèges), **rôle
introuvable** et **jeton monté d'office** sur un compte à privilèges (basse). Les objets créés par
Kubernetes lui-même (étiquette `kubernetes.io/bootstrapping=rbac-defaults`, dont `cluster-admin`
pour `system:masters`) sont reconnus et cachés par défaut (filtre « Tout »). Les sujets de type
utilisateur sont rapprochés des utilisateurs de GLPI (identifiant ou adresse de courriel) : un nom
sans compte GLPI est à vérifier (personne partie ?). Les secrets ne sont jamais lus : un jeton longue
durée est repéré par le champ `secrets` du compte de service. Si le compte du plugin n'a pas le droit
de lire une liste RBAC, la page le dit et nomme la liste. Aucun réglage nouveau : la connexion
Kubernetes existante sert. Le plugin ne modifie rien dans les clusters. Reprise dans GRC Manager :
voir « Accès Portainer » ci-dessous.

Références : [RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/) et
[comptes de service](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/)
(documentation officielle de Kubernetes).

## Accès Portainer (A.5.18, A.8.2)

**Parc > Inventaire Docker > Accès et activité > Utilisateurs Portainer** : revue des accès de chaque
serveur Portainer, lue sur clic (« Lire les accès maintenant », droit **Configuration**), en lecture
seule. Une ligne par utilisateur : rôle (administrateur ou utilisateur standard), compte local ou
d'annuaire, équipes, environnements atteints et par où (directement, par une équipe, par un groupe
d'environnements), nombre de jetons d'API et leur dernière utilisation.

Écarts signalés, du plus grave au moins grave :

| Écart | Gravité |
| --- | --- |
| Personne désactivée dans GLPI (compte GLPI rapproché désactivé, supprimé ou arrivé à sa date de fin) | Critique |
| Administrateur Portainer (tous les environnements, tous les réglages) | Haute |
| Compte local de secours (administrateur initial, qui se connecte toujours avec le mot de passe de Portainer, même avec LDAP ou OAuth) | Moyenne |
| Accès à tous les environnements (utilisateur standard) | Moyenne |
| Jeton d'API inutilisé depuis plus de 90 jours, ou jamais utilisé | Moyenne |
| Sans utilisateur GLPI (ni identifiant ni courriel) | Moyenne |
| Aucun environnement (compte sans usage) | Basse |
| Compte local (Portainer en authentification interne : un départ ne ferme pas le compte) | Basse |

**Ce que Portainer CE ne donne pas** : la date de dernière connexion d'un utilisateur et les journaux
d'activité et d'authentification (réservés à Portainer Business, non lus par le plugin). L'écran le
dit ; l'inactivité se juge par le compte GLPI rapproché et par la dernière utilisation des jetons
d'API.

**Droits du jeton** : Portainer refuse la liste des utilisateurs à un utilisateur standard (403) et
la filtre pour un chef d'équipe ; Portainer CE n'a pas de rôle en lecture seule. La revue complète
demande donc le jeton d'un **administrateur Portainer dédié** (voir le guide de l'administrateur,
section Portainer). Avec un autre jeton, l'écran le dit et garde la revue précédente. Les jetons
d'API d'un autre administrateur ne sont jamais montrés par Portainer (« non lus »). Le plugin
n'envoie que des GET et ne modifie rien dans Portainer.

**Reprise dans GRC Manager** : `Evidence::accessReview()` donne les comptes Portainer et les sujets
Kubernetes à revoir, avec leurs écarts et l'utilisateur GLPI rapproché, pour une campagne de revue
des accès.

Références : [API Portainer CE 2.45](https://api-docs.portainer.io/?edition=ce&version=2.45.4),
[code source](https://github.com/portainer/portainer/tree/develop/api/http/handler) (droits de
chaque route), [utilisateurs](https://docs.portainer.io/admin/user/users) et
[journaux, Business Edition](https://docs.portainer.io/admin/logs/activity).

## Ce que l'auditeur peut vérifier

- **Lecture seule** : le plugin n'envoie que des requêtes de lecture aux sources, avec des comptes
  dédiés aux droits minimaux (voir le [guide de l'administrateur](administrateur.md#droits-minimaux-dans-les-sources)).
- **Rien n'est modifié automatiquement** dans GLPI : un service disparu est « retiré », pas
  supprimé ; les tickets ne changent jamais de statut, de priorité ni d'affectation tout seuls.
- **Pas de secret importé** : noms des secrets seulement, jamais leur contenu ; aucune valeur de
  variable d'environnement conservée, même avec l'option qui les examine ; clés d'API chiffrées avec la clé de GLPI.
- **Une perte de droits ne vide jamais l'inventaire** : un import qui ne voit plus rien est
  signalé par un avertissement et ne retire rien.
