# Administrator guide

[🇫🇷 Français](../administrateur.md) · [Back to the README](../../README.en.md)

For the person who installs the plugin, declares the sources (Portainer, Docker Engine, What's Up
Docker, Harbor, GitLab, GHCR, Kubernetes) and grants the rights. All settings are in **Setup > Plugins > Docker Inventory** (GLPI
setup right), in six tabs: **Docker connections**, **Managed registries**, **End-of-support
mappings**, **Known exploitation**, **TLS certificates** and **Score**. There is no other settings menu, and nothing operational:
on-click readings ("Read now", "Update now", "Download now") are in **Assets > Docker Inventory**,
next to their result. At the top of the page, the **Plugin version** box shows the installed version
and the latest release on GitHub (the check can be turned off on a server without Internet access).

- [First setup (8 steps)](#first-setup-8-steps)
- [Installation](#installation)
- [Minimal rights in the sources](#minimal-rights-in-the-sources)
- [Portainer connection](#portainer-connection)
- [Docker Engine connection](#docker-engine-connection)
- [What's Up Docker connection](#whats-up-docker-connection)
- [Harbor connection (versions and vulnerabilities)](#harbor-connection-versions-and-vulnerabilities)
- [GitLab Container Registry and GHCR connections](#gitlab-container-registry-and-ghcr-connections)
- [Kubernetes connection](#kubernetes-connection)
- [Managed registries](#managed-registries)
- [Image end of support](#image-end-of-support)
- [Health score](#health-score)
- [Drift and environments](#drift-and-environments)
- [Sizing: reserved and used resources](#sizing-reserved-and-used-resources)
- [Update, end-of-support and vulnerability tickets](#update-end-of-support-and-vulnerability-tickets)
- [Periodic e-mail digest](#periodic-e-mail-digest)
- [Rights of GLPI users](#rights-of-glpi-users)
- [Automatic actions](#automatic-actions)
- [Plugin data backup](#plugin-data-backup)
- [Addresses allowed by GLPI 11 (GLPI_SERVERSIDE_URL_ALLOWLIST)](#addresses-allowed-by-glpi-11-glpi_serverside_url_allowlist)
- [Private networks under GLPI 12, mirrors](#private-networks-under-glpi-12-mirrors)

## First setup (8 steps)

**Setup assistant**: on the first visit of **Setup > Plugins > Docker Inventory**, the **Setup
assistant** opens by itself. It lists what is required (container engine, scheduled tasks,
profile rights) and what is optional (registries, end of support, known exploitation, certificates,
notifications), with the real state of each step: **Done**, **To do**, **Optional** or **In error**
(failed read of a connection, stopped GLPI cron). "**Open**" leads to the setting, "**Back to the
setup assistant**" comes back. The assistant changes nothing by itself; "Skip the assistant" or
"Finish" stop it from reopening by itself, and the box under "Plugin version" (Docker connections
tab) leads back to it.

1. Install and enable the plugin: **Setup > Plugins**, "Docker Inventory"
   ([Installation](#installation)).
2. In Portainer (or Kubernetes), create a **dedicated read-only account** and its token
   ([minimal rights](#minimal-rights-in-the-sources)).
3. **Setup > Plugins > Docker Inventory**, **Docker connections** tab: "Add a connection", choose
   **Portainer** (or **Kubernetes**), enter the address and the token, choose the environment of
   the created applications, then "Add".
4. At the top of the connection page: **"Test the connection"**. A warning (not a success) reports an account that
   sees nothing; when it fails, the reason is written in the same place, with a link to the line to add for a
   private network address (GLPI 12). To read without waiting for the automatic action: **Assets > Docker Inventory > Services**, "Sources" block, "**Read now**"
   (the setup page only keeps settings, #118).
5. Optional: add a **What's Up Docker** or **Harbor** connection for versions and vulnerabilities.
6. Optional: **Managed registries** tab (where images must come from) and **Image end of support**
   tab (disabled by default).
7. **Administration > Profiles**, **Docker Inventory** tab: give the **Read** right to the
   profiles of technicians and security officers.
8. Check the result in **Assets > Docker Inventory**: **Services** sub-page, then **Image
   versions**. Imports then run on their own every hour.

## Installation

Download the `glpi-docker-inventory-X.Y.Z.zip` archive of the
[latest release](https://github.com/parime/glpi-docker-inventory/releases/latest) (its SHA-256
checksum is published next to it), then unzip it into the GLPI `plugins` folder:

```sh
cd /var/www/glpi/plugins
unzip glpi-docker-inventory-X.Y.Z.zip   # crée le dossier dockerinventory/
```

Then **Setup > Plugins**, install and enable "Docker Inventory".

Where things are (since version 0.9.0):

| Screen | Path | Right |
| --- | --- | --- |
| Viewing | **Assets > Docker Inventory**: **Services**, **Image versions**, **Harbor images and vulnerabilities**, **Imported scans** (with **Component licenses**), **Image end of support**, **Exposure** (with **Nuclei findings** and **Runtime alerts**), **Risky configuration** sub-pages | Read (profile, "Docker Inventory" tab) |
| On-click readings | **Assets > Docker Inventory**: "Sources" block of **Services**, "Harbor reading", "Update now" (end of support), KEV and EPSS catalogues and Trivy Operator reports (**Imported scans**), "Read Traefik now" (**Exposure**) | GLPI setup, update |
| Settings | **Setup > Plugins > Docker Inventory**: **Docker connections**, **Managed registries**, **End-of-support mappings**, **Known exploitation** tabs | GLPI setup, update |
| Rights | **Administration > Profiles**, **Docker Inventory** tab | GLPI profiles |

The former addresses (*Setup > Docker connections*, *Setup > Image end of support*, up to version
0.8.0) redirect to the new ones: bookmarks remain valid.

## Minimal rights in the sources

The plugin only sends read requests (`GET`). Always use an account dedicated to GLPI:

| Source | Recommended account |
| --- | --- |
| Portainer BE | **Read-only user** role on each environment to inventory (*Environments > Manage access*), then an access token (*My account > Access tokens*) |
| Portainer CE | No read-only role: see below |
| Docker Engine | No read-only account: proxy limited to the useful reads, or a client certificate dedicated to GLPI ([Docker Engine connection](#docker-engine-connection)) |
| What's Up Docker | User and password only if WUD requires authentication |
| Harbor | Read-only **robot account**: read projects, repositories and artifacts, *pull* for the tag list; no write, delete or scan right. For [vulnerability details](#harbor-connection-versions-and-vulnerabilities) (optional): read "Artifact Addition" too |
| GitLab, GHCR | Token with the `read_registry` (GitLab) or `read:packages` (GHCR) scope; none for public images |
| Falco | Falcosidekick-UI account; there is only one, without a read-only role: see [Falco connection](#falco-connection-runtime-alerts) |
| Kubernetes | Service account limited to `get`, `list`, `watch` ([manifest](#kubernetes-connection)); one more rule to measure [usage](#sizing-reserved-and-used-resources) (optional) |

Keys, passwords and tokens are encrypted with the GLPI key and never displayed again.

**Portainer CE.** A standard user must first be given access to the environments (*Environments >
Manage access*). Even then, it only sees resources whose access control is "Public" or that are
assigned to it (or its team): stacks, services and containers deployed by an administrator, or
outside Portainer, stay invisible, and the API answers with empty lists and no error. For a
complete inventory under CE: make the resources "Public" or assign them to the dedicated account's
team, or use the token of a **dedicated administrator account** for GLPI (keep it secret and revoke
it at the slightest doubt).

The plugin detects an account that sees nothing: "Test the connection" and the import then show a
**warning**, not a success, when the account sees no environment, or when Portainer reports
services or containers that the account does not see. Nothing is then retired from the inventory:
a loss of rights never empties the inventory.

## Address of a source

The address of each source is entered in three fields: **host** (name or IP address, without
`https://`), **port** (empty: standard port) and, only if the source is published under a path,
**base path** (`/portainer`, `/k8s/clusters/c-ab12`). The plugin adds `https://` itself (or
`http://` if "Use HTTP" is chosen, not recommended and impossible for Kubernetes): the form sends
no URL, which some web application firewalls (FortiGate, FortiWeb) block as a remote file
inclusion ([#143](https://github.com/parime/glpi-docker-inventory/issues/143)).

## Portainer connection

1. **Setup > Plugins > Docker Inventory**, **Docker connections** tab: "Add a connection", choose
   **Portainer**.
2. Enter the host and port (`portainer.example.org`, `9443`) and the key, choose the
   **environment** (Production, Staging...) given to the applications the import will create,
   "Add".
3. "**Test the connection**". The import then runs every hour (automatic action
   `portainerimport`); "**Read now**" in **Assets > Docker Inventory > Services**, "Sources" block starts it at once.

One connection can mix Swarm environments and standalone Docker hosts (Compose stacks and
containers outside Compose). What the plugin writes outside its own tables: only the creation,
once, of the **Appliance** of a stack when no appliance of that name exists in the connection's
entity. An existing appliance, a computer or an environment are never modified or created.
Secret contents are never read, and environment variables are not checked unless the following option
is enabled.

### Report plaintext secrets in variables (optional)

**Portainer** and **Kubernetes** connections, "**Plaintext secrets**" folding section of the connection:
"**Report plaintext secrets in variables**", disabled by default.

- **What is read**: at each import, the variables written in the configuration of the services
  (Docker) or workloads (Kubernetes), in memory only. **No extra permission**: reading the
  specifications, already needed by the import, is enough. Do not grant read access to Kubernetes
  `Secret` objects, the plugin never asks for it.
- **What is kept**: the variable **name** and the **reason** (telling name, known key format, password
  in a connection address). Never the value, nor a part of it, its length or a fingerprint.
- **Result**: a high severity finding in **Risky configuration**
  ([details and limits](security.md#plaintext-secrets-in-environment-variables)). The names are
  visible to anyone who can see the services.
- **Disabling the option** removes the findings of this connection at once.
- **Ticket**: if vulnerability tickets are enabled with the "critical and high" threshold, a plaintext
  secret also gives one ticket per service, then followups.

### Portainer access review (read on click)

**Assets > Docker Inventory > Access and activity > Portainer users**, "**Read access now**": users,
teams, environment groups, access per environment and API tokens (count, last use), with GET
requests only (`/api/settings/public`, `/api/users/me`, `/api/users`, `/api/teams`,
`/api/team_memberships`, `/api/endpoint_groups`, `/api/endpoints`, `/api/users/{id}/tokens`). No new
setting: the Portainer connection is used.

Portainer refuses the user list to a **standard user** (403) and filters it for a **team leader**;
Portainer CE has no read-only role. For a full review, create a **dedicated Portainer
administrator** (for example `glpi-review`), with no other use and a long password kept in the
vault, and create an API token for it (**My account > Access tokens**); the plugin only sends GET
requests. You can keep a connection with a standard user's token for the inventory and add a second
one, same address, with this administrator token for the review. With an insufficient token, the
screen says so and keeps the previous review.

## Docker Engine connection

For a Docker host without Portainer, or a Swarm manager: the plugin queries the
[Docker Engine](https://docs.docker.com/reference/api/engine/) API directly (#79). Same data as with Portainer
(Compose and Swarm services, containers, images, nodes, risky settings, usage), except what only Portainer knows:
stack files (drift) and user access.

> **Access to this API is equivalent to administrator access to the host.** Whoever can call it can start a
> privileged container and read the whole disk; Docker has no read-only account. The plugin only sends `GET`
> requests, but the certificate entrusted to it would allow everything. Recommended: a **proxy limited to the useful
> reads** in front of the engine, rather than opening the engine itself. See
> [Protect the Docker daemon socket](https://docs.docker.com/engine/security/protect-access/).

**1. On the host, a read-only proxy (recommended).** Example with nginx, which requires a client certificate and only
lets through the paths read by the plugin:

```nginx
# In the http block of nginx, whose account can read the Docker socket
upstream docker { server unix:/var/run/docker.sock; }
server {
    listen 2376 ssl;
    ssl_certificate         /etc/nginx/tls/cert.pem;
    ssl_certificate_key     /etc/nginx/tls/key.pem;
    ssl_client_certificate  /etc/nginx/tls/ca-glpi.pem;   # authority of the certificate given to GLPI
    ssl_verify_client       on;

    # Swarm manager: add services|nodes|tasks|networks to the list
    location ~ ^/(version|info|containers/json|images/json|containers/[0-9a-f]+/(json|stats))$ {
        limit_except GET { deny all; }
        proxy_pass http://docker;
    }
    location / { return 403; }
}
```

A ready-made socket proxy also works, for instance
[docker-socket-proxy](https://github.com/Tecnativa/docker-socket-proxy) with `CONTAINERS=1`, `IMAGES=1` and `INFO=1`
(Swarm manager: also `SERVICES=1`, `NODES=1`, `TASKS=1`, `NETWORKS=1`), keeping `POST=0`. It speaks HTTP without
encryption or authentication and, with `CONTAINERS=1`, lets callers read container logs and files: expose it to GLPI
only, on an isolated network, or behind an HTTPS proxy.

**2. Or the engine itself over TLS with a client certificate** (`dockerd --tlsverify`, port 2376): follow the
[Docker documentation](https://docs.docker.com/engine/security/protect-access/#use-tls-https-to-protect-the-docker-daemon-socket)
and create a certificate dedicated to GLPI. Protect its key like an administrator password of the host.

**3. In GLPI**: **Setup > Plugins > Docker Inventory**, **Docker connections** tab, "Add a connection", choose
**Docker Engine / Podman**.

- **Address**: name or IP address and port; for a Swarm cluster, a manager.
- **Certificate authority** (`ca.pem`), **client certificate** (`cert.pem`) and **private key** (`key.pem`, without a
  passphrase): paste the PEM content. The key is encrypted with the GLPI key, never displayed again, never written to
  disk in clear text, and forgotten if the address of the connection changes.
- **Use HTTP**: refused by default; only enable it for a read-only proxy on an isolated network.
- "**Test the connection**": engine version, containers or services seen. The import then runs every hour
  (`dockerimport`), or at once with "**Read now**" in **Assets > Docker Inventory > Services**.

Under GLPI 12, a private address must be allowed with `DockerContext`
([private networks](#private-networks-under-glpi-12-mirrors)).

- **One host, one source.** Do not declare here a host already read through Portainer: its services would appear twice.
- **Swarm.** One connection to a manager is enough for the whole cluster; its containers outside Swarm are not read,
  as with Portainer. A node that is not a manager only gives its own containers.

### Podman

A Podman host read through a **Portainer** connection is recognised the same way ("Podman Engine" component of
`/version`): same name, same version, and the host already imported is kept.

[Podman](https://docs.podman.io/en/latest/markdown/podman-system-service.1.html) serves an API compatible with Docker's:
same connection type, same settings, same precautions (access to this API allows everything the account running it can
do). The same proxy works, with the Podman socket (`/run/podman/podman.sock`, or
`$XDG_RUNTIME_DIR/podman/podman.sock` for an unprivileged account). Podman can also listen over TLS itself with a client
certificate; check that `podman system service --help` offers these options:

```sh
podman system service --time=0 --tls-cert=cert.pem --tls-key=key.pem --tls-client-ca=ca-glpi.pem tcp://192.0.2.10:8443
```

- Podman only shows the containers of the account running the service: one connection per account to inventory.
- No Swarm. Compose projects are recognised by the same labels. The containers of a pod are read one by one, without the
  technical "infra" container; the pod itself is not shown.
- The version is shown as "Podman x.y.z", without an end-of-support date. A container started without a cgroup has no
  measured usage.

## What's Up Docker connection

[What's Up Docker](https://github.com/getwud/wud) (WUD) knows the latest published version of
each image. The plugin reads this result without changing anything in WUD.

1. Import Portainer first: containers seen by WUD are linked to the imported services.
2. **Docker connections** tab: "Add a connection", choose **What's Up Docker**, enter the host
   and port (`wud.example.org`, `3000`) and, if needed, the user and password.
3. "Test the connection" (WUD version, number of watched containers). Read every hour
   (`wudimport`), or at once with "**Read now**" in **Assets > Docker Inventory > Services**, "Sources" block.

> The mapping to the WUD API follows the public WUD 8.x documentation and a fake WUD
> (`tests/mock-wud`); it remains to be validated on a real instance
> ([#2](https://github.com/parime/glpi-docker-inventory/issues/2)).

**Without WUD**, the plugin reads the tag list itself from the image's registry, read only:
**Docker Hub** without an account (at most one read per image per day, stopped as soon as a rate
limit is hit; only the names of the public images are sent) and **Harbor** through a Harbor
connection. An unknown registry, or a private one without credentials, gives a "not checked"
version, without error. To never query Docker Hub, disable the `registrycheck` automatic action.

## Traefik connection (applied routes, read on click)

The [Traefik](https://doc.traefik.io/traefik/operations/api/) API gives the configuration
**actually applied**: HTTP and TCP routes, entry points, services and middlewares, including routes
defined outside Docker labels (files, Kubernetes, Consul). The plugin reads it **read-only** and
compares it with the label routes collected at import (#72).

1. Enable the Traefik API **without** `api.insecure`: publish it through a protected router
   (`basicAuth` or `forwardAuth` middleware), for example `https://traefik.example.org`.
2. **Docker connections** tab: "Add a connection", choose **Traefik**, enter the host and port
   (without `/api`), then the `basicAuth` user and password. Without a user, the secret is sent as a token
   (`Authorization: Bearer`). The secret is encrypted and never displayed again.
3. "Test the connection" (Traefik version, number of HTTP routes). There is no automatic action:
   "**Read Traefik now**" is in **Assets > Docker Inventory > Exposure**, which also shows the routes
   read (or "Read now" in the "Sources" block of the services).

Only GET requests are sent, only under the connection address (`/api/version`, `/api/entrypoints`,
`/api/http/routers`, `/api/http/services`, `/api/http/middlewares`, `/api/tcp/routers`); redirects
are not followed and the addresses of service servers are never called. At most 100 routes are
displayed.

> The mapping follows the public Traefik 3.x documentation and a fake Traefik
> (`tests/mock-traefik`); it remains to be validated on a real instance.

## Harbor connection (versions and vulnerabilities)

1. **Docker connections** tab: "Add a connection", choose **Harbor**, enter the host
   (`harbor.example.org`), the read-only robot account and, if different, the host as
   written in the images (`registry.example.org:5000`). The connection covers the services of its
   entity and sub-entities.
2. "Test the connection" (number of visible projects). Read every hour (`registrycheck`,
   `harborimport`), or at once: "**Read now**" in the "Sources" block of the services (versions) and
   in **Assets > Docker Inventory > Harbor images and vulnerabilities**, "Harbor reading" block
   (projects, repositories, artifacts and vulnerability scan overview).

The plugin never starts a scan and changes nothing in Harbor. Pages of 100 (at most 20 pages per
list); an artifact, repository or project missing from a fully read list is "retired", never
deleted, and a list in error retires nothing. An error on one repository does not prevent reading
the others; a rate limit (429) stops the calls until the next read.

**Signatures**: read with the artifacts, without any extra right for the robot account. Depending on the
Harbor version:

| Harbor | Recognised signatures |
| --- | --- |
| before 2.5 | none: every image is "not checked" |
| 2.5 to 2.8 | cosign; without a cosign signature, a tagged image stays "not checked" (Notary v1 is not read) |
| 2.9 to 2.14 | cosign and Notation; the new cosign format (Sigstore bundle) stays "not checked" |
| 2.15 and later | cosign (both formats) and Notation |

**Vulnerability details** (optional): "**Read vulnerability details**" option of the connection, off by
default. For deployed images only, it adds the fixed version and the CVSS score of each vulnerability.

- One more right for the robot account: read "**Artifact Addition**". Without it, the reading still
  succeeds and the message tells what is missing.
- One call per image whose scan has changed, at most 25 per reading; the others follow at the next one.
  500 vulnerabilities kept per image, most severe first.
- The CVSS version is always shown. A **CVSS v4** score only appears if the report gives it; it is never
  computed from a v3 score. The [Harbor API](https://github.com/goharbor/harbor/blob/main/api/v2.0/swagger.yaml)
  has no v4 field, and the [official Trivy adapter](https://github.com/goharbor/harbor-scanner-trivy) does not
  pass it on today: most images will therefore show a v3 score. The plugin reads v4 from
  `vendor_attributes`, in the [Trivy](https://github.com/aquasecurity/trivy-db/blob/main/pkg/types/types.go) format.

**Component licenses** (optional): "**Read the SBOMs of deployed images**" option of the connection, off by
default. The plugin reads the SBOM Harbor has already generated (Harbor 2.11 and later) for deployed images, at most
25 per reading, with the same "**Artifact Addition**" right. It never asks Harbor to generate one. Limit: for a
multi-platform image, Harbor attaches the SBOM to the image of each platform, not to the index; it stays "without
SBOM". The list of licenses to watch is set in the **Docker connections** tab, **Licenses to watch** button
(`AGPL-*` by default).

The "**Fixable now**" filter of the page does not need this option: it uses the number of fixable
vulnerabilities of the scan overview.

> Written from the public Harbor 2.x API documentation and a fake Harbor (`tests/mock-harbor`);
> to be validated on a real Harbor 2.x.

## GitLab Container Registry and GHCR connections

Latest versions of the images of your GitLab projects or from GitHub, without What's Up Docker (#79): the plugin reads
the tag list of the running images, through the same API as the other registries, and fills **Image versions**.

1. **A read token**, not needed if the images are public:
   - **GitLab**: a [deploy token](https://docs.gitlab.com/user/project/deploy_tokens/), of a project or a group, with the
     `read_registry` scope only
     ([authentication](https://docs.gitlab.com/user/packages/container_registry/authenticate_with_container_registry/));
   - **GHCR**: a personal access token (classic) with the `read:packages` scope only
     ([GitHub documentation](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry)).
2. **Setup > Plugins > Docker Inventory**, **Docker connections** tab, "Add a connection", choose **GitLab Container
   Registry** or **GitHub Container Registry**.
   - GitLab: **GitLab address** (`gitlab.example.org`) and **Host in images** (`registry.example.org`, or
     `gitlab.example.org:5050`). GitLab.com: `gitlab.com` and `registry.gitlab.com`.
   - GHCR: `ghcr.io`, or `containers.` followed by the name of your GitHub Enterprise.
   - **User** (deploy token name, or GitHub account) and **token**, encrypted and never displayed again.
3. "**Test the connection**". Read every hour (`registrycheck`), or at once with "**Read now**" in **Assets > Docker
   Inventory > Services**.

- The account is only sent to GitLab (or GHCR), which issues a short-lived read token; it is never sent to the registry
  itself, nor to any server other than the address entered.
- Nothing is read from `ghcr.io` or GitLab.com until a connection is declared, even for a public image.
- Not read, because these registries do not give them through this API or require a much broader token: publication
  dates, vulnerabilities, signatures, digest of the latest version.
- An image with more than 10,000 tags is not compared: the list would be incomplete, and the latest version wrong.

## Kubernetes connection

For applications running on a Kubernetes cluster (without Portainer); one connection per cluster.

1. **In the cluster**, create the service account and its read-only ClusterRole:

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
  # Rights review (Access and activity): roles, bindings and service accounts, read only.
  - apiGroups: [""]
    resources: ["serviceaccounts"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["clusterroles", "clusterrolebindings", "roles", "rolebindings"]
    verbs: ["get", "list", "watch"]
  # Trivy Operator reports (Imported scans), read only; harmless if the operator is absent.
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

   Then get the token, the CA certificate and the API address, and check that the account cannot
   change anything (the last command must answer `no`):

```sh
kubectl apply -f glpi-inventaire-lecture.yaml
kubectl -n glpi-inventaire get secret glpi-lecture-jeton -o jsonpath='{.data.token}' | base64 -d
kubectl -n glpi-inventaire get secret glpi-lecture-jeton -o jsonpath='{.data.ca\.crt}' | base64 -d
kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}'
kubectl auth can-i create deployments -A --as=system:serviceaccount:glpi-inventaire:glpi-lecture
```

2. **Docker connections** tab: "Add a connection", choose **Kubernetes**, enter the API host and port
   (`k8s.example.org`, `6443`, always over HTTPS), the token and, if the cluster has its own
   authority, the content of `ca.crt`. The `kube-system`, `kube-public` and `kube-node-lease`
   namespaces are ignored by default (editable list, `*` accepted: `cattle-*`).
3. "**Test the connection**" shows the cluster version and the number of visible namespaces, or a
   warning naming the resources that cannot be read.
4. Import every hour (`kubernetesimport`), or at once with "**Read now**" in **Assets > Docker Inventory > Services**, "Sources" block. Each namespace with workloads becomes an
   Appliance, each container of a Deployment, StatefulSet, DaemonSet or CronJob a Service record;
   nodes are linked to computers by name or IP address.

Known limits: init containers, standalone Jobs and pods without a controller are not inventoried;
no "watch" is opened, each import is a one-off read.

**Cluster rights review** (**Access and activity** sub-page, "Read rights now"): no extra setting,
the Kubernetes connection is used as is; the ClusterRole above also reads, read only, roles, role
bindings and service accounts ([RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)).
Secrets are never read: long-lived tokens are seen through the `secrets` field of service accounts
([service accounts](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/)).
For an account created before this version, add the last two rules to the ClusterRole; otherwise the
**Access and activity** page names the refused lists (`clusterroles`, `rolebindings`...) instead of
failing. Check:

```bash
kubectl auth can-i list clusterrolebindings --as=system:serviceaccount:glpi-inventaire:glpi-lecture   # yes
kubectl auth can-i list secrets -A --as=system:serviceaccount:glpi-inventaire:glpi-lecture            # no
```

**Rancher.** No connection of its own: [Rancher relays the API of each
cluster](https://ranchermanager.docs.rancher.com/reference-guides/rancher-manager-architecture/communicating-with-downstream-user-clusters) under `/k8s/clusters/<identifier>`. Create
the read-only service account in the cluster, then declare a Kubernetes connection, at the direct address of the
cluster API or, through Rancher, with that path as the **base path** (token: one that Rancher accepts for this cluster).
Rancher's own API would only add its internal organisation (projects, templates), no additional service, image or
version.

### Helm releases

**Helm releases** card of **Assets > Docker Inventory > Image versions**: release, namespace, chart,
deployed version, application version. **No extra right**: the plugin reads the labels of the objects
the import already reads.

**Why not the Helm Secrets?** Helm stores its releases in cluster Secrets
([storage](https://helm.sh/docs/topics/advanced/)), together with the deployment
values, hence sometimes passwords. Kubernetes cannot grant access to those Secrets only, by type:
reading all of them would have to be allowed. The plugin therefore never reads them, not even as an
option, and the **revision** is shown as "Not available". Used instead:

- the `app.kubernetes.io/managed-by: Helm` label and the `meta.helm.sh/release-name` and
  `meta.helm.sh/release-namespace` annotations, set by Helm itself
  ([documentation](https://helm.sh/docs/topics/advanced/));
- the `helm.sh/chart` and `app.kubernetes.io/version` labels,
  [recommended to chart authors](https://helm.sh/docs/chart_best_practices/labels/): a chart that does
  not set them is shown without a version.

**Compare with published versions (optional, off by default)**: in the Kubernetes connection, **Helm
chart repositories** field, one HTTPS address per line, 10 at most (the one given to `helm repo add`).

- One GET of `index.yaml` ([format](https://helm.sh/docs/topics/chart_repository/)) per repository,
  once a day or when a deployed version changes; no release name, chart name or version is sent.
  At most 20 MiB and 30 seconds.
- The certificate must be trusted by the system authorities: the cluster CA certificate is not used
  here. Redirects are not followed: enter the final address.
- Internal repository: see the private networks section below, `HelmContext` context.
- Labels do not tell which repository a chart comes from: the comparison uses the first repository of
  the list that publishes the deployed version; otherwise the gap stays "Not checked".

Limits: one row per chart (a subchart has its own); a release without workload, service, ingress or
network policy is not seen; password-protected repositories and OCI registries (no `index.yaml`) are
not read. When a cluster list could not be read, releases not seen again are kept with their old date.

### Network policies and Pod Security per namespace

On every import, with nothing to enable: the plugin reads, read only, the
[NetworkPolicies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
(`networking.k8s.io/v1`) and the namespace labels
[`pod-security.kubernetes.io/{enforce,audit,warn}`](https://kubernetes.io/docs/concepts/security/pod-security-admission/).
Nothing is created or changed in the cluster.

**One more right**: `list` on `networkpolicies` (group `networking.k8s.io`), already in the
ClusterRole above. For an account created before this version, add `networkpolicies` to the
`ingresses` rule. Without it the import goes on, with a warning, and the namespace state is
**Not read** (never "no policy"). Check:

```bash
kubectl auth can-i list networkpolicies -A --as=system:serviceaccount:glpi-inventaire:glpi-lecture   # yes
```

- **Where to read**: **Assets > Docker inventory > Risky configuration**, "Kubernetes namespaces"
  block (number of policies, default deny for ingress and egress, Pod Security levels, uncovered
  workloads).
- **Findings** (per service, with dated exceptions): namespace without network policy,
  unrestricted incoming traffic, unrestricted outgoing traffic, Pod Security not enforced. Their
  severity is set in **Setup > Plugins > Docker inventory**, "Severity of namespace findings" button.
- **Risk combination**: exposed service in a namespace without network policy.
- **Limits**: the effect of a NetworkPolicy depends on the
  [cluster network plugin](https://kubernetes.io/docs/concepts/services-networking/network-policies/#prerequisites),
  which the plugin does not check. Coverage is computed on the pod template labels (not on those
  controllers add to pods); the behaviour for `hostNetwork` pods is not defined by Kubernetes. A
  default Pod Security level set in the API server configuration cannot be read: "No level enforced
  by label" does not rule it out. Policies specific to a network plugin (Cilium, Calico...) are not
  read.

**Trivy Operator reports** (**Imported scans** sub-page, "Trivy Operator reports" block, "Read
now"): if [Trivy Operator](https://aquasecurity.github.io/trivy-operator/latest/) already runs in
the cluster, the plugin reads its reports through the Kubernetes API, read only, without starting or
changing anything there. No extra access setting: the Kubernetes connection is used as is, with the
last rule of the ClusterRole above. Resources read (group `aquasecurity.github.io/v1alpha1`,
[CRD documentation](https://aquasecurity.github.io/trivy-operator/latest/docs/crds/)):

- [VulnerabilityReport](https://aquasecurity.github.io/trivy-operator/latest/docs/crds/vulnerability-report/):
  one imported scan per image, tag and digest (the most recent one when several workloads use the
  same image), in the connection's entity, like an uploaded report: same severities, same CISA KEV
  and EPSS badges, same link to services. The scan of an image that no longer has a report is
  removed at the next read (only when the list was read completely). A manually uploaded report is
  never removed by this read;
- [ConfigAuditReport](https://aquasecurity.github.io/trivy-operator/latest/docs/crds/configaudit-report/),
  [ExposedSecretReport](https://aquasecurity.github.io/trivy-operator/latest/docs/crds/exposedsecret-report/) and
  [RbacAssessmentReport](https://aquasecurity.github.io/trivy-operator/latest/docs/crds/rbacassessment-report/):
  counters by severity (`report.summary` field) and the ten most affected resources, shown under the
  cluster. The content of the secrets found (`report.secrets[].match`) is never read nor kept.

Connection option **Also read Trivy Operator reports** (off by default): the read follows each
automatic import (`kubernetesimport`). Cluster without Trivy Operator: the page says so (resource
missing, 404); refused report (403): the page names the resource to add to the ClusterRole. Check:

```bash
kubectl get vulnerabilityreports -A                      # reports present
kubectl auth can-i list vulnerabilityreports.aquasecurity.github.io -A \
  --as=system:serviceaccount:glpi-inventaire:glpi-lecture                                      # yes
```

## "GLPI agent inventory" source (no connection)

For isolated Docker hosts, without Portainer, Kubernetes or WUD, already inventoried by the GLPI
agent. The agent (`Virtualization::Docker` module) sends each container of `docker ps -a` as a
virtual machine of type `docker`; GLPI core stores it in the computer's **Virtualization** tab
(table `glpi_itemvirtualmachines`, GLPI 11 and 12). The plugin reads these rows: no address, no
account, no outgoing call, nothing is changed in the GLPI inventory.

1. **Administration > Inventory**: the "Import virtual machines" option must be enabled (the
   default). Otherwise the core records no container, and the plugin retires nothing.
2. **Setup > Plugins > Docker Inventory**, **Docker connections** tab: "Add a connection", choose
   **GLPI agent inventory**; a name and an entity, "Add". Only computers of this entity and its sub-entities are read.
3. Read every hour (`agentimport`), or at once with "**Read now**" in **Assets > Docker Inventory >
   Services**, "Sources" block. "Test the connection", at the top of its page, gives the number
   of containers and computers found.

What the read gives:

- each computer running containers becomes a standalone Docker host linked to that computer
  ("Node services" tab); each container, a service record (standalone container), with its state
  (running or stopped);
- a container is identified by its host and name: recreated under the same name (new Docker
  identifier), it stays the same item;
- a container already known from another source (Portainer...) on the same computer, by its
  identifier, name or Swarm task, is not created twice;
- the core deletes a container only after a full inventory of its host: it is then marked
  "retired", never deleted, and becomes active again if it reappears.

Check, never applied by the plugin: with the "Create computer for virtual machines" option, each
container may become a computer, which distorts the inventory and licences. These computers (UUID
equal to a container identifier) are listed under the connection, with the native rule that avoids
it: **Administration > Rules > Rules for import and link equipments**, at the top, criteria "Item
type is Computer" and "Virtual machine type is docker", action "Refuse import". Containers stay in
their host's Virtualization tab, hence in the plugin.

Limits: GLPI core does not keep the image sent by the agent. These services have no image, tag or
digest: no version, vulnerability or ticket tracking. For this tracking, add Portainer (or the
direct Docker API, #79): its containers replace the agent's on the same host.

## Proxmox VE connection (LXC containers)

The plugin reads the **LXC** containers of a
[Proxmox VE](https://pve.proxmox.com/pve-docs/api-viewer/) node or cluster, **read-only**. Virtual
machines and the hosts themselves are not tracked here.

1. Create an account and a token with the **PVEAuditor** role (read-only), on a cluster node. A
   separated token (`-privsep 1`) only has the rights that both the account **and** the token have:

   ```sh
   pveum user add glpi@pve
   pveum user token add glpi@pve inventaire -privsep 1
   pveum acl modify /vms -user glpi@pve -role PVEAuditor
   pveum acl modify /vms -token 'glpi@pve!inventaire' -role PVEAuditor
   pveum acl modify /storage -user glpi@pve -role PVEAuditor
   pveum acl modify /storage -token 'glpi@pve!inventaire' -role PVEAuditor
   ```

   `/storage` is only used to read the list of container templates.
2. **Docker connections** tab: "Add a connection", choose **Proxmox VE**, enter a cluster node (port
   8006, HTTPS only), the token identifier (`glpi@pve!inventaire`) and its secret, encrypted and never
   displayed again. Another address requires entering the secret again.
3. Original Proxmox VE certificate: paste `/etc/pve/pve-root-ca.pem` into "Cluster CA certificate". The
   certificate is always verified.
4. "Test the connection" (version, nodes, visible containers). Read every hour (`proxmoximport`), or at
   once with "**Read now**" in **Assets > Docker Inventory > Services**, "Sources" block.

What the reading gives:

- each container becomes a service record (**LXC container** kind): node, state, resources, IP
  addresses, tags, network bridges. Moved to another node, it stays the same item;
- it is linked to the GLPI computer with the same name, otherwise the same IP address, if there is only
  one. The **Missing from GLPI** button, above the list of services, gives the others;
- risky settings in **Risky configuration**: privileged container, mounted host directory, nesting,
  automatic start of a container seen stopped for 30 days;
- end of support of systems and templates in **Image end of support**. Proxmox VE does not give the
  system version: it comes from the linked GLPI computer, otherwise it stays "unknown";
- with GRC Manager, the last known backup of the linked computer is on the record.

Proxmox VE only lists the containers the token can read, without reporting the others. An offline node
or a lost right therefore retires no container: a missing container is read again on its own, and marked
"retired" only if Proxmox VE no longer knows it. Container notes and environment variables are neither
stored nor displayed.

> The reading follows the official Proxmox VE 9 documentation and a fake server
> (`tests/mock-proxmox`); it remains to be validated on a real instance.

## Falco connection (runtime alerts)

[Falco](https://falco.org/docs/) reports abnormal behaviour while containers run: a shell opened, a sensitive file
read, an unexpected connection. The plugin reads these alerts and receives none: no entry point is opened in GLPI.

The only possible source is [Falcosidekick-UI](https://github.com/falcosecurity/falcosidekick-ui), the web interface
that keeps Falco alerts and serves them through an API. Falco itself has no read API; its output file and the Redis
database of the interface are not read.

1. Install [Falcosidekick](https://github.com/falcosecurity/falcosidekick) with its web interface, if not already
   done. Default port: 2802.
2. **Docker connections** tab: "Add a connection", choose **Falco**, enter the address, user and password
   (`FALCOSIDEKICK_UI_USER`).
3. Set the **minimum priority** ("Warning" by default), the **retention** (30 days, 365 at most) and, if you want,
   the priority from which to **suggest a ticket** (never by default).
4. "Test the connection". Read every hour (`falcoimport`), or at once with "**Read now**" in **Assets > Docker
   Inventory > Exposure > Runtime alerts**.

- **Account.** Falcosidekick-UI has a single user, without a read-only role. The plugin only sends `GET` requests;
  put the interface behind an HTTPS proxy that only accepts this method from GLPI if you want to enforce it.
- **Volume.** At most 10,000 alerts per reading, latest first, and 5,000 grouped alerts kept per connection. Beyond
  that the reading is "partial": raise the minimum priority.
- **Duration.** Falcosidekick-UI deletes its alerts according to its own setting: an alert deleted before the next
  reading is never seen.
- **Secrets.** Alert texts and command lines may contain a password: they are ignored when reading and never stored.
  Details stay in Falcosidekick-UI.

> Written from the public documentation and code of Falco and Falcosidekick-UI 2.3, and a fake server
> (`tests/mock-falco`); to be validated on a real instance.

## Managed registries

**Setup > Plugins > Docker Inventory**, **Managed registries** tab: list of the hosts images must
come from (`registry.example.org:5000`, `docker.io` for Docker Hub). Empty list: the hosts of the
Harbor connections. A deployed image coming from elsewhere is flagged **"Outside managed
registry"** to technicians and security officers. This is the list of allowed registries: it blocks no
deployment.

## Image end of support

**Disabled by default: no outgoing call until the source is enabled.** **End-of-support mappings**
tab of the setup page:

1. Tick "**Read lifecycles (end of support)**", choose the "end of support soon" threshold (90 days
   by default), "Save".
2. Wait for the daily `lifecyclecheck` automatic action, or "**Update now**" in **Assets > Docker
   Inventory > Image end of support**. Only the product
   name (`postgresql`, `nodejs`...) is sent to [endoflife.date](https://endoflife.date), at most
   once a day per product.
3. Check the **image → product mapping**: 33 common official images are provided, editable. Images
   in use without a mapping are listed with "**Add a mapping**". The product is never guessed:
   without a mapping, "Support unknown".

**Image age** (same form): "**Flag an image not rebuilt for (days)**", 90 by default, 0 to never
flag. Local computation, no outgoing request, active even when the lifecycle source is disabled:
the build date is the one the imports already collect (WUD, standalone Docker hosts read through
Portainer, Harbor artifacts). Without a known date, the age stays unknown, never guessed.

## Platform: versions and removed APIs

The **Image end of support** sub-page also shows the platform itself, with no extra request to your
servers:

- versions of the Kubernetes server, kubelets and node runtime, and Docker Engine version of Swarm
  nodes and hosts read through Portainer. End-of-support dates require the lifecycle source
  (products `kubernetes`, `containerd`, `docker-engine`; no schedule for CRI-O). A distribution
  version (`+k3s1`, `-eks-...`, `-gke....`) is compared with the upstream schedule, with a warning:
  the vendor may have its own;
- **version skew** according to the
  [official policy](https://kubernetes.io/releases/version-skew-policy/): the kubelet is never newer
  than the server and is at most three minor versions older (two before 1.25);
- **removed APIs** according to the
  [official guide](https://kubernetes.io/docs/reference/using-api/deprecation-guide/), for
  Deployments, StatefulSets, DaemonSets, ReplicaSets, CronJobs and Ingresses: `apiVersion` of the
  last manifest applied by `kubectl` or of a field manager (`managedFields`). Detection is partial:
  a manifest never applied to the cluster is not visible.

The server version and the objects to migrate appear at the first import after the update. On a
computer linked to a node, the "Node services" tab shows the end of support of its versions. With
the **end-of-support tickets** of the connection (and the source enabled), one ticket per connection
reports the platform, then follow-ups.

## Known exploitation (CISA KEV, EPSS)

**Nothing is downloaded at installation.** **Known exploitation** tab of the setup page:

1. Choose whether to "**Also download the EPSS scores (optional)**" and the "high EPSS" threshold
   (10% by default), "Save".
2. "**Download now**", in **Assets > Docker Inventory > Imported scans**, "KEV and EPSS catalogues"
   block: the plugin reads the complete public files, from a fixed address, without
   sending anything (no CVE, image or host). CISA KEV catalog (`known_exploited_vulnerabilities.json`,
   about 1 MB) and, if selected, the day's EPSS scores (`epss_scores-current.csv.gz`, a few MB). The
   files are kept in `files/_plugins/dockerinventory/exploits`; scans imported later are enriched
   without a new download.
3. Daily update: enable the `exploitsignals` automatic action (disabled by default).
4. **Offline mode**: download the same file on another computer, then upload it in "Offline mode"
   (KEV JSON, EPSS CSV compressed or not, 64 MB at most).

The **Loaded catalogs** table gives, for each catalog, the date, the origin (download or uploaded file),
the number of CVEs and the last error; a source failure keeps the data already cached.

The same tab holds the **risk combinations** setting ("Exposure taken into account"): only services
exposed to the Internet (probable), by default, or also ports published on all host addresses. The
result is shown in **Assets > Docker Inventory > Exposure** (see the security officer guide).

## TLS certificates of entry routes

**TLS certificates** tab of the configuration page: alert delay before expiry (30 days by default,
from 1 to 365). For each HTTPS route with a host name (Traefik route with TLS, ingress whose host is
listed in `spec.tls`), the plugin opens a TLS connection on port 443 of that host, reads the
certificate the server presents to any client, then closes it: no HTTP request, no credentials,
nothing is renewed. The GLPI server must be able to reach these hosts.

- Read on click: **Assets > Docker Inventory > Exposure**, "**Read certificates now**" (GLPI
  **Setup** right, update), services of the active entities.
- Daily reading and reminder: `certificatecheck` automatic action, **disabled at installation** (it
  connects to the route hosts).
- Reminder: **TLS certificate expiring soon** notification, created at installation for the profiles
  that can update the GLPI setup, adjustable in **Setup > Notifications**; a recipient only gets it
  if they can read the services in the certificate's entity.

Neither the Traefik API nor Kubernetes secrets are read for this: the Traefik API does not expose
certificates, and a TLS secret holds the private key.

## Message when a connection stops answering

At the first failed read of an active connection, the **Docker connection could not be read** notification gives its
name, the reason, the date of the last successful read and the link to its form (never the platform address).

- **Once per outage**: no other message while the connection keeps failing. After a successful read, even a partial
  one, the next failure sends a message again.
- **Recipients**: set at installation (profiles that can update the GLPI setup), adjustable in **Setup >
  Notifications**. An account only gets the message if it can open the connection.
- GLPI e-mail notifications must be active; to receive nothing, disable this one.

## Health score

Each active service gets a grade from A to F, and each appliance the grade of its lowest-rated
service. Grades are shown in **Assets > Docker Inventory > Services**, on the service form and in the
**Services** tab of appliances. The calculation is local, done at each display from what the plugin
has already collected: no external call, no action on the platforms.

**Rule.** The score is the share of the weights kept, out of 100, counting known criteria only:

`score = 100 × (1 - sum of lost weights / sum of the weights of known criteria)`

| Criterion | Default weight | Share of the weight lost |
| --- | --- | --- |
| Vulnerabilities | 40 | actively exploited (CISA KEV) or critical 100%, high 70%, medium 25%, low 10% |
| End of support | 25 | reached 100%, close 40% |
| Version gap | 15 | major 100%, minor 50%, patch or digest only 25% |
| Registry | 10 | outside managed registry 100% |
| Image tag | 10 | `latest` 100%, other tag without a version number 50% |
| Runtime alerts (Falco) | 0 (ignored) | over 7 days: emergency, alert or critical 100%, error 70%, warning 40%, notice 10% |

Why these weights: a known vulnerability is an immediate risk; an image without support will get no
more fixes; version lag, registry and tag mostly tell whether the estate is under control.

| Grade | A | B | C | D | E | F |
| --- | --- | --- | --- | --- | --- | --- |
| Default minimum score | 95 | 80 | 65 | 50 | 35 | 0 |

With every criterion known, an unsupported image alone gives C (75), a critical vulnerability alone D
(60), both E (35).

**Missing data.** A criterion without data is neither good nor bad: it is left out and the form says
so. If known criteria weigh less than half of the total (adjustable), the service is "**Not rated**",
never A. A vulnerability scan older than 30 days only counts if it shows a high, critical or exploited
vulnerability. To rate most services: import scans or connect Harbor, and enable the end-of-support
source.

**Grade limited to B.** Without a vulnerability scan, or when the latest one is too old to count, the
grade is B at best: an image never scanned is not an image without vulnerabilities. The numeric score
does not change, and the form tells why and what to do (import a scan or read Harbor). The limit does
not apply when the weight of the Vulnerabilities criterion is 0.

**Appliance.** It has the grade of its lowest-rated active service, including the limit to B. It only gets an A if all its active
services are rated; otherwise it is "Not rated". Only services the logged-in person can read count: two
people with different rights may therefore see two grades.

**Settings.** **Score** tab of the configuration page: weights (0 to ignore a criterion), minimum score
of each grade, minimum share of known criteria, restore default values.

The **Health score** column is added once to the default display of the list; someone with a personal
view adds it with the wrench of the list. As the grade is calculated for each person, it can neither
sort nor filter the list: the block above gives the number of services per grade and the five
lowest-rated ones.

## Drift and environments

**Declared stack and services in place.** Nothing to enable: at each import, the plugin reads the file of
each Swarm or Compose stack from Portainer (`GET /api/stacks/{id}/file`) and compares it with what is
running. The connection account must have access to the stack; otherwise its services are "Not checked".

- Compared: image, tag, digest if the file gives one, wanted and running replicas.
- Variables (`${TAG:-1.2}`): replaced with those of the stack in Portainer. A variable without a known
  value gives "Not checked".
- Cannot be checked: stack deployed outside Portainer, stack made of several files, locally built image,
  inherited value (`extends`), stopped container without automatic restart (finished job or stop),
  Kubernetes, GLPI agent inventory.
- With a moving tag (`latest`), the same tag does not prove the same image: declare a digest.

The file may contain secrets: it stays in memory while it is read. Only image, tag, digest, replicas and
the names of missing services are stored; nothing else is displayed or logged.

**Environments.** To compare an application between production and staging, the plugin looks for the
environment of each service, in this order:

1. a Docker label of the service (`environment`, `env`, `deployment.environment.name`,
   `deployment.environment`; adjustable list, applied at the next import);
2. the first matching rule, for example `*-staging = Staging`, compared with the name of the stack, of the
   Portainer environment and of the connection; a rule also renames a label (`prod = Production`);
3. the environment of the GLPI appliance.

Rules are entered in **Setup > Plugins > Docker Inventory > Docker connections**, **Environments** button;
the table at the bottom shows the environment found for each stack. Two stacks are the same application if
they are in the same entity and have the same name once the environment is removed (`shop-prod` and
`shop-staging`).

## Sizing: reserved and used resources

At each import, the plugin reads the processor and memory reservations and limits of each service. With the
"**Measure usage**" option of the connection (off by default), it compares them with what is used. This is a
**report**: nothing is changed in the cluster or on the hosts.

| Connection | What is read | Requirements |
| --- | --- | --- |
| Kubernetes | the pod list of the [metrics.k8s.io API](https://kubernetes.io/docs/tasks/debug/debug-cluster/resource-metrics-pipeline/), one call per import | metrics-server in the cluster, and the rule below |
| Portainer, standalone Docker host | the [statistics](https://docs.docker.com/reference/api/engine/version/v1.47/) of each running container | no extra right; at most 15 seconds and 200 containers per import, the others at the next one |
| Portainer, Swarm | reservations and limits only | usage not measured: Docker only gives it node by node |

Rule to add to the ClusterRole of the [Kubernetes connection](#kubernetes-connection), then check:

```yaml
  - apiGroups: ["metrics.k8s.io"]
    resources: ["pods"]
    verbs: ["get", "list"]
```

```bash
kubectl top pods -A                                                                                   # metrics-server answers
kubectl auth can-i list pods.metrics.k8s.io -A --as=system:serviceaccount:glpi-inventaire:glpi-lecture   # yes
```

If metrics-server is missing or down, or if the right is missing, the import still succeeds and its message
tells why nothing was measured.

**What is kept**: one summary per service and per day (number of measurements, average, maximum), 14 days.
Two measurements of a service are at least 10 minutes apart. Turning the option off erases the history.

**How the finding is made**: the measured maximum of the busiest instance is compared with the reservation,
otherwise with the limit. Thresholds in **Setup > Plugins > Docker Inventory > Docker connections**,
**Sizing** button:

| Setting | Default | Effect |
| --- | --- | --- |
| Oversizing threshold | 50% | "Oversized" if the maximum stays below this share of the reservation |
| Minimum number of measurements | 48 | below it, "Not enough measurements" |
| Minimum duration | 7 days | below it, "Not enough measurements" |

A gap below 0.05 core and 64 MiB is not reported. A measurement is a snapshot: a peak between two imports is
not seen. Check a busy period (payroll, closing) before lowering a reservation.

> Checked with a fake cluster and a fake Portainer (`tests/mock-kubernetes`, `tests/mock-portainer`) built
> from these documentations.

## Update, end-of-support and vulnerability tickets

**Disabled by default.** They are set on the **Portainer** or **Kubernetes** connection of the
services, in the folding section "**Automatically created tickets**": "Update tickets", "End-of-support tickets" and
"Vulnerability tickets":

| Ticket | Setting | Trigger |
| --- | --- | --- |
| Update | "Create update tickets" and the threshold (major only, minor or major, any gap) | Reading WUD or the registries |
| End of support | "Create end-of-support tickets" and the delay (90 days by default) | Reading the lifecycles |
| Vulnerability | "Create vulnerability tickets" and the threshold (critical, or critical and high) | Reading Harbor |
| Plaintext secret | Same settings, "critical and high" threshold, and the "Report plaintext secrets in variables" option of the connection | Portainer or Kubernetes import |

Category, **group in charge of the ticket** and **ticket template** are shared by all four. A
single ticket per service, followups when the situation changes, never a duplicate nor a change of
status, priority or assignment. Details, from the technician's side, are in the
[technician guide](technician.md#tickets).

## Periodic e-mail digest

**Periodic digest** button of the **Docker connections** tab. One message per entity, instead of one
ticket per service, with the sections you choose: new critical and high vulnerabilities, available major
versions, ends of support, retired services. **Disabled by default.**

1. **See the preview** shows what would be sent now for your active entities; nothing is sent.
2. Choose the frequency (day, week, month) and the sections, then tick **Send the digest**.
3. In **Setup > Notifications**, check that e-mail notifications are active and choose the recipients of
   "Periodic container digest" (at installation: the profiles that can update the GLPI setup). The
   template can be changed there too.

- **Rights**: an account only gets the digest of an entity if it can read the services there, whatever
  the target. An address without a GLPI account gets nothing.
- **Content**: the first digest describes the current state; the next ones only what has not been
  announced yet. No news, no message. Running the task again sends no duplicate.
- **Vulnerabilities**: one by one with the imported image scan; otherwise the Harbor counts, announced
  when they rise.
- **Delivery**: through GLPI mail only. If notifications are disabled, nothing counts as announced: the
  digest is sent once they are active.

## Rights of GLPI users

- **Administration > Profiles**, **Docker Inventory** tab: **Read** right on container services.
  It gives access to **Assets > Docker Inventory** and its sub-pages, to the tabs of
  appliances and computers, and to the evidence read by GRC Manager.
- Same tab, **Configuration exceptions** row: **Record an exception** (accept a configuration
  finding with a reason and an end date) and **Delete an exception**. Granted at installation to the
  profiles that can update the GLPI setup; give them to the security officer.
- Same tab, **Volume backups** row: **Declare a backup** (state what backs up a volume and the date
  of the last check) and **Delete a backup declaration**. Granted at installation to the profiles
  that can update the GLPI setup.
- Connections, managed registries and end-of-support settings require the GLPI **Setup** right,
  update.
- Everything is filtered on the user's active entities.

## Automatic actions

**Setup > Automatic actions**:

| Action | Frequency | Role |
| --- | --- | --- |
| `portainerimport` | every hour | Portainer import |
| `dockerimport` | every hour | Import of Docker engines reached directly |
| `kubernetesimport` | every hour | Kubernetes import |
| `agentimport` | every hour | Containers already inventoried by the GLPI agent (GLPI database only) |
| `proxmoximport` | every hour | Proxmox VE LXC containers |
| `falcoimport` | every hour | Falco runtime alerts |
| `wudimport` | every hour | WUD read |
| `registrycheck` | every hour | Versions from Docker Hub, Harbor, GitLab and GHCR (without WUD) |
| `harborimport` | every hour | Harbor projects, artifacts and vulnerabilities |
| `lifecyclecheck` | once a day | End of support (if enabled) |
| `exploitsignals` | once a day | CISA KEV catalog and EPSS scores (disabled by default) |
| `hardeningexpiry` | once a day | Reminder of configuration exceptions expiring within 30 days (notification) |
| `certificatecheck` | once a day | TLS certificates of HTTPS routes and reminder before expiry (disabled by default) |
| `servicedigest` | once a day | Periodic digest (notification), no effect until it is enabled and the period has elapsed |

## Plugin data backup

The plugin backs up its data before changing or deleting it: an uninstallation by mistake or an
update that fails halfway does not cost the data. Component shared by all our plugins
(`glpi-plugin-template`).

**What is saved**: all the plugin tables (structure and rows: connections, services, versions,
exceptions, imported scans...), its settings (**Setup > Plugins > Docker Inventory**) and its rights
in each profile. Appliances and tickets created by the plugin are GLPI objects: uninstalling does
not delete them, so they are not in the backup. Neither are the automatic action settings: the GLPI
core removes them before calling the plugin, and reinstalling creates them again with their default
values.

**When**:

- **before uninstalling**: full export. If the export fails (disk full, directory not writable),
  the uninstallation stops with a message, **nothing is deleted** and the plugin stays installed;
- **before each update**: copy `pre-update-<version>.jsonl.gz`. It is **never overwritten**: if
  the update fails and is run again, the copy keeps the state from before the first attempt. If
  the copy fails, the update is not run;
- **on demand**: `plugins:dockerinventory:backup:create`.

**Where**: `files/_plugins/dockerinventory/backups/` (under the GLPI files directory, outside the
web root), readable by the web server account only. No GLPI page lists or downloads these files:
everything goes through the server console.

**Restore** (console, in the GLPI directory, with the web server account):

```sh
php bin/console plugins:dockerinventory:backup:list                        # backups present
php bin/console plugins:dockerinventory:backup:restore <file>              # simulation: nothing written
php bin/console plugins:dockerinventory:backup:restore <file> --apply      # restore
php bin/console plugins:dockerinventory:backup:rollback [--apply]          # copy from before the last update
```

- After an uninstallation, **reinstall and enable the plugin first** (the commands only exist for
  an enabled plugin), then restore the `uninstall-<date>-<time>.jsonl.gz` file.
- The simulation shows, table by table, the number of rows in the backup and the number of current
  rows they would replace. With `--apply`, the replaced state is saved first
  (`pre-restore-<date>-<time>.jsonl.gz`).
- `backup:list` shows the **data version** of each backup and, for a copy from before an update,
  the version the update was going **to** ("Before update to" column). Data version "Unknown": copy
  taken before the plugin recorded it (update from a version without backups).
- Data older than the installed plugin (or a copy from before an update whose data version is
  unknown) puts the plugin back to **to be updated**: run its update (**Setup > Plugins**) to replay the migration, then enable it.
  Data from a newer version is refused.
- The files are signed with the GLPI encryption key (`config/glpicrypt.key`): a file that was
  modified, truncated or made by another GLPI instance is refused before anything is written. To
  restore on another server, the same key is needed.

**If the plugin no longer enables after a failed update**: GLPI only loads the commands of an
enabled plugin. To run the rollback, put the plugin back to the "enabled" state for the version of
its files (version shown in **Setup > Plugins**), on a backed-up database:

```sql
UPDATE glpi_plugins SET state = 1, version = '<version of the files>' WHERE directory = 'dockerinventory';
```

then `php bin/console plugins:dockerinventory:backup:rollback` (simulation) and
`php bin/console plugins:dockerinventory:backup:rollback --apply`. The plugin goes back to "to be
updated"; fix the cause of the failure, then run the update again.

**Secrets**: the API key or password of the connections, encrypted with the GLPI key, stay
encrypted in the backup; on restore, they are read with that same key. A value whose name suggests
a secret without being encrypted is not copied. The names of the Docker secrets of a service, the
number of API tokens of a Portainer user and their last use are kept: they are not secrets.

**Personal data, retention**: a backup holds the plugin data, including user names (Portainer,
Kubernetes) and GLPI accounts. Handle these files like the GLPI database: restricted access, entry
in the record of processing activities, retention period from your policy. The plugin never deletes
a backup: remove the ones you no longer need by hand.

## Addresses allowed by GLPI 11 (GLPI_SERVERSIDE_URL_ALLOWLIST)

Under GLPI 11, every outgoing call of the plugin (Portainer, Kubernetes, WUD, Traefik, Harbor,
registries, end of life, KEV and EPSS catalogs, plugin version) follows the GLPI list of allowed
addresses, the `GLPI_SERVERSIDE_URL_ALLOWLIST` constant of `config/local_define.php`, like the core
webhooks, RSS feeds and external calendars. The scheme, host, path and query are checked; the port
and credentials are not, so that existing connections on an explicit port (Portainer on 9443,
Kubernetes API on 6443) keep working. A refused address is refused before any connection, with the
message "Address refused by GLPI: its scheme or host is not in the GLPI_SERVERSIDE_URL_ALLOWLIST
list…" (connection test, import, automatic action log). This check comes on top of the others
(HTTPS, credentials, private networks) and never replaces them. Redirects are never followed.

To restrict the reachable servers, redefine the constant in `config/local_define.php` (same folder
rules as below). It replaces the default list, so copy the default expression back (from
`src/Glpi/Application/SystemConfigurator.php` in GLPI) if RSS feeds or webhooks must stay open.
Write the expressions without a port:

```php
define('GLPI_SERVERSIDE_URL_ALLOWLIST', [
    // Allowed servers (fictitious addresses), any port.
    '#^https://portainer\.example\.test(/.*)?$#',
    '#^https://k8s\.example\.test(/.*)?$#',
]);
```

GLPI 12 removed this constant: only the private network rule below applies.

## Private networks under GLPI 12, mirrors

GLPI 12 refuses calls to a private address by default. To allow them for these sources only, add
the relevant contexts to `config/local_define.php`. GLPI reads this file from the `config/` folder
of its installation (for instance `/var/www/glpi/config/local_define.php`), for web pages as well as
the command line and automatic actions, and not from the folder set by `GLPI_CONFIG_DIR` (unless
the distribution package provides for it in `inc/downstream.php`). If in doubt, put the file in the
`config/` folder of GLPI, even if the configuration is stored elsewhere (`/etc/glpi`). GLPI automated
tests (`TU_USER` constant) do not read it.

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

Mirrors: `PLUGIN_DOCKERINVENTORY_DOCKER_HUB_URL` (Docker Hub) and
`PLUGIN_DOCKERINVENTORY_LIFECYCLE_URL` (endoflife.date, template with `{product}`),
`PLUGIN_DOCKERINVENTORY_KEV_URL` and `PLUGIN_DOCKERINVENTORY_EPSS_URL` (CISA KEV catalog, EPSS
scores), in the same file.
