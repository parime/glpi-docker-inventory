# Security officer and auditor guide

[🇫🇷 Français](../securite.md) · [Back to the README](../../README.en.md)

For the person who must prove that containerised applications are inventoried, up to date, not
vulnerable and built from controlled images: CISO, compliance officer, internal or external
auditor. The plugin **Read** right is enough (given by the administrator in **Administration >
Profiles**, **Docker Inventory** tab); nothing below changes anything.

- [Path in 5 steps](#path-in-5-steps)
- [Evidence in GRC Manager](#evidence-in-grc-manager)
- [End of support](#end-of-support)
- [Images outside managed registries](#images-outside-managed-registries)
- [Vulnerabilities](#vulnerabilities)
- [Version changes](#version-changes)
- [What the auditor can check](#what-the-auditor-can-check)

## Path in 5 steps

1. In **GRC & Compliance > Compliance** (the
   [GRC Manager](https://github.com/parime/glpi-iso27001-management) plugin), open control
   **A.8.8**: the "**Docker inventory evidence**" section gives version gaps and vulnerabilities,
   read live.
2. Do the same for **A.5.9** (inventory), **A.8.9** (configuration and image provenance) and
   **A.8.32** (version changes of the last 90 days).
3. **Assets > Docker Inventory**, **Image end of support** sub-page: list the images whose branch
   is no longer maintained.
4. **Harbor images and vulnerabilities** sub-page, "**Outside managed registry**" filter: list the
   images that come from no allowed registry; same for "**Moving tag**" and "**No signature**".
5. Export if needed with "**Advanced search and export**" (**Image versions** sub-page), and follow
   the gaps through the plugin's tickets or through nonconformities in GRC Manager.

## Evidence in GRC Manager

With GRC Manager installed, the record of four ISO 27001 Annex A controls shows a "**Docker
inventory evidence**" section, read live through the plugin's read API
(`GlpiPlugin\Dockerinventory\Api\Evidence`, version 1):

| Control | Evidence |
| --- | --- |
| A.5.9 Inventory of information and other associated assets | Services, stacks, nodes; date of the last successful import of each connection (inventory freshness) |
| A.8.8 Management of technical vulnerabilities | Version gaps (major, minor, patch); Harbor vulnerabilities of the deployed images; imported Trivy, Grype or Docker Scout scans, or read in the cluster (Trivy Operator) |
| A.5.21 ICT supply chain, A.8.30 Outsourced development | `Evidence::imageProvenance()`: images per registry, with a moving tag, signed, without a signature or not checked (to be picked up by GRC Manager) |
| A.8.9 Configuration management | Service configuration and image provenance (managed registry or not) |
| A.8.32 Change management | Version changes of the last 90 days (other image, other tag, image rebuilt under the same tag) |

Services whose image has critical or high vulnerabilities also appear in **GRC & Compliance >
Technical security > Fleet vulnerabilities**.

What the API guarantees:

- it only returns what the person sees in the plugin (**Read** right, active entities), and nothing
  without that right;
- the import dates of the connections are only given to people who can see the connections
  (**Setup** right);
- without the plugin, or without that right, the section is simply absent from GRC Manager.

## End of support

An image can be "up to date" in its branch while that branch no longer receives fixes (a database
in 13.x when branch 13 is no longer maintained). The **Image end of support** sub-page of
**Assets > Docker Inventory** compares the deployed branch with the dates published by
[endoflife.date](https://endoflife.date): **End of support**, **End of support soon**,
**Maintained** or **Support unknown**, with the product, branch and date.

- The source is **disabled by default**; only the product name (`postgresql`) is sent to it.
- The product is **never guessed**: an image without a mapping stays "Support unknown", never
  "Maintained". A high number of "Support unknown" is therefore a point of attention, not good
  news.
- Offline, the lifecycles already read are still used and the date of their last update is shown.

## Images outside managed registries

The administrator declares, in the **Managed registries** tab of the plugin setup, the hosts images
must come from (by default, the hosts of the Harbor connections). Any deployed image coming from
elsewhere is flagged "**Outside managed registry**":

- counter and filter of the **Harbor images and vulnerabilities** sub-page;
- alert on the service record;
- provenance in the A.8.9 evidence of GRC Manager.

### Moving tag and signature

A managed registry is not enough to tell where an image comes from. The plugin also flags, in the same
places:

- the **moving tag** ("latest" or without a version number): it may point to another image tomorrow;
- the lack of a cosign or Notation **signature**, read in Harbor (accessories of the artifact).

How to read the result:

- "**Signed**" means that a signature is present in Harbor for the running digest. The plugin checks
  neither the key nor the identity of the signer: to enforce it, enable the cosign or Notation deployment
  rule in the Harbor project;
- "**Not checked**" is neither good nor bad: image missing from Harbor, deployed digest unknown or
  different, image of an unsigned multi-platform index, or signature that Harbor did not recognise;
- imported reports (Trivy, Grype, Docker Scout) do not say whether an image is signed.

## Vulnerabilities

Vulnerabilities come from the scan made by **Harbor** (the plugin never starts a scan). A service
is linked to a scan only by the **digest** of the running image, otherwise by its tag, with the
mention "digest different from Harbor's": this is what allows saying that the scan really covers
the deployed image. An image not scanned, or whose scan failed, is shown as such, never as "no
vulnerability".

### Images outside Harbor: imported scans

For images from another registry, **Assets > Docker Inventory**, **Imported scans** sub-page: upload
the report produced by your tool, in CI for example.

| Tool | Command that produces the report |
|------|----------------------------------|
| Trivy | `trivy image --format json --output report.json IMAGE` |
| Grype | `grype IMAGE --output json --file report.json` |
| Docker Scout | `docker scout cves --format sarif --output report.sarif IMAGE` |

Any SARIF 2.1.0 report is accepted too. Docker Scout's SARIF does not name the image: enter
"name:tag" in the **Scanned image** field. The file is read then discarded: 20 MB at most, bounded
JSON depth and number of vulnerabilities, no content executed. One scan per image, tag and digest: a
new upload replaces the previous one (history kept).

The scan is linked to services like Harbor's: by digest, otherwise by tag. The page gives the
vulnerabilities by severity, the fixable ones, the scan date (flagged after 30 days or when unknown),
the rate of covered services and the detail of the 500 most severe vulnerabilities. The service's
**Versions** tab shows the same card. **Imported image scans** profile right: import, delete
(granted to administrators).

**With Trivy Operator in a Kubernetes cluster**, nothing to upload: the **Trivy Operator reports**
block of the same page reads its reports
([VulnerabilityReport](https://aquasecurity.github.io/trivy-operator/latest/docs/crds/vulnerability-report/))
through the Kubernetes API, on click ("Read now") or at each import when the connection asks for it.
Each scanned image becomes an imported scan, marked with the cluster name, handled like an uploaded
report. The same block counts the workload configuration issues, the secrets found in images (never
their content) and the role issues reported by the operator. Settings and account rights:
administrator guide, Kubernetes section.

### Actively exploited first (CISA KEV, EPSS)

Once the **CISA KEV** catalog is loaded (**Known exploitation** tab of the setup page, see the
administrator guide), each vulnerability of an imported scan listed in it carries the **Actively
exploited** badge, with the remediation due date set by CISA and, when relevant, **Ransomware**. If
the **EPSS** scores are loaded too, the probability of exploitation within 30 days is shown, in
orange above the chosen threshold (10% by default).

The **Imported scans** sub-page sorts images in handling order: actively exploited first, then
severity, then service exposure (Internet, host network, internal network, host only: badge next to
each service). The **Actively exploited** filter keeps only those images; the card of the service's
**Versions** tab shows the same badges. Only the 500 most severe vulnerabilities of each scan are
detailed, and therefore matched against the catalog.

## Version changes

Each Portainer import records, for each service, a move to another image, to another tag, or to
another digest under the same tag (rebuilt image). This log is read only and never purged
automatically: it is evidence of change management (A.8.32).

## Exposure and flow matrix

**Assets > Docker Inventory**, **Exposure** sub-page (and **Exposure** tab of each service):
published ports, Traefik routes, ingresses and exposed Kubernetes services, collected at each import,
with their reach (Internet (likely), host network, internal network, host only). The "**Exposed on
the Internet**" filter lists the published services.

With GRC Manager, each exposure is compared with the active flows of the **flow matrix**: an exposure
without a documented flow is flagged ("**No documented flow**" filter). The **Suggest the flow**
button opens the form of a new flow in GRC ("published on the Internet" or "internal", the service as
destination): the person reviews it, adds the justification and the owner, then saves. The plugin
never writes into GRC.

The reach is inferred from the host name or address: a public name is not necessarily reachable
(firewall, internal DNS). Check it with the network team.

### Routes actually applied by Traefik

With a **Traefik** connection (see the administrator guide), "Read Traefik now" lists the applied
routes and matches them with the labels: **matching**, **different** (other host names), **service
not inventoried**, **outside Docker labels** (file, Kubernetes...), **internal to Traefik**. Routes
declared in labels but missing from Traefik are listed separately. Findings, never fixed by the
plugin: Traefik dashboard or API without authentication (`api.insecure`), public route without TLS
or HTTPS redirect, administration route without authentication, public route without a security
headers middleware.

## Risky configuration (A.8.9)

**Assets > Docker Inventory**, **Risky configuration** sub-page (and tab of the same name on each
service): security settings collected at each import, with no request beyond the inventory ones.

| Severity | Findings |
| --- | --- |
| Critical | Privileged mode; container engine socket mounted (`docker.sock`, `containerd.sock`…) |
| High | Plaintext secret in an environment variable (option); host network or processes shared; dangerous capabilities (`SYS_ADMIN`, `NET_ADMIN`…); sensitive host directory mounted (`/etc`, `/`, `/var/lib/docker`…) |
| Medium | Host shared memory (IPC); other added capabilities; running as root (no user set) |
| Low | No memory limit; no CPU limit; writable file system |

Swarm has neither privileged mode nor host process sharing: these findings only concern standalone
hosts and Kubernetes. A container with no user set is counted as root: the image may set one, check
it.

For an intended finding (a monitoring agent that reads the socket, for instance), **Accept the risk**
records an exception: the reason and an end date (366 days at most). After that date the finding
counts again; **Renew the exception** extends it after review. **Configuration exceptions** right
(record, delete) in **Administration > Profiles**, **Docker Inventory** tab. The plugin never
changes anything on the platforms.

**Reminder before expiry**: an exception ending within 30 days shows an orange badge "Expires in N
days: renew it or fix the finding", is counted on the **With an exception** card and can be listed
with the **Expiring soon** filter. The `hardeningexpiry` automatic action (once a day) then sends the
**Configuration exception expiring soon** notification to the exception author, once per end date (a
renewed exception will be reminded again); nothing is sent if the finding has been fixed in the
meantime or if the service is retired. Recipients can be changed in **Setup > Notifications**
(profiles, groups, administrators); a recipient only gets the reminder if they can read the services
in the exception's entity. GLPI notifications must be enabled (**Setup > Notifications**, email
followup).

The summary card puts forward the share of analysed services **with no critical or high finding**:
low severity findings (memory limits, for instance), which are very common, do not drag it down to
0 %. The share with no open finding at all, low findings included, comes next. Findings covered by a
current exception do not count. High severity is orange, distinct from the yellow of medium
severity, as in GRC Manager. GRC Manager can read this summary through `Evidence::hardening()` as
evidence for control A.8.9 (`expiring` field: exceptions expiring soon).

### Proxmox VE LXC containers

With a **Proxmox VE** connection (see the administrator guide): privileged container (high), mounted
host directory (medium, high for a sensitive directory), nesting (low), container seen stopped for 30
days but started with the host (low). Same dated exceptions as for Docker; the plugin fixes nothing.

### Plaintext secrets in environment variables

Option of each Portainer or Kubernetes connection, **disabled by default**
([setting](administrator.md#report-plaintext-secrets-in-variables-optional)). Without it, no variable
is checked; the page and the service tab say so.

**The value is never kept.** It is checked in memory during the import, then forgotten: it is not
written to the database, a log, a message, a ticket or a history, and no part of it, length or
fingerprint remains. Only the variable name and the reason for the report are kept:

| Reason | Example of reported variable |
| --- | --- |
| Telling name, value written in plaintext | `DB_PASSWORD`, `API_KEY`, `CLIENT_SECRET` |
| Known key or token format | PEM private key, AWS key identifier, GitHub, GitLab or Slack token, JWT |
| Password in a connection address | `DATABASE_URL` such as `postgres://user:password@host/base` |

Not reported: a `valueFrom` reference (`secretKeyRef`…), a `*_FILE` variable or a path under
`/run/secrets`, a `${VARIABLE}` reference, an empty or boolean value, a name describing a setting
(`TOKEN_TTL`, `PASSWORD_MIN_LENGTH`).

Known limits: the check relies on known names and formats, so a secret with an ordinary name can be
missed and a report must be verified. Kubernetes init containers, command arguments and variables
loaded in bulk (`envFrom`) are not checked. An exception covers the whole finding of the service: it
also covers a variable added later.

Fix: move the secret to a [Docker](https://docs.docker.com/engine/swarm/secrets/) or
[Kubernetes](https://kubernetes.io/docs/concepts/configuration/secret/) secret, then renew it, since it
may have been read.

## Compliance benchmarks (A.8.9)

Docker Bench for Security, kube-bench and Kubescape reports uploaded in **Compliance benchmarks** are
all kept, with their import date and author: they show that hardening is measured and followed from
one measure to the next. The plugin does not keep the file, only the numbers, titles and states of
the checks. The report is handled as untrusted: size, depth and number of checks are bounded, text is
escaped, no address is read. Evidence: `Evidence::benchmarks()` (latest report of each tool per host,
node or cluster).

## Nuclei findings (A.8.8)

**Exposure > Nuclei findings** shows, per exposed service, what a Nuclei scan run by your team found:
severity, template, CVE, address, first and last observation. A finding is "no longer found" only on
proof (same template run again on the same target without a match) or on a person's declaration; the
origin of the closure is displayed. Otherwise it stays open, and a finding without a linked service
stays visible.

The file is handled as untrusted: size, lines and depth are bounded, text is escaped, only http and
https links are kept. It is not stored; requests, responses, `curl` commands and extracted values,
which may hold secrets, are never recorded, nor are address parameters. Evidence:
`Evidence::nucleiFindings()`. The instructions, with the precautions of an authorised scan, are in the
[technician guide](technician.md#nuclei-findings).

## Component licenses (A.5.32)

**Imported scans > Component licenses** gives the license of each component of the images, from an uploaded SBOM or one
read in Harbor, and flags those of the watch list. A license missing from the SBOM is "unknown", and a service without
an SBOM is counted apart, never as compliant. No legal advice: have the flagged licenses reviewed by the competent
person. The file is treated as untrusted (bounded size, depth and count, escaped text) and is not kept. Evidence:
`Evidence::imageLicenses()`.

## Runtime alerts (A.8.16)

**Exposure > Runtime alerts** shows what Falco reported, per service: priority, rule, occurrences, first and last seen.
GLPI reads Falcosidekick-UI with `GET` requests, opens no entry point and acts on no container. Alert texts and command
lines, which may contain a secret, are never stored; the other fields come from the containers and are escaped. An
alert is deleted once it has not occurred for the retention period: it does not replace your logs. Evidence:
`Evidence::runtimeAlerts()`, with the last reading of each connection.

## Risk combinations (A.8.8, A.8.9)

An exposed service that combines a serious flaw and a dangerous configuration is far riskier than
each of these signals alone. **Assets > Docker Inventory > Exposure** shows a "**Risk
combinations**" alert (and a filter of the same name), the service **Exposure** tab the same alert,
and the service form a badge. Each combination gives its severity, a readable explanation, the
reasons (signals that make it up) and the advised fix.

| Combination | On the Internet | Host network (if selected) |
| --- | --- | --- |
| Exposed, vulnerable (critical or CISA KEV) and misconfigured (critical or high finding) | Critical | High |
| Exposed with a runtime alert of critical priority or worse in the last 7 days (Falco) | Critical | High |
| Exposed with an actively exploited vulnerability (CISA KEV) | Critical | High |
| Exposed with a critical vulnerability | High | Medium |
| Exposed with control over the host (privileged mode, engine socket) | Critical | High |
| Exposed with weakened isolation (host network or processes, dangerous capabilities, sensitive mount) | High | Medium |
| Exposed with a plaintext secret in its variables (option) | High | Medium |
| Exposed and running as root | Medium | Low |

The triple combination replaces the others; otherwise one "vulnerability" combination and one
"configuration" combination at most. The runtime alert one is always added. The calculation is local, at each display, from what the plugin
has already collected: exposure, imported scans and KEV catalog, Harbor vulnerabilities, risky
configuration. Nothing is changed, nothing is sent, no automatic action. A finding covered by a
current exception does not count. A plaintext secret is part of the calculation only if the
connection option is enabled. By default, only services exposed to the Internet
(probable) count; the **Known exploitation** tab of the setup page can add ports published on all
host addresses. GRC Manager can read these combinations through `Evidence::riskCombinations()`.

## Volume backups (A.8.13)

**Volumes and backup** tab of each service: named volumes (Docker, Swarm) or persistent volumes
(Kubernetes) recorded at each import. For each one, **Declare the backup** records what backs it up
(tool, job or procedure) and, when known, the date of the last check (restore tested, report
reviewed). A volume without a declaration carries the "**No declared backup**" badge; the
**Services** list offers the filter of the same name. The plugin neither runs nor checks any backup:
it is a declaration, with history. Host directories mounted in a container are not recorded.
Evidence: `Evidence::backups()` (volumes, volumes declared as backed up, services with a volume
without a declaration).

## TLS certificates of entry routes (A.8.24)

**Assets > Docker Inventory > Exposure**, **TLS certificates** block (and "Encryption" column of the
services' **Exposure** tab): for each HTTPS route with a host name, the certificate presented on
port 443, its issuer, expiry date and state (valid, expiring soon, expired, self-signed, not read).
The alert delay is set in the plugin configuration; the `certificatecheck` action (disabled by
default) reads the certificates again every day and sends the **TLS certificate expiring soon**
notification, once per expiry date. The plugin renews nothing. Evidence: `Evidence::certificates()`.

## Kubernetes rights (A.5.18, A.8.2)

**Assets > Docker Inventory > Access and activity**: rights review of each Kubernetes cluster, read
on click ("Read rights now", **Configuration** right) from the cluster's RBAC objects (ClusterRole,
Role, ClusterRoleBinding, RoleBinding, ServiceAccount), read only. One row per binding and per
subject (user, group, service account), with the role level and its powers:

| Level | Role |
| --- | --- |
| Cluster administrator | `cluster-admin`, or a `*` on `*` rule in every API group |
| Privileged | wildcard in verbs or resources; reading secrets; `pods/exec`, `attach`, `port-forward`; creating pods or workloads; `bind`, `escalate`, `impersonate` verbs or writing roles and bindings |
| Limited | none of these powers |

Findings, from most to least severe: **cluster administrator service account** (critical), **too
broad subject** (`system:authenticated`, `system:unauthenticated`, `system:serviceaccounts`,
critical), **cluster administrator user or group** and **privileged service account** (high),
**unknown subject** (binding to a service account that no longer exists), **default service account
with rights** (`default` account bound to a role: every pod of the namespace inherits it) and
**long-lived token** (medium; high for a privileged account), **missing role** and **token mounted
by default** on a privileged account (low). Objects created by Kubernetes itself (label
`kubernetes.io/bootstrapping=rbac-defaults`, including `cluster-admin` for `system:masters`) are
recognised and hidden by default ("All" filter). User subjects are matched with GLPI users (login
or e-mail address): a name without a GLPI account is to be checked (someone who left?). Secrets are
never read: a long-lived token is spotted through the `secrets` field of the service account. If the
plugin account may not read an RBAC list, the page says so and names the list. No new setting: the
existing Kubernetes connection is used. The plugin changes nothing in the clusters. The GRC Manager
follow-up (access reviews) will come with the Portainer review (#81).

References: [RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/) and
[service accounts](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/)
(official Kubernetes documentation).

## Portainer access (A.5.18, A.8.2)

**Assets > Docker Inventory > Access and activity > Portainer users**: access review of each
Portainer server, read on click ("Read access now", **Setup** right), read-only. One row per user:
role (administrator or standard user), local or directory account, teams, environments reached and
how (directly, through a team, through an environment group), number of API tokens and their last
use.

Findings, from the most to the least serious:

| Finding | Severity |
| --- | --- |
| Person disabled in GLPI (matched GLPI account disabled, deleted or past its end date) | Critical |
| Portainer administrator (every environment, every setting) | High |
| Local fallback account (initial administrator, who always logs in with the Portainer password, even with LDAP or OAuth) | Medium |
| Access to every environment (standard user) | Medium |
| API token unused for more than 90 days, or never used | Medium |
| No GLPI user (neither login nor email) | Medium |
| No environment (unused account) | Low |
| Local account (Portainer internal authentication: a departure does not close the account) | Low |

**What Portainer CE does not provide**: a user's last login date and the activity and
authentication logs (Portainer Business only, not read by the plugin). The screen says so;
inactivity is judged from the matched GLPI account and the last use of API tokens.

**Token rights**: Portainer refuses the user list to a standard user (403) and filters it for a
team leader; Portainer CE has no read-only role. A full review therefore needs the token of a
**dedicated Portainer administrator** (see the administrator guide, Portainer section). With
another token, the screen says so and keeps the previous review. Portainer never shows the API
tokens of another administrator ("not read"). The plugin only sends GET requests and changes
nothing in Portainer.

**Reuse in GRC Manager**: `Evidence::accessReview()` returns the Portainer accounts and the
Kubernetes subjects to review, with their findings and matched GLPI user, for an access review
campaign.

References: [Portainer CE 2.45 API](https://api-docs.portainer.io/?edition=ce&version=2.45.4),
[source code](https://github.com/portainer/portainer/tree/develop/api/http/handler) (rights of
each route), [users](https://docs.portainer.io/admin/user/users) and
[logs, Business Edition](https://docs.portainer.io/admin/logs/activity).

## What the auditor can check

- **Read only**: the plugin only sends read requests to the sources, with dedicated accounts with
  minimal rights (see the [administrator guide](administrator.md#minimal-rights-in-the-sources)).
- **Nothing is changed automatically** in GLPI: a service gone is "retired", not deleted; tickets
  never change status, priority or assignment on their own.
- **No secret imported**: secret names only, never their content; no environment variable value kept,
  even with the option that checks them; API keys encrypted with the GLPI key.
- **A loss of rights never empties the inventory**: an import that no longer sees anything is
  reported by a warning and retires nothing.
