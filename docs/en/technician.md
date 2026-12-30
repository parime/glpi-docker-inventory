# Technician guide

[🇫🇷 Français](../technicien.md) · [Back to the README](../../README.en.md)

For the person who follows containerised applications day to day: what is running, in which
version, whether an update is needed, whether the image is vulnerable, and the resulting tickets.
Everything is in **Assets > Docker Inventory** (plugin **Read** right, given by the administrator).
The plugin is read only: it never redeploys, restarts or updates anything itself.

- [Path in 5 steps](#path-in-5-steps)
- [Services](#services)
- [Image versions](#image-versions)
- [Harbor images and vulnerabilities](#harbor-images-and-vulnerabilities)
- [Image end of support](#image-end-of-support)
- [Tabs of appliances, computers and services](#tabs-of-appliances-computers-and-services)
- [Tickets](#tickets)

## Path in 5 steps

1. Open **Assets > Docker Inventory**: the **Services** sub-page lists all services with their
   image, tag, replicas and state. The "What is this page for?" box reminds what is expected.
2. **Image versions** tab: filter on the "Major version" or "Minor version" gap to see what is
   behind.
3. **Harbor images and vulnerabilities** tab: spot the images with critical or high
   vulnerabilities.
4. **Image end of support** tab: plan first the images whose branch is no longer maintained.
5. Handle the **tickets** created by the plugin (if the administrator enabled them) in
   **Assistance > Tickets**: each one points to the service concerned.

## Services

**Assets > Docker Inventory**, **Services** sub-page: one Swarm service, Compose service,
standalone container or Kubernetes container per row, with image, tag, digest, replicas (or
containers), state, appliance and source connection. A service gone from the source is
"**retired**", never deleted: its history stays available. A service record also shows its
published ports, networks, named volumes and the names of its secrets (never their content).

**Health score**: each active service has a grade from **A** (nothing to report) to **F** (to handle
first). The block above the list gives the number of services per grade and the five lowest-rated ones.
On the service form, the "Health score" table tells what costs points (vulnerabilities, end of support,
version gap, registry, tag) and what to do. "**Not rated**" means data is missing: it is neither good
nor bad. Without a recent vulnerability scan, the grade is **B** at best: importing a scan or reading
Harbor lifts this limit. Calculation rule and settings: [administrator guide](administrator.md#health-score).

**Drift**: what is running is compared with the stack file in Portainer (image, tag, replicas).
"**Drift**": a value differs, the table on the service form says which one. "**Not checked**": a value
could not be read, the reason is given. The buttons above the list filter the services; services declared
but missing are listed there too. The plugin fixes nothing itself:
[administrator guide](administrator.md#drift-and-environments).

**Sizing**: if the administrator enabled the measurement, the buttons above the list count the services per
finding, and the service form shows the reservation, limit, measured average and maximum, with the period and the
number of measurements.

| Finding | Meaning | What to do |
| --- | --- | --- |
| Oversized | the measured maximum is far below the reservation | talk to the application team before lowering it |
| Above the reservation | the service used more than planned | raise the reservation |
| Well sized | reservation and usage are close | nothing |
| Not enough measurements | too few measurements to conclude | wait |
| No measurement | stopped service, Swarm, or measurement turned off | see the explanation on the form |
| No reservation or limit | nothing to compare; the service can take the whole machine | set a limit |

Settings: [administrator guide](administrator.md#sizing-reserved-and-used-resources).

## Image versions

Below the table, **Same application by environment** shows the applications whose version differs between
production and staging (also on the service form).

**Assets > Docker Inventory**, **Image versions** sub-page: for each service, deployed version,
latest version and **gap**, with a coloured badge:

| Badge | Meaning |
| --- | --- |
| Major version | a newer major version exists |
| Minor version | a newer minor version exists |
| Patch | only a newer patch exists |
| Digest only | same tag, but the published image changed |
| Not trackable | moving tag (`latest`, `stable`) or no version number: only the digest tells whether the image changed |
| Up to date | nothing newer |

- **Helm releases** (Kubernetes clusters): chart, deployed version and, when the administrator has set
  chart repositories, latest version and gap. "Not checked" gives the reason; the revision is not
  available (it is only in Secrets the plugin does not read).
- Filters by gap, by appliance environment and by end of support; clickable counters.
- **Image age** under the deployed version: "Built N d ago", or the "**Old image**" badge beyond the
  configured threshold (90 days by default). An up-to-date tag does not mean the image was rebuilt:
  without a rebuild, the base image fixes are missing. The "**Not rebuilt for more than N days**"
  counter filters these images. The date comes from WUD, the Docker host (Portainer) or Harbor;
  without a known date, nothing is shown.
- "**Advanced search and export**" opens the GLPI search on the same columns (CSV, PDF export...).
- "**Check the registries now**" reads the registries again (Docker Hub, Harbor) for the services
  WUD does not cover.
- Containers watched by WUD without a matching service are listed separately, with the reason.
- Replicas in different versions (update in progress or stuck) are flagged.
- Version comparison: same number of components as the deployed tag (`16` follows `17`, not
  `16.4`), same variant (`-alpine`), pre-releases (`-rc1`) ignored unless a pre-release is
  deployed.

## Harbor images and vulnerabilities

**Assets > Docker Inventory**, **Harbor images and vulnerabilities** sub-page: Harbor projects,
repositories and artifacts with their scan overview (critical, high, medium, low, fixable). A
service is linked to its artifact by the **digest** of the running image, the only proof that the
scan covers the deployed image, otherwise by the **tag**. "Digest different from Harbor's" flags a
rebuilt image, or a multi-platform index of which Harbor only received one platform. A scan
"running" or "pending" is shown as such.

The "**Fixable now**" button only keeps the deployed images with at least one vulnerability that has a fixed
version: those an update improves at once. If the administrator enabled the reading of details, each image lists
its vulnerabilities with the fixed version and the CVSS score, CVSS version included. No v4 score shown: the
report does not give it.

The counters and the "**Provenance**" filter show the images to fix, also flagged on the service form
("Image provenance" line):

| Finding | Meaning | What to do |
| --- | --- | --- |
| Outside managed registry | the image comes from no registry allowed by the administrator | copy it to a managed registry and deploy it from there |
| "latest" tag or tag without a version number | the same tag may point to another image tomorrow | deploy a specific version number |
| No signature | Harbor knows no cosign or Notation signature for this image | have it signed by the team that publishes it |
| Signature: not checked | the signature could not be read; this is not an established defect | see the explanation shown next to it |

The **digest** shown under the image is that of the running image, when the source gives it.

## Image end of support

**Assets > Docker Inventory**, **Image end of support** sub-page (if the administrator enabled the
source): services whose deployed branch is no longer, or soon no longer, maintained, those to watch
first.

| Badge | Meaning |
| --- | --- |
| End of support (red) | the branch no longer receives fixes |
| End of support soon (orange) | end of support in N days |
| Maintained (green) | maintained branch |
| Support unknown (grey) | no image → product mapping, `latest` tag, unknown product or branch, source not read yet (the reason is shown) |

An image without a mapping is never "Maintained" by default: ask the administrator to add the
mapping. Branch of a tag: the most precise one that starts the version (`1.24` for
`1.24.0-alpine`, `13` for `13.4`); a less precise tag (`7`) follows the most recent branch
(`7.4`); a code name (`bookworm-slim`) gives the branch of that name.

## Compliance benchmarks

**Assets > Docker inventory**, tab **Risky configuration**, screen **Compliance benchmarks**:
results of Docker Bench for Security, kube-bench and Kubescape, which you run yourself. The plugin
runs nothing.

| Tool | Command | Attached to |
| --- | --- | --- |
| Docker Bench for Security | `sh docker-bench-security.sh -l report.log` (file `report.log.json`) | a host or a node |
| kube-bench | `kube-bench run --json --outputfile report.json` | a host or a node |
| Kubescape | `kubescape scan --format json --output report.json` | a Kubernetes cluster |

1. Choose the file (JSON, 20 MB at most) and the scanned host, node or cluster, then **Import**
   (right "Import a scan"). The list offers the nodes and clusters of the connections of your
   active entities.
2. Read the rate and, per section, the failed checks (with the resources concerned for Kubescape,
   ten at most per check).
3. Fix, run the tool again and import the new report: the card shows the change of rate, the new
   failures and the fixed checks. Older reports stay in the **Import history**.

The **rate** is the share of compliant checks among compliant and failed ones. A manual, skipped or
merely informative check is neither: `INFO`, `NOTE` and "(Manual)" checks of Docker Bench; `WARN`
and `INFO` of kube-bench; `skipped` and "irrelevant" of Kubescape. Docker Bench `WARN`, however, is
a failure. A report in any other format is refused and nothing is stored. Check titles are those of
the imported report. The **Node services** tab of the linked computer recalls the latest results of
the host.

## Nuclei findings

**Assets > Docker Inventory**, tab **Exposure**, screen **Nuclei findings**: what a
[Nuclei](https://github.com/projectdiscovery/nuclei) scan found on the exposed services. You run the scan yourself;
the plugin runs nothing and contacts no target.

### Run the scan, with an agreement

Only scan your own perimeter: addresses you are responsible for, with the written agreement of their
owner (and of the hosting provider if required), at an agreed time. Scanning someone else's system
without an agreement is illegal. Warn the monitoring team, and limit the rate (`-rate-limit`) on a
fragile service.

```sh
# targets.txt: one address per line, for example https://boutique.example.com
nuclei -list targets.txt -jsonl -omit-raw -matcher-status -o results.jsonl
```

- `-jsonl -o`: the expected format, one result per line ([fictitious example](https://github.com/parime/glpi-docker-inventory/blob/main/tests/fixtures/scans/nuclei.jsonl)).
- `-omit-raw`: does not write HTTP requests and responses, which may hold secrets. The plugin never
  stores them, but the file itself would stay on your computer.
- `-matcher-status`: also writes the templates run again without a match. This is what makes it
  possible to close a fixed finding. The file is larger: 20 MB and 200,000 lines at most; beyond
  that, split the list of targets.

### Import and handle

1. Choose the file, then **Import** (right "Import a scan"). Findings go to the active entity. An
   unreadable line is ignored and counted.
2. Each finding is listed under the service that answers at this address: by the **route** (host and
   path), by the **published port** on a node, or by the **host name** only ("to be checked").
3. Addresses unknown to the inventory stay visible under **Findings without a linked service**:
   update the connection, or look for a machine outside containers.
4. Fix, run the same scan again and import the new file.

### When is a finding closed?

Nuclei only writes what it finds: a missing finding proves nothing by itself.

| Situation | Displayed state |
| --- | --- |
| The same template was run again later on the same target, without a match (`-matcher-status`) | **No longer found** |
| You declared the targets and confirmed identical templates and filters | **No longer found** |
| Missing from the latest import, without one of these proofs | stays open, **Not seen again in the latest import** |
| The target did not answer | stays open |
| Found again | reopened |

The declaration is under **File produced without -matcher-status**. It is also used for a scan
without any finding: Nuclei then leaves an empty file, and the scan date must be entered. A service
without findings is never shown as healthy. Deleting an import deletes the findings that only it
shows and reopens those it had closed.

### With GRC Manager

The **Add to GRC** button (GRC Manager 2.109.0 or later) creates a security test finding, only once and
only on click. Switch to the finding's entity first. Information-only findings cannot be added. Each
tool then follows its own finding: closing it in GRC is done in GRC. GRC Manager can also import a
Nuclei file itself: choose one of the two ways to avoid duplicates.

## Component licenses

**Assets > Docker Inventory**, tab **Imported scans**, screen **Component licenses**: the components of each image
and their license, from an SBOM (the list of components of an image).

1. Generate the SBOM with your own tool, as [SPDX 2](https://spdx.github.io/spdx-spec/v2.3/) or
   [CycloneDX 1](https://cyclonedx.org/docs/1.6/json/) JSON, for example `trivy image --format cyclonedx -o sbom.json
   registry.example.com/web:1.4`. Or let the plugin read those of Harbor (connection option).
2. Upload the file (20 MB at most, "Import a scan" right). If the image is not named in it, enter it.
3. Open the image to see its components, search a name or filter.

| Display | Meaning |
| --- | --- |
| Watched | a license of the list chosen by the administrator is given for the component |
| Choice | it is one of the offered licenses (`MIT OR AGPL-3.0-only`) |
| To check | the SBOM text is not a complete SPDX expression and mentions a license of the list |
| Unknown | the SBOM gives no license; the plugin never guesses it |

The screen reports what the SBOM says, without legal advice. SPDX 3, SPDX "tag-value" and CycloneDX XML files are
refused.

## Runtime alerts

**Assets > Docker Inventory**, tab **Exposure**, screen **Runtime alerts**, and the tab of the same name on a service:
what [Falco](https://falco.org/docs/) reported while containers were running. Alerts with the same rule, priority and
origin make a single row, with their count and dates.

1. Filter by priority, most severe first.
2. Read the details in Falcosidekick-UI: GLPI keeps neither the alert text nor the command line, which may contain a
   secret.
3. If the administrator has set it, the **Create a ticket** button opens an incident in the entity of the alert (right
   to create a ticket). One ticket per row; none is created on its own.

An alert is linked by the container, the Swarm task, or the pod and its namespace; failing that by the image, if only
one service uses it ("to check"). If several services remain possible, it is "**No service**". The absence of
alerts proves nothing: Falco may not be watching that host.

## Tabs of appliances, computers and services

| Object | Tab | Content |
| --- | --- | --- |
| Appliance (stack or namespace) | **Services**, **Versions** | health score of the appliance (that of its lowest-rated service) and services of the stack, their versions |
| Computer (Swarm node, Docker host, Kubernetes node) | **Node services** | services running on the machine |
| Service | **Versions** | versions, end of support, "Image vulnerabilities (Harbor)" card, links to tickets |
| Service | **Exposure** | ports, routes and reach, Nuclei findings of the service |
| Service | **Runtime alerts** | Falco alerts of the service, if a Falco connection exists |
| Service | **Volumes and backup** | named or persistent volumes, declared backup ("backed up by…", last check), volumes without a declared backup |
| Service | **Risky configuration** | security findings (privileged, root, Docker socket, host network, limits, names of variables holding a plaintext secret if the option is enabled…), severity, advised fix, current exceptions |

## Tickets

If the administrator enabled them, the plugin creates four kinds of tickets, linked to the
appliance of the stack:

- **update**: "Update service X of stack Y: 1.2 → 1.4", with the image, versions, gap and a link to
  the service;
- **end of support**: the deployed branch reaches its end of support;
- **vulnerability**: the running image has vulnerabilities above the threshold;
- **plaintext secret**: environment variables of the service seem to contain a secret (names only, link
  in the **Risky configuration** tab).

Shared rules:

- **one ticket per service**: while it is open, a **followup** is added when the situation changes
  (new version, other image, gap resolved), never a second ticket;
- **nothing is changed automatically** on an existing ticket: no status change (no reopening, no
  closing when the gap is resolved), no priority, no assignment. It is up to you to solve the
  ticket once the update is done;
- ticket solved or closed: a new ticket only for a new latest version, another branch or another
  image;
- the link to the ticket appears in the **Versions** tab of the service.
