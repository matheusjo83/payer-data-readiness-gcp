# 22. Control-VM egress alternatives (Q-14) — offline analysis

Status: offline analysis, 2026-12-11 (backlog 0.3-11). **No network exception exists or is
requested here**; `external_ip` stays `false` in every profile (test and mutation in doc 09).
Prices: the 2026-12-11 snapshot (`cost/prices.us-central1.json`), gross list, no free tier.

## 1. What needs egress

The G-A control VM runs the upstream Compose stack at 1x (ADR 0001). Its outbound needs (RQ-06):

| Need | When | Avoidable before the campaign? |
|---|---|---|
| Container images (upstream services, PostgreSQL, HAPI) | `compose pull` | yes: pre-built and mirrored to Artifact Registry |
| OS packages (Docker engine, Compose plugin) | first boot | yes: a pre-built VM image |
| Synthea, FHIR validator, IG packages, code systems | pipeline seed and validation | mostly: staged in GCS; **tx.fhir.org cannot be staged** (live terminology server) |
| tx.fhir.org | validation step | no (upstream semantics: live server) |

## 2. Alternatives

| # | Alternative | Reaches | Cost [estimate, per 4 h G-A run] | Risk | Comparability impact |
|---|---|---|---|---|---|
| A | Pre-built VM image (Docker, Compose installed) | removes OS package egress | custom-image storage: PENDING (price not in the snapshot) | image becomes stale; rebuild procedure | none if versions match `upstream.lock` |
| B | Mirror images to Artifact Registry, pull through Private Google Access | removes image egress | AR storage ~5 GiB [H] × USD 0.000136986/GiB-h ≈ USD 0.50/month while kept; in-region pull egress not charged [H] | digest drift between mirror and upstream | none if pulled by digest (0.3-01) |
| C | Private Google Access (already `true` on the subnet) | Google APIs (GCS, AR) without public IP | USD 0 extra | none new | none |
| D | Private service access (Service Networking) | Cloud SQL private IP only | already modeled for Cloud SQL | — | — (not an egress path to the internet) |
| E | Stage Synthea, validator, IG packages in GCS outside the campaign | removes download egress during the measured run | GCS storage of ~2 GiB, negligible | staged artifacts must be byte-identical to upstream's (hash recorded) | none if hashes match; recorded |
| F | Cloud NAT for the VM | everything, including tx.fhir.org | gateway 4 h × USD 0.0014 = 0.006 + processed GiB × USD 0.045 + internet egress × USD 0.12 | a NAT is a standing resource to clean; wider egress | none |
| G | Ephemeral external IPv4 (the module's `external_ip` exception) | everything | 4 h × USD 0.005 = 0.02 + egress × USD 0.12 | inbound exposure if a firewall rule is wrong (ingress is deny-all by default [H: verify rules at G-14]) | none |
| H | Run the validation step that needs tx.fhir.org outside G-A (on G-B, which has Cloud Run default egress) | removes the only non-stageable need | USD 0 extra | G-A no longer runs validation: the control measures one step less | **changes** what G-A controls; must be recorded as a deviation |

## 3. Recommendation (to be decided at G-14 by the owner)

1. A + B + C + E remove every stageable need without any public path.
2. For tx.fhir.org, prefer H if the owner accepts that G-A does not control the validation step;
   otherwise F (Cloud NAT, scoped to the VM's subnet, created and deleted with the campaign)
   over G (public IP on the VM). F and G are equal in cost order (cents per run) and differ in
   exposure: F has no inbound path.
3. Any exception (F or G) is temporary, labeled with the campaign, inventoried by cleanup
   (external addresses are already an inventory kind; a Cloud Router with NAT must be added as
   a kind before F is used) and recorded in the evidence.

## 4. Limits

No measurement exists; egress volumes are hypotheses (cost model: 0.5 GiB per campaign). The
choice affects the article only as a documented deviation of the G-A control (doc 13 §3d).
