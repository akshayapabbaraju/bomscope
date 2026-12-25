# bomscope results: 2026-12-25

Same image, different SBOM. 8 container images, each described by syft and trivy in SPDX and
CycloneDX, plus a repeated syft run as a noise check: 40 SBOMs, all ingested into one
BOMHort (commit `ecc08e3`) and read back through its REST API.

This is a small case study, not a benchmark of the tools. See *Limitations*.

## Per condition, all images together

| condition | packages | findings | not checkable | licence unknown | licence resolved by BOMHort | mean quality score |
|---|---:|---:|---:|---:|---:|---:|
| syft-cdx | 2730 | 1789 | 1.5% | 3.2% | 38.8% | 78.8 |
| syft-spdx | 2730 | 1789 | 1.5% | 3.2% | 38.8% | 83.8 |
| syft-spdx-r2 | 2730 | 1789 | 1.5% | 3.2% | 38.8% | 83.8 |
| trivy-cdx | 2700 | 1536 | 0.4% | 2.9% | 43.0% | 74.4 |
| trivy-spdx | 2708 | 1536 | 0.7% | 3.2% | 42.9% | 74.4 |

## Per image: how far the answers spread

| image | fewest findings | most findings | lowest finding overlap (Jaccard) between two conditions |
|---|---:|---:|---:|
| certbot | 57 | 70 | 0.81 |
| keycloak | 405 | 410 | 0.99 |
| ksm | 155 | 155 | 1.00 |
| kyverno | 235 | 251 | 0.94 |
| mitmproxy | 117 | 195 | 0.60 |
| nodered | 225 | 315 | 0.71 |
| prometheus | 187 | 189 | 0.98 |
| verdaccio | 150 | 209 | 0.72 |

## Why findings differ

1060 times, one condition reported a finding that another condition for the same image did not (counted once per ordered pair of conditions).
Each case is attributed to one cause:

| cause | what it means | cases | share |
|---|---|---:|---:|
| `source-name-missing` | the other SBOM's PURL lacks the source package name (upstream qualifier) OS advisories are filed under | 960 | 90.6% |
| `version-missing` | the other SBOM's PURL has no version | 64 | 6.0% |
| `version-differs` | the other SBOM reports another version | 20 | 1.9% |
| `purl-differs` | the other SBOM gives it a PURL of another type or namespace | 16 | 1.5% |

## Noise floor

The repeated syft run should give the same answers:

| image | package overlap | finding overlap |
|---|---:|---:|
| certbot | 1.000 | 1.000 |
| keycloak | 1.000 | 1.000 |
| ksm | 1.000 | 1.000 |
| kyverno | 1.000 | 1.000 |
| mitmproxy | 1.000 | 1.000 |
| nodered | 1.000 | 1.000 |
| prometheus | 1.000 | 1.000 |
| verdaccio | 1.000 | 1.000 |

## Figures

### Findings per image

![Findings per image](findings.svg)

Vulnerability findings BOMHort reports for the same image, per SBOM generator and format.

### Which packages could be checked

![Which packages could be checked](checkability.svg)

syft-spdx and trivy-cdx per image (the other format of each tool is within a few packages, see checkability.csv). no-purl, no-version and type-not-in-osv packages cannot be checked at all. binary-name-only packages were queried under a binary name (libssl3) while their advisories are filed under the source package (openssl), so they look clean without having been checked.

### Where licences came from

![Where licences came from](licences.svg)

Declared: the SBOM carried the licence. Resolved: BOMHort looked it up in a registry. Unknown: neither; BOMHort records the reason.

### How much the findings overlap

![How much the findings overlap](overlap.svg)

Jaccard index of the finding sets (vulnerability × package) for each pair of conditions: 1 means identical findings, 0 means none in common. ss = syft-spdx, sc = syft-cdx, ts = trivy-spdx, tc = trivy-cdx.

### Does the quality score see it?

![Does the quality score see it?](quality.svg)

Each point is one SBOM. The x-axis counts packages that could not be checked plus binary-name-only packages. If BOMHort's quality score tracked this, points would fall from top left to bottom right.

## Run

- BOMHort: `ecc08e3843a24117a8f937688ff1672e4f642b5f`, API http://localhost:8080
- Ingested from 2026-12-25T18:03:32Z to 2026-12-25T18:08:10Z
- syft 1.58.0: `anchore/syft@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03`
- trivy 0.77.0: `aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36`
- BOMHort settings: `AUTH_ENABLED=false` `INGEST_PATH_LAYOUT=parent/tag/project` `RATE_LIMIT_MAX=0` `SBOM_LIMIT=0` `SKIP_GITHUB_RESOLVE=true` `SKIP_OSV=false` `WORKER_REPLICAS=1`

| image | reference | digest |
|---|---|---|
| kyverno | `ghcr.io/kyverno/kyverno:v1.10.0` | `sha256:59a01a747f3efd6d3356ab1fad19af2b71b604289adee6589bec600933d01a0e` |
| prometheus | `quay.io/prometheus/prometheus:v2.45.0` | `sha256:9309deb7c981e8a94584d9ed689fd62f7ac4549d816fd3881550311cf056a237` |
| ksm | `registry.k8s.io/kube-state-metrics/kube-state-metrics:v2.9.2` | `sha256:5ac2e67a862cd3baa0eb4fd7683d54928fd76ea3a61cde50508922c956901d8c` |
| verdaccio | `verdaccio/verdaccio:5.25.0` | `sha256:07f6d56e846cc207f7a5e792472b990d6f4728b157b115de2ff0e9dcc52ce337` |
| nodered | `nodered/node-red:3.1.0` | `sha256:0e3b590064a6bb32996aaa4ca63f0c17e63c877cc5219de501820e6457a616f1` |
| certbot | `certbot/certbot:v2.6.0` | `sha256:92092d214a4eb75d049720d04f7acc50b40ea226d77736bce6a6bf43981b6e86` |
| mitmproxy | `mitmproxy/mitmproxy:9.0.1` | `sha256:a9c53ffd341b5fafad94bafef69997b0fa7b2933710e41c4dc1ef8a7cd5537d3` |
| keycloak | `quay.io/keycloak/keycloak:21.1.2` | `sha256:3408c186dde4a95c2b99ef1290721bf1d253d64ba3a1de0a46c667b8288051f0` |

## Limitations

- Eight images chosen by hand: the numbers describe these images, not SBOMs in general.
- One day's vulnerability and registry data; OSV and the registries change over time.
- The GitHub licence resolver was switched off (no token), a fixed condition for every SBOM.
- Causes are assigned by rules on PURLs; a sample should be checked by hand before quoting a number.
- Findings depend on the BOMHort commit; some known matching issues affect OS packages.
