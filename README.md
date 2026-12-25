# bomscope

Same image, different SBOM: what an SBOM platform can and cannot tell you.

I took eight container images and described each one four ways: syft and trivy, each writing SPDX and
CycloneDX. I fed all of them into one pinned [BOMHort](https://github.com/seebom-labs/BOMHort) instance
and read the answers back through its REST API. The platform, the vulnerability data and the day were
the same for every SBOM. Only the SBOM changed.

![Findings per image, by generator and format](results/2026-12-25/report/findings.svg)

This is a small case study of eight hand-picked images on one day, not a benchmark of syft or trivy.
The numbers describe these images. The mechanism behind them is the useful part.

## What I found

**1. Format did not change the findings. The generator did.** For every image, the SPDX and CycloneDX
SBOMs from the same tool produced identical findings (finding overlap 1.00). Between tools, the
overlap fell to 0.60 for mitmproxy, 0.71 for Node-RED and 0.72 for Verdaccio. Over all eight images,
BOMHort reported 1,789 findings from the syft SBOMs and 1,536 from the trivy ones. A repeated syft run
gave the same packages and findings for every image, so none of this is run-to-run noise.

**2. Most of the gap is one missing qualifier.** Of the 265 findings that one tool's SBOMs produced
and the other's did not, 240 have the same cause. Alpine and Debian file their advisories under the
source package (`openssl`), not the binary package (`libssl3`, `libcrypto1.1`). syft writes the source
name into the PURL (`?upstream=openssl`), and BOMHort uses that qualifier to query OSV under the right
name. trivy's PURL has no `upstream` qualifier, so BOMHort asks about `libcrypto1.1` and gets nothing.
Those 240 findings cover 136 distinct vulnerabilities, 12 of them critical and 52 high, all on packages
whose binary and source names differ. Where the two names match (`openssl`, `curl`, `musl`), the trivy
SBOMs got their findings.

trivy does record the source package, just not in the PURL: its CycloneDX output has an
`aquasecurity:trivy:SrcName` property and its SPDX output has `sourceInfo: "built package from: openssl …"`.
At the pinned commit BOMHort reads neither. The same lookup gap for Ubuntu is tracked in
[BOMHort #941](https://github.com/seebom-labs/BOMHort/issues/941). I did not find an issue for the
trivy case.

The other 25 findings:

| cause | findings | example |
|---|---:|---|
| trivy lists the image's own Go module without a version | 16 | `pkg:golang/github.com/kyverno/kyverno` |
| the tools report a different version | 5 | trivy reads `mssql-jdbc` as `11.2.0.jre11` from the jar |
| syft guesses a different Maven groupId | 4 | `com.mysql/mysql-connector-java` instead of `mysql/mysql-connector-java` |

**3. "Clean" can mean "never checked".** A package can be missing from the findings for two reasons.
Either it was checked and nothing matched, or it could never be matched: no PURL, no version, a
package type OSV doesn't cover, or (point 2) a query under the wrong name. bomscope keeps these apart:

![Which packages could be checked](results/2026-12-25/report/checkability.svg)

In trivy's mitmproxy SBOM, 77 of 144 packages (53%) were only queried under their binary name. In
syft's certbot SBOM, 15 of 79 packages have no PURL. Those turn out to be the Windows launcher stubs
that setuptools bundles (`cli.exe`, `gui.exe`), so on a Linux image they are noise rather than missed
coverage.

**4. The quality score did not notice.** BOMHort scores each SBOM against minimum-element checks. The
trivy SBOMs scored 65–80 and the syft ones 70–90. The differences came from flags such as
`missing-version` and, for CycloneDX, `no-root-component`, which cost every syft CycloneDX SBOM 5 points
although it got the same findings as its SPDX twin. trivy's mitmproxy SBOM scored 80 while more than
half its packages were never really checked. The score measures what the document contains, not
whether the platform could use it.

**5. BOMHort closes most of the licence gap and says where each answer came from.** The SBOMs declared
a licence for 58% of packages (syft) and 54% (trivy). BOMHort looked up nearly all of the rest on
deps.dev, which left about 3% unknown for both tools. Every package keeps a `license_source`:
`declared`, the service that answered, or the reason there is no answer (`not-published`,
`no-license-upstream`, `no-purl`, …). See the licence chart and `licenses.csv`.

The full report, with every table and chart, is in
[`results/2026-12-25/report/REPORT.md`](results/2026-12-25/report/REPORT.md).

## If you use an SBOM platform

- Ask which generator produced an SBOM before comparing finding counts across teams or images.
- For Alpine and Debian images, check that OS package PURLs carry `upstream`, or that your platform
  reads the generator's own source-package field.
- Read "no findings" next to a coverage number. A package nobody could look up is not a clean package.

## How it works

```
corpus.json ──► generate ──► stage ──► BOMHort (pinned) ──► collect ──► analyze ──► report
 8 images       syft/trivy   ingest     OSV, licences,       REST API     CSV tables,   HTML, Markdown,
 by digest      × SPDX/CDX   layout     quality scores       snapshots    causes        SVG charts
```

| command | what it does |
|---|---|
| `bomscope corpus check` | validates `corpus.json` (image digests, pinned generator images) |
| `bomscope generate` | pulls each image once by digest, saves it as a tar, runs syft and trivy in Docker; resumable |
| `bomscope stage` | copies the SBOMs into BOMHort's `parent/tag/project` ingest layout |
| `bomscope collect` | waits until every SBOM is fully ingested, then saves the API responses and run metadata |
| `bomscope analyze` | writes CSV tables: packages, findings, pairwise overlap, checkability, licences, causes |
| `bomscope report` | renders `index.html`, `REPORT.md` and the SVG charts |

It uses only the Go standard library. Before comparing, the analysis normalises PURLs: Go `v` prefixes,
PyPI name separators, npm scopes, and deb or rpm epochs written either in the version or as a
qualifier. Rules on the PURLs assign each missed finding one cause. I checked the largest groups by
hand against the SBOMs.

## Reproduce it

You need Docker, Go 1.26 and several GB of free disk. The run downloads the BOMHort build images, the
syft and trivy images, trivy's vulnerability and Java databases, and the eight study images (about
800 MB saved as tars).

```sh
make bench-up     # build and start BOMHort at the pinned commit (Compose project "bomscope")
make corpus       # pull the images and generate the 40 SBOMs (resumes if interrupted)
make run          # stage, ingest, wait, collect, analyze and report into results/<date>/
make bench-down   # stop BOMHort and delete its volumes
```

On the published run, BOMHort ingested all 40 SBOMs in under five minutes. OSV and the registries
change daily, so a rerun on another day will not match exactly. The SBOMs from this run are in
`results/2026-12-25/sboms.tar.gz` if you want to ingest exactly the same inputs.

## Pins

| | |
|---|---|
| BOMHort | [`ecc08e3`](https://github.com/seebom-labs/BOMHort/commit/ecc08e3843a24117a8f937688ff1672e4f642b5f) (2026-12-21) |
| syft | 1.58.0, `anchore/syft@sha256:1be4f32a…` |
| trivy | 0.77.0, `aquasec/trivy@sha256:6c905f47…` |
| platform | linux/amd64 |
| run date | 2026-12-25 |
| BOMHort settings | `SKIP_OSV=false`, `SKIP_GITHUB_RESOLVE=true`, `SBOM_LIMIT=0`, `AUTH_ENABLED=false` |

| image | ecosystem | base | reference |
|---|---|---|---|
| kyverno | Go | distroless static | `ghcr.io/kyverno/kyverno:v1.10.0` |
| prometheus | Go | busybox | `quay.io/prometheus/prometheus:v2.45.0` |
| ksm | Go | distroless | `registry.k8s.io/kube-state-metrics/kube-state-metrics:v2.9.2` |
| verdaccio | npm | Alpine | `verdaccio/verdaccio:5.25.0` |
| nodered | npm | Alpine | `nodered/node-red:3.1.0` |
| certbot | PyPI | Alpine | `certbot/certbot:v2.6.0` |
| mitmproxy | PyPI | Debian slim | `mitmproxy/mitmproxy:9.0.1` |
| keycloak | Maven | UBI micro | `quay.io/keycloak/keycloak:21.1.2` |

Full image digests are in [`corpus.json`](corpus.json). BOMHort settings and ingestion times are in
[`results/2026-12-25/meta.json`](results/2026-12-25/meta.json).

## Limitations

- Eight images, chosen by hand to cover four language ecosystems on different base images. The numbers
  do not generalise to SBOMs at large.
- One version of each generator, with default settings. Other versions or flags may write different PURLs.
- One day of OSV and registry data.
- The GitHub licence resolver was off (no token). That applies to every SBOM equally, but it lowers the
  share BOMHort could resolve.
- Results depend on the BOMHort commit. Known OS-package matching issues such as
  [#941](https://github.com/seebom-labs/BOMHort/issues/941) and
  [#728](https://github.com/seebom-labs/BOMHort/issues/728) may change these numbers once fixed.
- Findings are counted per vulnerability and package, with CVE aliases grouped. They are not a
  severity-weighted measure of risk.

## Related work

The design follows O'Donoghue, Boles, Izurieta and Reinhold, *Impacts of Software Bill of Materials
(SBOM) Generation on Vulnerability Detection* (ACM SCORED 2024). They built SBOMs for 2,313 images
with the same two generators and formats and analysed them with three scanners. What this project adds
is a single fixed consuming platform, a separation of "never checked" from "clean", and a cause for
each difference.

## Paper

A short write-up of the method and results is in [`paper/main.pdf`](paper/main.pdf) (LaTeX source in
[`paper/`](paper), builds with tectonic or on Overleaf). It is a draft, not peer reviewed.

## About this project

I contribute to BOMHort, so read the findings with that in mind. This is an independent project, not
affiliated with or endorsed by the BOMHort maintainers, Anchore or Aqua Security, and not an official
benchmark. I built it with AI assistance and checked the code, the numbers and every claim here
against the data.

## License

Apache-2.0. See [LICENSE](LICENSE).
