# 84. Technical alert: CVE-2026-111497 (Brotli) in the original and AWS projects

Status: **information only**, 2026-12-23. No other repository was changed, and no issue or pull request was opened in one. It is for the owner to decide what to do with it.
It uses only public files of both repositories, read on that date: the original at v3.10.0 (its `main` has the same DuckDB version) and AWS at `main`.

**Update 2026-12-23 (D10):** the owner takes the alert personally to the sessions of the original and AWS projects, in a longer version kept outside this repository. New facts, which
complete the text below:

- **HAPI:** in the image's inventory, only the font library `libfreetype6` depends on `libbrotli1` [M], so Brotli probably does not handle HTTP requests [H]. In the original, the HAPI
  servers publish no port on the host [M]. HAPI stays first because it is a network server with ten other Critical findings (doc 50 §2).
- **pyarrow:** NVD lists Apache Arrow up to 26.0.0 as affected [M]. The version inside the installed package was not read [H].

## 1. Alert

Three components of the shared stack contain a version of Brotli affected by a flaw that is **Critical and exploited in practice** (details and sources in
[doc 83](83-duckdb-options.md) §2). Two of them hide it inside a compiled file, where an ordinary scan may not see it.

| Component | Brotli inside | Original | AWS | Corrected in |
|---|---|---|---|---|
| **DuckDB 1.5.6** | 1.1.0 [M] | `requirements.txt` and `dashboard/requirements.txt` | the pipeline image installs the original's requirements | 2.0.1; nothing in 1.5 yet |
| **pyarrow 25.0.1** | 1.2.0, by its build definition [M]; the package itself was not opened [H] | `requirements.txt` | the same | 26.0.1 [M]; no 25.x correction, and 26 no longer accepts NumPy 1 |
| **HAPI FHIR `v8.12.0-2`** | system library [M, scan of doc 27] | `docker-compose.yml` | the same image, by digest, in its `upstream.lock` [M] | a newer system package (docs 27 and 33) |

GCP has the same DuckDB and pyarrow versions, by the same pin. Its HAPI candidate already has the corrected library.

## 2. Exposure

| Question | Finding |
|---|---|
| Does the program read Parquet from third parties? | **none found** in the 213 files read of the original and 247 of AWS. The inputs found are CSV and JSON |
| Where does Parquet come from? | DuckLake writes it itself, in a local folder (original) or in an S3 bucket (AWS) |
| Does anything ask for Brotli compression? | none found |
| What would an attacker need? | to put a crafted file where the lakehouse reads: write access to the folder or bucket, or to the catalog |
| pyarrow | used to build tables in memory, in the files found; no Parquet read through it was found |
| HAPI | a network service: whether it accepts Brotli from a client was **not checked**. Of the three, the first to examine |

**Assessment:** the components are vulnerable; the known ways in are narrow for DuckDB and pyarrow, given synthetic data. This is an assessment of **priority, not a
waiver**: the gate of this project does not accept "not reachable" as a reason to pass.

## 3. Suggestions for the owner

1. **HAPI first**, in any environment open to a network: update the system library or the image.
2. **Do not read Parquet files from outside** with DuckDB 1.5.6 or pyarrow 25.0.1. This also avoids the two other flaws of DuckDB 1.5.6 (doc 83 §3).
3. **AWS:** confirm that only the pipeline can write to the lakehouse bucket.
4. **pyarrow:** assess 26.0.1 or later in the original; check NumPy first.
5. **DuckDB:** plan the 2.0 line in the original, then in each cloud (doc 83 §6). The macro `npi_check_digit_valid.sql` must change first; the new syntax already works in 1.5.6.
6. **Scans:** list the libraries inside compiled packages; the package version alone does not show them.

## 4. Limits

- Reading of public files by text patterns; test, document and evidence folders were left out. The state of deployed environments is not known.
- AWS declares the original's v3.9.0 as its base; the original's requirements at v3.9.0 have the same DuckDB and pyarrow versions.
- Azure was not assessed: it was not in the request.
