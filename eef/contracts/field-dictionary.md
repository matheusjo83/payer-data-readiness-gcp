# Field dictionary: pdr.cec/1.0

Generated from `cec-v1.schema.json` by `python3 tools/eef/eef.py dictionary`; do not edit by hand.

## Document fields

| field | type | required | description |
|---|---|---|---|
| `schema` | const `pdr.cec/1.0` | yes |  |
| `experiment` | object | yes |  |
| `experiment.id` | string matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` | yes |  |
| `experiment.title` | string | yes |  |
| `experiment.kind` | one of `spike`, `campaign`, `benchmark`, `rehearsal` | yes |  |
| `experiment.authorization` | string |  |  |
| `experiment.collection_mode` | one of `live`, `retrospective`, `simulated` | yes |  |
| `experiment.classification` | object | yes |  |
| `experiment.classification.status` | one of `observed`, `estimated`, `hypothesis`, `simulated`, `validated_offline`, `validated_authenticated`, `pending`, `not_collected`, `not_applicable`, `failed`, `partial` | yes |  |
| `experiment.classification.summary` | string | yes |  |
| `experiment.window` | interval |  |  |
| `provider` | object | yes |  |
| `provider.name` | one of `gcp`, `aws`, `azure`, `local` | yes |  |
| `provider.region` | value | yes |  |
| `provider.zone` | value |  |  |
| `application` | object | yes |  |
| `application.repository` | string | yes |  |
| `application.version` | string | yes |  |
| `application.commit` | string matching `^[0-9a-f]{7,40}$` | yes |  |
| `application.upstream` | object | yes |  |
| `application.upstream.tag` | string | yes |  |
| `application.upstream.commit` | string matching `^[0-9a-f]{7,40}$` | yes |  |
| `configuration` | array of item |  |  |
| `dataset` | object |  |  |
| `dataset.generator` | string |  |  |
| `dataset.seed` | value |  |  |
| `dataset.volume` | array of item |  |  |
| `dataset.synthetic` | boolean |  |  |
| `resources` | array of resource |  |  |
| `relations` | array of object |  |  |
| `relations[].from` | string | yes |  |
| `relations[].to` | string | yes |  |
| `relations[].kind` | string | yes |  |
| `relations[].evidence` | string | yes |  |
| `lifecycle` | object | yes |  |
| `lifecycle.checkpoints` | array of checkpoint | yes |  |
| `lifecycle.events` | array of event |  |  |
| `tests` | array of test | yes |  |
| `metrics` | array of metric | yes |  |
| `security` | object |  |  |
| `security.identities` | array of item |  |  |
| `security.findings` | array of finding |  |  |
| `security.controls` | array of item |  |  |
| `failures` | array of object |  |  |
| `failures[].id` | string | yes |  |
| `failures[].description` | string | yes |  |
| `failures[].status` | one of `observed`, `estimated`, `hypothesis`, `simulated`, `validated_offline`, `validated_authenticated`, `pending`, `not_collected`, `not_applicable`, `failed`, `partial` | yes |  |
| `failures[].recovery` | string |  |  |
| `failures[].recovery_time` | value |  |  |
| `failures[].evidence` | string |  |  |
| `costs` | object | yes |  |
| `costs.original_currency` | string matching `^[A-Z]{3}$` | yes |  |
| `costs.entries` | array of cost | yes |  |
| `costs.reconciliation` | object | yes |  |
| `costs.reconciliation.status` | one of `observed`, `estimated`, `hypothesis`, `simulated`, `validated_offline`, `validated_authenticated`, `pending`, `not_collected`, `not_applicable`, `failed`, `partial` | yes |  |
| `costs.reconciliation.next_reading` | string |  |  |
| `costs.reconciliation.note` | string |  |  |
| `cleanup` | object | yes |  |
| `cleanup.status` | one of `observed`, `estimated`, `hypothesis`, `simulated`, `validated_offline`, `validated_authenticated`, `pending`, `not_collected`, `not_applicable`, `failed`, `partial` | yes |  |
| `cleanup.verified_by` | string |  |  |
| `cleanup.started_at` | string matching `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$` |  |  |
| `cleanup.finished_at` | string matching `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$` |  |  |
| `cleanup.residuals` | array of item |  |  |
| `provenance` | object | yes |  |
| `provenance.sources` | array of object | yes |  |
| `provenance.sources[].path` | string | yes |  |
| `provenance.sources[].sha256` | string matching `^[0-9a-f]{64}$` | yes |  |
| `provenance.sources[].role` | one of `original`, `derived` | yes |  |
| `provenance.sources[].note` | string |  |  |
| `provenance.transformations` | array of string |  |  |
| `provenance.generator` | object | yes |  |
| `provenance.generator.name` | string | yes |  |
| `provenance.generator.version` | string | yes |  |
| `provenance.generator.commit` | string |  |  |
| `limitations` | array of string | yes |  |
| `platform` | object |  |  |
| `platform.gcp` | object |  |  |
| `platform.aws` | object |  |  |
| `platform.azure` | object |  |  |
| `platform.local` | object |  |  |
| `extensions` | object |  |  |

## Shared definitions

### `checkpoint`

object

| field | type | required |
|---|---|---|
| `name` | one of `preflight`, `lease_acquisition`, `provisioning`, `post_provision_inventory`, `effective_configuration`, `execution_start`, `execution_sampling`, `functional_tests`, `failure_recovery_tests`, `evidence_export_before_cleanup`, `cleanup`, `post_cleanup_audit`, `financial_reconciliation` | yes |
| `status` | one of `observed`, `estimated`, `hypothesis`, `simulated`, `validated_offline`, `validated_authenticated`, `pending`, `not_collected`, `not_applicable`, `failed`, `partial` | yes |
| `started_at` | string matching `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$` |  |
| `ended_at` | string matching `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$` |  |
| `duration` | value |  |
| `source` | string | yes |
| `errors` | array of string |  |
| `limitations` | array of string |  |
| `attempts` | integer |  |

### `cost`

object

| field | type | required |
|---|---|---|
| `kind` | one of `authorized_envelope`, `estimate`, `provisional_observation`, `billed_gross`, `credits`, `discounts`, `net`, `residual` | yes |
| `value` | value | yes |
| `currency` | string matching `^[A-Z]{3}$` | yes |
| `service` | string |  |
| `period` | interval |  |
| `period_note` | string |  |
| `fx` | object |  |
| `source` | string |  |

### `event`

object

| field | type | required |
|---|---|---|
| `at` | string matching `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$` | yes |
| `name` | string | yes |
| `source` | string | yes |
| `status` | one of `observed`, `estimated`, `hypothesis`, `simulated`, `validated_offline`, `validated_authenticated`, `pending`, `not_collected`, `not_applicable`, `failed`, `partial` |  |

### `finding`

object

| field | type | required |
|---|---|---|
| `id` | string | yes |
| `severity` | one of `critical`, `high`, `medium`, `low`, `info`, `unknown` | yes |
| `status` | one of `observed`, `estimated`, `hypothesis`, `simulated`, `validated_offline`, `validated_authenticated`, `pending`, `not_collected`, `not_applicable`, `failed`, `partial` | yes |
| `component` | string |  |
| `note` | string |  |

### `interval`

object

| field | type | required |
|---|---|---|
| `start` | string matching `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$` | yes |
| `end` | string matching `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$` | yes |

### `item`

object

| field | type | required |
|---|---|---|
| `key` | string matching `^[a-z0-9][a-z0-9_.-]*$` | yes |
| `value` | value | yes |

### `metric`

object

| field | type | required |
|---|---|---|
| `name` | string matching `^[a-z0-9][a-z0-9_.]*$` | yes |
| `unit` | one of `s`, `ms`, `min`, `h`, `bytes`, `KiB`, `MiB`, `GiB`, `bytes/s`, `MiB/s`, `GiB/h`, `percent`, `ratio`, `count`, `count/s`, `vCPU`, `USD`, `BRL`, `EUR`, `USD/h` ... | yes |
| `status` | one of `observed`, `estimated`, `hypothesis`, `simulated`, `validated_offline`, `validated_authenticated`, `pending`, `not_collected`, `not_applicable`, `failed`, `partial` | yes |
| `source` | string | yes |
| `interval_s` | number/null |  |
| `aggregation` | one of `sample`, `mean`, `max`, `min`, `sum`, `p50`, `p95`, `p99`, `rate`, `last` |  |
| `samples` | array of object |  |
| `summary` | value |  |
| `context` | string |  |
| `extrapolation` | boolean |  |

### `resource`

object

| field | type | required |
|---|---|---|
| `id` | string | yes |
| `category` | one of `project_or_account`, `database`, `object_store`, `document_store`, `container_service`, `batch_job`, `workflow`, `container_registry`, `virtual_machine`, `identity`, `access_policy`, `budget`, `network`, `secret`, `monitoring`, `logging`, `other` | yes |
| `native_type` | string | yes |
| `layer` | one of `control_plane`, `campaign`, `identity_security`, `orchestration`, `processing`, `persistence`, `observability`, `lifecycle` |  |
| `phases` | object | yes |
| `effective_config` | array of item |  |

### `status`

one of `observed`, `estimated`, `hypothesis`, `simulated`, `validated_offline`, `validated_authenticated`, `pending`, `not_collected`, `not_applicable`, `failed`, `partial`

### `test`

object

| field | type | required |
|---|---|---|
| `id` | string | yes |
| `title` | string | yes |
| `outcome` | one of `passed`, `failed`, `observed`, `not_measured`, `partial`, `error`, `not_run` | yes |
| `status` | one of `observed`, `estimated`, `hypothesis`, `simulated`, `validated_offline`, `validated_authenticated`, `pending`, `not_collected`, `not_applicable`, `failed`, `partial` | yes |
| `duration` | value |  |
| `finding` | string |  |
| `evidence` | string |  |

### `timestamp`

string matching `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$`

### `unit`

one of `s`, `ms`, `min`, `h`, `bytes`, `KiB`, `MiB`, `GiB`, `bytes/s`, `MiB/s`, `GiB/h`, `percent`, `ratio`, `count`, `count/s`, `vCPU`, `USD`, `BRL`, `EUR`, `USD/h` ...

### `value`

object

| field | type | required |
|---|---|---|
| `value` | number/string/boolean/null | yes |
| `unit` | one of `s`, `ms`, `min`, `h`, `bytes`, `KiB`, `MiB`, `GiB`, `bytes/s`, `MiB/s`, `GiB/h`, `percent`, `ratio`, `count`, `count/s`, `vCPU`, `USD`, `BRL`, `EUR`, `USD/h` ... |  |
| `status` | one of `observed`, `estimated`, `hypothesis`, `simulated`, `validated_offline`, `validated_authenticated`, `pending`, `not_collected`, `not_applicable`, `failed`, `partial` | yes |
| `source` | string |  |
| `note` | string |  |
| `evidence` | string |  |
