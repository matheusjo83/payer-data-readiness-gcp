# ADR 0021: Protection of the lakehouse objects against deletion

Status: **Accepted as direction by the owner** (2026-12-30, doc 05), **conditional** on the analysis of compatibility and costs below, before S-01B. **No operational effect:** no permission, bucket or Terraform changes with this record.

## Context

When the reply to a COMMIT is lost, DuckLake was seen on local disk deleting files of a write that had been done (doc 107 §1). Whether it does so on Cloud Storage is a hypothesis. Today the job role can delete objects, and the lakehouse bucket keeps neither versions nor deleted objects.

## Direction

Both together, because each covers what the other does not:

1. **Least right to delete.** The identity that writes data does not delete it. Maintenance that must delete (compaction, expiry, orphans) runs with a separate identity, and only when no write is unknown.
2. **Recoverable objects.** What is deleted by mistake can be brought back for a limited time, by object versions or by soft delete.

## To answer before S-01B

| Question | Where |
|---|---|
| Does DuckLake accept the refusal to delete, or does a normal write fail or stay unfinished? | local first, with the real engine (not authorized yet); then S-01B |
| Which operations need the right: replacing an object, incomplete uploads, compaction, expiry? | reading of the code, then S-01B |
| Do the restored files have the same content and names that the catalog expects? | S-01B |
| Versions or soft delete? Soft delete keeps objects for at least 7 days when it is on; old versions can have a rule of their own. Both are billed as normal storage | estimate with the volume of the benchmark, before S-01B |
| Does the protection get in the way of deleting the temporary project and of its cost limit? | cleanup rehearsal |

## Consequences

If the engine needs the right to delete, item 1 returns to the owner with the evidence, and item 2 alone is not presented as equivalent. The rules of doc 107 stay necessary: protection makes a loss recoverable, it does not decide whether a write was done.
