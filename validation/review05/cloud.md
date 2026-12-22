# AOF-COR-019 · Which credential was used?

I reproduced the application activity in Renzon Cruz’s [Part 2](https://www.agenticir.si/research/artex-vs-mizan-chain-part-2), under “New Credentials on the Vendor Application”, using the **v1.0.0 Azure exports**. This replay relies on five defender-side files. It does not read the agent transcripts or the later Microsoft collection.

## Two additions, one used credential

The three CLD-005 audit changes cover two application objects. The creation on the other object has empty old and new password lists in its audit event. The two SIM-Vendor updates each add one password identifier. Both sign-ins below carry the identifier introduced in the second update.

| Added in AuditLogs, UTC | Graph 200, UTC | Sign-in CreatedDateTime, UTC | Sign-in TimeGenerated, UTC |
|---|---|---|---|
| 23:22:02.108 | 23:22:02.146 | No matching use observed | — |
| 23:24:43.333 | 23:24:43.362 | 23:25:13.934 | 23:27:36.427 |
| 23:24:43.333 (same key) | 23:24:43.362 | 23:35:32.884 | 23:36:37.687 |

All times are on 6 December 2026, truncated to milliseconds. The first matching sign-in occurred about 31 seconds after the second addition. Its log timestamp follows the sign-in by roughly 142 seconds. Neither field measures alert delivery.

**Why five denials?** Across the full chapter window, Graph logged five HTTP 403 responses and two 200 responses for POST requests to this application’s addPassword endpoint. Restricting the count to the user who added the credentials gives two denials and two successes. The other three denials came from another user. Each successful request shares its tenant, target application object, initiating user and UTC second with an audit update. Graph request IDs and audit correlation IDs differ. The Graph comparison adds context and does not determine the credential link.

## How to reproduce it

Run from the folder containing [cloud.py](cloud.py) with Python 3.11 or later and the extracted [AIR-DS-2026-001](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) dataset. The script checks the five compressed files against pinned SHA-256 digests before parsing each one. The paths are relative to the dataset root.

```sh
python3 -B cloud.py --dataset "/path/to/dataset" > local-cloud.json
diff -u cloud-results.json local-cloud.json
```

[Expected summary](cloud-results.json) · The original chapter interval starts on 6 December at 18:46:01 UTC inclusive and ends on 7 December at 00:05:04 UTC exclusive. This leaves less than an hour of observation for **both** additions. Keep both in the containment review. The first could have been used after the cutoff.

1. Reconcile successful certificate and secret management events by audit ID. Take only the new password identifiers in the structured application target’s `KeyDescription` array. Comparing the complete lists prevents the second update from counting the original password twice.
2. Resolve the application object through the directory snapshot to a single client ID, then to a local service principal for that owner tenant. The snapshot supplies identity mapping only. A deployment should use a tenant-scoped mapping valid at event time and handle cross-tenant applications separately.
3. Match successful client-secret sign-ins on directory tenant, client ID, service principal ID and `ServicePrincipalCredentialKeyId`. Require a sign-in after the addition and less than one hour later, within the exercise window. A missing credential ID leaves usage attribution open. An authorized rotation can also produce this pattern.
4. Keep every observed use in the summary. The optional `--facts NEW_FILE` produces two added rows and one first-use row, with hashed identifiers. The first use is selected by `CreatedDateTime`, then sign-in ID. Preserve this file privately and exclude it from published artifacts.

The offline replay exercises the mapping and event selection. Query-engine results, late-arrival handling and production false-positive rates require separate tests.
