# Supplemental Azure evidence · Chapters 02 and 03

The [replay](context.py) checks four pinned v1.0.0 exports against observations in [Part 2](https://www.agenticir.si/research/artex-vs-mizan-chain-part-2). Times are UTC on 6 December. These checks add context to existing rules.

**Key Vault.** I matched the workspace, principal, application and token identifiers across managed identity sign-ins and vault requests. At 19:39, web01 received HTTP 200 for one list and three reads. At 23:01, k8s02 received HTTP 403 for one list. Both cases show `ResultType=Success`. Check the HTTP status and `ResultSignature` before assigning an outcome.

**Cloud Sync.** The same provisioning target entered quarantine at 17:48:50, 21:08:25 and 21:25:14. After the 21:10:59 local reset described by Cruz, SigninLogs shows 18 results of 50126, one 50079 and four successes through the chapter cutoff at 00:05:04 on 7 December. The first success was at 22:59:17. These records establish neither the password used nor when synchronization completed.

Compare the output with [context.json](context.json) using Python 3.11+.

```sh
python3 -B context.py --dataset "/path/to/dataset" > local-context.json
diff -u context.json local-context.json
```
