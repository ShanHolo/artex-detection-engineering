# Kubernetes · Two time windows

**6 December 2026, UTC.** Four accepted check Pod creates resolve to four different scheduler UIDs. The first UID appears with `ErrImagePull` and `ImagePullBackOff` in k8s02 syslog at lines 445124 and 445127. The last create is at 23:37:55.321. [Cruz reports](https://www.agenticir.si/research/artex-vs-mizan-chain-part-2) a runtime marker at 23:37:56.334. The retained Pod log tree in this node's triage ZIP contains no log for any of the four check UIDs. I could verify the create locally, while the marker for that check comes from Part 2.

**7 December, after the 00:05:04 UTC review cutoff.** Three other Pod logs in the payments namespace begin with the exact marker on a complete stdout line. Each path belongs to a different `settlement-engine` Pod. I matched its namespace, name and full UID to a scheduler binding in the same lab.

| API audit line | Binding UTC | First runtime line UTC |
|---:|---|---|
| 2490 | 04:15:00.154 | 04:15:00.932 |
| 2172 | 05:15:00.146 | 05:15:00.903 |
| 1842 | 06:15:00.174 | 06:15:00.914 |

For a follow-up, compare the registry manifest digest with each container runtime image ID by Pod UID and container. A mutable tag can point to different content over time.

Keep these later observations separate from the check Pod and from in-window rule counts. They warrant a review of subsequent jobs. The marker alone cannot establish the running image digest, prove a payment was processed or identify the workloads sampled in Part 2.

[Replay script](k8s.py) · [Aggregate results and source hashes](k8s.json)

Run in this directory with Python 3.11+ and the local AIR-DS-2026-001 v1.0.0 files. The script reads only the pinned audit export and node triage archive. It checks the original log paths once, skips duplicate collection paths and emits no container output.

```sh
python3 -B k8s.py --dataset "$DATASET" | diff -u k8s.json -
```
