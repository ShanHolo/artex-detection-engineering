# Linux · A temporary Python service under postgres

The earlier shell hunt raised 7,796 Defender records on `lnx01` during the exercise. One [END-005](../ch04/linux.md) record has a verifiable path to a listening Python process. The confirmed peer was **loopback**. The three earlier [NET-003 HTTP 404 responses](../ch06/packet-checks.md) on TCP/9911 remain a separate lead.

## Replay

From the repository root, use Python 3.11+ with the AIR-DS-2026-001 v1.0.0 dataset. Both output flags are optional. Keep the two JSON arrays local for engine tests.

```sh
python3 -B validation/review04/linux.py --dataset "$DATASET" --repo . \
  --observations /tmp/for003.json --facts /tmp/cor015.json > /tmp/linux-results.json
diff -u validation/review04/linux.json /tmp/linux-results.json
```

[linux.py](linux.py) pins the relevant triage metadata and process manifest by SHA-256. It checks each of the five nested archive digests and each stored process digest. The [Review 02 reader](../review02/host.py) verifies the two Defender inputs. No archive member is extracted to disk. The script file itself is never opened. The [results](linux.json) include 32 synthetic tests.

## FOR-003 · Snapshot evidence

The Velociraptor Netstat query ran from 06:35:58.142874 to 06:36:02.720828 UTC on 7 December 2026. Use query end as collection time. An inode and the process socket descriptor must agree. Require a unique PID in both process lists, consistent identity and creation time, and agreement between the socket owner's NUL-separated arguments and the recorded command line.

| Observation | Result |
|---|---:|
| TCP4 and TCP6 listeners | 16 + 2 |
| Wildcard binds | 6 |
| Listeners owned by Python | 2 |
| Wildcard Python listener with an explicit script under `/tmp/` | 1 |

TCP4 row 14 identifies socket inode 961039. Pslist and Pstree row 23 identify PID 156617. The other Python listener bound to loopback on TCP/5000. Nine processes shared the interpreter digest. An approved temporary server can satisfy this hunt. A wildcard address alone cannot establish external reachability. The selector covers direct absolute script paths with simple components and excludes wrappers, module invocation and interpreter flags. It uses no account, UID or fixed port filter.

## COR-015 · Earlier events

| 6 December 2026 UTC | Source and line | Event |
|---|---|---|
| 20:03:31.336317 | DeviceProcessEvents 61923 | END-005 shell under postgres |
| 20:03:31.336678 | DeviceProcessEvents 61924 | Intervening nohup image |
| 20:03:31.340139 | DeviceProcessEvents 61927 | Python image |
| 20:03:32.346075 | DeviceNetworkEvents 26253 | TCP/9911 accepted from loopback |

The three image records share PID 156617. Their process unique IDs are zero. Follow each initiating image with exact device ID, hostname, PID, image path, account and creation timestamp. Require the complete wrapper chain and one accepted TCP event matching the Python identity, command line, local address and port. The triage process must agree on image digest, path, account, PID, command and start second. Require that the port argument agrees with the sole listener on that port across both address families.

The shell, Python and accept stages span 1,009,758 µs. Check nondecreasing source times and an exclusive 60-second limit before flooring each timestamp to epoch milliseconds. The wrapper is an upstream identity check. The later snapshot qualifies the group retrospectively. This replay measures neither live alert timing nor continuous socket ownership.

## What memory adds

At 13:04:32.877105 UTC on 7 December, the process capture for that PID contained one exact NUL-delimited argument sequence. The four comparison captures contained none. The reader searches within each stored range and resets its overlap buffer across range boundaries. This supports the recorded invocation. A PID and matching arguments alone cannot prove one uninterrupted process lifetime.

Runtime upload metadata row 179 places script creation at 20:03:32.168092263 UTC on 6 December, after the Defender Python start. The sources do not establish which exact file bytes ran. No process-specific accepts tie the three HTTP requests to this service. A later listener snapshot cannot resolve that gap.
