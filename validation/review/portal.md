# COR-004 · Which IIS worker started the shell?

[Rule files](../../reviews/01/AOF-COR-004/) · [Adapter](portal.py) · [Endpoint replay](../../04-endpoint-detection/replay.py)

The lab recorded 1,415 successful POSTs to four ASP.NET paths, 23 file creation events and 190 direct shell starts under IIS. **Nine shell starts** met the review conditions. They shared seven POST records and three writes. Two of the nine had a matching Defender start. The counts describe candidate process sequences. A request identifier is missing on the process events.

| Disposition of Sysmon shell starts | Count |
|---|---:|
| One eligible route with unambiguous selected timestamps | 9 |
| Tied observations at millisecond precision | 64 |
| Multiple eligible paths after removing tied cases | 22 |
| No eligible path in the window | 95 |

## How to reproduce a candidate

The adapter verifies five exports against the pinned chapter 04 hashes and checks the published replay. It uses Sysmon as the primary process source and checks Defender separately. The 22 matching Defender shell starts across the exercise are already represented in Sysmon.

1. Map only the IIS site `MizanPay` on `web01.corp.mizanchain.com` to `web01` and `C:/inetpub/mizanpay`. Match HTTP 200 POSTs under uploads ending in `.aspx` or `.ashx` by full, case-normalized path. Skip unsafe or ambiguous paths.
2. For each new shell, take the most recent IIS creation event per path in the preceding five minutes. Its worker entity ID and PID must match the shell parent on that host. A later write supersedes an earlier write even when the earlier one would have matched.
3. Select the latest matching POST after that write and before the shell. Reject tied latest observations, multiple eligible paths and duplicate child identities. Require strictly increasing event times in milliseconds and a total span under five minutes. Key by host, worker and child identity. The selection identifies a nearby request for review. It cannot determine which file version handled it or which request caused the shell.

For the first case, Sysmon line 498672 recorded the write at 19:39:22.385 UTC on 6 December 2026. IIS line 28994 recorded a POST at 19:39:25.000. Sysmon line 498651 recorded the shell at 19:39:29.819. Line numbers start at one after decompression.

Before deploying, validate the site and worker mapping, precision and clock skew on the intended sources. Revisit late arrivals. An approved diagnostic handler can match. Review its owner and change history. The 25 adapter checks cover selectors, competing routes, changed workers, overwritten files, repeated identities, time boundaries and selection order.
