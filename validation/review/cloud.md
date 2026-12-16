# Azure and VM evidence

[Source adapter](cloud.py) · [Run Command pairing](../tuning/ch02-azure/README.md#optional-vm-context) · [Chapter 04 evidence](../ch04/guest.md)

## Which operations qualify?

I followed the 649 Azure VM Run Command requests that started during the exercise, including results that arrived after it ended. I used the same [pairing code](../tuning/ch02-azure/guest_context.py) on both activity exports and the same Sysmon stream. Each pair requires a stable tenant, subscription and caller, a complete start, acceptance and result, and a single shell launch under the Run Command extension. The process must be inside one interval on that VM. I rejected overlapping candidates and checked the VM name mapping within this cohort. Outside the lab, use a time-valid device-to-resource map.

The adapter groups cloud records by normalized full resource ID and Azure correlation ID. It hashes that pair for the link key and emits Azure evidence once after comparing both views. The process carries no Azure operation ID. The association depends on device identity and time. The replay verifies hashes for two activity logs, two service principal sign-in logs and one Sysmon export.

## COR-003 · Failure after a shell start

[Rule files](../../reviews/01/AOF-COR-003/)

Of 346 accepted operations with a matching process, 344 ended successfully. The adapter retains them as controls. The other two had a strictly ordered acceptance, shell start and failure within three hours. On `web01` the interval from acceptance to failure was about 90 minutes. On `dc01` it was about 171 minutes. The second result fell outside the exercise window. A scheduled implementation needs to retain open requests and revisit delayed outcomes.

These are the two operations already identified by the optional CLD-002 review. Its primary threshold counts distinct VMs in a minute. Here each failed operation can qualify separately. Use the same operation key to avoid duplicate notifications. A shell start does not establish script completion or malicious intent.

## COR-007 · Sign-in before start and execution

[Rule files](../../reviews/01/AOF-COR-007/)

I used the [chapter 08 sign-in selector](../../08-cross-domain-correlation/replay.py) and the successful operations with guest evidence. For each operation, I selected the latest successful service principal sign-in **strictly before its start** for the same tenant and principal object ID. Equal millisecond timestamps from the same identity form one observation retaining the source line numbers. One sign-in can precede multiple operations. The rule counts each operation once.

Both exports had 130 qualifying sign-in rows. All 344 successful operations had an earlier sign-in in the exercise. The adapter retains older sign-ins so the query can reject spans of five minutes or more. At millisecond precision **183** operations met the strict sequence. **60** crossed a fixed five-minute UTC boundary.

| Operation membership | Count |
|---|---:|
| COR-001 and COR-007 | 127 |
| COR-007 only | 56 |
| COR-001 only | 7 |

[COR-001](../tuning/ch08/README.md#vm-process-timing) uses the success record and a fixed bucket. COR-007 uses a rolling interval from sign-in to process start and requires the Run Command start between them. The 183 operations represent associations for review. The logs cannot identify which sign-in authorized an operation. Elastic ingested 150 of the 344 success records before their start records, so the sequence uses event time. The replay does not measure alert delivery.
