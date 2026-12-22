"""Generate the public synthetic plan. No source logs or identities are used."""
import json

RULES = {
    "017": ("dcrepl", ("command", "process", "replication"), 120_000),
    "018": ("cert", ("issued", "ticket"), 3_600_000),
    "019": ("appkey", ("added", "used"), 3_600_000),
}
T0 = 1_798_000_000_000


def build():
    rows, expected = [], {}
    for number, (stream, stages, span) in RULES.items():
        expected[number] = []

        def case(name, match=False):
            key = [f"tenant-{number}", "asset-a", number + "-" + name]
            if match:
                expected[number].append(key)
            return [dict(Scope=key[0], Device=key[1], Stream=stream, Stage=s,
                         EventMs=T0 + 300*i, LinkId=key[2], RecordId=key[2]+"/"+s)
                    for i, s in enumerate(stages)]

        rows.extend(case("normal", True))
        rows.extend(case("authorized", True))  # Valid behavior still merits context.
        rows.extend(reversed(case("delayed", True)))
        group = case("redelivery", True)
        rows.extend(group + group)
        group = case("tie", True)
        rows.extend(dict(r, EventMs=T0) for r in group)
        for label, offset in [("under", -1), ("edge", 0), ("over", 1)]:
            group = case(label, offset < 0)
            group[-1]["EventMs"] = T0 + span + offset
            rows.extend(group)
        for i in range(len(stages)):
            group = case(f"missing-{i}")
            rows.extend(group[:i] + group[i+1:])
        for field in ("Scope", "Device", "LinkId", "RecordId", "Stage", "Stream", "EventMs"):
            group = case("no-" + field)
            group[-1][field] = 0 if field == "EventMs" else ""
            rows.extend(group)
        for field in ("Scope", "Device", "LinkId", "Stream"):
            group = case("split-" + field)
            group[-1][field] += "-other"
            rows.extend(group)
        group = case("reverse")
        group[-1]["EventMs"] = T0 - 1
        rows.extend(group)
        group = case("reused-id")
        group[-1]["RecordId"] = group[0]["RecordId"]
        rows.extend(group)
        group = case("conflict")
        rows.extend(group + [dict(group[0], EventMs=T0+1)])
        group = case("extra-row")
        rows.extend(group + [dict(group[-1], RecordId="another-"+number)])
        group = case("wrong-result")
        group[-1]["Stage"] = "denied"
        rows.extend(group)
        if number == "017":
            group = case("out-of-order-process")
            group[1]["EventMs"] += 500
            rows.extend(group)
        # Repeated key in another scope and on another asset is a separate hit.
        for field, ix in [("Scope", 0), ("Device", 1)]:
            group = case("normal")
            rows.extend(dict(r, **{field: "other"}) for r in group)
            key = list(expected[number][0])
            key[ix] = "other"
            expected[number].append(key)
        expected[number].sort()
    return dict(rows=rows, expected=expected)


if __name__ == "__main__":
    print(json.dumps(build(), indent=2))
