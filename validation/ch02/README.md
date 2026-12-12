# Reproduce the Chapter 02 checks

[Results](RESULTS.md) · [Field mappings](../../02-cloud-detection-engineering/VALIDATION.md) · [Chapter](../../02-cloud-detection-engineering/README.md)

Run these commands from the repository root with Python 3.11 or later. Each check can run separately. The source exports stay local.

## Check the schemas and evidence

Use PyYAML and jsonschema with the two schema files from [SigmaHQ revision ba9251a](https://github.com/SigmaHQ/sigma-specification/tree/ba9251aa834b11a70dbf80836b453dba99c5159e). Set `SIGMA_SCHEMAS` to the directory containing `sigma-detection-rule-schema.json` and `sigma-correlation-rules-schema.json`. Set `DATASET` to the local [v1.0.0 dataset](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) directory that contains `Azure Logs` and `ELK Logs`.

```sh
python3 validation/ch02/verify.py "$SIGMA_SCHEMAS" --dataset "$DATASET"
```

Omit `--dataset "$DATASET"` for schema and query snapshot checks only. To inspect the two aggregate reports separately, these scripts use only the standard library.

```sh
python3 02-cloud-detection-engineering/replay.py "$DATASET"
python3 02-cloud-detection-engineering/role_pairs.py "$DATASET"
```

## Rebuild the Sigma conversions

Use an isolated environment with pySigma 1.1.0, pySigma-backend-kusto 1.0.1, pySigma-backend-elasticsearch 2.0.3 and PyYAML. The converter reads the five fixed rule files and disables online ATT&CK enrichment. Compare its JSON output to [the saved conversion](converted.json). The unsupported Kusto correlation is an expected result.

```sh
python3 validation/ch02/convert.py
```

## Run the synthetic queries

Use fresh, disposable local instances. The [tested workflow](https://github.com/ShanHolo/artex-detection-engineering/blob/593d18fc1be9da5d999f916be4482cba113bda75/.github/workflows/ch02-native.yml) records the container settings and startup steps. Use the Kusto emulator only after accepting [Microsoft's terms](https://learn.microsoft.com/azure/data-explorer/kusto-emulator-install#install-the-kusto-emulator). Keep both services on loopback and remove the disposable containers when done.

```sh
python3 validation/ch02/native.py kql
python3 validation/ch02/native.py esql
```

The [Kusto adapter](kusto_lab.py) supplies in-memory tables to the emulator on port 8080. The [Elastic adapter](elastic_lab.py) creates temporary indices and aliases on port 9200. It expects an empty lab and refuses to proceed if matching Azure data already exists. The [test harness](native.py) reads the native rule files and saved conversions, then checks the exact matches. See [the results](RESULTS.md) for the six expected diagnostic differences.
