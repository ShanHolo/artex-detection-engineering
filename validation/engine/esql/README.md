# ES|QL syntax checks for chapters 03 and 08

The five queries parsed without lexer or parser errors. The same checker rejected a query ending in an incomplete `WHERE event.code ==` condition. [Results](results.json) pin the tested queries by SHA-256.

## Reproduce

From the repository root, use Python 3.10+, Java 21 and curl. Review [the dependency URLs and hashes](sources.json) first. The first run downloads public build inputs to a cache outside the repository. The checker only reads query files locally.

```sh
python3 validation/engine/esql/check.py --cache /tmp/artex-esql-check --report /tmp/artex-esql-results.json
diff -u validation/engine/esql/results.json /tmp/artex-esql-results.json
```

Add `--offline` to require existing, hash-verified files in the cache. Use `--java /path/to/java` to specify another Java 21 executable. Omit `--cache` for a temporary build that removes all downloaded inputs when it exits.

## Scope

The check generates a lexer and parser from the [Elasticsearch v9.6.0 grammar](https://github.com/elastic/elasticsearch/tree/v9.6.0/x-pack/plugin/esql/src/main/antlr) with ANTLR 4.13.2, then compiles them with Eclipse ECJ 3.40.0. It uses Elastic’s original LexerConfig and ParserConfig classes. Small local adapters disable development commands and EXTERNAL, and supply an exception class for the unused PromQL path. The parser consumes each entire query through its `statements` rule and reports both lexer and parser errors.

This checks grammar only. It cannot confirm function availability, argument types, index mappings, field cardinality, permissions, query results or scheduled detection behavior. Those checks require a configured Elasticsearch instance. The upstream grammar and Java dependencies remain subject to their own licenses.
