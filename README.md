# Swamp Titi

**Swamp Titi is a fully agentic AI research framework for investigating business-logic and authorization flaws across multi-step application workflows.** It tracks each hypothesis from an observation to a reviewed finding. The question behind each verdict is concrete: which actor was allowed to change which record, and what state did the service actually commit?

This repository publishes offline Android analysis and evidence utilities. Researchers can compare builds, redact credentials from JSON, and check the integrity of saved artifacts. The multi-agent runtime is part of the broader development project.

[Agent roles](#agent-roles) · [Workflow](#workflow) · [Run the CLI](#run-the-cli) · [Recorded results](#recorded-results) · [Implementation notes](#implementation-notes)

## Agent roles

The framework defines five roles. The **orchestrator** maintains the hypothesis queue and saves checkpoints so a review can resume with its history intact. The **analyst** interprets changes in client artifacts. The **collector** correlates those observations with traffic recorded within the engagement scope. The **verifier** checks the claim against observed application state. The **skeptic** reviews whether the evidence supports the verdict.

The review record matters when interpreting a finding. The default skeptic runs a deterministic local audit. A live model review is optional. Reports retain draft status while evidence checks are outstanding, and submission is manual.

## Workflow

![Two related workflows. The public CLI turns Android builds into inventories and a release comparison. The broader research project records a security hypothesis, compares the observed state with the expected state, and reviews the evidence.](docs/images/workflow.png)

One regression test in the broader research project captures why this distinction matters. A service acknowledges a write, but a subsequent read still returns the original title. The verifier keeps the result as a hypothesis. In the paired case, the same acknowledgement is followed by a read showing the expected change, and the assertion passes. The response to the write is identical in both cases. The difference is what the service actually stored.

That test lives in the development project. The Android CLI covers the upper row of the diagram. It can tell you that a build gained a permission or a previously indexed component became exported. Claims about ownership, authorization or persisted state require evidence from the running application.

## Run the CLI

From a checkout, use Python 3.11 or later. The default commands use the standard library.

```sh
python -m swamp_titi index builds/old.apk out/old
python -m swamp_titi index builds/new.apk out/new
python -m swamp_titi diff out/old/index.json out/new/index.json
```

Use a fresh output directory for each index. For a split install, pass the directory containing the APKs. The indexer processes `base.apk` first when present. Add `--jadx` to an index command to request decompilation with a local jadx installation. The diff command writes JSON to standard output.

## Review saved evidence

Read a local JSON record and print a copy with recognized credential fields masked. The example uses a synthetic header. Review free text and application-specific fields before sharing output.

```sh
python -m swamp_titi.evidence redact examples/evidence/input.json
python -m swamp_titi.evidence check examples/evidence/manifest.json
```

The second command checks each listed artifact against the byte count and SHA-256 in a BB V13 evidence manifest. Keep the manifest alongside its files. A nonzero exit indicates an unreadable, malformed or mismatched record. A successful check establishes agreement with the supplied manifest. Provenance depends on obtaining that manifest from a trusted source.

## Recorded results

**Packaged Android app.** An offline run on Binary Eye 1.27.1 (version code 63) indexed `de.markusfisch.android.binaryeye` and returned **6 permissions, 5 components and 1,013 class entries**. These counts describe this APK as parsed by this indexer. The record includes the input SHA-256 so another reader can identify the exact build. [Recorded summary](examples/binaryeye-summary.json)

**Reproducible release diff.** Run `python example.py` to create and compare two small APK-format fixtures. Version 1.2 adds the camera permission. The excerpt below shows two fields from the generated diff. [Full captured output](examples/release-diff.json) · [Fixture source](example.py)

```json
{
  "added_permissions": ["android.permission.CAMERA"],
  "has_backend_delta": false
}
```

The two values can coexist because the comparator sets `has_backend_delta` when it sees an added URL, API path or SDK hint. A permission change alone leaves the flag false. A server-side change can also leave the flag false if the client ships the same strings.

## Implementation notes

| When reading a result | Relevant implementation detail |
| --- | --- |
| A component appears under `newly_exported_components` | The comparator matches components by type and name, then compares their indexed export flags. Newly seen components have a separate field. |
| A URL disappears from the diff inputs | The index keeps at most 2,500 URLs and 1,500 API paths per merged inventory. Large builds can cross a cutoff between releases. |
| An SDK or route appears in an inventory | String matches can come from bundled libraries or unused code. Runtime reachability is a separate question. |

[Manifest parsing and indexing](swamp_titi/index.py) · [Comparison fields and limits](swamp_titi/delta.py) · [CLI entry point](swamp_titi/__main__.py)

## License

[MIT](LICENSE) · Maintained by [Zhfrn88](https://github.com/Zhfrn88).
