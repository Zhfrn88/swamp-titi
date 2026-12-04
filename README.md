# Swamp Titi

Swamp Titi investigates business-logic and authorization flaws in multi-step application workflows. Each API response can look correct in isolation while the workflow as a whole violates a security rule. For example, if an approval applies to a particular version of a record, does the final action still refer to the version that was approved? Answering that question requires evidence about the actor, the approved state and the state the system ultimately committed.

## What this repository contains

The public CLI covers one part of that research: identifying changes in the Android client that warrant closer review. It inventories an APK or split-APK directory and compares builds, including their declared components, permissions, URL strings and API paths. A newly observed path can point a reviewer toward a changed workflow. Establishing a logic flaw requires separate evidence of how the service behaves across that workflow.

The CLI runs locally with Python 3.11+ and the standard library.

## Compare two builds

From the repository root, run the following commands with your own APKs. Give each build a fresh output directory.

```sh
python -m swamp_titi index app-old.apk old-build
python -m swamp_titi index app-new.apk new-build
python -m swamp_titi diff old-build/index.json new-build/index.json
```

Pass a directory containing `base.apk` and its splits in place of either APK. Add `--jadx` to an index command to request Java sources if jadx is available on your PATH.

## Reading the results

| Output | What to inspect |
| --- | --- |
| Build inventory | Package and version, manifest permissions, declared components, deep links and framework hints |
| Release diff | Added permissions and classes, components that became exported, and changes to URL and API path strings |
| Optional decompilation | Source directory, Java file count and jadx exit status |

Manifest declarations describe the packaged build. Strings found in assets or bytecode can be unused, and SDK matches are heuristic. Review the underlying changes before drawing conclusions about runtime behavior. Inventories contain local input paths and strings from the app.

## Reproduce a release diff

`python example.py` creates two temporary APK-format fixtures with plain XML manifests, indexes them through the CLI and prints their diff. The second fixture adds the camera permission. See the [captured output](examples/release-diff.json). The fixture exercises manifest comparison only.

## License

[MIT](LICENSE) · Maintained by [Zhfrn88](https://github.com/Zhfrn88).
