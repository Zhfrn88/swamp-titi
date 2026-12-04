# Swamp Titi

Compare what shipped in two Android builds. Swamp Titi reads an APK or split-APK directory into a JSON inventory and compares inventories across releases. It runs locally using Python 3.11+ and the standard library.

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
