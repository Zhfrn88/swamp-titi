"""Compare two synthetic manifests using the public CLI."""
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile


def main():
    with TemporaryDirectory() as temp:
        root = Path(temp)
        for version in (1, 2):
            apk = root / f"app-{version}.apk"
            permission = '<uses-permission android:name="android.permission.CAMERA"/>' if version == 2 else ""
            manifest = (
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
                f'package="org.example.camera" android:versionCode="{version}" '
                f'android:versionName="1.{version}">{permission}<application/></manifest>'
            )
            with ZipFile(apk, "w") as archive:
                archive.writestr("AndroidManifest.xml", manifest)
            subprocess.run([sys.executable, "-m", "swamp_titi", "index", apk, root / str(version)],
                           check=True, stdout=subprocess.DEVNULL)
        subprocess.run([sys.executable, "-m", "swamp_titi", "diff",
                        root / "1/index.json", root / "2/index.json"], check=True)


if __name__ == "__main__":
    main()
