# Arc Reverse Engineering

Scripts for inspecting local copies of the Arc macOS browser and its ArcCore framework. They use Python, JavaScript, and Ghidra to inventory binaries, extract metadata and resources, and index analysis output.

- [Ghidra tools](../scripts) include `ArcInventory.java` for function inventory and `ArcBulkExport.java` for decompiler exports.
- [`pak.py`](../scripts/pak.py) inspects Chromium resource packs.
- [`search.py`](../scripts/search.py) queries a locally generated recovery index.

The scripts expect a local copy of Arc. Many use workspace-relative paths such as `snapshots/Arc.app`, `working/`, and `recovered/`. For headless Ghidra, `scripts/ghidra.sh` expects JDK 21 and Ghidra 12.1.4 under `tools/`. Git ignores these local inputs and generated files.
