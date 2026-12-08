# Conventions

## Guards (added after a mistake repeated)
- Before finishing, stop the servers and background commands you started; long-lived work goes in a job or the preview.
- Report a test, build or fix as passing only after running it in the same task; quote the command and its result, and write "Not verified:" otherwise.
- Never write a dex through `DexPool` with a hardcoded API. Use `DexVersion.opcodesFor(input)` so the output keeps its input's version, and `DexVersion.base` for dexes built from scratch.
- Any path that finishes an APK must call `PackVerify.require` before reporting success; "Pack complete" has to mean the file was read back and checked.
