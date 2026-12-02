# Arch Linux AUR Packaging

This directory contains the Arch Linux `PKGBUILD` for `snarx`.

## Release Checklist (once `v0.1.0` is tagged)

1. Tag and push the release (`v0.1.0`).
2. Update `sha256sums` in `PKGBUILD` with `updpkgsums` (never ship `SKIP` to AUR).
3. Regenerate `.SRCINFO`:
   ```bash
   makepkg --printsrcinfo > .SRCINFO
   ```
4. Verify the build in a clean Arch chroot (`extra-x86_64-build` from `devtools`) before pushing to AUR.
