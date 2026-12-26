#!/usr/bin/env bash
# Build and package one release target. Run from the repository root.
#
#   scripts/release/package.sh <rust-target-triple> <out-dir>
#
# Builds `kh` for every target, and `keyholder` (the server), `keyholder-broker`, `keyholder-watcher` and the root helper (`kh-hostd`,
# `kh-hostd-net`) for the Linux musl targets, then writes into <out-dir>:
#   kh-<version>-<target>.tar.gz   (.zip on Windows): the kh binary, LICENSE and a short README
#   kh-hostd-<version>-<target>.tar.gz           Linux only: the root helper, its service and its installer
#   binaries.tsv                   one line per built binary: <name> <target> <sha256 of the raw binary>
#   keyholder, keyholder-broker, keyholder-watcher   Linux only (they go into the image, not into an archive)
#
# The sha256 in binaries.tsv is of the raw `kh` file, because that is what `kh` hashes when it checks itself
# against GET /api/v1/client. The archive's own hash goes into SHA256SUMS in the assemble step.
set -euo pipefail

target="${1:?usage: package.sh <target> <out-dir>}"
out="${2:?usage: package.sh <target> <out-dir>}"

version="$(cargo metadata --no-deps --locked --format-version 1 \
  | jq -r '.packages[] | select(.name == "kh-cli") | .version')"
epoch="$(git log -1 --format=%ct)"
export SOURCE_DATE_EPOCH="$epoch"

exe=""
case "$target" in *windows*) exe=".exe" ;; esac
linux_musl=false
case "$target" in *-linux-musl) linux_musl=true ;; esac

# Strip the build machine's paths out of the binaries.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$PWD=/src --remap-path-prefix=$HOME/.cargo=/cargo"
case "$target" in *windows-msvc) RUSTFLAGS="$RUSTFLAGS -C target-feature=+crt-static" ;; esac

packages=(-p kh-cli)
if $linux_musl; then packages+=(-p kh-server -p kh-broker -p kh-watcher -p kh-hostd -p kh-hostd-net); fi
cargo build --release --locked --target "$target" "${packages[@]}"

bin_dir="target/$target/release"
mkdir -p "$out"

if $linux_musl; then
  # A musl build that quietly linked glibc dynamically would not run in the distroless image.
  for b in kh keyholder keyholder-broker keyholder-watcher kh-hostd kh-hostd-net; do
    if ! grep -Eq 'statically linked|static-pie linked' <<< "$(file "$bin_dir/$b")"; then
      echo "error: $bin_dir/$b is not statically linked" >&2
      file "$bin_dir/$b" >&2
      exit 1
    fi
  done
  cp "$bin_dir/keyholder" "$bin_dir/keyholder-broker" "$bin_dir/keyholder-watcher" "$out/"
fi

if command -v sha256sum >/dev/null; then
  kh_sha="$(sha256sum "$bin_dir/kh$exe" | cut -d' ' -f1)"
else
  kh_sha="$(shasum -a 256 "$bin_dir/kh$exe" | cut -d' ' -f1)"
fi
printf 'kh\t%s\t%s\t%s\n' "$version" "$target" "$kh_sha" > "$out/binaries.tsv"

# The archive. Fixed order, owner and time so the same sources give the same archive.
name="kh-$version-$target"
stage="$(mktemp -d)"
mkdir "$stage/$name"
cp "$bin_dir/kh$exe" LICENSE "$stage/$name/"
cat > "$stage/$name/README.txt" <<TXT
kh $version for $target

Verify this download before you run it: https://github.com/keyxmakerx/keyholder/blob/main/docs/verify-release.md
TXT
# macOS ships bsdtar, which has no --sort; its runners also have GNU tar as gtar.
tar_bin=tar
if command -v gtar >/dev/null; then tar_bin=gtar; fi
pack() {
  "$tar_bin" --sort=name --owner=0 --group=0 --numeric-owner --mode=u+rwX,go+rX,go-w --mtime="@$epoch" \
    -C "$stage" -cf - "$1" | gzip -n -9 > "$out/$1.tar.gz"
}
case "$target" in
  *windows*)
    # Windows runners have no zip(1), but they have Python. Its zipfile writes entries in the order given, with
    # the time and attributes given, so sorted names and a fixed time make the same archive every time.
    # `python` first: on Windows runners `python3` can be the Microsoft Store stub.
    py=python
    command -v "$py" >/dev/null || py=python3
    "$py" - "$stage" "$name" "$epoch" "$out/$name.zip" <<'PY'
import os, sys, time, zipfile
stage, name, epoch, dest = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
# Zip times start in 1980 and have no time zone; use the commit time in UTC.
when = max(time.gmtime(epoch)[:6], (1980, 1, 1, 0, 0, 0))
root = os.path.join(stage, name)
with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    d = zipfile.ZipInfo(name + "/", when)
    d.external_attr = (0o40755 << 16) | 0x10
    d.create_system = 3
    z.writestr(d, b"")
    for f in sorted(os.listdir(root)):
        info = zipfile.ZipInfo(name + "/" + f, when)
        info.external_attr = 0o100644 << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        info.create_system = 3
        with open(os.path.join(root, f), "rb") as src:
            z.writestr(info, src.read(), compresslevel=9)
PY
    ;;
  *) pack "$name" ;;
esac

if $linux_musl; then
  name="kh-hostd-$version-$target"
  mkdir "$stage/$name"
  cp "$bin_dir/kh-hostd" "$bin_dir/kh-hostd-net" LICENSE "$stage/$name/"
  cp deploy/kh-hostd/install.sh deploy/kh-hostd/kh-hostd.service "$stage/$name/"
  cat > "$stage/$name/README.txt" <<TXT
The Keyholder root helper $version for $target

Verify this download before you run it: https://github.com/keyxmakerx/keyholder/blob/main/docs/verify-release.md
Then follow https://github.com/keyxmakerx/keyholder/blob/main/docs/root-helper.md
TXT
  pack "$name"
fi
rm -rf "$stage"
ls -l "$out"
