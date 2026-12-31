#!/bin/sh
# Hard assertions for RustRouter stage 9 fix2 0.9.2 image. Missing artifact = failure.
# Usage: verify-image.sh IMAGE_DIR [ROOTFS_DIR]
#   ROOTFS_DIR (build job): staging rootfs; readelf NEEDED of
#     usr/sbin/owrt-ctrl is checked and recorded to IMAGE_DIR/needed.txt.
#   ROOTFS_DIR may also be the out/rootfs-check subset copied by the
#     build job (usr/sbin/owrt-ctrl + etc/init.d/{owrt-ctrl,dropbear} +
#     etc/config/owrt-ctrl + dereferenced etc/rc.d/S* entries, no lib/):
#     image-verify re-runs the same
#     NEEDED assertions on the real binary instead of trusting
#     needed.txt alone.
#   Without ROOTFS_DIR: IMAGE_DIR/needed.txt recorded at build time
#     is required and cross-checked against the manifest.
# NEEDED rule: if owrt-ctrl needs libstd-*.so, the rootfs must contain
# that exact .so AND the manifest must contain libstd-rust, else FAIL.
# If NEEDED has no libstd (static std, RUST_PREFER_DYNAMIC:=0), PASS.
set -eu
DIR="${1:?usage: verify-image.sh IMAGE_DIR [ROOTFS_DIR]}"
ROOTFS="${2:-}"
[ -d "$DIR" ] || { echo "FAIL: no image dir $DIR"; exit 1; }

sysupgrade=$(ls "$DIR"/*cudy_tr3000-256mb-v1*sysupgrade*.bin 2>/dev/null | head -n1 || true)
initramfs=$(ls "$DIR"/*cudy_tr3000-256mb-v1*initramfs*.bin "$DIR"/*cudy_tr3000-256mb-v1*initramfs*.itb 2>/dev/null | head -n1 || true)
manifest=$(ls "$DIR"/*cudy_tr3000-256mb-v1*.manifest 2>/dev/null | head -n1 || true)

[ -n "$sysupgrade" ] || { echo "FAIL: sysupgrade image missing"; ls -la "$DIR"; exit 1; }
[ -n "$manifest" ]   || { echo "FAIL: manifest missing"; ls -la "$DIR"; exit 1; }
[ -n "$initramfs" ] || { echo "FAIL: initramfs image missing"; ls -la "$DIR"; exit 1; }

grep -Eq '^owrt-ctrl[[:space:]-]' "$manifest" \
  || { echo "FAIL: owrt-ctrl not in manifest"; grep -iE 'rust|owrt' "$manifest" || true; exit 1; }
grep -Eq '^dropbear[[:space:]-]' "$manifest" \
  || { echo "FAIL: dropbear not in manifest (SSH fallback required)"; exit 1; }
grep -Eq '^wireguard-tools[[:space:]-]' "$manifest" \
  || { echo "FAIL: wireguard-tools not in manifest"; exit 1; }
if grep -Eq '^(luci|uhttpd|rpcd)[[:space:]-]' "$manifest"; then
  echo "FAIL: luci/uhttpd/rpcd still in manifest (stage 9 removes LuCI)"
  grep -E '^(luci|uhttpd|rpcd)[[:space:]-]' "$manifest" || true
  exit 1
fi

# --- NEEDED / libstd hard assertion ---
needed_file="$DIR/needed.txt"
if [ -n "$ROOTFS" ]; then
  bin="$ROOTFS/usr/sbin/owrt-ctrl"
  [ -x "$bin" ] || { echo "FAIL: $bin missing/not executable in rootfs"; exit 1; }
  [ -x "$ROOTFS/etc/init.d/owrt-ctrl" ] || { echo "FAIL: etc/init.d/owrt-ctrl missing in rootfs"; exit 1; }
  [ -f "$ROOTFS/etc/config/owrt-ctrl" ] || { echo "FAIL: etc/config/owrt-ctrl missing in rootfs"; exit 1; }
  if [ -d "$ROOTFS/etc/rc.d" ]; then
    # Require an S* entry whose target exists: a dangling symlink
    # (run #49 rootfs-check S19dropbear -> ../init.d/dropbear with
    # no dropbear init script in the subset) is dropped by
    # upload-artifact and must not count as enabled.
    for svc in dropbear owrt-ctrl; do
      found=""
      for f in "$ROOTFS/etc/rc.d"/S*"$svc"; do
        [ -e "$f" ] && found="$f"
      done
      [ -n "$found" ] \
        || { echo "FAIL: $svc not enabled (no rc.d S*$svc with existing target)"; ls -la "$ROOTFS/etc/rc.d" || true; exit 1; }
      echo "OK rc.d $found"
    done
  fi
  # base-files always creates an empty /www skeleton dir, so www
  # itself is not LuCI residue; any file under it is.
  if [ -e "$ROOTFS/www" ]; then
    [ -d "$ROOTFS/www" ] || { echo "FAIL: www is not a directory in rootfs"; exit 1; }
    www_files=$(find "$ROOTFS/www" -mindepth 1 | head -n 20)
    [ -z "$www_files" ] || { echo "FAIL: www residue in rootfs:"; echo "$www_files"; exit 1; }
    echo "OK www empty skeleton dir (base-files), no LuCI files"
  fi
  for p in etc/init.d/uhttpd etc/config/luci; do
    [ ! -e "$ROOTFS/$p" ] || { echo "FAIL: $p residue in rootfs"; exit 1; }
  done
  command -v readelf >/dev/null || { echo "FAIL: readelf not available"; exit 1; }
  readelf -d "$bin" | sed -n 's/.*Shared library: \[\(.*\)\].*/\1/p' > "$needed_file"
  echo "owrt-ctrl NEEDED:"; cat "$needed_file"
  for lib in $(cat "$needed_file"); do
    # Map each NEEDED soname to the manifest package that ships it.
    case "$lib" in
      libstd-*.so) pkgname=libstd-rust ;;
      libc.so) pkgname=libc ;;
      libgcc_s.so.1) pkgname=libgcc1 ;;
      *) pkgname="" ;;
    esac
    if [ -n "$pkgname" ]; then
      grep -Eq "^$pkgname[[:space:]-]" "$manifest" \
        || { echo "FAIL: NEEDED $lib but $pkgname not in manifest"; exit 1; }
      echo "OK NEEDED $lib -> $pkgname in manifest"
    else
      echo "FAIL: NEEDED $lib has no known manifest package mapping"; exit 1
    fi
    # When the full staging rootfs is available, the .so itself must
    # exist; the rootfs-check subset has no lib/, manifest check
    # above is the evidence there.
    if [ -d "$ROOTFS/lib" ] || [ -d "$ROOTFS/usr/lib" ]; then
      found=$(find "$ROOTFS/lib" "$ROOTFS/usr/lib" -name "$lib" 2>/dev/null | head -n1 || true)
      [ -n "$found" ] || { echo "FAIL: NEEDED $lib not in rootfs lib/ or usr/lib/"; exit 1; }
    fi
  done
  grep -q '^libstd-' "$needed_file" || echo "OK static libstd: no libstd in NEEDED"
else
  [ -f "$needed_file" ] || { echo "FAIL: no rootfs given and $needed_file missing (no NEEDED evidence)"; exit 1; }
  echo "owrt-ctrl NEEDED (recorded at build):"; cat "$needed_file"
  for lib in $(cat "$needed_file"); do
    case "$lib" in
      libstd-*.so|libc.so|libgcc_s.so.1) ;;
      *) echo "FAIL: NEEDED $lib has no known manifest package mapping"; exit 1 ;;
    esac
  done
  if grep -q '^libstd-' "$needed_file"; then
    grep -Eq '^libstd-rust[[:space:]-]' "$manifest" \
      || { echo "FAIL: NEEDED has libstd but libstd-rust not in manifest"; exit 1; }
    echo "OK dynamic libstd consistent with manifest"
  else
    echo "OK static libstd: no libstd in NEEDED"
  fi
fi

# --- sha256sums subset: every entry whose file is present in DIR
# must verify; entries for files not collected are ignored, but the
# sysupgrade entry itself must be present and verified.
sums="$DIR/sha256sums"
[ -f "$sums" ] || { echo "FAIL: sha256sums missing in $DIR"; exit 1; }
checked=0; sys_checked=0
while read -r hash file; do
  [ -n "$hash" ] || continue
  base=$(basename "${file#\*}")
  if [ -f "$DIR/$base" ]; then
    echo "$hash  $DIR/$base" | sha256sum -c - >/dev/null \
      || { echo "FAIL: sha256 mismatch for $base"; exit 1; }
    checked=$((checked + 1))
    [ "$DIR/$base" = "$sysupgrade" ] && sys_checked=1
    echo "OK sha256 $base"
  fi
done < "$sums"
[ "$checked" -ge 1 ] || { echo "FAIL: sha256sums has no entries for collected files"; exit 1; }
[ "$sys_checked" = 1 ] || { echo "FAIL: sysupgrade not listed in sha256sums"; exit 1; }

size=$(wc -c < "$sysupgrade")
limit=$((235520 * 1024))
[ "$size" -le "$limit" ] || { echo "FAIL: sysupgrade $size > IMAGE_SIZE $limit"; exit 1; }

echo "OK sysupgrade=$sysupgrade size=$size limit=$limit"
echo "OK manifest=$manifest contains owrt-ctrl, dropbear, wireguard-tools; no luci/uhttpd"
[ -n "$initramfs" ] && echo "OK initramfs=$initramfs"
sha256sum "$sysupgrade" "$manifest"
