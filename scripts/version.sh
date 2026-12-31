#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

usage() {
  echo "usage: $0 -set X.Y.Z | -check" >&2
  exit 1
}

validate() {
  [[ "$1" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]] ||
    { echo "invalid version '$1' (expected X.Y.Z without a leading v)" >&2; exit 1; }
}

mode=check
version=""
case "${1:-}" in
  -set)
    [[ -n "${2:-}" ]] || usage
    mode=set
    version="$2"
    validate "$version"
    ;;
  -check | "")
    ;;
  *)
    usage
    ;;
esac

files=(
  build/config.yml
  build/darwin/Info.plist
  build/darwin/Info.dev.plist
  build/ios/Info.plist
  build/ios/Info.dev.plist
  build/android/app/build.gradle
  build/linux/nfpm/nfpm.yaml
  build/windows/info.json
  build/windows/msix/app_manifest.xml
  build/windows/msix/template.xml
  build/windows/wails.exe.manifest
  build/windows/nsis/wails_tools.nsh
  frontend/package.json
  frontend/package-lock.json
  internal/version/version.go
  flatpak/io.github.tassok_wasi.pkit.metainfo.xml
)

if [[ "$mode" == check ]]; then
  version="$(tr -d '[:space:]' < VERSION)"
  validate "$version"
fi

core_version="${version%%[-+]*}"
export V="$version" VDEV="${version}-dev" VCORE="$core_version" VWIN="${core_version}.0"

sync() {
  local root="$1"

  perl -0pi -e 's/^(  version: ")[^"]*(".*)$/$1$ENV{V}$2/m or die "version pattern not found in $ARGV\n"' "$root/build/config.yml"

  for file in build/darwin/Info.plist build/ios/Info.plist; do
    perl -0pi -e 's{(<key>CFBundle(?:Version|ShortVersionString)</key>\s*<string>)[^<]*(</string>)}{$1$ENV{V}$2}g or die "version pattern not found in $ARGV\n"' "$root/$file"
  done

  for file in build/darwin/Info.dev.plist build/ios/Info.dev.plist; do
    perl -0pi -e 's{(<key>CFBundleShortVersionString</key>\s*<string>)[^<]*(</string>)}{$1$ENV{VDEV}$2} or die "version pattern not found in $ARGV\n"; s{(<key>CFBundleVersion</key>\s*<string>)[^<]*(</string>)}{$1$ENV{V}$2} or die "version pattern not found in $ARGV\n"' "$root/$file"
  done

  perl -0pi -e 's/^(version: ")[^"]*(")$/$1$ENV{V}$2/m or die "version pattern not found in $ARGV\n"' "$root/build/linux/nfpm/nfpm.yaml"
  perl -0pi -e 's/^(\s*versionName = ")[^"]*(")/$1$ENV{V}$2/m or die "version pattern not found in $ARGV\n"' "$root/build/android/app/build.gradle"

  perl -0pi -e 's/("(?:file_version|product_version|FileVersion|ProductVersion)": ")[^"]*(")/$1$ENV{VCORE}$2/g or die "version pattern not found in $ARGV\n"' "$root/build/windows/info.json"

  for file in build/windows/msix/app_manifest.xml build/windows/msix/template.xml; do
    perl -0pi -e 's/^(\s*Version=")[^"]*(")/$1$ENV{VWIN}$2/m or die "version pattern not found in $ARGV\n"' "$root/$file"
  done

  perl -0pi -e 's{(<assemblyIdentity type="win32" name="[^"]+" version=")[^"]*(")}{$1$ENV{VCORE}$2} or die "version pattern not found in $ARGV\n"' "$root/build/windows/wails.exe.manifest"
  perl -0pi -e 's/^(\s*!define INFO_PRODUCTVERSION ")[^"]*(")/$1$ENV{VCORE}$2/m or die "version pattern not found in $ARGV\n"' "$root/build/windows/nsis/wails_tools.nsh"

  perl -0pi -e 's/^(  "version": ")[^"]*(")/$1$ENV{V}$2/m or die "version pattern not found in $ARGV\n"' "$root/frontend/package.json"
  perl -0pi -e 's/^(  "version": ")[^"]*(")/$1$ENV{V}$2/m or die "version pattern not found in $ARGV\n"; s/^(      "version": ")[^"]*(")/$1$ENV{V}$2/m or die "version pattern not found in $ARGV\n"' "$root/frontend/package-lock.json"

  perl -0pi -e 's/^(var Version = ")[^"]*(")/$1$ENV{V}$2/m or die "version pattern not found in $ARGV\n"' "$root/internal/version/version.go"
  perl -0pi -e 's/(<release version=")[^"]*(")/$1$ENV{V}$2/ or die "version pattern not found in $ARGV\n"' "$root/flatpak/io.github.tassok_wasi.pkit.metainfo.xml"
}

# Sync a temporary copy first so a missing file or changed format cannot leave
# the repository with partial updates.
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
for file in "${files[@]}"; do
  mkdir -p "$tmp/$(dirname "$file")"
  cp "$file" "$tmp/$file"
done
sync "$tmp"

changed=()
for file in "${files[@]}"; do
  cmp -s "$file" "$tmp/$file" || changed+=("$file")
done

if [[ "$mode" == check ]]; then
  if (( ${#changed[@]} > 0 )); then
    printf 'version references out of sync with VERSION (%s):\n' "$version" >&2
    printf '  %s\n' "${changed[@]}" >&2
    exit 1
  fi
  echo "All version references match VERSION ($version)."
  exit 0
fi

for file in "${changed[@]}"; do
  cat "$tmp/$file" > "$file"
done
printf '%s\n' "$version" > VERSION
echo "Synced version $version."
