#!/usr/bin/env bash
# Non-privileged, offline test for one native package and an isolated APT state.
set -euo pipefail
export LC_ALL=C
here=$(cd "$(dirname "$0")" && pwd)
[[ $# == 3 && $1 == --app ]] || { echo "Usage: test.sh --app APP FILE.deb" >&2; exit 1; }
deb=$(realpath "$3")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
python3 "$here/archive.py" local --app "$2" --output "$work/apt" "$deb"
version=$(dpkg-deb --field "$deb" Version)
name=$(dpkg-deb --field "$deb" Package)
suite=${version##*~}
sources=("$work"/apt/*/"$suite"/"$name".sources)
[[ ${#sources[@]} == 1 ]]
repo=$(dirname "${sources[0]}")
target=${repo#"$work"/apt/}
dist=$repo/dists/$suite
# APT_CONFIG is read before apt.conf.d. Redirect even hook discovery to the fixture.
cd "$work"
mkdir -p etc/{apt.conf.d,sources.list.d,preferences.d,trusted.gpg.d} state/lists/partial cache/archives/partial log
export APT_CONFIG=$work/apt.conf
cat > "$APT_CONFIG" <<EOF
Dir::Etc "$work/etc";
Dir::State "$work/state";
Dir::State::status "$work/status";
Dir::Cache "$work/cache";
Dir::Log "$work/log";
APT::Architecture "amd64";
APT::Update::Error-Mode "any";
Acquire::Languages "none";
Acquire::IndexTargets::deb::DEP-11 {
  MetaKey "\$(COMPONENT)/dep11/Components-\$(NATIVE_ARCHITECTURE).yml";
  ShortDescription "DEP-11";
  Description "\$(RELEASE)/\$(COMPONENT) DEP-11 Metadata";
};
EOF
sed "s|^URIs: https://example.invalid/apt/$target$|URIs: file:$repo|" \
  "$repo/$name.sources" > "etc/sources.list.d/$name.sources"
grep -Fxq "URIs: file:$repo" "etc/sources.list.d/$name.sources"
# Use the builder's installed libraries for offline dependency resolution.
awk -v name="$name" -v RS="" -v ORS="\n\n" '$1 != "Package:" || $2 != name' /var/lib/dpkg/status > status
cat >> status <<EOF
Package: $name
Status: install ok installed
Architecture: amd64
Version: 0~fixture
Maintainer: Test <test@example.invalid>
Description: Previous release

EOF

# Start with empty lists for each negative check so APT cannot reuse valid cached data.
expect_rejection() {
  mkdir -p "$work/$1/partial"
  if apt-get -o Dir::State::lists="$work/$1" update > "$work/$1.log" 2>&1; then
    echo "APT accepted $1" >&2
    exit 1
  fi
  grep -Ei "$2" "$work/$1.log" || { cat "$work/$1.log" >&2; exit 1; }
}
mv "$dist/InRelease" signed
sed 's/^Label: .*/Label: Changed/' signed > "$dist/InRelease"
expect_rejection signature 'signature|BADSIG|invalid|not signed'
mv signed "$dist/InRelease"
index=$dist/main/binary-amd64/Packages
mv "$index" original
sed 's/^Package: .*/Package: changed-package/' original > "$index"
gzip -nc "$index" > "$index.gz"
expect_rejection index 'hash sum mismatch|unexpected size|checksum'
mv original "$index"
gzip -nc "$index" > "$index.gz"

apt-get update
compgen -G 'state/lists/*dep11*Components-amd64.yml*' >/dev/null
apt-cache policy "$name" | tee policy
grep -Fxq "  Candidate: $version" policy
grep -Fxq '  Installed: 0~fixture' policy
apt-get -s install --only-upgrade "$name" | grep -F "Inst $name "
mkdir download
cd download
apt-get download "$name"
cmp "$deb" ./*.deb
echo "Verified signed APT update for $target $version"
