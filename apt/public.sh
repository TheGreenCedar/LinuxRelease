#!/usr/bin/env bash
# Invoked by archive.py public, only in a fresh disposable Docker container.
set -euo pipefail
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
[[ -f /.dockerenv && $EUID == 0 && $(dpkg --print-architecture) == amd64 && $# == 7 ]]
name=$1 component=$2 version=$3 url=$4 source_sha=$5 deb_sha=$6
tools=$(cd "$(dirname "$0")" && pwd)
source_file="/etc/apt/sources.list.d/$name.sources"
[[ ! -e $source_file && ! -L $source_file && ! -e /usr/bin/$name ]]
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
curl --fail --silent --show-error --proto '=https' --retry 3 "$url" -o repository.sources
echo "$source_sha  repository.sources" | sha256sum -c -
install -m 0644 repository.sources "$source_file"
apt-get -o APT::Update::Error-Mode=any update
apt-cache policy "$name" | tee policy
grep -Fxq "  Candidate: $version" policy
apt-get download "$name=$version"
debs=(*.deb)
[[ ${#debs[@]} == 1 ]]
echo "$deb_sha  ${debs[0]}" | sha256sum -c -
grep -Fxq "SHA256: $deb_sha" <(apt-cache show "$name=$version")

check_install() {
  local expected=${1:-$version}
  [[ $(dpkg-query -W -f='${Status} ${Version} ${Architecture}' "$name") == "install ok installed $expected amd64" ]]
  [[ -x /usr/bin/$name && -s /usr/share/applications/$component.desktop ]]
}
purge() {
  apt-get -y purge "$name"
  [[ ! -e /usr/bin/$name && ! -e /usr/share/applications/$component.desktop ]]
}
apt-get -y install "$name=$version"
check_install
if [[ -n ${CANDIDATE_SHA:-} ]]; then
  # Upgrade the real public install without changing the public repository.
  echo "$CANDIDATE_SHA  /candidate.deb" | sha256sum -c -
  [[ $(dpkg-deb -f /candidate.deb Package) == "$name" ]]
  next=$(dpkg-deb -f /candidate.deb Version)
  dpkg --compare-versions "$version" lt "$next"
  apt-get -y install --only-upgrade /candidate.deb
  check_install "$next"
  echo "Verified package upgrade from $version to $next"
fi
purge

# Simulate an older installed version using an empty package. Exercise a real APT
# upgrade transaction without depending on a previous release being available.
mkdir -p fixture/DEBIAN
cat > fixture/DEBIAN/control <<EOF
Package: $name
Version: 0~fixture
Architecture: amd64
Maintainer: Test <test@example.invalid>
Description: Empty previous-version fixture
EOF
dpkg-deb --build fixture fixture.deb
dpkg -i fixture.deb
apt-get -y install --only-upgrade "$name"
check_install
purge
rm -- "$source_file"

# Reuse the exact download to test altered signatures and indexes offline.
bash "$tools/test.sh" --app "$7" "${debs[0]}"
