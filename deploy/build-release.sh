#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Build the release archives for one version.
# Usage: deploy/build-release.sh VERSION [os/arch ...]
#        (default targets: linux/amd64 linux/arm64 windows/amd64 darwin/arm64
#        freebsd/amd64 freebsd/arm64)
# Environment: PANEL_DIR, the desktop panel as `flutter build windows --release`
#        leaves it in gui/build/windows/x64/runner/Release: a Windows archive
#        with yamabiko in it carries the panel beside it, and is not built
#        without. WINTUN_DIR, the wintun folder of
#        https://www.wintun.net/builds/wintun-0.14.1.zip: a Windows archive
#        carries its wintun.dll, which the network adapter needs, and is not
#        built without.
#
# Output: dist/tsubasa-VERSION-OS-ARCH.tar.gz (.zip for Windows, which package
# managers there unpack), each holding the four commands
# (static, CGO-free), the licence and its notice, the licences of what the
# commands are built from (THIRD-PARTY-LICENSES.txt), the README in English and
# Japanese with the pages of docs/, CHANGELOG and the example configs, and
# dist/SHA256SUMS-VERSION over the archives.
# Nothing of the build host or the time goes in: built twice from one checkout
# the archives are identical, and the binaries depend on the source and the Go
# toolchain alone -- but for the panel in a Windows archive, which is copied
# from PANEL_DIR as Flutter built it. (The text files are copied as checked out, so a checkout
# with other line endings gives other archives around the same binaries.)
set -euo pipefail
cd "$(dirname "$0")/.."

version=${1:?usage: deploy/build-release.sh VERSION [os/arch ...]}
shift
targets=("$@")
[ ${#targets[@]} -eq 0 ] && targets=(linux/amd64 linux/arm64 windows/amd64 darwin/arm64 freebsd/amd64 freebsd/arm64)

cmds=(tsubasa-client tsubasa-server tsubasa-middle tsubasa-tun)
ldflags="-s -w -X github.com/AFK-in-RL/tsubasa/version.Version=${version}"

# The licences of what the given binaries are built from: the Go standard
# library, and every module "go version -m" finds in them, with the licence and
# notice files its module carries. The author's own modules are under LICENSE.
third_party_licenses() {
	local modcache goroot mod path ver esc f found
	modcache=$(go env GOMODCACHE)
	goroot=$(go env GOROOT)
	echo "The commands in this archive are built from the following, each under its own licence."
	echo
	echo "==== The Go standard library and runtime, $(go env GOVERSION)"
	echo
	cat "$goroot/LICENSE"
	go version -m "$@" | awk '$1 == "dep" { print $2 "@" $3 }' | grep -v '^github.com/AFK-in-RL/' |
		LC_ALL=C sort -u | while read -r mod; do
		path=${mod%@*}
		ver=${mod#*@}
		# The module cache spells a capital letter as "!" and the lower-case one.
		esc=$(printf '%s' "$path" | sed 's/[A-Z]/!\L&/g')
		echo
		echo "==== $path $ver"
		found=0
		for f in "$modcache/$esc@$ver"/LICENSE* "$modcache/$esc@$ver"/LICENCE* \
			"$modcache/$esc@$ver"/COPYING* "$modcache/$esc@$ver"/NOTICE*; do
			[ -f "$f" ] || continue
			echo
			cat "$f"
			found=1
		done
		if [ "$found" != 1 ]; then
			echo "build-release: no licence file in the module cache for $mod" >&2
			exit 1
		fi
	done
}

mkdir -p dist
for target in "${targets[@]}"; do
	os=${target%/*}
	arch=${target#*/}
	has_yamabiko=0
	for cmd in "${cmds[@]}"; do [ "$cmd" = yamabiko ] && has_yamabiko=1; done
	name="tsubasa-${version}-${os}-${arch}"
	out="dist/${name}"
	ext=""
	[ "$os" = windows ] && ext=".exe"
	rm -rf "$out"
	mkdir -p "$out"
	for cmd in "${cmds[@]}"; do
		CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
			go build -trimpath -ldflags "$ldflags" -o "$out/$cmd$ext" "./cmd/$cmd"
	done
	bins=()
	for cmd in "${cmds[@]}"; do bins+=("$out/$cmd$ext"); done
	third_party_licenses "${bins[@]}" > "$out/THIRD-PARTY-LICENSES.txt"
	if [ "$os" = windows ] && [ "$has_yamabiko" = 1 ]; then
		# The panel starts the yamabiko beside it; the licences of what it is
		# built from are in data/flutter_assets/NOTICES.Z, which it carries.
		if [ -z "${PANEL_DIR:-}" ] || [ ! -f "$PANEL_DIR/yamabiko_gui.exe" ]; then
			echo "build-release: PANEL_DIR does not hold yamabiko_gui.exe: run flutter build windows --release in gui/ and point PANEL_DIR at its Release folder" >&2
			exit 1
		fi
		# Flutter has left an older build's icon font in a Release folder: the
		# panel then shows blanks for the icons added since.
		go run ./gui/tool/checkicons "$PANEL_DIR"
		cp -r "$PANEL_DIR"/. "$out/"
	fi
	if [ "$os" = windows ]; then
		# As WireGuard LLC built and signed it: its licence lets it go along
		# with a program that uses it by the calls of its wintun.h alone.
		dll="${WINTUN_DIR:-}/bin/$arch/wintun.dll"
		if ! echo "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce *$dll" | sha256sum -c --status 2> /dev/null; then
			echo "build-release: $dll is not that of wintun 0.14.1 for amd64: unpack https://www.wintun.net/builds/wintun-0.14.1.zip and point WINTUN_DIR at its wintun folder" >&2
			exit 1
		fi
		cp "$dll" "$out/"
		{ printf '\n==== wintun.dll 0.14.1, beside the commands, from https://www.wintun.net\n\n'; tr -d '\r' < "$WINTUN_DIR/LICENSE.txt"; } >> "$out/THIRD-PARTY-LICENSES.txt"
	fi
	cp LICENSE NOTICE README.md README.ja.md CHANGELOG.md THREAT-MODEL.md PROTOCOL.md "$out/"
	# The README links to these.
	mkdir -p "$out/docs"
	cp docs/*.md "$out/docs/"
	cp -r deploy "$out/deploy"
	# Fixed order, owner, times and modes, and no timestamp in the gzip header:
	# the archive depends on its contents alone. A zip the same way, written by
	# packaging/zipdir: names in order, one time, fixed modes, no extra fields.
	if [ "$os" = windows ]; then
		go run ./packaging/zipdir dist "$name"
		ext_out=zip
	else
		# The commands last, by themselves: where the archive is built on
		# Windows no file has the executable bit for tar to take.
		exes=() skip=()
		for cmd in "${cmds[@]}"; do exes+=("$name/$cmd"); skip+=("--exclude=$name/$cmd"); done
		pack=(tar -C dist --sort=name --owner=0 --group=0 --numeric-owner --mtime='2026-01-01 00:00:00Z')
		"${pack[@]}" --mode='u=rwX,go=rX' "${skip[@]}" -cf "dist/${name}.tar" "$name"
		"${pack[@]}" --mode=0755 -rf "dist/${name}.tar" "${exes[@]}"
		gzip -n -9 < "dist/${name}.tar" > "dist/${name}.tar.gz"
		rm "dist/${name}.tar"
		ext_out=tar.gz
	fi
	rm -rf "$out"
	echo "built dist/${name}.${ext_out}"
done

shopt -s nullglob
(cd dist && sha256sum "tsubasa-${version}-"*.tar.gz "tsubasa-${version}-"*.zip > "SHA256SUMS-${version}")
echo
cat "dist/SHA256SUMS-${version}"
