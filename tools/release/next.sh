#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Take the next build number and print it.
# Usage: tools/release/next.sh [GENERATION]
#
# A version is GENERATION.BUILD, as 300.01. Every build that goes to the
# release tests takes a number here, whether or not it is published: one that
# fails is mended and built again under the next. LAST holds the last number
# taken and is committed with the build it was taken for, so its history is
# the list of them. GENERATION, when both ends have to be upgraded, opens a new
# one, ten above the last, at build 01.
set -euo pipefail
cd "$(dirname "$0")"

last=$(tr -d ' \r\n' < LAST)
case "$last" in
[1-9][0-9][0-9].[0-9][0-9]*) ;;
*) echo "next.sh: LAST holds \"$last\", which is no version" >&2; exit 1 ;;
esac
gen=${last%.*}
build=$((10#${last#*.}))
if [ $# -gt 0 ]; then
	if ! [[ "$1" =~ ^[1-9][0-9]{2,}$ ]] || [ "$1" -le "$gen" ]; then
		echo "next.sh: a new generation is a number above $gen, got \"$1\"" >&2
		exit 1
	fi
	gen=$1
	build=0
fi
next=$(printf '%s.%02d' "$gen" $((build + 1)))
printf '%s\n' "$next" > LAST
echo "$next"
