#!/usr/bin/env bash
# Builds the release documents (see .specs/openstack-spire-docs.md) into
# build/docs/ (not dist/, which goreleaser cleans): each document's AsciiDoc
# master, docs/NAME/NAME.adoc, to PDF with aldvs, Mermaid diagrams included,
# in the project theme, docs/common/theme/ (an aldvs theme pack, packed into
# build/theme/ at each build).
#
#   docs/build.sh                  # every document
#   docs/build.sh setup-guide      # one document
#
# aldvs must be on the PATH at ALDVS_VERSION (install its signed package:
# see DEVELOPMENT.md). DOCS_VERSION sets the version printed in the
# documents (default: git describe).
set -euo pipefail

readonly ALDVS_VERSION="0.13.2"
readonly DOCUMENTS=(setup-guide architecture operators-guide)

declare -A FILE_NAMES=(
	[setup-guide]=setup-guide
	[architecture]=architecture-and-design
	[operators-guide]=operators-guide
)

die() {
	echo "docs: $*" >&2
	exit 1
}

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo"

command -v aldvs >/dev/null || die "aldvs is not installed (version $ALDVS_VERSION is needed)"
found="$(aldvs version)"
[[ "$found" == "aldvs v$ALDVS_VERSION "* ]] || die "aldvs $ALDVS_VERSION is needed, found: $found"

version="${DOCS_VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
version="${version#v}"
date="$(date -u +%Y-%m-%d)"

documents=("$@")
[[ ${#documents[@]} -gt 0 ]] || documents=("${DOCUMENTS[@]}")
for d in "${documents[@]}"; do
	[[ -n "${FILE_NAMES[$d]:-}" ]] || die "unknown document $d (one of: ${DOCUMENTS[*]})"
done

out=build/docs
rm -rf "$out"
mkdir -p "$out"

# the theme pack: the zip aldvs looks up by name in --theme-dir
themes=build/theme
rm -rf "$themes"
mkdir -p "$themes"
aldvs theme pack --output-dir "$themes" docs/common/theme >/dev/null || die "cannot pack the theme"

for d in "${documents[@]}"; do
	pdf="$out/openstack-spiffe-${FILE_NAMES[$d]}-$version.pdf"
	echo "docs: $pdf"
	# --allow-parents 2: the chapters include the samples in examples/ and the
	# diagrams in docs/common/
	# a warning (an overfull line, a missing picture) fails the build
	report="$(aldvs document compile --progress=never --format pdf --allow-parents 2 \
		--theme openstack-spiffe --theme-dir "$themes" \
		--attribute revnumber="$version" --attribute revdate="$date" \
		--output "$pdf" "docs/$d/$d.adoc" 2>&1)" || die "$d: $report"
	if grep -E ': (warning|error):' <<<"$report" >&2; then
		die "$d: aldvs reported the warnings above"
	fi
done
