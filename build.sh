#!/usr/bin/env bash
# Builds and revises the Internet-Drafts in this directory.
#
#   ./build.sh                build every draft-*.md into out/<docname>.xml, .txt and .html
#                             (the .xml is what datatracker.ietf.org/submit takes)
#   ./build.sh bump FILE.md   next revision of FILE.md: docname -NN -> -NN+1, today's date, a new
#                             Change Log entry to fill in; other drafts' references to it follow
#   ./build.sh clean          remove out/
#
# Needs kramdown-rfc (gem install kramdown-rfc) and xml2rfc (pip install xml2rfc); idnits is used
# when installed. References are cached in out/refcache.
set -euo pipefail
cd "$(dirname "$0")"

find_tool() {
  local name=$1
  command -v "$name" 2>/dev/null && return
  for d in "$HOME"/.local/share/gem/ruby/*/bin "$HOME"/.gem/ruby/*/bin; do
    [ -x "$d/$name" ] && { echo "$d/$name"; return; }
  done
  return 1
}

docname() { sed -n 's/^docname: *//p' "$1" | head -1; }

build() {
  local kr x2r
  kr=$(find_tool kramdown-rfc) || { echo "kramdown-rfc not found: gem install kramdown-rfc" >&2; exit 1; }
  x2r=$(find_tool xml2rfc) || { echo "xml2rfc not found: pip install xml2rfc" >&2; exit 1; }
  mkdir -p out/refcache
  local rc=0
  for md in draft-*.md; do
    local name; name=$(docname "$md")
    echo "== $md -> out/$name.{xml,txt,html}"
    KRAMDOWN_REFCACHEDIR="$PWD/out/refcache" "$kr" --v3 "$md" > "out/$name.raw.xml"
    # Plain RFCXML v3 (no deprecated v2 elements), as idnits3 and the RFC Editor expect; this is
    # the file to submit. Warnings are shown; errors fail the build.
    if ! (cd out && "$x2r" --quiet --v2v3 "$name.raw.xml" -o "$name.xml" && rm "$name.raw.xml" \
          && "$x2r" --quiet --text --html "$name.xml"); then rc=1; fi
    if command -v idnits >/dev/null; then idnits --nitcount "out/$name.txt" | tail -3 || true; fi
  done
  return $rc
}

bump() {
  local md=$1
  [ -f "$md" ] || { echo "no such file: $md" >&2; exit 1; }
  python3 - "$md" <<'PY'
import datetime, glob, re, sys
path = sys.argv[1]
s = open(path).read()
old = re.search(r"^docname: *(\S+)-(\d\d)$", s, re.M)
base, rev = old.group(1), int(old.group(2))
new = f"{base}-{rev + 1:02d}"
s = s.replace(old.group(0), f"docname: {new}", 1)
s = re.sub(r"^date: .*$", f"date: {datetime.date.today().isoformat()}", s, count=1, flags=re.M)
note = "> **RFC Editor's Note:** Please remove this section prior to publication.\n\n"
entry = f"## Since {base}-{rev:02d}\n{{:numbered=\"false\"}}\n\n* (describe the changes)\n\n"
if note in s:
    s = s.replace(note, note + entry, 1)
open(path, "w").write(s)
# Other drafts cite this one by its full name.
for other in glob.glob("draft-*.md"):
    if other == path:
        continue
    t = open(other).read()
    u = t.replace(f"Internet-Draft: {base}-{rev:02d}", f"Internet-Draft: {new}")
    if u != t:
        open(other, "w").write(u)
        print(f"{other}: reference updated to {new}")
print(f"{path}: {base}-{rev:02d} -> {new}; fill in the Change Log entry")
PY
}

case "${1:-build}" in
  build) build ;;
  bump) bump "${2:?usage: ./build.sh bump FILE.md}" ;;
  clean) rm -rf out ;;
  *) echo "usage: ./build.sh [build|bump FILE.md|clean]" >&2; exit 2 ;;
esac
