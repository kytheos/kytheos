#!/bin/sh
# Run one kytheos command once per file, for commands that take a single file (mcp-check,
# prompt-check). Used by the pre-commit hooks in .pre-commit-hooks.yaml.
#
#   each.sh <command> [--fail-on SEVERITY] [--json] [--no-color] [--sarif] FILE...
#
# Exits with the highest exit code of any run, so one failing file fails the hook.
set -u

command -v kytheos >/dev/null 2>&1 || {
  echo "kytheos is not installed. Install it: brew install kytheos/tap/kytheos" >&2
  echo "or: curl -fsSL https://kytheos.com/install.sh | sh" >&2
  exit 3
}

sub=${1:?usage: each.sh <command> [flags] FILE...}
shift
flags=""
# Collect the flags pre-commit passes from `args:` before the file names.
while [ $# -gt 0 ]; do
  case "$1" in
    --fail-on)
      [ $# -ge 2 ] || { echo "--fail-on needs a value" >&2; exit 2; }
      flags="$flags --fail-on $2"
      shift 2
      ;;
    --fail-on=* | --json | --no-color | --sarif)
      flags="$flags $1"
      shift
      ;;
    --)
      shift
      break
      ;;
    *) break ;;
  esac
done
worst=0
for f in "$@"; do
  # Flags are fixed words from the list above, so splitting them is safe.
  # shellcheck disable=SC2086
  kytheos "$sub" $flags "$f"
  code=$?
  [ "$code" -gt "$worst" ] && worst=$code
done
exit "$worst"
