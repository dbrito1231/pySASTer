#!/usr/bin/env bash
# pysaster host wrapper (Linux, macOS, Git Bash). Works with bash 3.2.
#   pysaster.sh build
#   pysaster.sh scan <path> [--out DIR] [pysaster scan options...]

IMAGE="pysaster:latest"

usage() {
  cat <<'USAGE'
Usage:
  pysaster.sh build
      Build the pysaster:latest image (linux/amd64).
  pysaster.sh scan <path> [--out DIR] [pysaster scan options]
      Scan a folder or a single .py file. Reports go to DIR (default ./pysaster-reports).
      Options such as --tools, --fail-on, --config, --bandit-args "..." are passed through.

Environment:
  PYSASTER_RUNTIME=docker|podman   container runtime (default: podman if installed, else docker)

Exit codes: 0 clean, 1 findings at or above --fail-on, 2 usage error or tool failure.
USAGE
}

die() {
  echo "pysaster: error: $*" >&2
  exit 2
}

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd) || exit 2
repo_root=$(dirname "$script_dir")

pick_runtime() {
  if [ -n "${PYSASTER_RUNTIME:-}" ]; then
    case "$PYSASTER_RUNTIME" in
      docker|podman) runtime="$PYSASTER_RUNTIME" ;;
      *) die "PYSASTER_RUNTIME must be 'docker' or 'podman' (got '$PYSASTER_RUNTIME')" ;;
    esac
    command -v "$runtime" >/dev/null 2>&1 || die "$runtime was requested by PYSASTER_RUNTIME but is not installed or not on PATH"
  elif command -v podman >/dev/null 2>&1; then
    runtime=podman
  elif command -v docker >/dev/null 2>&1; then
    runtime=docker
  else
    die "neither podman nor docker found on PATH"
  fi
}

do_build() {
  pick_runtime
  "$runtime" build --platform linux/amd64 -t "$IMAGE" "$repo_root"
  exit $?
}

do_scan() {
  [ $# -ge 1 ] || die "scan needs a path (see --help)"
  local path="$1"
  shift
  local out="./pysaster-reports"
  local pass=()
  while [ $# -gt 0 ]; do
    case "$1" in
      --out)
        [ $# -ge 2 ] || die "--out needs a folder"
        out="$2"
        shift 2
        ;;
      --out=*)
        out="${1#--out=}"
        shift
        ;;
      *)
        pass+=("$1")
        shift
        ;;
    esac
  done
  [ -n "$out" ] || die "--out needs a folder"

  local src name target
  if [ -d "$path" ]; then
    src=$(cd "$path" && pwd -P) || die "cannot open $path"
    target="/src"
  elif [ -f "$path" ]; then
    src=$(cd "$(dirname "$path")" && pwd -P) || die "cannot open $path"
    name=$(basename "$path")
    target="/src/$name"
  else
    die "path not found: $path"
  fi

  pick_runtime  # before creating the report folder, so a missing runtime leaves nothing behind
  mkdir -p "$out" || die "cannot create report folder: $out"
  out=$(cd "$out" && pwd -P) || die "cannot open report folder: $out"

  local extra=()
  if [ "$(uname -s)" = "Linux" ]; then
    if [ "$runtime" = "podman" ]; then
      extra+=(--userns=keep-id)
    else
      extra+=(--user "$(id -u):$(id -g)")
    fi
    extra+=(--security-opt label=disable)
  fi

  # Stop Git Bash (MSYS) from rewriting the container paths.
  export MSYS_NO_PATHCONV=1
  "$runtime" run --rm --platform linux/amd64 ${extra[@]+"${extra[@]}"} \
    -v "$src:/src:ro" -v "$out:/out" \
    "$IMAGE" scan "$target" ${pass[@]+"${pass[@]}"}
  exit $?
}

case "${1:-}" in
  "") usage >&2; exit 2 ;;
  -h|--help|help) usage; exit 0 ;;
  build) shift; [ $# -eq 0 ] || die "build takes no arguments"; do_build ;;
  scan) shift; do_scan "$@" ;;
  *) echo "pysaster: error: unknown command '$1'" >&2; usage >&2; exit 2 ;;
esac
