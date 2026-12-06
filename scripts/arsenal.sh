#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
cache="$PWD/.arsenal-cache"
output="$PWD/aibom-out"

usage() {
  printf '%s\n' 'Usage: bash scripts/arsenal.sh prepare [chatbot|pipelines|rag]' \
    '       bash scripts/arsenal.sh scan [chatbot|pipelines|rag]'
}

select_repo() {
  case "$1" in
    chatbot)
      repo=vercel/ai-chatbot
      commit=a8989b522fa3672a2ae52f053105e40993b36ca1
      ;;
    pipelines)
      repo=open-webui/pipelines
      commit=c7121bd904c15954b458eb2184ba77c379936284
      ;;
    rag)
      repo=Azure-Samples/azure-search-openai-demo
      commit=6ea003962ea1bd3569eaf0c7d78bc5a111da9219
      ;;
    *) usage >&2; exit 2 ;;
  esac
  checkout="$cache/$1-$commit"
}

verified_checkout() {
  [[ -d "$checkout/.git" ]] &&
    [[ "$(git -C "$checkout" rev-parse --verify HEAD 2>/dev/null)" == "$commit" ]] &&
    [[ -z "$(git -C "$checkout" status --porcelain --ignored)" ]]
}

prepare_repo() (
  select_repo "$1"
  if verified_checkout; then
    return
  fi
  if [[ -e "$checkout" ]]; then
    printf 'Move the existing checkout out of the cache and retry: %s\n' "$checkout" >&2
    exit 1
  fi
  local staging
  staging=$(mktemp -d "$cache/$1.XXXXXX")
  trap 'if [[ "$staging" == "$cache/$1."* && -d "$staging" ]]; then rm -r -- "$staging"; fi' EXIT
  git -C "$staging" init --quiet
  git -C "$staging" fetch --quiet --depth=1 "https://github.com/$repo.git" "$commit"
  git -C "$staging" checkout --quiet --detach "$commit"
  mv -T -- "$staging" "$checkout"
)

if (( $# < 1 || $# > 2 )); then
  usage >&2
  exit 2
fi

case "$1" in
  prepare)
    patterns=(chatbot pipelines rag)
    if (( $# == 2 )); then
      select_repo "$2"
      patterns=("$2")
    fi
    mkdir -p "$cache"
    for pattern in "${patterns[@]}"; do
      prepare_repo "$pattern"
    done
    docker compose build aibom
    ;;
  scan)
    pattern=${2:-chatbot}
    select_repo "$pattern"
    if ! verified_checkout; then
      printf 'A clean checkout of %s at %s is required. Run: bash scripts/arsenal.sh prepare %s\n' \
        "$repo" "$commit" "$pattern" >&2
      exit 1
    fi
    mkdir -p "$output"
    docker run --rm --pull=never --network none --user "$(id -u):$(id -g)" \
      --mount "type=bind,src=$checkout,dst=/target,readonly" \
      --mount "type=bind,src=$output,dst=/out" \
      aibom-inspector aibom scan /target --no-resolve --no-vulns \
      --report "/out/arsenal-$pattern.html" --output "/out/arsenal-$pattern.json"
    printf '\nReport: %s/arsenal-%s.html\n' "$output" "$pattern"
    ;;
  *) usage >&2; exit 2 ;;
esac
