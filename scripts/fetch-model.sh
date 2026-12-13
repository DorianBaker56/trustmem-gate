#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Downloads the embedding model trustmem needs, bge-small-en-v1.5 (MIT licence, BAAI), and refuses it unless every file
# matches its pinned SHA-256 digest. The same digests are compiled into trustmem (CMake's TRUSTMEM_MODEL_SHA256 and
# TRUSTMEM_TOKENIZER_SHA256), which refuses to start with any other model.
#
#   scripts/fetch-model.sh DEST [--base-url URL]
#
# DEST      a folder that must not exist yet; it is created only when every file has matched its pin.
# URL       where to download from (default: the pinned Hugging Face revision below). The files are fetched as
#           URL/onnx/model.onnx and URL/tokenizer.json. Only https, http and file URLs are accepted.
#
# Exit 0: FETCH-MODEL OK. Exit 1: FETCH-MODEL REFUSED (a digest did not match; nothing is kept). Exit 2: FETCH-MODEL FAIL
# (usage, a missing tool, a failed download, or DEST already exists). Runs under sh, bash and zsh; needs curl and either
# sha256sum or shasum.
if [ -n "${ZSH_VERSION:-}" ]; then emulate sh; fi
set -u

PIN_MODEL_SHA=828e1496d7fabb79cfa4dcd84fa38625c0d3d21da474a00f08db0f559940cf35
PIN_TOKENIZER_SHA=d241a60d5e8f04cc1b2b3e9ef7a4921b27bf526d9f6050ab90f9267a1f9e5c66
# The model repository's commit (Hugging Face, 2024-02-22), so the source cannot move under the pins.
base="https://huggingface.co/BAAI/bge-small-en-v1.5/resolve/5c38ec7c405ec4b44b94cc5a9bb96e735b38267a"

fail() { printf 'FETCH-MODEL FAIL: %s\n' "$*"; exit 2; }

[ $# -ge 1 ] || fail "usage: fetch-model.sh DEST [--base-url URL]"
dest="$1"
shift
while [ $# -gt 0 ]; do
  case "$1" in
    --base-url) [ $# -ge 2 ] || fail "usage: fetch-model.sh DEST [--base-url URL]"; base="$2"; shift 2 ;;
    *) fail "usage: fetch-model.sh DEST [--base-url URL] (unknown argument: $1)" ;;
  esac
done
case "$dest" in
  -*|"") fail "usage: fetch-model.sh DEST [--base-url URL]" ;;
esac

command -v curl >/dev/null 2>&1 || fail "curl not found"
if command -v sha256sum >/dev/null 2>&1; then
  hasher="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  hasher="shasum"
else
  fail "neither sha256sum nor shasum found"
fi
digest() {
  if [ "$hasher" = "sha256sum" ]; then out="$(sha256sum < "$1")" || return 1
  else out="$(shasum -a 256 < "$1")" || return 1
  fi
  printf '%s\n' "${out%% *}"
}

if [ -e "$dest" ] || [ -L "$dest" ]; then fail "destination exists: $dest (remove it or choose another folder)"; fi
tmp="$dest.partial.$$"
mkdir "$tmp" || fail "cannot create $tmp"
cleanup() { rm -rf "$tmp"; }
trap cleanup EXIT
trap 'cleanup; exit 2' HUP INT TERM

check() {  # NAME SOURCE_PATH PIN
  curl -fsSL --proto '=https,http,file' -o "$tmp/$1" "$base/$2" || fail "download failed for $1 ($base/$2)"
  got="$(digest "$tmp/$1")" || fail "cannot compute the digest of $1"
  if [ "$got" != "$3" ]; then
    printf 'FETCH-MODEL REFUSED: digest mismatch for %s: got %s, pinned %s\n' "$1" "$got" "$3"
    exit 1
  fi
}
check model.onnx onnx/model.onnx "$PIN_MODEL_SHA"
check tokenizer.json tokenizer.json "$PIN_TOKENIZER_SHA"

# mkdir is atomic and fails if DEST appeared since the first check; then move the two checked files into it.
mkdir "$dest" 2>/dev/null || fail "destination exists: $dest (it appeared during the download; nothing was moved)"
mv "$tmp/model.onnx" "$tmp/tokenizer.json" "$dest/" || fail "cannot move the files into $dest"
printf 'FETCH-MODEL OK: model.onnx %s and tokenizer.json %s match their pins, in %s\n' \
  "$PIN_MODEL_SHA" "$PIN_TOKENIZER_SHA" "$dest"
