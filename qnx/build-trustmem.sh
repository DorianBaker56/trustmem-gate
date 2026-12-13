#!/usr/bin/env bash
# Cross-compiles trustmem for QNX OS 8.0 x86_64 with the QNX SDP 8.0's q++, on the machine where the SDP is installed
# (its environment script at ~/qnx800/qnxsdp-env.sh); never with sudo.
#
#   qnx/build-trustmem.sh TREE ORT_ROOT SQLITE OUT
#
# TREE      a copy of this repo (src/, vendor/, tests/control/, tests/shim/, qnx/, scripts/pins.env).
# ORT_ROOT  the staging install of the pinned QNX build of ONNX Runtime 1.23.2. Its library must have the pinned
#           digest below, or nothing is built.
# SQLITE    "system" to link the SDP's own libsqlite3, or the folder of the pinned 3.50.4 amalgamation (sqlite3.c,
#           sqlite3.h), compiled with FTS5, which the store needs, and linked into each binary statically.
# OUT       where the binaries go: trustmem, trustmem_stage1 (the frozen control the tests need) and
#           trustmem_experiment, the three targets CMakeLists.txt builds, with RelWithDebInfo's flags (-O2 -g -DNDEBUG),
#           and the test-only statvfs shim. A tree that also holds the on-target suites' test probes gets them built
#           too (below); no image ships them.
#
# CMakeLists.txt does not use this file.
set -u
[ $# -eq 4 ] || { echo "usage: build-trustmem.sh TREE ORT_ROOT SQLITE OUT"; exit 64; }
fail() { echo "QNX TRUSTMEM BUILD FAIL: $*"; exit 1; }
tree="$(cd "$1" && pwd)" || fail "no tree $1"
ort="$(cd "$2" && pwd)" || fail "no ORT root $2"
sqlite="$3"
mkdir -p "$4" || fail "cannot create $4"
out="$(cd "$4" && pwd)"

PIN_ORT_QNX_LIB_SHA=f8f55c4860f349c8139f9c0ec0c9fd6b23c8a8d858bc671649ab1ac4e3abfd58  # the pinned QNX build of 1.23.2
# SQLite 3.50.4 amalgamation (sqlite-amalgamation-3500400.zip, sha256 1d3049dd…b032). sqlite3.c's SHA3-256 equals
# the one sqlite.org's release log for 3.50.4 publishes (9145255e…6782); sqlite3.h carries that log's
# SQLITE_SOURCE_ID.
PIN_SQLITE_C_SHA=e3f5d6901e7492af4a1fc8c4d745cae84c264942524c3fbfc02b82a5ca8818c8
PIN_SQLITE_H_SHA=abd1514e0351f79393d1be882830afdb40a8099e8257f311f0bfdf8486f11bea

# No step of this build may use sudo: a stand-in that always refuses comes first on PATH.
nosudo="$out/.nosudo"; mkdir -p "$nosudo" || fail "cannot create $nosudo"
printf '#!/bin/sh\necho "QNX TRUSTMEM BUILD: sudo is blocked: sudo $*" >&2\nexit 97\n' > "$nosudo/sudo"
chmod +x "$nosudo/sudo"; export PATH="$nosudo:$PATH"
[ "$(command -v sudo)" = "$nosudo/sudo" ] || fail "the sudo stand-in is not first on PATH"

# shellcheck disable=SC1090
. "$HOME/qnx800/qnxsdp-env.sh" > /dev/null || fail "cannot source the SDP environment"
echo "QNX: QNX_HOST=$QNX_HOST QNX_TARGET=$QNX_TARGET"
q++ -V 2>&1 | sed 's/^/QNX: q++ -V: /'

lib="$ort/x86_64/usr/local/lib"
inc="$ort/usr/local/include/onnxruntime"
[ -f "$inc/onnxruntime_cxx_api.h" ] || fail "no $inc/onnxruntime_cxx_api.h"
got="$(sha256sum "$lib/libonnxruntime.so.1.23.2" | cut -d' ' -f1)" || fail "cannot read $lib/libonnxruntime.so.1.23.2"
[ "$got" = "$PIN_ORT_QNX_LIB_SHA" ] || fail "ONNX Runtime library $got is not the pinned QNX build $PIN_ORT_QNX_LIB_SHA"
# The binaries load libonnxruntime.so.1 (their NEEDED name): it must resolve to the pinned file, or the pin checks a
# file nothing loads.
[ "$(readlink -f "$lib/libonnxruntime.so.1")" = "$(readlink -f "$lib/libonnxruntime.so.1.23.2")" ] \
  || fail "$lib/libonnxruntime.so.1 does not resolve to the pinned libonnxruntime.so.1.23.2"
echo "QNX: pin ok ONNX Runtime (the pinned QNX build) $got, and libonnxruntime.so.1 resolves to it"

# The model pins are scripts/pins.env's, so the binaries refuse any other model.
model_sha="$(sed -n 's/^PIN_MODEL_SHA=//p' "$tree/scripts/pins.env")"
tok_sha="$(sed -n 's/^PIN_TOKENIZER_SHA=//p' "$tree/scripts/pins.env")"
[ ${#model_sha} -eq 64 ] && [ ${#tok_sha} -eq 64 ] || fail "cannot read the model pins from scripts/pins.env"

cd "$tree" || fail "cannot cd $tree"
# _QNX_SOURCE: with -std=c++20 (no GNU extensions, as CMake builds it) QNX's headers hide POSIX and BSD calls
# (open, close, fsync, flock, ...) unless it is defined.
# -Wno-error=array-bounds: -Warray-bounds stays a warning, printed in the build log, not an error, for every file
# built here, so the build does not stop on it; every other warning stops the build (-Werror). The build log keeps
# each such warning for review.
common=(-Vgcc_ntox86_64 -std=c++20 -D_QNX_SOURCE -O2 -g -DNDEBUG -Wall -Wextra -Werror -Wno-error=array-bounds -DNB_WITH_ONNX
        "-DTRUSTMEM_MODEL_SHA256=\"$model_sha\"" "-DTRUSTMEM_TOKENIZER_SHA256=\"$tok_sha\""
        -Isrc -I. -isystem vendor -isystem "$inc")
sqlite_obj=()
sqlite_link=(-lsqlite3)
if [ "$sqlite" = system ]; then
  echo "QNX: SQLite: the SDP's libsqlite3"
else
  sq="$(cd "$sqlite" && pwd)" || fail "no SQLite folder $sqlite"
  got="$(sha256sum "$sq/sqlite3.c" | cut -d' ' -f1)"
  [ "$got" = "$PIN_SQLITE_C_SHA" ] || fail "sqlite3.c $got is not the pinned $PIN_SQLITE_C_SHA"
  got="$(sha256sum "$sq/sqlite3.h" | cut -d' ' -f1)"
  [ "$got" = "$PIN_SQLITE_H_SHA" ] || fail "sqlite3.h $got is not the pinned $PIN_SQLITE_H_SHA"
  echo "QNX: pin ok SQLite 3.50.4 amalgamation (sqlite3.c, sqlite3.h)"
  # Default options plus FTS5 (THREADSAFE=1 is also the default, stated so it cannot change silently). Linked into
  # each binary statically, so trustmem never loads another libsqlite3. The same source is also built as a shared
  # library, for tests that read a store with Python's sqlite3 on the target; trustmem does not use it.
  sqopts=(-DSQLITE_THREADSAFE=1 -DSQLITE_ENABLE_FTS5)
  echo "QNX: SQLite compile options: ${sqopts[*]}"
  qcc -Vgcc_ntox86_64 -O2 -g -DNDEBUG "${sqopts[@]}" -c "$sq/sqlite3.c" -o "$out/sqlite3.o" \
    || fail "the SQLite amalgamation did not compile"
  qcc -Vgcc_ntox86_64 -O2 -g -DNDEBUG "${sqopts[@]}" -fPIC -shared -Wl,-soname,libsqlite3.so.1 "$sq/sqlite3.c" \
      -o "$out/libsqlite3.so.1" || fail "the shared SQLite library did not build"
  sqlite_obj=("$out/sqlite3.o")
  sqlite_link=()
  common+=(-isystem "$sq")
fi

build() {  # name, defines..., sources...
  local name="$1"; shift
  echo "QNX: building $name"
  q++ "${common[@]}" "$@" "${sqlite_obj[@]}" -o "$out/$name" -L"$lib" -lonnxruntime "${sqlite_link[@]}" \
    || fail "$name did not build"
}
build trustmem src/trustmem.cpp src/brain/embedder.cpp -lsecpol
build trustmem_stage1 tests/control/stage1_trustmem.cpp src/brain/embedder.cpp
build trustmem_experiment -DTRUSTMEM_EXPERIMENT=1 src/trustmem.cpp src/brain/embedder.cpp
# The test-only statvfs shim of owner_channel_and_store on QNX (tests/shim/statvfs_shim_qnx.c); never linked into a
# binary above.
qcc -Vgcc_ntox86_64 -O2 -Wall -Wextra -Werror -fPIC -shared tests/shim/statvfs_shim_qnx.c -o "$out/statvfs_shim_qnx.so" \
  || fail "the statvfs shim did not build"
products=("$out"/trustmem "$out"/trustmem_stage1 "$out"/trustmem_experiment "$out"/statvfs_shim_qnx.so)
sources=(src/trustmem.cpp src/qnx/stored.hpp src/brain/embedder.cpp tests/control/stage1_trustmem.cpp
         tests/shim/statvfs_shim_qnx.c src/qnx/owner_proto.h src/qnx/owner_client.hpp)
linked=(trustmem trustmem_stage1 trustmem_experiment)
# The on-target suites' test probes, built only when the tree holds their sources; no image ships them. The embedder
# probe runs the same embedder source and libraries on the target; the gate probe sends the owner's requests to the
# daemon as any user would.
if [ -f qnx/gonogo/probe.cpp ]; then
  build probe qnx/gonogo/probe.cpp src/brain/embedder.cpp
  products+=("$out"/probe); sources+=(qnx/gonogo/probe.cpp); linked+=(probe)
else
  echo "QNX: no embedder probe source in this tree; not built"
fi
if [ -f tests/qnx/gate_probe.c ]; then
  qcc -Vgcc_ntox86_64 -std=gnu11 -O2 -Wall -Wextra -Werror -Isrc tests/qnx/gate_probe.c -o "$out/gate_probe" -lsecpol \
    || fail "the gate probe did not build"
  products+=("$out"/gate_probe); sources+=(tests/qnx/gate_probe.c)
else
  echo "QNX: no gate probe source in this tree; not built"
fi

for b in "${linked[@]}"; do
  needed="$(ntox86_64-readelf -d "$out/$b")" || fail "readelf $b"
  grep NEEDED <<< "$needed" | sed "s/^/QNX: $b /"
  grep -q 'libonnxruntime.so.1\]' <<< "$needed" || fail "$b does not load libonnxruntime.so.1"
done
# What was built, from what: the sources' digests tie each binary to its tree.
[ "$sqlite" = system ] || products+=("$out"/libsqlite3.so.1)
sha256sum "${products[@]}" "$lib/libonnxruntime.so.1.23.2" || fail "sha256sum of the products"
sha256sum "${sources[@]}" | sed 's/^/QNX: source /' || fail "sha256sum of the sources"
echo "QNX TRUSTMEM BUILD DONE"
