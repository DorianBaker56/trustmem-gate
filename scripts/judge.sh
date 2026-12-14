#!/usr/bin/env bash
# One isolated x86-64 Linux build. New directory only. No sudo and no existing memory store.
set -euo pipefail
if [[ $# != 1 || -e $1 || -L $1 || $(uname -sm) != 'Linux x86_64' ]]; then
  echo "Usage on x86_64 Linux: bash scripts/judge.sh NEW_LOCAL_DIRECTORY" >&2
  exit 2
fi
for tool in cmake ctest python3 curl tar unzip sha256sum make gcc g++; do
  command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 2; }
done
src=$(cd "$(dirname "$0")/.." && pwd)
mkdir -m 700 -- "$1"
cd "$1"
curl -fsSL --retry 2 --max-time 240 https://github.com/microsoft/onnxruntime/releases/download/v1.20.1/onnxruntime-linux-x64-1.20.1.tgz -o ort.tgz
curl -fsSL --retry 2 --max-time 240 https://www.sqlite.org/2025/sqlite-amalgamation-3500400.zip -o sqlite.zip
echo '67db4dc1561f1e3fd42e619575c82c601ef89849afc7ea85a003abbac1a1a105  ort.tgz' |sha256sum -c -
echo '1d3049dd0f830a025a53105fc79fd2ab9431aea99e137809d064d8ee8356b032  sqlite.zip' |sha256sum -c -
tar xzf ort.tgz
unzip -q sqlite.zip
sq="$PWD/sqlite-amalgamation-3500400"
gcc -O2 -fPIC -shared -Wl,-soname,libsqlite3.so -DSQLITE_ENABLE_FTS5 "$sq/sqlite3.c" -o "$sq/libsqlite3.so" -lm -ldl -lpthread
sh "$src/scripts/fetch-model.sh" model
export TRUSTMEM_MODEL_DIR="$PWD/model"
export PYTHONDONTWRITEBYTECODE=1
cmake -S "$src" -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DTRUSTMEM_ORT_DIR="$PWD/onnxruntime-linux-x64-1.20.1" -DTRUSTMEM_MODEL_DIR="$TRUSTMEM_MODEL_DIR" \
  -DTRUSTMEM_MODEL_SHA256=828e1496d7fabb79cfa4dcd84fa38625c0d3d21da474a00f08db0f559940cf35 \
  -DTRUSTMEM_TOKENIZER_SHA256=d241a60d5e8f04cc1b2b3e9ef7a4921b27bf526d9f6050ab90f9267a1f9e5c66 \
  -DSQLite3_INCLUDE_DIR="$sq" -DSQLite3_LIBRARY="$sq/libsqlite3.so" 2>&1 |tee configure.log
cmake --build build --parallel 2 --target trustmem 2>&1 |tee build.log
build/trustmem check-embedder
sha256sum build/trustmem model/* > pins.txt
python3 -I "$src/qnx/bench.py" demo --sqlite "$sq" --model "$TRUSTMEM_MODEL_DIR" \
  --binary build/trustmem --out bench.json |tee bench.log
ctest --test-dir build --no-tests=error -R '^bench_handoff$' --output-on-failure
echo "Linux run complete. Open $PWD/bench.json to inspect each recall and receipt."
