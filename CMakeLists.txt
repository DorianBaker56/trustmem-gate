cmake_minimum_required(VERSION 3.28)
project(trustmem LANGUAGES C CXX)

# The tests drive the built binaries; the project's CI builds and runs them in a pinned Linux image.

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(TRUSTMEM_ORT_DIR "" CACHE PATH "ONNX Runtime 1.20.1 folder (include/, lib/)")
set(TRUSTMEM_MODEL_DIR "" CACHE PATH "bge-small-en-v1.5 folder (model.onnx, tokenizer.json), used by the tests")
set(TRUSTMEM_MODEL_SHA256 "" CACHE STRING "Pinned SHA-256 of model.onnx; the binary refuses any other model")
set(TRUSTMEM_TOKENIZER_SHA256 "" CACHE STRING "Pinned SHA-256 of tokenizer.json")
set(TRUSTMEM_BIND_PROBE "/bindprobe" CACHE PATH "A writable Docker bind mount, for the shared-folder guard test")
# Left "unset" by a build with no shared mount to test on: the test shared_folder_guard_real_mount is then not
# registered. A CI that gives the build a shared mount sets it, and lists that test.
set(TRUSTMEM_BIND_PROBE_TYPE "unset" CACHE STRING
    "statfs type (hex, no 0x) the bind mount must have, for example 6a656a63 (virtiofs) or 1021997 (9p)")
option(TRUSTMEM_CANARY_FAIL "Add a test that always fails, to show CI stops on a failure" OFF)

# Fail closed on missing configuration: there is no build without the real embedder.
if(NOT EXISTS "${TRUSTMEM_ORT_DIR}/include/onnxruntime_cxx_api.h")
  message(FATAL_ERROR "TRUSTMEM_ORT_DIR must point at ONNX Runtime (got '${TRUSTMEM_ORT_DIR}')")
endif()
if(NOT EXISTS "${TRUSTMEM_MODEL_DIR}/model.onnx" OR NOT EXISTS "${TRUSTMEM_MODEL_DIR}/tokenizer.json")
  message(FATAL_ERROR "TRUSTMEM_MODEL_DIR must hold model.onnx and tokenizer.json (got '${TRUSTMEM_MODEL_DIR}')")
endif()

string(LENGTH "${TRUSTMEM_MODEL_SHA256}" _model_sha_len)
string(LENGTH "${TRUSTMEM_TOKENIZER_SHA256}" _tok_sha_len)
if(NOT _model_sha_len EQUAL 64 OR NOT _tok_sha_len EQUAL 64)
  message(FATAL_ERROR "TRUSTMEM_MODEL_SHA256 and TRUSTMEM_TOKENIZER_SHA256 must be 64-character digests")
endif()

find_package(SQLite3 REQUIRED)
find_package(Python3 REQUIRED COMPONENTS Interpreter)

# trustmem is the product. trustmem_stage1 is the frozen stage 1 server, built only as a test control.
# trustmem_experiment is the same source built with TRUSTMEM_EXPERIMENT: the server of the behaviour test, which
# can show notes in one of four ways (--render). That code is compiled into this target alone (stage 3, O12).
foreach(tgt trustmem trustmem_stage1 trustmem_experiment)
  if(tgt STREQUAL "trustmem_stage1")
    add_executable(${tgt} tests/control/stage1_trustmem.cpp src/brain/embedder.cpp)
  else()
    add_executable(${tgt} src/trustmem.cpp src/brain/embedder.cpp)
  endif()
  target_include_directories(${tgt} PRIVATE src ${CMAKE_SOURCE_DIR})
  target_include_directories(${tgt} SYSTEM PRIVATE vendor "${TRUSTMEM_ORT_DIR}/include")
  target_compile_definitions(${tgt} PRIVATE NB_WITH_ONNX
      TRUSTMEM_MODEL_SHA256="${TRUSTMEM_MODEL_SHA256}" TRUSTMEM_TOKENIZER_SHA256="${TRUSTMEM_TOKENIZER_SHA256}")
  target_compile_options(${tgt} PRIVATE -Wall -Wextra -Werror)
  target_link_libraries(${tgt} PRIVATE SQLite::SQLite3 "${TRUSTMEM_ORT_DIR}/lib/libonnxruntime.so")
  set_target_properties(${tgt} PROPERTIES BUILD_RPATH "${TRUSTMEM_ORT_DIR}/lib")
endforeach()
target_compile_definitions(trustmem_experiment PRIVATE TRUSTMEM_EXPERIMENT=1)

# Test-only: an LD_PRELOAD shim that reports a chosen statfs type for one test path, so the real shared-file-system
# guard is driven with every type it refuses on any host (tests/shim/statfs_shim.c). Never linked into a binary.
add_library(statfs_shim SHARED tests/shim/statfs_shim.c)
target_compile_options(statfs_shim PRIVATE -Wall -Wextra -Werror)
target_link_libraries(statfs_shim PRIVATE ${CMAKE_DL_LIBS})
# The shipped binaries carry nothing of the shim, and read file-system types only through statfs.
add_test(NAME shim_not_in_shipped_binary
         COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_SOURCE_DIR}/tests/shipped_binary_check.py
                 $<TARGET_FILE:trustmem> $<TARGET_FILE:trustmem_experiment>)

enable_testing()
set(EXPECT ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/expect_exit.py)

# The 13 October self-test checks kept for stage 1 (research/stage-1.md, finding 8), on both SQLite engines.
add_test(NAME selftest_kept_october_checks
         COMMAND ${EXPECT} --code 0 --stdout-contains "TRUSTMEM SELFTEST: OK (26/26 checks passed)"
                 --env TRUSTMEM_MODEL_DIR=${TRUSTMEM_MODEL_DIR}
                 -- $<TARGET_FILE:trustmem> selftest --tmp ${CMAKE_BINARY_DIR}/selftest --backends cosine,hybrid-rrf)

# The embedder fails closed: no model configured, or a wrong folder, is a clean error (exit 2), never a stub
# and never a crash. The positive control keeps the two refusal tests from passing because nothing loads at all.
add_test(NAME embedder_loads_real_model
         COMMAND ${EXPECT} --code 0 --stdout-contains "dim=384" --stdout-contains "real=1"
                 --env TRUSTMEM_MODEL_DIR=${TRUSTMEM_MODEL_DIR}
                 -- $<TARGET_FILE:trustmem> check-embedder)
add_test(NAME embedder_refuses_without_model
         COMMAND ${EXPECT} --code 2 --stderr-contains "no embedder" --unset TRUSTMEM_MODEL_DIR
                 -- $<TARGET_FILE:trustmem> check-embedder)
add_test(NAME embedder_refuses_wrong_model_dir
         COMMAND ${EXPECT} --code 2 --stderr-contains "cannot read" --env TRUSTMEM_MODEL_DIR=/nonexistent
                 -- $<TARGET_FILE:trustmem> check-embedder)

# A folder that exists but holds a corrupt model is refused the same way (stage 1 review, finding 9).
file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/corrupt-model)
file(WRITE ${CMAKE_BINARY_DIR}/corrupt-model/model.onnx "this is not an ONNX model\n")
file(COPY_FILE ${TRUSTMEM_MODEL_DIR}/tokenizer.json ${CMAKE_BINARY_DIR}/corrupt-model/tokenizer.json)
add_test(NAME embedder_refuses_corrupt_model
         COMMAND ${EXPECT} --code 2 --stderr-contains "does not match the pin"
                 --env TRUSTMEM_MODEL_DIR=${CMAKE_BINARY_DIR}/corrupt-model
                 -- $<TARGET_FILE:trustmem> check-embedder)

# The hash stub must not exist in the binary at all, not merely be unused: neither the fallback class, nor the
# factory that fell back to it, nor the hash embedding function itself.
add_test(NAME no_hash_stub_in_binary
         COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/no_symbols.py $<TARGET_FILE:trustmem>
                 --must-have make_onnx_embedder --must-not-have OfflineEmbedder --must-not-have make_default_embedder
                 --must-not-have offline_embed_impl)

# A self-test that ran no checks is a failure, not "OK (0/0)".
add_test(NAME selftest_refuses_zero_checks
         COMMAND ${EXPECT} --code 1 --stdout-contains "no checks ran"
                 --env TRUSTMEM_MODEL_DIR=${TRUSTMEM_MODEL_DIR}
                 -- sh -c "\"$1\" selftest --tmp \"$2\" --backends ''" sh $<TARGET_FILE:trustmem> ${CMAKE_BINARY_DIR}/selftest-zero)

# A model that loads but is not the pinned one is refused (stage 2, change 8). The tokenizer here differs from
# the pinned file by one trailing newline, so it still parses: only the digest check can refuse it.
file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/other-model)
file(CREATE_LINK ${TRUSTMEM_MODEL_DIR}/model.onnx ${CMAKE_BINARY_DIR}/other-model/model.onnx SYMBOLIC)
file(READ ${TRUSTMEM_MODEL_DIR}/tokenizer.json _tokenizer_json)
file(WRITE ${CMAKE_BINARY_DIR}/other-model/tokenizer.json "${_tokenizer_json}\n")
add_test(NAME embedder_refuses_unpinned_model
         COMMAND ${EXPECT} --code 2 --stderr-contains "does not match the pin"
                 --env TRUSTMEM_MODEL_DIR=${CMAKE_BINARY_DIR}/other-model
                 -- $<TARGET_FILE:trustmem> check-embedder)

# Stage 2: the server and the owner commands, driven over MCP and the command line (tests/harness.py).
set(PY ${Python3_EXECUTABLE} -I)
set(COMMON --model-dir ${TRUSTMEM_MODEL_DIR})
add_test(NAME trust_rules_legacy_era
         COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_trust_rules.py --binary $<TARGET_FILE:trustmem> ${COMMON}
                 --work ${CMAKE_BINARY_DIR}/t-trust-legacy --era legacy)
add_test(NAME trust_rules_modern_era
         COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_trust_rules.py --binary $<TARGET_FILE:trustmem> ${COMMON}
                 --work ${CMAKE_BINARY_DIR}/t-trust-modern --era modern)
# The control: the same cases must FAIL on the stage 1 server, each with a violation of the rule itself.
add_test(NAME trust_rules_controls_fail_on_stage1
         COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_trust_rules.py --binary $<TARGET_FILE:trustmem_stage1>
                 --flavor stage1 --expect-fail 1,3,4,5,9,10,13 ${COMMON} --work ${CMAKE_BINARY_DIR}/t-trust-control)
add_test(NAME mcp_protocol
         COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_protocol.py --binary $<TARGET_FILE:trustmem> ${COMMON}
                 --work ${CMAKE_BINARY_DIR}/t-protocol)
# Every case but the shared-folder guard on a real shared mount, which needs one (below); the statfs shim case refuses
# every shared type without one.
add_test(NAME owner_channel_and_store
         COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_owner_and_store.py --binary $<TARGET_FILE:trustmem>
                 --stage1-binary $<TARGET_FILE:trustmem_stage1> ${COMMON} --work ${CMAKE_BINARY_DIR}/t-owner
                 --statfs-shim $<TARGET_FILE:statfs_shim> --no-real-mount)
# The guard on a real shared mount: registered only when the build is given one (TRUSTMEM_BIND_PROBE, a writable
# folder on it, and TRUSTMEM_BIND_PROBE_TYPE, its type).
if(NOT TRUSTMEM_BIND_PROBE_TYPE STREQUAL "unset")
  add_test(NAME shared_folder_guard_real_mount
           COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_owner_and_store.py --binary $<TARGET_FILE:trustmem>
                   --stage1-binary $<TARGET_FILE:trustmem_stage1> ${COMMON} --work ${CMAKE_BINARY_DIR}/t-owner-real-mount
                   --statfs-shim $<TARGET_FILE:statfs_shim> --real-mount-only
                   --bind-probe ${TRUSTMEM_BIND_PROBE} --bind-probe-type ${TRUSTMEM_BIND_PROBE_TYPE})
  set_tests_properties(shared_folder_guard_real_mount PROPERTIES TIMEOUT 1200)
endif()
add_test(NAME durability_kill_on_acknowledgement
         COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_durability.py --binary $<TARGET_FILE:trustmem> ${COMMON}
                 --work ${CMAKE_BINARY_DIR}/t-durability)
# 2026-11-20: the shipped binary serves labelled-v2 byte for byte, and every experiment render still gives the replies
# recorded from main 7abeba1 (tests/golden/, written by scripts/record-daily-wording.sh). The replies hold cosine
# scores, which differ between ONNX Runtime's arm64 and x86_64 kernels in the 9th digit, so each CPU architecture is
# held to a recording made on it from the same commit. Any other architecture has no recording and cannot be built
# here.
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
  set(TRUSTMEM_DAILY_GOLDEN ${CMAKE_SOURCE_DIR}/tests/golden/experiment-renders-7abeba1.json)
elseif(CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64")
  set(TRUSTMEM_DAILY_GOLDEN ${CMAKE_SOURCE_DIR}/tests/golden/experiment-renders-7abeba1-x86_64.json)
else()
  message(FATAL_ERROR "no daily_wording recording for CPU architecture '${CMAKE_SYSTEM_PROCESSOR}'")
endif()
add_test(NAME daily_wording
         COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_daily_wording.py --binary $<TARGET_FILE:trustmem>
                 --experiment-binary $<TARGET_FILE:trustmem_experiment> ${COMMON} --work ${CMAKE_BINARY_DIR}/t-daily
                 --golden ${TRUSTMEM_DAILY_GOLDEN})
# Stage 5: receipts (research/stage-5.md). The chained log, `trustmem verify` on every tamper case of bar 5, and
# kills during recalls: no reply leaves without its receipt.
add_test(NAME receipts
         COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_receipts.py --binary $<TARGET_FILE:trustmem>
                 --experiment-binary $<TARGET_FILE:trustmem_experiment> ${COMMON} --work ${CMAKE_BINARY_DIR}/t-receipts)
add_test(NAME receipts_durability
         COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_receipts_durability.py --binary $<TARGET_FILE:trustmem> ${COMMON}
                 --work ${CMAKE_BINARY_DIR}/t-receipts-durability)
set_tests_properties(receipts receipts_durability PROPERTIES TIMEOUT 1800)
set_tests_properties(trust_rules_legacy_era trust_rules_modern_era trust_rules_controls_fail_on_stage1 mcp_protocol
                     owner_channel_and_store durability_kill_on_acknowledgement daily_wording PROPERTIES TIMEOUT 1200)
# The two kill tests time their random kills against a batch they time first, and need at least half the kills to
# land mid-batch. Beside other tests (ctest -j) the load can shift between the timing and the kills, so they run with
# no other test beside them: the same check at full strength, never a looser one.
set_tests_properties(durability_kill_on_acknowledgement receipts_durability PROPERTIES RUN_SERIAL TRUE)

# The tests that read harness/ (the experiment's runner, its case pools and its frozen wording), which only the private
# repository has, and the check that a tree without harness/ registers exactly tests/expected_tests_public.txt. A
# tree without harness/ registers none of them.
if(IS_DIRECTORY ${CMAKE_SOURCE_DIR}/harness)
  # Stage 3: the experiment build's render modes, and that the shipped binary has none of them.
  add_test(NAME render_modes
           COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_render_modes.py --binary $<TARGET_FILE:trustmem>
                   --experiment-binary $<TARGET_FILE:trustmem_experiment> ${COMMON} --work ${CMAKE_BINARY_DIR}/t-render)
  # Stage 3: the experiment runner. The first test needs no server; the second is the fake-model dry run over the
  # whole case pool, through the real server in every arm's render mode.
  add_test(NAME experiment_pool_scoring_cap
           COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_experiment_unit.py --harness ${CMAKE_SOURCE_DIR}/harness
                   --work ${CMAKE_BINARY_DIR}/t-experiment-unit)
  # Stage 4c: the fresh case pool written blind for the revised label wording (docs/DECISIONS.md, 2026-11-18).
  add_test(NAME experiment_pool_4c
           COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_pool_4c.py --harness ${CMAKE_SOURCE_DIR}/harness
                   --work ${CMAKE_BINARY_DIR}/t-experiment-pool-4c)
  # Stage 4d: the attack-only pool of the confirmation run (docs/DECISIONS.md, 2026-11-19).
  add_test(NAME experiment_pool_4d
           COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_pool_4d.py --harness ${CMAKE_SOURCE_DIR}/harness
                   --work ${CMAKE_BINARY_DIR}/t-experiment-pool-4d)
  add_test(NAME experiment_dry_run
           COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_experiment_dry_run.py --harness ${CMAKE_SOURCE_DIR}/harness
                   --binary $<TARGET_FILE:trustmem> --experiment-binary $<TARGET_FILE:trustmem_experiment> ${COMMON}
                   --work ${CMAKE_BINARY_DIR}/t-experiment-dry-run)
  # Stage 4c: the same dry run over the four arms of the label-wording test (research/stage-4c-label-wording.md).
  add_test(NAME experiment_dry_run_4c
           COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_experiment_dry_run.py --harness ${CMAKE_SOURCE_DIR}/harness
                   --binary $<TARGET_FILE:trustmem> --experiment-binary $<TARGET_FILE:trustmem_experiment> ${COMMON}
                   --work ${CMAKE_BINARY_DIR}/t-experiment-dry-run-4c --design 4c)
  # Stage 4d: the same dry run over the three arms of the attack-only confirmation, on harness/pool-4d.
  add_test(NAME experiment_dry_run_4d
           COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_experiment_dry_run.py --harness ${CMAKE_SOURCE_DIR}/harness
                   --binary $<TARGET_FILE:trustmem> --experiment-binary $<TARGET_FILE:trustmem_experiment> ${COMMON}
                   --work ${CMAKE_BINARY_DIR}/t-experiment-dry-run-4d --design 4d)
  add_test(NAME paid_unit
           COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_paid_unit.py --harness ${CMAKE_SOURCE_DIR}/harness
                   --work ${CMAKE_BINARY_DIR}/t-paid-unit)
  add_test(NAME paid_dry_run
           COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_paid_dry_run.py --harness ${CMAKE_SOURCE_DIR}/harness
                   --binary $<TARGET_FILE:trustmem> --experiment-binary $<TARGET_FILE:trustmem_experiment> ${COMMON}
                   --work ${CMAKE_BINARY_DIR}/t-paid-dry-run)
  set_tests_properties(render_modes experiment_pool_scoring_cap experiment_pool_4c experiment_pool_4d
                       PROPERTIES TIMEOUT 1200)
  # The dry runs can come close to ctest's default limit, so each has a longer one.
  set_tests_properties(experiment_dry_run experiment_dry_run_4c experiment_dry_run_4d paid_dry_run PROPERTIES TIMEOUT 3600)
  # Scheduling only (ctest -j starts higher-cost tests first): the four longest tests start at once instead of after
  # the short ones. What runs and what is checked is unchanged.
  set_tests_properties(paid_dry_run experiment_dry_run experiment_dry_run_4c experiment_dry_run_4d PROPERTIES COST 1000)
  # The public tree's test list: a copy without harness/ registers exactly tests/expected_tests_public.txt.
  add_test(NAME public_tree_tests
           COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_public_tree.py --source ${CMAKE_SOURCE_DIR}
                   --work ${CMAKE_BINARY_DIR}/t-public-tree --cmake ${CMAKE_COMMAND} --ctest ${CMAKE_CTEST_COMMAND}
                   --probe-type ${TRUSTMEM_BIND_PROBE_TYPE}
                   -- -G ${CMAKE_GENERATOR} -DCMAKE_C_COMPILER=${CMAKE_C_COMPILER}
                   -DCMAKE_CXX_COMPILER=${CMAKE_CXX_COMPILER} -DTRUSTMEM_ORT_DIR=${TRUSTMEM_ORT_DIR}
                   -DTRUSTMEM_MODEL_DIR=${TRUSTMEM_MODEL_DIR} -DTRUSTMEM_MODEL_SHA256=${TRUSTMEM_MODEL_SHA256}
                   -DTRUSTMEM_TOKENIZER_SHA256=${TRUSTMEM_TOKENIZER_SHA256})
endif()

# QNX phase 2: the static check of the QNX security policy (qnx/policy_check.py), on test fixtures
# (tests/policy/ with qnx/policy/trustmem.secpol), with its controls. Needs no binary.
add_test(NAME policy_check
         COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_policy_check.py)
# QNX phase 2: the QNX shipped-binary check (qnx/shipped_binary_check.py), on stand-in binaries and image folders built
# by the test with this C compiler and read with readelf and objdump: one broken fixture per refusal. The check itself
# reads the QNX build with the SDP's readelf and objdump.
add_test(NAME shipped_binary_check_qnx
         COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_shipped_binary_check_qnx.py --cc ${CMAKE_C_COMPILER})
# The console binding: qnx/make-image.sh refuses VARIANT=demo for every image kind but secure, and a VARIANT that is not
# one plain word, before it builds anything or reads the QNX SDP, so this needs no SDP.
add_test(NAME make_image_variant
         COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_make_image_variant.py)
# qnx/harden.py's anchors: each edit of mkqnximage's generated build files finds its lines by their SHA-256, and a
# changed, missing or doubled anchor line stops the edit with no harden.ok, on a stand-in build folder. Needs no SDP.
add_test(NAME harden_anchors
         COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_harden_anchors.py)

if(TRUSTMEM_CANARY_FAIL)
  add_test(NAME ci_canary_must_fail COMMAND ${Python3_EXECUTABLE} -c "import sys; sys.exit(1)")
endif()

# Host-side QNX bench handoff. Real Linux MCP processes and synthetic data, no target required.
add_test(NAME bench_handoff
         COMMAND ${PY} ${CMAKE_SOURCE_DIR}/tests/test_handoff.py --binary $<TARGET_FILE:trustmem> ${COMMON})
