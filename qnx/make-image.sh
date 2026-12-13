#!/usr/bin/env bash
# Builds the QEMU x86_64 image for the phase 1 on-target tests with the SDP's mkqnximage, and starts or stops it.
# The image is mkqnximage's QEMU image plus QNX's Python 3.13, a larger /data for the model and the tests, and QNX's
# NFS server and client for the shared-file-system guard test.
#
#   qnx/make-image.sh build | start | stop
#   qnx/make-image.sh build-policy develop [POLICY] | secure POLICY CHECK-ARGS... | secure-test POLICY SHIPPED CHECK-ARGS...
#   qnx/make-image.sh start-policy [shipped] | stop-policy      (phase 2, S3; the static check S4; S5 shipped)
#
# Folder: $TRUSTMEM_QNX_BASE/qemu (default ~/trustmem-qnx-build/qemu). Network: QEMU user mode, the image's port 22
# forwarded to 127.0.0.1:2222 on the machine that runs QEMU only; no bridge, no sudo; QEMU starts here, not by --run.
# The image keeps mkqnximage's deliberately obvious passwords; it is a local test target, never exposed.
set -u
fail() { echo "IMAGE FAIL: $*"; exit 1; }
base="${TRUSTMEM_QNX_BASE:-$HOME/trustmem-qnx-build}"; dir="$base/qemu"
case "${1:-}" in
build)
  mkdir -p "$dir" "$base/ssh" || fail mkdir
  # Phase 2 (docs/QNX-PHASE2-PLAN.md, 2.4): the mount_point-only policy, compiled into /proc/boot/secpol.bin with
  # --policy. --secpol stays at its default, no, so nothing pushes it and no policy is enforced.
  # Found before the cd below, since $0 may be relative.
  policy="$(cd "$(dirname "$0")" && pwd)/policy/core-mount-points.secpol"
  [ -f "$policy" ] || fail "no policy file $policy"
  [ -f "$base/ssh/guest_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -C trustmem-qnx-build-guest -f "$base/ssh/guest_ed25519" || fail keygen
  # shellcheck disable=SC1090
  . "$HOME/qnx800/qnxsdp-env.sh" > /dev/null || fail "cannot source the SDP environment"
  cd "$dir" || fail "cd $dir"
  # NFS: QNX's nfsd, mountd's part (nfsd serves both on QNX) and rpcbind, and the fs-nfs3 client, in the system
  # partition, so the guard test can mount a real NFS export from the guest itself.
  mkdir -p local/snippets
  cat > local/snippets/system_files.custom <<'EOF'
# trustmem phase 1: NFS for the shared-file-system guard test (qnx/make-image.sh)
usr/sbin/nfsd=usr/sbin/nfsd
usr/sbin/rpcbind=usr/sbin/rpcbind
usr/sbin/fs-nfs3=usr/sbin/fs-nfs3
EOF
  mkqnximage --type=qemu --arch=x86_64 --hostname=trustmem-qnx --python=yes --ram=4G --cpu=2 \
      --data-size=2048 --data-inodes=20000 --sys-size=200 --sys-inodes=20000 \
      --policy="$policy" \
      --ssh-ident="$base/ssh/guest_ed25519.pub" || fail "mkqnximage"
  grep -n secpol output/build/ifs.build 2>/dev/null | sed 's/^/IMAGE: ifs.build: /'
  ls -la output | sed 's/^/IMAGE: /'
  echo "IMAGE BUILT";;
start)
  # Two guests from one image. "main" (ssh on 127.0.0.1:2222) runs trustmem and the tests. "peer" (127.0.0.1:2223)
  # serves the NFS export that the guard test mounts on main. The two talk on a private QEMU socket network of
  # their own (peer listens on 127.0.0.1:12346, and each gets an address on it below), no bridge, no sudo.
  peer="$base/qemu-peer"
  mkdir -p "$peer/output" || fail mkdir
  if [ ! -f "$peer/output/disk-qemu" ] || [ "$dir/output/disk-qemu" -nt "$peer/output/disk-qemu" ]; then
    cp --sparse=always "$dir/output/disk-qemu" "$dir/output/disk-qemu.vmdk" "$peer/output/" || fail "copy the peer disk"
  fi
  boot() {  # folder, ssh port, extra qemu arguments...
    local d="$1" port="$2"; shift 2
    [ -f "$d/output/qemu.pid" ] && kill -0 "$(cat "$d/output/qemu.pid")" 2> /dev/null && fail "$d already running"
    # QEMU with KVM, ssh forwarded from 127.0.0.1:PORT, and the second network.
    (cd "$d" && qemu-system-x86_64 -pidfile output/qemu.pid -display none -monitor none -serial file:serial.log -daemonize \
      -m 4G -smp 2 -enable-kvm -cpu host -drive file=output/disk-qemu.vmdk,if=ide,id=drv0 \
      -netdev user,id=net0,hostfwd=tcp:127.0.0.1:$port-:22 -device virtio-net-pci,netdev=net0 \
      -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 "$@") || fail "qemu did not start in $d"
  }
  up() {  # ssh port, address on the private network
    local port="$1" addr="$2" i
    for i in $(seq 1 60); do
      if ssh-keyscan -p "$port" -t ed25519 127.0.0.1 2> /dev/null < /dev/null | grep -q ssh-ed25519; then
        ssh-keyscan -p "$port" -t ed25519 127.0.0.1 < /dev/null 2> /dev/null >> "$base/ssh/known_hosts"
        ssh -i "$base/ssh/guest_ed25519" -o BatchMode=yes -o UserKnownHostsFile="$base/ssh/known_hosts" -p "$port" root@127.0.0.1 \
          "uname -a && ifconfig vtnet1 $addr/24 up && ifconfig vtnet1 | grep inet" < /dev/null \
          && { echo "IMAGE UP on port $port, vtnet1 $addr"; return 0; }
      fi
      sleep 2
    done
    fail "no ssh on port $port in the time allowed"
  }
  : > "$base/ssh/known_hosts"
  boot "$peer" 2223 -netdev socket,id=net1,listen=127.0.0.1:12346 -device virtio-net-pci,netdev=net1,mac=52:54:00:77:00:02
  boot "$dir" 2222 -netdev socket,id=net1,connect=127.0.0.1:12346 -device virtio-net-pci,netdev=net1,mac=52:54:00:77:00:01
  up 2223 192.168.77.2
  up 2222 192.168.77.1;;
stop)
  for d in "$dir" "$base/qemu-peer"; do
    [ -f "$d/output/qemu.pid" ] || { echo "IMAGE: $d not running"; continue; }
    pid="$(cat "$d/output/qemu.pid")"
    case "$d" in *peer) port=2223;; *) port=2222;; esac
    ssh -i "$base/ssh/guest_ed25519" -o BatchMode=yes -o UserKnownHostsFile="$base/ssh/known_hosts" -p "$port" root@127.0.0.1 'shutdown' < /dev/null > /dev/null 2>&1
    for _ in $(seq 1 30); do kill -0 "$pid" 2> /dev/null || break; sleep 1; done
    kill -0 "$pid" 2> /dev/null && kill "$pid"
    rm -f "$d/output/qemu.pid"; echo "IMAGE STOPPED $d"
  done;;
build-policy)
  # QNX phase 2, S3 (docs/QNX-PHASE2-PLAN.md, S3 row): the policy image, without hardening, in its own folder
  # $base/qemu-pol. KIND is develop (the learning boot: secpolgenerate records what each type uses), secure (POLICY
  # compiled and pushed at boot, immutable) or secure-test (the same, for a test variant of a shipped policy). The users
  # owner (1007) and agent (1008), each with mkqnximage's password (never used: logins are by key), so pam_secpol maps
  # them to user_owner_t and user_agent_t. Root keeps its ssh key: the gate suite runs from root's login (test variant
  # only, plan S5 removes it).
  # S4, the static check (plan 2.5): secure copies POLICY, runs qnx/policy_check.py on the copy with CHECK-ARGS (the
  # start types, --allow, --terminal-type and any --pam-map; trustmem's own names are fixed below) and stops on any
  # exit but 0, before mkqnximage runs. mkqnximage then compiles that same copy, and the build stops unless the image's
  # secpol.bin equals secpolcompile's output for the copy, byte for byte: the check read the exact compiled text.
  # secure-test takes the shipped policy too: SHIPPED must pass the check (else the build stops), and POLICY, the test
  # variant built from it, gets the check's verdict printed but not enforced (its test-only types fail it by design;
  # DECISIONS, S3, condition 4). Never ship a secure-test image.
  kind="${2:-}"; pol="${3:-}"; pdir="$base/qemu-pol"; shipped=""; check_args=()
  case "$kind" in
    develop) [ -z "$pol" ] || [ -f "$pol" ] || fail "no policy file $pol";;
    secure) [ -f "$pol" ] || fail "secure needs a policy file"; check_args=("${@:4}");;
    secure-test) shipped="${4:-}"; [ -f "$pol" ] && [ -f "$shipped" ] || fail "secure-test needs a policy file and the shipped policy file"; check_args=("${@:5}");;
    *) fail "build-policy develop [POLICY] | secure POLICY CHECK-ARGS... | secure-test POLICY SHIPPED CHECK-ARGS...";;
  esac
  checker="$(cd "$(dirname "$0")" && pwd)/policy_check.py"
  if [ "$kind" != develop ]; then
    [ "${#check_args[@]}" -gt 0 ] || fail "$kind needs the static check's arguments (start types, --allow, --terminal-type, --pam-map)"
    [ -f "$checker" ] || fail "no static check $checker"
    command -v python3 > /dev/null || fail "no python3 for the static check"
  fi
  # run_policy_check FILE: the static check of plan 2.5 with trustmem's own names; prints its lines and returns its exit.
  run_policy_check() {
    python3 -I "$checker" "$1" trustmem/owner_add "${check_args[@]}" --owner-type trustmem_owner_t \
      --daemon-type trustmem_t --daemon-path /dev/trustmem 2>&1 | sed 's/^/IMAGE: check: /'
    return "${PIPESTATUS[0]}"
  }
  # The image conf (TRUSTMEM_IMAGE_CONF, used below) is read once, here: every later step uses these bytes.
  # The console binding: the variant demo is the shipped image's alone. The audit prints the conf's VARIANT on the
  # console, and the shipped-binary check's [console] takes a log whose audit names the stamp's variant as that image's
  # boot, so a test image named demo, which boots the shipped policy too, would vouch for the demo image. VARIANT must
  # be one plain word, given once, and demo only in a `secure` image. Checked before the SDP or anything else is
  # touched, so tests/test_make_image_variant.py runs it with no SDP.
  conf="${TRUSTMEM_IMAGE_CONF:-}"; conf_text=""
  if [ -n "$conf" ]; then
    [ -f "$conf" ] || fail "no image conf $conf"
    conf_text="$(cat "$conf" && echo .)" || fail "cannot read the image conf $conf"; conf_text="${conf_text%.}"
    nvariant="$(printf '%s' "$conf_text" | grep -c '^VARIANT=')"
    cvariant="$(printf '%s' "$conf_text" | sed -n 's/^VARIANT=//p')"
    { [ "$nvariant" = 1 ] && [[ "$cvariant" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; } || fail "the image conf $conf must give VARIANT once, as one word of letters, digits, '.', '_' and '-'; no image built"
    [ "$kind" = secure ] || [ "$cvariant" != demo ] || fail "VARIANT=demo is the shipped demo image's alone: a $kind image never carries it (its console log would name the demo); no image built"
  fi
  [ -f "$base/ssh/agent_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -C trustmem-qnx-build-agent -f "$base/ssh/agent_ed25519" || fail keygen
  [ -f "$base/ssh/guest_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -C trustmem-qnx-build-guest -f "$base/ssh/guest_ed25519" || fail keygen
  # shellcheck disable=SC1090
  . "$HOME/qnx800/qnxsdp-env.sh" > /dev/null || fail "cannot source the SDP environment"
  rm -rf "$pdir"; mkdir -p "$pdir/local/snippets" || fail mkdir
  if [ "$kind" != develop ]; then
    # The check and mkqnximage read one private copy, so the file cannot change between the check and the compile.
    cp "$pol" "$pdir/local/policy.txt" || fail "copy the policy"
    pol="$pdir/local/policy.txt"
    echo "IMAGE: policy sha256 $(sha256sum "$pol" | cut -c1-64)"
    if [ "$kind" = secure-test ]; then
      cp "$shipped" "$pdir/local/shipped-policy.txt" || fail "copy the shipped policy"
      echo "IMAGE: shipped policy sha256 $(sha256sum "$pdir/local/shipped-policy.txt" | cut -c1-64)"
      run_policy_check "$pdir/local/shipped-policy.txt"; rc=$?
      [ "$rc" -eq 0 ] || fail "the static policy check refused the shipped policy $shipped (exit $rc); no image built"
      echo "IMAGE: the static check passed the shipped policy"
      run_policy_check "$pol"; rc=$?
      echo "IMAGE: test variant: the static check's verdict on $3 is exit $rc (printed, not enforced: a test variant)"
    else
      run_policy_check "$pol"; rc=$?
      [ "$rc" -eq 0 ] || fail "the static policy check refused $3 (exit $rc); no image built"
      echo "IMAGE: the static check passed the policy"
    fi
  fi
  # S5 (plan 2.6): TRUSTMEM_IMAGE_CONF, read above, is the variant's trustmem.conf (qnx/harden.py's keys). The image carries
  # trustmem in its system partition, its startup starts the daemon, the owner's console and the audit, and with
  # HARDEN=yes mkqnximage's own hardening options are set and qnx/harden.py edits its generated files. Without it,
  # the S3 image (the agent's key in its home, mkqnximage's users).
  hopts=(--users=+owner:agent --ssh-ident="$base/ssh/guest_ed25519.pub"); syssize=200
  mutable=no
  # The manager's condition 3: without a conf the image is S3's, with root's and the agent's test keys, so it is never
  # `secure` (review, 2026-12-06: it was stamped secure and plain start-policy booted it).
  [ "$kind" = secure ] && [ -z "$conf" ] && fail "a secure image must be the demo image: TRUSTMEM_IMAGE_CONF is required (without it the image carries test keys; build it as secure-test); no image built"
  if [ -n "$conf" ]; then
    printf '%s' "$conf_text" > "$pdir/local/trustmem.conf" || fail "write the image conf"
    # S5, the manager's condition 3: an image with test keys, test accounts, a test payload, sshd's console log, planted
    # files, a broken setting or a mutable policy never gets the `secure` stamp; it is built as secure-test.
    if [ "$kind" = secure ]; then
      cv() { sed -n "s/^$1=//p" "$pdir/local/trustmem.conf"; }
      testy=""
      [ -n "$(cv EXTRA_KEYS)" ] && testy="$testy EXTRA_KEYS"; [ "$(cv AGENTTEST)" = no ] || testy="$testy AGENTTEST"
      [ -n "$(cv TEST_PAYLOAD)" ] && testy="$testy TEST_PAYLOAD"; [ "$(cv SSHD_LOG)" = no ] || testy="$testy SSHD_LOG"
      [ "$(cv PLANT_AGENT)" = no ] || testy="$testy PLANT_AGENT"; [ "$(cv BREAK)" = none ] || testy="$testy BREAK"
      [ "$(cv MUTABLE)" = no ] || testy="$testy MUTABLE"; [ "$(cv HARDEN)" = yes ] || testy="$testy HARDEN"
      [ "$(cv ALLOW_USERS)" = agent ] || testy="$testy ALLOW_USERS"; [ "$(cv ROOT_LOGIN)" = no ] || testy="$testy ROOT_LOGIN"
      [ "$(cv VARIANT)" = demo ] || testy="$testy VARIANT"
      [ "$(cv DAEMON)" = yes ] || testy="$testy DAEMON"; [ "$(cv AUDIT)" = yes ] || testy="$testy AUDIT"
      [ "$(cv PUSH2)" = refused ] || testy="$testy PUSH2"; [ -z "${TRUSTMEM_MKQNXIMAGE:-}" ] || testy="$testy TRUSTMEM_MKQNXIMAGE"
      # The image's PAM map must be the one the static check read (review, 2026-12-06: P5's map could ship).
      cpam=""; for ((i = 0; i < ${#check_args[@]}; i++)); do [ "${check_args[$i]}" = --pam-map ] && cpam="${check_args[$((i + 1))]:-}"; done
      { [ -n "$cpam" ] && [ -f "$cpam" ] && [ "$(realpath "$(cv PAM_MAP)" 2> /dev/null)" = "$(realpath "$cpam")" ]; } || testy="$testy PAM_MAP"
      [ -z "$testy" ] || fail "a secure image must be the demo image; this conf differs in:$testy (build it as secure-test); no image built"
    fi
    python3 -I "$(cd "$(dirname "$0")" && pwd)/harden.py" snippets "$pdir" || fail "qnx/harden.py snippets"
    grep -qx 'MUTABLE=yes' "$pdir/local/trustmem.conf" && mutable=yes
    syssize=700
    if grep -qx 'HARDEN=yes' "$pdir/local/trustmem.conf"; then
      # Passwords that nobody keeps, so every user has a shadow entry (2.6); never printed or stored here.
      # Seven '-' keep owner at 1007 and agent at 1008, as S3's image had them; agenttest (test variants) is 1009.
      pw() { python3 -I -c 'import secrets; print(secrets.token_urlsafe(24))'; }
      users="-:-:-:-:-:-:-:owner/$(pw):agent/$(pw)"
      grep -qx 'AGENTTEST=yes' "$pdir/local/trustmem.conf" && users="$users:agenttest/$(pw)"
      hopts=(--users="$users" --ssh-ident=none --pathtrust=yes --qtd=yes --secure-procfs=yes --secure-data=noexec)
    fi
  else
    cat > "$pdir/local/snippets/data_files.custom" <<SNIP
# trustmem phase 2, S3: the agent's ssh key (qnx/make-image.sh build-policy)
[uid=1008 gid=1008 perms=644 dperms=700] home/agent/.ssh/authorized_keys = $base/ssh/agent_ed25519.pub
SNIP
  fi
  # develop: POLICY is optional; S3 learns with the shipped mount_point line only (manager, option b), which
  # mkqnximage puts at /data/var/secpol/secpol.bin, the policy secpolgenerate starts from (-S).
  polarg=(); [ -n "$pol" ] && polarg=(--policy="$pol")
  secpol="$kind"; [ "$kind" = secure-test ] && secpol=secure
  # TRUSTMEM_MKQNXIMAGE (S5, the manager's condition 5 only): another mkqnximage, whose templates were broken on
  # purpose, to show that qnx/harden.py's edits stop the build when a template changes.
  mkq="${TRUSTMEM_MKQNXIMAGE:-mkqnximage}"
  (cd "$pdir" && "$mkq" --type=qemu --arch=x86_64 --hostname=trustmem-pol --python=yes --ram=4G --cpu=2 \
      --data-size=2048 --data-inodes=20000 --sys-size="$syssize" --sys-inodes=20000 --noprompt \
      --secpol="$secpol" "${polarg[@]}" "${hopts[@]}") > "$base/qemu-pol.build.log" 2>&1 || { tail -30 "$base/qemu-pol.build.log"; fail "mkqnximage"; }
  # qnx/harden.py's edits: its harden.ok marker, not an exit status, says they all finished; no marker, no image.
  if [ -n "$conf" ]; then
    grep -n 'HARDEN' "$base/qemu-pol.build.log" | sed 's/^/IMAGE: /'
    [ -f "$pdir/output/build/harden.ok" ] || { mv "$pdir/output" "$pdir/output.refused" 2> /dev/null; fail "qnx/harden.py postgen did not finish; the image is moved to $pdir/output.refused"; }
    sed 's/^/IMAGE: harden: /' "$pdir/output/build/harden.ok"
  fi
  stamp="develop -"
  if [ "$kind" != develop ]; then
    # An image that fails these checks is moved aside, so start-policy cannot boot it (it boots only a stamped image).
    refuse() { mv "$pdir/output" "$pdir/output.refused" 2> /dev/null; fail "$1; the image is moved to $pdir/output.refused"; }
    margs=(); [ "$mutable" = yes ] && { [ "$kind" = secure-test ] || refuse "MUTABLE=yes is for secure-test images only"; margs=(-m); }
    secpolcompile "${margs[@]}" -o "$pdir/local/policy.bin" "$pol" > "$pdir/local/policy.compile.txt" 2>&1 || { cat "$pdir/local/policy.compile.txt"; refuse "secpolcompile of the checked policy failed"; }
    cmp -s "$pdir/local/policy.bin" "$pdir/output/build/secpol.bin" || refuse "the image's secpol.bin is not the compiled checked policy"
    # The IFS must pack output/build/secpol.bin. The ifs.build line that does so is mkqnximage's generated text, so this
    # file keeps only that line's SHA-256, as qnx/harden.py does for the lines it edits.
    ifs_ok=no
    while IFS= read -r ifs_line || [ -n "$ifs_line" ]; do
      [ "$(printf '%s' "$ifs_line" | sha256sum | cut -c1-64)" = 9fa42ce3ee271269a51bfc48d06889599e56a67ccb36a7b50399877826431d97 ] && { ifs_ok=yes; break; }
    done < "$pdir/output/build/ifs.build"
    [ "$ifs_ok" = yes ] || refuse "the IFS does not pack output/build/secpol.bin"
    sum="$(sha256sum "$pdir/output/build/secpol.bin" | cut -c1-64)"; stamp="$kind $sum"
    echo "IMAGE: the image's secpol.bin is the checked policy compiled (sha256 $sum), and the IFS packs it"
  fi
  # The stamp's third word names the variant (S5): `secure HASH demo`. A shipped image is `secure` with no conf
  # variant but demo (S6 checks it).
  variant="-"; [ -n "$conf" ] && variant="$(sed -n 's/^VARIANT=//p' "$pdir/local/trustmem.conf")"
  echo "$stamp $variant" > "$pdir/output/checked.txt" || fail "write the image's stamp"
  grep -n secpol "$pdir/output/build/ifs.build" 2> /dev/null | sed 's/^/IMAGE: ifs.build: /'
  grep -n "owner\|agent" "$pdir/output/build/passwd" 2> /dev/null | sed 's/^/IMAGE: passwd: /'
  echo "IMAGE BUILT ($kind)";;
start-policy)
  # One guest, the policy image, with its ssh forwarded to 127.0.0.1:2222.
  pdir="$base/qemu-pol"
  # `start-policy shipped`: the shipped-image path. It boots only the demo image with the `secure` stamp; every test
  # kind and variant is refused before QEMU starts (S5, the manager's condition 3; S6's shipped check adds the binary).
  if [ "${2:-}" = shipped ]; then
    [ -f "$pdir/output/checked.txt" ] || fail "no stamp $pdir/output/checked.txt: not booted"
    read -r skind ssum svariant < "$pdir/output/checked.txt"
    [ "$skind" = secure ] && [ "${svariant:-}" = demo ] || fail "not a shipped image: stamp kind $skind, variant ${svariant:--} (only secure demo ships); not booted"
  fi
  [ -f "$pdir/output/qemu.pid" ] && kill -0 "$(cat "$pdir/output/qemu.pid")" 2> /dev/null && fail "$pdir already running"
  # S4: only an image that build-policy finished and stamped; a secure image's secpol.bin must still be the checked one.
  [ -f "$pdir/output/checked.txt" ] || fail "no stamp $pdir/output/checked.txt: not an image build-policy finished; not booted"
  read -r skind ssum svariant < "$pdir/output/checked.txt"
  if [ "$skind" != develop ]; then
    [ "$(sha256sum "$pdir/output/build/secpol.bin" | cut -c1-64)" = "$ssum" ] || fail "the image's secpol.bin is not the one the static check passed; not booted"
  fi
  echo "IMAGE: booting a $skind image (variant ${svariant:--})"
  # S5 (plan 2.6): QEMU's side of the console is a Unix socket in a folder only this account can open (0700), never
  # a TCP port. -daemonize sets QEMU's own umask to 027, so the socket itself is 0750: the folder keeps others out.
  # QEMU logs everything the console prints to serial.log, whether or not a client is connected; that records the
  # owner's console as well, so serial.log is made owner-only here (umask 077, before QEMU starts), afresh each boot.
  rm -rf "$pdir/console"; (umask 077 && mkdir "$pdir/console") || fail "mkdir console"
  rm -f "$pdir/serial.log"; (umask 077 && : > "$pdir/serial.log") || fail "create serial.log"
  (umask 077 && cd "$pdir" && qemu-system-x86_64 -pidfile output/qemu.pid -display none -monitor none -daemonize \
    -chardev "socket,id=con0,path=$pdir/console/sock,server=on,wait=off,logfile=$pdir/serial.log,logappend=on" \
    -serial chardev:con0 \
    -m 4G -smp 2 -enable-kvm -cpu host -drive file=output/disk-qemu.vmdk,if=ide,id=drv0 \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net-pci,netdev=net0 \
    -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0) || fail "qemu did not start in $pdir"
  : > "$base/ssh/known_hosts"
  # Up means: sshd answers, and either root's test key logs in (S3 and the test variants) or, on an image root cannot
  # log in to, the audit has printed its last line on the console (S5).
  audit=no; [ -f "$pdir/local/trustmem.conf" ] && grep -qx 'AUDIT=yes' "$pdir/local/trustmem.conf" && audit=yes
  keyed=no
  for i in $(seq 1 150); do
    if [ "$keyed" = no ] && ssh-keyscan -p 2222 -t ed25519 127.0.0.1 2> /dev/null < /dev/null | grep -q ssh-ed25519; then
      ssh-keyscan -p 2222 -t ed25519 127.0.0.1 < /dev/null 2> /dev/null >> "$base/ssh/known_hosts"; keyed=yes
    fi
    if [ "$keyed" = yes ]; then
      if [ "$audit" = yes ]; then
        grep -q '^TMAUDIT END' "$pdir/serial.log" && { echo "IMAGE UP (policy, audit done)"; exit 0; }
      elif ssh -i "$base/ssh/guest_ed25519" -o BatchMode=yes -o UserKnownHostsFile="$base/ssh/known_hosts" -p 2222 root@127.0.0.1 \
          "uname -a" < /dev/null; then echo "IMAGE UP (policy)"; exit 0; fi
    fi
    sleep 2
  done
  fail "not up in the time allowed (ssh keyscan: $keyed, audit: $audit)";;
stop-policy)
  pdir="$base/qemu-pol"
  [ -f "$pdir/output/qemu.pid" ] || { echo "IMAGE: $pdir not running"; exit 0; }
  pid="$(cat "$pdir/output/qemu.pid")"
  ssh -i "$base/ssh/guest_ed25519" -o BatchMode=yes -o UserKnownHostsFile="$base/ssh/known_hosts" -p 2222 root@127.0.0.1 'shutdown' < /dev/null > /dev/null 2>&1
  for _ in $(seq 1 30); do kill -0 "$pid" 2> /dev/null || break; sleep 1; done
  kill -0 "$pid" 2> /dev/null && kill "$pid"
  rm -f "$pdir/output/qemu.pid"; echo "IMAGE STOPPED $pdir";;
*) echo "usage: make-image.sh build|start|stop|build-policy develop|secure|secure-test ...|start-policy|stop-policy"; exit 64;;
esac
