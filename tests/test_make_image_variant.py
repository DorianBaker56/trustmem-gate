#!/usr/bin/env python3
"""qnx/make-image.sh's variant rule, the console binding: the variant name `demo` belongs to the shipped image alone.

    test_make_image_variant.py

The audit prints the image conf's VARIANT on the console, and the shipped-binary check (qnx/shipped_binary_check.py,
[console]) takes a console log whose audit names the demo as the demo image's boot. A test image named demo, which
boots the shipped policy too, would then vouch for the demo image. So `build-policy` refuses, before it builds
anything, an image conf whose VARIANT is not one plain word given once, and VARIANT=demo for every kind but `secure`.

This runs with no QNX SDP. The rule runs before make-image.sh sources the SDP's environment, so a conf the rule lets
through stops there instead ("cannot source the SDP environment"): that is the control showing that each refusal comes
from the rule itself, not from a step that stops every build here. Each case runs with its own empty base folder and
home, and a refused case must leave no image folder behind.
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "qnx", "make-image.sh")
REACHED_SDP = "IMAGE FAIL: cannot source the SDP environment"
DEMO_RULE = "IMAGE FAIL: VARIANT=demo is the shipped demo image's alone"
WORD_RULE = "must give VARIANT once, as one word"


def main():
    if not os.path.isfile(SCRIPT):
        print(f"MAKE IMAGE VARIANT TEST FAIL: no {SCRIPT}")
        return 1
    # name, kind, the conf's VARIANT lines (None: no conf at all), the refusal's text (None: the control, which must
    # get past the rule to the SDP)
    cases = [
        ("secure-test-demo", "secure-test", ["VARIANT=demo"], DEMO_RULE),
        ("develop-demo", "develop", ["VARIANT=demo"], DEMO_RULE),
        ("secure-test-demo-space", "secure-test", ["VARIANT=demo "], WORD_RULE),
        ("secure-test-demo-cr", "secure-test", ["VARIANT=demo\r"], WORD_RULE),
        ("secure-test-two-words", "secure-test", ["VARIANT=demo m"], WORD_RULE),
        ("secure-test-two-lines", "secure-test", ["VARIANT=demo-m", "VARIANT=demo"], WORD_RULE),
        ("secure-test-no-variant", "secure-test", [], WORD_RULE),
        ("secure-test-empty", "secure-test", ["VARIANT="], WORD_RULE),
        # The controls.
        ("secure-test-demo-m", "secure-test", ["VARIANT=demo-m"], None),
        ("secure-demo", "secure", ["VARIANT=demo"], None),
        ("develop-learn", "develop", ["VARIANT=learn"], None),
        ("secure-test-no-conf", "secure-test", None, None),
    ]
    bad = []
    ran = 0
    with tempfile.TemporaryDirectory(prefix="make-image-variant-") as d:
        pol = os.path.join(d, "policy.txt")
        with open(pol, "w") as f:
            f.write("type test_t;\n")
        for name, kind, variant_lines, refusal in cases:
            base = os.path.join(d, name, "base")
            home = os.path.join(d, name, "home")
            os.makedirs(os.path.join(base, "ssh"))
            os.makedirs(home)
            # Stand-ins for the build's ssh keys, so a conf the rule lets through needs no ssh-keygen before the SDP.
            for key in ("agent_ed25519", "guest_ed25519"):
                with open(os.path.join(base, "ssh", key), "w") as f:
                    f.write("a stand-in, never a key\n")
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home, "TRUSTMEM_QNX_BASE": base}
            if variant_lines is not None:
                conf = os.path.join(d, name, "trustmem.conf")
                with open(conf, "w", newline="") as f:
                    f.write("HARDEN=yes\n" + "".join(v + "\n" for v in variant_lines) + "AUDIT=yes\n")
                env["TRUSTMEM_IMAGE_CONF"] = conf
            argv = {"develop": [pol], "secure": [pol, "--allow", pol], "secure-test": [pol, pol, "--allow", pol]}[kind]
            p = subprocess.run(["bash", SCRIPT, "build-policy", kind, *argv], env=env, capture_output=True, text=True,
                               timeout=120)
            ran += 1
            out = p.stdout
            problems = []
            if p.returncode != 1:
                problems.append(f"exit {p.returncode}, must be 1")
            if refusal is not None:
                if refusal not in out:
                    problems.append(f"no {refusal!r}")
                if REACHED_SDP in out:
                    problems.append("it got past the rule to the SDP")
                if os.path.exists(os.path.join(base, "qemu-pol")):
                    problems.append("a refused build left an image folder")
            else:
                if REACHED_SDP not in out:
                    problems.append(f"no {REACHED_SDP!r}: the rule or another step stopped it first")
                if DEMO_RULE in out or WORD_RULE in out:
                    problems.append("the rule refused a conf it must let through")
            print(f"{'ok' if not problems else 'WRONG'}   {name}: exit {p.returncode}; "
                  + (f"{'; '.join(problems)}" if problems else "as wanted"))
            if problems:
                for ln in (out + p.stderr).splitlines()[-8:]:
                    print(f"        {ln}")
                bad.append(name)
    if ran == 0:
        print("MAKE IMAGE VARIANT TEST FAIL: no case ran")
        return 1
    if bad:
        print(f"MAKE IMAGE VARIANT TEST FAIL: {len(bad)} of {ran} cases wrong: {', '.join(bad)}")
        return 1
    print(f"MAKE IMAGE VARIANT TEST PASS: {ran} cases")
    return 0


if __name__ == "__main__":
    sys.exit(main())
