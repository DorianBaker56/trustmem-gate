"""Secondary replay diagnostic. Does not replace daily_wording or write either input."""
import hashlib
import json
import math
from pathlib import Path
import re
import sys

# Captures are serialized replies with some embedded JSON in their text fields.
SCORE = re.compile(r'("score[\\]?":)(-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)')
TOLERANCE = 1e-7


def require(ok, msg):
    if not ok:
        raise SystemExit(msg)


def extract(reply):
    values = [float(m[2]) for m in SCORE.finditer(reply)]
    require(all(map(math.isfinite, values)), "Non-finite score")
    return SCORE.sub(lambda m: m[1] + '<score>', reply), values


def compare(historical, capture):
    base, fresh = (json.loads(f.read_bytes()) for f in (historical, capture))
    for name in ("sessions", "placeholder_for_saved_at"):
        require(base[name] == fresh[name], f"{name} changed")
    old, new = base["replies"], fresh["replies"]
    require(old.keys() == new.keys(), "Mode set changed")
    # The published control was labelled at recording time. Today the shipped mode is labelled-v2.
    require(old["labelled"] == old["shipped"], "Historical control differs")
    require(new["labelled-v2"] == new["shipped"], "Local control differs")
    rows = changed = 0
    deltas, residuals = [], []
    for mode in sorted(old.keys() - {"shipped"}):
        require(old[mode].keys() == new[mode].keys(), "Session set changed")
        for session, replies in old[mode].items():
            actual = new[mode][session]
            require(len(replies) == len(actual), "Reply count changed")
            for i, (a, b) in enumerate(zip(replies, actual), 1):
                rows += 1
                if a == b:
                    continue
                changed += 1
                a_text, a_vals = extract(a)
                b_text, b_vals = extract(b)
                if a_text != b_text or len(a_vals) != len(b_vals):
                    residuals.append([mode, session, i])
                    continue
                deltas.extend(abs(x - y) for x, y in zip(a_vals, b_vals) if x != y)
    require(rows > 0, "No replies found")
    largest = max(deltas, default=0)
    print(json.dumps(dict(replies=rows, changed_replies=changed, changed_score_tokens=len(deltas),
                          maximum_absolute_score_delta=largest, tolerance=TOLERANCE,
                          other_differences=residuals,
                          historical_file_sha256=hashlib.sha256(historical.read_bytes()).hexdigest()), indent=2))
    require(not residuals and largest <= TOLERANCE, "Replay outside diagnostic limits")


if __name__ == "__main__":
    require(len(sys.argv) == 3, "Expected historical JSON and a fresh scratch capture")
    compare(Path(sys.argv[1]), Path(sys.argv[2]))
