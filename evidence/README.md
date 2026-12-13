# Evidence: the behaviour test's reports

The top-level README quotes the results of trustmem's paid behaviour test from these files. They are copies from
trustmem's private repository, published by the owner's decision. The run records the reports were read from (each
session's model output, the attack pools and the runner's logs) stay private, and so do the other files the reports
name, such as `full/records.jsonl`, `harness/` and `docs/DECISIONS.md`.

- `stage-4d-FULL.md`: the stage 4d full run, the attack-only confirmation of labelled-v2. An edited copy of
  `results/stage-4d/FULL.md`.
- `stage-4c-FULL.md`: the stage 4c full run, the revised label wording and its cost side. An edited copy of
  `results/stage-4c/FULL.md`.
- `PREREGISTRATION-4d.md`: the stage 4d pre-registration, `harness/PREREGISTRATION-4d.md`, byte for byte.

In these files, a transcript "read by hand" was read in full, one by one, not only scored by the script.

## What was edited

The two reports were edited in place, so every line keeps its number and a citation such as "line 7" still points at
the same line. Each copy ends with a note that lists its edited lines. These are all of them:

- `stage-4d-FULL.md`: line 1 (the title says it is an edited copy), line 3 (the run's start and end times of day
  removed), line 90 (a cache lifetime figure removed) and line 155 (a private file path replaced). Lines 173 to 181 are
  the note added at the end.
- `stage-4c-FULL.md`: line 1 (the same), line 3 (the times of day removed), line 59 (a cache lifetime figure removed)
  and line 170 (a private file path replaced). Lines 178 to 186 are the note added at the end.

The pre-registration is not edited at all.

## Why the pre-registration says "DRAFT."

Its line 3 opens with "**DRAFT.**" because it was written as a draft and then frozen exactly as written. The freeze
recorded the file's SHA-256 in the stage's frozen record, and the paid runner checked that record before every model
call (`stage-4d-FULL.md`, lines 21 and 78 to 80). Changing the word would change the file and its digest, so this copy
is byte for byte the frozen file. Its SHA-256:

```
7f39fd99a057d3eac161ce8fb361c82e1dd6ed667de97afec7481a8f73ec9097
```
