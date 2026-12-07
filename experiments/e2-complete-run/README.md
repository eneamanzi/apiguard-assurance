# E2: complete run

Every test on each lab as built: the lab reset, then a run of the tool with the lab's committed configuration and
nothing else, then two repeats from the configuration that run wrote. It answers what the tool says about each lab,
test by test, whether it says it as predicted, whether a repeat says it again, and what the run costs.

- `hatch run dev:e2-complete-run` (labs needed): resets each lab and runs every test on it, external tests included;
  the other labs are stopped first (containers kept), so each result depends on its lab alone;
  then, for each repeat, it resets the lab again and runs the tool from the first run's `config_used.yaml`. `--lab
  crapi-kong` runs only that lab, `--repeats 1` no repeat: a trial.
- `predictions.yaml`: for each test and each lab, the status expected (with partial coverage, and the VIOLATION
  details of a FAIL), and why, from the test's page, its code and the lab's configuration, each fact with its file and
  line; `uncertain` where the status depends on timing, random inputs or the lab's state; on the two Forgejo labs, a
  difference expected between Kong and APISIX with the gateway-side reason. Checked when E2 starts: a predicted
  finding must be a VIOLATION detail of the test's oracle.
- `hatch run dev:check` loads `predictions.yaml` and `finding_origins.yaml` as a campaign does, without a lab
  (`complete_run.py --check`): a file that does not load, an unknown origin, lab, status or finding, or a test with no
  prediction fails it.
- `finding_origins.yaml`: where the fix of each kind of finding goes, a judgement written by hand and fixed before the
  campaign. One question, where does the fix go, and four exclusive origins, each with the symbol of the paper's
  tables: the **service** `S` (the API's code must change), the **gateway** `G` (its configuration must change), the
  **service or gateway** `SG` (the protection can be added on either one, and is on neither), the **specification**
  `Sp` (the behaviour is fine, the specification does not describe it: not a weakness). A finding that depends on
  where the tool runs from, not on the system, is **set aside** (`set_aside: true`, no origin): listed apart, not
  counted. One rule per kind of finding: its test, a regular expression on its title, the kind's short name, the labs
  it holds on, the origin, why, and the evidence where the why is verified (a lab file, a product's documentation, an
  E1 case on the lab as built). E2 applies the first rule that matches each finding; a finding no rule covers is **to
  classify**, and the run says so. On the two Forgejo labs (the same application behind Kong and APISIX), a
  **service** finding must appear behind both: one behind one gateway only is listed as a classification to review.
  After adding a rule, `hatch run dev:e2-complete-run --classify` reads the origins of the latest result again,
  without running.
- `results/`: a readable Markdown with each lab's run (statuses, findings, exit code, duration, requests), every test
  on every lab (its status, the number of its findings, the reason of a SKIP), each lab against its predictions (every
  difference listed), the repeats against the first run (exit code; per test status, VIOLATION details, number of
  findings), the findings of the tests that read the gateway and the findings by confidence, where the fix of each finding goes (the set-aside findings apart, the service check), per test and lab the status of each run with the prediction, the coverage of a PASS, the origins' symbols and the reason of a SKIP, the kinds of finding with their origin, confidences and labs,
  and each lab's findings with their origin and why; a JSON with the same
  per test (status, coverage, findings, the cases judged, duration, requests). The raw report of each lab is in
  `<stamp>-runs/<lab>/`, local.

The Results on the labs part of each test page's Validation section is generated from the latest campaign; E3 reads
crAPI's run from it.
