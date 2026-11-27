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
- `finding_origins.yaml`: where each kind of finding comes from, a judgement written by hand: the **application**
  (a weakness of the API, found behind any gateway), the **lab** (how the lab is built: its gateway configuration,
  its network, what was added for the tests), the **specification** (the API does what its specification does not
  say, not a weakness), or **both** (a guarantee the API or the gateway can enforce, and neither does in the lab: a
  limit on requests, on body size, on failed logins). One rule per kind of finding: its test, a regular expression
  on its title, the labs it holds on, the origin and why. E2 applies the first rule that matches each finding and
  counts them by origin; a finding no rule covers is **to classify**, and the run says so. After adding a rule,
  `hatch run dev:e2-complete-run --classify` reads the origins of the latest result again, without running.
- `results/`: a readable Markdown with each lab's run (statuses, findings, exit code, duration, requests), every test
  on every lab (its status, the number of its findings, the reason of a SKIP), each lab against its predictions (every
  difference listed), the repeats against the first run (exit code; per test status, VIOLATION details, finding
  titles), the findings of the tests that read the gateway and the findings by confidence, the findings by origin,
  and each lab's findings with their origin and why; a JSON with the same
  per test (status, coverage, findings, the cases judged, duration, requests). The raw report of each lab is in
  `<stamp>-runs/<lab>/`, local.

The Results on the labs part of each test page's Validation section is generated from the latest campaign; E3 reads
crAPI's run from it.
