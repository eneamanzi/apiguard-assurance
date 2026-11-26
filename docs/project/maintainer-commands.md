# APIGuard Assurance - Maintainer Cheat Sheet

> **Audience:** project owner · Personal commands for maintaining the repository. Product commands are
> documented in [`reference/cli.md`](../03-reference/02-cli.md) and [`CONTRIBUTING.md`](../../CONTRIBUTING.md); this page
> repeats them only as a quick reminder.

- [Export Utility](#export-utility)
  - [New mode (recommended)](#new-mode-recommended)
  - [Legacy mode (manual)](#legacy-mode-manual)
- [Viewing the Report (VS Code Remote)](#viewing-the-report-vs-code-remote)
- [Environment Management (Hatch)](#environment-management-hatch)
- [Running the Tool (CLI)](#running-the-tool-cli)
  - [Other CLI commands](#other-cli-commands)
  - [Exit codes](#exit-codes)
- [Building the Package](#building-the-package)
- [Static Analysis](#static-analysis)
- [Experiments](#experiments)
- [Kong Configuration Changes](#kong-configuration-changes)
- [Git - Large Changes on a Branch](#git---large-changes-on-a-branch)
- [Git - Clean Up Commit History](#git---clean-up-commit-history)
- [Git tag + release](#git-tag--release)


## Export Utility

Create an updated ZIP with all sources and tests (excluding cache, pycache, and reports).

### New mode (recommended)
```bash
# Create a zip with all domains, same exclusions as the manual zip command below.
./build_zip.sh

# Create a zip including only the specified domain.
./build_zip.sh -d 6

# Create a zip including only the specified domains.
./build_zip.sh -d 5,6
```

### Legacy mode (manual)
```bash
zip -r apiguard-assurance.zip . -x "*.git/*" -x "*__pycache__*" -x "*.pyc" -x "*.ruff_cache*" -x "*.pytest_cache*" -x "*.mypy_cache*" -x "*.vscode*" -x "*outputs/*" -x "*specs/*" -x "*.zip" -x ".env" -x "src/report/templates/*"
```

## Viewing the Report (VS Code Remote)

Start a local web server to view the HTML report via Port Forwarding:
```bash
cd outputs/forgejo && python3 -m http.server 8080    # Ctrl+C to stop, then: cd ../..   (crAPI lab: outputs/crapi, APISIX lab: outputs/forgejo-apisix)
```
Open `http://localhost:8080` in your browser and click `assessment_report.html`.

If the page does not load:
- look at the server terminal while reloading: a `"GET /... 200"` line means the request arrives (reload with
  `Ctrl+Shift+R`); no line means the port forwarding is broken;
- VS Code **PORTS** tab: right-click 8080 → **Stop Forwarding**, then **Forward a Port** → `8080`; check that the
  "Forwarded Address" column says `localhost:8080` (if 8080 is busy on your computer VS Code picks another port);
- or use another port: `python3 -m http.server 8090`;
- "Address already in use": a server is still running in another terminal, stop it first.

Without any server: Explorer → `outputs/forgejo/assessment_report.html` → right-click → **Download...**, then open the
file on your computer (the report is a single self-contained file).


## Environment Management (Hatch)

Open a shell in an environment (`exit` to leave):
```bash
hatch shell        # default environment: the tool (apiguard ...)
hatch shell dev    # dev environment: the tool + ruff, mypy, bandit, vulture, pip-audit
```

Or prefix single commands: `hatch run apiguard ...`, `hatch run dev:<script>`.


## Running the Tool (CLI)

> Run from the repository root: `.env` and the relative paths in the configuration files are read from the
> working directory. The lab configurations: [Test Labs](#test-labs).

```bash
hatch run apiguard run -c test-environments/forgejo-kong/config.yaml   # Forgejo lab
hatch run apiguard run -c test-environments/crapi-kong/config.yaml     # crAPI lab
hatch run apiguard run -c test-environments/forgejo-apisix/config.yaml # Forgejo + APISIX lab
```

The examples below use the Forgejo lab configuration, set once in the shell:
```bash
CFG=test-environments/forgejo-kong/config.yaml
```

Inside `hatch shell` drop the `hatch run` prefix.

**How much to see** (the progress interface is always shown; `--log-level` adds the technical log below it; the
value goes without dashes: `--log-level info`, not `--log-level --info`):
```bash
apiguard run -c $CFG                       # default (warning): one line per test, problems only, summary
apiguard run -c $CFG --log-level info      # + steps of the run and every single test result
apiguard run -c $CFG --log-level debug     # + every HTTP request, third-party logs, library warnings
apiguard run -c $CFG --log-level error     # technical log: only failures of the tool
apiguard run -c $CFG --no-banner           # without header and final summary
apiguard run -c $CFG --log-format json --log-level info   # machine format: one JSON event per line, no interface
```

**Run only some tests** (fast checks, no full run): in a copy of the lab configuration (`cp $CFG config.test.yaml`) set
```yaml
execution:
  test_ids: ["1.1", "7.2"]            # only these (native or ext.X.Y.tool)
external_tools:
  enabled: false                      # or keep true and list the ext.* IDs you want
```
then `apiguard run -c config.test.yaml`. Only native tests: `external_tools.enabled: false` with no `test_ids`.

**Stopping a run:** `Ctrl+C` (or `kill <pid>`) removes what the tests created on the target, then exits; a second
`Ctrl+C` only says to wait. Never `kill -9`: it leaves tokens and repositories on the target.

**Check that the lab is clean** (after an interrupted run; only `user-a/test-repo` must remain):
```bash
set -a; . ./.env; set +a
curl -sk -u "$USER_A_USERNAME:$USER_A_PASSWORD" https://localhost:8443/api/v1/users/$USER_A_USERNAME/tokens
curl -sk -u "$USER_A_USERNAME:$USER_A_PASSWORD" https://localhost:8443/api/v1/user/repos | python3 -c "import json,sys; print([r['full_name'] for r in json.load(sys.stdin)])"
```

**Compare two runs** (development helper; tests, statuses, findings, oracle states, exit code):
```bash
cp outputs/forgejo/apiguard_report.json /tmp/before.json      # before a change
hatch run python scripts/compare_reports.py /tmp/before.json outputs/forgejo/apiguard_report.json   # after
```

**Repeat a run**: every run writes `config_used.yaml` next to its reports, every value it used (`# specified` or
`# default`; placeholders kept, no secret). Given back to `run`, with the same `.env`, it repeats the run. It writes
to the same output directory, so keep the report first to compare:
```bash
cp outputs/forgejo/apiguard_report.json /tmp/before.json
apiguard run -c outputs/forgejo/config_used.yaml
hatch run python scripts/compare_reports.py /tmp/before.json outputs/forgejo/apiguard_report.json   # "No differences ..."
```

### Other CLI commands

```bash
apiguard version                              # Print the tool version and exit
apiguard validate-config -c $CFG              # Phase 1 + test checks (config, test declarations, test_ids), exit 0 if OK / 10 if invalid
apiguard validate-config -c test-environments/crapi-kong/config.yaml   # the crAPI lab configuration
apiguard validate-config -c $CFG --show-config > /tmp/config_used.yaml   # also write every value a run would use, "# specified" or "# default"

apiguard list-tests                           # every test: ID, priority, strategy, name
apiguard list-tests -c $CFG                   # + for this configuration: runs, or why it would SKIP

apiguard generate-seed <openapi-spec-url>     # Generate a path_seed YAML template from an OpenAPI spec
apiguard generate-seed <spec> -o seed.yaml    # Write the template to seed.yaml instead of stdout
```

`config.example.yaml` is not for `validate-config`: its `${MYAPI_*}` variables are not set and its specification URL
(`https://api.example.com`) does not exist, so it stops with exit `10`. It is checked by `hatch run dev:check`, or
alone (every key listed, and the file loads as written, with stand-in values and no network):
```bash
hatch run python scripts/check_config_keys.py   # prints "all N configuration keys listed." and "loads as written."
```

`generate-seed` extracts every `{param}` placeholder declared in the OpenAPI spec and emits a YAML template
with `FILL_ME` defaults. After filling in real resource identifiers, paste the template under `target:` in
`config.yaml` so parametric endpoints (e.g. `/repos/{owner}/{repo}`) receive routable values during the
assessment instead of generic placeholders.

### Exit codes

`0` clean, `1` violation, `2` invalid invocation, `3` a check did not complete, `10` the assessment did not run,
`130` interrupted (Ctrl+C), `143` terminated (SIGTERM).
Details: [`reference/exit-codes.md`](../03-reference/03-exit-codes.md).


## Building the Package

`hatch build` compiles the project into distributable artifacts inside `dist/` (ignored by git):

```bash
hatch build                  # produces both wheel (.whl) and source distribution (.tar.gz)
hatch build --target wheel   # wheel only (faster: use for install testing)
```

**What gets produced:**

| File | Purpose |
|------|---------|
| `dist/apiguard_assurance-X.Y.Z-py3-none-any.whl` | Installable wheel: use for cold-install tests or PyPI upload |
| `dist/apiguard_assurance-X.Y.Z.tar.gz` | Source distribution: contains only the public surface (see below) |

**What the sdist includes** (whitelist in `pyproject.toml`, checked with `hatch build -t sdist` on 2026-11-05):
`src/`, `docs/` except `docs/06-knowledge/` and `docs/project/`, `README.md`, `CHANGELOG.md`, `pyproject.toml`,
`config.example.yaml`, `.env.example`, `install_tools.sh`, and `.gitignore` (added by hatch itself). No lab
configuration: those are in `test-environments/`.

**What the sdist excludes**: `docs/06-knowledge/`, `docs/project/`, `CONTRIBUTING.md`, `test-environments/`,
`outputs/`, `tools/`, `.env`, and the editor's local settings.

**Cold-install test** (verifies the wheel works in a clean environment):
```bash
python -m venv /tmp/cold-test
source /tmp/cold-test/bin/activate
pip install dist/apiguard_assurance-*.whl
apiguard --help
apiguard validate-config -c test-environments/forgejo-kong/config.yaml   # from the repository root
deactivate && rm -rf /tmp/cold-test
```

> `dist/` is regenerated on every `hatch build`.


## Static Analysis

```bash
hatch run dev:lint    # ruff + mypy           (fast: run on every commit)
hatch run dev:audit   # bandit + vulture       (slower: run before push)
hatch run dev:check   # full suite in sequence (below), stops at the first failing step
hatch run dev:gen     # rewrite the generated documentation (python scripts/generate_docs.py), then dev:check again
hatch run dev:deps    # pip-audit              (run before any release)
hatch run dev:e1-oracle-validation  # E1: every oracle case produced on the labs (hours; below, Experiments)
```

The dependencies are pinned to exact versions in `pyproject.toml` ([Python dependencies](../03-reference/06-compatibility.md#python-dependencies)).
To move one: change its pin, `hatch env prune`, `hatch run dev:check`, then the lab checks.

What `dev:check` runs, in order (`[tool.hatch.envs.dev.scripts]` in `pyproject.toml`):

| Step | Checks | When it fails |
|---|---|---|
| `ruff check .` | lint (rules `E W F I N UP B S ANN`, `[tool.ruff.lint]`): errors and style, unused names, import order, naming, outdated syntax, likely bugs, security patterns, type hints on every signature | a rule violated; `ruff check --fix .` fixes the simple ones |
| `ruff format --check .` | the code formatted as `ruff format` would | run `ruff format .` |
| `mypy src/ scripts/ experiments/` | static types of every signature and call | a type mismatch |
| `bandit -r src/ -c pyproject.toml --severity-level medium` | security patterns in `src/` (subprocess, YAML loading, hardcoded secrets) | a finding not justified with `# nosec` |
| `vulture src/ --min-confidence 80` | dead code: functions, variables, imports never used | code to remove |
| `lint-imports` | the dependency direction of the architecture overview (`core` <- `connectors` <- `tests` <- `engine`; `[tool.importlinter]`) | a forbidden import |
| `python scripts/check_config_keys.py` | `config.example.yaml` lists every configuration key, and loads as written (loader and tests section, no network) | a key missing or unknown, or the example invalid (exit 3) |
| `python scripts/generate_docs.py --check` | the generated documentation is up to date with the tests' declarations (catalogue, page headers, parameter tables, the tests section of `config.example.yaml`; the files are listed in `GENERATED_FILES`, run through Cog) | the file and the difference are shown: run `hatch run dev:gen` |
| `python scripts/check_test_pages.py` | the structure of every test page: each way its guarantee is violated is in one place (section 1 "How it is violated." lists the ways the test checks, section 2.1 names each in a sub-test, the end of section 5 lists the others) | the page and the label are shown |
| `python experiments/e1-oracle-validation/check.py --complete` | the validation case files hold exactly the cases the code declares, with the fields copied from it, each case says how it is produced (or why it cannot be), and each variant named exists ([`experiments/e1-oracle-validation/README.md`](../../experiments/e1-oracle-validation/README.md)) | a case added, removed or changed in an oracle: `python experiments/e1-oracle-validation/sync.py`, then fill or review the case it names |

Individual tools:
```bash
ruff check src/
mypy src/
```

**On GitHub** (`.github/workflows/check.yml`), on every push and pull request: `hatch run dev:check` on Python 3.11
and 3.14 (the range of `requires-python`), with the pinned versions, and the package job: `hatch build
-t wheel dist`, the wheel installed in an empty environment, `apiguard version` and
`apiguard list-tests` run outside the repository. The results are on the repository's Actions tab and next to each commit. To check the workflow
file: `pip install actionlint-py && actionlint .github/workflows/check.yml`.


## Experiments

The experiments of the paper, each a command on the labs; what each measures and how its result is read are in
[`experiments/README.md`](../../experiments/README.md). The labs must be up.

```bash
hatch run dev:e1-oracle-validation                      # E1 campaign: every oracle case (hours), labs reset first
hatch run dev:e1-oracle-validation --test 1.5 2.2       # E1 trial: only these tests, labs as they are
hatch run dev:e1-oracle-validation --lab forgejo-kong   # E1 trial: only this lab's cases
hatch run dev:e2-complete-run                           # E2 campaign: every test on each lab, each reset first
hatch run dev:e3-crapi-challenges                       # E3: crAPI's challenges read in E2's crAPI run (no run)
hatch run dev:python experiments/e1-oracle-validation/sync.py    # after an oracle changed: add, refresh, remove its cases
hatch run dev:python experiments/e1-oracle-validation/check.py   # the alignment check alone (in dev:check with --complete)
```

A campaign (every case or lab, clean commit) resets the labs, is committed and replaces the previous result; a trial
(`-partial`, `-dirty`) stays local, the latest only. After the campaigns, `hatch run dev:gen` writes them into the
test pages. Do not edit the case or variant files while E1 runs: they are read group by group.

## Kong Configuration Changes

Reload Kong and pick up a new declarative configuration:
```bash
docker compose --env-file ../../.env up -d --force-recreate kong   # from the lab folder (forgejo-kong or crapi-kong)
```

Check a declarative configuration before loading it (from the lab folder):
```bash
docker run --rm -e KONG_DATABASE=off -v "$PWD/kong:/kong:ro" kong:3.9.3 kong config parse /kong/kong.yml
```

## APISIX Configuration Changes

From `test-environments/forgejo-apisix`. Routes, upstream and plugins (`apisix/setup.sh`) are written through the
Admin API: run the setup again after changing them. The startup configuration (`apisix/config.yaml`) is read when
APISIX starts: restart it, the routes stay in etcd.
```bash
docker compose --env-file ../../.env up apisix-setup                                         # after editing apisix/setup.sh
docker compose --env-file ../../.env restart apisix && docker compose --env-file ../../.env up -d --wait apisix   # after editing apisix/config.yaml
```


## Test Labs

Three labs, same steps. Each has its own ports, so they can run at the same time. Versions and design:
[compatibility](../03-reference/06-compatibility.md#test-lab). Every `docker compose` command runs from the lab folder
with `--env-file ../../.env`: compose looks for `.env` only in the folder it runs from, and the credentials are in
the `.env` of the repository root.

| | Forgejo + Kong | crAPI + Kong | Forgejo + APISIX |
|---|---|---|---|
| Folder | `test-environments/forgejo-kong` | `test-environments/crapi-kong` | `test-environments/forgejo-apisix` |
| Tool configuration | `test-environments/forgejo-kong/config.yaml` | `test-environments/crapi-kong/config.yaml` | `test-environments/forgejo-apisix/config.yaml` |
| Ports (proxy HTTP, HTTPS) | 8000, 8443 | 9000, 9443 | 10000, 10443 |
| Admin API (127.0.0.1 only) | 8444 HTTPS (the tool), 8001 HTTP | 9444 HTTPS (the tool), 9001 HTTP | 10001 HTTPS with client certificate, then the key (+ Control API 10002, HTTP) |
| Specification | `https://localhost:8443/swagger.v1.json` (through Kong) | local file | `https://localhost:10443/swagger.v1.json` (through APISIX) |
| Setup services | `forgejo-setup` | `crapi-setup` | `forgejo-setup`, `apisix-setup` |

No backend publishes a port: Forgejo and crAPI are reachable only through their gateway (and, on the lab network,
by the setup services).

**Certificates** (`test-environments/pki/`, shared by the three labs). At every start, the one-shot service `pki` of
the lab runs `gen-pki.sh` before the gateway: the first time it creates the labs' authority (`ca.crt`, 10 years), the
gateways' certificate (`server.crt`, names `localhost`, `127.0.0.1`, `kong`, `apisix`) and the tool's client
certificate (`client.crt`, used by the APISIX Admin API), both 180 days; later it does nothing while they are valid
for 30 more days, and reissues the one about to expire. The files are never committed (`.gitignore`). The tool's lab
configurations trust `test-environments/pki/ca.crt` (`tls.ca_bundle`). To regenerate everything: delete the
generated files (everything in the folder except `gen-pki.sh` and `.gitignore`), then make each running gateway load
the new certificates (`--force-recreate` also runs the `pki` service again, before the gateway; a gateway left as it
is keeps serving the old certificate, and the tool stops with `Reason ... certificate is not trusted`):

```bash
cd test-environments/pki && rm -f ca.* server.* client.* extensions.cnf && cd ../..
cd test-environments/forgejo-kong && docker compose --env-file ../../.env up -d --force-recreate --wait kong && cd ../..
cd test-environments/crapi-kong && docker compose --env-file ../../.env up -d --force-recreate --wait kong && cd ../..
# APISIX: the Admin API reads the files at start; the proxy certificate is in etcd, written by apisix-setup
cd test-environments/forgejo-apisix && docker compose --env-file ../../.env up -d --force-recreate --wait apisix && docker compose --env-file ../../.env up apisix-setup && cd ../..
```

**Start** (the first time it downloads the images). The first command starts the lab and waits until the gateway is
healthy; the second runs the setup once, in the foreground, so its output is shown. Running the setup again is
harmless.

```bash
# Forgejo lab
cd test-environments/forgejo-kong
docker compose --env-file ../../.env up -d --wait kong
docker compose --env-file ../../.env up forgejo-setup     # ends with "Provisioning completed."
cd ../..

# crAPI lab
cd test-environments/crapi-kong
docker compose --env-file ../../.env up -d --wait kong
docker compose --env-file ../../.env up crapi-setup       # ends with three "Login ... OK" and "crAPI lab ready"
cd ../..

# Forgejo + APISIX lab (APISIX starts without routes: apisix-setup writes them)
cd test-environments/forgejo-apisix
docker compose --env-file ../../.env up -d --wait apisix
docker compose --env-file ../../.env up forgejo-setup apisix-setup   # "Provisioning completed." and "APISIX configuration completed."
cd ../..
```

**Runs one after the other need no reset, but on the crAPI lab wait a few seconds.** Test 7.2 makes the workshop
service answer 503/504 and Kong's passive health check excludes it; the active health check re-enables it about 5
seconds later. A run started within that window gets 503 from the workshop endpoints, and test 1.1 can PASS
without having checked them (seen 2026-10-14). Before the next run, the last command of the crAPI check below
must print `"health":"HEALTHY"`.

**The crAPI lab, however, wears out: reset it about every ten runs.** Tests 2.2 and 2.5 create a shop order (the
`order` resource), and each order spends 10 of user A's 100 starting credit, which crAPI never gives back. Once it
runs out, the creation answers `400 Insufficient Balance`, both tests report `OBJECT_NOT_CREATED` and come back
INCONCLUSIVE: a full assessment on a worn lab showed 9 FAIL where a reset lab showed 15 (2026-10; a reset lab shows
16 on 2026-11-05 once the lab's gateway was corrected, 15 when 4.4's race leaves it INCONCLUSIVE), and the authorization finding
crAPI exists to expose (a BOLA on an order) disappears. Nothing is wrong with the
tool when this happens, it says INCONCLUSIVE rather than PASS, but a result measured on a worn lab is not the
lab's reference result. The balance is visible in `GET /identity/api/v2/user/dashboard`; the full reset below
restores it (measured 2026-10-29).

**Check that a lab is ready**, from the repository root, through the gateway and with the certificates verified
(each line must print `200`):

```bash
# Forgejo lab
curl -s --cacert test-environments/pki/ca.crt -o /dev/null -w "specification  %{http_code}\n" https://localhost:8443/swagger.v1.json
curl -s --cacert test-environments/pki/ca.crt -o /dev/null -w "kong https     %{http_code}\n" https://localhost:8443/api/v1/version
curl -s --cacert test-environments/pki/ca.crt -o /dev/null -w "kong admin     %{http_code}\n" https://localhost:8444/status

# crAPI lab (a public endpoint of crAPI's identity service, through Kong)
curl -s --cacert test-environments/pki/ca.crt -o /dev/null -w "kong https     %{http_code}\n" https://localhost:9443/identity/api/auth/jwks.json
curl -s --cacert test-environments/pki/ca.crt -o /dev/null -w "kong admin     %{http_code}\n" https://localhost:9444/status
curl -s --cacert test-environments/pki/ca.crt https://localhost:9444/upstreams/workshop-upstream/health | grep -o '"health":"[A-Z]*"' | head -1   # "HEALTHY"

# Forgejo + APISIX lab (the Admin API needs the client certificate and the viewer key of .env)
curl -s --cacert test-environments/pki/ca.crt -o /dev/null -w "specification  %{http_code}\n" https://localhost:10443/swagger.v1.json
curl -s --cacert test-environments/pki/ca.crt -o /dev/null -w "apisix https   %{http_code}\n" https://localhost:10443/api/v1/version
curl -s --cacert test-environments/pki/ca.crt --cert test-environments/pki/client.crt --key test-environments/pki/client.key -o /dev/null -w "apisix admin   %{http_code}\n" -H "X-API-KEY: $(sed -n 's/^APISIX_VIEWER_KEY=//p' .env)" https://127.0.0.1:10001/apisix/admin/routes
curl -s http://127.0.0.1:10002/v1/healthcheck | grep -o '"status":"[a-z_]*"' | head -1   # "healthy" (empty until the first request through APISIX)
```

**Full reset** (deletes the data; then start again as above). From the lab folder:

```bash
docker compose --env-file ../../.env down -v
```

**Stop without deleting the data** / **see what is running**:

```bash
docker compose --env-file ../../.env stop       # from the lab folder; start again with the commands above
docker ps --format '{{.Names}}\t{{.Status}}'    # Forgejo lab: kong, forgejo, forgejo-db; crAPI lab: crapi-lab-*; APISIX lab: forgejo-apisix-*
```

**Run the tool on a lab**, from the repository root:

```bash
hatch run apiguard validate-config -c test-environments/forgejo-kong/config.yaml     # or crapi-kong, forgejo-apisix
hatch run apiguard run -c test-environments/forgejo-kong/config.yaml                 # reports in outputs/forgejo/ (crAPI: outputs/crapi/, APISIX: outputs/forgejo-apisix/)
```

The three lab configurations run every test, native and external (testssl.sh, ffuf, schemathesis: about 5 minutes
more), with the same commented filters above `execution`: for the native tests only, set
`external_tools.enabled: false` (a run of one or two minutes); for some tests only, `execution.test_ids`.

## Git - Large Changes on a Branch

For a rewrite that leaves the tool incomplete for a while (as the block-6 test review did on a `test-review`
branch): `main` keeps the old tool, the branch holds the new one, nothing old is kept on the branch for
compatibility.

Where you are (the asterisk marks the current branch):
```bash
git branch
```

Start (once, from a clean `main`: `git status` shows nothing to commit):
```bash
git switch -c test-review            # create the branch and move onto it
```

Move between the two (commit first: git refuses to switch with uncommitted changes that would be overwritten):
```bash
git switch main                      # the old tool
git switch test-review               # the new one
```
`.env`, `tools/`, the lab certificates and `outputs/` are not in git: they stay as they are when you switch.

Baseline of the old tool (once, before the first change, labs reset before and after): the lab configurations with
`external_tools.enabled: false` and `output.directory: outputs/baseline/<lab>`, run from `main`. Keep
`outputs/baseline/` until the merge. Then compare a new run with it:
```bash
hatch run python scripts/compare_reports.py outputs/baseline/forgejo-kong/apiguard_report.json outputs/forgejo/apiguard_report.json
```

Look at a run yourself, in two terminals:
```bash
hatch run apiguard run -c test-environments/forgejo-kong/config.yaml      # terminal 1
cd outputs/forgejo && python3 -m http.server 8080                         # terminal 2, then open assessment_report.html
```
([Viewing the Report](#viewing-the-report-vs-code-remote) if the page does not load.)

End: when the branch is complete and verified, bring it into `main`:
```bash
git switch main
git merge test-review                # fast-forward if main did not move meanwhile
git push
git branch -d test-review            # the branch is no longer needed (its commits are now in main)
```

Give up instead: `git switch main` (main is untouched), then `git branch -D test-review` to throw the branch away.

## Git - Clean Up Commit History

View commit log:
```bash
git log --oneline
```

Interactive rebase to squash/reword commits:
```bash
git rebase -i <HASH>   # first stable commit hash
# In the editor: keep the first of each group as 'pick',
# change subsequent ones to 'fixup' (drops their message)
# or 'reword' (lets you rename the message).
git log --oneline      # verify the result
git push -f
```

Add a forgotten file to the previous commit:
```bash
git add <file>
git commit --amend --no-edit
```

## Git tag + release
Create and push tag (update `CHANGELOG.md` first: move "Unreleased" under the new version)
```bash
git tag -a v0.1.0 -m "Release v0.1.0 - Milestone 1: 18 automated tests, 3 connectors, full 7-phase pipeline"

git push origin v0.1.0
```

Delete tag locally and remote
```bash
git tag -d v0.1.0

git push origin -d v0.1.0
```
