# Development

```sh
npm test        # python3 -m unittest discover -s test, no packages to install
```

## Layout

| Path | Contents |
| --- | --- |
| `bin/scout` | The checks, as used by the terminal, the Omarchy panel and the agent skill |
| `BarIcon.qml`, `Panel.qml`, `ScoutBody.qml`, `Plain.qml`, `manifest.json`, `preview.png` | The Omarchy plugin |
| `test/` | The tests, and the cases in `test/fixtures/cases.json` |
| `docs/` | This documentation |

## Checks and cases

The checks are in `bin/scout`. `test/test_scout.py` runs them against the cases in `test/fixtures/cases.json`. A further test runs S3 over this repository itself.

The website that ran a second copy of the checks in the browser was removed on 2026-11-29. Its last state is on the branch `website-archive-2026-11-29`.

Every finding in `bin/scout` carries a `rule` ID from the `RULES` table, which `--agent` mode uses in place of the title. A new finding needs a new entry there, and the case tests fail if a finding has no known rule.

## The agent skill

The skill is built and released from [TechLuddite/luddite-scout-skill](https://github.com/TechLuddite/luddite-scout-skill), which pins a commit of `bin/scout` from this repository. A change to `bin/scout` reaches the skill when that pin is updated there.

## Continuous integration

`.github/workflows/test.yml` runs `npm test` on every push to `main` and on every pull request, with read-only permissions.

## README badges

The badges in the README are SVG files in `docs/badges/`, written by `docs/badges/make.py`. A reader's browser fetches them from the same host as the README and from no badge service. The test badge is the one exception, and GitHub serves it. After changing the version in `manifest.json`, run `docs/badges/make.py`. `test/test_badges.py` fails when the files are out of date.
