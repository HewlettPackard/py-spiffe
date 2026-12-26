# Contributing to py-spiffe

Thank you for your interest in contributing! This guide takes you from a clone to a pull request.

## Prerequisites

- Git
- [uv](https://docs.astral.sh/uv/getting-started/installation/). It uses an installed Python 3.10 or later, or downloads
  one.
- [Node.js](https://nodejs.org/), which the type checker (pyright) runs on
- Linux x86_64, for the [integration tests](#integration-tests) only

## Set up

[Fork the repository](https://github.com/HewlettPackard/py-spiffe/fork), then clone your fork, create a branch and
install the [commit hooks](#commit-hooks):

```bash
git clone https://github.com/<your-account>/py-spiffe.git
cd py-spiffe
git switch -c fix/short-description
uv run pre-commit install
```

## Check your change

Run this before you open a pull request:

```bash
./dev all
```

It runs the linters and type checks, builds the packages and runs the unit tests. It doesn't run the
[integration tests](#integration-tests).

To run one step at a time:

| Command | What it does |
| --- | --- |
| `./dev format` | Formats the code |
| `./dev lint` | Checks formatting, lint rules, types and the links between files of the repository |
| `./dev build` | Builds the packages into `dist/` |
| `./dev test` | Runs the unit tests and the examples in docstrings, package READMEs and the testing guide |
| `./dev test-artifacts` | Builds the wheels, checks that they install and import with only their declared dependencies, and runs the README examples and the testing guide with them. Also builds each source distribution with the lowest setuptools its package declares |
| `./dev compile-proto` | Regenerates the gRPC code after a change to `workload.proto` |

All of them except `test-artifacts` and `compile-proto` accept package names, for example `./dev test spiffe`. CI tests
Python 3.10 to 3.15. To use one of those versions, set `UV_PYTHON`, for example `UV_PYTHON=3.10 ./dev all`.

CI fails if `uv.lock` or the generated gRPC code is out of date. Run `uv lock` or `./dev compile-proto`, and commit the
result.

The Python examples in the package READMEs run as tests, exactly as shown. When you add one, add a check for it to
`CHECKS` in the package's `tests/unit/test_readme.py`; until then, `./dev test` fails. If the example needs an unreleased
version, say so in it with a comment like `# Needs spiffe-tls 0.5.3 or later`.

The Python blocks of [Testing without SPIRE](docs/testing-without-spire.md) run together, as one test file. They have to
work with the released packages too.

## Integration tests

The integration tests need a SPIRE server and agent, which `.github/workflows/scripts/run-spire.sh` sets up on Linux
x86_64. On other platforms, rely on your pull request's CI, which runs these tests.

The script is written for CI. Run it in a disposable virtual machine or container, because it:

- downloads SPIRE from GitHub and unpacks it into `spire-1.16.0/` in the current directory
- writes to `/tmp/spire-server` and `/tmp/spire-agent`
- starts a SPIRE server and agent, registers test workloads and leaves both running

`--yes` accepts this. Without it, the script changes nothing and exits. It needs `curl` and `tar`.

From the repository root, run the script and the tests as the same user, because the registration entries match its user
ID:

```bash
.github/workflows/scripts/run-spire.sh --yes &&
  SPIFFE_ENDPOINT_SOCKET=unix:/tmp/spire-agent/public/api.sock ./dev integration
```

SPIRE keeps running, so repeat only the second command to run the tests again. When you're done, discard the virtual
machine or container. To run the script again, start with a new one.

To use a SPIRE agent you already run, set `SPIFFE_ENDPOINT_SOCKET` to its address and register the test process as a
workload, along with the example programs, which the tests start as separate processes. The tests that check SVID hints
are skipped without the script's registration entries.

## Open a pull request

1. Add or update tests for a change in behavior, and update the documentation it affects.
2. If users of a package can observe the change after upgrading, add an entry under `[Unreleased]` in
   [`spiffe/CHANGELOG.md`](spiffe/CHANGELOG.md) or [`spiffe-tls/CHANGELOG.md`](spiffe-tls/CHANGELOG.md).
3. Stage your files by name, new ones included, and commit with a
   [DCO](https://developercertificate.org/) sign-off (`-s`), which every commit needs:

   ```bash
   git add <files>
   git commit -s -m "fix(spiffe): reject empty trust domains"
   ```

4. Push the branch to your fork, open a pull request against `main` and fill in the template:

   ```bash
   git push -u origin fix/short-description
   ```

Commit messages and pull request titles follow [Conventional Commits](https://www.conventionalcommits.org/):
`<type>(<scope>): <description>`. The scope is usually the package, `spiffe` or `spiffe-tls`; omit it when the change
isn't specific to one. Mark a breaking change with `!` before the colon.

Report vulnerabilities privately, as the [security policy](SECURITY.md) describes, not in a pull request or issue.

### Commit hooks

On every commit, the hooks run `./dev lint` and can change files:

- If a tracked Python file other than `__init__.py` has no copyright header, they add it and stop the commit. Stage the
  file and commit again.
- If a `pyproject.toml` is staged, they update `uv.lock` and stage it. `./dev` may have updated `uv.lock` before: stage
  both files together, or the commit fails.

### Code style

Follow the [Google Python Style Guide](https://google.github.io/styleguide/pyguide.html). Write docstrings for modules,
classes and functions, and put types in the signatures, not in the docstrings.

## Releases

For maintainers: pushing a tag publishes a package to PyPI. The tag is `spiffe-v<version>` or `spiffe-tls-v<version>`,
with the version in the package's `pyproject.toml`, on a commit that is in `main`. A tag without `-v` starts nothing.

If both packages need a release, publish `spiffe` first when `spiffe-tls` requires the new version.

The [Publish to PyPI](https://github.com/HewlettPackard/py-spiffe/actions/workflows/publish.yaml) workflow:

1. checks the tag
2. runs the Build workflow, builds the package and tests its wheel, for `spiffe-tls` also with the lowest `spiffe` on
   PyPI that it accepts
3. uploads those same files, only if everything before passed

Only tag a commit that contains this workflow. GitHub runs the workflow of the tagged commit, and older commits publish
without these checks.

Try it before you push the tag: run the workflow by hand on `main`, with the tag you plan to push. It runs everything
except the upload. To check only the tag, check out the commit you'll tag and run `./dev check-tag <tag>`. It compares
with `origin/main`; if `origin` is your fork, add `--main upstream/main`.

If a job fails after you pushed the tag:

- If the code and the tag are right, for example after a network error, a failed upload or a `spiffe` release that wasn't
  on PyPI yet, use "Re-run failed jobs". After a failed upload, it retries with the same files, even if one of them is
  already on PyPI. Don't use "Re-run all jobs": it builds new files, and PyPI rejects them if it already has one of the
  first ones.
- If the code or the tag is wrong and nothing was uploaded, delete the tag, merge the fix and push the tag on the new
  commit.
- A new version is needed only if the files have to change and PyPI already has one of that version.

After publishing, run the README examples and the testing guide with the packages on PyPI:

```bash
./dev test-published
```

It installs them in a temporary environment. Check that it lists the new version, which can take a few minutes to
appear. Examples that say they need a later version are skipped.
