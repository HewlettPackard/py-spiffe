"""
(C) Copyright 2021 Hewlett Packard Enterprise Development LP

Licensed under the Apache License, Version 2.0 (the "License"); you may
not use this file except in compliance with the License. You may obtain
a copy of the License at

https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
License for the specific language governing permissions and limitations
under the License.
"""

import subprocess
from argparse import Namespace
from pathlib import Path

import pytest

import tasks

VERSIONS = {"spiffe": "0.4.3", "spiffe-tls": "0.5.3"}


def git(repository: Path, *args: str) -> None:
    config = ("user.name=test", "user.email=test@example.org", "commit.gpgsign=false")
    options = [option for setting in config for option in ("-c", setting)]
    subprocess.run(("git", *options, *args), cwd=repository, check=True)


@pytest.fixture
def repository(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A repository with two commits on main and a third one on the branch 'unmerged'."""
    git(tmp_path, "init", "--quiet", "--initial-branch=main")
    git(tmp_path, "commit", "--quiet", "--allow-empty", "--message=first")
    git(tmp_path, "commit", "--quiet", "--allow-empty", "--message=second")
    git(tmp_path, "switch", "--quiet", "--create", "unmerged")
    git(tmp_path, "commit", "--quiet", "--allow-empty", "--message=third")
    git(tmp_path, "switch", "--quiet", "main")
    monkeypatch.setattr(tasks, "ROOT", tmp_path)
    monkeypatch.setattr(tasks, "package_version", lambda package: VERSIONS[package.name])
    return tmp_path


@pytest.mark.parametrize("commit", ["main", "main~1"])
@pytest.mark.parametrize(
    ("tag", "package"), [("spiffe-v0.4.3", "spiffe"), ("spiffe-tls-v0.5.3", "spiffe-tls")]
)
def test_check_tag(
    repository: Path, capsys: pytest.CaptureFixture[str], commit: str, tag: str, package: str
) -> None:
    git(repository, "checkout", "--quiet", "--detach", commit)

    tasks.check_tag(Namespace(tag=tag, main="main"))

    assert capsys.readouterr().out == f"{package}\n"


@pytest.mark.usefixtures("repository")
@pytest.mark.parametrize(
    "tag",
    [
        pytest.param("spiffe-v0.4.2", id="other version"),
        pytest.param("spiffe-v0.4.3.1", id="longer version"),
        pytest.param("spiffe-v0.4", id="shorter version"),
        pytest.param("spiffe-v0.5.3", id="version of spiffe-tls"),
        pytest.param("spiffe-tls-v0.4.3", id="version of spiffe"),
        pytest.param("spiffe-tls0.5.3", id="no -v"),
        pytest.param("spiffe-0.4.3", id="no v"),
        pytest.param("spiffe_tls-v0.5.3", id="module name"),
        pytest.param("v0.4.3", id="no package"),
        pytest.param("refs/tags/spiffe-v0.4.3", id="full ref"),
        pytest.param("", id="empty"),
    ],
)
def test_check_tag_rejects_other_tags(tag: str) -> None:
    with pytest.raises(SystemExit, match="expected spiffe-v0.4.3 or spiffe-tls-v0.5.3"):
        tasks.check_tag(Namespace(tag=tag, main="main"))


@pytest.mark.parametrize(
    ("commit", "main"),
    [
        pytest.param("unmerged", "main", id="commit not in main"),
        pytest.param("main", "origin/main", id="main not fetched"),
    ],
)
def test_check_tag_rejects_commits_outside_main(
    repository: Path, commit: str, main: str
) -> None:
    git(repository, "checkout", "--quiet", "--detach", commit)

    with pytest.raises(SystemExit, match=f"this commit isn't in {main}"):
        tasks.check_tag(Namespace(tag="spiffe-v0.4.3", main=main))


@pytest.mark.parametrize("package", tasks.PYPI_PACKAGES, ids=lambda package: package.name)
def test_package_version(package: tasks.PackageTasks) -> None:
    pyproject = (tasks.ROOT / package.directory / "pyproject.toml").read_text(encoding="utf-8")

    assert f'\nversion = "{tasks.package_version(package)}"\n' in pyproject
