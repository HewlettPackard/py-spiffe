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

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional, Sequence


ROOT = Path(__file__).resolve().parent
SPIFFE_PROTO_DIR = ROOT / "spiffe" / "src" / "spiffe" / "_proto"
# The generator decides the lowest protobuf and grpcio that the generated code accepts, so raising
# a version here is a compatibility decision.
GRPCIO_TOOLS_VERSION = "1.78.0"
MYPY_PROTOBUF_VERSION = "5.0.0"
# A Python version that the pinned generators have wheels for.
GENERATOR_PYTHON_VERSION = "3.13"
ROOT_LINT_TARGETS = ("tasks.py", "tests")
COPYRIGHT_PREFIX = '"""\n(C) Copyright 2021 Hewlett Packard Enterprise Development LP\n'
COPYRIGHT_TEXT = """\"\"\"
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
\"\"\"\n\n"""


@dataclass(frozen=True)
class PackageTasks:
    name: str
    directory: str
    verifytypes_module: str | None = None
    has_unit_tests: bool = True
    lint_targets: tuple[str, ...] = ("src", "tests")


PACKAGES = {
    "spiffe": PackageTasks(
        name="spiffe",
        directory="spiffe",
        verifytypes_module="spiffe",
    ),
    "spiffe-tls": PackageTasks(
        name="spiffe-tls",
        directory="spiffe-tls",
        verifytypes_module="spiffetls",
    ),
    # Last, so that the integration tests of the packages run first.
    "examples": PackageTasks(
        name="py-spiffe-examples",
        directory="examples",
        has_unit_tests=False,
    ),
}
PACKAGE_NAMES = tuple(PACKAGES)
PYPI_PACKAGES = (PACKAGES["spiffe"], PACKAGES["spiffe-tls"])
README_TEST_REQUIREMENTS = (
    "httpx",
    "pytest",
    "pytest-mock",
    "--editable",
    str(ROOT / "testutils"),
)
MAIN_BRANCH_URL = "https://github.com/HewlettPackard/py-spiffe/blob/main/"


def parse_package_name(name: str) -> str:
    # Use `type=` validation instead of `choices=` for `nargs="*"` package args.
    # The documented behavior for `type=` is stable:
    # https://docs.python.org/3/library/argparse.html#type
    # while `choices=` with `nargs="*"` rejects an empty argument list as
    # `invalid choice: []` on Python 3.10 and 3.11. This no longer reproduces on
    # Python 3.12+, so replace this with `choices=PACKAGE_NAMES` once the minimum
    # supported Python version is 3.12 or newer.
    if name not in PACKAGES:
        raise argparse.ArgumentTypeError(
            f"unknown package {name!r}; expected one of: {', '.join(PACKAGE_NAMES)}"
        )
    return name


def uv(*args: str, cwd: Optional[Path] = None) -> None:
    if cwd is None:
        cwd = ROOT
    subprocess.run(("uv", *args), cwd=cwd, check=True)


def uv_run(*args: str, cwd: Optional[Path] = None) -> None:
    uv("run", *args, cwd=cwd)


def uv_package(package: PackageTasks, cmd: str, *args: str) -> None:
    uv(
        cmd,
        "--project",
        str(ROOT),
        "--package",
        package.name,
        *args,
        # Without this mypy doesn't pick up the `files` config.
        cwd=ROOT / package.directory,
    )


def run_uv_package(package: PackageTasks, *args: str) -> None:
    uv_package(package, "run", *args)


def capture(cmd: Sequence[str], *, cwd: Path = ROOT) -> str:
    return subprocess.check_output(cmd, cwd=cwd, text=True)


def selected_packages(names: Sequence[str]) -> list[PackageTasks]:
    package_names = names or PACKAGE_NAMES
    return [PACKAGES[name] for name in package_names]


def format_command(args: argparse.Namespace) -> None:
    uv_run("ruff", "format", *ROOT_LINT_TARGETS)
    for package in selected_packages(args.packages):
        run_uv_package(package, "ruff", "format", *package.lint_targets)


def heading_anchors(text: str) -> set[str]:
    """Returns the anchors that GitHub gives to the headings of a Markdown text."""
    anchors: set[str] = set()
    for heading in re.findall(r"^#+ +(.+)$", text, re.MULTILINE):
        title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading).strip().lower()
        slug = re.sub(r"[^\w\- ]", "", title).replace(" ", "-")
        anchor, count = slug, 0
        while anchor in anchors:
            count += 1
            anchor = f"{slug}-{count}"
        anchors.add(anchor)
    return anchors


def read_markdown(path: Path) -> str:
    """Returns the text without its code blocks."""
    text = path.read_text(encoding="utf-8")
    return re.sub(r"^ *(```+|~~~+).*?^ *\1", "", text, flags=re.MULTILINE | re.DOTALL)


def check_links() -> None:
    """Checks the links to files and headings of this repository, without network access."""
    package_readmes = [ROOT / package.directory / "README.md" for package in PYPI_PACKAGES]
    errors: list[str] = []
    for name in capture(("git", "ls-files", "*.md")).splitlines():
        path = ROOT / name
        text = re.sub(r"`[^`\n]*`", "", read_markdown(path))
        links = re.findall(r"\]\(([^)\s]+)", text)
        links += re.findall(r"^ *\[[^\]]+\]: *(\S+)", text, re.MULTILINE)
        for link in links:
            if link.startswith(MAIN_BRANCH_URL):
                file, _, anchor = link.removeprefix(MAIN_BRANCH_URL).partition("#")
                target = ROOT / file
            elif re.match(r"[a-z][a-z0-9+.-]*:", link):
                continue
            else:
                file, _, anchor = link.partition("#")
                target = path.parent / file if file else path
                if file and path in package_readmes:
                    errors.append(f"{name}: {link}: relative links don't work on PyPI")
            if not target.exists():
                errors.append(f"{name}: {link}: no such file")
            elif anchor and anchor not in heading_anchors(read_markdown(target)):
                errors.append(f"{name}: {link}: no such heading")
    if errors:
        raise SystemExit("\n".join(("Broken links:", *errors)))


def lint(args: argparse.Namespace) -> None:
    check_links()
    uv_run("ruff", "format", "--check", "--diff", *ROOT_LINT_TARGETS)
    uv_run("ruff", "check", *ROOT_LINT_TARGETS)
    uv_run("--group", "test", "mypy", *ROOT_LINT_TARGETS)
    uv_run("--group", "test", "pyright", *ROOT_LINT_TARGETS)
    for package in selected_packages(args.packages):
        run_uv_package(
            package,
            "ruff",
            "format",
            "--check",
            "--diff",
            *package.lint_targets,
        )
        run_uv_package(package, "ruff", "check", *package.lint_targets)
        run_uv_package(package, "--all-groups", "mypy")
        # Pass src/tests explicitly so pyright does not type-check setuptools output
        # under build/ when no paths are given (it would otherwise assume the package root).
        run_uv_package(package, "--all-groups", "pyright", *package.lint_targets)
        if package.verifytypes_module is not None:
            run_uv_package(
                package,
                "pyright",
                "--verifytypes",
                package.verifytypes_module,
                "--ignoreexternal",
            )


def build(args: argparse.Namespace) -> None:
    for package in selected_packages(args.packages):
        uv_package(package, "build")


def test(args: argparse.Namespace) -> None:
    if not args.packages:
        uv_run("--group", "test", "python", "-m", "pytest", "tests")
    for package in selected_packages(args.packages):
        if not package.has_unit_tests:
            print(f"{package.name}: no automated tests")
            continue
        run_uv_package(
            package,
            "--all-groups",
            "pytest",
            "tests/unit",
            # For the examples in docstrings.
            "src",
            "-W",
            "ignore::DeprecationWarning",
        )


def integration(args: argparse.Namespace) -> None:
    for package in selected_packages(args.packages):
        run_uv_package(
            package,
            "--all-groups",
            "pytest",
            "tests/integration",
            "-W",
            "ignore::DeprecationWarning",
        )


def install(environment: str, *args: str) -> None:
    """Installs packages and lists their versions. Of the workspace, it only uses what args name."""
    uv("pip", "install", "--python", environment, "--no-sources", *args)


def run_readme_tests(
    package: PackageTasks, environment: str, variables: Mapping[str, str] | None = None
) -> None:
    directory = ROOT / package.directory
    tests = sorted(directory.glob("tests/unit/**/test_readme*.py"))
    subprocess.run(
        (f"{environment}/bin/pytest", "-rs", "-W", "ignore", *map(str, tests)),
        cwd=directory,
        env={**os.environ, **(variables or {})},
        check=True,
    )


def test_published(_: argparse.Namespace) -> None:
    for package in PYPI_PACKAGES:
        with tempfile.TemporaryDirectory(prefix="py-spiffe-published-") as environment:
            uv("venv", "--quiet", environment)
            install(
                environment,
                "--refresh-package",
                "spiffe",
                "--refresh-package",
                "spiffe-tls",
                package.name,
                *README_TEST_REQUIREMENTS,
            )
            run_readme_tests(package, environment, {"README_TESTS_PUBLISHED": "1"})


def build_wheel(package: PackageTasks, directory: Path) -> Path:
    # An *.egg-info left in the checkout can add files to the wheel that a clean build lacks.
    source = directory / package.directory
    shutil.copytree(
        ROOT / package.directory,
        source,
        ignore=shutil.ignore_patterns("*.egg-info", "build", "dist", "__pycache__"),
    )
    dist = directory / "dist" / package.directory
    # Like the release, builds the wheel from the source distribution.
    uv("build", "--quiet", "--out-dir", str(dist), str(source))
    (wheel,) = dist.glob("*.whl")
    return wheel


def build_with_setuptools_floor(package: PackageTasks, sdist: Path) -> None:
    """Builds a source distribution with the lowest setuptools that the package declares."""
    pyproject = (ROOT / package.directory / "pyproject.toml").read_text(encoding="utf-8")
    floor = re.search(r'"setuptools>=([0-9.]+)"', pyproject)
    if floor is None:
        raise SystemExit(f"{package.name}: pyproject.toml declares no lowest setuptools")
    print(f"{package.name}: building with setuptools {floor[1]}", flush=True)
    with tempfile.TemporaryDirectory(prefix="py-spiffe-floor-") as temporary:
        constraints = Path(temporary) / "build-constraints.txt"
        constraints.write_text(f"setuptools=={floor[1]}\n")
        command = (
            "uv",
            "build",
            "--wheel",
            "--build-constraints",
            str(constraints),
            "--out-dir",
            temporary,
            str(sdist),
        )
        # Not --quiet, which also drops the reason of a failure.
        build = subprocess.run(
            command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
        )
    if build.returncode != 0:
        raise SystemExit(
            f"{build.stdout}{package.name}: can't build with setuptools {floor[1]}"
        )


def check_wheel_files(package: PackageTasks, wheel: Path) -> list[str]:
    """Checks that the wheel has every module, stub and py.typed. Returns the module names."""
    source = ROOT / package.directory / "src"
    files = sorted(path.relative_to(source) for path in source.rglob("*.py"))
    stubs = [path.relative_to(source) for path in source.rglob("*.pyi")]
    # Not workload.proto, which only compile-proto uses.
    expected = {file.as_posix() for file in (*files, *stubs)}
    expected.add(f"{package.verifytypes_module}/py.typed")
    with zipfile.ZipFile(wheel) as archive:
        missing = sorted(expected.difference(archive.namelist()))
    if missing:
        raise SystemExit("\n".join((f"Missing from {wheel.name}:", *missing)))
    return [".".join(file.with_suffix("").parts).removesuffix(".__init__") for file in files]


def test_wheels(wheels: Mapping[str, Path], constraints: Path) -> None:
    """Tests the wheels of PYPI_PACKAGES, by package name."""
    for package in PYPI_PACKAGES:
        modules = check_wheel_files(package, wheels[package.name])
        with tempfile.TemporaryDirectory(prefix="py-spiffe-artifacts-") as environment:
            uv("venv", "--quiet", environment)
            # As a constraint, the wheel of another package is only installed if this one declares
            # it, and the installation fails if the declared range excludes its version.
            candidates = Path(environment) / "candidates.txt"
            candidates.write_text(
                "".join(f"{name} @ {wheel.as_uri()}\n" for name, wheel in wheels.items())
            )
            install(
                environment,
                "--constraints",
                str(constraints),
                "--constraints",
                str(candidates),
                str(wheels[package.name]),
            )
            # Before the README tests, which bring packages that the wheels don't declare.
            imports = subprocess.run(
                (f"{environment}/bin/python", "-I", "-"),
                cwd=environment,
                input="\n".join(f"import {module}" for module in modules),
                text=True,
            )
            if imports.returncode != 0:
                raise SystemExit(
                    f"{package.name}: a module of the wheel can't be imported with only the "
                    "dependencies that the package declares"
                )
            print(f"{package.name}: imported {len(modules)} modules", flush=True)
            install(environment, "--constraints", str(constraints), *README_TEST_REQUIREMENTS)
            run_readme_tests(package, environment)


def test_artifacts(_: argparse.Namespace) -> None:
    with tempfile.TemporaryDirectory(prefix="py-spiffe-artifacts-") as temporary:
        directory = Path(temporary)
        constraints = export_constraints(directory)
        wheels = {package.name: build_wheel(package, directory) for package in PYPI_PACKAGES}
        for package in PYPI_PACKAGES:
            (sdist,) = wheels[package.name].parent.glob("*.tar.gz")
            build_with_setuptools_floor(package, sdist)
        test_wheels(wheels, constraints)


def export_constraints(directory: Path) -> Path:
    # The versions of uv.lock, so that a new release of a dependency can't fail the build.
    constraints = directory / "constraints.txt"
    uv(
        "export",
        "--quiet",
        "--all-packages",
        "--all-groups",
        "--no-emit-workspace",
        "--no-hashes",
        "--output-file",
        str(constraints),
    )
    return constraints


def package_version(package: PackageTasks) -> str:
    return capture(("uv", "version", "--short", "--package", package.name)).strip()


def check_tag(args: argparse.Namespace) -> None:
    """Checks that the tag fits the checked-out commit. Prints the name of its package."""
    tags = {
        f"{package.name}-v{package_version(package)}": package for package in PYPI_PACKAGES
    }
    if args.tag not in tags:
        raise SystemExit(f"{args.tag!r} doesn't fit this commit; expected {' or '.join(tags)}")
    merged = subprocess.run(
        ("git", "merge-base", "--is-ancestor", "HEAD", args.main), cwd=ROOT
    )
    if merged.returncode != 0:
        raise SystemExit(f"this commit isn't in {args.main}")
    print(tags[args.tag].name)


def build_release(args: argparse.Namespace) -> None:
    with tempfile.TemporaryDirectory(prefix="py-spiffe-release-") as temporary:
        wheel = build_wheel(PACKAGES[args.package], Path(temporary))
        # Fails if the directory exists, so it can't add to older files.
        shutil.copytree(
            wheel.parent, args.directory, ignore=shutil.ignore_patterns(".gitignore")
        )


def test_lowest_spiffe(wheel: Path, constraints: Path) -> None:
    """Tests a spiffe-tls wheel with the lowest spiffe on PyPI that it accepts."""
    print("spiffe-tls: testing with the lowest spiffe on PyPI that it accepts", flush=True)
    package = PACKAGES["spiffe-tls"]
    modules = check_wheel_files(package, wheel)
    with tempfile.TemporaryDirectory(prefix="py-spiffe-release-") as environment:
        uv("venv", "--quiet", environment)
        install(
            environment,
            "--constraints",
            str(constraints),
            "--resolution",
            "lowest-direct",
            "--refresh-package",
            "spiffe",
            "spiffe",
            str(wheel),
        )
        imports = "\n".join(f"import {module}" for module in modules)
        subprocess.run(
            (f"{environment}/bin/python", "-I", "-c", imports), cwd=environment, check=True
        )
        install(environment, "--constraints", str(constraints), *README_TEST_REQUIREMENTS)
        run_readme_tests(package, environment)


def test_release(args: argparse.Namespace) -> None:
    (released,) = args.directory.resolve().glob("*.whl")
    with tempfile.TemporaryDirectory(prefix="py-spiffe-release-") as temporary:
        directory = Path(temporary)
        constraints = export_constraints(directory)
        wheels = {
            package.name: released
            if package.name == args.package
            else build_wheel(package, directory)
            for package in PYPI_PACKAGES
        }
        test_wheels(wheels, constraints)
        if args.package == "spiffe-tls":
            test_lowest_spiffe(released, constraints)


def compile_proto(_: argparse.Namespace) -> None:
    spiffe_dir = ROOT / "spiffe"
    uv(
        "run",
        "--no-project",
        "--isolated",
        "--python",
        GENERATOR_PYTHON_VERSION,
        "--with",
        f"grpcio-tools=={GRPCIO_TOOLS_VERSION}",
        "--with",
        f"mypy-protobuf=={MYPY_PROTOBUF_VERSION}",
        "python",
        "-m",
        "grpc_tools.protoc",
        f"-I{spiffe_dir / 'src'}",
        f"--python_out={spiffe_dir / 'src'}",
        f"--mypy_out={spiffe_dir / 'src'}",
        f"--grpc_python_out={spiffe_dir / 'src'}",
        f"{SPIFFE_PROTO_DIR / 'workload.proto'}",
    )


def test_coverage(_: argparse.Namespace) -> None:
    spiffe_dir = ROOT / "spiffe"
    uv_run("coverage", "run", "-m", "pytest", cwd=spiffe_dir)
    uv_run("coverage", "report", "-m", cwd=spiffe_dir)
    uv_run("coverage", "xml", cwd=spiffe_dir)
    uv_run("coverage", "html", cwd=spiffe_dir)


def tracked_python_files() -> list[Path]:
    paths = capture(("git", "ls-files", "*.py")).splitlines()
    result: list[Path] = []
    for relative_path in paths:
        path = Path(relative_path)
        if path.name == "__init__.py":
            continue
        if "_proto" in path.parts:
            continue
        absolute_path = ROOT / path
        if not absolute_path.exists():
            continue
        result.append(absolute_path)
    return result


def copyright_command(_: argparse.Namespace) -> None:
    for path in tracked_python_files():
        content = path.read_text()
        if content.startswith(COPYRIGHT_PREFIX):
            continue
        print(f"Adding copyright to: {path.relative_to(ROOT)}")
        path.write_text(COPYRIGHT_TEXT + content)


def pre_commit(args: argparse.Namespace) -> None:
    copyright_command(args)
    lint(args)


def all_command(args: argparse.Namespace) -> None:
    lint(args)
    build(args)
    test(args)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Repository task runner")
    subparsers = parser.add_subparsers(dest="command", required=True)

    def add_package_argument(command: argparse.ArgumentParser) -> None:
        command.add_argument(
            "packages",
            nargs="*",
            type=parse_package_name,
            help="Subset of packages to operate on",
        )

    format_parser = subparsers.add_parser("format", help="Format source files")
    add_package_argument(format_parser)
    format_parser.set_defaults(func=format_command)

    lint_parser = subparsers.add_parser("lint", help="Run lint and type checks")
    add_package_argument(lint_parser)
    lint_parser.set_defaults(func=lint)

    build_parser = subparsers.add_parser("build", help="Build packages")
    add_package_argument(build_parser)
    build_parser.set_defaults(func=build)

    test_parser = subparsers.add_parser("test", help="Run unit tests")
    add_package_argument(test_parser)
    test_parser.set_defaults(func=test)

    integration_parser = subparsers.add_parser("integration", help="Run integration tests")
    add_package_argument(integration_parser)
    integration_parser.set_defaults(func=integration)

    published_parser = subparsers.add_parser(
        "test-published",
        help="Run the README tests with the package versions on PyPI",
    )
    published_parser.set_defaults(func=test_published)

    artifacts_parser = subparsers.add_parser(
        "test-artifacts",
        help=(
            "Build the wheels, also with the lowest setuptools, import their modules "
            "and run the README tests with them"
        ),
    )
    artifacts_parser.set_defaults(func=test_artifacts)

    check_tag_parser = subparsers.add_parser(
        "check-tag",
        help="Check that a release tag names a package and version of this commit",
    )
    check_tag_parser.add_argument("tag")
    check_tag_parser.add_argument(
        "--main",
        default="origin/main",
        help="Branch that has to contain the commit (default: %(default)s)",
    )
    check_tag_parser.set_defaults(func=check_tag)

    pypi_package_names = [package.name for package in PYPI_PACKAGES]
    build_release_parser = subparsers.add_parser(
        "build-release",
        help="Build the files of a release into a new directory",
    )
    build_release_parser.add_argument("package", choices=pypi_package_names)
    build_release_parser.add_argument("directory", type=Path)
    build_release_parser.set_defaults(func=build_release)

    test_release_parser = subparsers.add_parser(
        "test-release",
        help="Test the files that build-release built",
    )
    test_release_parser.add_argument("package", choices=pypi_package_names)
    test_release_parser.add_argument("directory", type=Path)
    test_release_parser.set_defaults(func=test_release)

    all_parser = subparsers.add_parser("all", help="Run lint, build, and unit tests")
    add_package_argument(all_parser)
    all_parser.set_defaults(func=all_command)

    compile_proto_parser = subparsers.add_parser(
        "compile-proto",
        help="Regenerate gRPC code for spiffe",
    )
    compile_proto_parser.set_defaults(func=compile_proto)

    coverage_parser = subparsers.add_parser(
        "test-coverage",
        help="Run spiffe tests with coverage reporting",
    )
    coverage_parser.set_defaults(func=test_coverage)

    copyright_parser = subparsers.add_parser(
        "copyright",
        help="Add copyright headers to Python files",
    )
    copyright_parser.set_defaults(func=copyright_command)

    pre_commit_parser = subparsers.add_parser(
        "pre-commit",
        help="Run copyright header updates and lint checks",
    )
    add_package_argument(pre_commit_parser)
    pre_commit_parser.set_defaults(func=pre_commit)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
