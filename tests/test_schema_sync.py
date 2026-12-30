"""Unit tests for the osquery .table DSL parser and generated catalog."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

from osquery_ci.schema import load_schema

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "sync_osquery_schema.py"

OS_VERSION_TABLE = '''
table_name("os_version")
description("A single row containing the operating system name and version.")
schema([
    Column("name", TEXT, "Distribution or product name"),
    Column("version", TEXT, "Pretty, suitable for presentation, OS version"),
    Column("major", INTEGER, "Major release version"),
    Column("minor", INTEGER, "Minor release version"),
    Column("patch", INTEGER, "Optional patch release"),
    Column("build", TEXT, "Optional build-specific or variant string"),
    Column("platform", TEXT, "OS Platform or ID"),
    Column("platform_like", TEXT, "Closely related platforms"),
    Column("codename", TEXT, "OS version codename"),
    Column("arch", TEXT, "OS Architecture"),
])
extended_schema(WINDOWS, [
    Column("install_date", BIGINT, "The install date of the OS."),
])
implementation("system/os_version@genOSVersion")
'''

LAUNCHD_TABLE = '''
table_name("launchd")
description("LaunchAgents and LaunchDaemons from default search paths.")
schema([
    Column("path", TEXT, "Path to daemon or agent plist", index=True),
    Column("name", TEXT, "File name of plist (used by launchd)"),
    Column("label", TEXT, "Daemon or agent service name"),
    Column("program", TEXT, "Path to target program"),
    Column("run_at_load", TEXT, "Should the program run on launch load"),
    Column("keep_alive", TEXT, "Should the process be restarted if killed"),
    Column("on_demand", TEXT, "Deprecated key, replaced by keep_alive"),
    Column("disabled", TEXT, "Skip loading this daemon or agent on boot"),
    Column("username", TEXT, "Run this daemon or agent as this username"),
    Column("groupname", TEXT, "Run this daemon or agent as this group"),
    Column("stdout_path", TEXT, "Pipe stdout to a target path"),
    Column("stderr_path", TEXT, "Pipe stderr to a target path"),
    Column("start_interval", TEXT, "Frequency to run in seconds"),
    Column("program_arguments", TEXT,
        "Command line arguments passed to program"),
    Column("process_type", TEXT,
        "Key describes the intended purpose of the job"),
])
attributes(cacheable=True)
implementation("launchd@genLaunchd")
'''

PROCESS_EVENTS_TABLE = '''
table_name("process_events")
description("Track time/action process executions.")
schema([
    Column("pid", BIGINT, "Process (or thread) ID"),
    Column("path", TEXT, "Path of executed file"),
    Column("mode", TEXT, "File mode permissions"),
    Column("cmdline", TEXT, "Command line arguments (argv)"),
    Column("time", BIGINT, "Time of execution in UNIX time", additional=True),
    Column("uptime", BIGINT, "Time of execution in system uptime"),
    Column("eid", TEXT, "Event ID", hidden=True),
])
extended_schema(LINUX, [
    Column("syscall", TEXT, "Syscall name: fork, vfork, clone, execve, execveat"),
])
attributes(event_subscriber=True)
implementation("process_events@process_events::genTable")
'''

CONCATENATED_DESCRIPTION = '''
table_name("system_info")
description("A system information "
            "table with concatenated strings.")
schema([
    Column("hostname", TEXT, "Network hostname including domain"),
    Column("uuid", TEXT, "Unique ID provided by the system"),
    Column("cpu_brand", TEXT, "CPU brand string"),
])
'''


def load_sync_module():
    spec = importlib.util.spec_from_file_location("sync_osquery_schema", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["sync_osquery_schema"] = module
    spec.loader.exec_module(module)
    return module


def test_parse_os_version_table_dsl() -> None:
    module = load_sync_module()
    spec = module.parse_table_dsl(OS_VERSION_TABLE, ("linux", "darwin", "windows"))
    assert spec.name == "os_version"
    assert "operating system name and version" in spec.description
    assert spec.evented is False
    names = [column.name for column in spec.columns]
    assert names[:4] == ["name", "version", "major", "minor"]
    assert "arch" in names
    assert "install_date" in names
    assert spec.columns[0].type == "TEXT"
    assert spec.columns[0].description == "Distribution or product name"
    assert spec.platforms == ("linux", "darwin", "windows")


def test_parse_launchd_and_evented_tables() -> None:
    module = load_sync_module()
    launchd = module.parse_table_dsl(LAUNCHD_TABLE, ("darwin",))
    assert launchd.name == "launchd"
    assert launchd.platforms == ("darwin",)
    assert any(column.name == "program" for column in launchd.columns)

    events = module.parse_table_dsl(PROCESS_EVENTS_TABLE, ("linux", "darwin"))
    assert events.name == "process_events"
    assert events.evented is True
    assert events.columns[0].name == "pid"
    assert any(column.name == "syscall" for column in events.columns)


def test_parse_concatenated_description_and_comments() -> None:
    module = load_sync_module()
    text = "// osquery spec\n" + CONCATENATED_DESCRIPTION + "\n/* trailing comment */\n"
    spec = module.parse_table_dsl(text)
    assert spec.description == "A system information table with concatenated strings."
    assert [column.name for column in spec.columns] == ["hostname", "uuid", "cpu_brand"]


def test_parse_specs_directory_layout(tmp_path: Path) -> None:
    module = load_sync_module()
    specs = tmp_path / "specs"
    (specs / "darwin").mkdir(parents=True)
    (specs / "linux").mkdir()
    (specs / "windows").mkdir()
    (specs / "os_version.table").write_text(OS_VERSION_TABLE, encoding="utf-8")
    (specs / "darwin" / "launchd.table").write_text(LAUNCHD_TABLE, encoding="utf-8")
    (specs / "linux" / "systemd_units.table").write_text(
        "\n".join(
            [
                'table_name("systemd_units")',
                'description("Track systemd units.")',
                "schema([",
                '    Column("id", TEXT, "Unique unit identifier"),',
                '    Column("description", TEXT, "Unit description"),',
                "])",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (specs / "windows" / "services.table").write_text(
        "\n".join(
            [
                'table_name("services")',
                'description("Lists installed Windows services and their properties.")',
                "schema([",
                '    Column("name", TEXT, "Service name"),',
                '    Column("status", TEXT, "Service status"),',
                "])",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    tables = module.parse_specs_directory(specs)
    assert set(tables) >= {"os_version", "launchd", "systemd_units", "services"}
    assert tables["launchd"].platforms == ("darwin",)
    assert tables["systemd_units"].platforms == ("linux",)
    assert tables["services"].platforms == ("windows",)
    assert tables["os_version"].platforms == ("linux", "darwin", "windows")


def test_parse_cmake_platform_map() -> None:
    module = load_sync_module()
    cmake = '''
  set(platform_independent_spec_files
    os_version.table
    file.table
  )
    list(APPEND platform_independent_spec_files cpuid.table)
  set(platform_dependent_spec_files
    "darwin/launchd.table:macos"
    "windows/services.table:windows"
    "linux/deb_packages.table:linux"
    "posix/processes.table:linux,macos"
    "yara/yara_events.table:linux,macos"
  )
'''
    mapping = module.parse_cmake_platforms(cmake)
    assert mapping["os_version.table"] == ("linux", "darwin", "windows")
    assert mapping["cpuid.table"] == ("linux", "darwin", "windows")
    assert mapping["darwin/launchd.table"] == ("darwin",)
    assert mapping["windows/services.table"] == ("windows",)
    assert mapping["linux/deb_packages.table"] == ("linux",)
    assert mapping["posix/processes.table"] == ("linux", "darwin")
    assert mapping["yara/yara_events.table"] == ("linux", "darwin")


def test_embedded_schema_integrity() -> None:
    payload = json.loads(
        (ROOT / "src" / "osquery_ci" / "osquery_tables.json").read_text(encoding="utf-8")
    )
    assert payload["osquery_version"] == "5.14.1"
    assert payload["source"] == "osquery/osquery specs"
    assert payload["table_count"] == len(payload["tables"])
    assert payload["table_count"] >= 100

    catalog = load_schema()
    assert catalog.osquery_version == "5.14.1"
    assert catalog.source == "osquery/osquery specs"
    assert catalog.table_count >= 100
    platforms = {
        platform
        for info in catalog.tables.values()
        for platform in info.platforms
    }
    assert platforms == {"linux", "darwin", "windows"}
    assert catalog.platforms_for("os_version") == ("linux", "darwin", "windows")
    assert catalog.platforms_for("launchd") == ("darwin",)
    assert catalog.platforms_for("services") == ("windows",)
    assert catalog.platforms_for("deb_packages") == ("linux",)
    linux_tables = [name for name, info in catalog.tables.items() if "linux" in info.platforms]
    darwin_tables = [name for name, info in catalog.tables.items() if "darwin" in info.platforms]
    windows_tables = [name for name, info in catalog.tables.items() if "windows" in info.platforms]
    assert linux_tables and darwin_tables and windows_tables
    os_version = catalog.tables["os_version"]
    assert os_version.description
    assert "name" in os_version.columns
    for name, info in catalog.tables.items():
        assert info.platforms, name
        assert set(info.platforms) <= {"linux", "darwin", "windows"}
