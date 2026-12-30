"""Parse FleetDM v1 YAML and Fleet GitOps query, policy, and label files."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any

import yaml

from osquery_ci.models import Finding, QuerySpec

SPEC_KINDS = {"query", "policy", "label"}
GITOPS_LISTS = {"queries": "query", "policies": "policy", "labels": "label"}
YAML_SUFFIXES = {".yml", ".yaml"}


def _node_line(node: yaml.Node | None, default: int = 1) -> int:
    if node is None or node.start_mark is None:
        return default
    return int(node.start_mark.line) + 1


def _mapping_value_node(node: yaml.MappingNode, key: str) -> yaml.Node | None:
    for key_node, value_node in node.value:
        if getattr(key_node, "value", None) == key:
            return value_node if isinstance(value_node, yaml.Node) else None
    return None


def _finding(path: str, message: str, line: int = 1, spec_name: str = "") -> Finding:
    return Finding(
        rule="YAML_SCHEMA_INVALID",
        severity="error",
        message=message,
        path=path,
        line=line,
        spec_name=spec_name,
    )


def _looks_like_v1(document: Any) -> bool:
    if not isinstance(document, dict):
        return False
    return "apiVersion" in document or "kind" in document or "spec" in document


def _looks_like_gitops_root(document: Any) -> bool:
    if not isinstance(document, dict):
        return False
    return any(isinstance(document.get(key), list) for key in GITOPS_LISTS)


def _looks_like_gitops_item(document: Any) -> bool:
    if not isinstance(document, dict):
        return False
    if _looks_like_v1(document) or _looks_like_gitops_root(document):
        return False
    return "query" in document or "name" in document or "path" in document


def _platform_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ",".join(str(item) for item in value)
    return str(value)


def _query_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    return str(value)


def _v1_spec(
    path: str,
    mapping: dict[str, Any],
    node: yaml.MappingNode | None,
) -> QuerySpec:
    spec = mapping.get("spec") if isinstance(mapping.get("spec"), dict) else {}
    kind = str(mapping.get("kind") or "").strip().lower()
    name = str(spec.get("name") or "").strip() if isinstance(spec, dict) else ""
    query = spec.get("query") if isinstance(spec, dict) else None
    line = _node_line(node)
    query_line = line
    if isinstance(node, yaml.MappingNode):
        spec_node = _mapping_value_node(node, "spec")
        if isinstance(spec_node, yaml.MappingNode):
            query_node = _mapping_value_node(spec_node, "query")
            name_node = _mapping_value_node(spec_node, "name")
            if query_node is not None:
                query_line = _node_line(query_node, line)
            elif name_node is not None:
                query_line = _node_line(name_node, line)
            else:
                query_line = _node_line(spec_node, line)
    platform = spec.get("platform", "") if isinstance(spec, dict) else ""
    interval = spec.get("interval") if isinstance(spec, dict) else None
    critical = spec.get("critical") if isinstance(spec, dict) else None
    api_version = mapping.get("apiVersion")
    return QuerySpec(
        path=path,
        line=line,
        query_line=query_line,
        document=mapping,
        kind=kind,
        name=name,
        query=_query_text(query),
        platform=_platform_text(platform),
        interval=interval,
        critical=critical,
        source_format="v1",
        api_version="" if api_version is None else str(api_version),
    )


def _gitops_spec(
    path: str,
    mapping: dict[str, Any],
    kind: str,
    node: yaml.MappingNode | None,
) -> QuerySpec:
    name = str(mapping.get("name") or "").strip()
    line = _node_line(node)
    query_line = line
    if isinstance(node, yaml.MappingNode):
        query_node = _mapping_value_node(node, "query")
        name_node = _mapping_value_node(node, "name")
        if query_node is not None:
            query_line = _node_line(query_node, line)
        elif name_node is not None:
            query_line = _node_line(name_node, line)
    return QuerySpec(
        path=path,
        line=line,
        query_line=query_line,
        document=mapping,
        kind=kind,
        name=name,
        query=_query_text(mapping.get("query")),
        platform=_platform_text(mapping.get("platform", "")),
        interval=mapping.get("interval"),
        critical=mapping.get("critical"),
        source_format="gitops",
        api_version="v1",
    )


def _read_yaml(path: Path) -> tuple[str, list[Any], list[yaml.Node], list[Finding]]:
    relative = str(path)
    findings: list[Finding] = []
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return relative, [], [], [_finding(relative, f"unable to read {path}: {exc}")]
    try:
        nodes = list(yaml.compose_all(text, Loader=yaml.SafeLoader))
        documents = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        line = 1
        mark = getattr(exc, "problem_mark", None)
        if mark is not None:
            line = int(mark.line) + 1
        return relative, [], [], [_finding(relative, f"YAML parse error: {exc}", line)]
    return relative, documents, nodes, findings


def _parse_v1_documents(
    relative: str,
    documents: list[Any],
    nodes: list[yaml.Node],
    skip_non_specs: bool,
) -> tuple[list[QuerySpec], list[Finding]]:
    findings: list[Finding] = []
    specs: list[QuerySpec] = []
    for document, node in zip(documents, nodes, strict=False):
        if document is None:
            continue
        items: list[tuple[Any, yaml.Node | None]]
        if isinstance(document, list):
            seq_nodes = node.value if isinstance(node, yaml.SequenceNode) else []
            items = []
            for index, item in enumerate(document):
                item_node = seq_nodes[index] if index < len(seq_nodes) else None
                items.append((item, item_node))
        elif isinstance(document, dict):
            if skip_non_specs and not _looks_like_v1(document):
                continue
            items = [(document, node)]
        else:
            if skip_non_specs:
                continue
            findings.append(
                _finding(
                    relative,
                    "YAML document must be a mapping or a list of mappings",
                    _node_line(node),
                )
            )
            continue

        for item, item_node in items:
            if not isinstance(item, dict):
                findings.append(
                    _finding(relative, "spec entry must be a mapping", _node_line(item_node))
                )
                continue
            if skip_non_specs and not _looks_like_v1(item):
                continue
            mapping_node = item_node if isinstance(item_node, yaml.MappingNode) else None
            specs.append(_v1_spec(relative, item, mapping_node))
    return specs, findings


def _load_include(
    owner_path: Path,
    include_value: str,
    kind: str,
    line: int,
    seen_includes: set[Path],
) -> tuple[list[QuerySpec], list[Finding]]:
    relative_owner = str(owner_path)
    include_path = (owner_path.parent / include_value).resolve()
    findings: list[Finding] = []
    if not include_path.is_file():
        findings.append(
            _finding(
                relative_owner,
                f"GitOps path include not found: {include_value}",
                line,
            )
        )
        return [], findings
    seen_includes.add(include_path)
    relative, documents, nodes, read_findings = _read_yaml(include_path)
    findings.extend(read_findings)
    if read_findings:
        return [], findings
    specs: list[QuerySpec] = []
    if not documents or all(document is None for document in documents):
        findings.append(_finding(relative, "YAML file is empty"))
        return [], findings

    for document, node in zip(documents, nodes, strict=False):
        if document is None:
            continue
        if _looks_like_gitops_root(document):
            nested_specs, nested_findings, _ = _parse_gitops_document(
                include_path, document, node, seen_includes
            )
            specs.extend(item for item in nested_specs if item.kind == kind)
            findings.extend(nested_findings)
            continue
        items: list[tuple[Any, yaml.Node | None]]
        if isinstance(document, list):
            seq_nodes = node.value if isinstance(node, yaml.SequenceNode) else []
            items = [
                (item, seq_nodes[index] if index < len(seq_nodes) else None)
                for index, item in enumerate(document)
            ]
        elif isinstance(document, dict):
            items = [(document, node)]
        else:
            findings.append(
                _finding(
                    relative,
                    "GitOps include must be a mapping or a list of mappings",
                    _node_line(node),
                )
            )
            continue
        for item, item_node in items:
            if not isinstance(item, dict):
                findings.append(
                    _finding(relative, "spec entry must be a mapping", _node_line(item_node))
                )
                continue
            mapping_node = item_node if isinstance(item_node, yaml.MappingNode) else None
            if _looks_like_v1(item):
                specs.append(_v1_spec(relative, item, mapping_node))
            else:
                specs.append(_gitops_spec(relative, item, kind, mapping_node))
    return specs, findings


def _parse_gitops_document(
    path: Path,
    document: dict[str, Any],
    node: yaml.Node | None,
    seen_includes: set[Path],
) -> tuple[list[QuerySpec], list[Finding], set[Path]]:
    relative = str(path)
    findings: list[Finding] = []
    specs: list[QuerySpec] = []
    mapping_node = node if isinstance(node, yaml.MappingNode) else None
    for list_key, kind in GITOPS_LISTS.items():
        if list_key not in document:
            continue
        raw_list = document.get(list_key)
        list_node = (
            _mapping_value_node(mapping_node, list_key) if mapping_node is not None else None
        )
        if raw_list is None:
            continue
        if not isinstance(raw_list, list):
            findings.append(
                _finding(
                    relative,
                    f"{list_key} must be a list",
                    _node_line(list_node),
                )
            )
            continue
        seq_nodes = list_node.value if isinstance(list_node, yaml.SequenceNode) else []
        for index, item in enumerate(raw_list):
            item_node = seq_nodes[index] if index < len(seq_nodes) else None
            item_line = _node_line(item_node)
            if not isinstance(item, dict):
                findings.append(
                    _finding(relative, f"{list_key} entry must be a mapping", item_line)
                )
                continue
            include_value = item.get("path")
            if include_value:
                nested, nested_findings = _load_include(
                    path,
                    str(include_value),
                    kind,
                    item_line,
                    seen_includes,
                )
                specs.extend(nested)
                findings.extend(nested_findings)
                continue
            mapping_item = item_node if isinstance(item_node, yaml.MappingNode) else None
            specs.append(_gitops_spec(relative, item, kind, mapping_item))
    return specs, findings, seen_includes


def parse_yaml_file(
    path: Path,
    skip_non_specs: bool = False,
    seen_includes: set[Path] | None = None,
) -> tuple[list[QuerySpec], list[Finding], set[Path]]:
    """Parse one YAML file as Fleet v1 specs or a GitOps document."""
    includes = seen_includes if seen_includes is not None else set()
    resolved = path.resolve()
    if resolved in includes:
        return [], [], includes

    relative, documents, nodes, findings = _read_yaml(path)
    if findings:
        return [], findings, includes

    if not documents or all(document is None for document in documents):
        if skip_non_specs:
            return [], [], includes
        return [], [_finding(relative, "YAML file is empty")], includes

    specs: list[QuerySpec] = []
    parsed_gitops = False
    for document, node in zip(documents, nodes, strict=False):
        if not isinstance(document, dict) or not _looks_like_gitops_root(document):
            continue
        parsed_gitops = True
        gitops_specs, gitops_findings, includes = _parse_gitops_document(
            path, document, node, includes
        )
        specs.extend(gitops_specs)
        findings.extend(gitops_findings)
    if parsed_gitops:
        return specs, findings, includes

    first = next((document for document in documents if document is not None), None)
    if _looks_like_gitops_item(first) or (
        isinstance(first, list) and first and _looks_like_gitops_item(first[0])
    ):
        standalone_specs: list[QuerySpec] = []
        for document, node in zip(documents, nodes, strict=False):
            if document is None:
                continue
            items: list[tuple[Any, yaml.Node | None]]
            default_kind = "query"
            if isinstance(document, list):
                seq_nodes = node.value if isinstance(node, yaml.SequenceNode) else []
                items = [
                    (item, seq_nodes[index] if index < len(seq_nodes) else None)
                    for index, item in enumerate(document)
                ]
            elif isinstance(document, dict):
                items = [(document, node)]
            else:
                findings.append(
                    _finding(
                        relative,
                        "YAML document must be a mapping or a list of mappings",
                        _node_line(node),
                    )
                )
                continue
            for item, item_node in items:
                if not isinstance(item, dict):
                    findings.append(
                        _finding(relative, "spec entry must be a mapping", _node_line(item_node))
                    )
                    continue
                mapping_node = item_node if isinstance(item_node, yaml.MappingNode) else None
                standalone_specs.append(_gitops_spec(relative, item, default_kind, mapping_node))
        return standalone_specs, findings, includes

    v1_specs, v1_findings = _parse_v1_documents(
        relative, documents, nodes, skip_non_specs=skip_non_specs
    )
    findings.extend(v1_findings)
    specs.extend(v1_specs)
    return specs, findings, includes


def collect_yaml_files(paths: Iterable[str | Path]) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()
    for raw in paths:
        path = Path(raw)
        if path.is_file():
            resolved = path.resolve()
            if resolved not in seen:
                seen.add(resolved)
                files.append(path)
            continue
        if path.is_dir():
            for candidate in sorted(path.rglob("*")):
                if not candidate.is_file():
                    continue
                if candidate.suffix.lower() not in YAML_SUFFIXES:
                    continue
                if any(part.startswith(".") for part in candidate.relative_to(path).parts):
                    continue
                resolved = candidate.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    files.append(candidate)
            continue
        raise FileNotFoundError(f"path not found: {path}")
    return files


def parse_paths(paths: Iterable[str | Path]) -> tuple[list[QuerySpec], list[Finding], int]:
    """Parse every YAML spec under the given files or directories."""
    path_list = [str(item) for item in paths]
    files = collect_yaml_files(path_list)
    explicit_files = {str(Path(item).resolve()) for item in path_list if Path(item).is_file()}
    findings: list[Finding] = []
    specs: list[QuerySpec] = []
    seen_includes: set[Path] = set()

    gitops_files: list[Path] = []
    other_files: list[Path] = []
    for file_path in files:
        _, documents, _, read_findings = _read_yaml(file_path)
        if read_findings:
            findings.extend(read_findings)
            continue
        is_gitops = any(
            isinstance(document, dict) and _looks_like_gitops_root(document)
            for document in documents
        )
        if is_gitops:
            gitops_files.append(file_path)
        else:
            other_files.append(file_path)

    for file_path in gitops_files:
        parsed, file_findings, seen_includes = parse_yaml_file(
            file_path, skip_non_specs=False, seen_includes=seen_includes
        )
        findings.extend(file_findings)
        specs.extend(parsed)

    for file_path in other_files:
        if file_path.resolve() in seen_includes:
            continue
        skip_non_specs = str(file_path.resolve()) not in explicit_files
        parsed, file_findings, seen_includes = parse_yaml_file(
            file_path, skip_non_specs=skip_non_specs, seen_includes=seen_includes
        )
        findings.extend(file_findings)
        specs.extend(parsed)
    return specs, findings, len(files)
