"""Deterministic, non-executing source and configuration analysis."""

import ast
import re

from vre.core.exceptions import ScanParseError
from vre.core.models import Finding, ParseResult

_RULES = {
    "CWE-16": ("Security misconfiguration", "Review the effective deployment configuration."),
    "CWE-78": (
        "Potential OS command injection",
        "Trace untrusted input and verify command construction.",
    ),
    "CWE-89": (
        "Potential SQL injection",
        "Verify query construction and use parameterized database APIs.",
    ),
    "CWE-95": (
        "Dynamic evaluation of input",
        "Establish whether an attacker can influence eval/exec input.",
    ),
    "CWE-352": (
        "CSRF protection disabled for a Django view",
        "Verify the endpoint's state-changing behavior and compensating protections.",
    ),
    "CWE-502": (
        "Unsafe deserialization",
        "Determine whether attacker-controlled bytes reach object deserialization.",
    ),
    "CWE-601": (
        "Potential open redirect",
        "Verify whether the redirect destination is attacker-controlled.",
    ),
    "CWE-611": (
        "Potential unsafe XML parsing",
        "Check parser hardening and external entity resolution.",
    ),
    "CWE-614": (
        "Sensitive cookie missing Secure attribute",
        "Verify HTTPS deployment and effective cookie settings.",
    ),
    "CWE-798": (
        "Hard-coded credential or secret",
        "Verify whether the literal is live; never disclose its value.",
    ),
}


def _finding(cwe: str, filename: str, line: int, column: int, detail: str) -> Finding:
    title, guidance = _RULES[cwe]
    return Finding(
        source="aptt_source_analysis",
        finding_id=f"{filename}:{line}:{column}:{cwe}",
        title=title,
        description=f"{detail} {guidance}",
        severity="info",
        matched_at=filename,
        cwe_ids=[cwe],
        tags=["source-analysis", "static-analysis", "candidate"],
        raw={
            "analysis_kind": "python_ast",
            "location": {"file": filename, "line": line, "column": column},
            "confidence": "low",
            "status": "proposed",
            "validation_guidance": guidance,
            "framework_hints": (
                ["django"]
                if "django" in filename.lower() or cwe in {"CWE-352", "CWE-614"}
                else []
            ),
        },
    )


def _name(node: ast.AST, aliases: dict[str, str] | None = None) -> str:
    aliases = aliases or {}
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        prefix = _name(node.value, aliases)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Subscript):
        return _name(node.value, aliases)
    return ""


def _import_aliases(tree: ast.Module) -> dict[str, str]:
    """Resolve direct import aliases without importing or executing target code."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                local_name = item.asname or item.name.split(".")[0]
                canonical_name = item.name if item.asname else item.name.split(".")[0]
                aliases[local_name] = canonical_name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for item in node.names:
                if item.name == "*":
                    continue
                local_name = item.asname or item.name
                aliases[local_name] = f"{node.module}.{item.name}"
    return aliases


def _is_request_source(node: ast.AST, aliases: dict[str, str] | None = None) -> bool:
    name = _name(node, aliases)
    return any(token in name for token in (
        "request.GET", "request.POST", "request.data", "request.query_params",
        "request.COOKIES", "request.headers", "request.META",
    )) or (isinstance(node, ast.Call) and _name(node.func, aliases).startswith((
        "request.GET.", "request.POST.", "request.data.", "request.query_params.",
        "request.COOKIES.", "request.headers.",
    )))


class _FlowAnalyzer:
    """Bounded module-local taint analysis with a conservative function-summary pass."""

    def __init__(
        self,
        filename: str,
        tainted_parameters: dict[str, set[int]] | None = None,
        tainted_returns: set[str] | None = None,
        aliases: dict[str, str] | None = None,
    ) -> None:
        self.filename = filename
        self.findings: list[Finding] = []
        self.tainted: set[str] = set()
        self.tainted_parameters = tainted_parameters or {}
        self.tainted_returns = tainted_returns or set()
        self.aliases = aliases or {}
        self.tainted_calls: set[tuple[str, int]] = set()
        self.return_is_tainted: set[str] = set()
        self.current_function: str | None = None

    def add(self, cwe: str, node: ast.AST, detail: str) -> None:
        self.findings.append(_finding(
            cwe, self.filename, getattr(node, "lineno", 1),
            getattr(node, "col_offset", 0), detail,
        ))

    def tainted_expr(self, node: ast.AST) -> bool:
        if _is_request_source(node, self.aliases):
            return True
        if isinstance(node, ast.Name):
            return node.id in self.tainted
        if isinstance(node, ast.Constant):
            return False
        if isinstance(node, ast.Call):
            name = _name(node.func, self.aliases)
            if name in {"int", "float", "bool", "str"} and node.args:
                return self.tainted_expr(node.args[0])
            if name in self.tainted_returns and (
                any(self.tainted_expr(arg) for arg in node.args)
                or any(self.tainted_expr(item.value) for item in node.keywords)
            ):
                return True
            return any(self.tainted_expr(arg) for arg in node.args) or any(
                self.tainted_expr(item.value) for item in node.keywords
            )
        return any(self.tainted_expr(child) for child in ast.iter_child_nodes(node))

    def visit_block(self, statements: list[ast.stmt]) -> None:
        for statement in statements:
            self.visit_statement(statement)

    def visit_statement(self, node: ast.stmt) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            previous = self.tainted.copy()
            previous_function = self.current_function
            parameters = (
                node.args.posonlyargs + node.args.args + node.args.kwonlyargs
            )
            self.tainted = {
                parameters[index].arg
                for index in self.tainted_parameters.get(node.name, set())
                if index < len(parameters)
            }
            self.current_function = node.name
            self.visit_block(node.body)
            self.tainted = previous
            self.current_function = previous_function
            return
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            value = node.value
            is_tainted = self.tainted_expr(value)
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    if is_tainted:
                        self.tainted.add(target.id)
                    else:
                        self.tainted.discard(target.id)
            self.visit_expr(value)
            return
        if isinstance(node, ast.Return):
            if node.value is not None and self.current_function and self.tainted_expr(node.value):
                self.return_is_tainted.add(self.current_function)
            if node.value is not None:
                self.visit_expr(node.value)
            return
        if isinstance(node, ast.Expr):
            self.visit_expr(node.value)
            return
        if isinstance(node, ast.If):
            self.visit_expr(node.test)
            before = self.tainted.copy()
            self.visit_block(node.body)
            body = self.tainted.copy()
            self.tainted = before.copy()
            self.visit_block(node.orelse)
            self.tainted |= body
            return
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.stmt):
                self.visit_statement(child)
            elif isinstance(child, ast.expr):
                self.visit_expr(child)

    def visit_expr(self, node: ast.AST) -> None:
        if isinstance(node, ast.Call):
            name = _name(node.func, self.aliases)
            for index, argument in enumerate(node.args):
                if self.tainted_expr(argument) and name:
                    self.tainted_calls.add((name, index))
            if name:
                for keyword in node.keywords:
                    if keyword.arg is None or not self.tainted_expr(keyword.value):
                        continue
                    self.tainted_calls.add((f"{name}::{keyword.arg}", 0))
            first_tainted = bool(node.args) and self.tainted_expr(node.args[0])
            if name in {"eval", "exec"} and first_tainted:
                self.add("CWE-95", node, f"Untrusted request-derived data reaches {name}().")
            shell = name in {"os.system", "os.popen"} or name.startswith("subprocess.")
            shell_true = any(
                item.arg == "shell" and isinstance(item.value, ast.Constant)
                and item.value.value is True for item in node.keywords
            )
            if shell and first_tainted and (not name.startswith("subprocess.") or shell_true):
                self.add(
                    "CWE-78", node,
                    f"Request-derived data reaches shell execution via {name}().",
                )
            if name.endswith((".execute", ".executemany")) and node.args:
                query = node.args[0]
                parameterized = len(node.args) > 1 or any(
                    item.arg in {"params", "parameters"} for item in node.keywords
                )
                if self.tainted_expr(query) and not parameterized:
                    self.add(
                        "CWE-89", node,
                        "Request-derived data reaches SQL execution without separate parameters.",
                    )
            if (
                name in {"redirect", "HttpResponseRedirect", "django.shortcuts.redirect"}
                and first_tainted
            ):
                self.add(
                    "CWE-601", node, "Request-derived data reaches a redirect destination."
                )
            for child in node.args:
                self.visit_expr(child)
            for item in node.keywords:
                self.visit_expr(item.value)
        else:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.expr):
                    self.visit_expr(child)


def _literal_string(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _django_view_reference(node: ast.AST, aliases: dict[str, str]) -> str:
    if isinstance(node, ast.Call) and _name(node.func, aliases).endswith(".as_view"):
        return _name(node.func.value, aliases)
    if isinstance(node, (ast.Name, ast.Attribute)):
        return _name(node, aliases)
    return ""


def _django_route_map(
    tree: ast.Module, aliases: dict[str, str]
) -> tuple[dict[str, list[str]], list[str]]:
    """Resolve literal Django URL patterns without importing or executing URLconfs."""
    routes: dict[str, list[str]] = {}
    unresolved_includes: list[str] = []
    assignments: dict[str, ast.AST] = {}

    def visit_patterns(node: ast.AST, prefix: str = "", depth: int = 0) -> None:
        if depth > 12:
            return
        if isinstance(node, (ast.List, ast.Tuple)):
            for item in node.elts:
                visit_patterns(item, prefix, depth + 1)
            return
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            visit_patterns(node.left, prefix, depth + 1)
            visit_patterns(node.right, prefix, depth + 1)
            return
        if isinstance(node, ast.Name) and node.id in assignments:
            visit_patterns(assignments[node.id], prefix, depth + 1)
            return
        if not isinstance(node, ast.Call):
            return
        call_name = _name(node.func, aliases)
        if call_name not in {"path", "re_path"} and not call_name.endswith((".path", ".re_path")):
            return
        if len(node.args) < 2:
            return
        route = _literal_string(node.args[0])
        if route is None:
            return
        full_route = prefix + route
        view_expr = node.args[1]
        if isinstance(view_expr, ast.Call) and _name(view_expr.func, aliases).endswith("include"):
            include_arg = view_expr.args[0] if view_expr.args else None
            if isinstance(include_arg, (ast.List, ast.Tuple)) or (
                isinstance(include_arg, ast.Name) and include_arg.id in assignments
            ):
                visit_patterns(include_arg, full_route, depth + 1)
            else:
                unresolved_includes.append(full_route)
            return
        view_name = _django_view_reference(view_expr, aliases)
        if view_name:
            routes.setdefault(view_name, []).append(full_route)

    for statement in tree.body:
        if isinstance(statement, ast.Assign):
            for target in statement.targets:
                if isinstance(target, ast.Name):
                    assignments[target.id] = statement.value
        elif (
            isinstance(statement, ast.AnnAssign)
            and isinstance(statement.target, ast.Name)
            and statement.value is not None
        ):
            assignments[statement.target.id] = statement.value

    for statement in tree.body:
        if isinstance(statement, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "urlpatterns"
            for target in statement.targets
        ):
            visit_patterns(statement.value)
        elif isinstance(statement, ast.AnnAssign) and isinstance(
            statement.target, ast.Name
        ) and statement.target.id == "urlpatterns" and statement.value is not None:
            visit_patterns(statement.value)
        elif isinstance(statement, ast.AugAssign) and isinstance(
            statement.target, ast.Name
        ) and statement.target.id == "urlpatterns":
            visit_patterns(statement.value)

    return routes, unresolved_includes


def _attach_django_route_context(
    findings: list[Finding], tree: ast.Module, aliases: dict[str, str]
) -> None:
    routes, unresolved_includes = _django_route_map(tree, aliases)
    if not routes and not unresolved_includes:
        return
    definitions = [
        node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    ]
    for finding in findings:
        location = finding.raw.get("location", {})
        line = location.get("line") if isinstance(location, dict) else None
        if not isinstance(line, int):
            continue
        enclosing = [
            node for node in definitions
            if node.lineno <= line <= getattr(node, "end_lineno", node.lineno)
        ]
        if not enclosing:
            continue
        definition = min(
            enclosing,
            key=lambda node: getattr(node, "end_lineno", node.lineno) - node.lineno,
        )
        view_definition = definition
        if isinstance(definition, (ast.FunctionDef, ast.AsyncFunctionDef)):
            parent_classes = [
                node for node in enclosing
                if isinstance(node, ast.ClassDef)
                and node.lineno <= definition.lineno
                and getattr(node, "end_lineno", node.lineno) >= definition.lineno
            ]
            if parent_classes:
                view_definition = min(
                    parent_classes,
                    key=lambda node: getattr(node, "end_lineno", node.lineno) - node.lineno,
                )
        matched_routes = routes.get(view_definition.name, [])
        if matched_routes:
            finding.raw["django_route_context"] = {
                "view": view_definition.name,
                "patterns": sorted(set(matched_routes)),
                "resolution": "static_same_module",
            }
            security_controls: dict[str, list[str]] = {
                "authentication_decorators": [],
                "authorization_decorators": [],
                "authentication_mixins": [],
                "authorization_mixins": [],
            }
            view_nodes = [view_definition]
            if isinstance(definition, (ast.FunctionDef, ast.AsyncFunctionDef)):
                view_nodes.append(definition)
            for view_node in view_nodes:
                for decorator in getattr(view_node, "decorator_list", []):
                    names = {
                        _name(child, aliases)
                        for child in ast.walk(decorator)
                        if isinstance(child, (ast.Name, ast.Attribute))
                    }
                    for name in names:
                        short_name = name.rsplit(".", 1)[-1]
                        if short_name in {"login_required"}:
                            security_controls["authentication_decorators"].append(name)
                        elif short_name in {"permission_required", "user_passes_test"}:
                            security_controls["authorization_decorators"].append(name)
            if isinstance(view_definition, ast.ClassDef):
                for base in view_definition.bases:
                    base_name = _name(base, aliases)
                    short_name = base_name.rsplit(".", 1)[-1]
                    if short_name == "LoginRequiredMixin":
                        security_controls["authentication_mixins"].append(base_name)
                    elif short_name in {
                        "PermissionRequiredMixin", "UserPassesTestMixin"
                    }:
                        security_controls["authorization_mixins"].append(base_name)
                drf_controls: dict[str, list[str]] = {
                    "permission_classes": [],
                    "authentication_classes": [],
                    "action_permission_classes": [],
                    "action_authentication_classes": [],
                }
                drf_object_access: dict[str, list[str]] = {
                    "lookup_field": [],
                    "lookup_url_kwarg": [],
                    "serializer_class": [],
                    "detail_actions": [],
                }
                for statement in view_definition.body:
                    if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
                        continue
                    value = statement.value
                    targets = (
                        statement.targets if isinstance(statement, ast.Assign)
                        else [statement.target]
                    )
                    for target in targets:
                        if not isinstance(target, ast.Name):
                            continue
                        if target.id in {"lookup_field", "lookup_url_kwarg"}:
                            if isinstance(value, ast.Constant) and isinstance(
                                value.value, str
                            ):
                                drf_object_access[target.id].append(value.value)
                            continue
                        if target.id == "serializer_class":
                            if isinstance(value, (ast.Name, ast.Attribute)):
                                drf_object_access[target.id].append(
                                    _name(value, aliases)
                                )
                            continue
                        if target.id not in {
                            "permission_classes", "authentication_classes"
                        }:
                            continue
                        values = value.elts if isinstance(value, (ast.List, ast.Tuple)) else [value]
                        drf_controls[target.id].extend(
                            sorted({
                                _name(item, aliases)
                                for item in values
                                if isinstance(item, (ast.Name, ast.Attribute))
                            })
                        )
                drf_action_context: list[dict[str, object]] = []
                for method in view_definition.body:
                    if not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    for decorator in method.decorator_list:
                        if not isinstance(decorator, ast.Call):
                            continue
                        decorator_name = _name(decorator.func, aliases).rsplit(".", 1)[-1]
                        if decorator_name != "action":
                            continue
                        action_record: dict[str, object] = {"action": method.name}
                        detail_keyword = next(
                            (
                                keyword.value
                                for keyword in decorator.keywords
                                if keyword.arg == "detail"
                            ),
                            None,
                        )
                        if isinstance(detail_keyword, ast.Constant) and isinstance(
                            detail_keyword.value, bool
                        ):
                            action_record["detail"] = detail_keyword.value
                            if detail_keyword.value:
                                drf_object_access["detail_actions"].append(method.name)
                        for keyword in decorator.keywords:
                            if keyword.arg in {"permission_classes", "authentication_classes"}:
                                values = (
                                    keyword.value.elts
                                    if isinstance(keyword.value, (ast.List, ast.Tuple))
                                    else [keyword.value]
                                )
                                references = sorted({
                                    _name(item, aliases)
                                    for item in values
                                    if isinstance(item, (ast.Name, ast.Attribute))
                                })
                                action_record[keyword.arg] = references
                                key = (
                                    "action_permission_classes"
                                    if keyword.arg == "permission_classes"
                                    else "action_authentication_classes"
                                )
                                drf_controls[key].extend(references)
                            elif keyword.arg == "serializer_class" and isinstance(
                                keyword.value, (ast.Name, ast.Attribute)
                            ):
                                action_record["serializer_class"] = _name(
                                    keyword.value, aliases
                                )
                                drf_object_access["serializer_class"].append(
                                    action_record["serializer_class"]
                                )
                            elif keyword.arg in {"url_path", "url_name"} and isinstance(
                                keyword.value, ast.Constant
                            ) and isinstance(keyword.value.value, str):
                                action_record[keyword.arg] = keyword.value.value
                            elif keyword.arg == "methods" and isinstance(
                                keyword.value, (ast.List, ast.Tuple)
                            ):
                                action_record["methods"] = sorted({
                                    item.value.lower()
                                    for item in keyword.value.elts
                                    if isinstance(item, ast.Constant)
                                    and isinstance(item.value, str)
                                })
                        drf_action_context.append(action_record)
                if drf_action_context:
                    finding.raw["drf_action_context"] = drf_action_context
                normalized_drf = {
                    key: sorted(set(values))
                    for key, values in drf_controls.items()
                    if values
                }
                if normalized_drf:
                    finding.raw["drf_security_context"] = normalized_drf
                normalized_drf_object_access = {
                    key: sorted(set(values))
                    for key, values in drf_object_access.items()
                    if values
                }
                if normalized_drf_object_access:
                    finding.raw["drf_object_access_context"] = (
                        normalized_drf_object_access
                    )

                def safe_drf_path(node: ast.AST) -> str | None:
                    if isinstance(node, ast.Name):
                        return node.id
                    if isinstance(node, ast.Attribute):
                        parent = safe_drf_path(node.value)
                        return f"{parent}.{node.attr}" if parent else None
                    return None

                module_classes = {
                    node.name: node
                    for node in ast.walk(tree)
                    if isinstance(node, ast.ClassDef)
                }
                serializer_context: list[dict[str, object]] = []
                declared_serializers = sorted(set(
                    drf_object_access["serializer_class"]
                ))
                relation_field_names = {
                    "PrimaryKeyRelatedField",
                    "SlugRelatedField",
                    "HyperlinkedRelatedField",
                    "HyperlinkedIdentityField",
                    "ManyRelatedField",
                    "StringRelatedField",
                    "RelatedField",
                }
                for serializer_reference in declared_serializers:
                    serializer_name = serializer_reference.rsplit(".", 1)[-1]
                    serializer_definition = module_classes.get(serializer_name)
                    if serializer_definition is None:
                        serializer_context.append({
                            "serializer": serializer_reference,
                            "resolution": "external_or_unresolved",
                        })
                        continue
                    fields: list[dict[str, object]] = []
                    for field_statement in serializer_definition.body:
                        if not isinstance(
                            field_statement, (ast.Assign, ast.AnnAssign)
                        ):
                            continue
                        targets = (
                            field_statement.targets
                            if isinstance(field_statement, ast.Assign)
                            else [field_statement.target]
                        )
                        value = field_statement.value
                        if not isinstance(value, ast.Call):
                            continue
                        field_class = _name(value.func, aliases).rsplit(".", 1)[-1]
                        for target in targets:
                            if not isinstance(target, ast.Name):
                                continue
                            field_record: dict[str, object] = {
                                "field": target.id,
                                "field_class": field_class,
                            }
                            if field_class in relation_field_names:
                                field_record["relation_field"] = True
                            elif field_class in module_classes:
                                field_record["nested_serializer"] = field_class
                            elif field_class.endswith("Serializer"):
                                field_record["nested_serializer"] = field_class
                                field_record["nested_serializer_resolution"] = (
                                    "external_or_unresolved"
                                )
                            for keyword in value.keywords:
                                if keyword.arg in {
                                    "source", "slug_field", "to_field"
                                } and isinstance(keyword.value, ast.Constant) and (
                                    isinstance(keyword.value.value, str)
                                ):
                                    field_record[keyword.arg] = keyword.value.value
                                elif keyword.arg in {
                                    "many", "read_only", "write_only"
                                } and isinstance(keyword.value, ast.Constant) and (
                                    isinstance(keyword.value.value, bool)
                                ):
                                    field_record[keyword.arg] = keyword.value.value
                                elif keyword.arg == "queryset":
                                    field_record["queryset_declared"] = True
                            fields.append(field_record)
                    serializer_context.append({
                        "serializer": serializer_name,
                        "resolution": "static_same_module",
                        "fields": fields,
                    })
                if serializer_context:
                    finding.raw["drf_serializer_context"] = serializer_context

                permission_context: list[dict[str, object]] = []
                principal_owner_comparisons: dict[str, list[dict[str, str]]] = {}
                declared_permissions = sorted(set(
                    permission
                    for permission in (
                        drf_controls["permission_classes"]
                        + drf_controls["action_permission_classes"]
                    )
                ))
                for permission_reference in declared_permissions:
                    short_permission = permission_reference.rsplit(".", 1)[-1]
                    permission_definition = module_classes.get(short_permission)
                    if permission_definition is None:
                        permission_context.append({
                            "permission_class": permission_reference,
                            "resolution": "external_or_unresolved",
                        })
                        continue
                    object_method = next(
                        (
                            method for method in permission_definition.body
                            if isinstance(
                                method, (ast.FunctionDef, ast.AsyncFunctionDef)
                            )
                            and method.name == "has_object_permission"
                        ),
                        None,
                    )
                    if object_method is None:
                        permission_context.append({
                            "permission_class": short_permission,
                            "resolution": "static_same_module",
                            "has_object_permission": False,
                        })
                        continue
                    comparisons: list[str] = []
                    owner_comparisons: list[dict[str, str]] = []
                    parameters = [item.arg for item in object_method.args.args]
                    request_parameter = parameters[1] if len(parameters) >= 2 else "request"
                    object_parameter = parameters[-1] if len(parameters) >= 4 else "obj"
                    operator_names = {
                        ast.Eq: "==",
                        ast.NotEq: "!=",
                        ast.Lt: "<",
                        ast.LtE: "<=",
                        ast.Gt: ">",
                        ast.GtE: ">=",
                        ast.Is: "is",
                        ast.IsNot: "is not",
                        ast.In: "in",
                        ast.NotIn: "not in",
                    }
                    for expression in ast.walk(object_method):
                        if not isinstance(expression, ast.Compare):
                            continue
                        operands = [expression.left, *expression.comparators]
                        paths = [safe_drf_path(item) for item in operands]
                        if any(paths) and all(paths):
                            operators = [
                                operator_names.get(type(operator), type(operator).__name__)
                                for operator in expression.ops
                            ]
                            comparisons.append(
                                " ".join(
                                    part
                                    for pair_index, path in enumerate(paths)
                                    for part in (
                                        ([path] if path else [])
                                        + (
                                            [operators[pair_index]]
                                            if pair_index < len(operators)
                                            else []
                                        )
                                    )
                                )
                            )
                            for pair_index, operator in enumerate(expression.ops):
                                if type(operator) not in {ast.Eq, ast.Is}:
                                    continue
                                left_path = paths[pair_index]
                                right_path = paths[pair_index + 1]
                                if not left_path or not right_path:
                                    continue
                                object_prefix = f"{object_parameter}."
                                principal_prefix = f"{request_parameter}.user"
                                if (
                                    left_path.startswith(object_prefix)
                                    and (
                                        right_path == principal_prefix
                                        or right_path.startswith(principal_prefix + ".")
                                    )
                                ):
                                    object_path, principal_path = left_path, right_path
                                elif (
                                    right_path.startswith(object_prefix)
                                    and (
                                        left_path == principal_prefix
                                        or left_path.startswith(principal_prefix + ".")
                                    )
                                ):
                                    object_path, principal_path = right_path, left_path
                                else:
                                    continue
                                object_field_path = object_path[len(object_prefix):]
                                field_segments = object_field_path.split(".")
                                normalized_segments = [
                                    item[:-3] if item.endswith("_id") else item
                                    for item in field_segments
                                ]
                                ownership_fields = {
                                    "user", "owner", "created_by", "account",
                                    "tenant", "organization",
                                }
                                matched_owner_fields = [
                                    item for item in normalized_segments
                                    if item in ownership_fields
                                ]
                                if not matched_owner_fields:
                                    continue
                                owner_field = matched_owner_fields[-1]
                                owner_comparisons.append({
                                    "object_path": object_path,
                                    "object_field_path": object_field_path,
                                    "object_field": owner_field,
                                    "principal_path": principal_path,
                                    "operator": operator_names[type(operator)],
                                })
                    if owner_comparisons:
                        unique_comparisons = {
                            tuple(sorted(item.items())): item
                            for item in owner_comparisons
                        }
                        principal_owner_comparisons[short_permission] = [
                            unique_comparisons[key] for key in sorted(unique_comparisons)
                        ]
                    permission_context.append({
                        "permission_class": short_permission,
                        "resolution": "static_same_module",
                        "has_object_permission": True,
                        "comparison_expressions": sorted(set(comparisons)),
                    })
                if permission_context:
                    finding.raw["drf_object_permission_context"] = (
                        permission_context
                    )
            object_access: dict[str, list[str]] = {
                "queryset_methods": [],
                "queryset_filter_fields": [],
                "object_lookup_methods": [],
                "object_lookup_fields": [],
                "ownership_filter_fields": [],
                "ownership_filter_expressions": [],
            }
            scan_root = (
                view_definition
                if isinstance(view_definition, ast.ClassDef)
                else definition
            )
            ownership_names = {
                "user", "owner", "created_by", "account", "tenant", "organization"
            }
            ownership_field_names = ownership_names | {
                f"{name}_id" for name in ownership_names
            }
            identifier_suffixes = ("_id", "_uuid", "_key", "_slug")

            def safe_expression_path(node: ast.AST) -> str | None:
                if isinstance(node, ast.Name):
                    return node.id
                if isinstance(node, ast.Attribute):
                    parent = safe_expression_path(node.value)
                    return f"{parent}.{node.attr}" if parent else None
                return None
            queryset_chain_methods = {
                "all", "filter", "exclude", "select_related", "prefetch_related",
                "order_by", "annotate", "alias", "distinct", "using", "none",
            }

            def is_queryset_expression(
                node: ast.AST,
                aliases_in_scope: set[str],
                depth: int = 0,
                chain_methods: set[str] = queryset_chain_methods,
            ) -> bool:
                if depth > 12:
                    return False
                if isinstance(node, ast.Name):
                    return node.id in aliases_in_scope
                if isinstance(node, ast.Attribute):
                    qualified = _name(node, aliases)
                    return qualified.endswith(
                        (".objects", "._default_manager", "._base_manager")
                    ) or is_queryset_expression(
                        node.value, aliases_in_scope, depth + 1
                    )
                if isinstance(node, ast.Call):
                    function_name = _name(node.func, aliases)
                    if function_name.endswith("get_queryset"):
                        return True
                    if (
                        isinstance(node.func, ast.Attribute)
                        and node.func.attr in chain_methods
                    ):
                        return is_queryset_expression(
                            node.func.value, aliases_in_scope, depth + 1
                        )
                return False

            function_scopes = [
                node for node in ast.walk(scan_root)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            ]
            if isinstance(scan_root, (ast.FunctionDef, ast.AsyncFunctionDef)):
                function_scopes = [scan_root]
            method_contexts: list[dict[str, object]] = []
            route_parameters = sorted({
                parameter
                for route in matched_routes
                for parameter in (
                    re.findall(r"<(?:[A-Za-z_][\w]*:)?([A-Za-z_]\w*)>", route)
                    + re.findall(r"\(\?P<([A-Za-z_]\w*)>", route)
                )
            })
            for function_scope in function_scopes:
                assignments = [
                    node for node in ast.walk(function_scope)
                    if isinstance(node, (ast.Assign, ast.AnnAssign))
                ]
                assignments_by_alias: dict[str, list[ast.AST]] = {}
                for assignment in assignments:
                    targets = (
                        assignment.targets
                        if isinstance(assignment, ast.Assign)
                        else [assignment.target]
                    )
                    for target in targets:
                        if isinstance(target, ast.Name):
                            assignments_by_alias.setdefault(target.id, []).append(
                                assignment.value
                            )

                # Resolve queryset aliases to a fixed point before deciding which
                # names are safe to treat as querysets. This supports reassignment
                # chains such as items = Model.objects.all(); items = items.filter(...).
                # A name later reused for an unrelated value is pruned below.
                queryset_aliases: set[str] = set()
                changed = True
                while changed:
                    changed = False
                    for assignment in sorted(assignments, key=lambda item: item.lineno):
                        value = assignment.value
                        targets = (
                            assignment.targets
                            if isinstance(assignment, ast.Assign)
                            else [assignment.target]
                        )
                        if not is_queryset_expression(value, queryset_aliases):
                            continue
                        for target in targets:
                            if isinstance(target, ast.Name) and target.id not in queryset_aliases:
                                queryset_aliases.add(target.id)
                                changed = True

                # Trust an alias only when every assignment to it remains a
                # statically recognizable queryset expression. Prune dependent
                # aliases again if their source name is ambiguous.
                while True:
                    stable_aliases = {
                        name
                        for name in queryset_aliases
                        if assignments_by_alias.get(name)
                        and all(
                            is_queryset_expression(value, queryset_aliases)
                            for value in assignments_by_alias[name]
                        )
                    }
                    if stable_aliases == queryset_aliases:
                        break
                    queryset_aliases = stable_aliases

                method_context: dict[str, object] = {
                    "method": function_scope.name,
                    "line": function_scope.lineno,
                    "column": function_scope.col_offset,
                    "route_parameters": route_parameters,
                    "queryset_methods": [],
                    "queryset_filter_fields": [],
                    "ownership_filter_fields": [],
                    "ownership_filter_expressions": [],
                    "object_lookup_methods": [],
                    "object_lookup_fields": [],
                    "object_lookup_expressions": [],
                    "matched_route_parameters": [],
                    "queryset_sources": [],
                    "permission_checks": [],
                    "principal_owner_filter_relations": [],
                    "returns_queryset": False,
                }
                for statement in ast.walk(function_scope):
                    if isinstance(statement, ast.Return) and statement.value is not None:
                        if is_queryset_expression(statement.value, queryset_aliases):
                            method_context["returns_queryset"] = True
                    if not isinstance(statement, ast.Call):
                        continue
                    call_name = _name(statement.func, aliases)
                    short_call = call_name.rsplit(".", 1)[-1]
                    if short_call == "get_queryset":
                        method_context["queryset_sources"].append(call_name)
                    if short_call == "check_object_permissions":
                        method_context["permission_checks"].append(call_name)
                    keyword_fields = [
                        keyword.arg.split("__", 1)[0]
                        for keyword in statement.keywords
                        if keyword.arg
                    ]
                    queryset_receiver = (
                        isinstance(statement.func, ast.Attribute)
                        and is_queryset_expression(
                            statement.func.value, queryset_aliases
                        )
                    )
                    if queryset_receiver and short_call in {"filter", "exclude"}:
                        method_context["queryset_methods"].append(short_call)
                        method_context["queryset_filter_fields"].extend(keyword_fields)
                    is_object_lookup = (
                        queryset_receiver and short_call == "get"
                    ) or call_name in {
                        "get_object",
                        "self.get_object",
                        "django.shortcuts.get_object_or_404",
                        "get_object_or_404",
                    }
                    if is_object_lookup:
                        method_context["object_lookup_methods"].append(call_name)
                        for keyword in statement.keywords:
                            if not keyword.arg:
                                continue
                            field = keyword.arg.split("__", 1)[0]
                            normalized_field = field.lower()
                            if (
                                normalized_field in {"pk", "id", "slug", "uuid"}
                                or normalized_field.endswith(identifier_suffixes)
                            ):
                                method_context["object_lookup_fields"].append(field)
                                value_path = safe_expression_path(keyword.value)
                                if value_path:
                                    method_context["object_lookup_expressions"].append(
                                        f"{field}={value_path}"
                                    )
                                    value_name = value_path.rsplit(".", 1)[-1]
                                    if value_name in route_parameters:
                                        method_context["matched_route_parameters"].append(
                                            value_name
                                        )
                    if is_object_lookup or (
                        queryset_receiver and short_call in {"filter", "exclude"}
                    ):
                        for keyword in statement.keywords:
                            field = keyword.arg.split("__", 1)[0] if keyword.arg else ""
                            normalized_field = field.lower()
                            if normalized_field in ownership_field_names:
                                method_context["ownership_filter_fields"].append(field)
                                expression_path = safe_expression_path(keyword.value)
                                if expression_path:
                                    expression = f"{field}={expression_path}"
                                    method_context["ownership_filter_expressions"].append(
                                        expression
                                    )
                                    principal_roots = (
                                        "request.user",
                                        "self.request.user",
                                    )
                                    if any(
                                        expression_path == root
                                        or expression_path.startswith(root + ".")
                                        for root in principal_roots
                                    ):
                                        object_field = (
                                            normalized_field[:-3]
                                            if normalized_field.endswith("_id")
                                            else normalized_field
                                        )
                                        method_context[
                                            "principal_owner_filter_relations"
                                        ].append({
                                            "object_field": object_field,
                                            "principal_path": expression_path,
                                            "filter_expression": expression,
                                        })
                if (
                    function_scope.name in {"get_object", "get_queryset"}
                    or method_context["queryset_methods"]
                    or method_context["object_lookup_methods"]
                    or method_context["queryset_sources"]
                    or method_context["permission_checks"]
                    or method_context["principal_owner_filter_relations"]
                    or method_context["returns_queryset"]
                ):
                    method_contexts.append({
                        key: (
                            [
                                dict(item)
                                for item in sorted(
                                    {
                                        tuple(sorted(item.items())): item
                                        for item in value
                                    }.values(),
                                    key=lambda item: (
                                        str(item.get("object_field", "")),
                                        str(item.get("principal_path", "")),
                                    ),
                                )
                            ]
                            if key == "principal_owner_filter_relations"
                            else sorted(set(value))
                            if isinstance(value, list)
                            else value
                        )
                        for key, value in method_context.items()
                        if value != [] and value is not False and value is not None
                    })

                # Preserve the legacy aggregate for existing consumers while the
                # method-level records prevent unrelated methods being conflated.
                for key in (
                    "queryset_methods",
                    "queryset_filter_fields",
                    "object_lookup_methods",
                    "object_lookup_fields",
                    "ownership_filter_fields",
                    "ownership_filter_expressions",
                ):
                    object_access[key].extend(method_context[key])
            if method_contexts:
                finding.raw["django_object_access_methods"] = method_contexts

            # Correlate method-level lookup evidence with DRF action,
            # serializer and object-permission declarations. This is static
            # evidence, never an authorization verdict.
            if isinstance(view_definition, ast.ClassDef):
                action_by_name = {
                    str(item["action"]): item
                    for item in drf_action_context
                    if isinstance(item.get("action"), str)
                }
                serializer_by_name = {
                    str(item["serializer"]).rsplit(".", 1)[-1]: item
                    for item in serializer_context
                    if isinstance(item.get("serializer"), str)
                }
                permission_by_name = {
                    str(item["permission_class"]).rsplit(".", 1)[-1]: item
                    for item in permission_context
                    if isinstance(item.get("permission_class"), str)
                }
                class_serializer = (
                    drf_object_access["serializer_class"][0]
                    if drf_object_access["serializer_class"] else None
                )
                class_permissions = drf_controls["permission_classes"]
                access_chains: list[dict[str, object]] = []
                for method_record in method_contexts:
                    method_name = str(method_record["method"])
                    action_record = action_by_name.get(method_name)
                    serializer_reference = (
                        action_record.get("serializer_class")
                        if action_record and action_record.get("serializer_class")
                        else class_serializer
                    )
                    permission_references = (
                        action_record.get("permission_classes")
                        if action_record and isinstance(
                            action_record.get("permission_classes"), list
                        )
                        else class_permissions
                    )
                    serializer_record = (
                        serializer_by_name.get(str(serializer_reference).rsplit(".", 1)[-1])
                        if serializer_reference else None
                    )
                    serializer_fields = (
                        serializer_record.get("fields", [])
                        if serializer_record else []
                    )
                    relation_fields = [
                        field for field in serializer_fields
                        if isinstance(field, dict) and field.get("relation_field") is True
                    ]
                    writable_relation_fields = [
                        field for field in relation_fields
                        if field.get("read_only") is not True
                    ]
                    permission_records = [
                        permission_by_name.get(str(reference).rsplit(".", 1)[-1], {
                            "permission_class": reference,
                            "resolution": "external_or_unresolved",
                        })
                        for reference in permission_references
                    ]
                    principal_owner_relations: list[dict[str, object]] = []
                    for permission_record in permission_records:
                        permission_name = str(
                            permission_record.get("permission_class") or ""
                        ).rsplit(".", 1)[-1]
                        for relation in principal_owner_comparisons.get(
                            permission_name, []
                        ):
                            matching_serializer_field = next(
                                (
                                    field for field in relation_fields
                                    if (
                                        str(field.get("field") or "")
                                        in {
                                            relation["object_field"],
                                            relation["object_field_path"].split(".", 1)[0],
                                        }
                                        or str(field.get("source") or "")
                                        in {
                                            relation["object_field"],
                                            relation["object_field_path"],
                                        }
                                    )
                                ),
                                None,
                            )
                            principal_owner_relations.append({
                                "permission_class": permission_name,
                                "object_path": relation["object_path"],
                                "object_field_path": relation["object_field_path"],
                                "object_field": relation["object_field"],
                                "principal_path": relation["principal_path"],
                                "operator": relation["operator"],
                                "serializer_field": (
                                    matching_serializer_field.get("field")
                                    if matching_serializer_field else None
                                ),
                                "serializer_source": (
                                    matching_serializer_field.get("source")
                                    if matching_serializer_field else None
                                ),
                                "serializer_resolution": (
                                    "static_same_module"
                                    if matching_serializer_field else (
                                        "serializer_unresolved"
                                        if serializer_reference and serializer_record is None
                                        else "no_matching_relation_field"
                                    )
                                ),
                            })
                    principal_owner_relations.sort(
                        key=lambda item: (
                            str(item["permission_class"]),
                            str(item["object_path"]),
                            str(item["principal_path"]),
                        )
                    )
                    custom_get_object = next(
                        (
                            item for item in method_contexts
                            if item.get("method") == "get_object"
                        ),
                        None,
                    )
                    lookup_methods = method_record.get("object_lookup_methods", [])
                    uses_get_object = any(
                        str(item).rsplit(".", 1)[-1] == "get_object"
                        for item in lookup_methods
                    )
                    drf_generic_bases = {
                        "GenericAPIView",
                        "GenericViewSet",
                        "ModelViewSet",
                        "ReadOnlyModelViewSet",
                    }
                    inherits_drf_generic_lookup = any(
                        (
                            base_reference := _name(base, aliases)
                        ).startswith("rest_framework.")
                        and base_reference.rsplit(".", 1)[-1] in drf_generic_bases
                        for base in view_definition.bases
                    )
                    uses_queryset = (
                        "self.get_queryset" in method_record.get("queryset_sources", [])
                        or (
                            uses_get_object
                            and (
                                (
                                    custom_get_object is None
                                    and inherits_drf_generic_lookup
                                )
                                or (
                                    custom_get_object is not None
                                    and "self.get_queryset" in custom_get_object.get(
                                        "queryset_sources", []
                                    )
                                )
                            )
                        )
                    )
                    queryset_owner_relations: list[dict[str, object]] = []
                    if uses_queryset:
                        queryset_context = next(
                            (
                                item for item in method_contexts
                                if item.get("method") == "get_queryset"
                                and item.get("returns_queryset") is True
                            ),
                            None,
                        )
                        if queryset_context is not None:
                            for relation in queryset_context.get(
                                "principal_owner_filter_relations", []
                            ):
                                matching_field = next(
                                    (
                                        field for field in relation_fields
                                        if (
                                            str(field.get("field") or "")
                                            == str(relation.get("object_field") or "")
                                            or str(field.get("source") or "")
                                            == str(relation.get("object_field") or "")
                                        )
                                    ),
                                    None,
                                )
                                queryset_owner_relations.append({
                                    "method": "get_queryset",
                                    "object_field": relation["object_field"],
                                    "principal_path": relation["principal_path"],
                                    "filter_expression": relation["filter_expression"],
                                    "serializer_field": (
                                        matching_field.get("field")
                                        if matching_field else None
                                    ),
                                    "serializer_source": (
                                        matching_field.get("source")
                                        if matching_field else None
                                    ),
                                    "serializer_resolution": (
                                        "static_same_module"
                                        if matching_field else (
                                            "serializer_unresolved"
                                            if serializer_reference and serializer_record is None
                                            else "no_matching_relation_field"
                                        )
                                    ),
                                })
                    unresolved = (
                        serializer_reference is not None and serializer_record is None
                    ) or any(
                        record.get("resolution") == "external_or_unresolved"
                        for record in permission_records
                    )
                    has_lookup = bool(method_record.get("object_lookup_methods"))
                    matched_parameters = list(method_record.get(
                        "matched_route_parameters", []
                    ))
                    lookup_binding: dict[str, str] | None = None
                    if (
                        uses_get_object
                        and custom_get_object is None
                        and inherits_drf_generic_lookup
                    ):
                        lookup_field = (
                            drf_object_access["lookup_field"][0]
                            if drf_object_access["lookup_field"] else "pk"
                        )
                        lookup_url_kwarg = (
                            drf_object_access["lookup_url_kwarg"][0]
                            if drf_object_access["lookup_url_kwarg"] else None
                        )
                        lookup_parameter = lookup_url_kwarg or lookup_field
                        if lookup_parameter in method_record.get("route_parameters", []):
                            matched_parameters = sorted({
                                *matched_parameters,
                                lookup_parameter,
                            })
                            lookup_binding = {
                                "source": "drf_generic_get_object_default",
                                "lookup_field": lookup_field,
                                "lookup_url_kwarg": lookup_url_kwarg or "",
                                "route_parameter": lookup_parameter,
                                "resolution": "static_framework_default",
                            }
                    chain: dict[str, object] = {
                        "method": method_name,
                        "method_line": method_record.get("line"),
                        "method_column": method_record.get("column"),
                        "action": action_record,
                        "route_patterns": sorted(set(matched_routes)),
                        "route_parameters": method_record.get("route_parameters", []),
                        "object_lookup_methods": method_record.get(
                            "object_lookup_methods", []
                        ),
                        "object_lookup_expressions": method_record.get(
                            "object_lookup_expressions", []
                        ),
                        "matched_route_parameters": matched_parameters,
                        "lookup_binding": lookup_binding,
                        "serializer": {
                            "reference": serializer_reference,
                            "resolution": (
                                serializer_record.get("resolution")
                                if serializer_record else (
                                    "not_declared" if serializer_reference is None
                                    else "external_or_unresolved"
                                )
                            ),
                            "relation_fields": relation_fields,
                            "writable_relation_fields": writable_relation_fields,
                        },
                        "permissions": permission_records,
                        "principal_owner_relations": principal_owner_relations,
                        "queryset_owner_relations": queryset_owner_relations,
                        "resolution": (
                            "static_context_linked"
                            if has_lookup and matched_parameters
                            else "insufficient_evidence"
                        ),
                        "coverage_gaps": [],
                    }
                    if not has_lookup:
                        chain["coverage_gaps"].append("no_object_lookup_detected")
                    if (
                        has_lookup
                        and not principal_owner_relations
                        and not queryset_owner_relations
                    ):
                        chain["coverage_gaps"].append(
                            "no_local_principal_to_owner_relation_detected"
                        )
                    if not matched_parameters:
                        chain["coverage_gaps"].append(
                            "lookup_not_statically_linked_to_route_parameter"
                        )
                    if serializer_reference is None:
                        chain["coverage_gaps"].append("serializer_not_declared")
                    elif serializer_record is None:
                        chain["coverage_gaps"].append(
                            "serializer_definition_external_or_unresolved"
                        )
                    if not permission_records:
                        chain["coverage_gaps"].append("permission_classes_not_declared")
                    if unresolved:
                        chain["coverage_gaps"].append(
                            "one_or_more_security_dependencies_unresolved"
                        )
                    if any(
                        record.get("has_object_permission") is False
                        for record in permission_records
                    ):
                        chain["coverage_gaps"].append(
                            "declared_permission_has_no_local_object_permission_method"
                        )
                    if not any(
                        record.get("has_object_permission") is True
                        for record in permission_records
                    ):
                        chain["coverage_gaps"].append(
                            "no_local_object_permission_implementation_detected"
                        )
                    access_chains.append(chain)
                if access_chains:
                    finding.raw["drf_object_access_chain"] = access_chains
            normalized_object_access = {
                key: sorted(set(values))
                for key, values in object_access.items()
                if values
            }
            if normalized_object_access:
                finding.raw["django_object_access_context"] = normalized_object_access
            normalized_controls = {
                key: sorted(set(values))
                for key, values in security_controls.items()
                if values
            }
            if normalized_controls:
                finding.raw["django_security_context"] = normalized_controls
    if unresolved_includes:
        for finding in findings:
            finding.raw.setdefault(
                "django_unresolved_include_prefixes", sorted(set(unresolved_includes))
            )



def _drf_object_access_review_findings(
    tree: ast.Module,
    aliases: dict[str, str],
    filename: str,
    findings: list[Finding],
) -> list[Finding]:
    """Emit low-confidence review observations for route-bound DRF object lookups."""
    routes, _ = _django_route_map(tree, aliases)
    if not routes:
        return []

    drf_base_names = {
        "APIView",
        "GenericAPIView",
        "ViewSet",
        "GenericViewSet",
        "ModelViewSet",
        "ReadOnlyModelViewSet",
    }
    existing_by_view: dict[str, tuple[list[dict[str, object]], dict[str, object]]] = {}
    for finding in findings:
        route_context = finding.raw.get("django_route_context")
        if not isinstance(route_context, dict):
            continue
        view_name = route_context.get("view")
        chains = finding.raw.get("drf_object_access_chain")
        if (
            isinstance(view_name, str)
            and isinstance(chains, list)
            and chains
        ):
            existing_by_view.setdefault(
                view_name,
                (
                    [item for item in chains if isinstance(item, dict)],
                    {
                        "django_route_context": route_context,
                        "drf_object_access_context": finding.raw.get(
                            "drf_object_access_context", {}
                        ),
                    },
                ),
            )

    observations: list[Finding] = []
    for view_definition in ast.walk(tree):
        if (
            not isinstance(view_definition, ast.ClassDef)
            or view_definition.name not in routes
        ):
            continue
        base_references = [_name(base, aliases) for base in view_definition.bases]
        if not any(
            reference.startswith("rest_framework.")
            and (
                reference.rsplit(".", 1)[-1] in drf_base_names
                or reference.rsplit(".", 1)[-1].endswith("ViewSet")
            )
            for reference in base_references
        ):
            continue

        existing = existing_by_view.get(view_definition.name)
        if existing is None:
            probe = Finding(
                source="aptt_source_analysis",
                finding_id=(
                    f"{filename}:{view_definition.lineno}:"
                    f"{view_definition.col_offset}:drf-context-probe"
                ),
                title="DRF route analysis context",
                description="Internal non-finding context used for source analysis.",
                severity="info",
                matched_at=filename,
                cwe_ids=[],
                raw={
                    "location": {
                        "file": filename,
                        "line": view_definition.lineno,
                        "column": view_definition.col_offset,
                    }
                },
            )
            _attach_django_route_context([probe], tree, aliases)
            chains = probe.raw.get("drf_object_access_chain", [])
            contexts = {
                "django_route_context": probe.raw.get("django_route_context", {}),
                "drf_object_access_context": probe.raw.get(
                    "drf_object_access_context", {}
                ),
            }
        else:
            chains, contexts = existing

        for chain in chains:
            coverage_gaps = chain.get("coverage_gaps", [])
            if (
                chain.get("resolution") != "static_context_linked"
                or not chain.get("object_lookup_methods")
                or not chain.get("matched_route_parameters")
                or "no_local_principal_to_owner_relation_detected"
                not in coverage_gaps
            ):
                continue
            method_name = str(chain.get("method") or "unknown")
            line = chain.get("method_line")
            column = chain.get("method_column")
            line = line if isinstance(line, int) else view_definition.lineno
            column = column if isinstance(column, int) else view_definition.col_offset
            observations.append(
                Finding(
                    source="aptt_source_analysis",
                    finding_id=(
                        f"{filename}:{line}:{column}:"
                        f"{method_name}:drf-object-access-review"
                    ),
                    title="DRF object-access ownership review required",
                    description=(
                        "A route-bound DRF object "
                        "lookup has no locally traceable principal-to-owner relation. "
                        "This is a low-confidence review candidate, not a vulnerability "
                        "verdict."
                    ),
                    severity="info",
                    matched_at=filename,
                    cwe_ids=[],
                    tags=[
                        "source-analysis",
                        "static-analysis",
                        "candidate",
                        "django",
                        "drf",
                        "object-access",
                    ],
                    raw={
                        "analysis_kind": "python_ast",
                        "location": {
                            "file": filename,
                            "line": line,
                            "column": column,
                        },
                        "confidence": "low",
                        "status": "proposed",
                        "framework_hints": ["django", "drf"],
                        "validation_guidance": (
                            "Compare access to a synthetic object under two distinct "
                            "test principals; changing an identifier alone is not "
                            "confirmation."
                        ),
                        "missing_evidence": [
                            "Confirm whether inherited or cross-module object permissions "
                            "enforce ownership.",
                            "Trace queryset scoping, tenant boundaries and service-layer "
                            "authorization.",
                            "Compare the same synthetic object under two distinct test "
                            "principals and record response/state differences.",
                        ],
                        "alternative_explanations": [
                            "A global permission class, middleware or service layer may "
                            "enforce object ownership outside this module.",
                            "An inherited mixin or base ViewSet may provide the missing "
                            "control.",
                            "The resource may intentionally be shared across principals "
                            "or tenants.",
                        ],
                        **contexts,
                        "drf_object_access_chain": [chain],
                    },
                )
            )
    return observations


def _dedupe(items: list[Finding]) -> list[Finding]:
    unique: dict[str, Finding] = {}
    for item in items:
        unique[item.finding_id or str(len(unique))] = item
    return list(unique.values())


def analyze_python_source(text: str, filename: str = "source.py") -> list[Finding]:
    """Parse Python AST and perform conservative bounded source-to-sink checks."""
    try:
        tree = ast.parse(text, filename=filename)
    except (SyntaxError, ValueError) as exc:
        raise ScanParseError(f"Unable to parse Python source {filename}: {exc}") from exc

    aliases = _import_aliases(tree)
    function_nodes = {
        node.name: node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    function_names = set(function_nodes)
    parameter_indexes = {
        name: {
            parameter.arg: index
            for index, parameter in enumerate(
                node.args.posonlyargs + node.args.args + node.args.kwonlyargs
            )
        }
        for name, node in function_nodes.items()
    }
    tainted_parameters: dict[str, set[int]] = {name: set() for name in function_names}
    tainted_returns: set[str] = set()
    findings: list[Finding] = []

    # Iterate bounded summaries until no new parameter/return facts are discovered.
    # This supports simple same-module helper chains without importing or executing code.
    for _ in range(max(1, len(function_names) + 1)):
        flow = _FlowAnalyzer(filename, tainted_parameters, tainted_returns, aliases)
        flow.visit_block(tree.body)
        findings.extend(flow.findings)
        changed = False
        new_returns = flow.return_is_tainted - tainted_returns
        if new_returns:
            tainted_returns.update(new_returns)
            changed = True
        for callee, index in flow.tainted_calls:
            function_name, separator, keyword_name = callee.partition("::")
            if separator:
                index = parameter_indexes.get(function_name, {}).get(keyword_name, -1)
                callee = function_name
            if (
                callee in tainted_parameters
                and index >= 0
                and index not in tainted_parameters[callee]
            ):
                tainted_parameters[callee].add(index)
                changed = True
        if not changed:
            break

    # Final pass uses the complete summaries so sink locations are emitted consistently.
    flow = _FlowAnalyzer(filename, tainted_parameters, tainted_returns, aliases)
    flow.visit_block(tree.body)
    findings.extend(flow.findings)

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            has_csrf_exempt = False
            for decorator in node.decorator_list:
                direct = _name(decorator, aliases).endswith("csrf_exempt")
                wrapped = (
                    isinstance(decorator, ast.Call)
                    and _name(decorator.func, aliases).endswith("method_decorator")
                    and any(
                        _name(child, aliases).endswith("csrf_exempt")
                        for child in ast.walk(decorator)
                        if isinstance(child, (ast.Name, ast.Attribute))
                    )
                )
                has_csrf_exempt = has_csrf_exempt or direct or wrapped
            if has_csrf_exempt:
                findings.append(_finding(
                    "CWE-352", filename, node.lineno, node.col_offset,
                    "Django view or class-based view disables CSRF protection.",
                ))
        if isinstance(node, ast.Call):
            name = _name(node.func, aliases)
            if name in {"pickle.load", "pickle.loads", "dill.load", "dill.loads"}:
                findings.append(_finding("CWE-502", filename, node.lineno, node.col_offset,
                                         f"Object deserialization via {name}() detected."))
            if name == "yaml.load":
                safe = any(
                    item.arg == "Loader" and _name(item.value, aliases).endswith("SafeLoader")
                    for item in node.keywords
                )
                if not safe:
                    findings.append(_finding("CWE-502", filename, node.lineno, node.col_offset,
                                             "yaml.load() has no explicit SafeLoader."))
            if name in {"xml.etree.ElementTree.parse", "xml.etree.ElementTree.fromstring",
                        "lxml.etree.parse", "lxml.etree.fromstring"}:
                findings.append(_finding("CWE-611", filename, node.lineno, node.col_offset,
                                         f"XML parser call {name}() requires hardening review."))
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            value = node.value
            for target in targets:
                if not isinstance(target, ast.Name):
                    continue
                key = target.id.upper()
                if key in {"SECRET_KEY", "API_KEY", "ACCESS_TOKEN", "PASSWORD", "PRIVATE_KEY"} \
                        and isinstance(value, ast.Constant) and isinstance(value.value, str) \
                        and value.value.strip():
                    findings.append(_finding("CWE-798", filename, node.lineno, node.col_offset,
                                             f"{target.id} is assigned a literal (redacted).",
                    ))
                if key == "DEBUG" and isinstance(value, ast.Constant) and value.value is True:
                    findings.append(_finding("CWE-16", filename, node.lineno, node.col_offset,
                                             "DEBUG is explicitly enabled."))
                if key in {"SESSION_COOKIE_SECURE", "CSRF_COOKIE_SECURE"} \
                        and isinstance(value, ast.Constant) and value.value is False:
                    findings.append(_finding("CWE-614", filename, node.lineno, node.col_offset,
                                             f"{key}=False disables the cookie Secure attribute."))
                if key == "ALLOWED_HOSTS" and isinstance(value, (ast.List, ast.Tuple)) \
                        and any(
                            isinstance(item, ast.Constant) and item.value == "*"
                            for item in value.elts
                        ):
                    findings.append(_finding("CWE-16", filename, node.lineno, node.col_offset,
                                             "ALLOWED_HOSTS contains a wildcard."))

    _attach_django_route_context(findings, tree, aliases)
    findings.extend(
        _drf_object_access_review_findings(tree, aliases, filename, findings)
    )
    return _dedupe(findings)


def analyze_configuration(text: str, filename: str = "config.env") -> list[Finding]:
    """Inspect common dotenv/INI/YAML-like key-value configuration without loading it."""
    findings: list[Finding] = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith(("#", ";")):
            continue
        match = re.match(
            r"(?i)\s*(SECRET_KEY|API_KEY|ACCESS_TOKEN|PASSWORD|PRIVATE_KEY)\s*[:=]\s*(.+)", line
        )
        if match:
            value = match.group(2).strip().strip("\"'")
            placeholders = {"$" + "{secret}", "$" + "{vault}", "changeme", "replace_me"}
            if value and value.lower() not in placeholders:
                findings.append(_finding("CWE-798", filename, number, 0,
                                         f"{match.group(1)} has a literal value (redacted)."))
        if re.match(r"(?i)^\s*DEBUG\s*[:=]\s*(true|1|yes)\s*(?:#.*)?$", line):
            findings.append(_finding("CWE-16", filename, number, 0, "Debug mode is enabled."))
        insecure_cookie = re.match(
            r"(?i)^\s*(SESSION_COOKIE_SECURE|CSRF_COOKIE_SECURE)\s*[:=]\s*(false|0|no)\s*(?:#.*)?$",
            line,
        )
        if insecure_cookie:
            findings.append(_finding("CWE-614", filename, number, 0,
                                     "Cookie Secure attribute is disabled."))
        if re.match(r"(?i)^\s*ALLOWED_HOSTS\s*[:=].*\*", line):
            findings.append(_finding("CWE-16", filename, number, 0,
                                     "Allowed-host configuration contains a wildcard."))
    return _dedupe(findings)


def parse_source_code(text: str, filename: str = "source.py") -> ParseResult:
    findings = (analyze_configuration(text, filename)
                if filename.lower().endswith((".env", ".ini", ".cfg", ".yaml", ".yml", ".toml"))
                else analyze_python_source(text, filename))
    return ParseResult(
        parser="source_code", services=[], findings=findings,
        warnings=(
            [] if findings else ["No supported source/configuration indicators were detected."]
        ),
    )
