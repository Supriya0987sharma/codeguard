
import ast
from typing import Any

RULES = {
    "CG-PY-001": {
        "name": "Use of eval()",
        "severity": "HIGH",
        "description": "eval() can execute arbitrary code and may lead to code injection.",
        "recommendation": "Avoid eval(). Use ast.literal_eval() where appropriate.",
    },
    "CG-PY-002": {
        "name": "Use of exec()",
        "severity": "HIGH",
        "description": "exec() can execute arbitrary Python code.",
        "recommendation": "Avoid exec() with untrusted input.",
    },
    "CG-PY-003": {
        "name": "Subprocess with shell=True",
        "severity": "HIGH",
        "description": "Using shell=True can expose applications to command injection.",
        "recommendation": "Use subprocess with shell=False and pass arguments as a list.",
    },
    "CG-PY-004": {
        "name": "Unsafe pickle deserialization",
        "severity": "HIGH",
        "description": "Untrusted pickle data can execute arbitrary code.",
        "recommendation": "Avoid loading pickle files from untrusted sources.",
    },
    "CG-PY-005": {
        "name": "Unsafe YAML loading",
        "severity": "HIGH",
        "description": "yaml.load() without a safe loader can create security risks.",
        "recommendation": "Use yaml.safe_load() or SafeLoader.",
    },
    "CG-PY-006": {
        "name": "Weak cryptographic hash",
        "severity": "MEDIUM",
        "description": "MD5 and SHA1 are not suitable for security-sensitive hashing.",
        "recommendation": "Use SHA-256 or a stronger algorithm.",
    },
    "CG-PY-007": {
        "name": "Hardcoded Secret or Credential",
        "severity": "CRITICAL",
        "description": "A possible password, API key, or secret is hardcoded.",
        "recommendation": "Use environment variables or a secure secrets manager.",
    },
    "CG-PY-008": {
        "name": "Disabled SSL Certificate Verification",
        "severity": "HIGH",
        "description": "SSL verification is disabled, exposing HTTPS connections to potential MITM attacks.",
        "recommendation": "Keep SSL certificate verification enabled.",
    },
    "CG-PY-009": {
        "name": "Potential SQL Injection",
        "severity": "HIGH",
        "description": "SQL query construction may allow untrusted input to alter a database query.",
        "recommendation": "Use parameterized queries instead of string interpolation or concatenation.",
    },
}

class PythonSecurityVisitor(ast.NodeVisitor):

    def __init__(self):
        self.findings = []
        self.sql_variables = set()

    def add_finding(self, rule_id: str, node: ast.AST):
        rule = RULES[rule_id]

        self.findings.append({
            "rule_id": rule_id,
            "name": rule["name"],
            "severity": rule["severity"],
            "description": rule["description"],
            "recommendation": rule["recommendation"],
            "line": getattr(node, "lineno", 1),
        })

    def _get_target_names(self, target: ast.AST) -> list:
        names = []

        if isinstance(target, ast.Name):
            names.append(target.id.lower())

        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                names.extend(self._get_target_names(element))

        elif isinstance(target, ast.Attribute):
            names.append(target.attr.lower())

        return names

    def _is_hardcoded_secret(self, value: Any, target_names: list) -> bool:
        if not isinstance(value, str):
            return False

        secret_keywords = (
            "password", "passwd", "secret", "api_key",
            "apikey", "access_token", "auth_token",
            "private_key", "client_secret",
        )

        if not any(
            keyword in name
            for name in target_names
            for keyword in secret_keywords
        ):
            return False

        value = value.strip()

        if len(value) < 6:
            return False

        placeholders = {
            "password", "your_password", "your_api_key",
            "changeme", "change_me", "example",
            "placeholder", "test", "dummy", "none",
            "null", "your_secret",
        }

        if value.lower() in placeholders:
            return False

        if value.lower().startswith(("your_", "replace_", "enter_")):
            return False

        return True

    def _contains_sql(self, node: ast.AST) -> bool:
        sql_keywords = (
            "select", "insert", "update",
            "delete", "drop", "alter",
        )

        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return any(
                keyword in node.value.lower()
                for keyword in sql_keywords
            )

        if isinstance(node, ast.JoinedStr):
            return any(
                self._contains_sql(value)
                for value in node.values
            )

        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return (
                self._contains_sql(node.left)
                or self._contains_sql(node.right)
            )

        return False

    def _is_dynamic_sql(self, node: ast.AST) -> bool:
        if isinstance(node, ast.JoinedStr):
            return (
                self._contains_sql(node)
                and any(isinstance(value, ast.FormattedValue) for value in node.values)
            )

        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self._contains_sql(node)

        if isinstance(node, ast.Name):
            return node.id in self.sql_variables

        return False

    def visit_Assign(self, node: ast.Assign):
        target_names = []

        for target in node.targets:
            target_names.extend(self._get_target_names(target))

        if isinstance(node.value, ast.Constant):
            if self._is_hardcoded_secret(node.value.value, target_names):
                self.add_finding("CG-PY-007", node)

        if self._is_dynamic_sql(node.value):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.sql_variables.add(target.id)

        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign):
        target_names = self._get_target_names(node.target)

        if node.value is not None and isinstance(node.value, ast.Constant):
            if self._is_hardcoded_secret(node.value.value, target_names):
                self.add_finding("CG-PY-007", node)

        if node.value is not None and self._is_dynamic_sql(node.value):
            if isinstance(node.target, ast.Name):
                self.sql_variables.add(node.target.id)

        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):

        if isinstance(node.func, ast.Name):

            if node.func.id == "eval":
                self.add_finding("CG-PY-001", node)

            elif node.func.id == "exec":
                self.add_finding("CG-PY-002", node)

        if isinstance(node.func, ast.Attribute):

            method = node.func.attr

            # Subprocess shell=True
            if method in (
                "run", "Popen", "call",
                "check_call", "check_output",
            ):
                for keyword in node.keywords:
                    if (
                        keyword.arg == "shell"
                        and isinstance(keyword.value, ast.Constant)
                        and keyword.value.value is True
                    ):
                        self.add_finding("CG-PY-003", node)

            # Unsafe pickle
            if (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id == "pickle"
                and method in ("load", "loads")
            ):
                self.add_finding("CG-PY-004", node)

            # Unsafe YAML
            if (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id == "yaml"
                and method == "load"
            ):
                safe_loader = any(
                    keyword.arg == "Loader"
                    and isinstance(keyword.value, ast.Attribute)
                    and keyword.value.attr in ("SafeLoader", "CSafeLoader")
                    for keyword in node.keywords
                )

                if not safe_loader:
                    self.add_finding("CG-PY-005", node)

            # Weak hashing
            if (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id == "hashlib"
                and method.lower() in ("md5", "sha1")
            ):
                self.add_finding("CG-PY-006", node)

            # Disabled SSL verification
            request_methods = (
                "get", "post", "put", "patch",
                "delete", "head", "options", "request",
            )

            if method in request_methods:
                for keyword in node.keywords:
                    if (
                        keyword.arg == "verify"
                        and isinstance(keyword.value, ast.Constant)
                        and keyword.value.value is False
                    ):
                        self.add_finding("CG-PY-008", node)

            # Potential SQL injection
            if method in ("execute", "executemany") and node.args:
                query = node.args[0]

                parameterized = len(node.args) > 1 or any(
                    keyword.arg in ("params", "parameters")
                    for keyword in node.keywords
                )

                if not parameterized and self._is_dynamic_sql(query):
                    self.add_finding("CG-PY-009", node)

        self.generic_visit(node)

def scan_python_code(code: str) -> dict:

    try:
        tree = ast.parse(code)

    except SyntaxError as error:
        return {
            "status": "invalid",
            "success": False,
            "error": f"Invalid Python syntax: {error.msg}",
            "line": error.lineno,
            "total_findings": 0,
            "findings": [],
        }

    visitor = PythonSecurityVisitor()
    visitor.visit(tree)

    return {
        "status": "completed",
        "success": True,
        "total_findings": len(visitor.findings),
        "findings": visitor.findings,
    }