import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCAN_SUFFIXES = {
    ".py",
    ".pyi",
    ".toml",
    ".yaml",
    ".yml",
    ".json",
    ".sh",
    ".bash",
    ".ps1",
    ".bat",
    ".cmd",
    ".js",
    ".ts",
}
EXCLUDED_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache", "build", "dist"}
SECRET_NAME = re.compile(r"(?i)(?:api[_-]?(?:token|key)|secret|password|credential)")
SECRET_ASSIGNMENT = re.compile(
    r"""(?i)\b(?:api[_-]?(?:token|key)|secret|password|credential)\s*[:=]\s*["'](?!CHANGE_ME)[^"']{12,}["']"""
)


class _UnsafeApiVisitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.module_aliases: dict[str, str] = {}
        self.call_aliases: dict[str, str] = {}
        self.findings: set[str] = set()
        self.used_b64decode = False
        self.used_dynamic_execution = False

    def _resolve(self, node: ast.expr) -> str:
        if isinstance(node, ast.Name):
            return self.call_aliases.get(node.id, self.module_aliases.get(node.id, node.id))
        if isinstance(node, ast.Attribute):
            return f"{self._resolve(node.value)}.{node.attr}"
        return ""

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            root = alias.name.split(".", 1)[0]
            bound = alias.asname or root
            self.module_aliases[bound] = alias.name
            if alias.name in {"pickle", "marshal", "shelve"}:
                self.findings.add(f"unsafe module import: {alias.name}")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        if module in {"pickle", "marshal", "shelve"}:
            self.findings.add(f"unsafe module import: {module}")
        for alias in node.names:
            bound = alias.asname or alias.name
            self.call_aliases[bound] = f"{module}.{alias.name}"
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        called = self._resolve(node.func)
        short_name = called.rsplit(".", 1)[-1]
        if called in {
            "eval",
            "exec",
            "compile",
            "__import__",
            "builtins.eval",
            "builtins.exec",
            "builtins.compile",
            "builtins.__import__",
        }:
            self.findings.add(f"dynamic execution API: {short_name}")
            self.used_dynamic_execution = True
        if called == "importlib.import_module":
            self.findings.add("dynamic import API")
        if called == "os.system":
            self.findings.add("operating-system command API")
        if called == "subprocess.Popen":
            self.findings.add("process-spawn API")
        if called in {
            "pickle.load",
            "pickle.loads",
            "marshal.load",
            "marshal.loads",
            "shelve.open",
            "yaml.load",
            "yaml.full_load",
            "yaml.unsafe_load",
            "tempfile.mktemp",
        }:
            self.findings.add(f"unsafe API: {called}")
        if called.endswith(".b64decode") or short_name == "b64decode":
            self.used_b64decode = True
        if any(
            keyword.arg == "shell"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in node.keywords
        ):
            self.findings.add("shell-enabled subprocess")
        if any(
            keyword.arg == "verify"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is False
            for keyword in node.keywords
        ):
            self.findings.add("TLS verification disabled")
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            if not node.value.value.startswith("CHANGE_ME"):
                for target in node.targets:
                    if isinstance(target, ast.Name) and SECRET_NAME.search(target.id):
                        self.findings.add(f"possible hard-coded secret: {target.id}")
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            if not node.value.value.startswith("CHANGE_ME") and isinstance(node.target, ast.Name):
                if SECRET_NAME.search(node.target.id):
                    self.findings.add(f"possible hard-coded secret: {node.target.id}")
        self.generic_visit(node)

    def finish(self) -> set[str]:
        if self.used_b64decode and self.used_dynamic_execution:
            self.findings.add("decoded payload reaches dynamic execution")
        return self.findings


def _source_files() -> list[Path]:
    roots = (ROOT / "packages", ROOT / "tests", ROOT / ".github")
    files = {ROOT / "pyproject.toml"}
    for root in roots:
        if not root.exists():
            continue
        for path in root.rglob("*"):
            if not path.is_file() or any(
                part in EXCLUDED_DIRS for part in path.relative_to(ROOT).parts
            ):
                continue
            if path.name == "Dockerfile" or path.suffix.lower() in SCAN_SUFFIXES:
                if path.name == ".env" or path.name.startswith(".env."):
                    continue
                if path.suffix.lower() in {".pem", ".key", ".crt"}:
                    continue
                files.add(path)
    return sorted(files)


def _python_findings(source: str, filename: str) -> set[str]:
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as error:
        return {f"syntax error: {error.msg}"}
    visitor = _UnsafeApiVisitor()
    visitor.visit(tree)
    return visitor.finish()


def test_repository_source_security_hygiene() -> None:
    files = _source_files()
    for path in files:
        content = path.read_text(encoding="utf-8", errors="replace")
        assert not SECRET_ASSIGNMENT.search(content), (
            f"possible hard-coded secret in {path.relative_to(ROOT)}"
        )
        if path.suffix.lower() in {".py", ".pyi"}:
            findings = _python_findings(content, str(path.relative_to(ROOT)))
            assert not findings, f"unsafe Python constructs in {path.relative_to(ROOT)}: {findings}"
        else:
            lowered = content.casefold()
            assert "shell=true" not in lowered, f"shell execution config in {path.relative_to(ROOT)}"
            assert "verify=false" not in lowered, f"TLS verification disabled in {path.relative_to(ROOT)}"

    source_code = "\n".join(
        path.read_text(encoding="utf-8", errors="replace")
        for path in files
        if path.suffix.lower() not in {".md"}
    )
    excluded_service_name = "telemetry" + "-" + "gateway"
    assert excluded_service_name not in source_code
    markdown_files = list(ROOT.rglob("*.md"))
    markdown_mentions = [
        path
        for path in markdown_files
        if excluded_service_name in path.read_text(encoding="utf-8", errors="replace")
    ]
    assert markdown_mentions == [ROOT / "docs" / "reverse-map.md"]


def test_python_hygiene_detects_aliased_execution_of_decoded_payload() -> None:
    source = (
        "import base64 as codec\n"
        "from builtins import exec as run\n"
        "payload = codec.b64decode('cGF5bG9hZA==')\n"
        "run(payload)\n"
    )
    findings = _python_findings(source, "synthetic_attack.py")
    assert "dynamic execution API: exec" in findings
    assert "decoded payload reaches dynamic execution" in findings
