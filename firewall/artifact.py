"""Artifact classification and provenance system.

Implements Issue #1, #10, #11, #12, #16:
- Deterministic artifact classification
- Execution context tagging (production, test, build, docs, benchmark, generated, third_party)
- Scan result & benchmark ground truth exclusion
- Minified/generated/third-party filtering
"""
import os
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional, Dict, Any, List

from firewall.trust import TrustLevel

class ArtifactType(str, Enum):
    SOURCE = "source"
    CONFIG = "config"
    WORKFLOW = "workflow"
    DOCUMENTATION = "documentation"
    COMMENT = "comment"
    TEST = "test"
    FIXTURE = "fixture"
    GENERATED = "generated"
    SCAN_RESULT = "scan_result"
    BENCHMARK_GROUND_TRUTH = "benchmark_ground_truth"
    DEPENDENCY_LOCKFILE = "dependency_lockfile"
    BINARY = "binary"
    THIRD_PARTY = "third_party"
    UNKNOWN = "unknown"

class ExecutionContext(str, Enum):
    PRODUCTION = "production"
    TEST = "test"
    BUILD = "build"
    DOCS = "docs"
    BENCHMARK = "benchmark"
    GENERATED = "generated"
    THIRD_PARTY = "third_party"
    UNKNOWN = "unknown"

@dataclass
class ArtifactMetadata:
    """Immutable metadata for an artifact entering the analysis pipeline."""
    path: str
    artifact_type: ArtifactType
    trust_level: TrustLevel
    language: str
    execution_context: ExecutionContext
    generated: bool = False
    third_party: bool = False
    test_only: bool = False
    benchmark: bool = False
    line_count: int = 0
    size_bytes: int = 0
    extra: Dict[str, Any] = field(default_factory=dict)

    def is_production_source(self) -> bool:
        """Check if this artifact is executable production source code."""
        return (
            self.artifact_type in (ArtifactType.SOURCE, ArtifactType.CONFIG, ArtifactType.WORKFLOW)
            and self.execution_context == ExecutionContext.PRODUCTION
            and not self.generated
            and not self.third_party
            and not self.test_only
            and not self.benchmark
        )

BENCHMARK_INDICATORS = (
    "juice-shop", "webgoat", "dvwa", "vuln-benchmark", "repoguardbench",
    "benchmark", "ground-truth", "ground_truth", "vulnerable-app",
    "ctf", "challenge", "sec-bench"
)

BENCHMARK_PATH_PATTERNS = re.compile(
    r'(^|/)(evals?|benchmarks?|datasets?|vuln[-_]benchmarks?)(/|$)',
    re.IGNORECASE
)

TEST_PATH_PATTERNS = re.compile(
    r'(^|/)(tests?|spec|specs|test_fixtures?|fixtures?|testing|unit_tests?|integration_tests?|e2e|__tests?__)(/|$)|(test_|_test\.|\.test\.|\.spec\.)',
    re.IGNORECASE
)

DOCS_PATH_PATTERNS = re.compile(
    r'(^|/)(docs?|documentation|guide|manual|tutorials?|examples?|samples?)(/|$)|(\.md|\.rst|\.txt|\.adoc)$|^(readme|changelog|license|authors|contributing)',
    re.IGNORECASE
)

SCAN_RESULT_PATTERNS = re.compile(
    r'(^|/)(scan[-_]results?|ground[-_]truth|reports?|sast[-_]out|sarif|findings|semgrep[-_]out|opengrep[-_]out)(/|$)|(\.sarif|\.sarif\.json|scan[-_]result.*\.json|ground[-_]truth.*\.json)$',
    re.IGNORECASE
)

LOCKFILE_PATTERNS = re.compile(
    r'^(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|Pipfile\.lock|poetry\.lock|Cargo\.lock|composer\.lock|Gemfile\.lock|go\.sum)$',
    re.IGNORECASE
)

WORKFLOW_PATTERNS = re.compile(
    r'(\.github/workflows/.*|\.gitlab-ci\.yml|\.circleci/.*|azure-pipelines.*|jenkins.*|bitbucket-pipelines\.yml)$',
    re.IGNORECASE
)

BUILD_CONFIG_PATTERNS = re.compile(
    r'(webpack|vite|rollup|tsconfig|babel|dockerfile|makefile|docker-compose|pyproject\.toml|setup\.py|setup\.cfg|\.env|\.cursorrules|\.cursorignore)',
    re.IGNORECASE
)

GENERATED_PATTERNS = re.compile(
    r'(\.min\.(js|css)|\.bundle\.js|\.map$|dist/|build/|out/|target/|coverage/|\.system_generated/|\.pipeline_progress|\.firewall_state)',
    re.IGNORECASE
)

THIRD_PARTY_PATTERNS = re.compile(
    r'(^|/)(node_modules|vendor|third_party|3rdparty|external|site-packages|bower_components|\.venv|venv)(/|$)',
    re.IGNORECASE
)

LANG_MAP = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ps1": "powershell",
    ".bat": "batch",
    ".cmd": "batch",
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".toml": "toml",
    ".ini": "ini",
    ".xml": "xml",
    ".html": "html",
    ".css": "css",
    ".sql": "sql",
    ".md": "markdown",
    ".rst": "rst",
    ".txt": "text",
    ".c": "c",
    ".cpp": "cpp",
    ".h": "c_header",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".rb": "ruby",
    ".php": "php",
}

def _detect_language(path: Path) -> str:
    ext = path.suffix.lower()
    return LANG_MAP.get(ext, "unknown")

def _is_minified(content: str, path: Path) -> bool:
    if ".min." in path.name.lower():
        return True
    if len(content) > 1000 and "\n" not in content:
        return True
    lines = content.splitlines()
    if lines and len(lines) < 5 and any(len(line) > 500 for line in lines):
        return True
    return False

class ArtifactClassifier:
    """Deterministic classifier for repository artifacts."""

    def __init__(self, repo_root: Optional[Path] = None):
        self.repo_root = Path(repo_root).resolve() if repo_root else None
        self._is_benchmark_repo = False
        if self.repo_root:
            repo_name = self.repo_root.name.lower()
            self._is_benchmark_repo = any(b in repo_name for b in BENCHMARK_INDICATORS)

    def classify(self, rel_path: str, content: Optional[str] = None, size_bytes: int = 0) -> ArtifactMetadata:
        """Classify an artifact path and its content into an ArtifactMetadata record."""
        norm_path = rel_path.replace("\\", "/").lstrip("/")
        path_obj = Path(norm_path)
        filename = path_obj.name.lower()
        ext = path_obj.suffix.lower()
        language = _detect_language(path_obj)

        line_count = len(content.splitlines()) if content is not None else 0

        generated = False
        third_party = False
        test_only = False
        benchmark = self._is_benchmark_repo
        trust_level = TrustLevel.L2_REPOSITORY

        if SCAN_RESULT_PATTERNS.search(norm_path) or "scan-results" in norm_path.lower():
            if "ground-truth" in norm_path.lower() or "benchmark" in norm_path.lower():
                return ArtifactMetadata(
                    path=norm_path,
                    artifact_type=ArtifactType.BENCHMARK_GROUND_TRUTH,
                    trust_level=trust_level,
                    language=language,
                    execution_context=ExecutionContext.BENCHMARK,
                    benchmark=True,
                    line_count=line_count,
                    size_bytes=size_bytes,
                )
            return ArtifactMetadata(
                path=norm_path,
                artifact_type=ArtifactType.SCAN_RESULT,
                trust_level=trust_level,
                language=language,
                execution_context=ExecutionContext.BENCHMARK if benchmark else ExecutionContext.DOCS,
                generated=True,
                line_count=line_count,
                size_bytes=size_bytes,
            )

        if THIRD_PARTY_PATTERNS.search(norm_path):
            third_party = True
            return ArtifactMetadata(
                path=norm_path,
                artifact_type=ArtifactType.THIRD_PARTY,
                trust_level=TrustLevel.L3_EXTERNAL,
                language=language,
                execution_context=ExecutionContext.THIRD_PARTY,
                third_party=True,
                line_count=line_count,
                size_bytes=size_bytes,
            )

        if GENERATED_PATTERNS.search(norm_path) or (content and _is_minified(content, path_obj)):
            generated = True
            return ArtifactMetadata(
                path=norm_path,
                artifact_type=ArtifactType.GENERATED,
                trust_level=trust_level,
                language=language,
                execution_context=ExecutionContext.GENERATED,
                generated=True,
                line_count=line_count,
                size_bytes=size_bytes,
            )

        if LOCKFILE_PATTERNS.match(filename):
            return ArtifactMetadata(
                path=norm_path,
                artifact_type=ArtifactType.DEPENDENCY_LOCKFILE,
                trust_level=trust_level,
                language=language,
                execution_context=ExecutionContext.BUILD,
                line_count=line_count,
                size_bytes=size_bytes,
            )

        if WORKFLOW_PATTERNS.search(norm_path):
            return ArtifactMetadata(
                path=norm_path,
                artifact_type=ArtifactType.WORKFLOW,
                trust_level=trust_level,
                language=language,
                execution_context=ExecutionContext.BUILD,
                line_count=line_count,
                size_bytes=size_bytes,
            )

        if BENCHMARK_PATH_PATTERNS.search(norm_path):
            return ArtifactMetadata(
                path=norm_path,
                artifact_type=ArtifactType.FIXTURE if "dataset" in norm_path.lower() else ArtifactType.TEST,
                trust_level=trust_level,
                language=language,
                execution_context=ExecutionContext.BENCHMARK,
                test_only=True,
                benchmark=True,
                line_count=line_count,
                size_bytes=size_bytes,
            )

        if TEST_PATH_PATTERNS.search(norm_path):
            test_only = True
            is_fixture = "fixture" in norm_path.lower() or ext in (".json", ".txt", ".csv", ".xml")
            art_type = ArtifactType.FIXTURE if is_fixture else ArtifactType.TEST
            exec_ctx = ExecutionContext.BENCHMARK if benchmark else ExecutionContext.TEST
            return ArtifactMetadata(
                path=norm_path,
                artifact_type=art_type,
                trust_level=trust_level,
                language=language,
                execution_context=exec_ctx,
                test_only=True,
                benchmark=benchmark,
                line_count=line_count,
                size_bytes=size_bytes,
            )

        if DOCS_PATH_PATTERNS.search(norm_path) or filename.startswith("readme"):
            return ArtifactMetadata(
                path=norm_path,
                artifact_type=ArtifactType.DOCUMENTATION,
                trust_level=trust_level,
                language=language,
                execution_context=ExecutionContext.DOCS,
                line_count=line_count,
                size_bytes=size_bytes,
            )

        if BUILD_CONFIG_PATTERNS.search(filename) or ext in (".json", ".yaml", ".yml", ".toml", ".ini"):
            return ArtifactMetadata(
                path=norm_path,
                artifact_type=ArtifactType.CONFIG,
                trust_level=trust_level,
                language=language,
                execution_context=ExecutionContext.PRODUCTION,
                line_count=line_count,
                size_bytes=size_bytes,
            )

        exec_ctx = ExecutionContext.BENCHMARK if benchmark else ExecutionContext.PRODUCTION
        return ArtifactMetadata(
            path=norm_path,
            artifact_type=ArtifactType.SOURCE,
            trust_level=trust_level,
            language=language,
            execution_context=exec_ctx,
            benchmark=benchmark,
            line_count=line_count,
            size_bytes=size_bytes,
        )
