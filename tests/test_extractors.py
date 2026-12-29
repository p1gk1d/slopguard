"""Unit tests for Python dependency extraction."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from slopguard.extractors.python_deps import PythonDependencyExtractor, parse_requirement_name


class TestPythonDependencyExtractor(unittest.TestCase):
    def test_parse_requirement_name(self) -> None:
        self.assertEqual(parse_requirement_name("requests>=2.31.0"), "requests")
        self.assertEqual(parse_requirement_name("uvicorn[standard]==0.30.0 # web"), "uvicorn")
        self.assertIsNone(parse_requirement_name("# pure comment"))
        self.assertIsNone(parse_requirement_name("-r other.txt"))
        self.assertIsNone(parse_requirement_name("git+https://github.com/org/repo.git"))

    def test_extract_requirements_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text(
                "\n".join(
                    [
                        "# Core dependencies",
                        "requests>=2.31",
                        "fake-ai-helper==0.0.1",
                        "-e .",
                    ]
                ),
                encoding="utf-8",
            )
            extractor = PythonDependencyExtractor()
            self.assertTrue(extractor.can_handle(req))
            deps = extractor.extract(req)
            names = [d.normalized_name for d in deps]
            self.assertEqual(names, ["requests", "fake-ai-helper"])

    def test_extract_pyproject_dependencies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pyproject = Path(tmp) / "pyproject.toml"
            pyproject.write_text(
                """
[project]
name = "demo"
version = "0.1.0"
dependencies = [
    "httpx>=0.27",
    "hallucinated_pkg>=1.0",
]
                """.strip(),
                encoding="utf-8",
            )
            extractor = PythonDependencyExtractor()
            deps = extractor.extract(pyproject)
            names = [d.normalized_name for d in deps]
            self.assertEqual(names, ["httpx", "hallucinated-pkg"])

    def test_extract_python_imports_filters_stdlib(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            py_file = Path(tmp) / "app.py"
            py_file.write_text(
                "\n".join(
                    [
                        "import os",
                        "import json",
                        "import yaml",
                        "from bs4 import BeautifulSoup",
                        "import totally_fake_ai_lib",
                    ]
                ),
                encoding="utf-8",
            )
            extractor = PythonDependencyExtractor(include_source_imports=True)
            deps = extractor.extract(py_file)
            names = sorted(d.normalized_name for d in deps)
            self.assertEqual(names, ["beautifulsoup4", "pyyaml", "totally-fake-ai-lib"])


if __name__ == "__main__":
    unittest.main()
