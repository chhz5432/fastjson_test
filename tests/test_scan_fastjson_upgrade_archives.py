from __future__ import annotations

import argparse
import importlib.util
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scan_fastjson_upgrade.py"
SPEC = importlib.util.spec_from_file_location("fastjson_upgrade_scanner_archives", SCRIPT)
assert SPEC and SPEC.loader
scanner = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = scanner
SPEC.loader.exec_module(scanner)


def write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def args(root: Path) -> argparse.Namespace:
    return argparse.Namespace(
        root=str(root), exclude=[], include_generated=False, scan_archives=True,
        follow_links=False, max_file_size=5 * 1024 * 1024,
        max_archive_entries=200000, context_lines=1,
    )


class FastjsonUpgradeArchiveTest(unittest.TestCase):
    def test_compat_jar_old_namespace_is_not_mislabeled_as_v1(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write(root / "pom.xml", "<project/>")
            jar = root / "fastjson-2.0.62.jar"
            with zipfile.ZipFile(jar, "w") as archive:
                archive.writestr("com/alibaba/fastjson/JSON.class", b"class")
                archive.writestr(
                    "META-INF/maven/com.alibaba/fastjson/pom.properties",
                    "groupId=com.alibaba\nartifactId=fastjson\nversion=2.0.62\n",
                )

            result = scanner.scan_tree(args(root))
            project = result.projects[0]
            self.assertEqual("COMPAT2", project.dependency_state)
            self.assertFalse(project.dependency_versions)
            self.assertIn("2.0.62", project.compat_versions)
            self.assertTrue(any(f.rule_id == "FJ-DEP-001C" for f in result.findings))

    def test_archive_scan_enters_target_without_generated_source_flag(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write(root / "pom.xml", "<project/>")
            jar = root / "target/app.jar"
            jar.parent.mkdir(parents=True)
            with zipfile.ZipFile(jar, "w") as archive:
                archive.writestr("com/acme/UsesJson.class", b"xxcom/alibaba/fastjson/JSONxx")

            result = scanner.scan_tree(args(root))
            self.assertTrue(any(f.relative_path == "target/app.jar" for f in result.findings))
            self.assertIn("<archive旧namespace版本未解析>", result.projects[0].unresolved_legacy_versions)

    def test_archive_evidence_participates_in_mixed_state_before_aggregate_finding(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write(
                root / "pom.xml",
                "<project><dependencies><dependency><groupId>com.alibaba.fastjson2</groupId>"
                "<artifactId>fastjson2</artifactId><version>2.0.62</version>"
                "</dependency></dependencies></project>",
            )
            jar = root / "target/app.jar"
            jar.parent.mkdir(parents=True)
            with zipfile.ZipFile(jar, "w") as archive:
                archive.writestr("BOOT-INF/lib/fastjson-1.2.83.jar", b"")

            result = scanner.scan_tree(args(root))
            self.assertEqual("MIXED", result.projects[0].dependency_state)
            self.assertTrue(any(f.rule_id == "FJ-DEP-002" for f in result.findings))


if __name__ == "__main__":
    unittest.main()
