from __future__ import annotations

import argparse
import csv
import importlib.util
import json
import re
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scan_fastjson_upgrade.py"
SPEC = importlib.util.spec_from_file_location("fastjson_upgrade_scanner_output_edges", SCRIPT)
assert SPEC and SPEC.loader
scanner = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = scanner
SPEC.loader.exec_module(scanner)


def write(path: Path, content: str, encoding: str = "utf-8") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding=encoding)


def legacy_pom() -> str:
    return (
        "<project><dependencies><dependency>"
        "<groupId>com.alibaba</groupId><artifactId>fastjson</artifactId>"
        "<version>1.2.83</version>"
        "</dependency></dependencies></project>"
    )


def scan_args(root: Path, **overrides: object) -> argparse.Namespace:
    values: dict[str, object] = {
        "root": str(root),
        "exclude": [],
        "include_generated": False,
        "scan_archives": False,
        "follow_links": False,
        "max_file_size": 5 * 1024 * 1024,
        "max_archive_entries": 200000,
        "context_lines": 1,
        # These fields are report provenance even though scan_tree does not
        # currently consume all of them.
        "fail_on": "P0",
        "formats": ["xlsx", "csv", "json"],
        "output_dir": str(root.parent / "reports"),
    }
    values.update(overrides)
    return argparse.Namespace(**values)


def make_legacy_project(root: Path, source: str, *, filename: str = "UseFastjson.java") -> Path:
    service = root / "service-a"
    write(service / "pom.xml", legacy_pom())
    source_path = service / "src/main/java/com/acme" / filename
    write(source_path, source)
    return source_path


def make_finding(**overrides: object):
    values: dict[str, object] = {
        "finding_id": "FJ-EDGE-0001",
        "priority": "P0",
        "rule_id": "FJ-API-001",
        "category": "=CATEGORY",
        "confidence": "HIGH",
        "migration_route": "两者",
        "project": "=PROJECT",
        "module": "+MODULE",
        "dependency_state": "V1",
        "relative_path": "\t=relative.java",
        "absolute_path": str(Path.cwd() / "=absolute.java"),
        "file_type": "java",
        "source_set": "main",
        "package_name": "@package",
        "class_name": "-ClassName",
        "method_name": " =method()",
        "symbol_confidence": "HIGH",
        "start_line": 1,
        "end_line": 1,
        "start_column": 1,
        "end_column": 4,
        "matched_content": "=MATCH\x0b",
        "code_line": "\t=HYPERLINK(\"https://invalid.example\")\x0c",
        "code_context": "\r=cmd|' /C calc'!A0\x1f",
        "match_basis": "+external evidence",
        "concern": "@risk",
        "fix_compat": "=compat",
        "fix_native": "-native",
        "test_suggestion": "+test",
        "file_sha256": "0" * 64,
        "evidence_fingerprint": "1" * 64,
        "encoding": "utf-8",
        "encoding_warning": "=warning",
    }
    values.update(overrides)
    return scanner.Finding(**values)


class FastjsonUpgradeScannerOutputEdgeTest(unittest.TestCase):
    def test_utf32_source_is_decoded_and_scanned(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            service = root / "service-a"
            write(service / "pom.xml", legacy_pom())
            source = (
                "package com.acme;\n"
                "import com.alibaba.fastjson.JSON;\n"
                "class Utf32Use { Object read(String text) { "
                "return JSON.parseObject(text); } }\n"
            )
            path = service / "src/main/java/com/acme/Utf32Use.java"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(source.encode("utf-32"))

            result = scanner.scan_tree(scan_args(root))

            matching = [
                finding
                for finding in result.findings
                if finding.relative_path.endswith("Utf32Use.java")
                and finding.rule_id == "FJ-API-003"
            ]
            self.assertTrue(matching, "UTF-32 源码必须被正确解码并扫描到 fastjson1 调用")
            self.assertTrue(
                all(finding.encoding.lower().startswith("utf-32") for finding in matching),
                "报告必须准确记录 UTF-32 编码，而不能误报为 UTF-16",
            )

    def test_bad_bom_becomes_issue_without_stopping_other_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            service = root / "service-a"
            write(service / "pom.xml", legacy_pom())
            bad = service / "src/main/java/com/acme/BadBom.java"
            bad.parent.mkdir(parents=True, exist_ok=True)
            bad.write_bytes(b"\xef\xbb\xbf\xff\xfe\xfa")
            write(
                service / "src/main/java/com/acme/Healthy.java",
                "import com.alibaba.fastjson.JSON; "
                "class Healthy { Object read(String s) { return JSON.parseObject(s); } }",
            )

            result = scanner.scan_tree(scan_args(root))

            self.assertTrue(
                any(f.relative_path.endswith("Healthy.java") for f in result.findings),
                "一个坏 BOM 文件不能阻止其余源码完成扫描",
            )
            self.assertFalse(result.complete)
            self.assertTrue(
                any(issue.severity == "ERROR" and "ENCOD" in issue.issue_type for issue in result.issues),
                "坏 BOM 必须形成可审计的编码错误",
            )

    def test_repeated_identical_calls_in_one_method_have_unique_finding_ids(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make_legacy_project(
                root,
                """package com.acme;
import com.alibaba.fastjson.JSON;
class DuplicateCalls {
    void parseTwice(String text) {
        JSON.parseObject(text);
        JSON.parseObject(text);
    }
}
""",
            )

            result = scanner.scan_tree(scan_args(root))
            calls = [
                finding
                for finding in result.findings
                if finding.rule_id == "FJ-API-003"
                and finding.class_name.endswith("DuplicateCalls")
                and "parseTwice" in finding.method_name
                and "JSON.parseObject" in finding.matched_content
            ]

            self.assertEqual(2, len(calls))
            self.assertEqual(
                len(calls),
                len({finding.finding_id for finding in calls}),
                "同一方法内相同文本的多个 occurrence 必须有唯一发现ID",
            )

    def test_output_directory_equal_to_root_is_rejected_or_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make_legacy_project(
                root,
                "import com.alibaba.fastjson.JSON; class App { "
                "Object read(String s) { return JSON.parseObject(s); } }",
            )
            report = root / "fastjson-upgrade-scan.json"
            report.write_text(
                json.dumps({"stale": "com.alibaba.fastjson.JSON.parseObject"}),
                encoding="utf-8",
            )

            exit_code = scanner.main(
                [str(root), "-o", str(root), "--formats", "json", "--fail-on", "none", "--quiet"]
            )

            if exit_code == 2:
                return  # Explicit rejection is a valid and safest contract.
            self.assertEqual(0, exit_code)
            payload = json.loads(report.read_text(encoding="utf-8"))
            self.assertFalse(
                any(
                    finding["relative_path"] == report.name
                    for finding in payload.get("findings", [])
                ),
                "允许报告写到扫描根时，旧报告文件必须被排除，不能自扫描制造命中",
            )

    def test_csv_and_json_carry_auditable_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make_legacy_project(
                root,
                "import com.alibaba.fastjson.JSON; class App { "
                "Object read(String s) { return JSON.parseObject(s); } }",
            )
            result = scanner.scan_tree(scan_args(root))
            csv_path = root.parent / f"{root.name}-findings.csv"
            json_path = root.parent / f"{root.name}-scan.json"
            try:
                scanner.write_csv_report(result, csv_path)
                scanner.write_json_report(result, json_path)

                payload = json.loads(json_path.read_text(encoding="utf-8"))
                for field in (
                    "schema_version",
                    "tool_version",
                    "ruleset_version",
                    "ruleset_sha256",
                    "script_sha256",
                    "scan_id",
                    "started_at",
                    "finished_at",
                    "root",
                    "complete",
                    "config",
                    "summary",
                ):
                    self.assertIn(field, payload)
                self.assertEqual(result.scan_id, payload["scan_id"])
                self.assertEqual(scanner.RULESET_VERSION, payload["ruleset_version"])

                with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
                    rows = list(csv.DictReader(handle))
                self.assertTrue(rows)
                for field in ("扫描ID", "工具版本", "规则版本", "规则SHA256"):
                    self.assertIn(field, rows[0], f"CSV 独立流转时缺少审计字段：{field}")
                self.assertEqual(result.scan_id, rows[0]["扫描ID"])
                self.assertEqual(scanner.TOOL_VERSION, rows[0]["工具版本"])
                self.assertEqual(scanner.RULESET_VERSION, rows[0]["规则版本"])
                self.assertEqual(scanner.ruleset_sha256(), rows[0]["规则SHA256"])
            finally:
                csv_path.unlink(missing_ok=True)
                json_path.unlink(missing_ok=True)

    @unittest.skipUnless(importlib.util.find_spec("openpyxl"), "需要 openpyxl 才能验证 XLSX 边界")
    def test_xlsx_all_sheets_are_formula_safe_and_xml_safe(self) -> None:
        from openpyxl import load_workbook

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "edge-report.xlsx"
            project = scanner.ProjectInfo(
                root=Path("=PROJECT_ROOT"),
                name="=PROJECT",
                module_name="+MODULE",
                build_tool="@BUILD",
                dependency_versions={"=1.2.83\x0b"},
                evidence=["=evidence\x0c"],
                files_scanned=1,
            )
            result = scanner.ScanResult(
                scan_id="=SCAN_ID",
                started_at="+START",
                finished_at="-FINISH",
                root="\t=ROOT\x0b",
                complete=False,
                config={"exclude": ["=EXCLUDE\x0c"]},
                projects=[project],
                findings=[make_finding()],
                issues=[scanner.ScanIssue("=ISSUE_PATH", "@TYPE", "\r=DETAIL\x1f", "ERROR")],
                skipped=Counter({"=SKIP\x0b": 1}),
            )

            scanner.write_xlsx_report(result, output, [])
            workbook = load_workbook(output, data_only=False)
            try:
                expected_sheets = {"总览", "问题明细", "规则说明", "扫描异常", "排除清单与说明"}
                self.assertTrue(expected_sheets.issubset(set(workbook.sheetnames)))
                overview = workbook["总览"]
                project_header = next(
                    cell
                    for row in overview.iter_rows()
                    for cell in row
                    if cell.value == "工程"
                )
                self.assertEqual(f"A{project_header.row + 1}", overview.freeze_panes)
                self.assertTrue(
                    overview.auto_filter.ref.startswith(f"A{project_header.row}:"),
                    "总览工程矩阵的筛选范围必须从真实表头开始",
                )
                formula_like = re.compile(r"^[\s\ufeff\u200b]*[=+\-@]")
                illegal_xml = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
                for worksheet in workbook.worksheets:
                    for row in worksheet.iter_rows():
                        for cell in row:
                            self.assertNotEqual(
                                "f",
                                cell.data_type,
                                f"{worksheet.title}!{cell.coordinate} 被写成 Excel 公式",
                            )
                            if isinstance(cell.value, str):
                                self.assertIsNone(
                                    formula_like.match(cell.value),
                                    f"{worksheet.title}!{cell.coordinate} 仍是公式型文本",
                                )
                                self.assertIsNone(
                                    illegal_xml.search(cell.value),
                                    f"{worksheet.title}!{cell.coordinate} 含 XLSX/XML 非法控制字符",
                                )
            finally:
                workbook.close()

    def test_encoding_error_is_counted_on_owning_project(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            service = root / "service-a"
            write(service / "pom.xml", legacy_pom())
            source = service / "src/main/java/com/acme/BadEncoding.java"
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_bytes(
                b"import com.alibaba.fastjson.JSON; class BadEncoding {}\n\xff"
            )

            result = scanner.scan_tree(scan_args(root))
            errors = [issue for issue in result.issues if issue.severity == "ERROR"]
            project = next(item for item in result.projects if item.module_name == "service-a")

            self.assertTrue(errors)
            self.assertFalse(result.complete)
            self.assertGreaterEqual(project.scan_errors, 1)
            self.assertEqual(
                len(errors),
                sum(item.scan_errors for item in result.projects),
                "每个候选文件扫描 ERROR 都必须计入所属工程",
            )


if __name__ == "__main__":
    unittest.main()
