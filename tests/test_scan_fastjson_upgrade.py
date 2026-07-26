from __future__ import annotations

import argparse
import csv
import importlib.util
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scan_fastjson_upgrade.py"
SPEC = importlib.util.spec_from_file_location("fastjson_upgrade_scanner", SCRIPT)
assert SPEC and SPEC.loader
scanner = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = scanner
SPEC.loader.exec_module(scanner)


def write(path: Path, content: str, encoding: str = "utf-8") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding=encoding)


def scan_args(root: Path) -> argparse.Namespace:
    return argparse.Namespace(
        root=str(root),
        exclude=[],
        include_generated=False,
        scan_archives=False,
        follow_links=False,
        max_file_size=5 * 1024 * 1024,
        max_archive_entries=200000,
        context_lines=1,
    )


class FastjsonUpgradeScannerTest(unittest.TestCase):
    def test_rule_self_test_and_v2_negative_lookahead(self) -> None:
        self.assertEqual([], scanner.self_test())
        self.assertIsNotNone(scanner.OLD_PACKAGE_RE.search("com.alibaba.fastjson.JSON"))
        self.assertIsNone(scanner.OLD_PACKAGE_RE.search("com.alibaba.fastjson2.JSON"))

    def test_markdown_keyword_column_is_covered_by_rules(self) -> None:
        markdown = (SCRIPT.parent / "FASTJSON_UPGRADE_STATIC_SCAN.md").read_text(encoding="utf-8")
        keyword_cells = re.findall(r"^\| P[012] \| (.*?) \|", markdown, re.MULTILINE)
        tokens = {token for cell in keyword_cells for token in re.findall(r"`([^`]+)`", cell)}
        searchable = "\n".join(
            value
            for rule in scanner.RULES
            for value in (*rule.keywords, *rule.patterns)
        )
        aliases = {
            "fastjson": "com.alibaba:fastjson",
            "1.2.83": "fastjson-1.x.jar",
            "com.alibaba.fastjson.parser": ".parser.deserializer",
            ".parser": ".parser.deserializer",
        }
        missing = sorted(
            token
            for token in tokens
            if token not in searchable
            and re.escape(token) not in searchable
            and aliases.get(token, "<missing>") not in searchable
        )
        self.assertEqual([], missing)

    def test_multimodule_scan_finds_dependency_calls_security_context_and_wrapper(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            service = root / "service-a"
            write(
                service / "pom.xml",
                """<project>
  <!-- <dependency><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId><version>0.0.1</version></dependency> -->
  <properties><fastjson.version>1.2.83</fastjson.version></properties>
  <dependencies>
    <dependency>
      <groupId>com.alibaba</groupId>
      <artifactId>fastjson</artifactId>
      <version>${fastjson.version}</version>
    </dependency>
  </dependencies>
</project>
""",
            )
            write(
                service / "src/main/java/com/acme/FastJsonUtil.java",
                """package com.acme;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.parser.ParserConfig;
import com.alibaba.fastjson.serializer.SerializerFeature;

public final class FastJsonUtil {
    public static String write(User user) {
        // JSON.parseObject(\"comment-only\");
        ParserConfig.getGlobalInstance().addAccept(\"com.acme.\");
        return JSON.toJSONString(user, SerializerFeature.WriteClassName);
    }

    public static User read(String text) {
        return JSON.parseObject(text, User.class);
    }

    public static Object permissive() {
        return JSON.parseObject("{id:1,}");
    }
}
""",
            )
            write(
                service / "src/main/java/com/acme/User.java",
                """package com.acme;
import java.time.LocalDateTime;
public record User(long id, LocalDateTime createdAt) {}
""",
            )
            write(
                service / "src/main/java/com/acme/Caller.java",
                """package com.acme;
public class Caller {
    public String call(User user) {
        return FastJsonUtil.write(user);
    }
}
""",
            )
            write(
                service / "src/main/kotlin/com/acme/KotlinParser.kt",
                """package com.acme
import com.alibaba.fastjson.JSON as FJ
class KotlinParser {
    fun parse(text: String): User = FJ.parseObject(text, User::class.java)
}
""",
            )
            write(
                service / "src/test/java/com/acme/StaticImportTest.java",
                """package com.acme;
import static com.alibaba.fastjson.JSON.parseObject;
class StaticImportTest {
    User parse(String text) { return parseObject(text, User.class); }
}
""",
            )

            native = root / "service-b"
            write(
                native / "pom.xml",
                """<project><dependencies><dependency><groupId>com.alibaba.fastjson2</groupId><artifactId>fastjson2</artifactId><version>2.0.62</version></dependency></dependencies></project>""",
            )
            write(
                native / "src/main/java/com/acme/NativeOnly.java",
                """package com.acme;
import com.alibaba.fastjson2.JSON;
class NativeOnly { Object parse(String text) { return JSON.parseObject(text); } }
""",
            )

            result = scanner.scan_tree(scan_args(root))
            self.assertTrue(result.complete)
            by_rule = {finding.rule_id for finding in result.findings}
            for expected in {
                "FJ-DEP-001",
                "FJ-API-001",
                "FJ-API-002",
                "FJ-API-003",
                "FJ-SEC-001",
                "FJ-SEC-002",
                "FJ-BEH-002",
                "FJ-BEH-004D",
                "FJ-MOD-004",
                "FJ-WRAP-001",
            }:
                self.assertIn(expected, by_rule)

            dependency = next(f for f in result.findings if f.rule_id == "FJ-DEP-001" and "dependency" in f.match_basis)
            self.assertEqual("V1", dependency.dependency_state)
            self.assertIn("com.alibaba:fastjson:1.2.83", dependency.matched_content)
            self.assertFalse(any("0.0.1" in f.matched_content for f in result.findings))

            write_call = next(
                finding
                for finding in result.findings
                if finding.rule_id == "FJ-API-003" and "JSON.toJSONString" in finding.matched_content
            )
            self.assertEqual("com.acme.FastJsonUtil", write_call.class_name)
            self.assertIn("write(User user)", write_call.method_name)
            self.assertEqual(11, write_call.start_line)
            self.assertIn("return JSON.toJSONString", write_call.code_line)

            self.assertFalse(any("comment-only" in finding.code_line for finding in result.findings))
            self.assertTrue(
                any(
                    finding.rule_id == "FJ-API-003"
                    and finding.relative_path.endswith("KotlinParser.kt")
                    and "FJ.parseObject" in finding.matched_content
                    for finding in result.findings
                )
            )
            self.assertTrue(
                any(
                    finding.rule_id == "FJ-API-003"
                    and finding.relative_path.endswith("StaticImportTest.java")
                    and "parseObject(" in finding.matched_content
                    for finding in result.findings
                )
            )
            wrapper = next(f for f in result.findings if f.rule_id == "FJ-WRAP-001")
            self.assertEqual("com.acme.Caller", wrapper.class_name)
            self.assertIn("call(User user)", wrapper.method_name)

            native_findings = [f for f in result.findings if f.relative_path.endswith("NativeOnly.java")]
            self.assertFalse(any(f.rule_id in {"FJ-API-001", "FJ-API-003"} for f in native_findings))
            native_project = next(project for project in result.projects if project.module_name == "service-b")
            self.assertEqual("NATIVE2", native_project.dependency_state)

    def test_gb18030_location_nested_class_and_output_columns(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            service = root / "legacy"
            write(
                service / "pom.xml",
                """<project><dependencies><dependency><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId><version>1.2.83</version></dependency></dependencies></project>""",
            )
            source = """package 示例;
import com.alibaba.fastjson.JSON;
class Outer {
    class Inner {
        String 写(Object value) {
            return JSON.toJSONString(value);
        }
    }
}
"""
            path = service / "src/main/java/example/Outer.java"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(source.encode("gb18030"))

            result = scanner.scan_tree(scan_args(root))
            finding = next(
                f for f in result.findings if f.rule_id == "FJ-API-003" and "toJSONString" in f.matched_content
            )
            self.assertEqual(6, finding.start_line)
            self.assertIn("Outer.Inner", finding.class_name)
            self.assertIn("写(Object value)", finding.method_name)
            self.assertEqual("gb18030", finding.encoding)

            output = root / "reports"
            output.mkdir()
            csv_path = output / "findings.csv"
            json_path = output / "scan.json"
            scanner.write_csv_report(result, csv_path)
            scanner.write_json_report(result, json_path)
            with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
                rows = list(csv.DictReader(handle))
            self.assertGreater(len(rows), 0)
            for required in ("相对代码路径", "类/接口全名", "方法/构造器签名", "起始行", "命中的匹配内容", "原生v2修复建议", "修复后测试建议"):
                self.assertIn(required, rows[0])
            payload = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(scanner.SCHEMA_VERSION, payload["schema_version"])
            self.assertEqual(len(result.findings), len(payload["findings"]))

    def test_spreadsheet_formula_injection_is_escaped(self) -> None:
        self.assertEqual("'=cmd()", scanner.spreadsheet_safe("=cmd()"))
        self.assertEqual("'+1", scanner.spreadsheet_safe("+1"))
        self.assertEqual("'  @SUM(1,2)", scanner.spreadsheet_safe("  @SUM(1,2)"))
        self.assertEqual(42, scanner.spreadsheet_safe(42))


if __name__ == "__main__":
    unittest.main()
