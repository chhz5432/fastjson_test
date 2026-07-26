from __future__ import annotations

import argparse
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scan_fastjson_upgrade.py"
SPEC = importlib.util.spec_from_file_location("fastjson_upgrade_scanner_parser_edges", SCRIPT)
assert SPEC and SPEC.loader
scanner = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = scanner
SPEC.loader.exec_module(scanner)


def write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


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


def prepare_project(root: Path) -> None:
    write(root / "pom.xml", "<project/>\n")


def api_findings(result: object, filename: str) -> list[object]:
    return [
        finding
        for finding in result.findings
        if finding.rule_id == "FJ-API-003" and finding.relative_path.endswith(filename)
    ]


class FastjsonUpgradeParserEdgeTest(unittest.TestCase):
    def test_import_text_inside_string_is_not_treated_as_source_import(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prepare_project(root)
            source = root / "src/main/kotlin/com/acme/FakeImport.kt"
            write(
                source,
                '''package com.acme

class CustomJson {
    fun parseObject(text: String): String = text
}

class FakeImport {
    private val FJ = CustomJson()
    private val documentation = """
        import com.alibaba.fastjson.JSON as FJ
    """

    fun parse(text: String): String = FJ.parseObject(text)
}
''',
            )

            document, issue = scanner.load_document(
                source,
                root=root,
                marker_roots={root.resolve()},
                max_file_size=5 * 1024 * 1024,
            )
            self.assertIsNone(issue)
            self.assertIsNotNone(document)
            self.assertNotIn("FJ", document.imports)

            result = scanner.scan_tree(scan_args(root))
            source_findings = [
                finding for finding in result.findings if finding.relative_path.endswith("FakeImport.kt")
            ]
            self.assertFalse(any(finding.rule_id == "FJ-API-002" for finding in source_findings))
            self.assertEqual([], api_findings(result, "FakeImport.kt"))

    def test_kotlin_scala_member_aliases_and_scala_wildcard_are_resolved(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prepare_project(root)
            write(
                root / "src/main/kotlin/com/acme/KotlinAlias.kt",
                '''package com.acme
import com.alibaba.fastjson.JSON.parseObject as decodeJson

class KotlinAlias {
    fun read(text: String): Any = decodeJson(text)
}
''',
            )
            write(
                root / "src/main/scala/com/acme/ScalaAlias.scala",
                '''package com.acme
import com.alibaba.fastjson.JSON.{parseObject => decodeJson}

object ScalaAlias {
  def read(text: String): Any = decodeJson(text)
}
''',
            )
            write(
                root / "src/main/scala/com/acme/ScalaWildcard.scala",
                '''package com.acme
import com.alibaba.fastjson._

object ScalaWildcard {
  def write(value: AnyRef): String = JSON.toJSONString(value)
}
''',
            )
            write(
                root / "src/main/scala/com/acme/Scala3Alias.scala",
                '''package com.acme
import com.alibaba.fastjson.JSON.{parseObject as decodeJson3}

object Scala3Alias {
  def read(text: String): Any = decodeJson3(text)
}
''',
            )

            result = scanner.scan_tree(scan_args(root))
            kotlin = api_findings(result, "KotlinAlias.kt")
            scala_alias = api_findings(result, "ScalaAlias.scala")
            scala_wildcard = api_findings(result, "ScalaWildcard.scala")
            scala3_alias = api_findings(result, "Scala3Alias.scala")

            self.assertTrue(any("decodeJson" in finding.code_line for finding in kotlin))
            self.assertTrue(any("decodeJson" in finding.code_line for finding in scala_alias))
            self.assertTrue(any("JSON.toJSONString" in finding.code_line for finding in scala_wildcard))
            self.assertTrue(any("decodeJson3" in finding.code_line for finding in scala3_alias))

    def test_generic_calls_and_method_references_are_reported(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prepare_project(root)
            write(
                root / "src/main/java/com/acme/GenericJava.java",
                '''package com.acme;
import com.alibaba.fastjson.JSON;
import java.util.function.Function;

class GenericJava {
    Object parse(String text) { return JSON.<Object>parseObject(text, Object.class); }
    Function<String, Object> parser() { return JSON::parseObject; }
}
''',
            )
            write(
                root / "src/main/kotlin/com/acme/GenericKotlin.kt",
                '''package com.acme
import com.alibaba.fastjson.JSON as FJ

class GenericKotlin {
    fun parse(text: String): Any = FJ.parseObject<Any>(text, Any::class.java)
}
''',
            )
            write(
                root / "src/main/scala/com/acme/GenericScala.scala",
                '''package com.acme
import com.alibaba.fastjson.JSON

object GenericScala {
  def parse(text: String): Object = JSON.parseObject[Object](text, classOf[Object])
}
''',
            )

            result = scanner.scan_tree(scan_args(root))
            java_lines = [finding.code_line for finding in api_findings(result, "GenericJava.java")]
            kotlin_lines = [finding.code_line for finding in api_findings(result, "GenericKotlin.kt")]
            scala_lines = [finding.code_line for finding in api_findings(result, "GenericScala.scala")]

            self.assertTrue(any("JSON.<Object>parseObject" in line for line in java_lines))
            self.assertTrue(any("JSON::parseObject" in line for line in java_lines))
            self.assertTrue(any("FJ.parseObject<Any>" in line for line in kotlin_lines))
            self.assertTrue(any("JSON.parseObject[Object]" in line for line in scala_lines))

    def test_two_methods_on_one_line_have_precise_method_ownership(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prepare_project(root)
            write(
                root / "src/main/java/com/acme/Compact.java",
                '''package com.acme;
import com.alibaba.fastjson.JSON;
class Compact { Object first(String text) { return JSON.parseObject(text); } String second(Object value) { return JSON.toJSONString(value); } }
''',
            )

            result = scanner.scan_tree(scan_args(root))
            findings = api_findings(result, "Compact.java")
            parse = next(finding for finding in findings if "parseObject" in finding.matched_content)
            serialize = next(finding for finding in findings if "toJSONString" in finding.matched_content)

            self.assertIn("first", parse.method_name)
            self.assertNotIn("second", parse.method_name)
            self.assertIn("second", serialize.method_name)
            self.assertNotIn("first", serialize.method_name)
            self.assertTrue(parse.class_name.endswith(".Compact"))
            self.assertTrue(serialize.class_name.endswith(".Compact"))

    def test_fastjson_calls_inside_kotlin_and_scala_interpolation_are_reported(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prepare_project(root)
            write(
                root / "src/main/kotlin/com/acme/KotlinInterpolation.kt",
                '''package com.acme
import com.alibaba.fastjson.JSON

class KotlinInterpolation {
    fun render(value: Any): String = "value=${JSON.toJSONString(value)}"
}
''',
            )
            write(
                root / "src/main/scala/com/acme/ScalaInterpolation.scala",
                '''package com.acme
import com.alibaba.fastjson.JSON

object ScalaInterpolation {
  def render(value: AnyRef): String = s"value=${JSON.toJSONString(value)}"
}
''',
            )

            result = scanner.scan_tree(scan_args(root))
            kotlin = api_findings(result, "KotlinInterpolation.kt")
            scala = api_findings(result, "ScalaInterpolation.scala")

            self.assertTrue(any("JSON.toJSONString" in finding.code_line for finding in kotlin))
            self.assertTrue(any("render" in finding.method_name for finding in kotlin))
            self.assertTrue(any("JSON.toJSONString" in finding.code_line for finding in scala))
            self.assertTrue(any("render" in finding.method_name for finding in scala))

    def test_scala_symbol_literal_does_not_mask_following_lines(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prepare_project(root)
            write(
                root / "src/main/scala/com/acme/ScalaSymbol.scala",
                '''package com.acme
import com.alibaba.fastjson.JSON

object ScalaSymbol {
  val marker = 'legacy
  def write(value: AnyRef): String = JSON.toJSONString(value)
}
''',
            )

            result = scanner.scan_tree(scan_args(root))
            findings = api_findings(result, "ScalaSymbol.scala")

            self.assertTrue(any("JSON.toJSONString" in finding.code_line for finding in findings))
            self.assertTrue(any("write" in finding.method_name for finding in findings))

    def test_only_real_interpolations_expose_code_and_nested_string_braces_do_not_break_it(self) -> None:
        literal_cases = (
            ('val x = "\\${JSON.toJSONString(value)}"', ".kt"),
            ('val x = "${JSON.toJSONString(value)}"', ".scala"),
            ('val x = s"$${JSON.toJSONString(value)}"', ".scala"),
            ("def x = '${JSON.toJSONString(value)}'", ".groovy"),
            ('def x = """\\${JSON.toJSONString(value)}"""', ".groovy"),
            ('def x = $/$${JSON.toJSONString(value)}/$', ".groovy"),
        )
        for text, language in literal_cases:
            with self.subTest(language=language, text=text):
                _, code, _ = scanner.build_source_views(
                    text, nested_block_comments=language in {".kt", ".scala"}, language=language
                )
                self.assertNotIn("JSON.toJSONString", code)

        kotlin = 'val x = "${ if (\"}\" == marker) JSON.toJSONString(value) else \"\" }"'
        _, kotlin_code, _ = scanner.build_source_views(
            kotlin, nested_block_comments=True, language=".kt"
        )
        self.assertIn("JSON.toJSONString", kotlin_code)

        real_cases = (
            ('val x = s"${JSON.toJSONString(value)}"', ".scala"),
            ('def x = """${JSON.toJSONString(value)}"""', ".groovy"),
            ('def x = $/${JSON.toJSONString(value)}/$', ".groovy"),
        )
        for text, language in real_cases:
            with self.subTest(real_language=language, text=text):
                _, code, _ = scanner.build_source_views(text, language=language)
                self.assertIn("JSON.toJSONString", code)

    def test_multiline_expression_body_keeps_method_ownership(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prepare_project(root)
            kotlin_source = '''package com.acme
import com.alibaba.fastjson.JSON
class Multiline {
    fun parse(text: String): Any =
        JSON.parseObject(text)

    fun String.parseJson(): Any =
        JSON.parseObject(this)

    fun <T> parseTyped(text: String): T =
        JSON.parseObject(text) as T

    suspend inline fun <reified T> parseReified(text: String): T =
        JSON.parseObject(text) as T

    fun other(): String = "ok"
}
'''
            write(
                root / "src/main/kotlin/com/acme/Multiline.kt",
                kotlin_source,
            )
            write(
                root / "src/main/scala/com/acme/MultilineScala.scala",
                '''package com.acme
import com.alibaba.fastjson.JSON
object MultilineScala {
  def write(value: AnyRef): String =
    JSON.toJSONString(value)

  def other: String = "ok"
}
''',
            )

            result = scanner.scan_tree(scan_args(root))
            kotlin = api_findings(result, "Multiline.kt")
            scala = api_findings(result, "MultilineScala.scala")
            _, kotlin_code, _ = scanner.build_source_views(
                kotlin_source, nested_block_comments=True, language=".kt"
            )
            _, kotlin_scopes = scanner.build_scopes(kotlin_source, kotlin_code, "kt")
            expected_names = {"parse", "parseJson", "parseTyped", "parseReified", "other"}
            scopes_by_name = {scope.name: scope for scope in kotlin_scopes}
            self.assertTrue(expected_names.issubset(scopes_by_name))
            for name in expected_names:
                self.assertEqual(1, scopes_by_name[name].signature.count("fun "))
            ordered_scopes = sorted(
                (scopes_by_name[name] for name in expected_names),
                key=lambda scope: scope.start_offset,
            )
            for current, following in zip(ordered_scopes, ordered_scopes[1:]):
                self.assertLessEqual(current.end_offset, following.start_offset)
            owner_by_line = {
                finding.start_line: finding.method_name
                for finding in kotlin
                if "JSON.parseObject" in finding.code_line
            }
            self.assertIn("parse(text", owner_by_line[5])
            self.assertIn("parseJson", owner_by_line[8])
            self.assertIn("parseTyped", owner_by_line[11])
            self.assertIn("parseReified", owner_by_line[14])
            self.assertTrue(any("write" in finding.method_name for finding in scala))

    def test_compact_java_scope_does_not_downgrade_or_treat_anonymous_class_as_method(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prepare_project(root)
            write(
                root / "src/main/java/com/acme/AnonymousOwner.java",
                '''package com.acme;
import com.alibaba.fastjson.JSON;
class AnonymousOwner {
    Object normal(String text) {
        return JSON.parseObject(text);
    }

    void real(Object value) {
        Runnable task = new Runnable() {{ JSON.toJSONString(value); }};
    }
}
''',
            )

            result = scanner.scan_tree(scan_args(root))
            findings = api_findings(result, "AnonymousOwner.java")
            normal = next(item for item in findings if "parseObject" in item.matched_content)
            anonymous = next(item for item in findings if "toJSONString" in item.matched_content)
            self.assertEqual("HIGH", normal.symbol_confidence)
            self.assertIn("normal", normal.method_name)
            self.assertIn("real", anonymous.method_name)
            self.assertNotIn("Runnable", anonymous.method_name)


if __name__ == "__main__":
    unittest.main()
