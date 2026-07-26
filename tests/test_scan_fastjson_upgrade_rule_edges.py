from __future__ import annotations

import argparse
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scan_fastjson_upgrade.py"
SPEC = importlib.util.spec_from_file_location("fastjson_upgrade_scanner_rule_edges", SCRIPT)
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


def legacy_pom(version: str = "1.2.83") -> str:
    return f"""<project>
  <dependencies>
    <dependency>
      <groupId>com.alibaba</groupId>
      <artifactId>fastjson</artifactId>
      <version>{version}</version>
    </dependency>
  </dependencies>
</project>
"""


class FastjsonUpgradeRuleEdgeTest(unittest.TestCase):
    def test_removed_and_high_risk_symbols_match_actual_usage(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            service = root / "legacy-api"
            write(service / "pom.xml", legacy_pom())
            write(
                service / "src/main/java/com/acme/LegacyEdges.java",
                """package com.acme;

import com.alibaba.fastjson.JSONObject;
import com.alibaba.fastjson.JSONPObject;
import com.alibaba.fastjson.TypeReference;

class LegacyEdges {
    Object containerCalls(JSONObject source) {
        Object fallback = source.getOrDefault("missing", "fallback");
        JSONObject copy = (JSONObject) source.clone();
        return fallback == null ? copy : fallback;
    }

    Object listStringType() {
        return TypeReference.LIST_STRING;
    }

    Object jsonp() {
        return new JSONPObject("callback");
    }
}
""",
            )

            result = scanner.scan_tree(scan_args(root))

            for token, method in (
                ("getOrDefault", "containerCalls"),
                ("clone", "containerCalls"),
            ):
                with self.subTest(token=token):
                    matches = [
                        finding
                        for finding in result.findings
                        if finding.priority == "P0"
                        and token in finding.matched_content
                        and token in finding.code_line
                    ]
                    self.assertTrue(matches, f"{token} 必须在实际调用行产生 P0 命中")
                    self.assertTrue(any(method in finding.method_name for finding in matches))

            list_string = [
                finding
                for finding in result.findings
                if finding.priority == "P0"
                and "LIST_STRING" in finding.matched_content
                and "LIST_STRING" in finding.code_line
            ]
            self.assertTrue(list_string, "已删除的 TypeReference.LIST_STRING 必须精确报 P0")
            self.assertTrue(any("listStringType" in finding.method_name for finding in list_string))

            jsonp = [
                finding
                for finding in result.findings
                if finding.priority == "P0"
                and "JSONPObject" in finding.matched_content
                and "new JSONPObject" in finding.code_line
            ]
            self.assertTrue(jsonp, "JSONPObject 实际构造必须进入兼容性高风险清单")
            self.assertTrue(any("jsonp" in finding.method_name for finding in jsonp))

    def test_bare_date_field_is_reported_on_the_model_line(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            service = root / "date-model"
            write(service / "pom.xml", legacy_pom())
            write(
                service / "src/main/java/com/acme/DateModel.java",
                """package com.acme;

import com.alibaba.fastjson.JSON;
import java.util.*;

class DateModel {
    Date createdAt;

    String encode() {
        return JSON.toJSONString(this);
    }
}
""",
            )

            result = scanner.scan_tree(scan_args(root))
            matches = [
                finding
                for finding in result.findings
                if finding.rule_id == "FJ-BEH-002"
                and finding.matched_content.strip() == "Date"
                and "Date createdAt" in finding.code_line
            ]
            self.assertTrue(matches, "java.util.* 下的裸 Date 字段不能只靠 import 行兜底")
            self.assertTrue(any(finding.class_name == "com.acme.DateModel" for finding in matches))

    def test_managed_and_unknown_versions_are_not_classified_as_v1(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            managed = root / "managed"
            write(
                managed / "pom.xml",
                """<project>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.alibaba</groupId>
        <artifactId>fastjson</artifactId>
        <version>2.0.62</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>
""",
            )
            write(
                managed / "child/pom.xml",
                """<project>
  <dependencies>
    <dependency>
      <groupId>com.alibaba</groupId>
      <artifactId>fastjson</artifactId>
    </dependency>
  </dependencies>
</project>
""",
            )

            unknown = root / "unknown-version"
            write(unknown / "pom.xml", legacy_pom("${external.fastjson.version}"))

            result = scanner.scan_tree(scan_args(root))
            projects = {project.module_name: project for project in result.projects}

            self.assertNotIn(
                projects["managed/child"].dependency_state,
                {"V1", "MIXED"},
                "受 dependencyManagement 管理且当前块无 version 时，不能默认归类为 V1/MIXED",
            )
            self.assertNotIn(
                projects["unknown-version"].dependency_state,
                {"V1", "MIXED"},
                "无法解析的版本必须保留 unknown，不能默认归类为 1.x",
            )
            self.assertTrue(
                any(
                    finding.module == "unknown-version"
                    and finding.priority == "P0"
                    and finding.rule_id.startswith("FJ-DEP-")
                    for finding in result.findings
                ),
                "未知版本仍需保留 P0 依赖审计证据",
            )

    def test_toml_gradle_map_ivy_and_local_jar_dependencies(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            toml = root / "toml-service"
            write(toml / "settings.gradle.kts", 'rootProject.name = "toml-service"\n')
            write(
                toml / "gradle/libs.versions.toml",
                """[versions]
fastjson = "1.2.83"

[libraries]
fastjson = { module = "com.alibaba:fastjson", version.ref = "fastjson" }
""",
            )
            write(toml / "build.gradle.kts", "dependencies { implementation(libs.fastjson) }\n")

            gradle_map = root / "gradle-map-service"
            write(
                gradle_map / "build.gradle",
                """dependencies {
    implementation group: "com.alibaba",
        name: "fastjson",
        version: "1.2.83"
}
""",
            )

            ivy = root / "ivy-service"
            write(
                ivy / "ivy.xml",
                """<ivy-module version="2.0">
  <info organisation="com.acme" module="ivy-service"/>
  <dependencies>
    <dependency org="com.alibaba" name="fastjson" rev="1.2.83"/>
  </dependencies>
</ivy-module>
""",
            )

            local_jar = root / "local-jar-service"
            write(
                local_jar / "build.gradle",
                """dependencies {
    implementation files("libs/fastjson-1.2.83.jar")
}
""",
            )
            local_jar_path = local_jar / "libs/fastjson-1.2.83.jar"
            local_jar_path.parent.mkdir(parents=True, exist_ok=True)
            local_jar_path.write_bytes(b"")

            result = scanner.scan_tree(scan_args(root))
            projects = {project.module_name: project for project in result.projects}
            expected = {
                "toml-service": "toml-service/build.gradle.kts",
                "gradle-map-service": "gradle-map-service/build.gradle",
                "ivy-service": "ivy-service/ivy.xml",
                "local-jar-service": "local-jar-service/build.gradle",
            }
            for module, evidence_path in expected.items():
                with self.subTest(module=module):
                    self.assertEqual("V1", projects[module].dependency_state)
                    self.assertTrue(
                        any(
                            finding.module == module
                            and finding.rule_id == "FJ-DEP-001"
                            and finding.relative_path == evidence_path
                            for finding in result.findings
                        ),
                        f"{module} 的依赖声明必须产生 FJ-DEP-001 证据",
                    )

    def test_v1_coordinate_with_native_import_is_reported_as_mixed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            service = root / "mismatched"
            write(service / "pom.xml", legacy_pom())
            write(
                service / "src/main/java/com/acme/NativeImport.java",
                """package com.acme;
import com.alibaba.fastjson2.JSON;
class NativeImport {
    Object parse(String text) { return JSON.parseObject(text); }
}
""",
            )

            result = scanner.scan_tree(scan_args(root))
            project = next(project for project in result.projects if project.module_name == "mismatched")
            self.assertEqual("MIXED", project.dependency_state)
            self.assertTrue(
                any(
                    finding.module == "mismatched"
                    and finding.rule_id == "FJ-DEP-002"
                    and finding.priority == "P0"
                    for finding in result.findings
                )
            )

    def test_gradle_version_property_is_resolved_across_build_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            service = root / "gradle-property"
            write(service / "settings.gradle", 'rootProject.name = "gradle-property"\n')
            write(service / "gradle.properties", "fastjsonVersion=1.2.83\n")
            write(
                service / "build.gradle",
                'dependencies { implementation "com.alibaba:fastjson:$fastjsonVersion" }\n',
            )

            result = scanner.scan_tree(scan_args(root))
            project = next(item for item in result.projects if item.module_name == "gradle-property")
            self.assertEqual("V1", project.dependency_state)
            self.assertIn("1.2.83", project.dependency_versions)
            self.assertTrue(
                any(
                    finding.module == "gradle-property"
                    and finding.rule_id == "FJ-DEP-001"
                    and finding.relative_path.endswith("build.gradle")
                    for finding in result.findings
                )
            )

    def test_managed_native_and_unused_catalog_aliases_are_not_active_dependencies(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            maven = root / "maven-parent"
            write(
                maven / "pom.xml",
                """<project><dependencyManagement><dependencies><dependency>
<groupId>com.alibaba.fastjson2</groupId><artifactId>fastjson2</artifactId><version>2.0.62</version>
</dependency></dependencies></dependencyManagement></project>""",
            )
            write(maven / "child/pom.xml", legacy_pom())

            gradle = root / "catalog-parent"
            write(gradle / "settings.gradle.kts", 'rootProject.name = "catalog-parent"\n')
            write(
                gradle / "gradle/libs.versions.toml",
                """[versions]
fj1 = "1.2.83"
fj2 = "2.0.62"
[libraries]
fastjsonV1 = { module = "com.alibaba:fastjson", version.ref = "fj1" }
fastjsonV2 = { module = "com.alibaba.fastjson2:fastjson2", version.ref = "fj2" }
""",
            )
            write(gradle / "old/build.gradle.kts", "dependencies { implementation(libs.fastjsonV1) }\n")
            write(gradle / "native/build.gradle.kts", "dependencies { implementation(libs.fastjsonV2) }\n")

            result = scanner.scan_tree(scan_args(root))
            projects = {item.module_name: item for item in result.projects}
            self.assertEqual("V1", projects["maven-parent/child"].dependency_state)
            self.assertFalse(
                any(f.module == "maven-parent/child" and f.rule_id == "FJ-DEP-002" for f in result.findings)
            )
            self.assertEqual("V1", projects["catalog-parent/old"].dependency_state)
            self.assertEqual("NATIVE2", projects["catalog-parent/native"].dependency_state)
            self.assertFalse(
                any(
                    f.module in {"catalog-parent/old", "catalog-parent/native"}
                    and f.rule_id == "FJ-DEP-002"
                    for f in result.findings
                )
            )

    def test_public_serializer_and_common_business_words_do_not_raise_unrelated_rules(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            service = root / "noise-control"
            write(service / "pom.xml", legacy_pom())
            write(
                service / "src/main/java/com/acme/OrdinaryWords.java",
                """package com.acme;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.serializer.SerializerFeature;

class OrdinaryWords {
    private String typeName;
    private String json;

    String encode(Object value) {
        return JSON.toJSONString(value, SerializerFeature.PrettyFormat);
    }
}
""",
            )

            result = scanner.scan_tree(scan_args(root))
            source_findings = [
                finding
                for finding in result.findings
                if finding.relative_path.endswith("OrdinaryWords.java")
            ]
            self.assertTrue(any(finding.rule_id == "FJ-API-003" for finding in source_findings))

            with self.subTest("public SerializerFeature is not an internal implementation API"):
                self.assertFalse(
                    any(finding.rule_id == "FJ-API-011" for finding in source_findings),
                    "公开 SerializerFeature 不能因位于 serializer 包而被标成内部实现 P0",
                )
            with self.subTest("ordinary typeName is not type metadata"):
                self.assertFalse(
                    any(
                        finding.rule_id == "FJ-SEC-001"
                        and finding.matched_content.strip() == "typeName"
                        for finding in source_findings
                    ),
                    "普通业务字段 typeName 不是 @JSONType/typeKey 安全证据",
                )
            with self.subTest("ordinary json field is not a persistence boundary"):
                self.assertFalse(
                    any(
                        finding.rule_id == "FJ-INT-004"
                        and finding.matched_content.strip().lower() == "json"
                        for finding in source_findings
                    ),
                    "普通 json 字段不能被直接推断为 DB/MQ/cache 协议边界",
                )


if __name__ == "__main__":
    unittest.main()
