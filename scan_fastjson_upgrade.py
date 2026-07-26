#!/usr/bin/env python3
"""Offline static scanner for fastjson 1.x -> fastjson2 migration risks.

The scanner is intentionally dependency-light.  Scanning, CSV and JSON output
use only the Python standard library.  XLSX output uses openpyxl and can load
pure-Python wheels from an offline dependency directory.
"""

from __future__ import annotations

import argparse
import bisect
import csv
import datetime as dt
import fnmatch
import hashlib
import json
import os
import platform
import re
import sys
import textwrap
import traceback
import uuid
import zipfile
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, Sequence


TOOL_VERSION = "1.1.0"
SCHEMA_VERSION = "1.0"
RULESET_VERSION = "2026-07-26"

PRIORITY_ORDER = {"P0": 0, "P1": 1, "P2": 2, "INFO": 3}
SOURCE_EXTENSIONS = {".java", ".kt", ".kts", ".groovy", ".scala"}
BUILD_NAMES = {
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "gradle.properties",
    "libs.versions.toml",
    "ivy.xml",
    "build.sbt",
    "module-info.java",
    "gradle.lockfile",
    "dependencies.lock",
    "BUILD",
    "BUILD.bazel",
    "MODULE.bazel",
    "WORKSPACE",
    "WORKSPACE.bazel",
}
CONFIG_EXTENSIONS = {
    ".xml",
    ".yml",
    ".yaml",
    ".properties",
    ".conf",
    ".json",
    ".toml",
    ".ini",
    ".cfg",
    ".sql",
    ".lock",
    ".jsp",
    ".jspx",
    ".ftl",
    ".vm",
    ".MF",
    ".sh",
    ".bash",
    ".zsh",
    ".bat",
    ".cmd",
    ".ps1",
    ".env",
    ".tpl",
    ".bzl",
}
SPECIAL_TEXT_NAMES = {
    "Dockerfile",
    "Jenkinsfile",
    "spring.factories",
    "org.springframework.boot.autoconfigure.AutoConfiguration.imports",
    "jvm.config",
    ".env",
    "maven.config",
}
ARCHIVE_EXTENSIONS = {".jar", ".war", ".ear", ".zip"}
DEFAULT_EXCLUDED_DIRS = {
    ".git",
    ".svn",
    ".hg",
    ".idea",
    ".vscode",
    ".gradle",
    ".deps",
    "node_modules",
    "target",
    "build",
    "out",
    "dist",
    "coverage",
    "vendor",
    "__pycache__",
}
PROJECT_MARKERS = {
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "build.sbt",
    "ivy.xml",
    "MODULE.bazel",
    "WORKSPACE",
    "WORKSPACE.bazel",
    "mvnw",
    "gradlew",
}

OLD_PACKAGE_PATTERN = r"com\.alibaba\.fastjson(?!2)(?=\.|\b)"
OLD_PACKAGE_RE = re.compile(OLD_PACKAGE_PATTERN)
NATIVE_PACKAGE_RE = re.compile(r"com\.alibaba\.fastjson2(?=\.|\b)")
@dataclass(frozen=True)
class Rule:
    rule_id: str
    priority: str
    category: str
    keywords: tuple[str, ...]
    patterns: tuple[str, ...]
    scope: str
    kinds: tuple[str, ...]
    gate: str
    confidence: str
    migration_route: str
    concern: str
    fix_compat: str
    fix_native: str
    test: str
    flags: int = 0


@dataclass
class ScopeInfo:
    kind: str
    name: str
    full_name: str
    signature: str
    start_offset: int
    end_offset: int
    start_line: int
    end_line: int
    confidence: str


@dataclass
class FileDocument:
    path: Path
    relative_path: str
    project_root: Path
    project_name: str
    module_name: str
    kind: str
    language: str
    source_set: str
    text: str
    lines: list[str]
    non_comment_view: str
    code_view: str
    string_view: str
    encoding: str
    encoding_warning: str
    sha256: str
    legacy_api: bool
    native_api: bool
    imports: dict[str, str] = field(default_factory=dict)
    static_members: set[str] = field(default_factory=set)
    static_member_origins: dict[str, str] = field(default_factory=dict)
    static_wildcard: bool = False
    class_scopes: list[ScopeInfo] = field(default_factory=list)
    method_scopes: list[ScopeInfo] = field(default_factory=list)


@dataclass
class ProjectInfo:
    root: Path
    name: str
    module_name: str
    build_tool: str = "unknown"
    dependency_versions: set[str] = field(default_factory=set)
    compat_versions: set[str] = field(default_factory=set)
    unresolved_legacy_versions: set[str] = field(default_factory=set)
    managed_legacy_versions: set[str] = field(default_factory=set)
    native_versions: set[str] = field(default_factory=set)
    managed_native_versions: set[str] = field(default_factory=set)
    catalog_legacy_versions: set[str] = field(default_factory=set)
    catalog_native_versions: set[str] = field(default_factory=set)
    legacy_api_files: set[str] = field(default_factory=set)
    native_api_files: set[str] = field(default_factory=set)
    evidence: list[str] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    scan_errors: int = 0

    @property
    def has_legacy_context(self) -> bool:
        return bool(
            self.dependency_versions
            or self.compat_versions
            or self.unresolved_legacy_versions
            or self.managed_legacy_versions
            or self.catalog_legacy_versions
            or self.legacy_api_files
        )

    @property
    def dependency_state(self) -> str:
        has_v1 = bool(self.dependency_versions)
        has_compat = bool(self.compat_versions)
        has_unresolved = bool(self.unresolved_legacy_versions)
        has_native = bool(self.native_versions)
        has_legacy_api = bool(self.legacy_api_files)
        has_native_api = bool(self.native_api_files)
        if (
            (has_native and has_legacy_api)
            or (has_legacy_api and has_native_api)
            or ((has_v1 or has_compat or has_unresolved) and has_native_api)
        ):
            return "MIXED"
        if has_unresolved and (has_v1 or has_compat or has_native):
            return "MIXED"
        count = sum((has_v1, has_compat, has_native))
        if count > 1:
            return "MIXED"
        if has_v1:
            return "V1"
        if has_compat:
            return "COMPAT2"
        if has_native:
            return "NATIVE2"
        if has_unresolved:
            return "UNRESOLVED"
        if self.managed_legacy_versions:
            return "UNRESOLVED"
        if self.managed_native_versions or self.catalog_legacy_versions or self.catalog_native_versions:
            return "UNRESOLVED"
        if self.legacy_api_files:
            return "LEGACY_API_ONLY"
        return "UNRESOLVED"


@dataclass
class Finding:
    finding_id: str
    priority: str
    rule_id: str
    category: str
    confidence: str
    migration_route: str
    project: str
    module: str
    dependency_state: str
    relative_path: str
    absolute_path: str
    file_type: str
    source_set: str
    package_name: str
    class_name: str
    method_name: str
    symbol_confidence: str
    start_line: int
    end_line: int
    start_column: int
    end_column: int
    matched_content: str
    code_line: str
    code_context: str
    match_basis: str
    concern: str
    fix_compat: str
    fix_native: str
    test_suggestion: str
    file_sha256: str
    evidence_fingerprint: str
    encoding: str
    encoding_warning: str
    status: str = "待确认"
    owner: str = ""
    disposition: str = ""
    notes: str = ""
    artifact_evidence: str = ""
    source_namespace: str = ""


@dataclass
class ScanIssue:
    path: str
    issue_type: str
    detail: str
    severity: str


@dataclass
class ScanResult:
    scan_id: str
    started_at: str
    finished_at: str
    root: str
    complete: bool
    config: dict[str, Any]
    projects: list[ProjectInfo]
    findings: list[Finding]
    issues: list[ScanIssue]
    skipped: Counter[str]


def _rule(
    rule_id: str,
    priority: str,
    category: str,
    keywords: Sequence[str],
    patterns: Sequence[str],
    *,
    scope: str = "CODE",
    kinds: Sequence[str] = ("source",),
    gate: str = "legacy_project",
    confidence: str = "HIGH",
    migration_route: str = "两者",
    concern: str,
    fix_compat: str,
    fix_native: str,
    test: str,
    flags: int = 0,
) -> Rule:
    return Rule(
        rule_id,
        priority,
        category,
        tuple(keywords),
        tuple(patterns),
        scope,
        tuple(kinds),
        gate,
        confidence,
        migration_route,
        concern,
        fix_compat,
        fix_native,
        test,
        flags,
    )


RULES: tuple[Rule, ...] = (
    _rule(
        "FJ-DEP-001", "P0", "fastjson1 依赖",
        ("com.alibaba:fastjson", "fastjson.version", "fastjson-1.x.jar"), (),
        scope="SPECIAL", kinds=("build", "config", "archive"), gate="always",
        concern="工程直接声明或携带 fastjson 1.x；还需排查父 POM、BOM、传递依赖、插件及最终制品。",
        fix_compat="安全止血可改为 com.alibaba:fastjson:2.0.62（1.x API 兼容包）。",
        fix_native="原生迁移改为 com.alibaba.fastjson2:fastjson2:2.0.62，并迁移全部旧 API。",
        test="dependency tree/effective-pom、所有 profile、SBOM；解包 fat-jar/WAR/Docker 层确认无 1.x。",
    ),
    _rule(
        "FJ-DEP-001C", "P1", "fastjson2 兼容包依赖",
        ("com.alibaba:fastjson:2.x",), (),
        scope="SPECIAL", kinds=("build", "config"), gate="always",
        concern="该坐标是 fastjson2 的 1.x API 兼容包，不是原生 com.alibaba.fastjson2 API；仍存在行为/API 差异。",
        fix_compat="确认版本和最终制品中不存在其他 fastjson 1.x 副本。",
        fix_native="若目标是原生 v2，继续把坐标改为 com.alibaba.fastjson2:fastjson2 并迁移包名/API。",
        test="兼容包完整回归；原生迁移另做源码编译、协议差分和集成测试。",
    ),
    _rule(
        "FJ-DEP-001U", "P0", "fastjson 旧坐标版本未解析",
        ("com.alibaba:fastjson:<unknown>", "${fastjson.version}"), (),
        scope="SPECIAL", kinds=("build", "config"), gate="always",
        concern="检测到 com.alibaba:fastjson，但版本由外部 BOM/父 POM/变量提供或未声明；无法静态判断是 1.x 还是 2.x 兼容包。",
        fix_compat="通过 effective-pom/dependencyInsight 解析实际版本；若是 1.x，至少升级到 com.alibaba:fastjson:2.0.62。",
        fix_native="若目标是原生 v2，替换为 com.alibaba.fastjson2:fastjson2 并迁移旧 API。",
        test="保存 effective-pom/完整依赖树证据，并检查最终 fat-jar/WAR 中实际 JAR 版本。",
    ),
    _rule(
        "FJ-DEP-001P", "P1", "fastjson 版本属性",
        ("fastjson.version", "fastjson2.version"), (),
        scope="SPECIAL", kinds=("build", "config"), gate="always",
        concern="发现 fastjson 命名版本属性，但属性本身不能证明被哪个 artifact 使用，也不能证明是有效依赖。",
        fix_compat="结合实际 dependency、父 POM/BOM 和 effective-pom 判断是否控制 com.alibaba:fastjson。",
        fix_native="原生 v2 应确认属性实际控制 com.alibaba.fastjson2:fastjson2，避免旧/新坐标共用含糊属性名。",
        test="输出 effective-pom/dependency tree，核对属性展开后的实际 GAV。",
    ),
    _rule(
        "FJ-DEP-002", "P0", "版本/实现混用",
        ("V1+COMPAT2", "V1+NATIVE2", "COMPAT2+NATIVE2"), (),
        scope="SPECIAL", kinds=("build", "config"), gate="always",
        concern="同一模块检测到旧版、兼容包或原生 v2 的多种实现/坐标，可能出现重复类、错误 import 和滚动协议风险。",
        fix_compat="保留唯一 com.alibaba:fastjson:2.x，并排除所有 1.x 传递副本。",
        fix_native="明确新旧包共存边界；能不共存则只保留原生 v2。",
        test="运行时 classpath/module-path、最终制品解包、双向读写和 LinkageError 监控。",
    ),
    _rule(
        "FJ-DEP-004", "P0", "制品内嵌/遮蔽 fastjson1",
        ("fastjson-1.x.jar", "com/alibaba/fastjson/", "maven-shade-plugin", "shadowJar"), (),
        scope="SPECIAL", kinds=("archive", "build"), gate="always",
        concern="预编译 JAR/WAR 或 shade/嵌入配置可能继续携带 fastjson1，源码依赖树无法完全反映。",
        fix_compat="排除或重打内嵌 1.x；无法重编译的 SDK 必须做兼容包二进制验证。",
        fix_native="移除 shaded 旧包，或明确隔离并承担双实现风险。",
        test="扫描最终 archive 条目/常量池；捕获 NoClassDefFoundError、NoSuchMethodError、AbstractMethodError。",
    ),
    _rule(
        "FJ-DEP-008", "P1", "依赖目录/管理清单",
        ("libs.versions.toml", "dependencyManagement", "catalog inventory"), (),
        scope="SPECIAL", kinds=("build", "config"), gate="always", confidence="HIGH",
        concern="依赖管理或 version catalog 中声明了 fastjson，但声明本身不等于模块实际启用了该 alias/坐标。",
        fix_compat="关联实际 dependency 或 libs alias 使用；只有活动旧坐标才进入升级清单。",
        fix_native="共享 catalog 可暂时保留两种 alias，但单个模块不得无意同时引用旧/新实现。",
        test="核对 effective-pom/dependencyInsight 与每个模块的 libs.<alias> 使用，再检查最终制品。",
    ),
    _rule(
        "FJ-API-003", "P1", "核心解析/序列化调用",
        ("JSON.parse", "JSON.parseObject", "JSON.parseArray", "JSON.toJSONString", "JSON.toJSONBytes", "JSONObject", "JSONArray"), (),
        scope="SPECIAL", kinds=("source",), gate="legacy_file",
        concern="这是实际 fastjson1 调用点；每个输入、目标类型、Feature 和输出消费者都要纳入迁移清单。",
        fix_compat="多数常用调用可保留源码，但必须用真实 DTO/payload 做输入输出差分。",
        fix_native="改 v2 JSON/JSONObject/JSONArray API，并逐项适配重载、TypeReference 和 Feature。",
        test="每个调用点至少覆盖正常、null、非法输入、泛型和旧/新黄金输出；协议边界做四向读写。",
    ),
    _rule(
        "FJ-WRAP-001", "P1", "fastjson 包装类调用",
        ("JsonUtil", "FastJsonUtil", "包装类引用"), (),
        scope="SPECIAL", kinds=("source",), gate="legacy_project", confidence="MEDIUM",
        concern="业务代码通过内部 JSON 工具类间接调用 fastjson，文件本身没有旧 import，普通关键字扫描会漏掉。",
        fix_compat="先集中升级包装类，再回归所有调用方。",
        fix_native="包装类内部迁移 v2，并确认对外方法返回类型/异常/文本协议未改变。",
        test="包装类单测、所有调用方契约测试，以及 Redis/MQ/HTTP/DB 边界真实样本。",
    ),
    _rule(
        "FJ-API-999", "P1", "未分类 fastjson1 符号使用",
        ("旧 import 解析出的任意符号使用",), (),
        scope="SPECIAL", kinds=("source",), gate="legacy_file", confidence="MEDIUM",
        concern="该旧符号调用未落入更具体规则；兜底保留以避免 fastjson1→2 迁移代码漏扫。",
        fix_compat="在兼容包下重新编译并对照 API diff。",
        fix_native="查找 v2 对应公开 API，禁止仅做包名机械替换。",
        test="为该调用补最小编译与输入输出/异常回归。",
    ),
    _rule(
        "FJ-API-001", "P1", "旧包名/旧类型兜底",
        ("com.alibaba.fastjson",), (OLD_PACKAGE_PATTERN,),
        scope="NON_COMMENT", kinds=("source", "build", "config"), gate="always",
        concern="发现 fastjson1 命名空间。兼容包仍保留此包名；迁移原生 v2 时 import、FQN、XML/SPI 字符串和公共类型边界都要处理。",
        fix_compat="升级兼容包通常不改 import，但仍需执行行为回归和最终依赖检查。",
        fix_native="改为 com.alibaba.fastjson2 对应公开类型；公共接口中的 JSONObject/JSONArray 优先改为 DTO 或 Map/List。",
        test="编译全部 source set/profile；真实启动反射、SPI、XML Bean 和生成代码分支。",
    ),
    _rule(
        "FJ-API-002", "P0", "静态导入/别名",
        ("import static", " as "),
        (rf"\bimport\s+static\s+{OLD_PACKAGE_PATTERN}[^;\r\n]*", rf"\bimport\s+{OLD_PACKAGE_PATTERN}[^\r\n;]*\s+as\s+\w+"),
        scope="CODE", gate="always",
        concern="静态导入或语言别名会隐藏真实 fastjson 调用，仅搜索 JSON.xxx 会漏扫。",
        fix_compat="兼容包可保留调用，但建议取消通配静态导入，便于后续审计。",
        fix_native="改为显式 v2 类型/方法引用，并逐项映射 Feature。",
        test="覆盖无前缀 parseObject/toJSONString 调用及 Kotlin/Scala 别名调用。",
    ),
    _rule(
        "FJ-API-004", "P0", "兼容包高风险/删除 API",
        ("handleResovleTask", "setDefaultTypeKey", "toJSONBytesWithFastJsonConfig", "writeJSONStringWithFastJsonConfig", "writeJSONStringTo"),
        (r"\b(?:handleResovleTask|setDefaultTypeKey|toJSONBytesWithFastJsonConfig|writeJSONStringWithFastJsonConfig|writeJSONStringTo)\b",),
        gate="legacy_file",
        concern="这些低频 API 在兼容包或原生 v2 中可能缺失、签名变化或语义不同，容易产生编译/链接错误。",
        fix_compat="在兼容包 classpath 下重新编译；使用仍存在的公开 API 重写。",
        fix_native="使用 v2 JSONReader/JSONWriter/Context 等公开 API 重写，不迁移全局 typeKey。",
        test="兼容包和原生 v2 分别编译；验证输出字节、异常、flush/close 与 offset/length。",
    ),
    _rule(
        "FJ-API-005", "P1", "容器类型",
        ("JSONObject", "JSONArray"), (r"\b(?:JSONObject|JSONArray)\b",),
        gate="legacy_file",
        concern="fastjson1 与 fastjson2 的 JSONObject/JSONArray 不是同一 Java 类型，公共边界、泛型和强制转换会受影响。",
        fix_compat="通常无需改类型，但回归 fluent/clone/SQL Date 等低频方法。",
        fix_native="换 v2 容器；跨层或跨服务接口优先改明确 DTO 或 Map/List。",
        test="HTTP/RPC/Redis 边界、嵌套容器、null、clone、getObject/toJavaObject 和泛型转换。",
    ),
    _rule(
        "FJ-API-006", "P0", "容器低频 API",
        ("fluentAdd", "fluentAddAll", "fluentRetainAll", "getOrDefault", "clone", "getSqlDate", "getTimestamp", "RandomAccess", "JSONStreamAware"),
        (r"\b(?:fluentAdd|fluentAddAll|fluentRetainAll|getSqlDate|getTimestamp)\s*\(", r"\.\s*(?:getOrDefault|clone)\s*\(", r"\bJSONStreamAware\b", r"\bRandomAccess\b"),
        gate="legacy_file", confidence="MEDIUM",
        concern="容器的 fluent 返回类型、接口实现和低频方法在兼容包/v2 中存在源码或二进制兼容风险。",
        fix_compat="逐调用编译验证；必要时拆成普通 add/addAll 后显式返回容器。",
        fix_native="改为 v2 公开容器 API，避免依赖 RandomAccess/clone 等实现细节。",
        test="编译兼容包；验证返回类型、集合分支、SQL 日期、复制语义。",
    ),
    _rule(
        "FJ-API-007", "P1", "泛型类型引用",
        ("TypeReference", "LIST_STRING"), (r"\bTypeReference\b",),
        gate="legacy_file",
        concern="TypeReference 包名及部分常量/API 有变化，错误迁移会丢失嵌套泛型。",
        fix_compat="重新编译所有匿名 TypeReference；LIST_STRING 等常量单独核验。",
        fix_native="使用 v2 TypeReference；LIST_STRING 改为 new TypeReference<List<String>>() {}。",
        test="List/Map 嵌套、通配符、继承泛型与空集合反序列化。",
    ),
    _rule(
        "FJ-API-007L", "P0", "已删除 TypeReference 常量",
        ("TypeReference.LIST_STRING",), (r"\bTypeReference\s*\.\s*LIST_STRING\b",),
        gate="legacy_file",
        concern="TypeReference.LIST_STRING 在兼容包中已删除，会造成编译或二进制链接失败。",
        fix_compat="改为匿名 TypeReference<List<String>>，并重新编译调用方。",
        fix_native="使用 v2 new TypeReference<List<String>>() {}。",
        test="List<String> 正常、空数组、null、非法元素及预编译调用方 LinkageError。",
    ),
    _rule(
        "FJ-API-008", "P1", "JSONPath",
        ("JSONPath", "$..", "$[?("), (r"\bJSONPath\b", r"\$\.\.|\$\[\?\("),
        scope="NON_COMMENT", kinds=("source", "config"), gate="legacy_project",
        concern="JSONPath 表达式、重载、返回类型和修改操作不能靠包名替换证明兼容。",
        fix_compat="保留表达式但在兼容包下逐条执行。",
        fix_native="改为 com.alibaba.fastjson2.JSONPath；可用 JSONPath.of(expr).eval(root)，逐条调整差异。",
        test="每条生产表达式测试正常值、缺失值、数组、filter、set/remove/arrayAdd 和异常类型。",
    ),
    _rule(
        "FJ-API-009", "P0", "旧协议接口/补丁 API",
        ("JSONPatch", "JSONPathException", "JSONPObject", "JSONStreamAware", "JSONAware", "JSONSerializable"),
        (r"\b(?:JSONPatch|JSONPathException|JSONPObject|JSONStreamAware|JSONAware|JSONSerializable)\b",),
        gate="legacy_file",
        concern="旧协议接口和 JSONPatch 在兼容包/原生 v2 中可能缺失或签名变化。",
        fix_compat="以兼容包实际 API 为准重新编译，不能只做二进制替换。",
        fix_native="改 v2 对应公开 API；自定义输出优先 ObjectWriter，Patch 必须重新实现/核验。",
        test="patch add/remove/replace/test 黄金样本；自定义输出字节完全一致测试。",
    ),
    _rule(
        "FJ-API-010", "P0", "流式/底层 API",
        ("DefaultJSONParser", "JSONLexer", "JSONScanner", "SerializeWriter", "JSONSerializer", "JSONReader", "JSONWriter", "JSONValidator"),
        (r"\b(?:DefaultJSONParser|DefaultExtJSONParser|JSONLexer|JSONScanner|JSONReaderScanner|ParseContext|SymbolTable|SerializeWriter|JSONSerializer|JSONReader|JSONWriter|JSONValidator)\b",),
        gate="legacy_file",
        concern="1.x 流式/底层解析序列化类型与 v2 同名类型并非机械兼容，预编译代码尤其易出现 LinkageError。",
        fix_compat="重新编译并验证接口；无法重编译的 SDK 在仅兼容包 classpath 上启动调用。",
        fix_native="使用 v2 JSONReader/JSONWriter 工厂与公开方法重写。",
        test="流式大 JSON、多值、边界 EOF、关闭/flush、错误位置和异常类型。",
    ),
    _rule(
        "FJ-API-011", "P0", "内部实现 API",
        (".asm", ".parser.deserializer", ".serializer内部类", ".util", "TypeUtils", "FieldInfo", "JavaBeanInfo"),
        (
            rf"{OLD_PACKAGE_PATTERN}\.(?:asm|parser\.deserializer|util)\b",
            rf"{OLD_PACKAGE_PATTERN}\.serializer\.(?:ASMSerializerFactory|JavaBeanSerializer|SerializeBeanInfo|ListSerializer|MapSerializer)\b",
            r"\b(?:TypeUtils|ASMUtils|FieldInfo|JavaBeanInfo|IOUtils)\b",
        ),
        scope="NON_COMMENT", gate="legacy_file",
        concern="直接依赖 fastjson 内部实现，兼容包存在大量类/方法删除和签名变化。",
        fix_compat="优先移除内部依赖；必须保留时逐项对照 API diff 并重新编译。",
        fix_native="改 JSON.register、ObjectReader/ObjectWriter 或 Provider 等公开扩展点。",
        test="JDK17 编译与真实启动；捕获 NoClassDefFoundError/NoSuchMethodError/AbstractMethodError。",
    ),
    _rule(
        "FJ-SEC-001", "P0", "类型元数据",
        ("WriteClassName", "@type", "typeName", "typeKey", "NotWriteRootClassName"),
        (
            r"\b(?:WriteClassName|NotWriteRootClassName)\b",
            r"@(?:com\.alibaba\.fastjson(?:\.annotation)?\.)?JSONType\s*\([^)]*\b(?:typeName|typeKey)\s*=",
            r"['\"]@type['\"]",
        ),
        scope="NON_COMMENT", kinds=("source", "config"), gate="legacy_project",
        concern="Java 类名可能进入 HTTP/MQ/Redis/DB；外部可控 @type 是安全和协议审计点。",
        fix_compat="协议不需要多态则删除 WriteClassName；不得扩大 AutoType。",
        fix_native="需要写类型时用 JSONWriter.Feature.WriteClassName，并配调用点最小白名单；否则删除类型元数据。",
        test="四向读写；合法类型成功、旁支包和恶意类型失败，并核对告警/错误码。",
    ),
    _rule(
        "FJ-SEC-002", "P0", "AutoType",
        ("SupportAutoType", "setAutoTypeSupport", "addAccept", "addDeny", "AutoType", "autoTypeFilter", "ParserConfig"),
        (r"\b(?:SupportAutoType|setAutoTypeSupport|addAccept|addDeny|checkAutoType|AutoTypeCheckHandler|AutoTypeBeforeHandler|autoTypeFilter)\b", r"\bParserConfig\s*\.\s*getGlobalInstance\b"),
        gate="legacy_project",
        concern="全局 AutoType 或宽泛白名单是 P0 安全风险；正确的 autoTypeFilter 也必须人工确认前缀宽度。",
        fix_compat="关闭全局 AutoType，升级前/回滚时保持 SafeMode；只接受必要的确定类型。",
        fix_native="使用 JSONReader.autoTypeFilter(...) 的调用点最小白名单，禁止 com.、空串或业务根包。",
        test="白名单内类型、相邻包、未知类型、恶意 @type 和外部 Object/Class/Throwable 字段。",
    ),
    _rule(
        "FJ-SEC-003", "P0", "危险解析 Feature",
        ("SupportClassForName", "DisableSpecialKeyDetect", "IgnoreAutoType", "ErrorOnNotSupportAutoType"),
        (r"\b(?:SupportClassForName|DisableSpecialKeyDetect|IgnoreAutoType|ErrorOnNotSupportAutoType)\b",),
        gate="legacy_project",
        concern="这些 Feature 会影响 Class 加载、@type 检测或错误语义，不能按同名枚举替换。",
        fix_compat="禁止外部输入控制 Class；确认非法 @type 是忽略还是抛错。",
        fix_native="仅在受控调用点使用必要 Feature，外部输入保持严格默认。",
        test="含 Class 名、非法 @type、特殊 key 的输入及监控/状态码。",
    ),
    _rule(
        "FJ-SEC-006", "P1", "多态/宽类型 DTO 字段",
        ("Object field", "Class field", "Throwable field", "@JSONType(seeAlso)"),
        (
            r"(?m)^\s*(?:(?:public|protected|private|static|final|transient|volatile)\s+)*(?:Object|Class\s*<[^>]*>|Class|Throwable|Exception)\s+[A-Za-z_$][\w$]*\s*(?:=[^;]*)?;",
            r"(?m)^\s*(?:(?:public|private|protected|internal)\s+)?(?:val|var)\s+[A-Za-z_$][\w$]*\s*:\s*(?:Any\??|Class<[^>]*>|Throwable|Exception)",
            r"@(?:com\.alibaba\.fastjson(?:\.annotation)?\.)?JSONType\s*\([^)]*\bseeAlso\s*=",
        ),
        scope="CODE", gate="legacy_project", confidence="MEDIUM",
        concern="宽类型/多态字段可能依赖 @type、AutoType 或 seeAlso；迁移时既有安全边界也有协议兼容风险。",
        fix_compat="确认字段是否必须多态，收紧允许类型并避免开启全局 AutoType。",
        fix_native="优先改为明确 DTO/封闭类型；必须多态时使用调用点最小 autoTypeFilter/seeAlso。",
        test="合法子类型、相邻未授权类型、Class/Throwable 恶意输入、无 @type 与历史 @type 样本。",
    ),
    _rule(
        "FJ-BEH-001", "P0", "循环/共享引用",
        ("DisableCircularReferenceDetect", "ReferenceDetection", "$ref"),
        (r"\b(?:DisableCircularReferenceDetect|ReferenceDetection)\b", r"\$ref"),
        scope="NON_COMMENT", kinds=("source", "config"), gate="legacy_project",
        concern="v1 DisableCircularReferenceDetect 与 v2 ReferenceDetection 语义相反；v2 默认不检测引用。",
        fix_compat="核对 $ref 的 @/../路径文本及共享引用身份。",
        fix_native="需要保留 $ref 时显式使用 JSONWriter.Feature.ReferenceDetection；不要照搬旧 Disable。",
        test="共享对象、自循环、多层环、无环大图、签名/快照以及非 Java 消费者。",
    ),
    _rule(
        "FJ-BEH-002", "P1", "日期时间模型",
        ("Date", "Calendar", "Timestamp", "LocalDate", "LocalDateTime", "Instant", "ZonedDateTime", "OffsetDateTime"),
        (r"\b(?:java\.util\.Date|java\.sql\.Date|Date|Calendar|Timestamp|LocalDate|LocalDateTime|Instant|ZonedDateTime|OffsetDateTime|DateTime)\b",),
        gate="legacy_project", confidence="MEDIUM",
        concern="v1、兼容包和原生 v2 的 Date/java.time 默认表示不完全相同，DTO 字段可能改变线上协议。",
        fix_compat="对每个日期字段显式定义协议，不依赖兼容包默认值。",
        fix_native="使用 @JSONField(format=...)；旧 Date 毫秒协议用 format=\"millis\" 或 WriterUtilDateAsMillis。",
        test="UTC/本地时区、DST、locale、null、毫秒/ISO/自定义格式黄金样本。",
    ),
    _rule(
        "FJ-BEH-003", "P1", "日期/时区配置",
        ("WriteDateUseDateFormat", "UseISO8601DateFormat", "WriterUtilDateAsMillis", "dateFormat", "defaultTimeZone", "defaultLocale"),
        (
            r"\b(?:WriteDateUseDateFormat|UseISO8601DateFormat|WriterUtilDateAsMillis|DEFFAULT_DATE_FORMAT)\b",
            r"\b(?:JSON|JSONReader|JSONWriter|SerializeConfig|ParserConfig)\s*\.\s*(?:defaultTimeZone|defaultLocale|DEFFAULT_DATE_FORMAT)\b",
            r"\bsetDateFormat\s*\(",
            r"@(?:com\.alibaba\.fastjson\.annotation\.)?JSONField\s*\([^)]*\bformat\s*=",
        ),
        scope="NON_COMMENT", kinds=("source", "config"), gate="legacy_project",
        concern="全局日期、时区或 locale 配置会改变所有调用点，并可能造成并发/测试顺序污染。",
        fix_compat="记录旧配置和黄金样本，优先改局部配置。",
        fix_native="ISO 可用 JSON.toJSONString(value, \"iso8601\")；毫秒用 WriterUtilDateAsMillis；显式 ZoneId/format。",
        test="至少用两个 timezone/locale 运行同一黄金样本并检查精确文本。",
    ),
    _rule(
        "FJ-BEH-004", "P1", "宽松语法/字段匹配",
        ("SupportSmartMatch", "DisableFieldSmartMatch", "AllowUnQuotedFieldNames", "AllowSingleQuotes", "AllowComment", "AllowArbitraryCommas", "IgnoreNotMatch"),
        (r"\b(?:SupportSmartMatch|DisableFieldSmartMatch|AllowUnQuotedFieldNames|AllowSingleQuotes|AllowComment|AllowArbitraryCommas|IgnoreNotMatch)\b",),
        gate="legacy_project",
        concern="原生 v2 默认智能匹配和宽松 JSON 行为不同，字段可能静默丢失或旧数据解析失败。",
        fix_compat="保留旧输入样本，确认兼容包行为。",
        fix_native="只对可信旧数据局部开启 SupportSmartMatch/AllowUnQuotedFieldNames；优先修正输入契约。",
        test="snake_case/大小写、未知字段、单引号、注释、尾逗号、未加引号字段。",
    ),
    _rule(
        "FJ-BEH-004D", "P1", "疑似宽松 JSON 样本",
        ("未加引号字段", "单引号 JSON", "尾逗号"),
        (r"(?:\{|,)\s*[A-Za-z_$][\w$-]*\s*:", r"(?:\{|,)\s*'[^'\r\n]+'\s*:", r",\s*[}\]]"),
        scope="STRING", kinds=("source", "config"), gate="legacy_project", confidence="LOW",
        concern="字符串或 fixture 疑似使用 v1 可接受的宽松 JSON；原生 v2 严格默认下可能解析失败。",
        fix_compat="把该样本加入兼容包回归，确认它确实经过 fastjson 解析。",
        fix_native="优先把数据改成标准 JSON；只有可信存量数据才局部开启 AllowUnQuotedFieldNames/AllowSingleQuotes 等。",
        test="使用原始完整 payload 测试未引号字段、单引号、尾逗号、注释和非法输入拒绝。",
    ),
    _rule(
        "FJ-BEH-005", "P1", "Feature 映射",
        ("SerializerFeature", "parser.Feature", "JSONReader.Feature", "JSONWriter.Feature"),
        (r"\bSerializerFeature\s*\.\s*\w+", r"\b(?:Feature|JSONReader\.Feature|JSONWriter\.Feature)\s*\.\s*\w+"),
        gate="legacy_file",
        concern="SerializerFeature/parser.Feature 不能只按枚举名机械替换，默认值和语义需逐项确认。",
        fix_compat="记录每个调用点完整 Feature 集，执行输出/输入差分。",
        fix_native="SerializerFeature 映射到 JSONWriter.Feature；parser.Feature 映射到 JSONReader.Feature，逐项查证。",
        test="每个 Feature 用最小 DTO 和真实 payload 建立黄金样本。",
    ),
    _rule(
        "FJ-BEH-006", "P1", "null/默认值",
        ("WriteMapNullValue", "WriteNull", "NullAsDefaultValue"),
        (r"\b(?:WriteMapNullValue|WriteNullStringAsEmpty|WriteNullListAsEmpty|WriteNullNumberAsZero|WriteNullBooleanAsFalse|NullAsDefaultValue|WriteNulls)\b",),
        gate="legacy_project",
        concern="null、空集合、缺失字段和默认值输出可能改变协议。",
        fix_compat="保留旧 null 黄金样本。",
        fix_native="WriteMapNullValue 通常映射 JSONWriter.Feature.WriteNulls；其余策略逐项显式配置。",
        test="null 字段、空集合、缺字段、primitive/wrapper 和默认构造值。",
    ),
    _rule(
        "FJ-BEH-007", "P1", "数字/Map key",
        ("UseBigDecimal", "BigDecimal", "BrowserCompatible", "WriteLongAsString", "WriteNonStringKeyAsString"),
        (r"\b(?:UseBigDecimal|BigDecimal|BigInteger|BrowserCompatible|WriteLongAsString|WriteNonStringKeyAsString)\b",),
        gate="legacy_project", confidence="MEDIUM",
        concern="BigDecimal scale、科学计数、超 JS 安全整数和非字符串 Map key 可能改变文本或消费者语义。",
        fix_compat="记录精确字节与数值类型。",
        fix_native="显式选择 BrowserCompatible/WriteLongAsString/WriteNonStringKeyAsString 等目标策略。",
        test="scale、指数、小数、超过 2^53、负数和非字符串 key。",
    ),
    _rule(
        "FJ-BEH-008", "P1", "枚举",
        ("WriteEnumUsingToString", "WriteEnumUsingName", "WriteEnumUsingOrdinal", "ErrorOnEnumNotMatch"),
        (r"\b(?:WriteEnumUsingToString|WriteEnumUsingName|WriteEnumUsingOrdinal|ErrorOnEnumNotMatch)\b",),
        gate="legacy_project",
        concern="枚举 name/toString/ordinal 及未知值处理可能变化。",
        fix_compat="固定旧枚举样本和未知值行为。",
        fix_native="显式选择目标 JSONWriter/JSONReader Feature，避免依赖默认值。",
        test="已知、未知、null、定制 toString、ordinal 边界。",
    ),
    _rule(
        "FJ-BEH-009", "P1", "排序/签名/快照",
        ("MapSortField", "SortField", "OrderedField", "PrettyFormat", "sign", "digest", "snapshot", "golden"),
        (
            r"\b(?:MapSortField|SortField|OrderedField|PrettyFormat|QuoteFieldNames|UseSingleQuotes)\b",
            r"(?i)(?:JSON\s*\.\s*(?:toJSONString|toJSONBytes)[^\r\n]{0,240}\b(?:sign|signature|digest|hmac)\b|\b(?:sign|signature|digest|hmac)\b[^\r\n]{0,240}JSON\s*\.\s*(?:toJSONString|toJSONBytes))",
            r"(?i)(?:JSON\s*\.\s*(?:toJSONString|toJSONBytes)[^\r\n]{0,240}\b(?:snapshot|golden)\b|\b(?:snapshot|golden)\b[^\r\n]{0,240}JSON\s*\.\s*(?:toJSONString|toJSONBytes))",
        ),
        scope="NON_COMMENT", kinds=("source", "config"), gate="legacy_project", confidence="MEDIUM",
        concern="字段顺序、空白、引号或编码变化会破坏签名、哈希、快照和幂等逻辑。",
        fix_compat="升级前保存精确 UTF-8 字节黄金样本。",
        fix_native="显式固定 MapSortField/格式/charset；协议变化需版本化。",
        test="比较精确字节和签名结果，不能只比较解析后的 JSON 结构。",
    ),
    _rule(
        "FJ-BEH-010", "P1", "Bean 映射/命名",
        ("BeanToArray", "SupportArrayToBean", "FieldBased", "SupportNonPublicField", "PropertyNamingStrategy"),
        (r"\b(?:BeanToArray|SupportArrayToBean|FieldBased|SupportNonPublicField|IgnoreNonFieldGetter|SkipTransientField|PropertyNamingStrategy)\b",),
        gate="legacy_project",
        concern="字段/getter、private/transient、数组 Bean 和命名策略会改变字段集合或顺序。",
        fix_compat="用真实 DTO 验证构造与字段访问。",
        fix_native="逐项映射 Reader/Writer Feature 或注解，不改全局默认。",
        test="getter/field、private/transient、继承、数组 Bean、snake/Pascal/kebab 命名。",
    ),
    _rule(
        "FJ-BEH-011", "P1", "全局配置",
        ("JSON.DEFAULT_", "DEFAULT_PARSER_FEATURE", "DEFAULT_GENERATE_FEATURE", "SerializeConfig.global", "ParserConfig.global"),
        (r"\b(?:JSON\.DEFAULT_\w+|DEFAULT_(?:PARSER|GENERATE)_FEATURE|setDefaultTypeKey|setAsmEnable|setJacksonCompatible)\b", r"\b(?:ParserConfig|SerializeConfig)\s*\.\s*(?:global|getGlobalInstance)\b"),
        gate="legacy_project",
        concern="全局可变配置会污染所有调用点、线程和测试顺序；v2 Provider/Context 生命周期不同。",
        fix_compat="收敛为局部配置并记录初始化顺序。",
        fix_native="使用局部 Context/Provider 或 JSON.register；避免运行时全局切换。",
        test="并发、不同测试顺序、重复注册和多 Spring Context 隔离。",
    ),
    _rule(
        "FJ-MOD-001", "P1", "Fastjson 注解",
        ("@JSONField", "@JSONType", "@JSONCreator", "@JSONPOJOBuilder"),
        (r"@(?:com\.alibaba\.fastjson\.annotation\.)?(?:JSONField|JSONType|JSONCreator|JSONPOJOBuilder)\b",),
        gate="legacy_file",
        concern="注解包名、构造器、字段别名、日期格式、多态和序列化开关需要迁移并回归。",
        fix_compat="通常可保留旧注解，但要验证兼容包是否完整实现其参数。",
        fix_native="换 com.alibaba.fastjson2.annotation.*；保留参数后逐 DTO 做黄金样本。",
        test="serialize、deserialize、round-trip、构造器、别名、忽略字段和继承。",
    ),
    _rule(
        "FJ-MOD-002", "P1", "注解参数",
        ("serializeUsing", "deserializeUsing", "serialzeFeatures", "parseFeatures", "alternateNames", "unwrapped", "jsonDirect", "ordinal"),
        (r"\b(?:serializeUsing|deserializeUsing|serialzeFeatures|parseFeatures|format|alternateNames|unwrapped|jsonDirect|ordinal|serialize|deserialize)\s*=",),
        gate="legacy_file",
        concern="Fastjson 注解参数可能引用旧扩展类或依赖精确字段协议。",
        fix_compat="逐个参数核验实现和自定义类二进制兼容。",
        fix_native="自定义类改 ObjectWriter/ObjectReader；其余参数对照 v2 注解语义。",
        test="字段名、别名、raw JSON、顺序、format、serialize=false/deserialize=false。",
    ),
    _rule(
        "FJ-MOD-004", "P1", "Record/不可变模型",
        ("record", "data class", "@Value", "@Builder"),
        (r"\brecord\s+\w+", r"\bdata\s+class\s+\w+", r"@(?:Value|Builder|Jacksonized)\b"),
        gate="legacy_project", confidence="MEDIUM",
        concern="JDK17 record 在 1.2.83 可能输出 {} 或反序列化失败，v2 正常输出字段，可能造成契约突变或敏感字段暴露。",
        fix_compat="先建立旧/新响应样本并审计新增字段。",
        fix_native="明确 creator/builder；不应输出的组件加 v2 @JSONField(serialize=false)。",
        test="构造器反序列化、敏感字段、旧 {} 到新字段变化、不可变类和内部类。",
    ),
    _rule(
        "FJ-MOD-005", "P1", "MixIn",
        ("addMixIn", "mixIn", "addMixInAnnotations"),
        (r"\b(?:addMixIn|mixIn|addMixInAnnotations)\s*\(",),
        gate="legacy_project",
        concern="MixIn 注册 API、作用域和缓存生命周期可能变化。",
        fix_compat="验证有/无 MixIn 两组输出及并发隔离。",
        fix_native="迁移到 v2 MixIn 公开 API，并在确定初始化阶段注册。",
        test="有/无 MixIn、重复注册、并发和多测试 Context。",
    ),
    _rule(
        "FJ-EXT-001", "P0", "自定义序列化/反序列化",
        ("ObjectSerializer", "ObjectDeserializer", "SerializeConfig", "ParserConfig", "JSON.register"),
        (r"\b(?:ObjectSerializer|ObjectDeserializer|SerializeConfig|ParserConfig|putDeserializer|putSerializer)\b", r"\bJSON\s*\.\s*register\s*\("),
        gate="legacy_file",
        concern="扩展接口、注册 API、缓存与线程安全发生变化，是编译和行为高风险点。",
        fix_compat="在兼容包下重新编译并验证注册时机、泛型和异常。",
        fix_native="ObjectSerializer→ObjectWriter；ObjectDeserializer→ObjectReader；使用 JSON.register 或 Provider。",
        test="null、泛型、嵌套、异常、并发、重复注册和测试隔离。",
    ),
    _rule(
        "FJ-EXT-002", "P0", "Filter",
        ("SerializeFilter", "ValueFilter", "NameFilter", "PropertyFilter", "BeforeFilter", "AfterFilter"),
        (r"\b(?:SerializeFilter|NameFilter|ValueFilter|ContextValueFilter|PropertyFilter|PropertyPreFilter|SimplePropertyPreFilter|BeforeFilter|AfterFilter|LabelFilter)\b",),
        gate="legacy_file",
        concern="Filter 包名、接口签名、上下文和执行顺序可能变化。",
        fix_compat="逐 Filter 重新编译并核对顺序。",
        fix_native="换 com.alibaba.fastjson2.filter.*，逐接口适配签名。",
        test="Filter 顺序、上下文、null、嵌套对象、集合和并发。",
    ),
    _rule(
        "FJ-EXT-003", "P0", "解析扩展点",
        ("ExtraProcessor", "ExtraTypeProvider", "ParseProcess", "AutowiredObjectSerializer"),
        (r"\b(?:ExtraProcessor|ExtraTypeProvider|FieldTypeResolver|ParseProcess|ExtraProcessable|PropertyProcessable|AutowiredObjectSerializer|AutowiredObjectDeserializer)\b",),
        gate="legacy_file",
        concern="旧 parser/serializer 扩展点在 v2 中需要用 Reader/Writer/Provider 重写。",
        fix_compat="重新编译并验证 SPI/ServiceLoader。",
        fix_native="改公开 ObjectReader/ObjectWriter/Provider 模块扩展。",
        test="未知字段、动态字段类型、SPI 启动和异常路径。",
    ),
    _rule(
        "FJ-INT-001", "P0", "Spring HTTP 集成",
        ("FastJsonHttpMessageConverter", "FastJsonConfig", "FastJsonView", "FastJsonSockJsMessageCodec"),
        (r"\b(?:FastJsonHttpMessageConverter4?|FastJsonConfig|FastJsonView|FastJsonFilter|FastJsonContainer|FastJsonp\w*|MappingFastJsonValue|FastJsonSockJsMessageCodec|FastJsonJsonView|ResponseBodyAdvice)\b",),
        scope="NON_COMMENT", kinds=("source", "config", "build"), gate="legacy_project",
        concern="Spring 代际、Converter 顺序、媒体类型、charset、日期格式和错误响应都可能变化。",
        fix_compat="确认兼容包与当前 Spring/Boot 版本可用，复制并显式化旧配置。",
        fix_native="按 Spring5/Spring6 选择扩展模块；重新设置 FastJsonConfig Writer/Reader Features。",
        test="MockMvc/WebTestClient 端到端；正常/错误响应、媒体类型、中文、日期和 converter 优先级。",
    ),
    _rule(
        "FJ-INT-002", "P0", "Redis 集成",
        ("FastJsonRedisSerializer", "GenericFastJsonRedisSerializer", "RedisTemplate", "RedisSerializer"),
        (r"\b(?:FastJsonRedisSerializer|GenericFastJsonRedisSerializer|RedisTemplate|RedisSerializer)\b",),
        scope="NON_COMMENT", kinds=("source", "config"), gate="legacy_project", confidence="MEDIUM",
        concern="存量 Redis 字节、@type 和滚动发布新旧节点互读是上线高风险点。",
        fix_compat="优先确定 DTO 类型；升级前保存真实缓存样本。",
        fix_native="使用目标 v2 serializer；不能双向兼容时使用版本化 key，禁止直接覆盖存量值。",
        test="old-write/new-read、new-write/old-read、TTL、null、集合和真实存量样本。",
    ),
    _rule(
        "FJ-INT-003", "P0", "框架扩展",
        ("Retrofit2ConverterFactory", "FastJsonProvider", "Jersey", "Dubbo", "HSF", "Springfox", "SockJS"),
        (r"\b(?:Retrofit2ConverterFactory|FastJsonProvider|JAX-RS|Jersey|Dubbo|HSF|Springfox|SwaggerJsonSerializer|MonetaCodec|SockJS)\b",),
        scope="NON_COMMENT", kinds=("source", "config", "build"), gate="legacy_project",
        concern="旧 fastjson 支持类/扩展模块可能未迁移、被删除或需要独立 artifact。",
        fix_compat="逐集成确认兼容层是否包含目标类。",
        fix_native="选择对应 v2 extension 或替换支持实现，不能假定所有扩展与 core 同版本。",
        test="每个客户端/Provider/文档端点/WebSocket 实际启动和端到端调用。",
    ),
    _rule(
        "FJ-INT-004", "P1", "持久化/消息/缓存协议",
        ("Kafka", "RocketMQ", "RabbitMQ", "Jms", "Jdbc", "MyBatis", "CLOB"),
        (r"\b(?:Kafka(?:Template|Producer|Consumer)?|RocketMQ|RabbitMQ|JmsTemplate|JdbcTemplate|MyBatis|CLOB)\b",),
        scope="NON_COMMENT", kinds=("source",), gate="legacy_file", confidence="LOW",
        concern="该边界可能持久化或传输 fastjson 文本；需确认是否与已识别调用/serializer 关联。",
        fix_compat="收集生产 corpus 并验证兼容包双向读取。",
        fix_native="协议不兼容时版本化 topic/key/schema，不与库升级同时无版本改格式。",
        test="old-read/new-read、old-write/new-read、new-write/old-read、round-trip 四向差分。",
    ),
    _rule(
        "FJ-DEP-003", "P0", "扩展模块依赖",
        ("fastjson2-extension-spring5", "fastjson2-extension-spring6", "fastjson-support", "fastjson2-support"),
        (r"\b(?:fastjson2-extension-[\w.-]+|fastjson-support|fastjson2-support)\b",),
        scope="NON_COMMENT", kinds=("build", "config"), gate="always",
        concern="框架扩展版本与 core 不能机械统一，且 Spring5/Spring6 包不同。",
        fix_compat="核对兼容包 POM 与当前框架版本。",
        fix_native="按实际 Spring/WebFlux/Redis/JAX-RS 等选择独立扩展并确认仓库存在。",
        test="dependency tree、真实启动、自动装配和框架端到端测试。",
    ),
    _rule(
        "FJ-DEP-005", "P0", "反射/SPI/配置类名",
        ("Class.forName", "ServiceLoader", "spring.factories", "AutoConfiguration.imports"),
        (rf"\b(?:Class\s*\.\s*forName|ServiceLoader)[^;\r\n]{{0,300}}{OLD_PACKAGE_PATTERN}", rf"(?:class\s*=|spring\.factories|AutoConfiguration\.imports)[^\r\n]{{0,300}}{OLD_PACKAGE_PATTERN}"),
        scope="NON_COMMENT", kinds=("source", "config"), gate="always",
        concern="仅改 import 会漏掉反射字符串、SPI、XML Bean 和自动装配类名。",
        fix_compat="兼容包保留旧包名时验证目标类仍存在。",
        fix_native="将字符串类名迁移到对应 v2 公开类型，并覆盖真实加载分支。",
        test="真实启动反射、SPI、Spring factories/XML Bean 分支。",
    ),
    _rule(
        "FJ-DEP-006", "P1", "JPMS 模块",
        ("requires fastjson", "requires com.alibaba.fastjson2", "Automatic-Module-Name"),
        (r"\brequires\s+(?:fastjson|com\.alibaba\.fastjson2)\s*;", r"Automatic-Module-Name\s*:\s*fastjson\b"),
        scope="NON_COMMENT", kinds=("source", "config", "build"), gate="always",
        concern="兼容包自动模块仍为 fastjson，原生 v2 模块名为 com.alibaba.fastjson2；错误共存会冲突。",
        fix_compat="module-info 保留 requires fastjson，并确保 classpath/module-path 只有一个旧包实现。",
        fix_native="改 requires com.alibaba.fastjson2。",
        test="必须在 module-path 模式真实启动，而不只在 classpath 编译。",
    ),
    _rule(
        "FJ-DEP-007", "P0", "SafeMode/全局安全配置",
        ("fastjson.parser.safeMode", "fastjson2.parser.safeMode", "JAVA_TOOL_OPTIONS", "-Dfastjson"),
        (r"(?:fastjson|fastjson2)\.parser\.(?:safeMode|autoTypeSupport|deny)", r"(?:JAVA_TOOL_OPTIONS|-Dfastjson\w*\.[\w.]+)"),
        scope="NON_COMMENT", kinds=("source", "config", "build"), gate="always", flags=re.IGNORECASE,
        concern="升级和回滚的 JVM 安全参数必须实际进入目标进程；配置文件存在不等于生效。",
        fix_compat="升级前和回滚到 1.2.83 时保持 -Dfastjson.parser.safeMode=true。",
        fix_native="继续保持严格 AutoType 策略；不要因为 v2 而扩大白名单。",
        test="读取目标进程 JVM 参数，并用恶意 @type/合法白名单用例验证。",
    ),
    _rule(
        "FJ-META-001", "P2", "版本常量",
        ("JSON.VERSION",), (r"\bJSON\s*\.\s*VERSION\b",),
        gate="legacy_project",
        concern="JSON.VERSION 是编译期常量，可能被内联；2.0.62 实测文本也可能显示 2.0.61，不能判定制品版本。",
        fix_compat="删除基于 JSON.VERSION 的运行时分支。",
        fix_native="通过依赖树、SBOM、MANIFEST 或构建元数据暴露版本。",
        test="核对最终制品依赖树和解包内容，而不是日志常量。",
    ),
    _rule(
        "FJ-META-002", "P2", "Unicode 转义/混淆",
        ("\\uXXXX",), (r"\\u(?:0063|0043)\\u(?:006f|004f)\\u(?:006d|004d)",),
        scope="NON_COMMENT", kinds=("source", "config"), gate="always", confidence="LOW",
        concern="Unicode 转义可能隐藏包名/调用，普通文本搜索会漏扫。",
        fix_compat="人工确认转义后的标识符和字符串。",
        fix_native="移除混淆并使用显式 v2 类型。",
        test="编译后检查常量池/最终制品，并审计代码来源。",
    ),
)


COMPILED_RULES: dict[str, tuple[re.Pattern[str], ...]] = {
    rule.rule_id: tuple(re.compile(pattern, rule.flags) for pattern in rule.patterns)
    for rule in RULES
}

RULE_BY_ID = {rule.rule_id: rule for rule in RULES}


def _preserve_newline(targets: Sequence[list[str]], text: str, index: int) -> None:
    if text[index] in "\r\n":
        for target in targets:
            target[index] = text[index]


def _groovy_slashy_start(text: str, index: int) -> bool:
    """Conservative recognition of Groovy slashy literals (not division)."""

    cursor = index - 1
    while cursor >= 0 and text[cursor] in " \t":
        cursor -= 1
    return cursor < 0 or text[cursor] in "=(:,[!&|?{;>\n\r"


def _scala_has_interpolator(text: str, quote_index: int) -> bool:
    prefix = re.search(r"[A-Za-z_$][\w$]*$", text[:quote_index])
    return bool(prefix and prefix.end() == quote_index)


def _interpolation_enabled(language: str, quote: str, text: str, quote_index: int) -> bool:
    if language in {".kt", ".kts"}:
        return quote in {'"', '"""'}
    if language == ".scala":
        return quote in {'"', '"""'} and _scala_has_interpolator(text, quote_index)
    if language in {".groovy", ".gradle"}:
        return quote in {'"', '"""', "/", "$/"}
    return False


def _find_interpolation_end(
    text: str, start: int, limit: int, *, nested_block_comments: bool
) -> int | None:
    """Find the closing brace of ${...}, ignoring braces inside nested strings/comments."""

    depth = 1
    state = "NORMAL"
    quote = ""
    block_depth = 0
    i = start + 2
    while i < limit:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < limit else ""
        tri = text[i : i + 3]
        if state == "NORMAL":
            if ch == "/" and nxt == "/":
                state = "LINE_COMMENT"
                i += 2
                continue
            if ch == "/" and nxt == "*":
                state = "BLOCK_COMMENT"
                block_depth = 1
                i += 2
                continue
            if tri in {'"""', "'''"}:
                state = "TRIPLE_STRING"
                quote = tri
                i += 3
                continue
            if ch in {'"', "'"}:
                state = "STRING"
                quote = ch
                i += 1
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return i
            i += 1
            continue
        if state == "LINE_COMMENT":
            if ch in "\r\n":
                state = "NORMAL"
            i += 1
            continue
        if state == "BLOCK_COMMENT":
            if nested_block_comments and ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
                continue
            if ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
                if block_depth == 0:
                    state = "NORMAL"
                continue
            i += 1
            continue
        if state == "STRING":
            if ch == "\\" and i + 1 < limit:
                i += 2
                continue
            if ch == quote or ch in "\r\n":
                state = "NORMAL"
            i += 1
            continue
        if state == "TRIPLE_STRING":
            if tri == quote:
                i += 3
                state = "NORMAL"
            else:
                i += 1
    return None


def build_source_views(
    text: str, *, nested_block_comments: bool = False, language: str = ""
) -> tuple[str, str, str]:
    """Return non-comment, code-only and string-only views with stable offsets."""

    non_comment = [" "] * len(text)
    code = [" "] * len(text)
    strings = [" "] * len(text)
    state = "NORMAL"
    quote = ""
    interpolation_allowed = False
    block_depth = 0
    i = 0

    def expose_interpolation(start: int) -> int | None:
        closing = _find_interpolation_end(
            text, start, len(text), nested_block_comments=nested_block_comments
        )
        if closing is None:
            return None
        non_comment[start] = "$"
        non_comment[start + 1] = "{"
        non_comment[closing] = "}"
        inner_start = start + 2
        inner_non, inner_code, inner_strings = build_source_views(
            text[inner_start:closing],
            nested_block_comments=nested_block_comments,
            language=language,
        )
        for local, value in enumerate(inner_non):
            absolute = inner_start + local
            non_comment[absolute] = value
            code[absolute] = inner_code[local]
            strings[absolute] = inner_strings[local]
        return closing + 1

    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        tri = text[i : i + 3]

        if state == "NORMAL":
            if ch in "\r\n":
                _preserve_newline((non_comment, code, strings), text, i)
                i += 1
                continue
            if ch == "/" and nxt == "/":
                state = "LINE_COMMENT"
                i += 2
                continue
            if ch == "/" and nxt == "*":
                state = "BLOCK_COMMENT"
                block_depth = 1
                i += 2
                continue
            if language in {".groovy", ".gradle"} and ch == "$" and nxt == "/":
                non_comment[i] = ch
                non_comment[i + 1] = nxt
                state = "DOLLAR_SLASHY_STRING"
                interpolation_allowed = True
                i += 2
                continue
            if language in {".groovy", ".gradle"} and ch == "/" and _groovy_slashy_start(text, i):
                non_comment[i] = ch
                state = "SLASHY_STRING"
                interpolation_allowed = True
                i += 1
                continue
            if tri in {'"""', "'''"}:
                quote = tri
                interpolation_allowed = _interpolation_enabled(language, quote, text, i)
                for pos in range(i, min(i + 3, len(text))):
                    non_comment[pos] = text[pos]
                state = "TRIPLE_STRING"
                i += 3
                continue
            if ch in {'"', "'"}:
                quote = ch
                interpolation_allowed = _interpolation_enabled(language, quote, text, i)
                non_comment[i] = ch
                state = "STRING"
                i += 1
                continue
            non_comment[i] = ch
            code[i] = ch
            i += 1
            continue

        if state == "LINE_COMMENT":
            if ch in "\r\n":
                _preserve_newline((non_comment, code, strings), text, i)
                state = "NORMAL"
                interpolation_allowed = False
            i += 1
            continue

        if state == "BLOCK_COMMENT":
            if ch in "\r\n":
                _preserve_newline((non_comment, code, strings), text, i)
                i += 1
                continue
            if nested_block_comments and ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
                continue
            if ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
                if block_depth == 0:
                    state = "NORMAL"
                continue
            i += 1
            continue

        if state == "STRING":
            if ch in "\r\n":
                _preserve_newline((non_comment, code, strings), text, i)
                # Recover both quote forms; Scala Symbols/Groovy chars must not mask later lines.
                state = "NORMAL"
                interpolation_allowed = False
                i += 1
                continue
            if ch == "\\" and i + 1 < len(text):
                non_comment[i] = ch
                strings[i] = ch
                non_comment[i + 1] = text[i + 1]
                strings[i + 1] = text[i + 1]
                i += 2
                continue
            if language == ".scala" and ch == "$" and nxt == "$":
                non_comment[i] = strings[i] = ch
                non_comment[i + 1] = strings[i + 1] = nxt
                i += 2
                continue
            if interpolation_allowed and ch == "$" and nxt == "{":
                after = expose_interpolation(i)
                if after is not None:
                    i = after
                    continue
            non_comment[i] = ch
            if ch != quote:
                strings[i] = ch
            if ch == quote:
                state = "NORMAL"
                interpolation_allowed = False
            i += 1
            continue

        if state == "SLASHY_STRING":
            if ch in "\r\n":
                _preserve_newline((non_comment, code, strings), text, i)
                i += 1
                continue
            if ch == "\\" and i + 1 < len(text):
                non_comment[i] = ch
                strings[i] = ch
                non_comment[i + 1] = text[i + 1]
                strings[i + 1] = text[i + 1]
                i += 2
                continue
            if interpolation_allowed and ch == "$" and nxt == "{":
                after = expose_interpolation(i)
                if after is not None:
                    i = after
                    continue
            non_comment[i] = ch
            if ch == "/":
                state = "NORMAL"
                interpolation_allowed = False
            else:
                strings[i] = ch
            i += 1
            continue

        if state == "DOLLAR_SLASHY_STRING":
            if ch in "\r\n":
                _preserve_newline((non_comment, code, strings), text, i)
                i += 1
                continue
            if ch == "/" and nxt == "$":
                non_comment[i] = ch
                non_comment[i + 1] = nxt
                i += 2
                state = "NORMAL"
                interpolation_allowed = False
                continue
            if ch == "$" and nxt == "$":
                non_comment[i] = strings[i] = ch
                non_comment[i + 1] = strings[i + 1] = nxt
                i += 2
                continue
            if interpolation_allowed and ch == "$" and nxt == "{":
                after = expose_interpolation(i)
                if after is not None:
                    i = after
                    continue
            non_comment[i] = ch
            strings[i] = ch
            i += 1
            continue

        if state == "TRIPLE_STRING":
            if tri == quote:
                for pos in range(i, min(i + 3, len(text))):
                    non_comment[pos] = text[pos]
                i += 3
                state = "NORMAL"
                interpolation_allowed = False
                continue
            if language in {".groovy", ".gradle"} and ch == "\\" and nxt == "$":
                non_comment[i] = strings[i] = ch
                non_comment[i + 1] = strings[i + 1] = nxt
                i += 2
                continue
            if language == ".scala" and ch == "$" and nxt == "$":
                non_comment[i] = strings[i] = ch
                non_comment[i + 1] = strings[i + 1] = nxt
                i += 2
                continue
            if interpolation_allowed and ch == "$" and nxt == "{":
                after = expose_interpolation(i)
                if after is not None:
                    i = after
                    continue
            non_comment[i] = ch
            if ch in "\r\n":
                _preserve_newline((non_comment, code, strings), text, i)
            else:
                strings[i] = ch
            i += 1

    return "".join(non_comment), "".join(code), "".join(strings)


def mask_xml_comments(text: str) -> str:
    chars = list(text)
    for match in re.finditer(r"<!--.*?-->", text, re.DOTALL):
        for pos in range(match.start(), match.end()):
            if chars[pos] not in "\r\n":
                chars[pos] = " "
    return "".join(chars)


def mask_hash_comments(text: str, *, properties: bool = False) -> str:
    chars = list(text)
    offset = 0
    for line in text.splitlines(keepends=True):
        stripped = line.lstrip()
        if stripped.startswith("#") or (properties and stripped.startswith("!")):
            for pos in range(offset, offset + len(line)):
                if chars[pos] not in "\r\n":
                    chars[pos] = " "
        elif not properties:
            single = False
            double = False
            escaped = False
            for local, ch in enumerate(line):
                if escaped:
                    escaped = False
                    continue
                if ch == "\\":
                    escaped = True
                    continue
                if ch == "'" and not double:
                    single = not single
                elif ch == '"' and not single:
                    double = not double
                elif ch == "#" and not single and not double and (
                    local == 0 or line[local - 1].isspace()
                ):
                    for pos in range(offset + local, offset + len(line)):
                        if chars[pos] not in "\r\n":
                            chars[pos] = " "
                    break
        offset += len(line)
    return "".join(chars)


def mask_yaml_comments(text: str) -> str:
    """Mask YAML comments without treating # lines inside |/> block scalars as comments."""

    masked = list(mask_hash_comments(text))
    lines = text.splitlines(keepends=True)
    offset = 0
    block_indent: int | None = None
    for line in lines:
        content = line.rstrip("\r\n")
        stripped = content.lstrip(" ")
        indent = len(content) - len(stripped)
        if block_indent is not None:
            if stripped and indent > block_indent:
                for pos in range(offset, offset + len(line)):
                    masked[pos] = text[pos]
                offset += len(line)
                continue
            if stripped:
                block_indent = None
        if re.search(r":\s*[>|][+-]?\s*(?:#.*)?$", content):
            block_indent = indent
        offset += len(line)
    return "".join(masked)


def build_views(text: str, path: Path, kind: str) -> tuple[str, str, str]:
    lower_name = path.name.lower()
    suffix = path.suffix.lower()
    if kind == "source" or suffix in {".gradle", ".kts", ".groovy", ".scala"}:
        nested = suffix in {".kt", ".kts", ".scala"}
        return build_source_views(text, nested_block_comments=nested, language=suffix)
    if suffix in {".xml", ".html", ".jspx"} or lower_name == "pom.xml":
        view = mask_xml_comments(text)
        return view, view, view
    if suffix in {".yml", ".yaml"}:
        view = mask_yaml_comments(text)
        return view, view, view
    if suffix in {".toml", ".ini", ".cfg"}:
        view = mask_hash_comments(text)
        return view, view, view
    if suffix == ".properties":
        view = mask_hash_comments(text, properties=True)
        return view, view, view
    return text, text, text


def decode_source(data: bytes) -> tuple[str, str, str]:
    bom_encodings = (
        (b"\xff\xfe\x00\x00", "utf-32"),
        (b"\x00\x00\xfe\xff", "utf-32"),
        (b"\xef\xbb\xbf", "utf-8-sig"),
        (b"\xff\xfe", "utf-16"),
        (b"\xfe\xff", "utf-16"),
    )
    for bom, encoding in bom_encodings:
        if not data.startswith(bom):
            continue
        try:
            return data.decode(encoding), encoding, ""
        except UnicodeError as exc:
            return (
                data.decode(encoding, errors="replace"),
                f"{encoding}-replacement",
                f"{encoding} BOM 内容损坏，已替换无法解码字节：{exc}",
            )
    try:
        return data.decode("utf-8"), "utf-8", ""
    except UnicodeDecodeError:
        try:
            return data.decode("gb18030"), "gb18030", "文件不是 UTF-8，已按 GB18030 解码"
        except UnicodeDecodeError as exc:
            text = data.decode("utf-8", errors="replace")
            return text, "utf-8-replacement", f"存在无法解码字节：{exc}"


def classify_path(path: Path) -> tuple[str, str]:
    name = path.name
    lower_name = name.lower()
    suffix = path.suffix.lower()
    if suffix in SOURCE_EXTENSIONS and lower_name not in {
        "build.gradle.kts",
        "settings.gradle.kts",
    }:
        return "source", suffix.lstrip(".")
    if name in BUILD_NAMES or lower_name in {item.lower() for item in BUILD_NAMES} or suffix in {".gradle", ".bzl"}:
        return "build", "build-config"
    if (
        suffix in {item.lower() for item in CONFIG_EXTENSIONS}
        or name in SPECIAL_TEXT_NAMES
        or lower_name in {item.lower() for item in SPECIAL_TEXT_NAMES}
        or "META-INF" in path.parts
    ):
        return "config", suffix.lstrip(".") or "config"
    if suffix in ARCHIVE_EXTENSIONS:
        return "archive", suffix.lstrip(".")
    return "ignored", "unknown"


def detect_source_set(path: Path) -> str:
    parts = [part.lower() for part in path.parts]
    if any(part in {"test", "tests", "testfixtures", "integrationtest", "integration-test"} for part in parts):
        return "test"
    if any(part in {"generated", "generated-sources", "target", "build", "out"} for part in parts):
        return "generated"
    if "resources" in parts:
        return "resources"
    if "main" in parts:
        return "main"
    if path.name in BUILD_NAMES or path.suffix.lower() == ".gradle":
        return "build"
    return "unknown"


def matches_user_exclude(relative: str, patterns: Sequence[str]) -> bool:
    normalized = relative.replace("\\", "/")
    return any(fnmatch.fnmatch(normalized, pattern) or fnmatch.fnmatch(Path(normalized).name, pattern) for pattern in patterns)


def discover_files(
    root: Path,
    *,
    exclude_patterns: Sequence[str],
    include_generated: bool,
    scan_archives: bool,
    follow_links: bool,
) -> tuple[list[Path], set[Path], Counter[str], list[ScanIssue]]:
    candidates: list[Path] = []
    marker_roots: set[Path] = set()
    skipped: Counter[str] = Counter()
    issues: list[ScanIssue] = []
    excluded_dirs = set(DEFAULT_EXCLUDED_DIRS)
    if include_generated or scan_archives:
        excluded_dirs -= {"target", "build", "out"}

    root_resolved = root.resolve()
    visited_dirs: set[Path] = set()

    def walk_error(error: OSError) -> None:
        issues.append(ScanIssue(str(getattr(error, "filename", root)), "DIRECTORY_ENUM_ERROR", str(error), "ERROR"))

    for current, dirs, files in os.walk(root, followlinks=follow_links, onerror=walk_error):
        current_path = Path(current)
        try:
            resolved_current = current_path.resolve(strict=True)
            resolved_current.relative_to(root_resolved)
        except (OSError, ValueError) as exc:
            issues.append(ScanIssue(str(current_path), "LINK_OUTSIDE_ROOT", str(exc), "ERROR"))
            dirs[:] = []
            continue
        if resolved_current in visited_dirs:
            issues.append(ScanIssue(str(current_path), "DIRECTORY_LINK_CYCLE", "目录真实路径已访问，已停止递归", "WARNING"))
            dirs[:] = []
            continue
        visited_dirs.add(resolved_current)

        if (current_path / ".git").exists() or any(marker in files for marker in PROJECT_MARKERS):
            marker_roots.add(current_path.resolve())

        kept_dirs: list[str] = []
        for directory in dirs:
            child = current_path / directory
            rel = child.relative_to(root).as_posix()
            if directory in excluded_dirs or matches_user_exclude(rel, exclude_patterns):
                skipped[f"排除目录:{directory}"] += 1
                continue
            if child.is_symlink() and not follow_links:
                skipped["符号链接目录"] += 1
                continue
            if follow_links:
                try:
                    child.resolve(strict=True).relative_to(root_resolved)
                except (OSError, ValueError) as exc:
                    skipped["越界/失效符号链接目录"] += 1
                    issues.append(ScanIssue(str(child), "LINK_OUTSIDE_ROOT", str(exc), "ERROR"))
                    continue
            kept_dirs.append(directory)
        dirs[:] = kept_dirs

        for filename in files:
            path = current_path / filename
            rel = path.relative_to(root).as_posix()
            if matches_user_exclude(rel, exclude_patterns):
                skipped["用户排除文件"] += 1
                continue
            if path.is_symlink() and not follow_links:
                skipped["符号链接文件"] += 1
                continue
            if follow_links and path.is_symlink():
                try:
                    path.resolve(strict=True).relative_to(root_resolved)
                except (OSError, ValueError) as exc:
                    skipped["越界/失效符号链接文件"] += 1
                    issues.append(ScanIssue(str(path), "LINK_OUTSIDE_ROOT", str(exc), "ERROR"))
                    continue
            kind, _ = classify_path(path)
            generated_path = any(part.lower() in {"target", "build", "out"} for part in path.relative_to(root).parts[:-1])
            if generated_path and not include_generated and kind != "archive":
                skipped["生成目录中的非archive文件"] += 1
                continue
            if kind == "archive" and not scan_archives:
                skipped["未启用 archive 扫描"] += 1
                continue
            if kind == "ignored":
                skipped["非候选文件"] += 1
                continue
            candidates.append(path)

    if not marker_roots:
        marker_roots.add(root.resolve())
    return sorted(candidates, key=lambda value: value.as_posix().lower()), marker_roots, skipped, issues


def nearest_project_root(path: Path, marker_roots: set[Path], scan_root: Path) -> Path:
    current = path.parent.resolve()
    root_resolved = scan_root.resolve()
    while True:
        if current in marker_roots:
            return current
        if current == root_resolved or current.parent == current:
            break
        current = current.parent
    return root_resolved


def project_labels(project_root: Path, scan_root: Path) -> tuple[str, str]:
    try:
        relative = project_root.resolve().relative_to(scan_root.resolve())
        parts = relative.parts
    except ValueError:
        parts = (project_root.name,)
    if not parts:
        return scan_root.name, "."
    return parts[0], "/".join(parts)


def detect_build_tool(project_root: Path) -> str:
    if (project_root / "pom.xml").exists():
        return "Maven"
    if (project_root / "build.gradle").exists() or (project_root / "build.gradle.kts").exists():
        return "Gradle"
    if (project_root / "build.sbt").exists():
        return "SBT"
    if (project_root / "ivy.xml").exists():
        return "Ivy"
    return "unknown"


def line_starts(text: str) -> list[int]:
    starts = [0]
    for match in re.finditer(r"\n", text):
        starts.append(match.end())
    return starts


def offset_to_line_column(starts: Sequence[int], offset: int) -> tuple[int, int]:
    index = bisect.bisect_right(starts, max(0, offset)) - 1
    return index + 1, max(0, offset - starts[index]) + 1


def brace_pairs(code_view: str) -> dict[int, int]:
    stack: list[int] = []
    pairs: dict[int, int] = {}
    for index, char in enumerate(code_view):
        if char == "{":
            stack.append(index)
        elif char == "}" and stack:
            opening = stack.pop()
            pairs[opening] = index
    return pairs


CLASS_DECL_RE = re.compile(
    r"\b(?P<kind>@interface|class|interface|enum|record|object|trait)\s+"
    r"(?P<name>(?:[^\W\d]|[$_])(?:[\w$])*)[^;{}]{0,1200}?\{",
    re.MULTILINE,
)

# A declaration parameter list may contain function types, annotations and default calls.
# Keeping parentheses structurally bounded prevents one regex match from swallowing the
# following method declaration while still covering the common nested forms.
JVM_PARAMETER_LIST = (
    r"\((?:[^(){};]|\((?:[^(){};]|\([^(){};]*\))*\)){0,1500}\)"
)

KOTLIN_METHOD_RE = re.compile(
    r"(?m)^[ \t]*(?P<signature>(?:(?:public|private|protected|internal|open|final|abstract|override|suspend|inline|operator|infix|tailrec|external)\s+)*"
    r"fun\s+(?:<[^>{}]{0,300}>\s*)?(?:[\w$.<>?]+\s*\.\s*)?(?P<name>`[^`]+`|(?:[^\W\d]|[$_])(?:[\w$])*)\s*"
    + JVM_PARAMETER_LIST
    + r"[^;{}=]{0,800}\{)"
)

SCALA_METHOD_RE = re.compile(
    r"(?m)^[ \t]*(?P<signature>(?:(?:private|protected|public|override|final|implicit|inline|transparent)\s+)*"
    r"def\s+(?P<name>(?:[^\W\d]|[$_])(?:[\w$])*|[^\s(]+)\s*(?:\[[^\]{}]{0,300}\]\s*)?"
    + r"(?:" + JVM_PARAMETER_LIST + r"\s*)+"
    + r"[^;{}]{0,800}\{)"
)

JAVA_METHOD_RE = re.compile(
    r"(?m)^[ \t]*(?P<signature>"
    r"(?:(?:@[A-Za-z_$][\w$]*(?:\s*\([^()\r\n]*\))?)[ \t]*(?:\r?\n[ \t]*)?)*"
    r"(?:(?:public|protected|private|static|final|abstract|synchronized|native|strictfp|default|transient)\s+)*"
    r"(?:<[^;{}()]{1,300}>\s*)?"
    r"(?:(?:[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*(?:\s*<[^;{}()]{0,500}>)?(?:\s*\[\s*\])?\s+)+)?"
    r"(?P<name>(?:[^\W\d]|[$_])(?:[\w$])*)\s*\([^;{}]{0,1600}\)\s*"
    r"(?:throws\s+[^;{}]{1,800})?\{)"
)

KOTLIN_EXPRESSION_METHOD_RE = re.compile(
    r"(?m)^[ \t]*(?P<signature>"
    r"(?:(?:public|private|protected|internal|open|final|abstract|override|suspend|inline|operator|infix|tailrec|external)\s+)*"
    r"fun\s+(?:<[^>{}]{0,300}>\s*)?"
    r"(?:[A-Za-z_$][\w$]*(?:\s*<[^(){};\r\n]{1,300}>)?"
    r"(?:\s*\.\s*[A-Za-z_$][\w$]*(?:\s*<[^(){};\r\n]{1,300}>)?)*\??\s*\.\s*)?"
    r"(?P<name>`[^`]+`|(?:[^\W\d]|[$_])(?:[\w$])*)\s*"
    + JVM_PARAMETER_LIST
    + r"[^;{}=]{0,800}=)"
)

SCALA_EXPRESSION_METHOD_RE = re.compile(
    r"(?m)^[ \t]*(?P<signature>"
    r"(?:(?:private|protected|public|override|final|implicit|inline|transparent)\s+)*"
    r"def\s+(?P<name>(?:[^\W\d]|[$_])(?:[\w$])*|[^\s(\[]+)\s*"
    + r"(?:\[[^\]{}]{0,300}\]\s*)?(?:" + JVM_PARAMETER_LIST + r"\s*)*"
    r"(?:(?:=>)|[^;{}=]){0,800}=)"
)

COMPACT_JAVA_METHOD_RE = re.compile(
    r"(?P<signature>(?:(?:public|protected|private|static|final|abstract|synchronized|default)\s+)*"
    r"(?:[A-Za-z_$][\w$<>?.\[\],]*\s+)+(?P<name>[A-Za-z_$][\w$]*)\s*"
    r"\([^;{}]{0,1000}\)\s*(?:throws\s+[^;{}]{1,500})?\{)"
)

DECLARATION_METHOD_RE = re.compile(
    r"(?m)^[ \t]*(?P<signature>(?:(?:public|protected|private|abstract|default|override|suspend|external)\s+)*"
    r"(?:(?:fun|def)\s+)?(?:[A-Za-z_$][\w$<>?.\[\],]*\s+)?"
    r"(?P<name>[A-Za-z_$][\w$]*)\s*\([^;{}]{0,1200}\)[^;{}]{0,500};)"
)

CONTROL_NAMES = {
    "if", "for", "while", "switch", "catch", "synchronized", "try", "do", "else",
    "when", "new", "return", "throw", "assert", "super", "this",
}


def _normalized_signature(signature: str) -> str:
    return re.sub(r"\s+", " ", signature).strip()[:1000]


def _expression_body_end(
    text: str,
    code_view: str,
    starts: Sequence[int],
    match: re.Match[str],
    pairs: dict[int, int],
) -> int:
    equals = match.end() - 1
    cursor = equals + 1
    while cursor < len(code_view) and code_view[cursor].isspace():
        cursor += 1
    if cursor < len(code_view) and code_view[cursor] == "{" and cursor in pairs:
        return pairs[cursor] + 1

    declaration_line, _ = offset_to_line_column(starts, match.start())
    line_start = starts[declaration_line - 1]
    declaration_text = text[line_start:match.end()]
    indent_text = declaration_text[: len(declaration_text) - len(declaration_text.lstrip(" \t"))]
    declaration_indent = len(indent_text.expandtabs(4))
    first_line_end = text.find("\n", match.end())
    if first_line_end < 0:
        return len(text)
    end_offset = first_line_end
    body_seen = bool(code_view[match.end() : first_line_end].strip())

    for index in range(declaration_line, len(starts)):
        current_start = starts[index]
        current_end = starts[index + 1] - 1 if index + 1 < len(starts) else len(text)
        raw_line = text[current_start:current_end].rstrip("\r")
        code_line = code_view[current_start:current_end].rstrip("\r")
        if not code_line.strip():
            if body_seen:
                end_offset = current_end
            continue
        indent_text = raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]
        indent = len(indent_text.expandtabs(4))
        if indent <= declaration_indent:
            break
        body_seen = True
        end_offset = current_end
    return max(match.end(), end_offset)


def build_scopes(text: str, code_view: str, language: str) -> tuple[list[ScopeInfo], list[ScopeInfo]]:
    starts = line_starts(text)
    pairs = brace_pairs(code_view)
    class_items: list[tuple[ScopeInfo, int, int]] = []

    for match in CLASS_DECL_RE.finditer(code_view):
        opening = match.end() - 1
        closing = pairs.get(opening)
        if closing is None:
            continue
        start_line, _ = offset_to_line_column(starts, match.start())
        end_line, _ = offset_to_line_column(starts, closing)
        info = ScopeInfo(
            kind=match.group("kind"),
            name=match.group("name"),
            full_name=match.group("name"),
            signature=_normalized_signature(text[match.start() : opening]),
            start_offset=match.start(),
            end_offset=closing + 1,
            start_line=start_line,
            end_line=end_line,
            confidence="HIGH",
        )
        class_items.append((info, match.start(), closing))

    for info, start, end in sorted(class_items, key=lambda item: (item[1], -(item[2] - item[1]))):
        containers = [
            (other, other_start, other_end)
            for other, other_start, other_end in class_items
            if other_start < start and other_end >= end
        ]
        if containers:
            parent = min(containers, key=lambda item: item[2] - item[1])[0]
            info.full_name = f"{parent.full_name}.{info.name}"

    methods: list[ScopeInfo] = []
    method_patterns: list[tuple[re.Pattern[str], str]] = []
    if language in {"kt", "kts"}:
        method_patterns.append((KOTLIN_METHOD_RE, "HIGH"))
    if language == "scala":
        method_patterns.append((SCALA_METHOD_RE, "MEDIUM"))
    method_patterns.append((JAVA_METHOD_RE, "MEDIUM" if language in {"groovy", "scala"} else "HIGH"))
    if language == "java":
        method_patterns.append((COMPACT_JAVA_METHOD_RE, "MEDIUM"))

    seen_ranges: set[tuple[int, int, str]] = set()
    for pattern, confidence in method_patterns:
        for match in pattern.finditer(code_view):
            name = match.group("name").strip("`")
            if name in CONTROL_NAMES:
                continue
            opening = match.end() - 1
            closing = pairs.get(opening)
            if closing is None:
                continue
            if pattern is COMPACT_JAVA_METHOD_RE:
                signature = _normalized_signature(text[match.start() : opening])
                if re.match(r"^(?:return\s+)?new\s+", signature):
                    continue
                if any(scope.start_offset <= opening < scope.end_offset for scope in methods):
                    continue
            start_line, _ = offset_to_line_column(starts, match.start())
            end_line, _ = offset_to_line_column(starts, closing)
            key = (opening, closing + 1, name)
            if key in seen_ranges:
                continue
            seen_ranges.add(key)
            methods.append(
                ScopeInfo(
                    kind="method",
                    name=name,
                    full_name=name,
                    signature=_normalized_signature(text[match.start() : opening]),
                    start_offset=match.start(),
                    end_offset=closing + 1,
                    start_line=start_line,
                    end_line=end_line,
                    confidence=confidence,
                )
            )

    expression_patterns: list[tuple[re.Pattern[str], str]] = []
    if language in {"kt", "kts"}:
        expression_patterns.append((KOTLIN_EXPRESSION_METHOD_RE, "HIGH"))
    if language == "scala":
        expression_patterns.append((SCALA_EXPRESSION_METHOD_RE, "MEDIUM"))
    for pattern, confidence in expression_patterns:
        for match in pattern.finditer(code_view):
            name = match.group("name").strip("`")
            start_line, _ = offset_to_line_column(starts, match.start())
            body_end = _expression_body_end(text, code_view, starts, match, pairs)
            if any(
                scope.name == name
                and scope.start_offset == match.start()
                and scope.end_offset == body_end
                for scope in methods
            ):
                continue
            key = (match.start(), body_end, name)
            if key not in seen_ranges:
                seen_ranges.add(key)
                methods.append(
                    ScopeInfo(
                        kind="method",
                        name=name,
                        full_name=name,
                        signature=_normalized_signature(text[match.start() : match.end()]),
                        start_offset=match.start(),
                        end_offset=body_end,
                        start_line=start_line,
                        end_line=offset_to_line_column(starts, max(match.start(), body_end - 1))[0],
                        confidence=confidence,
                    )
                )

    for match in DECLARATION_METHOD_RE.finditer(code_view):
        name = match.group("name")
        if name in CONTROL_NAMES:
            continue
        key = (match.start(), match.end(), name)
        if key in seen_ranges:
            continue
        start_line, _ = offset_to_line_column(starts, match.start())
        end_line, _ = offset_to_line_column(starts, max(match.start(), match.end() - 1))
        methods.append(
            ScopeInfo(
                kind="method",
                name=name,
                full_name=name,
                signature=_normalized_signature(text[match.start() : match.end()]),
                start_offset=match.start(),
                end_offset=match.end(),
                start_line=start_line,
                end_line=end_line,
                confidence="MEDIUM",
            )
        )

    return [item[0] for item in class_items], methods


LEGACY_ROOT_PACKAGE = "com.alibaba.fastjson"
LEGACY_TOP_LEVEL_TYPES = (
    "JSON", "JSONObject", "JSONArray", "JSONPath", "TypeReference", "JSONReader", "JSONWriter",
    "JSONValidator", "JSONPObject", "JSONAware", "JSONStreamAware", "JSONSerializable",
    "JSONException", "JSONPatch", "JSONPathException",
)
LEGACY_STATIC_OWNERS = {"JSON", "JSONObject", "JSONArray", "JSONPath", "JSONValidator"}

IMPORT_RE = re.compile(
    rf"(?m)^\s*import\s+(?P<static>static\s+)?(?P<fqn>{OLD_PACKAGE_PATTERN}(?:\.[\w$*_]+)+)"
    r"(?:\s+as\s+(?P<alias>[A-Za-z_$][\w$]*))?\s*;?"
)


def parse_legacy_imports(code_view: str) -> tuple[dict[str, str], set[str], dict[str, str], bool]:
    imports: dict[str, str] = {}
    static_members: set[str] = set()
    static_member_origins: dict[str, str] = {}
    static_wildcard = False
    for match in IMPORT_RE.finditer(code_view):
        fqn = match.group("fqn")
        alias = match.group("alias")
        parts = fqn.split(".")
        if match.group("static"):
            member = parts[-1]
            if member in {"*", "_"}:
                static_wildcard = True
            else:
                exposed = alias or member
                static_members.add(exposed)
                static_member_origins[exposed] = member
            continue
        relative_parts = parts[3:]
        terminal = parts[-1]
        if terminal in {"*", "_"}:
            if fqn in {f"{LEGACY_ROOT_PACKAGE}.*", f"{LEGACY_ROOT_PACKAGE}._"}:
                for known in LEGACY_TOP_LEVEL_TYPES:
                    imports.setdefault(known, f"{LEGACY_ROOT_PACKAGE}.{known}")
            elif len(relative_parts) >= 2 and relative_parts[-2] in LEGACY_STATIC_OWNERS:
                static_wildcard = True
        elif len(relative_parts) >= 2 and relative_parts[-2] in LEGACY_STATIC_OWNERS:
            # Kotlin/Scala allow importing a Java static member without the Java `static` keyword.
            exposed = alias or terminal
            static_members.add(exposed)
            static_member_origins[exposed] = terminal
        else:
            imports[alias or terminal] = fqn

    # Scala selectors: root.{JSON => FJ, JSONObject} or root.JSON.{parseObject => decode}.
    for match in re.finditer(
        rf"(?m)^\s*import\s+{OLD_PACKAGE_PATTERN}(?:\.(?P<owner>[A-Za-z_$][\w$]*))?\.\{{(?P<body>[^}}]+)\}}",
        code_view,
    ):
        owner = match.group("owner")
        for item in match.group("body").split(","):
            item = item.strip()
            alias_match = re.match(
                r"([A-Za-z_$][\w$]*)\s*(?:=>|\bas\b)\s*([A-Za-z_$][\w$]*)", item
            )
            if alias_match:
                original, alias = alias_match.groups()
                if owner in LEGACY_STATIC_OWNERS:
                    static_members.add(alias)
                    static_member_origins[alias] = original
                else:
                    imports[alias] = f"{LEGACY_ROOT_PACKAGE}.{original}"
            elif item in {"_", "*"}:
                if owner in LEGACY_STATIC_OWNERS:
                    static_wildcard = True
                elif owner is None:
                    for known in LEGACY_TOP_LEVEL_TYPES:
                        imports.setdefault(known, f"{LEGACY_ROOT_PACKAGE}.{known}")
            elif re.fullmatch(r"[A-Za-z_$][\w$]*", item):
                if owner in LEGACY_STATIC_OWNERS:
                    static_members.add(item)
                    static_member_origins[item] = item
                else:
                    imports[item] = f"{LEGACY_ROOT_PACKAGE}.{item}"
    return imports, static_members, static_member_origins, static_wildcard


def package_name(non_comment_view: str) -> str:
    identifier = r"(?:[^\W\d]|[$_])(?:[\w$])*"
    match = re.search(rf"(?m)^\s*package\s+({identifier}(?:\.{identifier})*)", non_comment_view)
    return match.group(1) if match else "<无/不适用>"


def load_document(
    path: Path,
    *,
    root: Path,
    marker_roots: set[Path],
    max_file_size: int,
) -> tuple[FileDocument | None, ScanIssue | None]:
    kind, language = classify_path(path)
    if kind == "archive":
        return None, None
    try:
        size = path.stat().st_size
        if size > max_file_size:
            return None, ScanIssue(str(path), "FILE_TOO_LARGE", f"{size} bytes > {max_file_size}", "ERROR")
        data = path.read_bytes()
    except OSError as exc:
        return None, ScanIssue(str(path), "READ_ERROR", str(exc), "ERROR")
    if b"\x00" in data[:8192] and not data.startswith(
        (b"\xff\xfe", b"\xfe\xff", b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")
    ):
        return None, ScanIssue(str(path), "BINARY_CANDIDATE", "候选文本文件包含 NUL 字节", "ERROR")

    text, encoding, warning = decode_source(data)
    project_root = nearest_project_root(path, marker_roots, root)
    project, module = project_labels(project_root, root)
    non_comment, code, strings = build_views(text, path, kind)
    imports: dict[str, str] = {}
    static_members: set[str] = set()
    static_member_origins: dict[str, str] = {}
    static_wildcard = False
    classes: list[ScopeInfo] = []
    methods: list[ScopeInfo] = []
    if kind == "source":
        imports, static_members, static_member_origins, static_wildcard = parse_legacy_imports(code)
        classes, methods = build_scopes(text, code, language)

    document = FileDocument(
        path=path.resolve(),
        relative_path=path.resolve().relative_to(root.resolve()).as_posix(),
        project_root=project_root,
        project_name=project,
        module_name=module,
        kind=kind,
        language=language,
        source_set=detect_source_set(path),
        text=text,
        lines=text.splitlines(),
        non_comment_view=non_comment,
        code_view=code,
        string_view=strings,
        encoding=encoding,
        encoding_warning=warning,
        sha256=hashlib.sha256(data).hexdigest(),
        legacy_api=bool(OLD_PACKAGE_RE.search(code if kind == "source" else non_comment)),
        native_api=bool(NATIVE_PACKAGE_RE.search(code if kind == "source" else non_comment)),
        imports=imports,
        static_members=static_members,
        static_member_origins=static_member_origins,
        static_wildcard=static_wildcard,
        class_scopes=classes,
        method_scopes=methods,
    )
    issue = None
    if encoding.endswith("-replacement"):
        issue = ScanIssue(str(path), "ENCODING_REPLACEMENT", warning, "ERROR")
    elif warning:
        issue = ScanIssue(str(path), "NON_UTF8", warning, "WARNING")
    return document, issue


POM_DEPENDENCY_RE = re.compile(r"<dependency\b[^>]*>.*?</dependency\s*>", re.IGNORECASE | re.DOTALL)


def _xml_value(block: str, tag: str) -> str:
    match = re.search(rf"<{re.escape(tag)}\b[^>]*>\s*([^<]+?)\s*</{re.escape(tag)}\s*>", block, re.IGNORECASE)
    return match.group(1).strip() if match else ""


def _maven_properties(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for match in re.finditer(
        r"<([A-Za-z_][\w.-]*(?:version|Version|VERSION)[\w.-]*)\b[^>]*>\s*([^<${}]+?)\s*</\1\s*>",
        text,
    ):
        result[match.group(1)] = match.group(2).strip()
    return result


def _build_version_properties(text: str) -> dict[str, str]:
    result = _maven_properties(text)
    for match in re.finditer(
        r"(?im)^\s*(?:ext\.)?(?P<name>[A-Za-z_][\w.-]*(?:fastjson|version)[\w.-]*)\s*[=:]\s*['\"]?(?P<value>[12]\.[0-9A-Za-z_.+-]+)",
        text,
    ):
        result[match.group("name")] = match.group("value")
    return result


def _resolve_version(raw_version: str, properties: dict[str, str]) -> str:
    normalized = raw_version.strip().strip("'\"")
    match = re.fullmatch(r"\$\{([^}]+)\}|\$([A-Za-z_][\w.-]*)", normalized)
    if match:
        key = match.group(1) or match.group(2)
        return properties.get(key, normalized)
    return normalized


@dataclass
class SpecialMatch:
    rule_id: str
    start: int
    end: int
    matched: str
    basis: str


@dataclass(frozen=True)
class CatalogEntry:
    alias: str
    group: str
    artifact: str
    version: str
    start: int
    end: int

    @property
    def coordinate(self) -> str:
        return f"{self.group}:{self.artifact}:{self.version}"

    @property
    def accessor(self) -> str:
        return "libs." + re.sub(r"[-_.]+", ".", self.alias)


def parse_version_catalog(text: str) -> list[CatalogEntry]:
    versions: dict[str, str] = {}
    in_versions = False
    for line in text.splitlines():
        section = re.match(r"\s*\[([^]]+)]", line)
        if section:
            in_versions = section.group(1).strip().lower() == "versions"
            continue
        if in_versions:
            value = re.match(r"\s*([A-Za-z0-9_.-]+)\s*=\s*['\"]([^'\"]+)['\"]", line)
            if value:
                versions[value.group(1)] = value.group(2).strip()

    entries: list[CatalogEntry] = []
    for match in re.finditer(
        r"(?m)^\s*(?P<alias>[A-Za-z0-9_.-]+)\s*=\s*\{(?P<body>[^}\r\n]{1,1000})}\s*$",
        text,
    ):
        body = match.group("body")
        module = re.search(r"\bmodule\s*=\s*['\"]([^:'\"]+):([^'\"]+)['\"]", body, re.IGNORECASE)
        group_match = re.search(r"\bgroup\s*=\s*['\"]([^'\"]+)['\"]", body, re.IGNORECASE)
        name_match = re.search(r"\bname\s*=\s*['\"]([^'\"]+)['\"]", body, re.IGNORECASE)
        if module:
            group, artifact = module.groups()
        elif group_match and name_match:
            group, artifact = group_match.group(1), name_match.group(1)
        else:
            continue
        if (group, artifact) not in {
            ("com.alibaba", "fastjson"),
            ("com.alibaba.fastjson2", "fastjson2"),
        }:
            continue
        direct = re.search(r"\bversion\s*=\s*['\"]([^'\"]+)['\"]", body, re.IGNORECASE)
        reference = re.search(r"\bversion\.ref\s*=\s*['\"]([^'\"]+)['\"]", body, re.IGNORECASE)
        version = direct.group(1) if direct else versions.get(reference.group(1), "<未解析>") if reference else "<未解析>"
        entries.append(
            CatalogEntry(match.group("alias"), group, artifact, version, match.start(), match.end())
        )
    return entries


def classify_legacy_coordinate_version(project: ProjectInfo, version: str, *, active: bool = True) -> str:
    normalized = version.strip()
    if not active:
        project.managed_legacy_versions.add(normalized or "<未声明>")
        if re.match(r"^1(?:\.|$)", normalized):
            return "FJ-DEP-001"
        if re.match(r"^2(?:\.|$)", normalized):
            return "FJ-DEP-001C"
        return "FJ-DEP-001U"
    if re.match(r"^1(?:\.|$)", normalized):
        project.dependency_versions.add(normalized)
        return "FJ-DEP-001"
    if re.match(r"^2(?:\.|$)", normalized):
        project.compat_versions.add(normalized)
        return "FJ-DEP-001C"
    project.unresolved_legacy_versions.add(normalized or "<未声明>")
    return "FJ-DEP-001U"


def dependency_matches(
    document: FileDocument, project: ProjectInfo, inherited_properties: dict[str, str] | None = None
) -> list[SpecialMatch]:
    if document.kind not in {"build", "config"}:
        return []
    text = document.non_comment_view
    properties = dict(inherited_properties or {})
    properties.update(_build_version_properties(text))
    matches: list[SpecialMatch] = []
    managed_spans = [
        (match.start(), match.end())
        for match in re.finditer(r"<dependencyManagement\b[^>]*>.*?</dependencyManagement\s*>", text, re.IGNORECASE | re.DOTALL)
    ]

    catalog_entries = parse_version_catalog(text) if document.path.name.lower() == "libs.versions.toml" else []
    catalog_spans: list[tuple[int, int]] = []
    for entry in catalog_entries:
        catalog_spans.append((entry.start, entry.end))
        if entry.group == "com.alibaba":
            project.catalog_legacy_versions.add(entry.version)
        else:
            project.catalog_native_versions.add(entry.version)
        project.evidence.append(f"{document.relative_path}:catalog inventory:{entry.alias}={entry.coordinate}")
        matches.append(
            SpecialMatch(
                "FJ-DEP-008",
                entry.start,
                entry.end,
                entry.coordinate,
                f"Gradle version catalog alias={entry.accessor}；仅库存声明，需关联实际模块引用",
            )
        )

    for block_match in POM_DEPENDENCY_RE.finditer(text):
        block = block_match.group(0)
        group = _xml_value(block, "groupId")
        artifact = _xml_value(block, "artifactId")
        raw_version = _xml_value(block, "version") or "<未在当前块声明>"
        version = _resolve_version(raw_version, properties)
        if group == "com.alibaba" and artifact == "fastjson":
            managed = any(start <= block_match.start() < end for start, end in managed_spans)
            rule_id = classify_legacy_coordinate_version(project, version, active=not managed)
            coordinate = f"{group}:{artifact}:{version}"
            project.evidence.append(f"{document.relative_path}:{coordinate}")
            basis = "Maven dependencyManagement 块（仅管理/上下文证据）" if managed else "Maven active dependency 块"
            matches.append(SpecialMatch(rule_id, block_match.start(), block_match.end(), coordinate, basis))
        elif group == "com.alibaba.fastjson2" and artifact == "fastjson2":
            managed = any(start <= block_match.start() < end for start, end in managed_spans)
            if managed:
                project.managed_native_versions.add(version)
            else:
                project.native_versions.add(version)
            project.evidence.append(f"{document.relative_path}:{group}:{artifact}:{version}")

    legacy_patterns = (
        re.compile(r"(?P<coordinate>com\.alibaba\s*:\s*fastjson(?:\s*:\s*(?P<version>[^\s'\"),}]+))?)", re.IGNORECASE),
        re.compile(r"['\"]com\.alibaba['\"]\s*%{1,2}\s*['\"]fastjson['\"]\s*%{1,2}\s*['\"](?P<version>[^'\"]+)['\"]", re.IGNORECASE),
        re.compile(r"group\s*[:=]\s*['\"]com\.alibaba['\"][\s\S]{0,400}?name\s*[:=]\s*['\"]fastjson['\"][\s\S]{0,400}?version\s*[:=]\s*['\"](?P<version>[^'\"]+)", re.IGNORECASE),
        re.compile(r"group\s*[:=]\s*['\"]com\.alibaba['\"][\s\S]{0,400}?name\s*[:=]\s*['\"]fastjson['\"]", re.IGNORECASE),
        re.compile(r"<dependency\b[^>]{0,500}?org\s*=\s*['\"]com\.alibaba['\"][^>]{0,500}?name\s*=\s*['\"]fastjson['\"][^>]{0,500}?rev\s*=\s*['\"](?P<version>[^'\"]+)", re.IGNORECASE),
        re.compile(r"<dependency\b[^>]{0,500}?org\s*=\s*['\"]com\.alibaba['\"][^>]{0,500}?name\s*=\s*['\"]fastjson['\"]", re.IGNORECASE),
        re.compile(r"\bfastjson-(?P<version>[12]\.[0-9A-Za-z_.+-]+)\.jar\b", re.IGNORECASE),
    )
    occupied = [(item.start, item.end) for item in matches]
    for pattern in legacy_patterns:
        for match in pattern.finditer(text):
            if any(start <= match.start() < end for start, end in occupied):
                continue
            raw_version = match.groupdict().get("version") or "<未解析>"
            version = _resolve_version(raw_version, properties)
            rule_id = classify_legacy_coordinate_version(project, version)
            matched = match.groupdict().get("coordinate") or match.group(0)
            coordinate = f"com.alibaba:fastjson:{version}"
            project.evidence.append(f"{document.relative_path}:{coordinate}")
            matches.append(SpecialMatch(rule_id, match.start(), match.end(), matched, f"构建坐标，解析版本={version}"))
            occupied.append((match.start(), match.end()))

    native_patterns = (
        re.compile(r"com\.alibaba\.fastjson2\s*:\s*fastjson2(?:\s*:\s*(?P<version>[^\s'\"),}]+))?", re.IGNORECASE),
        re.compile(r"['\"]com\.alibaba\.fastjson2['\"]\s*%{1,2}\s*['\"]fastjson2['\"]\s*%{1,2}\s*['\"](?P<version>[^'\"]+)['\"]", re.IGNORECASE),
        re.compile(r"group\s*[:=]\s*['\"]com\.alibaba\.fastjson2['\"][\s\S]{0,400}?name\s*[:=]\s*['\"]fastjson2['\"][\s\S]{0,400}?version\s*[:=]\s*['\"](?P<version>[^'\"]+)", re.IGNORECASE),
    )
    for pattern in native_patterns:
        for match in pattern.finditer(text):
            if any(start <= match.start() < end for start, end in catalog_spans):
                continue
            version = _resolve_version(match.groupdict().get("version") or "<未解析>", properties)
            project.native_versions.add(version)
            project.evidence.append(f"{document.relative_path}:com.alibaba.fastjson2:fastjson2:{version}")

    # A property is inventory evidence only; it does not determine an artifact or active dependency.
    for match in re.finditer(r"<(?P<name>fastjson(?:2)?[-_.]version)>\s*(?P<version>[^<]+)\s*</(?P=name)>", text, re.IGNORECASE):
        matches.append(SpecialMatch("FJ-DEP-001P", match.start(), match.end(), match.group(0), "版本属性本身不决定 artifact/依赖状态"))
    for match in re.finditer(r"(?im)^\s*fastjson(?:2)?[-_.]?version\s*[=:]\s*[^\r\n#]+", text):
        if not any(item.start <= match.start() < item.end for item in matches):
            matches.append(SpecialMatch("FJ-DEP-001P", match.start(), match.end(), match.group(0), "构建版本属性，需确认实际引用"))

    return matches


CORE_METHODS = (
    "parse", "parseObject", "parseArray", "parseObjectAsync", "toJSONString", "toJSONBytes", "toJSON",
    "writeJSONString", "isValid", "isValidObject", "isValidArray", "toJavaObject", "getObject", "getJSONArray",
    "getJSONObject", "getJavaObject", "fluentPut", "fluentAdd", "read", "eval", "extract", "compile",
)


def core_api_matches(document: FileDocument) -> list[SpecialMatch]:
    if document.kind != "source" or not document.legacy_api:
        return []
    aliases = {
        simple: fqn
        for simple, fqn in document.imports.items()
        if fqn.rsplit(".", 1)[-1] in {"JSON", "JSONObject", "JSONArray", "JSONPath", "JSONValidator", "JSONReader", "JSONWriter"}
    }
    method_pattern = "|".join(sorted((re.escape(name) for name in CORE_METHODS), key=len, reverse=True))
    results: list[SpecialMatch] = []
    seen: set[tuple[int, int]] = set()
    receiver_pattern = "|".join(sorted((re.escape(alias) for alias in aliases), key=len, reverse=True))
    generic_before = r"(?:<[^;{}()\r\n]{1,500}>\s*)?"
    generic_after = r"(?:\s*<[^;{}()\r\n]{1,500}>|\s*\[[^;{}()\r\n]{1,500}\])?"
    if receiver_pattern:
        receiver_calls = re.compile(
            rf"\b(?P<receiver>{receiver_pattern})(?:"
            rf"\s*\.\s*{generic_before}(?P<method>{method_pattern}){generic_after}"
            rf"|\s*::\s*(?P<method_ref>{method_pattern}))"
        )
        for match in receiver_calls.finditer(document.code_view):
            key = (match.start(), match.end())
            if key in seen:
                continue
            seen.add(key)
            receiver = match.group("receiver")
            results.append(
                SpecialMatch(
                    "FJ-API-003",
                    match.start(),
                    match.end(),
                    document.text[match.start() : match.end()],
                    f"旧 import/别名解析：{receiver} -> {aliases.get(receiver, '<legacy wildcard>')}",
                )
            )

    for match in re.finditer(
        rf"{OLD_PACKAGE_PATTERN}\.(?P<receiver>JSON|JSONObject|JSONArray|JSONPath|JSONValidator|JSONReader|JSONWriter)"
        rf"(?:\s*\.\s*{generic_before}(?P<method>{method_pattern}){generic_after}"
        rf"|\s*::\s*(?P<method_ref>{method_pattern}))",
        document.code_view,
    ):
        key = (match.start(), match.end())
        if key in seen:
            continue
        seen.add(key)
        results.append(
            SpecialMatch(
                "FJ-API-003", match.start(), match.end(), document.text[match.start() : match.end()],
                "fastjson1 完全限定类名调用",
            )
        )

    static_names = {
        exposed
        for exposed, original in document.static_member_origins.items()
        if original in CORE_METHODS
    }
    if document.static_wildcard:
        static_names.update(CORE_METHODS)
    if static_names:
        pattern = "|".join(sorted((re.escape(name) for name in static_names), key=len, reverse=True))
        for match in re.finditer(
            rf"(?<![.\w$])(?P<method>{pattern}){generic_after}\s*\(", document.code_view
        ):
            key = (match.start(), match.end())
            if key in seen:
                continue
            seen.add(key)
            results.append(
                SpecialMatch(
                    "FJ-API-003", match.start(), match.end(), document.text[match.start() : match.end()],
                    "fastjson1 static import 解析出的无前缀调用",
                )
            )

    # Catch unknown calls on a resolved legacy alias.  Specific/core matches remain separate.
    if receiver_pattern:
        for match in re.finditer(
            rf"\b(?P<receiver>{receiver_pattern})\s*\.\s*(?:<[^;{{}}()\r\n]+>\s*)?"
            rf"(?P<method>[A-Za-z_$][\w$]*)(?:\s*<[^;{{}}()\r\n]+>|\s*\[[^;{{}}()\r\n]+\])?",
            document.code_view,
        ):
            if any(start <= match.start() < end for start, end in seen):
                continue
            seen.add((match.start(), match.end()))
            results.append(
                SpecialMatch(
                    "FJ-API-999", match.start(), match.end(), document.text[match.start() : match.end()],
                    f"旧 import/别名解析出的未分类调用：{match.group('receiver')}.{match.group('method')}",
                )
            )

    import_spans = [
        (match.start(), match.end())
        for match in re.finditer(r"(?m)^\s*import\b[^\r\n]*", document.code_view)
    ]

    def already_covered(start: int, end: int) -> bool:
        return any(left <= start < right or start <= left < end for left, right in seen)

    # Every actually-used imported legacy type/alias is evidence, even if it is not in the known API table.
    for alias, fqn in document.imports.items():
        if not re.fullmatch(r"[A-Za-z_$][\w$]*", alias):
            continue
        for match in re.finditer(rf"\b{re.escape(alias)}\b", document.code_view):
            if any(left <= match.start() < right for left, right in import_spans) or already_covered(match.start(), match.end()):
                continue
            seen.add((match.start(), match.end()))
            results.append(
                SpecialMatch(
                    "FJ-API-999", match.start(), match.end(), document.text[match.start() : match.end()],
                    f"旧 import/别名实际使用：{alias} -> {fqn}",
                )
            )

    # Kotlin/Scala/Java static member imports, including aliases and non-core members.
    for member in sorted(document.static_members):
        if not re.fullmatch(r"[A-Za-z_$][\w$]*", member):
            continue
        for match in re.finditer(rf"(?<![.\w$]){re.escape(member)}\b", document.code_view):
            if any(left <= match.start() < right for left, right in import_spans) or already_covered(match.start(), match.end()):
                continue
            seen.add((match.start(), match.end()))
            results.append(
                SpecialMatch(
                    "FJ-API-999", match.start(), match.end(), document.text[match.start() : match.end()],
                    f"fastjson1 静态成员 import/别名实际使用：{member}",
                )
            )

    # A typed instance receiver (for example `JSONObject obj; obj.toJSONString()`).
    for alias, fqn in document.imports.items():
        declaration = re.compile(rf"\b{re.escape(alias)}\s+(?P<variable>[A-Za-z_$][\w$]*)\b")
        for declared in declaration.finditer(document.code_view):
            variable = declared.group("variable")
            for call in re.finditer(rf"\b{re.escape(variable)}\s*\.\s*[A-Za-z_$][\w$]*\b", document.code_view):
                if already_covered(call.start(), call.end()):
                    continue
                seen.add((call.start(), call.end()))
                results.append(
                    SpecialMatch(
                        "FJ-API-999", call.start(), call.end(), document.text[call.start() : call.end()],
                        f"变量 {variable} 的声明类型来自 fastjson1：{fqn}",
                    )
                )
    return results


def rule_is_applicable(rule: Rule, document: FileDocument, project: ProjectInfo) -> bool:
    if document.kind not in rule.kinds:
        return False
    if rule.gate == "always":
        return True
    if rule.gate == "legacy_file":
        return document.legacy_api
    if rule.gate == "legacy_project":
        return project.has_legacy_context
    return False


def view_for_rule(rule: Rule, document: FileDocument) -> str:
    if rule.scope == "CODE":
        return document.code_view
    if rule.scope == "STRING":
        return document.string_view
    if rule.scope in {"NON_COMMENT", "CONFIG"}:
        return document.non_comment_view
    return document.text


def regular_rule_matches(document: FileDocument, project: ProjectInfo) -> Iterator[tuple[Rule, re.Match[str]]]:
    for rule in RULES:
        if rule.scope == "SPECIAL" or not rule_is_applicable(rule, document, project):
            continue
        view = view_for_rule(rule, document)
        seen: set[tuple[int, int, str]] = set()
        for pattern in COMPILED_RULES[rule.rule_id]:
            for match in pattern.finditer(view):
                key = (match.start(), match.end(), match.group(0))
                if key in seen:
                    continue
                seen.add(key)
                yield rule, match


def locate_symbol(document: FileDocument, line: int, offset: int | None = None) -> tuple[str, str, str]:
    if document.kind == "build":
        return "<构建文件>", "<不适用>", "HIGH"
    if document.kind == "config":
        return "<配置文件>", "<不适用>", "HIGH"
    raw_line = document.lines[line - 1] if 0 < line <= len(document.lines) else ""
    if re.match(r"^\s*(?:package|import)\b", raw_line):
        return "<文件级>", "<不适用：import/package>", "HIGH"

    if offset is None:
        classes = [scope for scope in document.class_scopes if scope.start_line <= line <= scope.end_line]
        methods = [scope for scope in document.method_scopes if scope.start_line <= line <= scope.end_line]
    else:
        classes = [scope for scope in document.class_scopes if scope.start_offset <= offset < scope.end_offset]
        methods = [scope for scope in document.method_scopes if scope.start_offset <= offset < scope.end_offset]
    class_scope = min(classes, key=lambda item: item.end_offset - item.start_offset) if classes else None
    method_scope = min(methods, key=lambda item: item.end_offset - item.start_offset) if methods else None
    package = package_name(document.code_view)
    if class_scope:
        class_name = class_scope.full_name
        if package != "<无/不适用>":
            class_name = f"{package}.{class_name}"
    else:
        class_name = "<顶层/未识别>"
    if method_scope:
        method_name = method_scope.signature or method_scope.name
        confidence = method_scope.confidence
    elif class_scope:
        method_name = "<类级/字段初始化>"
        confidence = class_scope.confidence
    else:
        method_name = "<顶层代码/未识别>"
        confidence = "LOW"
    return class_name, method_name, confidence


def context_snippet(lines: Sequence[str], start_line: int, end_line: int, context_lines: int) -> str:
    if not lines:
        return ""
    first = max(1, start_line - context_lines)
    last = min(len(lines), end_line + context_lines)
    rendered: list[str] = []
    for number in range(first, last + 1):
        marker = ">" if start_line <= number <= end_line else " "
        rendered.append(f"{marker}{number:6d} | {lines[number - 1]}")
    result = "\n".join(rendered)
    if len(result) > 20000:
        result = result[:19950] + "\n...<上下文已截断>"
    return result


def create_finding(
    document: FileDocument,
    project: ProjectInfo,
    rule: Rule,
    start: int,
    end: int,
    matched: str,
    basis: str,
    context_lines: int,
) -> Finding:
    starts = line_starts(document.text)
    start_line, start_column = offset_to_line_column(starts, start)
    end_offset = max(start, end - 1)
    end_line, end_column = offset_to_line_column(starts, end_offset)
    class_name, method_name, symbol_confidence = locate_symbol(document, start_line, start)
    code_line = document.lines[start_line - 1] if 0 < start_line <= len(document.lines) else ""
    normalized = re.sub(r"\s+", " ", matched).strip()
    fingerprint_input = "|".join(
        (rule.rule_id, document.project_name, document.module_name, document.relative_path, class_name, method_name, normalized)
    )
    fingerprint = hashlib.sha256(fingerprint_input.encode("utf-8")).hexdigest()
    occurrence_input = f"{fingerprint}|{start}|{end}|{start_line}|{start_column}"
    finding_id = f"{rule.rule_id}-{hashlib.sha256(occurrence_input.encode('utf-8')).hexdigest()[:12]}"
    artifact_parts = []
    if project.dependency_versions:
        artifact_parts.append("V1=" + ",".join(sorted(project.dependency_versions)))
    if project.compat_versions:
        artifact_parts.append("COMPAT2=" + ",".join(sorted(project.compat_versions)))
    if project.native_versions:
        artifact_parts.append("NATIVE2=" + ",".join(sorted(project.native_versions)))
    if project.unresolved_legacy_versions:
        artifact_parts.append("OLD-UNKNOWN=" + ",".join(sorted(project.unresolved_legacy_versions)))
    if project.managed_legacy_versions:
        artifact_parts.append("MANAGED-OLD=" + ",".join(sorted(project.managed_legacy_versions)))
    if project.managed_native_versions:
        artifact_parts.append("MANAGED-NATIVE=" + ",".join(sorted(project.managed_native_versions)))
    if project.catalog_legacy_versions or project.catalog_native_versions:
        artifact_parts.append(
            "CATALOG="
            + ",".join(sorted(project.catalog_legacy_versions | project.catalog_native_versions))
        )
    source_namespace = (
        "LEGACY+NATIVE" if document.legacy_api and document.native_api
        else "LEGACY(com.alibaba.fastjson)" if document.legacy_api
        else "NATIVE(com.alibaba.fastjson2)" if document.native_api
        else "NONE/INDIRECT"
    )
    return Finding(
        finding_id=finding_id,
        priority=rule.priority,
        rule_id=rule.rule_id,
        category=rule.category,
        confidence=rule.confidence,
        migration_route=rule.migration_route,
        project=document.project_name,
        module=document.module_name,
        dependency_state=project.dependency_state,
        relative_path=document.relative_path,
        absolute_path=str(document.path),
        file_type=document.language,
        source_set=document.source_set,
        package_name=package_name(document.code_view) if document.kind == "source" else "<不适用>",
        class_name=class_name,
        method_name=method_name,
        symbol_confidence=symbol_confidence,
        start_line=start_line,
        end_line=end_line,
        start_column=start_column,
        end_column=end_column,
        matched_content=matched,
        code_line=code_line,
        code_context=context_snippet(document.lines, start_line, end_line, context_lines),
        match_basis=basis,
        concern=rule.concern,
        fix_compat=rule.fix_compat,
        fix_native=rule.fix_native,
        test_suggestion=rule.test,
        file_sha256=document.sha256,
        evidence_fingerprint=fingerprint,
        encoding=document.encoding,
        encoding_warning=document.encoding_warning,
        artifact_evidence="; ".join(artifact_parts) or "<未解析/外部管理>",
        source_namespace=source_namespace,
    )


def propagate_parent_dependency_context(projects: dict[str, ProjectInfo]) -> None:
    ordered = sorted(projects.values(), key=lambda project: len(project.root.parts))
    for child in ordered:
        ancestors = [
            parent
            for parent in ordered
            if parent.root != child.root and parent.root in child.root.parents
        ]
        if not ancestors:
            continue
        parent = max(ancestors, key=lambda item: len(item.root.parts))
        before = (
            len(child.dependency_versions), len(child.compat_versions), len(child.unresolved_legacy_versions),
            len(child.managed_legacy_versions), len(child.native_versions), len(child.managed_native_versions),
            len(child.catalog_legacy_versions), len(child.catalog_native_versions),
        )
        # Maven <dependencies> are inherited; Gradle/SBT root dependencies are not automatically child dependencies.
        if parent.build_tool == "Maven" and child.build_tool == "Maven":
            child.dependency_versions.update(parent.dependency_versions)
            child.compat_versions.update(parent.compat_versions)
            child.unresolved_legacy_versions.update(parent.unresolved_legacy_versions)
            child.native_versions.update(parent.native_versions)
        child.managed_legacy_versions.update(parent.managed_legacy_versions)
        child.managed_native_versions.update(parent.managed_native_versions)
        child.catalog_legacy_versions.update(parent.catalog_legacy_versions)
        child.catalog_native_versions.update(parent.catalog_native_versions)
        after = (
            len(child.dependency_versions), len(child.compat_versions), len(child.unresolved_legacy_versions),
            len(child.managed_legacy_versions), len(child.native_versions), len(child.managed_native_versions),
            len(child.catalog_legacy_versions), len(child.catalog_native_versions),
        )
        if before != after:
            child.evidence.append(f"继承上级构建上下文:{parent.module_name}")


def resolve_managed_dependency_versions(projects: dict[str, ProjectInfo]) -> None:
    placeholders = {"<未在当前块声明>", "<未解析>"}
    for project in projects.values():
        unresolved_placeholders = project.unresolved_legacy_versions.intersection(placeholders)
        managed = {
            version for version in project.managed_legacy_versions
            if re.match(r"^[12](?:\.|$)", version)
        }
        if not unresolved_placeholders or len(managed) != 1:
            continue
        version = next(iter(managed))
        project.unresolved_legacy_versions.difference_update(unresolved_placeholders)
        if version.startswith("1"):
            project.dependency_versions.add(version)
        else:
            project.compat_versions.add(version)
        project.evidence.append(f"由唯一 dependencyManagement 版本解析活动依赖:{version}")


def archive_finding(
    path: Path,
    *,
    root: Path,
    marker_roots: set[Path],
    projects: dict[str, ProjectInfo],
    context_lines: int,
    max_entries: int,
) -> tuple[Finding | None, ScanIssue | None]:
    project_root = nearest_project_root(path, marker_roots, root)
    key = str(project_root)
    project = projects[key]
    suspicious: list[str] = []
    explicit_v1: set[str] = set()
    explicit_compat: set[str] = set()
    explicit_native: set[str] = set()
    legacy_namespace = False
    archive_issue: ScanIssue | None = None
    try:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        sha256 = digest.hexdigest()
    except OSError as exc:
        return None, ScanIssue(str(path), "ARCHIVE_READ_ERROR", str(exc), "ERROR")

    filename_version = re.search(r"(?:^|[-_])fastjson-(?P<version>[12]\.[0-9A-Za-z_.+-]+)\.jar$", path.name, re.IGNORECASE)
    if filename_version:
        version = filename_version.group("version")
        suspicious.append(path.name)
        (explicit_v1 if version.startswith("1.") else explicit_compat).add(version)
    try:
        with zipfile.ZipFile(path) as archive:
            for index, info in enumerate(archive.infolist()):
                if index >= max_entries:
                    archive_issue = ScanIssue(
                        str(path), "ARCHIVE_ENTRY_LIMIT", f"超过 {max_entries} 个条目，后续条目未扫描", "ERROR"
                    )
                    break
                name = info.filename
                lowered = name.lower()
                nested_legacy = re.search(r"(?:^|/)fastjson-(?P<version>[12]\.[^/]*?)\.jar$", lowered)
                nested_native = re.search(r"(?:^|/)fastjson2-(?P<version>2\.[^/]*?)\.jar$", lowered)
                if nested_legacy:
                    version = nested_legacy.group("version")
                    (explicit_v1 if version.startswith("1.") else explicit_compat).add(version)
                    suspicious.append(name)
                if nested_native:
                    explicit_native.add(nested_native.group("version"))
                    suspicious.append(name)
                if lowered.startswith("com/alibaba/fastjson/") or "/com/alibaba/fastjson/" in lowered:
                    legacy_namespace = True
                    suspicious.append(name)
                if lowered.startswith("com/alibaba/fastjson2/") or "/com/alibaba/fastjson2/" in lowered:
                    explicit_native.add("<archive namespace>")

                if lowered.endswith("meta-inf/maven/com.alibaba/fastjson/pom.properties") and info.file_size <= 65536:
                    properties = decode_source(archive.read(info))[0]
                    version_match = re.search(r"(?m)^version\s*=\s*([^\s#]+)", properties)
                    if version_match:
                        version = version_match.group(1).strip()
                        (explicit_v1 if version.startswith("1.") else explicit_compat if version.startswith("2.") else set()).add(version)
                        suspicious.append(f"{name}:version={version}")
                elif lowered.endswith("meta-inf/maven/com.alibaba.fastjson2/fastjson2/pom.properties") and info.file_size <= 65536:
                    properties = decode_source(archive.read(info))[0]
                    version_match = re.search(r"(?m)^version\s*=\s*([^\s#]+)", properties)
                    if version_match:
                        explicit_native.add(version_match.group(1).strip())

                # Third-party classes may reference fastjson1 without embedding its classes.
                if (
                    not legacy_namespace
                    and lowered.endswith(".class")
                    and info.file_size <= 8 * 1024 * 1024
                    and not lowered.startswith("com/alibaba/fastjson/")
                ):
                    with archive.open(info) as member:
                        class_bytes = member.read(8 * 1024 * 1024 + 1)
                    if b"com/alibaba/fastjson/" in class_bytes:
                        legacy_namespace = True
                        suspicious.append(f"{name}:constant-pool-reference")
                if len(suspicious) > 100:
                    suspicious = suspicious[:100]
    except (OSError, RuntimeError, zipfile.BadZipFile, zipfile.LargeZipFile) as exc:
        archive_issue = ScanIssue(str(path), "ARCHIVE_PARTIAL_READ", str(exc), "ERROR")

    project.dependency_versions.update(explicit_v1)
    project.compat_versions.update(explicit_compat)
    project.native_versions.update(explicit_native)
    if legacy_namespace and not (explicit_v1 or explicit_compat):
        project.unresolved_legacy_versions.add("<archive旧namespace版本未解析>")

    if not suspicious and not (explicit_v1 or explicit_compat):
        return None, archive_issue
    relative_archive = path.relative_to(root).as_posix()
    evidence_kind = (
        f"明确fastjson1={','.join(sorted(explicit_v1))}" if explicit_v1
        else f"兼容包={','.join(sorted(explicit_compat))}" if explicit_compat
        else "旧namespace/常量池引用，版本未解析"
    )
    project.evidence.append(f"{relative_archive}:archive {evidence_kind}")
    project_name, module = project_labels(project_root, root)
    text = "\n".join(suspicious) or evidence_kind
    fake = FileDocument(
        path=path.resolve(),
        relative_path=path.resolve().relative_to(root.resolve()).as_posix(),
        project_root=project_root,
        project_name=project_name,
        module_name=module,
        kind="archive",
        language=path.suffix.lower().lstrip("."),
        source_set="artifact",
        text=text,
        lines=text.splitlines(),
        non_comment_view=text,
        code_view=text,
        string_view=text,
        encoding="binary/zip-entry",
        encoding_warning="",
        sha256=sha256,
        legacy_api=legacy_namespace or bool(explicit_v1 or explicit_compat),
        native_api=bool(explicit_native),
    )
    rule = RULE_BY_ID["FJ-DEP-001C"] if explicit_compat and not explicit_v1 else RULE_BY_ID["FJ-DEP-004"]
    finding = create_finding(
        fake,
        project,
        rule,
        0,
        len(suspicious[0]),
        "\n".join(suspicious[:20]),
        f"archive 条目/常量池扫描：{evidence_kind}；保留 {len(suspicious)} 个证据（最多 100 个）",
        context_lines,
    )
    finding.class_name = "<制品/JAR>"
    finding.method_name = "<不适用>"
    finding.symbol_confidence = "HIGH"
    return finding, archive_issue


def add_wrapper_findings(
    documents: Sequence[FileDocument],
    projects: dict[str, ProjectInfo],
    existing: list[Finding],
    context_lines: int,
) -> list[Finding]:
    core_files = {
        finding.relative_path
        for finding in existing
        if finding.rule_id in {"FJ-API-003", "FJ-API-999"}
    }
    wrappers_by_project: dict[str, dict[str, str]] = defaultdict(dict)
    wrappers_by_group: dict[str, dict[str, str]] = defaultdict(dict)
    for document in documents:
        if document.relative_path not in core_files:
            continue
        candidates = {scope.name for scope in document.class_scopes if re.search(r"json", scope.name, re.IGNORECASE)}
        if re.search(r"json", document.path.stem, re.IGNORECASE):
            candidates.add(document.path.stem)
        for name in candidates:
            if len(name) >= 4:
                wrappers_by_project[str(document.project_root)][name] = document.relative_path
                wrappers_by_group[document.project_name][name] = document.relative_path

    findings: list[Finding] = []
    for document in documents:
        wrappers = dict(wrappers_by_group.get(document.project_name, {}))
        wrappers.update(wrappers_by_project.get(str(document.project_root), {}))
        if not wrappers or document.kind != "source":
            continue
        project = projects[str(document.project_root)]
        for wrapper_name, definition_path in wrappers.items():
            if document.relative_path == definition_path:
                continue
            pattern = re.compile(rf"\b{re.escape(wrapper_name)}\b(?=\s*(?:\.|\())")
            for match in pattern.finditer(document.code_view):
                findings.append(
                    create_finding(
                        document,
                        project,
                        RULE_BY_ID["FJ-WRAP-001"],
                        match.start(),
                        match.end(),
                        document.text[match.start() : match.end()],
                        f"包装类 {wrapper_name} 定义于 {definition_path}，其内部已确认调用 fastjson1",
                        context_lines,
                    )
                )
            declaration = re.compile(rf"\b{re.escape(wrapper_name)}\s+(?P<variable>[A-Za-z_$][\w$]*)\b")
            variables = {match.group("variable") for match in declaration.finditer(document.code_view)}
            reversed_declaration = re.compile(
                rf"\b(?P<variable>[A-Za-z_$][\w$]*)\s*:\s*{re.escape(wrapper_name)}\b"
            )
            variables.update(match.group("variable") for match in reversed_declaration.finditer(document.code_view))
            for variable in variables:
                for match in re.finditer(rf"\b{re.escape(variable)}\s*\.\s*[A-Za-z_$][\w$]*\b", document.code_view):
                    findings.append(
                        create_finding(
                            document,
                            project,
                            RULE_BY_ID["FJ-WRAP-001"],
                            match.start(),
                            match.end(),
                            document.text[match.start() : match.end()],
                            f"变量 {variable} 的类型 {wrapper_name} 定义于 {definition_path}，其内部已确认调用 fastjson1",
                            context_lines,
                        )
                    )
    return findings


def _deduplicate_findings(findings: Iterable[Finding]) -> list[Finding]:
    unique: dict[tuple[str, str, int, int, str], Finding] = {}
    for finding in findings:
        key = (
            finding.rule_id,
            finding.relative_path,
            finding.start_line,
            finding.start_column,
            re.sub(r"\s+", " ", finding.matched_content).strip(),
        )
        unique.setdefault(key, finding)
    return sorted(
        unique.values(),
        key=lambda item: (
            PRIORITY_ORDER.get(item.priority, 99), item.project.lower(), item.module.lower(),
            item.relative_path.lower(), item.start_line, item.start_column, item.rule_id,
        ),
    )


DETAIL_COLUMNS: tuple[tuple[str, str], ...] = (
    ("发现ID", "finding_id"),
    ("优先级", "priority"),
    ("处理状态", "status"),
    ("工程", "project"),
    ("模块", "module"),
    ("当前依赖形态", "dependency_state"),
    ("制品/坐标证据", "artifact_evidence"),
    ("当前文件API命名空间", "source_namespace"),
    ("规则ID", "rule_id"),
    ("风险类别", "category"),
    ("置信度", "confidence"),
    ("迁移路线", "migration_route"),
    ("相对代码路径", "relative_path"),
    ("绝对路径", "absolute_path"),
    ("文件类型", "file_type"),
    ("源码集", "source_set"),
    ("包名", "package_name"),
    ("类/接口全名", "class_name"),
    ("方法/构造器签名", "method_name"),
    ("符号定位置信度", "symbol_confidence"),
    ("起始行", "start_line"),
    ("结束行", "end_line"),
    ("起始列", "start_column"),
    ("结束列", "end_column"),
    ("命中的匹配内容", "matched_content"),
    ("命中行代码", "code_line"),
    ("具体代码（上下文）", "code_context"),
    ("匹配依据", "match_basis"),
    ("风险说明", "concern"),
    ("兼容包处理建议", "fix_compat"),
    ("原生v2修复建议", "fix_native"),
    ("修复后测试建议", "test_suggestion"),
    ("负责人", "owner"),
    ("处理结论", "disposition"),
    ("备注", "notes"),
    ("文件SHA256", "file_sha256"),
    ("证据指纹", "evidence_fingerprint"),
    ("源码编码", "encoding"),
    ("编码告警", "encoding_warning"),
)


def ruleset_sha256() -> str:
    payload = json.dumps([asdict(rule) for rule in RULES], ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def script_sha256() -> str:
    try:
        return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    except OSError:
        return "<无法读取>"


def finding_row(finding: Finding) -> dict[str, Any]:
    return {header: getattr(finding, attribute) for header, attribute in DETAIL_COLUMNS}


def spreadsheet_safe(value: Any, *, max_length: int | None = None) -> Any:
    if value is None:
        return ""
    if isinstance(value, (int, float)):
        return value
    text = str(value)
    stripped = text.lstrip(" \t\r\n\ufeff\u200b")
    if stripped and stripped[0] in "=+-@":
        text = "'" + text
    if max_length is not None and len(text) > max_length:
        marker = "\n...<Excel 单元格已截断，完整内容见 JSON>"
        text = text[: max_length - len(marker)] + marker
    return text


def serialize_project(project: ProjectInfo) -> dict[str, Any]:
    return {
        "project": project.name,
        "module": project.module_name,
        "root": str(project.root),
        "build_tool": project.build_tool,
        "dependency_state": project.dependency_state,
        "fastjson1_versions": sorted(project.dependency_versions),
        "compat2_versions": sorted(project.compat_versions),
        "unresolved_legacy_versions": sorted(project.unresolved_legacy_versions),
        "managed_legacy_versions": sorted(project.managed_legacy_versions),
        "native2_versions": sorted(project.native_versions),
        "managed_native2_versions": sorted(project.managed_native_versions),
        "catalog_legacy_versions": sorted(project.catalog_legacy_versions),
        "catalog_native2_versions": sorted(project.catalog_native_versions),
        "legacy_api_files": sorted(project.legacy_api_files),
        "native_api_files": sorted(project.native_api_files),
        "evidence": project.evidence,
        "files_scanned": project.files_scanned,
        "files_skipped": project.files_skipped,
        "scan_errors": project.scan_errors,
    }


def summary_dict(result: ScanResult) -> dict[str, Any]:
    priorities = Counter(finding.priority for finding in result.findings)
    rules = Counter(finding.rule_id for finding in result.findings)
    return {
        "projects": len(result.projects),
        "files_scanned": sum(project.files_scanned for project in result.projects),
        "files_skipped": sum(result.skipped.values()),
        "issues": len(result.issues),
        "errors": sum(issue.severity == "ERROR" for issue in result.issues),
        "findings": len(result.findings),
        "priorities": dict(priorities),
        "top_rules": rules.most_common(20),
    }


def write_json_report(result: ScanResult, path: Path) -> None:
    payload = {
        "schema_version": SCHEMA_VERSION,
        "tool_version": TOOL_VERSION,
        "ruleset_version": RULESET_VERSION,
        "ruleset_sha256": ruleset_sha256(),
        "script_sha256": script_sha256(),
        "scan_id": result.scan_id,
        "started_at": result.started_at,
        "finished_at": result.finished_at,
        "root": result.root,
        "complete": result.complete,
        "static_analysis_boundary": (
            "本报告证明静态源码/配置/可选 archive 的命中情况，不证明传递依赖和最终 fat-jar 已无 fastjson1，"
            "也不证明序列化协议兼容；仍需 dependency tree、最终制品解包和真实数据四向差分。"
        ),
        "config": result.config,
        "summary": summary_dict(result),
        "projects": [serialize_project(project) for project in result.projects],
        "findings": [asdict(finding) for finding in result.findings],
        "issues": [asdict(issue) for issue in result.issues],
        "skipped": dict(result.skipped),
        "rules": [asdict(rule) for rule in RULES],
    }
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str), encoding="utf-8")


def write_csv_report(result: ScanResult, path: Path) -> None:
    audit_headers = ["扫描ID", "工具版本", "规则版本", "规则SHA256"]
    headers = audit_headers + [header for header, _ in DETAIL_COLUMNS]
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=headers, extrasaction="ignore")
        writer.writeheader()
        for finding in result.findings:
            raw = finding_row(finding)
            raw.update(
                {
                    "扫描ID": result.scan_id,
                    "工具版本": TOOL_VERSION,
                    "规则版本": RULESET_VERSION,
                    "规则SHA256": ruleset_sha256(),
                }
            )
            writer.writerow({header: spreadsheet_safe(raw[header]) for header in headers})


def add_offline_dependency_paths(directories: Sequence[str]) -> list[str]:
    added: list[str] = []
    candidates: list[Path] = []
    for raw in directories:
        directory = Path(raw).expanduser().resolve()
        if not directory.is_dir():
            continue
        candidates.extend(sorted(directory.rglob("*.whl")))
        for package_init in directory.rglob("openpyxl/__init__.py"):
            candidates.append(package_init.parent.parent)
        for package_init in directory.rglob("et_xmlfile/__init__.py"):
            candidates.append(package_init.parent.parent)
        for site_packages in directory.rglob("site-packages"):
            if site_packages.is_dir():
                candidates.append(site_packages)
    for candidate in candidates:
        text = str(candidate)
        if text not in sys.path:
            sys.path.insert(0, text)
            added.append(text)
    return added


def _xlsx_cell_value(value: Any) -> Any:
    if isinstance(value, str):
        value = re.sub(r"[\x00-\x08\x0B\x0C\x0E-\x1F]", "�", value)
    return spreadsheet_safe(value, max_length=32767)


def write_xlsx_report(result: ScanResult, path: Path, dependency_dirs: Sequence[str]) -> None:
    add_offline_dependency_paths(dependency_dirs)
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Alignment, Font, PatternFill
        from openpyxl.worksheet.datavalidation import DataValidation
        from openpyxl.worksheet.table import Table, TableStyleInfo
        from openpyxl.utils import get_column_letter
    except ImportError as exc:
        raise RuntimeError(
            "生成 XLSX 需要 openpyxl。请安装内网 wheel，或传入 "
            "--dependency-dir <包含 openpyxl/et_xmlfile wheel 或解压包的目录>；也可用 --formats csv,json。"
        ) from exc

    workbook = Workbook()
    default = workbook.active
    workbook.remove(default)
    header_fill = PatternFill("solid", fgColor="1F4E78")
    header_font = Font(color="FFFFFF", bold=True)
    fills = {
        "P0": PatternFill("solid", fgColor="F4CCCC"),
        "P1": PatternFill("solid", fgColor="FCE5CD"),
        "P2": PatternFill("solid", fgColor="FFF2CC"),
        "INFO": PatternFill("solid", fgColor="D9EAF7"),
    }

    overview = workbook.create_sheet("总览")
    overview_rows = [
        ("扫描ID", result.scan_id),
        ("扫描状态", "完整" if result.complete else "不完整：请查看扫描异常"),
        ("开始时间", result.started_at),
        ("结束时间", result.finished_at),
        ("扫描根目录", result.root),
        ("工具版本", TOOL_VERSION),
        ("规则版本", RULESET_VERSION),
        ("规则SHA256", ruleset_sha256()),
        ("脚本SHA256", script_sha256()),
        ("Python", platform.python_version()),
        ("边界声明", "静态命中不等于依赖/制品已清除，也不等于协议兼容；必须继续做依赖树、解包和真实数据差分。"),
    ]
    summary = summary_dict(result)
    overview_rows.extend(
        [
            ("工程/模块数", summary["projects"]),
            ("扫描文件数", summary["files_scanned"]),
            ("跳过项数", summary["files_skipped"]),
            ("扫描异常数", summary["issues"]),
            ("问题总数", summary["findings"]),
            ("P0", summary["priorities"].get("P0", 0)),
            ("P1", summary["priorities"].get("P1", 0)),
            ("P2", summary["priorities"].get("P2", 0)),
        ]
    )
    for row in overview_rows:
        overview.append([_xlsx_cell_value(row[0]), _xlsx_cell_value(row[1])])
    overview["A1"].font = Font(bold=True)
    overview.column_dimensions["A"].width = 24
    overview.column_dimensions["B"].width = 110
    for row in overview.iter_rows():
        for cell in row:
            cell.alignment = Alignment(vertical="top", wrap_text=True)

    project_header_row = overview.max_row + 2
    project_headers = [
        "工程", "模块", "构建工具", "依赖形态", "fastjson1版本", "兼容包版本", "未解析旧坐标版本",
        "dependencyManagement旧坐标", "dependencyManagement原生v2", "catalog旧坐标", "catalog原生v2",
        "原生v2版本", "P0", "P1", "P2", "扫描文件", "错误", "工程根目录",
    ]
    for column, value in enumerate(project_headers, 1):
        overview.cell(row=project_header_row, column=column, value=value)
    for cell in overview[project_header_row]:
        cell.fill = header_fill
        cell.font = header_font
    counts_by_module: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
    for finding in result.findings:
        counts_by_module[(finding.project, finding.module)][finding.priority] += 1
    for project in result.projects:
        counts = counts_by_module[(project.name, project.module_name)]
        overview.append(
            [_xlsx_cell_value(value) for value in [
                project.name, project.module_name, project.build_tool, project.dependency_state,
                ", ".join(sorted(project.dependency_versions)), ", ".join(sorted(project.compat_versions)),
                ", ".join(sorted(project.unresolved_legacy_versions)), ", ".join(sorted(project.managed_legacy_versions)),
                ", ".join(sorted(project.managed_native_versions)), ", ".join(sorted(project.catalog_legacy_versions)),
                ", ".join(sorted(project.catalog_native_versions)),
                ", ".join(sorted(project.native_versions)), counts.get("P0", 0), counts.get("P1", 0),
                counts.get("P2", 0), project.files_scanned, project.scan_errors, str(project.root),
            ]]
        )
    overview.auto_filter.ref = f"A{project_header_row}:R{overview.max_row}"
    overview.freeze_panes = f"A{project_header_row + 1}"

    max_excel_rows = 1_048_575
    chunks = [result.findings[index : index + max_excel_rows] for index in range(0, len(result.findings), max_excel_rows)] or [[]]
    headers = [header for header, _ in DETAIL_COLUMNS]
    status_column = headers.index("处理状态") + 1
    for chunk_index, chunk in enumerate(chunks, 1):
        title = "问题明细" if len(chunks) == 1 else f"问题明细_{chunk_index}"
        sheet = workbook.create_sheet(title)
        sheet.append(headers)
        for cell in sheet[1]:
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        for finding in chunk:
            values = [getattr(finding, attribute) for _, attribute in DETAIL_COLUMNS]
            sheet.append([_xlsx_cell_value(value) for value in values])
            row = sheet.max_row
            for cell in sheet[row]:
                cell.alignment = Alignment(vertical="top", wrap_text=True)
            for cell in sheet[row]:
                cell.fill = fills.get(finding.priority, fills["INFO"])
            absolute_index = headers.index("绝对路径") + 1
            path_cell = sheet.cell(row=row, column=absolute_index)
            try:
                path_cell.hyperlink = Path(finding.absolute_path).as_uri()
                path_cell.style = "Hyperlink"
            except ValueError:
                pass
            sheet.row_dimensions[row].height = 45
        sheet.freeze_panes = "I2"
        sheet.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{max(1, sheet.max_row)}"
        if sheet.max_row >= 2:
            table = Table(displayName=f"FastjsonFindings{chunk_index}", ref=f"A1:{get_column_letter(len(headers))}{sheet.max_row}")
            table.tableStyleInfo = TableStyleInfo(name="TableStyleMedium2", showRowStripes=True, showColumnStripes=False)
            sheet.add_table(table)
        validation = DataValidation(
            type="list",
            formula1='"待确认,需修改,仅测试,已修复,误报,不适用"',
            allow_blank=False,
        )
        sheet.add_data_validation(validation)
        validation.add(f"{get_column_letter(status_column)}2:{get_column_letter(status_column)}1048576")
        widths = {
            "发现ID": 25, "优先级": 8, "处理状态": 10, "工程": 18, "模块": 24, "当前依赖形态": 14,
            "制品/坐标证据": 45, "当前文件API命名空间": 28,
            "规则ID": 16, "风险类别": 22, "置信度": 10, "迁移路线": 10, "相对代码路径": 45,
            "绝对路径": 55, "文件类型": 12, "源码集": 10, "包名": 35, "类/接口全名": 45,
            "方法/构造器签名": 55, "符号定位置信度": 14, "起始行": 9, "结束行": 9,
            "起始列": 9, "结束列": 9, "命中的匹配内容": 45, "命中行代码": 70,
            "具体代码（上下文）": 90, "匹配依据": 48, "风险说明": 55, "兼容包处理建议": 55,
            "原生v2修复建议": 65, "修复后测试建议": 65, "负责人": 14, "处理结论": 30,
            "备注": 35, "文件SHA256": 20, "证据指纹": 20, "源码编码": 14, "编码告警": 30,
        }
        for index, header in enumerate(headers, 1):
            sheet.column_dimensions[get_column_letter(index)].width = widths.get(header, 20)

    rules_sheet = workbook.create_sheet("规则说明")
    rule_headers = [
        "规则集版本", "规则ID", "优先级", "类别", "关键字", "正则表达式", "正则Flags", "适用文件",
        "作用域", "门控", "默认置信度", "迁移路线", "风险说明", "兼容包建议", "原生v2建议", "测试建议",
    ]
    rules_sheet.append(rule_headers)
    for rule in RULES:
        rules_sheet.append(
            [_xlsx_cell_value(value) for value in [
                RULESET_VERSION, rule.rule_id, rule.priority, rule.category, " | ".join(rule.keywords),
                " | ".join(rule.patterns) or "<SPECIAL>", rule.flags, " | ".join(rule.kinds),
                rule.scope, rule.gate, rule.confidence, rule.migration_route, rule.concern,
                rule.fix_compat, rule.fix_native, rule.test,
            ]]
        )
    for cell in rules_sheet[1]:
        cell.fill = header_fill
        cell.font = header_font
    rules_sheet.freeze_panes = "A2"
    rules_sheet.auto_filter.ref = f"A1:P{rules_sheet.max_row}"
    for column in range(1, 17):
        rules_sheet.column_dimensions[get_column_letter(column)].width = 25 if column < 13 else 55
    for row in rules_sheet.iter_rows():
        for cell in row:
            cell.alignment = Alignment(vertical="top", wrap_text=True)

    issue_sheet = workbook.create_sheet("扫描异常")
    issue_sheet.append(["严重度", "类型", "路径", "详情"])
    for issue in result.issues:
        issue_sheet.append([_xlsx_cell_value(value) for value in [issue.severity, issue.issue_type, issue.path, issue.detail]])
    for cell in issue_sheet[1]:
        cell.fill = header_fill
        cell.font = header_font
    issue_sheet.freeze_panes = "A2"
    issue_sheet.auto_filter.ref = f"A1:D{max(1, issue_sheet.max_row)}"
    issue_sheet.column_dimensions["A"].width = 12
    issue_sheet.column_dimensions["B"].width = 25
    issue_sheet.column_dimensions["C"].width = 70
    issue_sheet.column_dimensions["D"].width = 90

    exclude_sheet = workbook.create_sheet("排除清单与说明")
    exclude_sheet.append(["项目", "内容"])
    exclude_sheet.append([_xlsx_cell_value(value) for value in ["默认排除目录", ", ".join(sorted(DEFAULT_EXCLUDED_DIRS))]])
    exclude_sheet.append([_xlsx_cell_value(value) for value in ["用户排除", ", ".join(result.config.get("exclude", [])) or "<无>"]])
    for reason, count in sorted(result.skipped.items()):
        exclude_sheet.append([_xlsx_cell_value(value) for value in [f"跳过:{reason}", count]])
    exclude_sheet.append(["完整性规则", "候选源码读取失败、编码替换、超大文件或 archive 条目超限会标记扫描不完整。"])
    exclude_sheet.append(["静态扫描边界", "不能替代 dependency tree、最终 fat-jar/WAR/Docker 解包、运行时 LinkageError 检查和真实 JSON corpus 四向差分。"])
    exclude_sheet.append(["人工状态", "问题明细的处理状态可选择：待确认/需修改/仅测试/已修复/误报/不适用。"])
    for cell in exclude_sheet[1]:
        cell.fill = header_fill
        cell.font = header_font
    exclude_sheet.column_dimensions["A"].width = 28
    exclude_sheet.column_dimensions["B"].width = 120
    for row in exclude_sheet.iter_rows():
        for cell in row:
            cell.alignment = Alignment(vertical="top", wrap_text=True)

    workbook.save(path)


def write_reports(result: ScanResult, output_dir: Path, formats: Sequence[str], dependency_dirs: Sequence[str]) -> list[Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    if "json" in formats:
        path = output_dir / "fastjson-upgrade-scan.json"
        write_json_report(result, path)
        written.append(path)
    if "csv" in formats:
        path = output_dir / "fastjson-upgrade-findings.csv"
        write_csv_report(result, path)
        written.append(path)
    if "xlsx" in formats:
        path = output_dir / "fastjson-upgrade-scan.xlsx"
        write_xlsx_report(result, path, dependency_dirs)
        written.append(path)
    return written


def parse_formats(raw: str) -> list[str]:
    formats = []
    for item in raw.split(","):
        value = item.strip().lower()
        if not value:
            continue
        if value not in {"xlsx", "csv", "json"}:
            raise argparse.ArgumentTypeError(f"未知格式：{value}；可选 xlsx,csv,json")
        if value not in formats:
            formats.append(value)
    if not formats:
        raise argparse.ArgumentTypeError("至少指定一种输出格式")
    return formats


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="离线扫描目录内所有工程的 fastjson1 -> fastjson2 静态迁移风险。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """
            示例：
              python scan_fastjson_upgrade.py D:\\repos -o D:\\reports\\fastjson
              python scan_fastjson_upgrade.py D:\\repos -o D:\\reports\\fastjson --dependency-dir D:\\python-deps
              python scan_fastjson_upgrade.py D:\\repos --formats csv,json --fail-on P0

            退出码：0=报告成功且未触发阈值；1=报告成功但命中阈值；2=参数错误；
                    3=扫描不完整；4=报告生成失败；5=内部错误。
            """
        ),
    )
    parser.add_argument("root", nargs="?", help="包含一个或多个工程的扫描根目录")
    parser.add_argument("-o", "--output-dir", default="fastjson-scan-output", help="报告输出目录")
    parser.add_argument("--formats", type=parse_formats, default=parse_formats("xlsx,csv,json"), help="逗号分隔：xlsx,csv,json")
    parser.add_argument("--dependency-dir", action="append", default=[], help="离线 Python wheel/解压包目录，可重复")
    parser.add_argument("--exclude", action="append", default=[], help="额外排除的相对路径 glob，可重复")
    parser.add_argument("--context-lines", type=int, default=2, help="具体代码上下文行数，默认 2")
    parser.add_argument("--max-file-size-mb", type=float, default=5.0, help="单个文本文件上限 MB，默认 5")
    parser.add_argument("--include-generated", action="store_true", help="包含 target/build/out 下的生成源码")
    parser.add_argument("--scan-archives", action="store_true", help="扫描 JAR/WAR/EAR/ZIP 条目中的旧包/旧 JAR")
    parser.add_argument("--max-archive-entries", type=int, default=200000, help="单个 archive 最大条目数")
    parser.add_argument("--follow-links", action="store_true", help="跟随符号链接/目录联接（默认关闭）")
    parser.add_argument("--fail-on", choices=("none", "P0", "P1", "P2"), default="none", help="CI 命中阈值时退出 1")
    parser.add_argument("--list-rules", action="store_true", help="列出所有规则后退出")
    parser.add_argument("--explain", metavar="RULE_ID", help="解释指定规则后退出")
    parser.add_argument("--self-test", action="store_true", help="执行内置规则完整性检查后退出")
    parser.add_argument("--quiet", action="store_true", help="仅在错误时输出控制台信息")
    parser.add_argument("--version", action="version", version=f"%(prog)s {TOOL_VERSION}")
    return parser


def self_test() -> list[str]:
    errors: list[str] = []
    ids = [rule.rule_id for rule in RULES]
    if len(ids) != len(set(ids)):
        errors.append("规则 ID 重复")
    if not OLD_PACKAGE_RE.search("com.alibaba.fastjson.JSON"):
        errors.append("旧包名正则没有命中 fastjson1")
    if OLD_PACKAGE_RE.search("com.alibaba.fastjson2.JSON"):
        errors.append("旧包名正则错误命中 fastjson2")
    mandatory = {
        "WriteClassName", "SupportAutoType", "addAccept", "ParserConfig", "ObjectSerializer",
        "ObjectDeserializer", "LocalDate", "LocalDateTime", "Instant", "FastJsonHttpMessageConverter",
        "FastJsonRedisSerializer", "DisableCircularReferenceDetect", "ReferenceDetection", "$ref",
        "TypeReference", "JSONPath", "JSON.VERSION", "record", "AllowUnQuotedFieldNames",
        "getOrDefault", "clone", "TypeReference.LIST_STRING", "JSONPObject",
    }
    covered = {keyword for rule in RULES for keyword in rule.keywords}
    missing = sorted(mandatory - covered)
    if missing:
        errors.append("强制关键字未覆盖：" + ", ".join(missing))
    for priority in ("P0", "P1", "P2"):
        if not any(rule.priority == priority for rule in RULES):
            errors.append(f"没有 {priority} 规则")
    positive_samples = {
        "FJ-API-006": "object.clone()",
        "FJ-API-007L": "TypeReference.LIST_STRING",
        "FJ-API-009": "new JSONPObject(\"callback\")",
        "FJ-BEH-002": "Date createdAt;",
        "FJ-SEC-001": "SerializerFeature.WriteClassName",
    }
    for rule_id, sample in positive_samples.items():
        if not any(pattern.search(sample) for pattern in COMPILED_RULES[rule_id]):
            errors.append(f"关键规则正例未命中：{rule_id} <- {sample}")
    fake_import = 'val doc = """import com.alibaba.fastjson.JSON as FJ"""\nFJ.parseObject(text)'
    _, fake_code, _ = build_source_views(fake_import, nested_block_comments=True, language=".kt")
    if parse_legacy_imports(fake_code)[0]:
        errors.append("字符串内伪 import 被错误解析为源码 import")
    return errors


def print_rule(rule: Rule) -> None:
    print(f"规则ID：{rule.rule_id}")
    print(f"优先级：{rule.priority}")
    print(f"类别：{rule.category}")
    print(f"关键字：{' | '.join(rule.keywords)}")
    print(f"风险：{rule.concern}")
    print(f"兼容包建议：{rule.fix_compat}")
    print(f"原生v2建议：{rule.fix_native}")
    print(f"测试建议：{rule.test}")


def threshold_hit(findings: Sequence[Finding], threshold: str) -> bool:
    if threshold == "none":
        return False
    limit = PRIORITY_ORDER[threshold]
    return any(PRIORITY_ORDER.get(finding.priority, 99) <= limit for finding in findings)


def scan_tree(args: argparse.Namespace) -> ScanResult:
    root = Path(args.root).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"扫描根目录不存在或不是目录：{root}")
    started = dt.datetime.now().astimezone()
    scan_id = f"FJSCAN-{started:%Y%m%dT%H%M%S%z}-{uuid.uuid4().hex[:8]}"
    paths, marker_roots, skipped, issues = discover_files(
        root,
        exclude_patterns=args.exclude,
        include_generated=args.include_generated,
        scan_archives=args.scan_archives,
        follow_links=args.follow_links,
    )

    projects: dict[str, ProjectInfo] = {}
    for marker in marker_roots:
        project_name, module = project_labels(marker, root)
        projects[str(marker)] = ProjectInfo(marker, project_name, module, detect_build_tool(marker))

    documents: list[FileDocument] = []
    archive_paths: list[Path] = []
    for path in paths:
        project_root = nearest_project_root(path, marker_roots, root)
        key = str(project_root)
        if key not in projects:
            project_name, module = project_labels(project_root, root)
            projects[key] = ProjectInfo(project_root, project_name, module, detect_build_tool(project_root))
        kind, _ = classify_path(path)
        if kind == "archive":
            archive_paths.append(path)
            continue
        document, issue = load_document(
            path,
            root=root,
            marker_roots=marker_roots,
            max_file_size=args.max_file_size,
        )
        if issue:
            issues.append(issue)
            if issue.severity == "ERROR":
                projects[key].scan_errors += 1
        if document is None:
            projects[key].files_skipped += 1
            skipped[issue.issue_type if issue else "未知跳过"] += 1
            continue
        documents.append(document)
        project = projects[key]
        project.files_scanned += 1
        if document.legacy_api:
            project.legacy_api_files.add(document.relative_path)
        if document.native_api:
            project.native_api_files.add(document.relative_path)

    special_by_path: dict[str, list[SpecialMatch]] = {}
    direct_properties: dict[str, dict[str, str]] = defaultdict(dict)
    direct_catalogs: dict[str, list[tuple[CatalogEntry, str]]] = defaultdict(list)
    for document in documents:
        if document.kind in {"build", "config"}:
            direct_properties[str(document.project_root)].update(_build_version_properties(document.non_comment_view))
        if document.path.name.lower() == "libs.versions.toml":
            direct_catalogs[str(document.project_root)].extend(
                (entry, document.relative_path) for entry in parse_version_catalog(document.non_comment_view)
            )

    property_context: dict[str, dict[str, str]] = {}
    catalog_context: dict[str, list[tuple[CatalogEntry, str]]] = {}
    ordered_projects = sorted(projects.values(), key=lambda item: len(item.root.parts))
    for project in ordered_projects:
        merged: dict[str, str] = {}
        ancestors = [
            candidate for candidate in ordered_projects
            if candidate.root == project.root or candidate.root in project.root.parents
        ]
        for ancestor in sorted(ancestors, key=lambda item: len(item.root.parts)):
            merged.update(direct_properties.get(str(ancestor.root), {}))
        property_context[str(project.root)] = merged
        catalog_entries: list[tuple[CatalogEntry, str]] = []
        for ancestor in sorted(ancestors, key=lambda item: len(item.root.parts)):
            catalog_entries.extend(direct_catalogs.get(str(ancestor.root), []))
        catalog_context[str(project.root)] = catalog_entries

    for document in documents:
        project = projects[str(document.project_root)]
        special_by_path[document.relative_path] = dependency_matches(
            document, project, property_context.get(str(document.project_root), {})
        )
        if document.kind != "build" or document.path.name.lower() == "libs.versions.toml":
            continue
        for entry, catalog_path in catalog_context.get(str(document.project_root), []):
            components = [re.escape(component) for component in entry.accessor.split(".")]
            accessor_pattern = re.compile(r"(?<![\w$])" + r"\s*\.\s*".join(components) + r"\b")
            for alias_match in accessor_pattern.finditer(document.code_view):
                if entry.group == "com.alibaba":
                    rule_id = classify_legacy_coordinate_version(project, entry.version)
                else:
                    project.native_versions.add(entry.version)
                    rule_id = "FJ-DEP-008"
                project.evidence.append(
                    f"{document.relative_path}:{entry.accessor}->{entry.coordinate} (catalog {catalog_path})"
                )
                special_by_path[document.relative_path].append(
                    SpecialMatch(
                        rule_id,
                        alias_match.start(),
                        alias_match.end(),
                        document.text[alias_match.start() : alias_match.end()],
                        f"模块实际引用 version catalog alias；{entry.accessor}={entry.coordinate}；声明于 {catalog_path}",
                    )
                )

    archive_findings: list[Finding] = []
    for archive_path in archive_paths:
        project_root = nearest_project_root(archive_path, marker_roots, root)
        project = projects[str(project_root)]
        finding, issue = archive_finding(
            archive_path,
            root=root,
            marker_roots=marker_roots,
            projects=projects,
            context_lines=args.context_lines,
            max_entries=args.max_archive_entries,
        )
        if finding:
            archive_findings.append(finding)
        if issue:
            issues.append(issue)
            if issue.severity == "ERROR":
                project.scan_errors += 1
                project.files_skipped += 1
            else:
                project.files_scanned += 1
        else:
            project.files_scanned += 1

    propagate_parent_dependency_context(projects)
    resolve_managed_dependency_versions(projects)

    findings: list[Finding] = list(archive_findings)
    for document in documents:
        project = projects[str(document.project_root)]
        for special in special_by_path.get(document.relative_path, []):
            effective_rule_id = special.rule_id
            effective_basis = special.basis
            if special.rule_id == "FJ-DEP-001U" and "<未在当前块声明>" in special.matched:
                if len(project.dependency_versions) == 1 and not project.unresolved_legacy_versions:
                    effective_rule_id = "FJ-DEP-001"
                    effective_basis += "；已由唯一 dependencyManagement 版本解析"
                elif len(project.compat_versions) == 1 and not project.unresolved_legacy_versions:
                    effective_rule_id = "FJ-DEP-001C"
                    effective_basis += "；已由唯一 dependencyManagement 版本解析"
            findings.append(
                create_finding(
                    document,
                    project,
                    RULE_BY_ID[effective_rule_id],
                    special.start,
                    special.end,
                    special.matched,
                    effective_basis,
                    args.context_lines,
                )
            )
        for special in core_api_matches(document):
            findings.append(
                create_finding(
                    document,
                    project,
                    RULE_BY_ID[special.rule_id],
                    special.start,
                    special.end,
                    special.matched,
                    special.basis,
                    args.context_lines,
                )
            )
        for rule, match in regular_rule_matches(document, project):
            findings.append(
                create_finding(
                    document,
                    project,
                    rule,
                    match.start(),
                    match.end(),
                    document.text[match.start() : match.end()],
                    f"规则正则命中；scope={rule.scope}；gate={rule.gate}",
                    args.context_lines,
                )
            )

    for project in projects.values():
        if project.dependency_state != "MIXED":
            continue
        project_docs = [document for document in documents if document.project_root == project.root]
        if not project_docs:
            continue
        document = next((item for item in project_docs if item.kind == "build"), project_docs[0])
        evidence = "; ".join(project.evidence[:20]) or project.dependency_state
        findings.append(
            create_finding(
                document,
                project,
                RULE_BY_ID["FJ-DEP-002"],
                0,
                min(len(document.text), max(1, len(document.lines[0]) if document.lines else 1)),
                evidence,
                f"模块级聚合检测：{project.dependency_state}",
                args.context_lines,
            )
        )

    findings.extend(add_wrapper_findings(documents, projects, findings, args.context_lines))
    findings = _deduplicate_findings(findings)
    global_error_count = sum(issue.severity == "ERROR" for issue in issues)
    assigned_error_count = sum(project.scan_errors for project in projects.values())
    if global_error_count > assigned_error_count and projects:
        fallback = projects.get(str(root)) or min(projects.values(), key=lambda item: len(item.root.parts))
        fallback.scan_errors += global_error_count - assigned_error_count
    complete = not any(issue.severity == "ERROR" for issue in issues)
    finished = dt.datetime.now().astimezone()
    return ScanResult(
        scan_id=scan_id,
        started_at=started.isoformat(timespec="seconds"),
        finished_at=finished.isoformat(timespec="seconds"),
        root=str(root),
        complete=complete,
        config={
            "tool_version": TOOL_VERSION,
            "schema_version": SCHEMA_VERSION,
            "ruleset_version": RULESET_VERSION,
            "context_lines": args.context_lines,
            "max_file_size": args.max_file_size,
            "include_generated": args.include_generated,
            "scan_archives": args.scan_archives,
            "follow_links": args.follow_links,
            "exclude": list(args.exclude),
            "formats": list(getattr(args, "formats", [])),
            "fail_on": getattr(args, "fail_on", "none"),
            "output_dir": str(getattr(args, "output_dir", "")),
            "max_archive_entries": args.max_archive_entries,
        },
        projects=sorted(projects.values(), key=lambda item: (item.name.lower(), item.module_name.lower())),
        findings=findings,
        issues=issues,
        skipped=skipped,
    )


def main(argv: Sequence[str] | None = None) -> int:
    # Make redirected CI/PowerShell output deterministic without overriding an interactive console encoding.
    for stream in (sys.stdout, sys.stderr):
        if not stream.isatty() and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = build_argument_parser()
    try:
        args = parser.parse_args(argv)
        if args.list_rules:
            for rule in RULES:
                print(f"{rule.rule_id}\t{rule.priority}\t{rule.category}\t{' | '.join(rule.keywords)}")
            return 0
        if args.explain:
            rule = RULE_BY_ID.get(args.explain)
            if not rule:
                parser.error(f"未知规则 ID：{args.explain}")
            print_rule(rule)
            return 0
        if args.self_test:
            errors = self_test()
            if errors:
                for error in errors:
                    print(f"SELF-TEST ERROR: {error}", file=sys.stderr)
                return 5
            print(f"self-test passed: {len(RULES)} rules, ruleset={ruleset_sha256()}")
            return 0
        if not args.root:
            parser.error("必须提供扫描根目录 root")
        if args.context_lines < 0 or args.context_lines > 20:
            parser.error("--context-lines 必须在 0..20")
        if args.max_file_size_mb <= 0:
            parser.error("--max-file-size-mb 必须大于 0")
        if args.max_archive_entries <= 0:
            parser.error("--max-archive-entries 必须大于 0")
        args.max_file_size = int(args.max_file_size_mb * 1024 * 1024)

        dependency_dirs = list(args.dependency_dir)
        env_dirs = os.environ.get("FASTJSON_SCANNER_PYTHON_DEPS", "")
        if env_dirs:
            dependency_dirs.extend(item for item in env_dirs.split(os.pathsep) if item)

        root = Path(args.root).expanduser().resolve()
        output_dir = Path(args.output_dir).expanduser().resolve()
        if output_dir == root:
            raise ValueError("报告输出目录不能等于扫描根目录；请使用扫描根目录之外或其独立子目录")
        try:
            output_relative = output_dir.relative_to(root).as_posix()
            if output_relative != ".":
                args.exclude.extend((output_relative, f"{output_relative}/**"))
        except ValueError:
            pass

        result = scan_tree(args)
        result.config["output_dir"] = str(output_dir)
        result.config["dependency_dirs"] = [str(Path(item).expanduser().resolve()) for item in dependency_dirs]
        result.config["python_version"] = platform.python_version()
        result.config["platform"] = platform.platform()
        try:
            written = write_reports(result, output_dir, args.formats, dependency_dirs)
        except Exception as exc:
            print(f"报告生成失败：{exc}", file=sys.stderr)
            if not args.quiet:
                print(f"已扫描 {len(result.findings)} 条命中；若 JSON/CSV 已写出，可先使用这些文件。", file=sys.stderr)
            return 4

        if not args.quiet:
            summary = summary_dict(result)
            priorities = summary["priorities"]
            print(
                f"扫描完成：工程/模块={summary['projects']}，文件={summary['files_scanned']}，"
                f"P0={priorities.get('P0', 0)}，P1={priorities.get('P1', 0)}，"
                f"P2={priorities.get('P2', 0)}，异常={summary['issues']}，完整={'是' if result.complete else '否'}"
            )
            for path in written:
                print(f"报告：{path}")

        if not result.complete:
            return 3
        if threshold_hit(result.findings, args.fail_on):
            return 1
        return 0
    except SystemExit:
        raise
    except ValueError as exc:
        print(f"参数/扫描错误：{exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # pragma: no cover - final safety net
        print(f"内部错误：{exc}", file=sys.stderr)
        if os.environ.get("FASTJSON_SCANNER_DEBUG") == "1":
            traceback.print_exc()
        return 5


if __name__ == "__main__":
    raise SystemExit(main())
