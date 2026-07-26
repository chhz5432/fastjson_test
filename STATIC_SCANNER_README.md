# Fastjson1 → Fastjson2 静态扫描器

`scan_fastjson_upgrade.py` 用于在内网离线扫描一个目录下的多个 Java/JVM 工程，建立从 fastjson1（包括 `1.2.83`）迁移到 fastjson2 的代码排查表。

扫描器不会联网，也不会修改被扫描工程。扫描、CSV 和 JSON 输出只依赖 Python 3 标准库；生成 Excel 需要 `openpyxl 3.1.5` 和 `et_xmlfile 2.0.0`。截图中的 `itcl 4.3.5` 不需要。

## 1. 最快用法

已安装 `openpyxl`：

```powershell
python .\scan_fastjson_upgrade.py D:\code\all-services -o D:\reports\fastjson
```

不安装依赖，直接从内网 wheel 或解压目录加载：

```powershell
python .\scan_fastjson_upgrade.py D:\code\all-services `
  -o D:\reports\fastjson `
  --dependency-dir D:\offline-python-deps
```

`--dependency-dir` 会递归查找：

- `openpyxl-3.1.5-*.whl`、`et_xmlfile-2.0.0-*.whl`；
- 解压目录中的 `openpyxl/__init__.py`、`et_xmlfile/__init__.py`；
- `site-packages` 目录。

建议该目录只放经内网制品库校验过的上述锁定版本；若同时放入多个 `openpyxl`/`et_xmlfile` 版本，先清理旧 wheel，避免因目录遍历顺序加载到非预期版本。

也可以先离线安装：

```powershell
python -m pip install --no-index --find-links D:\offline-python-deps -r .\requirements-offline.txt
```

如果当前机器暂时没有 `openpyxl`，仍可完整扫描并输出 CSV/JSON：

```powershell
python .\scan_fastjson_upgrade.py D:\code\all-services `
  -o D:\reports\fastjson `
  --formats csv,json
```

## 2. 输出文件

默认同时生成：

- `fastjson-upgrade-scan.xlsx`：给升级负责人排查和维护处理状态；
- `fastjson-upgrade-findings.csv`：UTF-8 BOM，可直接用 Excel 打开；
- `fastjson-upgrade-scan.json`：无 Excel 字符数限制的完整审计数据。

Excel 包含：

- `总览`：扫描完整性、P0/P1/P2 数量和工程/模块矩阵；
- `问题明细`：一条代码命中一行，带筛选、冻结窗格、优先级颜色和处理状态下拉框；
- `规则说明`：每个稳定规则 ID 对应的关键字、风险、修复和测试建议；
- `扫描异常`：读取失败、编码替换、超大文件、archive 超限等；
- `排除清单与说明`：默认/自定义排除项及静态扫描边界。

问题明细包含以下核心列：

- 工程、模块、当前依赖形态（`V1/COMPAT2/NATIVE2/MIXED/UNRESOLVED/LEGACY_API_ONLY`）；
- 制品/坐标证据与当前文件 API 命名空间；二者不一致会聚合为 `MIXED` 风险；
- 相对路径、绝对路径、源码集、文件类型；
- 包名、类名、方法/构造器签名及符号定位置信度；
- 起止行、起止列、精确命中内容、完整命中行和前后文代码；
- 规则 ID、优先级、风险类别、匹配依据和置信度；
- 兼容包处理建议、原生 fastjson2 修复建议和修复后测试建议；
- 负责人、处理状态、处理结论和备注；
- 文件 SHA256、稳定证据指纹，以及每个 occurrence 唯一的发现 ID。

CSV 每行都带扫描 ID、工具版本、规则版本和规则 SHA256，可脱离 JSON 单独审计。所有写入 CSV/XLSX 的外部文本都做了 Excel 公式注入保护；XLSX 同时替换 XML 不允许的控制字符。Excel 单元格超过限制时会标记截断，完整文本仍保留在 JSON。

报告会包含绝对路径和源码上下文，可能带出内部类名、接口字段或配置片段；请把输出目录按源码同等级控制权限，不要直接上传到外网。

## 3. 扫描内容

规则覆盖 [FASTJSON_UPGRADE_STATIC_SCAN.md](FASTJSON_UPGRADE_STATIC_SCAN.md)，并补充了逐行 `rg` 容易漏掉的场景：

- Maven 多行 dependency/dependencyManagement、Gradle/SBT 坐标、Gradle properties、version catalog、Ivy、本地 JAR，以及旧版/兼容包/原生 v2 混用；
- Gradle version catalog 的“别名声明”和“模块实际引用”分开处理：未被 `libs.xxx` 使用的声明只进入依赖清单，不会把模块误判为 `MIXED`；实际引用后才计入该模块依赖状态；
- 未声明版本、父 POM/BOM/变量无法解析的旧坐标单独标记 `UNRESOLVED`，不会猜成 fastjson1；
- 所有 `com.alibaba.fastjson(?!2)` import、完全限定名、反射字符串、XML/SPI 配置兜底；
- `JSON.parse*`、`toJSONString`、`toJSONBytes`、容器、TypeReference、JSONPath 等核心调用；
- Java static import、Kotlin/Scala 类型与成员别名、Scala wildcard 和无前缀静态调用；
- Java/Kotlin/Scala 泛型调用、Java 方法引用、Kotlin/Scala `${...}` 插值中的调用，以及同一行多个方法的字符级归属；
- AutoType、`@type`、WriteClassName、SafeMode 和危险 Feature；
- ObjectSerializer/ObjectDeserializer、Filter、ParserConfig/SerializeConfig、内部/底层 API；
- Spring Converter、Redis serializer、Retrofit/JAX-RS/SockJS 等扩展；
- Date/java.time、引用 `$ref`、null、数字、枚举、排序、签名、宽松 JSON、字段匹配；
- `@JSONField/@JSONType`、record/data class、MixIn；
- 与 fastjson 调用或旧命名空间同文件的 Redis/MQ/DB、签名、快照等潜在协议边界；
- 已确认内部调用 fastjson1 的 `*Json*` 包装类及其业务调用方；
- Shell/Batch/PowerShell、`.env`、Helm 模板和 `.mvn/jvm.config` 中的 SafeMode/启动参数；
- 可选 JAR/WAR/EAR/ZIP 条目、Maven `pom.properties` 和 class 常量池扫描，区分明确 1.x、2.x 兼容包与版本未知的旧命名空间。

代码匹配默认排除注释，但保留字符串内的 `@type`、`$ref`、反射类名和构建坐标。Date、Redis、Kafka 等高噪声规则只在模块已存在 fastjson1/兼容包证据时启用，并明确标注中/低置信度。

类/方法定位采用无第三方解析器的词法、括号和字符偏移分析，覆盖常见 Java/Kotlin/Groovy/Scala 写法；宏、生成代码、Scala 3 纯缩进语法或严重不完整源码可能显示低置信度/未识别，需按报告中的“符号定位置信度”人工复核。

## 4. 常用参数

```text
--formats xlsx,csv,json     输出格式，默认三种
--dependency-dir DIR       内网 wheel/解压依赖目录，可重复
--exclude GLOB             额外排除相对路径，可重复
--context-lines N          代码上下文行数，默认 2
--max-file-size-mb N       单文件上限，默认 5 MB
--include-generated        扫描 target/build/out 下生成内容
--scan-archives            扫描 JAR/WAR/EAR/ZIP 条目
--follow-links             跟随符号链接，默认关闭
--fail-on P0|P1|P2|none    CI 风险阈值，默认 none
--list-rules               列出规则
--explain RULE_ID          查看某条规则的建议
--self-test                运行内置规则完整性检查
```

例如包含生成源码和最终制品：

```powershell
python .\scan_fastjson_upgrade.py D:\code\all-services `
  -o D:\reports\fastjson-full `
  --include-generated `
  --scan-archives `
  --fail-on P0
```

仅加 `--scan-archives` 时，也会进入默认排除的 `target/build/out` 查找 archive，但不会扫描其中的其他生成文件；`--include-generated` 才会同时扫描生成源码。

报告输出目录不能等于扫描根目录，以防旧报告被再次扫描；可以放在根目录外，或使用根目录下的独立子目录（脚本会自动排除该子目录）。

退出码：

- `0`：报告成功，未触发 `--fail-on`；
- `1`：报告成功，但命中风险阈值；
- `2`：参数或根目录错误；
- `3`：扫描不完整，例如候选源码读取失败；
- `4`：报告生成失败，例如请求 XLSX 但找不到 `openpyxl`；
- `5`：未预期的内部错误。

## 5. 默认范围和边界

默认扫描 Java、Kotlin、Groovy、Scala、POM/Gradle/SBT/Ivy/Bazel、XML、YAML、properties、JSON、TOML、SQL、JSP、Spring SPI、Shell/Batch/PowerShell 和部署模板；默认排除 `.git`、`target`、`build`、`out`、`.gradle`、`node_modules`、`.idea` 等目录，不跟随链接。启用链接跟随后，脚本仍限制真实路径必须位于扫描根内，并检测目录循环。

静态扫描只能证明源码、配置和所选制品中有哪些证据，不能单独证明升级安全。上线前仍必须：

1. 执行 Maven/Gradle 完整依赖树、effective POM 和所有 profile 检查；
2. 解包最终 fat-jar/WAR/Docker 层，确认没有 1.x 或 shaded 旧包；
3. 对 HTTP、Redis、MQ、DB JSON、签名文本做真实 corpus 四向差分；
4. 在 JDK 17 下完整编译、启动、集成测试并观察 LinkageError；
5. 先金丝雀再扩大流量，并保留 SafeMode 回滚参数。

## 6. 开发验证

```powershell
python -m py_compile .\scan_fastjson_upgrade.py
python .\scan_fastjson_upgrade.py --self-test
python -m unittest discover -s .\tests -v
```

仓库回归集覆盖依赖语法、v1/v2 负例、Java/Kotlin/Scala 解析、编码与损坏文件、报告元数据、archive 识别和输出安全。XLSX 实盘测试需要测试机能导入 `openpyxl`；把截图中的离线依赖目录传给 `--dependency-dir` 后即可生成真实工作簿。生成后还应执行一次上面的完整测试命令，XLSX 用例会自动从“跳过”变为执行。
