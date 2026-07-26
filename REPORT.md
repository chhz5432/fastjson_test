# JDK 17 下 fastjson 1.2.83、兼容过渡包 2.0.62、fastjson2 2.0.62 对比报告

测试日期：2026-07-26（Asia/Shanghai）

## 1. 先给结论

1. **不要继续把 fastjson 1.2.83 当作“已修复的安全终点”。** 官方在 2026-07-21 将 1.2.68～1.2.83 列为 Critical RCE 影响版本：Spring Boot 可执行 fat-jar、SafeMode 关闭时，默认配置可达，指定 DTO 类型也不是缓解措施，并已在 JDK 17 验证。无法立即升级时，P0 是打开 `-Dfastjson.parser.safeMode=true` 或临时换 `1.2.83_noneautotype`；长期措施是迁移 fastjson2。
2. 用户所说的“fastjson2 到 1 过渡包”实际发布坐标是 **`com.alibaba:fastjson:2.0.62`**，源码模块名为 `fastjson1-compatible`；不是 `com.alibaba.fastjson2:fastjson1-compatible:2.0.62`。它保留 `com.alibaba.fastjson.*` 包名，内部依赖 fastjson2 core/extension。
3. **兼容包适合短期止血，不是 100% drop-in。** 本报告的常用 API 源码能够同时编译，且对 1.2.83 编译出的测试字节码可直接在兼容包运行；但公共 API 静态对比仍发现 109 个旧公共类删除、148 个公共类存在二进制不兼容、805 个公共方法删除。所有业务模块和第三方预编译插件都必须实测。
4. **原生 fastjson2 是建议的最终形态。** 它需要更换依赖、包名、Feature、扩展接口和框架集成；默认行为也有显著变化：智能字段匹配关闭、引用检测关闭、未加引号字段名关闭、`Date` 默认输出格式改变。
5. 两条升级路径都不能只看“项目能编译”。必须回归外部 JSON 契约、数据库/Redis/MQ 中的历史数据、签名/哈希、`@type`、`$ref`、日期时区、Map 顺序、框架 Converter/Serializer 和第三方预编译 JAR。

## 2. 三个对象的准确身份

| 对象 | Maven 坐标 | Java 包名 | JDK 17 模块形态 |
|---|---|---|---|
| fastjson 1.2.83 | `com.alibaba:fastjson:1.2.83` | `com.alibaba.fastjson.*` | 自动模块 `fastjson` |
| fastjson2 的 1.x 兼容包 | `com.alibaba:fastjson:2.0.62` | `com.alibaba.fastjson.*`，内部转到 v2 | 自动模块 `fastjson` |
| 原生 fastjson2 | `com.alibaba.fastjson2:fastjson2:2.0.62` | `com.alibaba.fastjson2.*` | 显式模块 `com.alibaba.fastjson2` |

注意：1.2.83 与兼容包具有相同 GA、相同包名和相同自动模块名，不能在同一运行时“并存对照”；Maven 通常只会选中其中一个，手工 classpath/shading 时则由顺序决定。原生 fastjson2 包名不同，可与 1.x 共存，兼容包自身也会带入 v2 core。

官方升级指南明确给出了两条路径，并明确说明兼容模式不能保证完全兼容：[FASTJSON 1.x 升级指南](https://github.com/alibaba/fastjson2/wiki/fastjson_1_upgrade_cn)。

## 3. 测试方法与证据边界

### 3.1 固定环境

- Oracle JDK `17.0.4.1+1-LTS-2`，不是系统默认的 JDK 21。
- 子进程固定 `user.timezone=Asia/Shanghai`、UTF-8。
- JAR 从 Maven Central HTTPS 下载并校验 SHA-1；最终 SHA-256 记录在 `results/environment.tsv`。
- 1.2.83 SHA-256：`641a4d65ab32fbfdccd9c718e3f83ebc4caabdb5e4fe5b3d51527c5fe692631d`
- 兼容包 2.0.62 SHA-256：`e2f36283fc01737269178b9b719dfa846ef88aeddaf25686a5fed93d9a0bb780`
- fastjson2 2.0.62 SHA-256：`b0ca13b9925d6c4395c4341e55ef4307b0f06e7110a3b473976638fbb253a4b0`

### 3.2 四种运行方式

1. 同一份 `com.alibaba.fastjson.*` 探针源码对 1.2.83 编译并运行。
2. 同一份源码对兼容包 2.0.62 编译并运行，验证源码兼容。
3. 将第 1 步生成的旧字节码移除 1.2.83 JAR，直接放到兼容包运行，验证实际二进制链接。
4. 使用等价的 `com.alibaba.fastjson2.*` 原生探针编译运行。

每轮覆盖 52～55 个结果点：Bean、未知字段、注解、Record、泛型、容器转换、null、`Date/java.time`、整数/小数、enum、宽松语法、UTF-8 bytes、JSONPath、共享/循环引用、`$ref` 解析、ArrayToBean、Filter、自定义 Writer、AutoType、SafeMode。

### 3.3 静态 API 与性能

- JApiCmp 0.23.1 对 1.2.83 与兼容包 2.0.62 的 public API 做全量 modified 对比；因可选框架依赖未全部加入，启用了 `--ignore-missing-classes`，所以外部父类/接口引起的变化可能少报。直接删除的类/方法仍是确定事实。
- JMH 1.37：单线程、2 forks、每 fork 2×500ms warmup、4×500ms measurement，AverageTime，ns/op。

### 3.4 明确未做的事

- 没有执行 RCE 利用链；安全结论使用官方公告，本地只做无副作用 AutoType/SafeMode 探针。
- 工作区没有用户的 Java 项目，只有原有的 `index.html`/`app.js`，因此不能声称“你的实际项目已排查完成”。已提供 `scan-project.ps1` 和下文全项目清单。
- 未加载 Spring、Redis、Retrofit、JAX-RS、Dubbo、Kotlin 等真实业务栈做端到端测试；这些必须在目标项目补测。
- JMH 是合成负载，不代表生产吞吐、P99、分配率或 GC。

## 4. 实测行为矩阵

| 检查点 | 1.2.83 | 兼容包 2.0.62 | 原生 fastjson2 2.0.62 |
|---|---|---|---|
| 常规 Bean/注解/泛型/null/数字/enum | 基线 | 本组结果一致 | 使用等价 v2 API 后一致 |
| JDK 17 Record | 序列化 `{}`；反序列化因无默认构造失败 | 正常双向 | 正常双向 |
| SmartMatch 默认 | 开：`user_id -> userId` | 开；`DisableFieldSmartMatch` 可关 | 关；需 `SupportSmartMatch` |
| `java.util.Date` 默认 | `1577934245000` | 同 1.x，毫秒 | `"2020-01-02 11:04:05"` |
| `LocalDate` 默认 | `"2020-01-02"` | `1577894400000` | `"2020-01-02"` |
| `LocalDateTime` 默认 | `"2020-01-02T11:04:05"` | `1577934245000` | `"2020-01-02 11:04:05"` |
| `Instant` 默认 | `"2020-01-02T03:04:05Z"` | `1577934245000` | `"2020-01-02T03:04:05Z"` |
| 未加引号字段名 `{id:1}` | 默认接受 | 默认接受 | 默认拒绝；需 `AllowUnQuotedFieldNames` |
| 单引号/尾逗号/注释 | 本样例接受 | 本样例接受 | 本样例接受 |
| 共享对象默认输出 | 第二处为 `{"$ref":"$.left"}` | 同 1.x | 重复完整对象；打开 `ReferenceDetection` 后输出 `$ref` |
| 自循环默认输出 | `{"$ref":"@"}` | `{"$ref":".."}` | 抛 `level too large : 2049`；打开 `ReferenceDetection` 后为 `..` |
| 解析 `$ref` 后对象身份 | `a == b` | `a == b` | `a == b` |
| 未获准的 harmless `@type` | 抛 `autoType is not support` | 忽略类型并返回旧 `JSONObject` | 忽略类型并返回 v2 `JSONObject` |
| 显式窄白名单 | `ParserConfig.addAccept` 后实例化 | 旧 API 后实例化 | `autoTypeFilter("comparison.")` 后实例化 |
| SafeMode | 旧属性生效，并阻止 `addAccept` | 旧/新属性均被识别，`addAccept` 不实例化 | 新属性阻止 `SupportAutoType`；显式 AutoTypeBeforeHandler 窄白名单仍可工作 |
| JSONPath 递归/过滤样例 | `[root, leaf]` / `[b]` | 相同 | 相同 |
| 容器运行时类型 | 旧 `JSONObject/JSONArray` | 旧包名包装类型 | v2 `JSONObject/JSONArray`，与旧类型不可赋值 |

### 4.1 兼容包相对 1.2.83 的重点差异

- 本报告覆盖的普通 Bean、`@JSONField`、`TypeReference`、ValueFilter、自定义 `ObjectSerializer`、JSONPath、null、数字等保持一致。
- JDK 17 Record 从不可用变为可用，这既是能力提升，也是潜在输出变化。
- `LocalDate`、`LocalDateTime`、`Instant` 默认全部变为 epoch millis；这可能直接破坏 HTTP、DB JSON、Redis、MQ 和签名协议。
- 自循环 `$ref` 从 `@` 变成 `..`。两者在库内都能解析回同一对象，但把 JSON 当文本比较、做签名、由其他语言消费时不等价。
- 未获准 `@type` 从“抛异常”变为“忽略并返回 JSONObject”，依赖异常做拒绝/告警的代码会静默改变。
- 重新对兼容包编译时，`JSON.VERSION` 常量实测为 **`2.0.61`**，尽管 JAR、坐标、发布标签和哈希均为 2.0.62；fastjson2 core 也同样如此，异常文本会显示 `fastjson-version 2.0.61`。更隐蔽的是，旧字节码中的 `static final` 常量已被 javac 内联，因此同一兼容包进程里的预编译旧代码仍会读到 `1.2.83`。不要用该常量判断实际依赖版本，应以构建依赖树/SBOM/JAR 哈希为准。

### 4.2 原生 fastjson2 相对 1.2.83 的重点差异

- 包和类型整体迁移到 `com.alibaba.fastjson2`，源码与二进制都不是直接兼容关系。
- 默认 SmartMatch、引用检测、未加引号字段名均关闭。官方 Feature 表也明确说明 `SupportSmartMatch` 和 `ReferenceDetection` 的默认值：[Features_cn](https://github.com/alibaba/fastjson2/wiki/Features_cn)。
- `Date` 默认从毫秒变为格式化字符串；要保持 1.x 毫秒协议，用 `JSONWriter.Feature.WriterUtilDateAsMillis` 或 `format="millis"`。
- `LocalDateTime` 的默认分隔符由 `T` 变为空格。
- 默认不识别 `@type`，只保留其普通字段信息；确有多态需求时，优先使用调用点的严格 `JSONReader.autoTypeFilter(...)`，不要全局打开 `SupportAutoType`。官方也明确说明全局显式打开仍非绝对安全：[FASTJSON 2 AutoType](https://github.com/alibaba/fastjson2/wiki/fastjson2_autotype_cn)。
- Record 原生正常；本组测试在 JDK 17 无需额外 `--add-opens`。

## 5. 兼容包的静态 API 兼容性

JApiCmp 结果：

| 指标 | 数量 |
|---|---:|
| 删除的 public 类 | 109 |
| 存在二进制不兼容的 public 类 | 148 |
| 存在源码不兼容的 public 类 | 154 |
| 删除的 public 方法 | 805 |
| 删除的 public 构造器 | 144 |
| 删除的 public 字段 | 198 |

高风险示例：

- `JSON` 删除/改变了若干低频重载和方法，如 `setDefaultTypeKey`、`handleResovleTask`、部分带 `ParserConfig` 的 `parseArray`、`writeJSONStringTo`、`*WithFastJsonConfig`。
- `JSONArray` 删除部分 `fluent*` 方法，不再实现旧的 `RandomAccess` 接口，部分 SQL 日期返回签名改变。
- `TypeReference.LIST_STRING` 删除。
- 大量 `asm.*`、`parser.deserializer.*`、`serializer.*`、`util.*` 实现类或成员删除/改变。
- Spring Converter、Spring Advice、Retrofit、Moneta、Springfox 等支持类存在删除或二进制变化；`support.springfox.SwaggerJsonSerializer` 被删除。

因此，“本报告的旧字节码跑通”只能证明测试覆盖到的调用点可链接，不能外推到整个应用或第三方 JAR。完整可点开的静态报告见 `results/api-diff.html`。

## 6. JMH 相对性能

数值越低越好；`±` 是 JMH 99.9% CI error。相同旧 benchmark 字节码分别运行 1.2.83 与兼容包，原生 v2 使用等价模型和负载。

| 操作 | 1.2.83 ns/op | 兼容包 2.0.62 | 原生 2.0.62 |
|---|---:|---:|---:|
| parse Bean | `187.485 ± 3.378` | `77.228 ± 3.854`（约 2.43× 快） | `71.587 ± 3.041`（约 2.62× 快） |
| parse 10 Bean 泛型列表 | `2160.634 ± 24.308` | `611.746 ± 16.184`（约 3.53× 快） | `639.482 ± 72.562`（约 3.38× 快） |
| parse tree | `196.827 ± 21.752` | `134.188 ± 18.544`（约 1.47× 快） | `125.464 ± 8.121`（约 1.57× 快） |
| serialize Bean | `80.932 ± 5.840` | `73.552 ± 2.701`（约 1.10×） | `47.805 ± 5.422`（约 1.69× 快） |

兼容包与原生在三个 parse 项上的置信区间有重叠，不能据此判定谁稳定更快。生产决策还需使用真实 DTO、真实 payload 尺寸、并发度、GC/分配 profiler、CPU 隔离和长时间 fork。

## 7. 从 1.2.83 升级到兼容包 2.0.62：全项目排查清单

### 7.1 P0：依赖与安全

- [ ] 依赖改为 `com.alibaba:fastjson:2.0.62`；不要增加不存在的 `com.alibaba.fastjson2:fastjson1-compatible` 坐标。
- [ ] Maven/Gradle 全依赖树、BOM、dependencyManagement、lock file、父 POM、插件 classpath 都查一遍；排除传递引入的 1.2.83/其他 1.x。
- [ ] 解包最终 Spring Boot fat-jar、WAR、Docker image、插件目录，确认没有 `fastjson-1.2.83.jar`、shaded `com/alibaba/fastjson/**` 或重复类。
- [ ] 升级完成前立即在现网 1.2.83 启用 SafeMode 或 noneautotype，并验证 JVM 参数实际进入目标进程。
- [ ] 搜索所有 `@type`、`WriteClassName`、`addAccept/addDeny`、`AutoTypeCheckHandler`、`Class`/`Throwable`/接口类型字段。列出每个输入是否外部可控。

### 7.2 编译和二进制链接

- [ ] 全部 source set 和 profile 都编译：main/test/integration-test、代码生成、Kotlin/Groovy/Scala、可选模块、示例和运维工具。
- [ ] 搜索直接使用 `asm`、`parser.deserializer`、`serializer`、`util`、`support.*` 内部/扩展类的代码；逐个对照 `api-diff.html`。
- [ ] 所有无法重新编译的内部 SDK、插件、第三方 JAR 都需在只有兼容包的 classpath 上启动和调用；重点捕获 `NoClassDefFoundError`、`NoSuchMethodError`、`AbstractMethodError`、`IncompatibleClassChangeError`。
- [ ] 检查反射字符串、SPI 文件、Spring factories、XML bean class 名和序列化器类名，不要只搜索 import。
- [ ] 若使用 JPMS，确认模块仍叫自动模块 `fastjson`，且没有同时放 1.2.83 与 2.0.62。

### 7.3 行为与数据契约

- [ ] 对所有 `LocalDate`、`LocalDateTime`、`Instant` 字段建立旧/新黄金样本；兼容包默认毫秒化是本次最明显协议风险。
- [ ] 对 `Date`、`Calendar`、`java.sql.Date/Timestamp`、Joda Time、时区/DST、注解 format、全局 `defaultTimeZone/defaultLocale` 回归。
- [ ] Record、构造器注入、`@JSONCreator`、不可变类、Lombok builder、继承/泛型、内部类、代理类、Hibernate lazy 对象逐类测试。
- [ ] 检查共享引用与循环引用 JSON 文本；尤其是 `$ref:"@"` 与 `$ref:".."`、签名/哈希、文本快照和非 Java 消费者。
- [ ] 检查依赖“非法 `@type` 必须抛异常”的校验/告警逻辑；兼容包默认会忽略类型并返回 JSONObject。
- [ ] 回归字段顺序、Map key 顺序、非字符串 key、BigDecimal scale/科学计数法、Long 浏览器兼容、enum name/toString/ordinal、null/空集合/default 值。
- [ ] 回归单引号、注释、尾逗号、未加引号字段、重复 key、超大/深层 JSON、UTF-8 byte[]/InputStream/Reader。
- [ ] 全量执行项目中每一条 JSONPath，不能只验证简单取值。

### 7.4 扩展与框架

- [ ] `SerializeConfig/ParserConfig` 的全局和局部注册、自定义 `ObjectSerializer/ObjectDeserializer`、所有 Filter/Process 逐个测试，尤其关注接口签名和线程安全。
- [ ] Spring MVC/WebFlux Converter、ResponseBodyAdvice、JSONP、SockJS/WebSocket、Redis Serializer、Messaging、Retrofit、JAX-RS/Jersey、Dubbo/HSF、Swagger/Springfox 逐集成测试。
- [ ] 检查 `FastJsonHttpMessageConverter` 的媒体类型、charset、content-length、pretty、date format、全局配置和 Spring bean 优先级。
- [ ] Spring Boot 3/Spring 6 不要假定旧兼容层支持类可直接工作；兼容包 POM 以 Spring 5 体系为主，应作为必须验证项。

### 7.5 持久化与上线

- [ ] 收集生产真实 JSON corpus：HTTP 请求/响应、DB JSON/CLOB、Redis、Kafka/RocketMQ/RabbitMQ、审计日志、对象存储、搜索索引、定时任务和离线文件。
- [ ] 对 corpus 做 old-read/new-read、old-write/new-read、new-write/old-read、new round-trip 四向差分；区分结构等价和字节完全一致。
- [ ] 若滚动升级期间新旧节点共享缓存/MQ/DB，先证明双向可读；否则使用版本化 cache key/topic/schema 或一次性切流。
- [ ] 验证日志/监控不要依赖 `JSON.VERSION`；2.0.62 内部常量实测仍为 2.0.61。
- [ ] 用真实负载做 JMH/JFR/async-profiler，检查吞吐、P99、分配、GC、峰值内存和大对象保护。
- [ ] 金丝雀、错误码/异常类型监控、回滚包和数据回滚方案齐备后再扩大流量。

## 8. 从 1.2.83 升级到原生 fastjson2 2.0.62：全项目排查清单

原生路径包含第 7 节所有数据、安全、集成和上线检查，另加以下源码级迁移。

### 8.1 依赖、包名和类型边界

- [ ] 核心依赖改为 `com.alibaba.fastjson2:fastjson2:2.0.62`。
- [ ] 全量替换/审核 `com.alibaba.fastjson.* -> com.alibaba.fastjson2.*`，包括注解、反射字符串、XML/YAML、SPI、生成源码和测试夹具。
- [ ] 检查所有方法参数、返回值、字段、泛型、RPC 接口、缓存接口中的旧 `JSONObject/JSONArray`；新旧容器类型不可赋值。
- [ ] 若分阶段共存，明确每个边界的转换位置，禁止同名 `JSON/JSONObject/JSONArray` 被 IDE 误导入。
- [ ] JPMS 的 `requires fastjson` 改为 `requires com.alibaba.fastjson2`；native core 还 requires `java.management` 和 transitive `jdk.unsupported`。

### 8.2 Feature 和默认值逐项映射

- [ ] `SerializerFeature -> JSONWriter.Feature`，`parser.Feature -> JSONReader.Feature`；不能按枚举名机械替换。
- [ ] 依赖 snake_case/Pascal/kebab/大小写容错的调用显式加 `SupportSmartMatch`，或修正生产输入契约。
- [ ] 依赖 `{id:1}` 的调用显式加 `AllowUnQuotedFieldNames`；外部不可信输入更建议保持严格默认。
- [ ] 1.x 的 `DisableCircularReferenceDetect` 与 v2 的 `ReferenceDetection` 语义相反；要保留 `$ref` 必须显式开启 v2 `ReferenceDetection`。
- [ ] 1.x 默认 `Date` 毫秒协议要用 `WriterUtilDateAsMillis`/`format="millis"`；`UseISO8601DateFormat` 改为 `format="iso8601"`。
- [ ] 审核 `WriteMapNullValue -> WriteNulls`、各类 `WriteNull*`、BrowserCompatible/WriteLongAsString、enum、BeanToArray/SupportArrayToBean、FieldBased、MapSortField。
- [ ] 检查全局 `JSON.DEFAULT_*`、dateFormat、locale/timezone 和 context/provider 配置；优先局部 context，减少全局可变状态。

### 8.3 扩展点重写

- [ ] `ParserConfig -> ObjectReaderProvider`，但 AutoType 不应简单迁移为全局 accept；优先调用点 `JSONReader.autoTypeFilter` 严格列出最小类前缀/类。
- [ ] `ObjectDeserializer -> ObjectReader`，`ObjectSerializer -> ObjectWriter`。
- [ ] `SerializeConfig -> ObjectWriterProvider`；所有注册生命周期、缓存、并发和测试隔离重新确认。
- [ ] Filter 移到 `com.alibaba.fastjson2.filter`；逐个处理签名变化：Before/After/Name/Value/ContextValue/Property/Label/ExtraProcessor。
- [ ] 检查 MixIn、`@JSONType` seeAlso、多态接口、异常类、Class 字段、Throwable 和代理类型。

### 8.4 框架模块版本不能机械统一

- [ ] Spring 5：`fastjson2-extension-spring5:2.0.62` 在本测试日可用。
- [ ] Spring 6 / Spring Boot 3：`fastjson2-extension-spring6:2.0.62` 在本测试日 Maven Central **不存在**，可见最新为 2.0.61。必须明确采用方案：等待同版本发布、经过兼容测试后 core 2.0.62 + spring6 2.0.61 混用，或整体使用 2.0.61；不能在 CI 中写一个不存在的 GAV。
- [ ] WebFlux、Redis、Kotlin、Android/Graal、JAX-RS/Retrofit 等按实际框架选择独立模块，并对齐依赖树；不要因为 core 是 2.0.62 就假设所有扩展均已发布 2.0.62。
- [ ] Spring HTTP Converter 的默认启用方式、ObjectMapper/Converter 排序、媒体类型和错误响应做 MockMvc/WebTestClient 端到端测试。

### 8.5 新能力不要顺手改变既有协议

- [ ] JSONB、Schema、CSV 等是新增能力；升级 JSON 文本库时不要同时把 Redis/RPC/DB 存量格式改成 JSONB，除非另立协议版本和迁移方案。
- [ ] Record 支持会让 1.2.83 原先输出 `{}` 的对象开始输出真实字段；确认这不是敏感字段泄露或响应契约突变。
- [ ] 原生 v2 默认不做引用检测；对无环大图会输出重复数据，对有环对象会到深度保护后抛错。明确每个序列化入口是否开启 `ReferenceDetection`。

## 9. 建议的发布门槛

只有同时满足以下条件，才应认为某条升级路径完成：

1. 最终制品/SBOM 中不存在 1.2.83 或其他意外 1.x 副本。
2. 所有模块、profile、测试和预编译插件在 JDK 17 真实启动通过，无 LinkageError。
3. 生产 corpus 四向差分已分类签字；所有非预期文本/结构差异为 0。
4. HTTP、DB、Redis、MQ、RPC、签名、JSONPath、Spring Converter 等集成测试通过。
5. 不可信入口的 AutoType/Class 解析审计完成；无全局宽泛白名单。
6. 滚动升级时新旧节点双向可读，或已有协议/缓存版本隔离。
7. 真实负载性能、内存和大对象/深度保护达到项目阈值。
8. 金丝雀监控覆盖 parse/serialize 异常、LinkageError、响应体 diff、缓存 miss、消息积压和延迟，并演练过回滚。

## 10. 复现

```powershell
cd C:\Users\Administrator\Desktop\wsi\fastjson-comparison
.\run-comparison.ps1 -JdkHome F:\jdk17
.\run-benchmarks.ps1 -JdkHome F:\jdk17

# 在真实项目根目录执行静态初筛
.\scan-project.ps1 -Root C:\path\to\your-project
```

关键产物：

- `results/fastjson-1.2.83.tsv`
- `results/compat-2.0.62-source.tsv`
- `results/compat-2.0.62-binary.tsv`
- `results/fastjson2-2.0.62.tsv`
- `results/*safemode*.tsv`
- `results/api-summary.tsv`
- `results/api-diff.html`
- `results/jmh-*.json`

## 11. 官方/一手资料

- [fastjson2 官方仓库与依赖坐标](https://github.com/alibaba/fastjson2)
- [官方 FASTJSON 1.x 升级指南](https://github.com/alibaba/fastjson2/wiki/fastjson_1_upgrade_cn)
- [官方 Feature 表](https://github.com/alibaba/fastjson2/wiki/Features_cn)
- [官方 AutoType 安全说明](https://github.com/alibaba/fastjson2/wiki/fastjson2_autotype_cn)
- [2026-07-21 官方 1.2.68～1.2.83 RCE 公告](https://github.com/alibaba/fastjson2/wiki/Security-Advisory%3A-Remote-Code-Execution-in-fastjson-1.2.68%E2%80%931.2.83)
- [官方 2.0.62 release tag](https://github.com/alibaba/fastjson2/releases/tag/2.0.62)
- [Maven Central：fastjson2 core 2.0.62](https://central.sonatype.com/artifact/com.alibaba.fastjson2/fastjson2/2.0.62)
- [Maven Central：Spring 6 扩展版本列表](https://central.sonatype.com/artifact/com.alibaba.fastjson2/fastjson2-extension-spring6/versions)
