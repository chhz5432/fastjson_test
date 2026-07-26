# Fastjson 一日升级：静态扫描与修改速查

适用范围：JDK 17、十几个微服务、从 `fastjson 1.2.83` 升级。

> 时间只有一天时，建议先换成 1.x API 兼容包 `com.alibaba:fastjson:2.0.62`，完成安全止血和回归；不要在十几个工程中同时强推原生 API 重写。下表“修改示例”针对原生 `com.alibaba.fastjson2:fastjson2:2.0.62`。使用兼容包时通常无需改 import，但命中的行为风险仍须验证。

## 1. 扫描方法

对每个工程执行仓库内脚本：

```powershell
.\scan-project.ps1 -Root C:\path\to\service
```

扫描十几个工程并输出带代码路径、类名、方法名、行列、代码上下文及修复/测试建议的 Excel/CSV/JSON 表格：

```powershell
python .\scan_fastjson_upgrade.py C:\path\to\all-services `
  -o C:\reports\fastjson `
  --dependency-dir C:\path\to\offline-python-deps
```

离线依赖和完整参数见 [STATIC_SCANNER_README.md](STATIC_SCANNER_README.md)。

报告会额外区分明确 `1.x`、`com.alibaba:fastjson:2.x` 兼容包、原生 `com.alibaba.fastjson2`、版本未解析和混用状态；不要把“版本未声明/变量未解析”自动当成 1.x。建议正式扫描加 `--scan-archives`，让脚本同时检查 `target/build` 内最终 JAR 的条目、`pom.properties` 和 class 常量池引用。

也可以先用下面这一组最高风险关键字快速筛选：

```text
WriteClassName|SupportAutoType|addAccept|addDeny|ParserConfig
ObjectSerializer|ObjectDeserializer|SerializeConfig
LocalDate|LocalDateTime|Instant|WriteDateUseDateFormat
FastJsonHttpMessageConverter|FastJsonRedisSerializer|GenericFastJsonRedisSerializer
DisableCircularReferenceDetect|ReferenceDetection|$ref
```

命中 P0 的工程不要只做“编译通过”验证；至少补一条对应的输入、输出或集成回归测试。

## 2. 关键字、关注点与原生 v2 修改示例

| 优先级 | 搜索关键字 | 找到后关心什么 | 原生 fastjson2 修改示例 |
|---|---|---|---|
| P0 | `fastjson`、`1.2.83`、`com.alibaba.fastjson` | POM/BOM、父 POM、传递依赖、插件及最终 fat-jar 是否仍含 1.x；旧、新 `JSONObject` 等类型不可直接互转 | 依赖改为 `com.alibaba.fastjson2:fastjson2:2.0.62`；import 改为 `com.alibaba.fastjson2.*`。若走兼容包，坐标是 `com.alibaba:fastjson:2.0.62` |
| P0 | `WriteClassName`、`@type` | 是否把 Java 类名写进 HTTP、MQ、Redis、DB；输入是否外部可控；消费者是否依赖类型元数据 | `JSON.toJSONString(value, JSONWriter.Feature.WriteClassName)`；若协议不需要多态，优先删除 `WriteClassName` |
| P0 | `SupportAutoType`、`addAccept`、`addDeny`、`AutoType` | 是否开启全局 AutoType 或宽泛包名前缀；这是安全审计点，不能机械迁移 | 用调用点白名单：`var f = JSONReader.autoTypeFilter("com.acme.dto."); Object v = JSON.parseObject(text, Object.class, f);` |
| P0 | `ParserConfig` | 全局配置、AutoType 白名单、自定义反序列化器是否依赖 1.x；并发和测试隔离是否成立 | AutoType 改为上面的局部 `autoTypeFilter`；普通自定义 reader 使用 `JSON.register(MyType.class, myObjectReader)` |
| P0 | `ObjectSerializer`、`SerializeConfig` | 自定义输出协议、注册时机、字段名、null 和线程安全；接口已变化 | 改为 `ObjectWriter`：`JSON.register(Money.class, (jw, obj, name, type, features) -> jw.writeString(obj.toString()));` |
| P0 | `ObjectDeserializer` | 自定义输入协议、异常语义、泛型类型和 null 处理；接口已变化 | 改为 `ObjectReader`：`JSON.register(Money.class, (jr, type, name, features) -> new Money(jr.readString()));` |
| P0 | `FastJsonHttpMessageConverter`、`FastJsonConfig` | Spring 版本、Converter 顺序、媒体类型、字符集、日期格式和错误响应是否改变 | 选择 Spring 5/6 对应扩展；重新显式配置：`config.setWriterFeatures(JSONWriter.Feature.WriteNulls); converter.setFastJsonConfig(config);` |
| P0 | `FastJsonRedisSerializer`、`GenericFastJsonRedisSerializer`、`RedisTemplate` | 存量 Redis 值能否新读旧写、旧读新写；是否依赖 `@type`；滚动发布时新旧节点能否互读 | 优先使用确定 DTO 类型的 serializer；若字节协议不兼容，使用版本化 key，例如 `user:v2:{id}`，不要直接覆盖存量 key |
| P0 | `DisableCircularReferenceDetect`、`$ref`、`ReferenceDetection` | v1 与 v2 语义相反；v2 默认不检测引用，有环对象可能抛深度异常，共享对象可能重复输出 | 需要保留 `$ref` 时显式使用 `JSON.toJSONString(value, JSONWriter.Feature.ReferenceDetection)`；不要把旧 `DisableCircularReferenceDetect` 原样照搬 |
| P1 | `Date`、`Calendar`、`Timestamp`、`WriterUtilDateAsMillis` | v1 默认 `Date` 为毫秒数，原生 v2 默认文本格式不同；检查 HTTP、缓存、MQ、签名和快照 | 保留毫秒协议：`JSON.toJSONString(value, JSONWriter.Feature.WriterUtilDateAsMillis)`，或字段上 `@JSONField(format = "millis")` |
| P1 | `LocalDate`、`LocalDateTime`、`Instant`、`dateFormat` | 兼容包与原生 v2 的默认文本也不完全一致；时区和格式必须契约化 | 字段显式标注 `@JSONField(format = "yyyy-MM-dd HH:mm:ss")`；ISO 输出可用 `JSON.toJSONString(value, "iso8601")` |
| P1 | `SerializerFeature` | 不能只按相同枚举名全局替换；逐项确认语义、默认值和输出样本 | `WriteMapNullValue` → `JSONWriter.Feature.WriteNulls`；`BrowserCompatible` → `JSONWriter.Feature.BrowserCompatible`；`MapSortField` → `JSONWriter.Feature.MapSortField` |
| P1 | `parser.Feature`、`SupportSmartMatch`、`DisableFieldSmartMatch` | 原生 v2 默认不开启智能字段匹配；snake_case、大小写或命名不规范的输入可能丢字段 | 必须兼容旧输入时：`JSON.parseObject(text, User.class, JSONReader.Feature.SupportSmartMatch)`；更推荐修正输入契约 |
| P1 | `AllowUnQuotedFieldNames`、单引号、注释、尾逗号 | v1 接受的宽松 JSON，原生 v2 未必默认接受；外部输入不应无条件放宽 | 只有可信旧数据确有需要时：`JSON.parseObject(text, User.class, JSONReader.Feature.AllowUnQuotedFieldNames)` |
| P1 | `@JSONField`、`@JSONType`、`@JSONCreator`、`addMixIn` | 注解 import、日期格式、别名、serialize/deserialize、构造器、seeAlso 多态行为 | import 改为 `com.alibaba.fastjson2.annotation.JSONField` 等；保留原注解后用黄金 JSON 样本验证读写结果 |
| P1 | `ValueFilter`、`NameFilter`、`PropertyFilter`、`BeforeFilter`、`AfterFilter` | Filter 包名和部分接口上下文不同；确认注册范围与调用顺序 | import 改到 `com.alibaba.fastjson2.filter.*`；例如 `ValueFilter f = (obj, name, value) -> value; JSON.toJSONString(bean, f);` |
| P1 | `JSONObject`、`JSONArray` | 新旧容器不是同一类型；公共接口、RPC DTO、缓存对象和强制转换会受影响 | import 改为 `com.alibaba.fastjson2.JSONObject/JSONArray`；跨服务边界优先改为明确 DTO 或 `Map<String,Object>` |
| P1 | `TypeReference` | 包名需变更；嵌套泛型实际类型必须保留 | `List<User> users = JSON.parseObject(text, new TypeReference<List<User>>() {});`，使用 v2 的 `TypeReference` import |
| P1 | `JSONPath`、`$..`、`$[?(` | 复杂表达式、过滤器、返回类型和异常行为需逐条回归，不能只测试简单路径 | import 改为 `com.alibaba.fastjson2.JSONPath`；`Object result = JSONPath.of(expr).eval(root);` |
| P1 | `Redis`、`Kafka`、`RocketMQ`、`RabbitMQ`、`sign`、`digest`、`snapshot`、`golden` | JSON 字节变化会影响签名、幂等、缓存 key、消息消费者和快照测试 | 保留旧黄金样本，至少验证 `old-write/new-read`、`new-write/old-read`；不能双向兼容时给 schema/topic/cache key 加版本 |
| P2 | `com.alibaba.fastjson.parser`、`.serializer`、`.asm`、`.util` | 使用了内部 API，通常不能机械替换；也是二进制链接错误高发区 | 常见方向：`ParserConfig` → `ObjectReaderProvider`，`SerializeConfig` → `ObjectWriterProvider`；优先改成公开的 `JSON.register(...)` |
| P2 | `Class.forName`、XML/YAML 中的 `com.alibaba.fastjson` | 只改 Java import 会漏掉反射字符串、Spring bean 类名、SPI 和生成代码 | 把字符串类名改成对应 `com.alibaba.fastjson2...`，并真实启动覆盖该配置分支 |
| P2 | `JSON.VERSION` | 编译期常量会被内联，且 2.0.62 实测常量文本仍可能显示 2.0.61，不能用于判定制品版本 | 删除基于 `JSON.VERSION` 的运行时分支；通过依赖树、SBOM 或构建元数据暴露版本 |
| P2 | `record` | JDK 17 下 v1 可能输出 `{}` 或反序列化失败，而 v2 会正常输出字段；可能造成接口突变或敏感字段暴露 | 给 record 建立响应黄金样本；不应输出的组件显式加 v2 `@JSONField(serialize = false)` |

## 3. 一天内的处理规则

1. **先处理 P0**：命中 AutoType、自定义序列化、Spring/Redis 或引用检测的工程，必须由负责人逐项确认。
2. **低风险工程先上兼容包**：只有 `JSON.parseObject`、`JSON.toJSONString`、普通 DTO 的工程，可优先编译、契约测试并灰度。
3. **最终制品检查**：依赖树和解包后的 fat-jar 中都不能再出现 `fastjson-1.2.83.jar` 或 shaded `com/alibaba/fastjson/**`。
4. **滚动发布前验证双向读写**：特别是 Redis、MQ、DB JSON 字段和签名文本。
5. **回滚也必须安全**：若回滚到 1.2.83，启动参数仍需保持 `-Dfastjson.parser.safeMode=true`，并验证参数确实进入目标 JVM。

完整差异、实测矩阵和发布门槛见 [REPORT.md](REPORT.md)。
