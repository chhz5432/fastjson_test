package comparison;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONFactory;
import com.alibaba.fastjson2.JSONObject;
import com.alibaba.fastjson2.JSONPath;
import com.alibaba.fastjson2.JSONReader;
import com.alibaba.fastjson2.JSONWriter;
import com.alibaba.fastjson2.TypeReference;
import com.alibaba.fastjson2.annotation.JSONField;
import com.alibaba.fastjson2.filter.ValueFilter;
import com.alibaba.fastjson2.writer.ObjectWriter;

import java.io.IOException;
import java.lang.reflect.Type;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

public final class NativeV2Probe {
    private static final Map<String, String> RESULTS = new LinkedHashMap<>();

    private NativeV2Probe() {
    }

    public static void main(String[] args) throws IOException {
        if (args.length != 2) {
            throw new IllegalArgumentException("Usage: NativeV2Probe <output.tsv> <label>");
        }
        probe("environment.label", () -> args[1]);
        probe("environment.java", () -> System.getProperty("java.runtime.version"));
        probe("environment.timezone", () -> java.util.TimeZone.getDefault().getID());
        probe("artifact.json.location", () -> JSON.class.getProtectionDomain().getCodeSource().getLocation().toString());
        probe("artifact.json.version", () -> packageVersion(JSON.class));
        probe("artifact.json.versionConstant", () -> JSON.VERSION);

        probe("bean.serialize", NativeV2Probe::serializeBean);
        probe("bean.deserialize", () -> beanSummary(JSON.parseObject("{\"id\":7,\"userName\":\"Ada\"}", Bean.class)));
        probe("bean.unknownField", () -> beanSummary(JSON.parseObject("{\"id\":7,\"unknown\":1}", Bean.class)));
        probe("bean.smartMatch.default", () -> JSON.parseObject("{\"user_id\":19}", SmartBean.class).getUserId());
        probe("bean.smartMatch.enabled", () -> JSON.parseObject("{\"user_id\":19}", SmartBean.class, JSONReader.Feature.SupportSmartMatch).getUserId());
        probe("annotation.serialize", NativeV2Probe::serializeAnnotatedBean);
        probe("annotation.deserialize", () -> annotatedSummary(JSON.parseObject("{\"renamed\":\"ok\",\"hidden\":\"x\",\"created\":\"2020-01-02 11:04:05\"}", AnnotatedBean.class)));
        probe("record.serialize", () -> JSON.toJSONString(new RecordBean(3, "record")));
        probe("record.deserialize", () -> JSON.parseObject("{\"id\":3,\"name\":\"record\"}", RecordBean.class).toString());
        probe("generic.typeReference", NativeV2Probe::genericTypeReference);
        probe("array.toJavaList", () -> JSON.parseArray("[{\"id\":1},{\"id\":2}]").toJavaList(Bean.class).toString());

        probe("null.default", NativeV2Probe::nullDefault);
        probe("null.writeNulls", NativeV2Probe::nullEnabled);
        probe("date.util.default", () -> JSON.toJSONString(fixedDate()));
        probe("date.util.millis", () -> JSON.toJSONString(fixedDate(), JSONWriter.Feature.WriterUtilDateAsMillis));
        probe("date.localDate", () -> JSON.toJSONString(LocalDate.of(2020, 1, 2)));
        probe("date.localDateTime", () -> JSON.toJSONString(LocalDateTime.of(2020, 1, 2, 11, 4, 5)));
        probe("date.instant", () -> JSON.toJSONString(Instant.parse("2020-01-02T03:04:05Z")));

        probe("number.untyped.classes", NativeV2Probe::untypedNumberClasses);
        probe("number.bigDecimal.output", () -> JSON.toJSONString(new BigDecimal("1000.00")));
        probe("number.browserCompatible.long", () -> JSON.toJSONString(9007199254740993L, JSONWriter.Feature.BrowserCompatible));
        probe("enum.default", () -> JSON.toJSONString(Status.READY));
        probe("enum.toString", () -> JSON.toJSONString(Status.READY, JSONWriter.Feature.WriteEnumUsingToString));
        probe("enum.unknown", () -> String.valueOf(JSON.parseObject("{\"status\":\"MISSING\"}", EnumBean.class).status));

        probe("syntax.singleQuotes", () -> JSON.parseObject("{'id':1}").getIntValue("id"));
        probe("syntax.unquotedField.default", () -> JSON.parseObject("{id:1}").getIntValue("id"));
        probe("syntax.unquotedField.enabled", () -> JSON.parseObject("{id:1}", JSONReader.Feature.AllowUnQuotedFieldNames).getIntValue("id"));
        probe("syntax.trailingComma", () -> JSON.parseObject("{\"id\":1,}").getIntValue("id"));
        probe("syntax.comment", () -> JSON.parseObject("{/* comment */\"id\":1}").getIntValue("id"));
        probe("syntax.duplicateKey", () -> JSON.parseObject("{\"id\":1,\"id\":2}").get("id") + ":" + JSON.parseObject("{\"id\":1,\"id\":2}").get("id").getClass().getSimpleName());
        probe("syntax.bytesUtf8", () -> JSON.parseObject("{\"name\":\"中文\"}".getBytes(StandardCharsets.UTF_8)).getString("name"));

        probe("jsonObject.runtimeType", () -> JSON.parse("{\"id\":1}").getClass().getName());
        probe("jsonArray.runtimeType", () -> JSON.parse("[1]").getClass().getName());
        probe("jsonObject.toJavaObject", () -> JSON.parseObject("{\"id\":8}").toJavaObject(Bean.class).id);
        probe("jsonPath.recursive", NativeV2Probe::jsonPathRecursive);
        probe("jsonPath.filter", NativeV2Probe::jsonPathFilter);

        probe("reference.shared.default", NativeV2Probe::sharedReferenceDefault);
        probe("reference.shared.enabled", NativeV2Probe::sharedReferenceEnabled);
        probe("reference.circular.default", NativeV2Probe::circularReferenceDefault);
        probe("reference.circular.enabled", NativeV2Probe::circularReferenceEnabled);
        probe("reference.parse.identity", NativeV2Probe::parsedReferenceIdentity);
        probe("feature.arrayToBean", () -> JSON.parseObject("[5,\"array\"]", PositionalBean.class, JSONReader.Feature.SupportArrayToBean).toString());
        probe("filter.value", NativeV2Probe::valueFilter);
        probe("custom.serializer", NativeV2Probe::customSerializer);

        probe("autotype.payload", NativeV2Probe::autoTypePayload);
        probe("autotype.default", NativeV2Probe::autoTypeDefault);
        probe("autotype.supportFeature", NativeV2Probe::autoTypeSupportFeature);
        probe("autotype.allowFilter", NativeV2Probe::autoTypeAllowFilter);
        probe("autotype.providerClass", () -> JSONFactory.getDefaultObjectReaderProvider().getClass().getName());

        writeResults(Path.of(args[0]));
    }

    private static String packageVersion(Class<?> type) {
        String version = type.getPackage().getImplementationVersion();
        return version == null ? "<null>" : version;
    }

    private static String serializeBean() {
        Bean bean = new Bean();
        bean.id = 7;
        bean.userName = "Ada";
        bean.tags = List.of("a", "b");
        return JSON.toJSONString(bean);
    }

    private static String serializeAnnotatedBean() {
        AnnotatedBean bean = new AnnotatedBean();
        bean.original = "ok";
        bean.hidden = "secret";
        bean.created = fixedDate();
        return JSON.toJSONString(bean);
    }

    private static String genericTypeReference() {
        TypeReference<Map<String, List<Bean>>> type = new TypeReference<Map<String, List<Bean>>>() { };
        Map<String, List<Bean>> value = JSON.parseObject("{\"items\":[{\"id\":2}]}", type);
        Object element = value.get("items").get(0);
        return element.getClass().getName() + ":" + ((Bean) element).id;
    }

    private static String nullDefault() {
        Bean bean = new Bean();
        bean.id = 1;
        return JSON.toJSONString(bean);
    }

    private static String nullEnabled() {
        Bean bean = new Bean();
        bean.id = 1;
        return JSON.toJSONString(bean, JSONWriter.Feature.WriteNulls);
    }

    private static Date fixedDate() {
        return Date.from(Instant.parse("2020-01-02T03:04:05Z"));
    }

    private static String untypedNumberClasses() {
        JSONObject value = JSON.parseObject("{\"small\":1,\"large\":2147483648,\"huge\":9223372036854775808123,\"decimal\":1.25}");
        return classAndValue(value.get("small")) + "," + classAndValue(value.get("large")) + ","
                + classAndValue(value.get("huge")) + "," + classAndValue(value.get("decimal"));
    }

    private static String jsonPathRecursive() {
        Object root = JSON.parse("{\"name\":\"root\",\"child\":{\"name\":\"leaf\"}}");
        return normalizedCollection(JSONPath.eval(root, "$..name"));
    }

    private static String jsonPathFilter() {
        Object root = JSON.parse("[{\"id\":1,\"name\":\"a\"},{\"id\":2,\"name\":\"b\"}]");
        return normalizedCollection(JSONPath.eval(root, "$[?(@.id >= 2)].name"));
    }

    private static Pair pairWithSharedChild() {
        Child shared = new Child();
        shared.name = "same";
        Pair pair = new Pair();
        pair.left = shared;
        pair.right = shared;
        return pair;
    }

    private static String sharedReferenceDefault() {
        return JSON.toJSONString(pairWithSharedChild());
    }

    private static String sharedReferenceEnabled() {
        return JSON.toJSONString(pairWithSharedChild(), JSONWriter.Feature.ReferenceDetection);
    }

    private static Node circularNode() {
        Node node = new Node();
        node.name = "root";
        node.self = node;
        return node;
    }

    private static String circularReferenceDefault() {
        return JSON.toJSONString(circularNode());
    }

    private static String circularReferenceEnabled() {
        return JSON.toJSONString(circularNode(), JSONWriter.Feature.ReferenceDetection);
    }

    private static String parsedReferenceIdentity() {
        JSONObject root = JSON.parseObject("{\"a\":{\"id\":1},\"b\":{\"$ref\":\"$.a\"}}");
        return String.valueOf(root.get("a") == root.get("b"));
    }

    private static String valueFilter() {
        Bean bean = new Bean();
        bean.userName = "Ada";
        ValueFilter filter = (object, name, value) -> "userName".equals(name) ? String.valueOf(value).toUpperCase() : value;
        return JSON.toJSONString(bean, filter);
    }

    private static String customSerializer() {
        ObjectWriter<Money> writer = new ObjectWriter<Money>() {
            @Override
            public void write(JSONWriter jsonWriter, Object object, Object fieldName, Type fieldType, long features) {
                Money money = (Money) object;
                jsonWriter.writeString(money.currency + " " + money.amount.toPlainString());
            }
        };
        JSON.register(Money.class, writer);
        return JSON.toJSONString(new Money("CNY", new BigDecimal("12.30")));
    }

    private static String autoTypePayload() {
        return JSON.toJSONString(new AutoTypeBean("safe"), JSONWriter.Feature.WriteClassName);
    }

    private static String autoTypeDefault() {
        Object parsed = JSON.parse(autoTypePayload());
        return parsed.getClass().getName() + ":" + parsed;
    }

    @SuppressWarnings("deprecation")
    private static String autoTypeSupportFeature() {
        Object parsed = JSON.parseObject(autoTypePayload(), Object.class, JSONReader.Feature.SupportAutoType);
        return parsed.getClass().getName() + ":" + parsed;
    }

    private static String autoTypeAllowFilter() {
        JSONReader.AutoTypeBeforeHandler allow = JSONReader.autoTypeFilter("comparison.");
        Object parsed = JSON.parseObject(autoTypePayload(), Object.class, allow);
        return parsed.getClass().getName() + ":" + parsed;
    }

    private static String beanSummary(Bean bean) {
        return bean.id + ":" + bean.userName;
    }

    private static String annotatedSummary(AnnotatedBean bean) {
        return bean.original + ":" + bean.hidden + ":" + (bean.created == null ? "null" : bean.created.getTime());
    }

    private static String classAndValue(Object value) {
        return value.getClass().getSimpleName() + ":" + value;
    }

    private static String normalizedCollection(Object value) {
        if (value instanceof JSONArray) {
            return new ArrayList<>((JSONArray) value).toString();
        }
        return String.valueOf(value);
    }

    private static void probe(String name, CheckedSupplier supplier) {
        try {
            Object value = supplier.get();
            RESULTS.put(name, normalize(String.valueOf(value)));
        } catch (Throwable error) {
            RESULTS.put(name, "THREW:" + error.getClass().getName() + ":" + normalize(firstLine(error.getMessage())));
        }
    }

    private static String firstLine(String value) {
        if (value == null) {
            return "<null>";
        }
        int newline = value.indexOf('\n');
        return newline >= 0 ? value.substring(0, newline) : value;
    }

    private static String normalize(String value) {
        return value.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t");
    }

    private static void writeResults(Path output) throws IOException {
        Files.createDirectories(Objects.requireNonNull(output.toAbsolutePath().getParent()));
        List<String> lines = new ArrayList<>();
        RESULTS.forEach((key, value) -> lines.add(key + "\t" + value));
        Files.write(output, lines, StandardCharsets.UTF_8);
    }

    @FunctionalInterface
    private interface CheckedSupplier {
        Object get() throws Exception;
    }

    public static class Bean {
        public int id;
        public String userName;
        public List<String> tags;

        @Override
        public String toString() {
            return "Bean(" + id + "," + userName + ")";
        }
    }

    public static class SmartBean {
        private int userId;

        public int getUserId() {
            return userId;
        }

        public void setUserId(int userId) {
            this.userId = userId;
        }
    }

    public static class AnnotatedBean {
        @JSONField(name = "renamed", ordinal = 1)
        public String original;

        @JSONField(serialize = false, deserialize = false)
        public String hidden;

        @JSONField(format = "yyyy-MM-dd HH:mm:ss", ordinal = 2)
        public Date created;
    }

    public record RecordBean(int id, String name) {
    }

    public static class PositionalBean {
        public int id;
        public String name;

        @Override
        public String toString() {
            return id + ":" + name;
        }
    }

    public enum Status {
        READY;

        @Override
        public String toString() {
            return "ready-text";
        }
    }

    public static class EnumBean {
        public Status status;
    }

    public static class Child {
        public String name;
    }

    public static class Pair {
        public Child left;
        public Child right;
    }

    public static class Node {
        public String name;
        public Node self;
    }

    public static class Money {
        public String currency;
        public BigDecimal amount;

        public Money(String currency, BigDecimal amount) {
            this.currency = currency;
            this.amount = amount;
        }
    }

    public static class AutoTypeBean {
        public String value;

        public AutoTypeBean() {
        }

        public AutoTypeBean(String value) {
            this.value = value;
        }

        @Override
        public String toString() {
            return "AutoTypeBean(" + value + ")";
        }
    }
}
