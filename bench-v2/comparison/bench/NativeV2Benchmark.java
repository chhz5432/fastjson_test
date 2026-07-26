package comparison.bench;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.TypeReference;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.State;

import java.util.List;
import java.util.concurrent.TimeUnit;

@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
public class NativeV2Benchmark {
    private static final String SMALL = "{\"id\":7,\"name\":\"Ada\",\"active\":true,\"tags\":[\"a\",\"b\"]}";
    private static final String LIST = "[" + SMALL + "," + SMALL + "," + SMALL + "," + SMALL + "," + SMALL
            + "," + SMALL + "," + SMALL + "," + SMALL + "," + SMALL + "," + SMALL + "]";
    private static final TypeReference<List<Bean>> LIST_TYPE = new TypeReference<List<Bean>>() { };

    private final Bean bean = createBean();

    @Benchmark
    public Bean parseBean() {
        return JSON.parseObject(SMALL, Bean.class);
    }

    @Benchmark
    public Object parseTree() {
        return JSON.parse(SMALL);
    }

    @Benchmark
    public List<Bean> parseGenericList() {
        return JSON.parseObject(LIST, LIST_TYPE);
    }

    @Benchmark
    public String serializeBean() {
        return JSON.toJSONString(bean);
    }

    private static Bean createBean() {
        Bean value = new Bean();
        value.id = 7;
        value.name = "Ada";
        value.active = true;
        value.tags = List.of("a", "b");
        return value;
    }

    public static class Bean {
        public int id;
        public String name;
        public boolean active;
        public List<String> tags;
    }
}
