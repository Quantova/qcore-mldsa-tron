import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

// Verify the TIP-899 key_ref ordering vectors against the reference rule.
// A key_ref resolves against committed parent state with pending writes excluded.
// Admission resolves against the committed tip, a block resolves every reference
// against the parent end state, and a requeued reference after a reorg is kept
// only when its registration is present on the new branch.
//
// Author Paul O'Neil, founder of Quantova.
public class KeyRefOrdering {

    static final class Json {
        private final String s;
        private int i;

        Json(String s) {
            this.s = s;
        }

        static Object parse(String s) {
            Json j = new Json(s);
            j.ws();
            Object v = j.value();
            j.ws();
            return v;
        }

        private void ws() {
            while (i < s.length() && Character.isWhitespace(s.charAt(i))) {
                i++;
            }
        }

        private Object value() {
            char c = s.charAt(i);
            if (c == '{') {
                return object();
            }
            if (c == '[') {
                return array();
            }
            if (c == '"') {
                return string();
            }
            throw new IllegalStateException("unexpected char at " + i);
        }

        private Map<String, Object> object() {
            Map<String, Object> m = new LinkedHashMap<>();
            i++;
            ws();
            if (s.charAt(i) == '}') {
                i++;
                return m;
            }
            while (true) {
                ws();
                String key = string();
                ws();
                i++;
                ws();
                m.put(key, value());
                ws();
                char c = s.charAt(i++);
                if (c == '}') {
                    return m;
                }
            }
        }

        private List<Object> array() {
            List<Object> a = new ArrayList<>();
            i++;
            ws();
            if (s.charAt(i) == ']') {
                i++;
                return a;
            }
            while (true) {
                ws();
                a.add(value());
                ws();
                char c = s.charAt(i++);
                if (c == ']') {
                    return a;
                }
            }
        }

        private String string() {
            StringBuilder b = new StringBuilder();
            i++;
            while (true) {
                char c = s.charAt(i++);
                if (c == '"') {
                    return b.toString();
                }
                if (c == '\\') {
                    b.append(s.charAt(i++));
                } else {
                    b.append(c);
                }
            }
        }
    }

    @SuppressWarnings("unchecked")
    static Set<String> committedRegistry(Object committed) {
        Set<String> reg = new HashSet<>();
        if (committed == null) {
            return reg;
        }
        for (Object blk : (List<Object>) committed) {
            Map<String, Object> block = (Map<String, Object>) blk;
            Object regs = block.get("registers");
            if (regs != null) {
                for (Object k : (List<Object>) regs) {
                    reg.add((String) k);
                }
            }
        }
        return reg;
    }

    @SuppressWarnings("unchecked")
    static String evaluate(Map<String, Object> testCase) {
        Set<String> reg = committedRegistry(testCase.get("committed"));
        Map<String, Object> op = (Map<String, Object>) testCase.get("op");
        String kind = (String) op.get("kind");
        if (kind.equals("admit")) {
            return reg.contains(op.get("key_ref")) ? "accept" : "reject";
        }
        if (kind.equals("validate_block")) {
            for (Object e : (List<Object>) op.get("block")) {
                Map<String, Object> entry = (Map<String, Object>) e;
                Object ref = entry.get("key_ref");
                if (ref != null && !reg.contains(ref)) {
                    return "invalid";
                }
            }
            return "valid";
        }
        if (kind.equals("reorg_requeue")) {
            return reg.contains(op.get("key_ref")) ? "keep" : "drop";
        }
        throw new IllegalStateException("unknown op kind " + kind);
    }

    @SuppressWarnings("unchecked")
    public static void main(String[] args) throws Exception {
        Path path = Path.of(args.length > 0 ? args[0]
            : "../../../../vectors/tip899_keyref_ordering_vectors.json");
        Map<String, Object> suite = (Map<String, Object>) Json.parse(Files.readString(path));
        List<Object> cases = (List<Object>) suite.get("cases");
        int failed = 0;
        for (Object o : cases) {
            Map<String, Object> testCase = (Map<String, Object>) o;
            String got = evaluate(testCase);
            String expected = (String) testCase.get("expected");
            boolean ok = got.equals(expected);
            if (!ok) {
                failed++;
            }
            System.out.printf("%s  %s  expected %s got %s%n",
                ok ? "PASS" : "FAIL", testCase.get("case"), expected, got);
        }
        System.out.printf("%n%d/%d passed%n", cases.size() - failed, cases.size());
        System.exit(failed == 0 ? 0 : 1);
    }
}
