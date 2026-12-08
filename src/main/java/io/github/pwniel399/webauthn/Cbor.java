package io.github.pwniel399.webauthn;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Minimal CBOR reader for WebAuthn structures (attestationObject, COSE keys, extension maps).
 * Definite-length items only, which is what authenticators emit for these structures.
 */
final class Cbor {

    static final class Reader {
        final byte[] b;
        int p;

        Reader(byte[] b, int p) {
            this.b = b;
            this.p = p;
        }
    }

    private Cbor() {}

    static Object read(Reader r, int depth) {
        if (depth > 16) throw new IllegalArgumentException("CBOR nesting too deep");
        need(r, 1);
        int ib = r.b[r.p++] & 0xff;
        int major = ib >>> 5;
        int ai = ib & 0x1f;
        long val = arg(r, ai, major);
        switch (major) {
            case 0:
                return val;
            case 1:
                return -1 - val;
            case 2: {
                int n = len(r, val);
                byte[] out = Arrays.copyOfRange(r.b, r.p, r.p + n);
                r.p += n;
                return out;
            }
            case 3: {
                int n = len(r, val);
                String s = new String(r.b, r.p, n, StandardCharsets.UTF_8);
                r.p += n;
                return s;
            }
            case 4: {
                List<Object> l = new ArrayList<>();
                for (long i = 0; i < val; i++) l.add(read(r, depth + 1));
                return l;
            }
            case 5: {
                Map<Object, Object> m = new LinkedHashMap<>();
                for (long i = 0; i < val; i++) {
                    Object k = read(r, depth + 1);
                    m.put(k, read(r, depth + 1));
                }
                return m;
            }
            case 6:
                return read(r, depth + 1);
            default:
                if (ai == 20) return Boolean.FALSE;
                if (ai == 21) return Boolean.TRUE;
                if (ai == 25 || ai == 26 || ai == 27) return Double.NaN;
                return null;
        }
    }

    private static long arg(Reader r, int ai, int major) {
        if (ai < 24) return ai;
        int n;
        switch (ai) {
            case 24: n = 1; break;
            case 25: n = 2; break;
            case 26: n = 4; break;
            case 27: n = 8; break;
            default:
                if (major == 7) return 0;
                throw new IllegalArgumentException("indefinite-length CBOR not supported");
        }
        need(r, n);
        long v = 0;
        for (int i = 0; i < n; i++) v = (v << 8) | (r.b[r.p++] & 0xff);
        return v;
    }

    private static int len(Reader r, long val) {
        if (val < 0 || val > r.b.length - r.p) throw new IllegalArgumentException("CBOR length exceeds data");
        return (int) val;
    }

    private static void need(Reader r, int n) {
        if (r.p + n > r.b.length) throw new IllegalArgumentException("truncated CBOR");
    }

    // ---------------------------------------------------------------- WebAuthn helpers

    static String coseSummary(Object key) {
        if (!(key instanceof Map)) return "not a COSE map";
        Map<?, ?> m = (Map<?, ?>) key;
        Object kty = m.get(1L);
        Object alg = m.get(3L);
        Object crvOrN = m.get(-1L);
        StringBuilder sb = new StringBuilder();
        String ktyName = kty instanceof Long ? ktyName((Long) kty) : "kty?";
        sb.append(ktyName);
        if (alg instanceof Long) {
            int a = ((Long) alg).intValue();
            sb.append(", ").append(WebAuthnParser.algName(a)).append(" (").append(a).append(")");
        }
        if ("RSA".equals(ktyName) && crvOrN instanceof byte[]) {
            sb.append(", ").append(((byte[]) crvOrN).length * 8).append(" bit");
        } else if (crvOrN instanceof Long) {
            sb.append(", ").append(crvName(((Long) crvOrN).intValue()));
        }
        return sb.toString();
    }

    static String keys(Object o) {
        if (o instanceof Map) {
            List<String> k = new ArrayList<>();
            for (Object x : ((Map<?, ?>) o).keySet()) k.add(String.valueOf(x));
            return k.isEmpty() ? "(empty map)" : String.join(", ", k);
        }
        return o == null ? "null" : o.getClass().getSimpleName();
    }

    static String attStmtSummary(Object o) {
        if (!(o instanceof Map)) return "not a map";
        Map<?, ?> m = (Map<?, ?>) o;
        if (m.isEmpty()) return "empty";
        List<String> parts = new ArrayList<>();
        for (Map.Entry<?, ?> e : m.entrySet()) {
            String k = String.valueOf(e.getKey());
            Object v = e.getValue();
            if ("alg".equals(k) && v instanceof Long) {
                int a = ((Long) v).intValue();
                parts.add("alg=" + WebAuthnParser.algName(a) + " (" + a + ")");
            } else if (v instanceof byte[]) {
                parts.add(k + "=" + ((byte[]) v).length + " bytes");
            } else if (v instanceof List) {
                parts.add(k + "=" + ((List<?>) v).size() + ("x5c".equals(k) ? " cert(s)" : " item(s)"));
            } else {
                parts.add(k + "=" + v);
            }
        }
        return String.join(", ", parts);
    }

    private static String ktyName(long k) {
        switch ((int) k) {
            case 1: return "OKP";
            case 2: return "EC2";
            case 3: return "RSA";
            default: return "kty " + k;
        }
    }

    private static String crvName(int c) {
        switch (c) {
            case 1: return "P-256";
            case 2: return "P-384";
            case 3: return "P-521";
            case 6: return "Ed25519";
            case 7: return "Ed448";
            default: return "crv " + c;
        }
    }
}
