package stit;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.NamedParameterSpec;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;

/**
 * Thin STIT client for Java (17+): an Ed25519 key that grants are bound to, a
 * grant request to the control plane over mutual TLS, and a broker call with
 * a proof of possession. Its proofs are byte-identical to the Go
 * implementation's (testdata/vectors/grant.json). No dependencies.
 */
public final class Stit {
  private Stit() {}

  public static final String PROOF_TYPE = "stit-pop+jwt";

  /** base64url without padding, as JOSE uses it. */
  public static String b64(byte[] data) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
  }

  /** The ath claim: base64url(SHA-256(grant)). */
  public static String grantHash(String grant) {
    try {
      return b64(MessageDigest.getInstance("SHA-256").digest(grant.getBytes(StandardCharsets.US_ASCII)));
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  // A minimal JSON writer for the small objects of the protocol: the same
  // bytes Go's encoding/json produces (no spaces, keys in insertion order).
  static String json(Object v) {
    if (v == null) return "null";
    if (v instanceof String s) {
      StringBuilder b = new StringBuilder("\"");
      for (char c : s.toCharArray()) {
        switch (c) {
          case '"' -> b.append("\\\"");
          case '\\' -> b.append("\\\\");
          case '\n' -> b.append("\\n");
          case '\r' -> b.append("\\r");
          case '\t' -> b.append("\\t");
          case '<' -> b.append("\\u003c");
          case '>' -> b.append("\\u003e");
          case '&' -> b.append("\\u0026");
          default -> {
            if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
          }
        }
      }
      return b.append('"').toString();
    }
    if (v instanceof Number || v instanceof Boolean) return v.toString();
    if (v instanceof Map<?, ?> m) {
      StringBuilder b = new StringBuilder("{");
      boolean first = true;
      for (Map.Entry<?, ?> e : m.entrySet()) {
        if (!first) b.append(',');
        first = false;
        b.append(json(String.valueOf(e.getKey()))).append(':').append(json(e.getValue()));
      }
      return b.append('}').toString();
    }
    if (v instanceof RawJson r) return r.json();
    throw new IllegalArgumentException("unsupported JSON value: " + v.getClass());
  }

  /** JSON text passed through unchanged (operation parameters). */
  public record RawJson(String json) {}

  static Map<String, Object> obj(Object... kv) {
    Map<String, Object> m = new LinkedHashMap<>();
    for (int i = 0; i + 1 < kv.length; i += 2) m.put((String) kv[i], kv[i + 1]);
    return m;
  }

  /** An Ed25519 key that grants are bound to. */
  public static final class Key {
    private final PrivateKey priv;
    private final byte[] pub;

    private Key(KeyPair kp) {
      this.priv = kp.getPrivate();
      byte[] spki = kp.getPublic().getEncoded();
      this.pub = Arrays.copyOfRange(spki, spki.length - 32, spki.length);
    }

    public static Key generate() {
      try {
        KeyPairGenerator g = KeyPairGenerator.getInstance("Ed25519");
        return new Key(g.generateKeyPair());
      } catch (Exception e) {
        throw new IllegalStateException(e);
      }
    }

    /** The key with the given 32-byte seed (RFC 8032 private key). */
    public static Key fromSeed(byte[] seed) {
      if (seed.length != 32) throw new IllegalArgumentException("an Ed25519 seed is 32 bytes");
      try {
        KeyPairGenerator g = KeyPairGenerator.getInstance("Ed25519");
        // The JDK draws the private key as 32 random bytes; feed it the seed.
        g.initialize(NamedParameterSpec.ED25519, new SecureRandom() {
          @Override
          public void nextBytes(byte[] bytes) {
            System.arraycopy(seed, 0, bytes, 0, bytes.length);
          }
        });
        return new Key(g.generateKeyPair());
      } catch (Exception e) {
        throw new IllegalStateException(e);
      }
    }

    public Map<String, Object> jwk() {
      return obj("kty", "OKP", "crv", "Ed25519", "x", b64(pub));
    }

    /** RFC 7638 thumbprint (the grant's cnf.jkt). */
    public String thumbprint() {
      try {
        String canonical = json(obj("crv", "Ed25519", "kty", "OKP", "x", b64(pub)));
        return b64(MessageDigest.getInstance("SHA-256").digest(canonical.getBytes(StandardCharsets.UTF_8)));
      } catch (Exception e) {
        throw new IllegalStateException(e);
      }
    }

    /** A proof of possession for one use of grant at audience. */
    public String prove(String grant, String audience, Long now, String jti) {
      try {
        Map<String, Object> header = obj("alg", "EdDSA", "typ", PROOF_TYPE, "jwk", jwk());
        byte[] id = new byte[16];
        new SecureRandom().nextBytes(id);
        Map<String, Object> claims = obj("ath", grantHash(grant), "aud", audience,
            "iat", now != null ? now : System.currentTimeMillis() / 1000, "jti", jti != null ? jti : HexFormat.of().formatHex(id));
        String input = b64(json(header).getBytes(StandardCharsets.UTF_8)) + "." + b64(json(claims).getBytes(StandardCharsets.UTF_8));
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(priv);
        s.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + b64(s.sign());
      } catch (Exception e) {
        throw new IllegalStateException(e);
      }
    }

    public String prove(String grant, String audience) {
      return prove(grant, audience, null, null);
    }
  }

  /** A refusal: the HTTP status and STIT's reason code. */
  public static final class StitException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    public final int status;
    public final String reason;

    public StitException(int status, String reason) {
      super(status + " " + reason);
      this.status = status;
      this.reason = reason;
    }
  }

  public record Grant(String grant, String audience) {}

  private static final Pattern STRING_FIELD = Pattern.compile("\"(%s)\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"");

  static String field(String json, String name) {
    Matcher m = Pattern.compile(String.format(STRING_FIELD.pattern(), Pattern.quote(name))).matcher(json);
    return m.find() ? m.group(2) : null;
  }

  /** HTTP with the workload certificate (mutual TLS through sslContext). */
  abstract static class Endpoint {
    final String url;
    final HttpClient http;

    Endpoint(String url, SSLContext ssl) {
      this.url = url.replaceAll("/$", "");
      HttpClient.Builder b = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10));
      if (ssl != null) b.sslContext(ssl);
      this.http = b.build();
    }

    String post(String path, Map<String, Object> body, Map<String, String> headers) {
      HttpRequest.Builder r = HttpRequest.newBuilder(URI.create(url + path))
          .timeout(Duration.ofSeconds(30))
          .header("Content-Type", "application/json")
          .POST(HttpRequest.BodyPublishers.ofString(json(body)));
      headers.forEach(r::header);
      try {
        HttpResponse<String> resp = http.send(r.build(), HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() / 100 != 2) {
          String code = field(resp.body(), "code");
          throw new StitException(resp.statusCode(), code != null ? code : "unknown");
        }
        // Accepted, but not done: only a broker answers so, for an operation
        // that waits for its budget. It must not look like a result.
        if (resp.statusCode() == 202) throw new StitException(202, "deferred");
        return resp.body();
      } catch (StitException e) {
        throw e;
      } catch (Exception e) {
        throw new StitException(0, "transport: " + e.getMessage());
      }
    }
  }

  /** The control plane's instance API. */
  public static final class Control extends Endpoint {
    public Control(String url, SSLContext ssl) {
      super(url, ssl);
    }

    public Grant authorize(String operation, String resourceType, String resourceId, Key key, String subjectToken, String intent, Long amount, RawJson params) {
      Map<String, Object> body = obj("resource", obj("type", resourceType, "id", resourceId), "jwk", key.jwk());
      if (subjectToken != null) body.put("subjectToken", subjectToken);
      if (intent != null) body.put("intent", intent);
      if (amount != null && amount > 0) body.put("amount", amount);
      if (params != null) body.put("params", params);
      String out = post("/v1/operations/" + operation + "/authorize", body, Map.of());
      return new Grant(field(out, "grant"), field(out, "audience"));
    }
  }

  /** An operation broker. Returns the response JSON. */
  public static final class Broker extends Endpoint {
    public Broker(String url, SSLContext ssl) {
      super(url, ssl);
    }

    /**
     * Performs the operation and returns the answer; throws StitException on a
     * refusal. A status of 202 with the reason "deferred" is not a refusal: the
     * operation was accepted and waits for its budget. Ask again with the same
     * intent and a new grant.
     */
    public String call(String operation, Grant grant, Key key, String resourceType, String resourceId, RawJson params, Long amount, String approval) {
      Map<String, Object> body = obj("resource", obj("type", resourceType, "id", resourceId));
      if (params != null) body.put("params", params);
      if (amount != null && amount > 0) body.put("amount", amount);
      if (approval != null) body.put("approval", approval);
      return post("/v1/operations/" + operation, body, Map.of("Stit-Grant", grant.grant(), "Stit-Proof", key.prove(grant.grant(), grant.audience())));
    }
  }
}
