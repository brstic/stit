package stit;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;

/** Tests of the Java client. Run with `java src/test/java/stit/StitTest.java` after compiling. */
public final class StitTest {
  static int failures = 0;

  static void check(boolean ok, String what) {
    System.out.println((ok ? "ok   " : "FAIL ") + what);
    if (!ok) failures++;
  }

  static String decode(String part) {
    return new String(Base64.getUrlDecoder().decode(part), StandardCharsets.UTF_8);
  }

  public static void main(String[] args) throws Exception {
    Path dir = Path.of("").toAbsolutePath();
    while (!Files.exists(dir.resolve("testdata/vectors/grant.json"))) dir = dir.getParent();
    String v = Files.readString(dir.resolve("testdata/vectors/grant.json"));
    Stit.Key key = Stit.Key.fromSeed(HexFormat.of().parseHex(Stit.field(v, "clientSeedHex")));
    check(key.thumbprint().equals(Stit.field(v, "clientThumbprint")), "thumbprint matches the vector");
    String proof = Stit.field(v, "proof");
    String claims = decode(proof.split("\\.")[1]);
    long iat = Long.parseLong(claims.replaceAll(".*\"iat\":(\\d+).*", "$1"));
    String jti = Stit.field(claims, "jti");
    check(key.prove(Stit.field(v, "grant"), Stit.field(v, "audience"), iat, jti).equals(proof), "proof is byte-identical to Go");

    Stit.Key k = Stit.Key.generate();
    check(!k.prove("a", "x", 1L, "j").split("\\.")[1].equals(k.prove("b", "x", 1L, "j").split("\\.")[1]), "a proof is bound to one grant");
    try {
      Stit.Key.fromSeed(new byte[3]);
      check(false, "a short seed is refused");
    } catch (IllegalArgumentException e) {
      check(true, "a short seed is refused");
    }

    List<String[]> seen = new ArrayList<>();
    HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    srv.createContext("/", ex -> {
      String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
      seen.add(new String[] {ex.getRequestURI().getPath(), body, ex.getRequestHeaders().getFirst("Stit-Grant"), ex.getRequestHeaders().getFirst("Stit-Proof")});
      String out;
      int status;
      if (ex.getRequestURI().getPath().endsWith("/authorize")) {
        status = 201;
        out = "{\"grant\":\"g.r.ant\",\"audience\":\"orders-broker\"}";
      } else if (body.contains("o-denied")) {
        status = 403;
        out = "{\"error\":{\"code\":\"business_condition_not_met\",\"status\":403}}";
      } else if (body.contains("o-waits")) {
        status = 202;
        out = "{\"operation\":\"order.refund\",\"result\":null,\"deferred\":{\"until\":1787500000}}";
      } else {
        status = 200;
        out = "{\"operation\":\"order.refund\",\"result\":{\"status\":\"refunded\"}}";
      }
      byte[] raw = out.getBytes(StandardCharsets.UTF_8);
      ex.getResponseHeaders().add("Content-Type", "application/json");
      ex.sendResponseHeaders(status, raw.length);
      ex.getResponseBody().write(raw);
      ex.close();
    });
    srv.start();
    String url = "http://127.0.0.1:" + srv.getAddress().getPort();
    try {
      Stit.Grant g = new Stit.Control(url, null).authorize("order.refund", "order", "o-1001", k, "tok", "refund-o-1001", 800000L, null);
      check(seen.get(0)[0].equals("/v1/operations/order.refund/authorize"), "authorize path");
      check(seen.get(0)[1].contains(Stit.json(k.jwk())) && seen.get(0)[1].contains("\"intent\":\"refund-o-1001\""), "authorize body");
      String out = new Stit.Broker(url, null).call("order.refund", g, k, "order", "o-1001", null, 800000L, null);
      check(out.contains("\"refunded\""), "broker result");
      String pc = decode(seen.get(1)[3].split("\\.")[1]);
      check("g.r.ant".equals(seen.get(1)[2]) && "orders-broker".equals(Stit.field(pc, "aud")) && Stit.grantHash("g.r.ant").equals(Stit.field(pc, "ath")), "grant and proof headers");
      try {
        new Stit.Broker(url, null).call("order.refund", new Stit.Grant("g", "orders-broker"), k, "order", "o-denied", null, null, null);
        check(false, "a refusal raises");
      } catch (Stit.StitException e) {
        check(e.status == 403 && e.reason.equals("business_condition_not_met"), "a refusal carries status and reason");
      }
      try {
        new Stit.Broker(url, null).call("order.refund", new Stit.Grant("g", "orders-broker"), k, "order", "o-waits", null, null, null);
        check(false, "a waiting operation is not a result");
      } catch (Stit.StitException e) {
        check(e.status == 202 && e.reason.equals("deferred"), "a waiting operation is not a result");
      }
    } finally {
      srv.stop(0);
    }
    System.exit(failures == 0 ? 0 : 1);
  }
}
