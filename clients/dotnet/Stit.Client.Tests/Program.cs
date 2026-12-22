// Tests of the .NET client. Run: dotnet run --project clients/dotnet/Stit.Client.Tests
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Stit;

var failures = 0;
void Check(bool ok, string what)
{
    Console.WriteLine((ok ? "ok   " : "FAIL ") + what);
    if (!ok) failures++;
}

// Byte-identical to the Go implementation for the golden vector.
var root = AppContext.BaseDirectory;
while (!File.Exists(Path.Combine(root, "testdata", "vectors", "grant.json"))) root = Path.GetDirectoryName(root)!;
var v = JsonNode.Parse(File.ReadAllText(Path.Combine(root, "testdata", "vectors", "grant.json")))!.AsObject();
var key = Key.FromSeed(Convert.FromHexString(v["clientSeedHex"]!.GetValue<string>()));
Check(key.Thumbprint() == v["clientThumbprint"]!.GetValue<string>(), "thumbprint matches the vector");
var proofVector = v["proof"]!.GetValue<string>();
var claims = JsonNode.Parse(Encoding.UTF8.GetString(Jose.UnB64(proofVector.Split('.')[1])))!.AsObject();
Check(key.Prove(v["grant"]!.GetValue<string>(), v["audience"]!.GetValue<string>(), claims["iat"]!.GetValue<long>(), claims["jti"]!.GetValue<string>()) == proofVector, "proof is byte-identical to Go");

var k = Key.Generate();
Check(k.Prove("a", "x", 1, "j").Split('.')[1] != k.Prove("b", "x", 1, "j").Split('.')[1], "a proof is bound to one grant");
try { Key.FromSeed(new byte[3]); Check(false, "a short seed is refused"); } catch (ArgumentException) { Check(true, "a short seed is refused"); }

// Wire format against a recording handler.
var seen = new List<HttpRequestMessage>();
var bodies = new List<JsonObject>();
var handler = new Recorder(async req =>
{
    seen.Add(req);
    var body = JsonNode.Parse(await req.Content!.ReadAsStringAsync())!.AsObject();
    bodies.Add(body);
    if (req.RequestUri!.AbsolutePath.EndsWith("/authorize")) return (HttpStatusCode.Created, """{"grant":"g.r.ant","audience":"orders-broker"}""");
    if (body["resource"]!["id"]!.GetValue<string>() == "o-denied") return (HttpStatusCode.Forbidden, """{"error":{"code":"business_condition_not_met","status":403}}""");
    if (body["resource"]!["id"]!.GetValue<string>() == "o-waits") return (HttpStatusCode.Accepted, """{"operation":"order.refund","result":null,"deferred":{"until":1787500000}}""");
    return (HttpStatusCode.OK, """{"operation":"order.refund","result":{"status":"refunded"}}""");
});
var g = await new Control("http://stit.test", handler: handler).Authorize("order.refund", "order", "o-1001", k, "tok", "refund-o-1001", 800000);
Check(seen[0].RequestUri!.AbsolutePath == "/v1/operations/order.refund/authorize", "authorize path");
Check(bodies[0]["jwk"]!["x"]!.GetValue<string>() == k.Jwk()["x"]!.GetValue<string>() && bodies[0]["intent"]!.GetValue<string>() == "refund-o-1001", "authorize body");
var result = await new Broker("http://stit.test", handler: handler).Call("order.refund", g, k, "order", "o-1001", amount: 800000);
Check(result?["status"]?.GetValue<string>() == "refunded", "broker result");
var proof = JsonNode.Parse(Encoding.UTF8.GetString(Jose.UnB64(seen[1].Headers.GetValues("Stit-Proof").First().Split('.')[1])))!;
Check(seen[1].Headers.GetValues("Stit-Grant").First() == "g.r.ant" && proof["aud"]!.GetValue<string>() == "orders-broker" && proof["ath"]!.GetValue<string>() == Jose.GrantHash("g.r.ant"), "grant and proof headers");
try
{
    await new Broker("http://stit.test", handler: handler).Call("order.refund", new Grant("g", "orders-broker"), k, "order", "o-denied");
    Check(false, "a refusal raises");
}
catch (StitException e) { Check(e.Status == 403 && e.Reason == "business_condition_not_met", "a refusal carries status and reason"); }
try
{
    await new Broker("http://stit.test", handler: handler).Call("order.refund", new Grant("g", "orders-broker"), k, "order", "o-waits");
    Check(false, "a waiting operation is not a result");
}
catch (StitException e) { Check(e.Status == 202 && e.Reason == "deferred" && e.Message.EndsWith("until 1787500000"), "a waiting operation is not a result"); }

return failures == 0 ? 0 : 1;

sealed class Recorder(Func<HttpRequestMessage, Task<(HttpStatusCode, string)>> answer) : HttpMessageHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var (status, body) = await answer(request);
        return new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }
}
