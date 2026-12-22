// Thin STIT client for .NET applications: an Ed25519 key that grants are
// bound to, a grant request to the control plane over mutual TLS, and a
// broker call with a proof of possession. Its proofs are byte-identical to
// the Go implementation's (testdata/vectors/grant.json).
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Stit;

/// <summary>A refusal: the HTTP status and STIT's reason code.</summary>
public sealed class StitException(int status, string reason, string message = "")
    : Exception($"{status} {reason}{(message.Length > 0 ? ": " + message : "")}")
{
    public int Status { get; } = status;
    public string Reason { get; } = reason;
}

public static class Jose
{
    public static string B64(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] UnB64(string s)
    {
        s = s.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(s.PadRight(s.Length + (4 - s.Length % 4) % 4, '='));
    }

    // The same bytes Go's encoding/json produces for these small objects.
    internal static string Compact(JsonNode node) => node.ToJsonString(new JsonSerializerOptions { WriteIndented = false, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });

    /// <summary>The ath claim: base64url(SHA-256(grant)).</summary>
    public static string GrantHash(string grant) => B64(SHA256.HashData(Encoding.ASCII.GetBytes(grant)));
}

/// <summary>An Ed25519 key that grants are bound to.</summary>
public sealed class Key
{
    private readonly Ed25519PrivateKeyParameters _private;
    public byte[] Public { get; }

    private Key(Ed25519PrivateKeyParameters priv)
    {
        _private = priv;
        Public = priv.GeneratePublicKey().GetEncoded();
    }

    public static Key Generate() => new(new Ed25519PrivateKeyParameters(new Org.BouncyCastle.Security.SecureRandom()));

    public static Key FromSeed(byte[] seed)
    {
        if (seed.Length != 32) throw new ArgumentException("an Ed25519 seed is 32 bytes");
        return new(new Ed25519PrivateKeyParameters(seed, 0));
    }

    public JsonObject Jwk() => new() { ["kty"] = "OKP", ["crv"] = "Ed25519", ["x"] = Jose.B64(Public) };

    /// <summary>RFC 7638 thumbprint (the grant's cnf.jkt).</summary>
    public string Thumbprint()
    {
        var canonical = Jose.Compact(new JsonObject { ["crv"] = "Ed25519", ["kty"] = "OKP", ["x"] = Jose.B64(Public) });
        return Jose.B64(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    /// <summary>A proof of possession for one use of grant at audience.</summary>
    public string Prove(string grant, string audience, long? now = null, string? jti = null)
    {
        var header = new JsonObject { ["alg"] = "EdDSA", ["typ"] = "stit-pop+jwt", ["jwk"] = Jwk() };
        var claims = new JsonObject
        {
            ["ath"] = Jose.GrantHash(grant),
            ["aud"] = audience,
            ["iat"] = now ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            ["jti"] = jti ?? Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant(),
        };
        var input = Jose.B64(Encoding.UTF8.GetBytes(Jose.Compact(header))) + "." + Jose.B64(Encoding.UTF8.GetBytes(Jose.Compact(claims)));
        var signer = new Ed25519Signer();
        signer.Init(true, _private);
        var msg = Encoding.ASCII.GetBytes(input);
        signer.BlockUpdate(msg, 0, msg.Length);
        return input + "." + Jose.B64(signer.GenerateSignature());
    }
}

public sealed record Grant(string Token, string Audience, JsonObject? Raw = null);

/// <summary>HTTP with the workload certificate (mutual TLS).</summary>
public abstract class Endpoint
{
    protected readonly HttpClient Http;
    protected readonly string Url;

    protected Endpoint(string url, X509Certificate2? workload = null, X509Certificate2? ca = null, HttpMessageHandler? handler = null)
    {
        Url = url.TrimEnd('/');
        if (handler == null)
        {
            var h = new HttpClientHandler { SslProtocols = System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13 };
            if (workload != null) h.ClientCertificates.Add(workload);
            if (ca != null)
            {
                h.ServerCertificateCustomValidationCallback = (_, cert, _, errors) =>
                {
                    if (cert == null) return false;
                    using var chain = new X509Chain();
                    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    chain.ChainPolicy.CustomTrustStore.Add(ca);
                    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    return chain.Build(cert) && (errors & ~System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors) == 0;
                };
            }
            handler = h;
        }
        Http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
    }

    protected async Task<JsonObject> Post(string path, JsonObject body, IDictionary<string, string>? headers = null)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, Url + path) { Content = new StringContent(Jose.Compact(body), Encoding.UTF8) };
        req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        if (headers != null)
            foreach (var (k, v) in headers) req.Headers.TryAddWithoutValidation(k, v);
        using var resp = await Http.SendAsync(req);
        var text = await resp.Content.ReadAsStringAsync();
        JsonObject? json = null;
        try { json = text.Length > 0 ? JsonNode.Parse(text) as JsonObject : new JsonObject(); } catch (JsonException) { }
        if (!resp.IsSuccessStatusCode)
        {
            var err = json?["error"] as JsonObject;
            throw new StitException((int)resp.StatusCode, err?["code"]?.GetValue<string>() ?? "unknown", err?["message"]?.GetValue<string>() ?? "");
        }
        return json ?? new JsonObject();
    }
}

/// <summary>The control plane's instance API.</summary>
public sealed class Control(string url, X509Certificate2? workload = null, X509Certificate2? ca = null, HttpMessageHandler? handler = null)
    : Endpoint(url, workload, ca, handler)
{
    public async Task<Grant> Authorize(string operation, string resourceType, string resourceId, Key key, string? subjectToken = null, string? intent = null, long? amount = null, JsonObject? parameters = null)
    {
        var body = new JsonObject { ["resource"] = new JsonObject { ["type"] = resourceType, ["id"] = resourceId }, ["jwk"] = key.Jwk() };
        if (!string.IsNullOrEmpty(subjectToken)) body["subjectToken"] = subjectToken;
        if (!string.IsNullOrEmpty(intent)) body["intent"] = intent;
        if (amount is > 0) body["amount"] = amount;
        if (parameters != null) body["params"] = parameters;
        var out_ = await Post($"/v1/operations/{operation}/authorize", body);
        return new Grant(out_["grant"]!.GetValue<string>(), out_["audience"]!.GetValue<string>(), out_);
    }
}

/// <summary>An operation broker.</summary>
public sealed class Broker(string url, X509Certificate2? workload = null, X509Certificate2? ca = null, HttpMessageHandler? handler = null)
    : Endpoint(url, workload, ca, handler)
{
    /// <summary>Performs the operation; throws StitException on a refusal. A status of 202 with the
    /// reason "deferred" is not a refusal: the operation was accepted and waits for its budget. Ask
    /// again with the same intent and a new grant.</summary>
    public async Task<JsonNode?> Call(string operation, Grant grant, Key key, string resourceType, string resourceId, JsonObject? parameters = null, long? amount = null, string? approval = null)
    {
        var body = new JsonObject { ["resource"] = new JsonObject { ["type"] = resourceType, ["id"] = resourceId } };
        if (parameters != null) body["params"] = parameters;
        if (amount is > 0) body["amount"] = amount;
        if (!string.IsNullOrEmpty(approval)) body["approval"] = approval;
        var headers = new Dictionary<string, string> { ["Stit-Grant"] = grant.Token, ["Stit-Proof"] = key.Prove(grant.Token, grant.Audience) };
        var out_ = await Post($"/v1/operations/{operation}", body, headers);
        if (out_["deferred"] is JsonObject waiting) throw new StitException(202, "deferred", $"until {waiting["until"]}");
        return out_["result"]?.DeepClone();
    }
}
