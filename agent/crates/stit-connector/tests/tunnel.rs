//! End to end tests of the connector against an in-process relay, control
//! plane and destinations. No external services; timings are short.

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use http::Method;
use serde_json::json;

use common::*;
use stit_core::bundle;
use stit_core::dsse::Envelope;
use stit_runtime::testkit::{FakeControl, Pki, SITE, T0, TRUST_DOMAIN};
use stit_runtime::tls::ALPN_TUNNEL;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_relays_bytes_and_preserves_half_close() {
    let w = World::start().await;

    // The relay saw the connector's SPIFFE identity; the connector is the
    // HTTP/2 server on the connection it dialled.
    assert_eq!(w.conn.as_ref().unwrap().peer, "spiffe://stit.example/tenant/workshop/env/production/site/belgrade-dc/connector/connector-1");

    let claims = w.claims("echo");
    let mut flow = w.connect_with("echo", &claims).await.unwrap();
    flow.echo(b"hello").await;
    flow.echo(&vec![7u8; 300_000]).await;
    // Client half-close: END_STREAM becomes a FIN at the destination, which
    // answers "|eof" and closes; its FIN becomes END_STREAM.
    flow.write(b"last", true);
    assert_eq!(flow.read_to_end().await, FlowEnd::Eof(b"last|eof".to_vec()));

    // Destination half-close first: END_STREAM arrives while the client can
    // still send.
    let mut greeter = w.connect("greeter").await.unwrap();
    assert_eq!(
        greeter.read_to_end().await,
        FlowEnd::Eof(b"greeting".to_vec())
    );
    greeter.write(b"still talking", false);
    eventually("destination received data after its own FIN", || {
        *w.dest.greeter_received.lock().unwrap() == b"still talking"
    })
    .await;
    assert!(!w.dest.greeter_saw_fin.load(Ordering::SeqCst));
    greeter.write(b"", true);
    eventually("destination saw the client's FIN", || {
        w.dest.greeter_saw_fin.load(Ordering::SeqCst)
    })
    .await;

    // Events: open and close with byte counts, never a token.
    let close = w.wait_event("flow.close", "closed").await;
    assert_eq!(close["service"], "echo");
    assert_eq!(close["subject"], "user:mila");
    assert_eq!(close["session"], "sess-1");
    assert_eq!(close["grant"], claims.id.as_str());
    assert_eq!(close["flow"], "flow-test");
    assert_eq!(close["tenant"], "workshop");
    assert_eq!(close["bytesIn"], 5 + 300_000 + 4);
    assert_eq!(close["bytesOut"], 5 + 300_000 + 4 + 4);
    eventually("both flows closed", || {
        w.control_events("flow.close").len() == 2 && w.control_events("flow.open").len() == 2
    })
    .await;
    assert!(w.connector().flows.is_empty());

    // Sequence numbers at the control plane are gap free from 1.
    let (acked, total) = w
        .control
        .with(|s| (s.events_acked(), s.events.len() as u64));
    assert_eq!(acked, total);
    let all = w
        .control
        .with(|s| serde_json::to_string(&s.requests).unwrap());
    assert!(
        !all.contains("eyJ"),
        "no token ever travels to the control plane"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hello_reports_state_and_services() {
    let w = World::start().await;
    let (status, hello) = get_json(w.client(), "/stit/v1/hello").await;
    assert_eq!(status, 200);
    assert_eq!(hello["instance"], "connector-1");
    assert_eq!(hello["version"], stit_core::VERSION);
    assert_eq!(hello["tenant"], "workshop");
    assert_eq!(hello["environment"], "production");
    assert_eq!(hello["site"], SITE);
    assert_eq!(hello["revision"], 42);
    assert_eq!(hello["bundleHash"], w.connector().node.bundle_hash());
    assert_eq!(hello["revocationEpoch"], 3);
    assert_eq!(hello["leaseExpires"], T0 + 60);
    let services = hello["services"].as_array().unwrap();
    let find = |name: &str| services.iter().find(|s| s["name"] == name).cloned();
    assert_eq!(
        find("echo").unwrap(),
        json!({"name": "echo", "critical": false, "available": true, "reason": ""})
    );
    assert_eq!(
        find("vault").unwrap(),
        json!({"name": "vault", "critical": true, "available": true, "reason": ""})
    );
    assert!(
        find("elsewhere").is_none(),
        "services of another site are not this connector's"
    );
    assert_eq!(find("datagrams").unwrap()["available"], true);
    assert_eq!(find("newer").unwrap()["available"], false);

    // Other paths and methods.
    assert_eq!(
        request(w.client(), Method::POST, "/stit/v1/hello", b"").await,
        refused(405, "method_not_allowed")
    );
    assert_eq!(
        request(w.client(), Method::GET, "/stit/v1/revocations", b"").await,
        refused(405, "method_not_allowed")
    );
    assert_eq!(
        request(w.client(), Method::GET, "/", b"").await,
        refused(404, "not_found")
    );
    assert_eq!(
        request(w.client(), Method::GET, "/agent/v1/sync", b"").await,
        refused(404, "not_found")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_services_are_refused_and_the_destination_comes_from_the_bundle() {
    let w = World::start().await;
    assert_eq!(
        w.connect("nope").await.err().unwrap(),
        refused(403, "service_unknown")
    );
    // Exists, but at another site.
    assert_eq!(
        w.connect("elsewhere").await.err().unwrap(),
        refused(403, "service_unknown")
    );
    // Exists here, with a protocol this connector does not know.
    assert_eq!(
        w.connect("newer").await.err().unwrap(),
        refused(403, "service_unknown")
    );
    // No stit-service header at all.
    let claims = w.claims("echo");
    let grant = w.signers.grant(&claims);
    let proof = w.signers.proof(&grant, AUDIENCE, w.now());
    let r = connect_raw(
        w.client(),
        "echo.stit.invalid:443",
        &[("stit-grant", &grant), ("stit-proof", &proof)],
    )
    .await;
    assert_eq!(r.err().unwrap(), refused(403, "service_unknown"));
    assert_eq!(
        w.dest.echo_connections.load(Ordering::SeqCst),
        0,
        "nothing was dialled"
    );
    // None of the refusals consumed the grant.

    // The client cannot influence the destination: the authority names the
    // stalled server and extra headers name it too, yet the bytes reach the
    // echo server the bundle names for the service.
    let stalled = w.dest.stalled.to_string();
    let mut flow = connect_raw(
        w.client(),
        &stalled,
        &[
            ("stit-service", "echo"),
            ("stit-grant", &grant),
            ("stit-proof", &proof),
            ("stit-flow", "f-dest"),
            ("stit-destination", &stalled),
            ("x-forwarded-host", &stalled),
            ("host", &stalled),
        ],
    )
    .await
    .unwrap();
    flow.echo(b"to the bundle's destination").await;
    assert_eq!(w.dest.echo_connections.load(Ordering::SeqCst), 1);
    assert_eq!(w.dest.stalled_total.load(Ordering::SeqCst), 0);

    let deny = w.wait_event("flow.deny", "service_unknown").await;
    assert_eq!(deny["service"], "nope");
    assert!(deny.get("grant").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grant_and_proof_denials_carry_the_exact_reason() {
    let w = World::start().await;
    let now = w.now();

    // Wrong audience.
    let mut c = w.claims("echo");
    c.audience = "connector:novi-sad".into();
    assert_eq!(
        w.connect_with("echo", &c).await.err().unwrap(),
        refused(403, "grant_wrong_audience")
    );
    // Expired.
    let mut c = w.claims("echo");
    c.issued_at = now - 120;
    c.expires = now - 60;
    assert_eq!(
        w.connect_with("echo", &c).await.err().unwrap(),
        refused(403, "grant_expired")
    );
    // Not yet valid, lifetime too long.
    let mut c = w.claims("echo");
    c.issued_at = now + 60;
    c.expires = now + 120;
    assert_eq!(
        w.connect_with("echo", &c).await.err().unwrap(),
        refused(403, "grant_not_yet_valid")
    );
    let mut c = w.claims("echo");
    c.expires = now + 13 * 3600;
    assert_eq!(
        w.connect_with("echo", &c).await.err().unwrap(),
        refused(403, "grant_lifetime_exceeded")
    );
    // A grant for another service, tenant, environment or operation.
    assert_eq!(
        w.connect_with("echo", &w.claims("vault"))
            .await
            .err()
            .unwrap(),
        refused(403, "grant_scope_mismatch")
    );
    let mut c = w.claims("echo");
    c.tenant = "other".into();
    assert_eq!(
        w.connect_with("echo", &c).await.err().unwrap(),
        refused(403, "grant_scope_mismatch")
    );
    let mut c = w.claims("echo");
    c.environment = "staging".into();
    assert_eq!(
        w.connect_with("echo", &c).await.err().unwrap(),
        refused(403, "grant_scope_mismatch")
    );
    let mut c = w.claims("echo");
    c.operation = "orders.refund".into();
    assert_eq!(
        w.connect_with("echo", &c).await.err().unwrap(),
        refused(403, "grant_scope_mismatch")
    );
    // Signed by a key the connector does not pin.
    let forged = stit_core::grant::issue(
        &w.claims("echo"),
        stit_runtime::testkit::ISSUER_KID,
        &w.signers.stranger,
    )
    .unwrap();
    let proof = w.signers.proof(&forged, AUDIENCE, now);
    assert_eq!(
        w.connect_tokens("echo", &forged, &proof)
            .await
            .err()
            .unwrap(),
        refused(403, "grant_bad_signature")
    );
    let unknown_kid =
        stit_core::grant::issue(&w.claims("echo"), "someone-else", &w.signers.issuer).unwrap();
    assert_eq!(
        w.connect_tokens("echo", &unknown_kid, &proof)
            .await
            .err()
            .unwrap(),
        refused(403, "grant_unknown_issuer")
    );
    // No grant, garbage grant.
    assert_eq!(
        w.connect_tokens("echo", "", "").await.err().unwrap(),
        refused(403, "grant_malformed")
    );
    assert_eq!(
        w.connect_tokens("echo", "a.b.c", "").await.err().unwrap(),
        refused(403, "grant_malformed")
    );

    // Proof problems.
    let mut c = w.claims("echo");
    c.max_uses = 3;
    let grant = w.signers.grant(&c);
    assert_eq!(
        w.connect_tokens("echo", &grant, "").await.err().unwrap(),
        refused(403, "proof_missing")
    );
    assert_eq!(
        w.connect_tokens("echo", &grant, "x.y.z")
            .await
            .err()
            .unwrap(),
        refused(403, "proof_invalid")
    );
    let stale = w.signers.proof(&grant, AUDIENCE, now - 31);
    assert_eq!(
        w.connect_tokens("echo", &grant, &stale)
            .await
            .err()
            .unwrap(),
        refused(403, "proof_stale")
    );
    let elsewhere = w.signers.proof(&grant, "connector:novi-sad", now);
    assert_eq!(
        w.connect_tokens("echo", &grant, &elsewhere)
            .await
            .err()
            .unwrap(),
        refused(403, "grant_wrong_audience")
    );
    let thief =
        stit_core::grant::prove(&grant, AUDIENCE, &w.signers.stranger, now, "p-thief").unwrap();
    assert_eq!(
        w.connect_tokens("echo", &grant, &thief)
            .await
            .err()
            .unwrap(),
        refused(403, "proof_key_mismatch")
    );
    let other_grant = w.signers.grant(&w.claims("echo"));
    let for_other = w.signers.proof(&other_grant, AUDIENCE, now);
    assert_eq!(
        w.connect_tokens("echo", &grant, &for_other)
            .await
            .err()
            .unwrap(),
        refused(403, "proof_invalid")
    );
    assert_eq!(
        w.dest.echo_connections.load(Ordering::SeqCst),
        0,
        "no refusal reached the destination"
    );

    // A good proof works once; the same proof again is a replay.
    let proof = w.signers.proof(&grant, AUDIENCE, now);
    let first = w.connect_tokens("echo", &grant, &proof).await.unwrap();
    assert_eq!(
        w.connect_tokens("echo", &grant, &proof)
            .await
            .err()
            .unwrap(),
        refused(403, "grant_replayed")
    );
    // Fresh proofs: uses 2 and 3 of 3 (two flows per session at most, so
    // the first one is closed in between), then the grant is exhausted.
    let second = w
        .connect_tokens("echo", &grant, &w.signers.proof(&grant, AUDIENCE, now))
        .await
        .unwrap();
    drop(first);
    eventually("first flow gone", || w.connector().flows.len() == 1).await;
    let third = w
        .connect_tokens("echo", &grant, &w.signers.proof(&grant, AUDIENCE, now))
        .await
        .unwrap();
    drop(second);
    eventually("second flow gone", || w.connector().flows.len() == 1).await;
    assert_eq!(
        w.connect_tokens("echo", &grant, &w.signers.proof(&grant, AUDIENCE, now))
            .await
            .err()
            .unwrap(),
        refused(403, "grant_uses_exhausted")
    );
    drop(third);

    // Every denial is on the record with its reason and, once known, the
    // grant id — never the token.
    let deny = w.wait_event("flow.deny", "grant_replayed").await;
    assert_eq!(deny["grant"], c.id.as_str());
    assert_eq!(deny["subject"], "user:mila");
    w.wait_event("flow.deny", "grant_uses_exhausted").await;
    w.wait_event("flow.deny", "proof_key_mismatch").await;
    let early = w.wait_event("flow.deny", "grant_bad_signature").await;
    assert!(
        early.get("subject").is_none(),
        "claims of an unverified grant are not recorded"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revocation_notice_closes_the_live_flow() {
    let w = World::start().await;
    let mut doomed = w.claims("echo");
    doomed.session = "sess-doomed".into();
    let mut bystander = w.claims("echo");
    bystander.session = "sess-ok".into();
    let mut flow = w.connect_with("echo", &doomed).await.unwrap();
    let mut other = w.connect_with("echo", &bystander).await.unwrap();
    // A delegated session derived from the doomed one.
    let mut child = w.claims("echo");
    child.session = "sess-child".into();
    child.parent = "sess-doomed".into();
    let mut delegated = w.connect_with("echo", &child).await.unwrap();
    flow.echo(b"before").await;

    // Notices that must not be merged.
    assert_eq!(
        post_notice(w.client(), &w.signers.forged_notice(9, &[])).await,
        refused(400, "revocation_bad_signature")
    );
    assert_eq!(
        post_notice(w.client(), &w.signers.notice_for("other", "production", 9)).await,
        refused(400, "revocation_wrong_tenant")
    );
    assert_eq!(
        request(
            w.client(),
            Method::POST,
            "/stit/v1/revocations",
            b"{\"payloadType\":"
        )
        .await,
        refused(400, "revocation_malformed")
    );
    let as_bundle = w.signers.bundle(99, "{}", 9, T0, T0 + 10);
    assert_eq!(
        post_notice(w.client(), &as_bundle).await,
        refused(400, "revocation_malformed")
    );
    assert_eq!(w.connector().node.revocations().epoch(), 3);
    flow.echo(b"still open").await;

    // The real one: 204, and the flows of that session (and of sessions
    // derived from it) are reset.
    let notice = w.signers.notice(4, &[], &["sess-doomed"]);
    assert_eq!(
        post_notice(w.client(), &notice).await,
        Refused {
            status: 204,
            reason: String::new()
        }
    );
    assert!(matches!(
        flow.read_to_end().await,
        FlowEnd::Reset(_, Some(h2::Reason::CANCEL))
    ));
    assert!(matches!(
        delegated.read_to_end().await,
        FlowEnd::Reset(_, Some(h2::Reason::CANCEL))
    ));
    other.echo(b"unaffected").await;
    let (_, hello) = get_json(w.client(), "/stit/v1/hello").await;
    assert_eq!(hello["revocationEpoch"], 4);

    // New flows of the revoked session are refused, a fresh session is fine.
    let mut again = w.claims("echo");
    again.session = "sess-doomed".into();
    assert_eq!(
        w.connect_with("echo", &again).await.err().unwrap(),
        refused(403, "grant_revoked")
    );
    // Revoking a single grant closes exactly its flow.
    let id = bystander.id.clone();
    assert_eq!(
        post_notice(w.client(), &w.signers.notice(5, &[&id], &[]))
            .await
            .status,
        204
    );
    assert!(matches!(other.read_to_end().await, FlowEnd::Reset(..)));

    let closed = w.wait_event("flow.close", "grant_revoked").await;
    assert_eq!(closed["tenant"], "workshop");
    eventually("three flows closed as revoked", || {
        w.control_events("flow.close")
            .iter()
            .filter(|e| e["reason"] == "grant_revoked")
            .count()
            == 3
    })
    .await;
    // The notice survives a restart (kept signed in the state directory).
    let stored =
        Envelope::parse(&std::fs::read(w.state.path().join("revocations.json")).unwrap()).unwrap();
    assert_eq!(stored, w.signers.notice(5, &[&id], &[]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocations_from_the_control_plane_close_flows_too() {
    let w = World::start().await;
    let claims = w.claims("echo");
    let mut flow = w.connect_with("echo", &claims).await.unwrap();
    flow.echo(b"x").await;
    let notice = w.signers.notice(7, &[&claims.id], &[]);
    w.control.with(|s| {
        s.notice = Some(notice);
        s.lease_epoch = 7;
    });
    assert!(matches!(flow.read_to_end().await, FlowEnd::Reset(..)));
    assert_eq!(w.connector().node.revocations().epoch(), 7);
    w.wait_event("flow.close", "grant_revoked").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn critical_services_need_a_lease() {
    let w = World::start().await;
    let mut critical = w.connect("vault").await.unwrap();
    let mut ordinary = w.connect("echo").await.unwrap();
    critical.echo(b"secret").await;
    ordinary.echo(b"plain").await;

    // The control channel is cut; the data transport keeps working.
    w.control.with(|s| s.fail = true);
    tokio::time::sleep(Duration::from_millis(150)).await;
    // Just before expiry everything still works.
    w.clock.set(T0 + 59);
    tokio::time::sleep(Duration::from_millis(100)).await;
    critical.echo(b"still leased").await;

    // The lease runs out: the critical flow is closed, the ordinary one
    // continues on the signed bundle.
    w.clock.set(T0 + 61);
    assert!(matches!(
        critical.read_to_end().await,
        FlowEnd::Reset(_, Some(h2::Reason::CANCEL))
    ));
    ordinary.echo(b"still here").await;
    assert_eq!(
        w.connect("vault").await.err().unwrap(),
        refused(503, "lease_expired")
    );
    let another = w.connect("echo").await.unwrap();
    drop(another);
    let (_, hello) = get_json(w.client(), "/stit/v1/hello").await;
    assert_eq!(hello["leaseExpires"], 0);
    let vault = hello["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "vault")
        .cloned()
        .unwrap();
    assert_eq!(
        vault,
        json!({"name": "vault", "critical": true, "available": false, "reason": "lease_expired"})
    );

    // A grant that calls its target critical is held to the lease rule even
    // for a service the bundle does not mark.
    let mut claims = w.claims("echo");
    claims.critical = true;
    assert_eq!(
        w.connect_with("echo", &claims).await.err().unwrap(),
        refused(503, "lease_expired")
    );

    // The control plane is back: a fresh lease restores critical service
    // and the loss is on the record.
    w.control.with(|s| s.fail = false);
    eventually("lease restored", || w.connector().node.lease().is_some()).await;
    let mut critical = w.connect("vault").await.unwrap();
    critical.echo(b"back").await;
    w.wait_event("lease.lost", "lease_expired").await;
    let closed = w.wait_event("flow.close", "lease_expired").await;
    assert_eq!(closed["service"], "vault");
    assert_eq!(w.control_events("lease.lost").len(), 1);
    ordinary.echo(b"the whole time").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn critical_services_need_current_revocations() {
    let w = World::start().await;
    let mut critical = w.connect("vault").await.unwrap();
    critical.echo(b"ok").await;
    // The control plane says epoch 9 is current but never delivers it.
    w.control.with(|s| s.lease_epoch = 9);
    assert!(matches!(critical.read_to_end().await, FlowEnd::Reset(..)));
    assert_eq!(
        w.connect("vault").await.err().unwrap(),
        refused(503, "revocations_behind")
    );
    let mut ordinary = w.connect("echo").await.unwrap();
    ordinary.echo(b"fine").await;
    // Once the notice arrives, critical service resumes.
    let notice = w.signers.notice(9, &[], &[]);
    w.control.with(|s| s.notice = Some(notice));
    eventually("revocations caught up", || {
        w.connector().node.critical_ok().is_ok()
    })
    .await;
    w.connect("vault").await.unwrap().echo(b"again").await;
    w.wait_event("flow.close", "revocations_behind").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flow_is_closed_when_its_grant_expires() {
    let w = World::start().await;
    let mut short = w.signers.grant_claims("echo", w.now(), 30);
    short.session = "sess-short".into();
    let mut long = w.claims("echo");
    long.session = "sess-long".into();
    let mut a = w.connect_with("echo", &short).await.unwrap();
    let mut b = w.connect_with("echo", &long).await.unwrap();
    a.echo(b"a").await;
    // Keep the lease fresh while time moves: only the grant runs out.
    w.clock.set(T0 + 29);
    tokio::time::sleep(Duration::from_millis(100)).await;
    a.echo(b"last second").await;
    w.clock.set(T0 + 30);
    assert!(matches!(
        a.read_to_end().await,
        FlowEnd::Reset(_, Some(h2::Reason::CANCEL))
    ));
    b.echo(b"b lives on").await;
    let closed = w.wait_event("flow.close", "grant_expired").await;
    assert_eq!(closed["session"], "sess-short");
    assert_eq!(closed["grant"], short.id.as_str());
}

/// A datagram as it travels in a flow.
fn framed(d: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(d.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(d);
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn datagrams_keep_their_borders_and_come_from_the_destination_only() {
    let w = World::start().await;
    let mut flow = w.connect("datagrams").await.unwrap();
    // One after another, also empty and large, and none of the forged ones.
    for d in [&b"one"[..], b"", &[7; 1400], &[9; 9000], b"last"] {
        flow.echo(&framed(d)).await;
    }
    // Two in one piece of the stream, and one in two pieces.
    flow.write(&[framed(b"a"), framed(b"bc")].concat(), false);
    let got = flow.read_exact(7).await;
    assert!(got == [framed(b"a"), framed(b"bc")].concat(), "{got:?}");
    let d = framed(b"in pieces");
    flow.write(&d[..1], false);
    tokio::time::sleep(Duration::from_millis(50)).await;
    flow.write(&d[1..4], false);
    tokio::time::sleep(Duration::from_millis(50)).await;
    flow.write(&d[4..], false);
    assert_eq!(flow.read_exact(d.len()).await, d);
    // The client's end is the end; what it cut off is not sent.
    flow.write(&[0, 9, b'x'], true);
    assert_eq!(flow.read_to_end().await, FlowEnd::Eof(vec![]));
    let closed = w.wait_event("flow.close", "closed").await;
    assert_eq!(closed["service"], "datagrams");
    assert_eq!(closed["bytesIn"], 3 + 1400 + 9000 + 4 + 3 + 9);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_datagram_flow_ends_with_its_right_and_not_with_a_lost_answer() {
    let mut w = World::start().await;
    // Nobody listens at first: that is no reason to end the flow.
    let port = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let at = port.local_addr().unwrap();
    drop(port);
    w.dest.datagrams = at;
    let content = w.content();
    let next = w.next_revision;
    w.offer_bundle(&content, 3, T0 + 86_400);
    w.wait_revision(next).await;
    let mut flow = w.connect("datagrams").await.unwrap();
    for _ in 0..5 {
        flow.write(&framed(b"anybody?"), false);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let late = tokio::net::UdpSocket::bind(at).await.unwrap();
    flow.write(&framed(b"now?"), false);
    let mut buf = [0u8; 64];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), late.recv_from(&mut buf))
        .await
        .expect("nothing arrived after the service came back")
        .unwrap();
    assert_eq!(&buf[..n], b"now?");
    late.send_to(b"yes", from).await.unwrap();
    assert_eq!(flow.read_exact(5).await, framed(b"yes"));
    // The same address, no longer reached with datagrams.
    let changed = content.replace("\"protocol\":\"udp\"", "\"protocol\":\"tcp\"");
    assert_ne!(changed, content);
    w.offer_bundle(&changed, 3, T0 + 86_400);
    assert!(matches!(
        flow.read_to_end().await,
        FlowEnd::Reset(_, Some(h2::Reason::CANCEL))
    ));
    w.wait_event("flow.close", "service_changed").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_flows_per_session_are_limited() {
    let w = World::start().await;
    let session = |sid: &str| {
        let mut c = w.claims("echo");
        c.session = sid.into();
        c
    };
    // echo allows two flows per session.
    let mut one = w.connect_with("echo", &session("s-a")).await.unwrap();
    let two = w.connect_with("echo", &session("s-a")).await.unwrap();
    assert_eq!(
        w.connect_with("echo", &session("s-a")).await.err().unwrap(),
        refused(429, "flow_limit")
    );
    // Another session has its own budget; another service has its own limit
    // but shares the session's count.
    let _other = w.connect_with("echo", &session("s-b")).await.unwrap();
    one.echo(b"1").await;
    // Closing one frees a place.
    drop(two);
    eventually("place freed", || w.connector().flows.len() == 2).await;
    let _three = w.connect_with("echo", &session("s-a")).await.unwrap();
    assert_eq!(
        w.connect_with("echo", &session("s-a")).await.err().unwrap(),
        refused(429, "flow_limit")
    );
    // Grants without a session id are counted per subject.
    let anonymous = || {
        let mut c = w.claims("echo");
        c.session = String::new();
        c
    };
    let _x = w.connect_with("echo", &anonymous()).await.unwrap();
    let _y = w.connect_with("echo", &anonymous()).await.unwrap();
    assert_eq!(
        w.connect_with("echo", &anonymous()).await.err().unwrap(),
        refused(429, "flow_limit")
    );
    let deny = w.wait_event("flow.deny", "flow_limit").await;
    assert_eq!(deny["session"], "s-a");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_bundle_is_rejected_and_acknowledged_as_rejected() {
    let mut w = World::start().await;
    let active_hash = w.connector().node.bundle_hash();
    let on_disk = std::fs::read(w.state.path().join(bundle::ACTIVE_NAME)).unwrap();
    eventually("activation acknowledged", || {
        w.control.with(|s| {
            s.acks
                .iter()
                .any(|a| a["status"] == "active" && a["revision"] == 42)
        })
    })
    .await;
    let ack = w.control.with(|s| s.acks[0].clone());
    assert_eq!(ack["instance"], "connector-1");
    assert_eq!(ack["hash"], active_hash.as_str());
    assert!(ack.get("reason").is_none());

    // The control plane (or someone in its place) offers an older revision.
    let stale = w.signers.bundle(41, &w.content(), 3, T0, T0 + 86_400);
    w.control.with(|s| {
        s.bundle = Some(stale);
        s.force_bundle = true;
    });
    eventually("rejection acknowledged", || {
        w.control
            .with(|s| s.acks.iter().any(|a| a["status"] == "rejected"))
    })
    .await;
    let rejected = w.control.with(|s| {
        s.acks
            .iter()
            .find(|a| a["status"] == "rejected")
            .cloned()
            .unwrap()
    });
    assert_eq!(rejected["revision"], 41);
    assert_eq!(rejected["reason"], "bundle_stale_revision");
    assert!(rejected.get("hash").is_none());
    assert_eq!(w.connector().node.revision(), 42);
    assert_eq!(w.connector().node.bundle_hash(), active_hash);
    assert_eq!(
        std::fs::read(w.state.path().join(bundle::ACTIVE_NAME)).unwrap(),
        on_disk,
        "the active file is untouched"
    );
    w.wait_event("bundle.ack", "bundle_stale_revision").await;

    // Offered again and again, it is acknowledged once, not once per sync.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        w.control
            .with(|s| s.acks.iter().filter(|a| a["status"] == "rejected").count()),
        1
    );

    // Under-signed and tampered bundles of a higher revision.
    let mut one_signer = w
        .signers
        .unsigned_bundle(50, &w.content(), 3, T0, T0 + 86_400);
    one_signer.sign("policy-a", &w.signers.bundle_a).unwrap();
    w.control.with(|s| s.bundle = Some(one_signer));
    eventually("threshold rejection", || {
        w.control.with(|s| {
            s.acks
                .iter()
                .any(|a| a["reason"] == "bundle_signer_threshold" && a["revision"] == 50)
        })
    })
    .await;
    let mut tampered = w.signers.bundle(51, &w.content(), 3, T0, T0 + 86_400);
    tampered.payload = w
        .signers
        .unsigned_bundle(52, "{\"services\":[]}", 3, T0, T0 + 86_400)
        .payload;
    w.control.with(|s| s.bundle = Some(tampered));
    eventually("signature rejection", || {
        w.control
            .with(|s| s.acks.iter().any(|a| a["reason"] == "bundle_bad_signature"))
    })
    .await;
    assert_eq!(w.connector().node.revision(), 42);

    // A proper newer revision is still accepted afterwards and takes effect:
    // the echo service is gone, live flows to it are closed.
    let mut flow = w.connect("echo").await.unwrap();
    flow.echo(b"x").await;
    w.control.with(|s| s.force_bundle = false);
    let content = json!({"services": [{"name": "vault", "site": SITE, "protocol": "tcp", "policies": ["ops"], "destination": w.dest.echo.to_string(), "critical": true}]}).to_string();
    w.offer_bundle(&content, 3, T0 + 86_400);
    w.wait_revision(43).await;
    assert!(matches!(flow.read_to_end().await, FlowEnd::Reset(..)));
    assert_eq!(
        w.connect("echo").await.err().unwrap(),
        refused(403, "service_unknown")
    );
    w.connect("vault").await.unwrap().echo(b"y").await;
    w.wait_event("flow.close", "service_unknown").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_valid_bundle_nothing_is_authorised() {
    // No bundle at all.
    let mut w = World::bare().await;
    w.start_connector().await;
    w.wait_lease().await;
    assert_eq!(
        w.connect("echo").await.err().unwrap(),
        refused(503, "no_policy")
    );
    let (_, hello) = get_json(w.client(), "/stit/v1/hello").await;
    assert_eq!(hello["revision"], 0);
    assert_eq!(hello["services"], json!([]));

    // A bundle that expires in 100 s.
    w.offer_bundle(&w.content(), 3, T0 + 100);
    w.wait_revision(42).await;
    let mut flow = w.connect("echo").await.unwrap();
    flow.echo(b"in time").await;
    w.clock.set(T0 + 99);
    tokio::time::sleep(Duration::from_millis(100)).await;
    flow.echo(b"last second").await;
    // Past notAfter: live flows are closed and nothing new is admitted, even
    // though no newer bundle could be fetched.
    w.clock.set(T0 + 100);
    assert!(matches!(flow.read_to_end().await, FlowEnd::Reset(..)));
    assert_eq!(
        w.connect("echo").await.err().unwrap(),
        refused(503, "bundle_expired")
    );
    let (_, hello) = get_json(w.client(), "/stit/v1/hello").await;
    assert_eq!(hello["revision"], 42);
    assert!(hello["services"]
        .as_array()
        .unwrap()
        .iter()
        .all(|s| s["available"] == false && s["reason"] == "bundle_expired"));
    w.wait_event("flow.close", "bundle_expired").await;
    w.wait_event("flow.deny", "no_policy").await;
    // An expired bundle on offer is refused as such.
    let expired = w.signers.bundle(60, &w.content(), 3, T0, T0 + 50);
    w.control.with(|s| s.bundle = Some(expired));
    eventually("expired bundle rejected", || {
        w.control.with(|s| {
            s.acks
                .iter()
                .any(|a| a["reason"] == "bundle_expired" && a["revision"] == 60)
        })
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreachable_destinations_and_idle_flows() {
    let w = World::start().await;
    assert_eq!(
        w.connect("dead").await.err().unwrap(),
        refused(502, "destination_unreachable")
    );
    assert!(
        w.connector().flows.is_empty(),
        "the reserved place was released"
    );
    let deny = w.wait_event("flow.deny", "destination_unreachable").await;
    assert_eq!(deny["service"], "dead");
    assert_eq!(deny["subject"], "user:mila");

    // idleTimeoutSeconds: 1. Traffic keeps the flow alive, silence ends it.
    let mut quiet = w.connect("quiet").await.unwrap();
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(400)).await;
        quiet.echo(b"ping").await;
    }
    let started = std::time::Instant::now();
    assert!(matches!(
        quiet.read_to_end().await,
        FlowEnd::Reset(_, Some(h2::Reason::CANCEL))
    ));
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(800) && waited < Duration::from_secs(4),
        "idle close after {waited:?}"
    );
    let closed = w.wait_event("flow.close", "idle_timeout").await;
    assert_eq!(closed["bytesIn"], 16);
    assert_eq!(closed["bytesOut"], 16);

    // The relay resets a stream: the destination connection goes away and
    // the close is recorded.
    let mut flow = w.connect("echo").await.unwrap();
    flow.echo(b"abc").await;
    flow.send.send_reset(h2::Reason::CANCEL);
    w.wait_event("flow.close", "relay_reset").await;
    eventually("flow removed", || w.connector().flows.is_empty()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_destination_slows_the_client_instead_of_filling_memory() {
    let w = World::start().await;
    let mut flow = w.connect("stalled").await.unwrap();
    // Push as much as flow control admits while the destination reads
    // nothing.
    const TOTAL: usize = 64 << 20;
    let chunk = Bytes::from(vec![1u8; 16 * 1024]);
    let mut sent = 0usize;
    let mut stalled_at = None;
    while sent < TOTAL {
        flow.send.reserve_capacity(chunk.len());
        let capacity = tokio::time::timeout(
            Duration::from_millis(800),
            std::future::poll_fn(|cx| flow.send.poll_capacity(cx)),
        )
        .await;
        match capacity {
            Ok(Some(Ok(n))) if n > 0 => {
                let part = chunk.slice(..n.min(chunk.len()).min(TOTAL - sent));
                sent += part.len();
                flow.send.send_data(part, false).unwrap();
            }
            Ok(Some(Ok(_))) => {}
            Ok(other) => panic!("stream ended while sending: {other:?}"),
            Err(_) => {
                if stalled_at.is_none() {
                    // No window for 800 ms: backpressure reached the client.
                    stalled_at = Some(sent);
                    assert_eq!(w.dest.stalled_total.load(Ordering::SeqCst), 0);
                    w.dest.stalled_go.store(true, Ordering::SeqCst);
                }
            }
        }
    }
    let stalled_at = stalled_at.expect("the client was never held back");
    // What was accepted before the stall is bounded by socket buffers and
    // HTTP/2 windows, far below what was offered.
    assert!(
        stalled_at < 32 << 20,
        "accepted {stalled_at} bytes without the destination reading"
    );
    flow.send.send_data(Bytes::new(), true).unwrap();
    eventually("everything arrived once the destination read", || {
        w.dest.stalled_total.load(Ordering::SeqCst) >= TOTAL as u64
    })
    .await;
    assert_eq!(w.dest.stalled_total.load(Ordering::SeqCst), TOTAL as u64);
    let closed = w.wait_event("flow.close", "closed").await;
    assert_eq!(closed["bytesIn"], TOTAL as u64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_relay_identity_is_enforced() {
    let pki = Pki::new(TRUST_DOMAIN);
    let good_name = "relay.stit.internal";
    // Right CA and DNS name with: the control plane's identity, no URI SAN,
    // a connector identity, a relay identity of another trust domain.
    let impostors = [
        pki.issue(good_name, &["spiffe://stit.example/control"]),
        pki.issue(good_name, &[]),
        pki.issue(
            good_name,
            &["spiffe://stit.example/tenant/workshop/env/production/site/belgrade-dc/connector/x"],
        ),
        pki.issue(good_name, &["spiffe://evil.example/relay/eu-1"]),
        pki.issue(
            good_name,
            &[
                "spiffe://stit.example/relay/eu-1",
                "spiffe://stit.example/control",
            ],
        ),
    ];
    for leaf in &impostors {
        let mut w = World::bare().await;
        w.pki = Pki::new(TRUST_DOMAIN);
        // Rebuild the world's servers on one PKI with an impostor relay.
        let control = FakeControl::start(&pki, w.signers.clone(), w.clock.clone()).await;
        let mut relay = FakeRelay::start(&pki, leaf, &[ALPN_TUNNEL]).await;
        let mut cfg = w.config();
        let files = pki.instance("connector", "connector-1").write_files(&pki);
        cfg.tls = files;
        cfg.relays[0].address = relay.addr.to_string();
        cfg.control.url = control.url();
        let connector = stit_connector::Connector::start(cfg, w.clock.clone())
            .await
            .unwrap();
        assert!(
            relay
                .conn_within(Duration::from_millis(400))
                .await
                .is_none(),
            "the connector spoke HTTP/2 to an impostor"
        );
        assert!(
            relay.failed_handshakes.load(Ordering::SeqCst) >= 1,
            "the connector kept redialling and refusing"
        );
        connector.shutdown().await;
    }

    // Right identity, wrong ALPN: refused after the handshake.
    {
        let w = World::bare().await;
        let mut relay = FakeRelay::start(&w.pki, &w.pki.relay("eu-1"), &[b"h2"]).await;
        let mut cfg = w.config();
        cfg.relays[0].address = relay.addr.to_string();
        let connector = stit_connector::Connector::start(cfg, w.clock.clone())
            .await
            .unwrap();
        assert!(relay
            .conn_within(Duration::from_millis(400))
            .await
            .is_none());
        connector.shutdown().await;
    }

    // Right identity from another CA.
    {
        let w = World::bare().await;
        let other = Pki::new(TRUST_DOMAIN);
        let mut relay = FakeRelay::start(&other, &other.relay("eu-1"), &[ALPN_TUNNEL]).await;
        let mut cfg = w.config();
        cfg.relays[0].address = relay.addr.to_string();
        let connector = stit_connector::Connector::start(cfg, w.clock.clone())
            .await
            .unwrap();
        assert!(relay
            .conn_within(Duration::from_millis(400))
            .await
            .is_none());
        connector.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_keeps_policy_and_redial_recovers_the_tunnel() {
    let mut w = World::start().await;
    let hash = w.connector().node.bundle_hash();
    w.connect("echo").await.unwrap().echo(b"before").await;

    // The relay side drops the connection: the connector redials.
    w.conn = None;
    let old = w.relay.addr;
    w.relay = FakeRelay::start(&w.pki, &w.pki.relay("eu-2"), &[ALPN_TUNNEL]).await;
    assert_ne!(old, w.relay.addr);
    w.stop_connector().await;

    // Shutdown delivered what was queued; then the control plane goes away.
    let shutdown_events = w.control.with(|s| s.events_acked());
    assert!(
        shutdown_events >= 3,
        "bundle.ack, flow.open and flow.close were delivered"
    );
    w.control.with(|s| s.fail = true);

    // Restart without control: the stored bundle is re-authenticated, but
    // what was read from disk may be a restored backup, older than a
    // revocation this instance once knew. Until the control plane answers,
    // nothing new is opened with it - critical or not.
    w.start_connector().await;
    assert_eq!(w.connector().node.revision(), 42);
    assert_eq!(w.connector().node.bundle_hash(), hash);
    assert!(!w.connector().node.confirmed());
    assert_eq!(
        w.connect("echo").await.err().unwrap(),
        refused(503, "state_unconfirmed")
    );
    assert_eq!(
        w.connect("vault").await.err().unwrap(),
        refused(503, "state_unconfirmed")
    );
    // The revocations embedded in the bundle are in force again.
    assert_eq!(w.connector().node.revocations().epoch(), 3);
    // The control plane returns: the state is confirmed and flows open.
    // Event numbering continues where the previous process stopped.
    w.control.with(|s| s.fail = false);
    w.wait_lease().await;
    assert!(w.connector().node.confirmed());
    w.connect("echo")
        .await
        .unwrap()
        .echo(b"after restart")
        .await;
    w.wait_event("flow.deny", "state_unconfirmed").await;
    let (acked, total) = w
        .control
        .with(|s| (s.events_acked(), s.events.len() as u64));
    assert_eq!(acked, total, "no gap and no reuse across the restart");
    assert!(acked > shutdown_events);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graceful_shutdown_closes_flows_and_delivers_events() {
    let mut w = World::start().await;
    let mut flow = w.connect("echo").await.unwrap();
    flow.echo(b"working").await;
    w.stop_connector().await;
    assert!(matches!(flow.read_to_end().await, FlowEnd::Reset(..)));
    let closed = w.control_events("flow.close");
    assert_eq!(closed.len(), 1, "the close event was flushed before exit");
    assert_eq!(closed[0]["reason"], "shutdown");
    assert_eq!(closed[0]["bytesIn"], 7);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_event_queue_refuses_new_flows() {
    let mut w = World::bare().await;
    w.offer_bundle(&w.content(), 3, T0 + 86_400);
    let mut cfg = w.config();
    cfg.tuning.max_queued_events = 4;
    let connector = stit_connector::Connector::start(cfg, w.clock.clone())
        .await
        .unwrap();
    w.connector = Some(connector);
    w.conn = Some(w.relay.next_conn().await);
    w.wait_revision(42).await;
    w.wait_lease().await;
    eventually("bundle.ack delivered", || {
        w.control.with(|s| s.events_acked() >= 1)
    })
    .await;

    // The audit pipeline stops: events pile up locally.
    w.control.with(|s| s.fail = true);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mut flows = Vec::new();
    let mut refusal = None;
    for i in 0..6 {
        let mut c = w.claims("echo");
        c.session = format!("s-{i}");
        match w.connect_with("echo", &c).await {
            Ok(f) => flows.push(f),
            Err(r) => {
                refusal = Some(r);
                break;
            }
        }
    }
    // Four events fit (four flow.open); the fifth flow cannot be recorded
    // and is therefore not opened.
    assert_eq!(flows.len(), 4);
    assert_eq!(refusal.unwrap(), refused(503, "audit_unavailable"));
    flows[0].echo(b"admitted flows keep working").await;

    // The pipeline returns: the queue drains, flows are admitted again and
    // the number of events lost meanwhile is on the record.
    w.control.with(|s| s.fail = false);
    eventually("flows admitted again", || {
        w.control.with(|s| s.events_of("flow.open").len() == 4)
    })
    .await;
    let mut c = w.claims("echo");
    c.session = "s-late".into();
    w.connect_with("echo", &c).await.unwrap().echo(b"ok").await;
    eventually("loss recorded", || {
        w.control.with(|s| {
            s.events
                .values()
                .any(|e| e["detail"]["eventsLostBefore"].as_u64().unwrap_or(0) >= 1)
        })
    })
    .await;
    let (acked, total) = w
        .control
        .with(|s| (s.events_acked(), s.events.len() as u64));
    assert_eq!(acked, total, "dropped events consumed no sequence number");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawn_rule_takes_its_grants_with_it() {
    let mut w = World::start().await;
    // A grant issued under a rule the policy does not have opens nothing.
    let mut claims = w.claims("echo");
    claims.policy = "contractors".into();
    assert_eq!(
        w.connect_with("echo", &claims).await.err().unwrap(),
        refused(403, "policy_withdrawn")
    );
    let mut claims = w.claims("echo");
    claims.policy = String::new();
    assert_eq!(
        w.connect_with("echo", &claims).await.err().unwrap(),
        refused(403, "policy_withdrawn")
    );
    // Emergency access is not a rule of the policy and is not withdrawn.
    let mut claims = w.claims("echo");
    claims.policy = "break-glass".into();
    w.connect_with("echo", &claims)
        .await
        .unwrap()
        .echo(b"emergency")
        .await;

    // A release withdraws the rule: the service stays, the flow that was
    // opened under the rule ends and the grant in hand is dead.
    let mut flow = w.connect("echo").await.unwrap();
    flow.echo(b"before").await;
    let content = json!({"services": [{"name": "echo", "site": SITE, "protocol": "tcp", "policies": ["auditors"], "destination": w.dest.echo.to_string()}]}).to_string();
    w.offer_bundle(&content, 3, T0 + 86_400);
    w.wait_revision(43).await;
    assert!(matches!(flow.read_to_end().await, FlowEnd::Reset(..)));
    assert_eq!(
        w.connect("echo").await.err().unwrap(),
        refused(403, "policy_withdrawn")
    );
    w.wait_event("flow.close", "policy_withdrawn").await;
    let mut claims = w.claims("echo");
    claims.policy = "auditors".into();
    w.connect_with("echo", &claims)
        .await
        .unwrap()
        .echo(b"after")
        .await;
}
