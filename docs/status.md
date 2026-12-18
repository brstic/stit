# Status implementacije prema specifikaciji

Ovaj dokument poredi kod u repozitorijumu sa tehničkom specifikacijom
(revizija 1.0), poglavlje po poglavlje. Izvor istine je kod. Svaka tvrdnja
navodi paket, crate ili test koji je potvrđuje.

Statusi:

- `implementirano` — postoji u kodu i pokriveno je testom ili se koristi u
  prihvatnim scenarijima.
- `delimično` — postoji deo; kolona „dokaz ili razlog“ kaže šta tačno
  nedostaje.
- `nije implementirano` — u repozitorijumu nema koda za tu stavku.

Povezani dokumenti: [arhitektura](arhitektura.md),
[model pretnji](model-pretnji.md), [matrica otkaza](otkazi.md),
[ugovori](contracts.md), [OpenAPI opis](../api/openapi.yaml),
[zapisi o odlukama](adr/).

## Sažetak

Privatni pristup radi od kraja do kraja: prijava, dozvola vezana za ključ
klijenta, relej u više zona, konektor koji sam proverava dozvolu i otvara vezu
samo do odredišta iz potpisanog paketa politika
(`TestPrivatePathEndToEnd` u [internal/lab/lab_test.go](../internal/lab/lab_test.go),
sa pravim binarnim fajlom `stit-connector`). Za svaki scenario T01–T16 iz §12
postoji test (tabela u odeljku §12). Kontrolna ravan vodi ceo životni ciklus
politike: validacija, simulacija, odobrenje druge osobe, paket sa dva
potpisa, postepena objava, zaustavljanje i povratak. Posrednik operacija
izvršava imenovane operacije sa idempotentnošću po nameri. Javni gateway
odbija nejednoznačne HTTP zahteve pre aplikacije. Pokretač sandbox-a primenjuje
Landlock, seccomp i rlimit-e na Linux-u i odbija start ako obavezni mehanizam
nedostaje.

Delovi koji postoje samo kao biblioteka sa testovima, bez binarnog fajla koji
ih pokreće: sonda direktnih puteva ([internal/pathprobe](../internal/pathprobe/), koristi je samo
test T02) i generatori systemd jedinice, nftables pravila i Kubernetes
NetworkPolicy ([internal/sandbox](../internal/sandbox/)). Slanje obaveštenja o
opozivu kroz relej (`Relay.Broadcast`) nema pozivaoca; opoziv do konektora
stiže samo kroz sync. Detektor anomalija dobija samo metriku `refused`.
Izlazni proxy se pokreće kao [`stit-egress`](../cmd/stit-egress/).

### Nije implementirano

- Terraform provider.
- Envoy, ext_authz i xDS adapter. Gateway je sopstveni Go proces.
- OPA/Rego. Odluke donosi sopstveni deterministički mehanizam.
- SPIRE integracija. Identiteti su SPIFFE URI u sertifikatima organizacijskog CA.
- Nezavisni mrežni sloj zasnovan na eBPF-u ili nftables-u. Agent samo
  otkriva da li kernel te mogućnosti ima; nftables pravila se generišu kao
  tekst i niko ih ne primenjuje.
- WebAuthn/passkey ceremonija u samom STIT-u. Jaka prijava se čita iz `amr`
  tvrdnje koju šalje IdP.
- Hardverski ključevi za oporavak.
- HSM ili KMS. Privatni ključevi su fajlovi sa režimom 0600.
- OpenTelemetry tragovi. Prometheus metrike postoje (`/metrics` na health listeneru svakog servisa).
- Namenski SIEM konektor. Postoji samo potpisani webhook iz outbox-a.
- Profil „jednokratni“ (mikroVM, Firecracker), gVisor, rootless kontejneri.
  Pokretač za zahtev `microvm` uvek prijavi da mehanizam nedostaje.
- eBPF praćenje procesa i mrežnih veza.
- Protokolski proxy za baze (kontrola grupa upita i obima rezultata na nivou
  SQL protokola).
- UDP, multicast i industrijski protokoli.
- Tanke klijentske biblioteke za PHP, TypeScript, Python, Java i .NET.
- Pravo na slanje mejla po imenovanom šablonu.
- Kubernetes admission provera i integracija sa CNI-jem.
- Uvoz potpisanih paketa bez mrežne veze (offline).
- Operacija izvoza podataka sa ograničenim rokom pristupa.
- Višeregionalna replikacija PostgreSQL-a i regionalni oporavak sa merenim
  RTO/RPO.
- Desktop ili mobilna klijentska aplikacija. Postoje CLI i Go biblioteka.
- Referentni test opterećenja iz §10.2.
- SBOM, potpis izdanja i provera porekla artefakta.
- `security.txt` i proces prijave ranjivosti.
- Kanal za nadogradnju agenta sa zaštitom od povratka na ranjivu verziju.
- Podešavanja rokova čuvanja (30/180 dana) i brisanje po isteku.
- Automatsko zaustavljanje objave po porastu grešaka ili p99.

## §1 Odluka o proizvodu

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| Odgovor „šta napadač još može“ po servisu i scenariju | implementirano | [internal/exposure](../internal/exposure/exposure.go) (`Compute`, scenariji `process-takeover` i `stolen-account`); `TestTargetTakeover`, `TestStolenAccount` |
| Nepoznati putevi ostaju vidljivi | implementirano | `unknowns` u [internal/exposure](../internal/exposure/exposure.go); `TestFindingsAndUnverifiedSites` |
| Linux x86-64 kao početna platforma agenata | implementirano | [agent/](../agent/README.md); sprovođenje sandbox-a je pod `cfg(target_os = "linux")`, drugde pokretač prijavi sve mehanizme kao nedostajuće |
| Pristup sa macOS, Windows i Linux klijenata | delimično | CLI ([internal/cli](../internal/cli/)) je prenosiv Go kod; nema testa ni izdanja za Windows |
| Uređaji bez agenta preko izdvojenog konektora | implementirano | Konektor otvara TCP do odredišta iz paketa, odredište ne mora imati agenta ([stit-connector](../agent/crates/stit-connector/)) |
| Nivo 0 · Evidentiran | implementirano | `CoverageOf` u [internal/exposure](../internal/exposure/exposure.go); `TestCoverageLevels` |
| Nivo 1 · Privatni pristup | implementirano | Tri odvojena dokaza `path-closed:ipv4`, `path-closed:ipv6`, `path-closed:segment`, pravilo pristupa i ograničeno trajanje; `TestCoverageLevels`, `TestT02DirectPathsAreClosedOrUnverified` |
| Nivo 2 · Ograničeno izvršavanje | implementirano | Dokaz `sandbox-isolation` vezan za image i hash politike, plus postojanje `EgressPolicy`; `TestCoverageLevels` |
| Nivo 3 · Posredovane operacije | implementirano | Zahteva imenovane operacije i nijedno direktno držanje (`holds` sa `via: direct`); `TestCoverageLevels` |
| Nivo 4 · Potvrđena otpornost | delimično | Nivo se računa iz dokaza `recovery-test` i `independent-review`. Te dokaze unose ljudi preko `POST /v1/evidence`; STIT ih ne proizvodi |
| Promena image-a, pravila ili mreže poništava dokaz | implementirano | `fresh` i `NetworkFingerprint` u [internal/exposure](../internal/exposure/exposure.go); `TestCoverageLevels` |
| Izvršavanje agenta samo po sebi ne podiže nivo | implementirano | Komentar i logika `CoverageOf`; `absorbInventory` u [internal/control/instances.go](../internal/control/instances.go) |

## §2 Model pretnji i granice poverenja

Kontrole po akteru i testovi koji ih dokazuju opisani su u
[model-pretnji.md](model-pretnji.md). Ovde je samo status obećanih kontrola.

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| Budžeti po organizaciji, resursu i operaciji | implementirano | [internal/budget](../internal/budget/), [internal/decision](../internal/decision/); `TestT08SharedCeilingsHoldForAThousandClients` |
| Rezervisan kapacitet za opoziv i oporavak | delimično | Relej ima plafone tokova (`MaxFlows`, `MaxFlowsPerConnector`) i odvojen kontrolni kanal. Posebno rezervisan kapacitet za opoziv nije izdvojen u kodu |
| Potvrda uređaja, kratka sesija, nezavisna potvrda rizične radnje | implementirano | Registrovan ključ uređaja i dokaz posedovanja ([internal/control/sessions.go](../internal/control/sessions.go)), `maxSessionSeconds`, odobrenje operacije ([internal/approval](../internal/approval/)); `TestT07ApprovalIsBoundToWhatWasApproved` |
| Izolacija OS-a, mrežna pravila, spoljni posrednik | delimično | Izolacija procesa i posrednik postoje. Mrežna pravila izvan procesa (nftables, NetworkPolicy) se samo generišu |
| Odvajanje organizacija i nepromenljive zabrane | implementirano | RLS u [internal/store/migrations](../internal/store/migrations/0001_init.sql), `MandatoryDeny` u [internal/policy](../internal/policy/types.go); `TestRowLevelSecurity`, `TestOrganisationsAreIsolated`, `TestMandatoryDenyMatching` |
| Dvostruka kontrola | implementirano | `approvals_no_self_approval` okidač, kosigner proverava potpisana odobrenja; `TestPolicyLifecycle`, `TestCosignRefusals` |
| Provera na konektoru nezavisna od releja | implementirano | [stit-connector/src/handler.rs](../agent/crates/stit-connector/src/handler.rs); `grant_and_proof_denials_carry_the_exact_reason` |
| Odvojeni potpisnici | implementirano | [internal/signer](../internal/signer/), prag 2 u korenu poverenja; `TestCosignAcceptsWhatWasApproved` |
| Provera porekla izdanja | nije implementirano | U repozitorijumu nema potpisivanja izdanja ni provere porekla |
| Poseban identitet po poverljivoj komponenti | implementirano | Uloge u [internal/identity/spiffe.go](../internal/identity/spiffe.go), odvojeni ključevi po nameni u [internal/keys](../internal/keys/keys.go) |
| Plan rotacije ključeva | delimično | Identifikator ključa nosi otisak, pa se rotirani ključevi ne mešaju. Automatska rotacija ne postoji; sertifikate obnavlja spoljni posao |

## §3 Referentna arhitektura

### §3.1 Komponente

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| Javni gateway: Envoy, ext_authz, xDS | delimično | Gateway postoji kao sopstveni Go proces ([internal/gateway](../internal/gateway/), `cmd/stit-gateway`). Envoy, ext_authz i xDS nisu implementirani. Javna strana prima samo HTTP/1.1 |
| Privatni pristup: HTTP/2 CONNECT preko TLS 1.3 sa mTLS | delimično | Konektor → relej je TLS 1.3, mTLS i HTTP/2 CONNECT ([internal/relay](../internal/relay/relay.go)). Klijent → relej je TLS 1.3 i HTTP/1.1 `CONNECT`, bez klijentskog sertifikata; klijenta dokazuju dozvola i dokaz posedovanja ([internal/tunnel](../internal/tunnel/tunnel.go)) |
| Agent i konektor u Rust-u, neprivilegovan proces | implementirano | [agent/crates](../agent/crates/); agent ima `#![forbid(unsafe_code)]` i otvara samo vezu ka kontrolnoj ravni |
| Izdvojeni minimalni privilegovani helper | delimično | `stit-sandbox` je zaseban binarni fajl koji menja uid/gid kada se pokrene kao root. Helper koji proverava identitet lokalnog pozivaoca ne postoji |
| Kontrolni API u Go-u | implementirano | [internal/control](../internal/control/server.go) |
| OpenAPI | implementirano | [api/openapi.yaml](../api/openapi.yaml), pisan iz tabele ruta; kod ga ne generiše niti proverava |
| OIDC preko postojećeg IdP-a | implementirano | [internal/authn](../internal/authn/authn.go) (`go-oidc`, otkrivanje, pinovan izdavalac i publika); `TestOIDCVerification`. Testirano samo protiv laboratorijskog IdP-a ([internal/devidp](../internal/devidp/devidp.go)) |
| API proces bez stanja | delimično | Trajno stanje je u PostgreSQL-u. Profili anomalija, keš kompajliranih politika i buđenje dugih upita žive u memoriji jedne replike ([internal/control/anomalies.go](../internal/control/anomalies.go), `hub` u `server.go`) |
| Lokalni OPA sa potpisanim paketima | delimično | Potpisani paketi i lokalna evaluacija postoje. OPA nije korišćen; mehanizam je [internal/decision](../internal/decision/engine.go). Vidi [ADR 0001](adr/0001-native-decision-engine.md) |
| SPIFFE/SPIRE ili organizacijski CA | delimično | Organizacijski CA i SPIFFE URI SAN ([internal/identity](../internal/identity/)); `TestMutualTLS`. SPIRE se pominje samo u komentaru |
| PostgreSQL za konfiguraciju | implementirano | [internal/store/postgres.go](../internal/store/postgres.go); `TestRowLevelSecurity`, `TestAppendOnly` |
| Transakcioni outbox | implementirano | Tabela `outbox`, `Enqueue` u istoj transakciji; `TestOutbox`. Isporuka u [internal/run](../internal/run/) |
| Odvojeno skladište audita sa zaključanim čuvanjem | delimično | Lanac hash-eva je u istoj bazi. Potpisane kontrolne tačke idu u `audit.Anchor`; jedina trajna implementacija je `FileAnchor` (fajl, jedna linija po tački). Zaključano čuvanje zavisi od skladišta ispod |
| Konzola u TypeScript-u i Vue-u | implementirano | [ui/src](../ui/src/) |
| CLI | implementirano | [internal/cli](../internal/cli/cli.go), `cmd/stit` |
| Terraform provider | nije implementirano | Pretraga po `terraform` ne daje pogodak |
| OpenTelemetry, Prometheus | delimično | Svaki servis na health listeneru daje `/metrics` u Prometheus formatu (`stit_up`, `stit_ready`, `stit_events_total{event=…}` po kodu razloga, runtime, verzija); [internal/run](../internal/run/run.go), `TestHealth`, smoke test. OpenTelemetry tragovi ne postoje |
| SIEM izvoz | delimično | Outbox isporučuje poruke na potpisani webhook (`Stit-Signature`, HMAC-SHA256). Teme koje se šalju: `breakglass`, `license.issued`, `license.revocation_opened`, `order.refunded`. Revizioni trag se ne izvozi u celini |

### §3.2 Topologije

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| Jedan server | implementirano | [deploy/docker-compose.yml](../deploy/docker-compose.yml) i [deploy/systemd](../deploy/systemd/). Compose je evaluacioni; prema [deploy/README.md](../deploy/README.md) nije pokretan pod Docker-om |
| Privatna mreža ili poslovnica, par konektora | delimično | Više konektora po lokaciji radi (`TestT15ZoneOutageAccess` pokreće dva). Firewall pravila uređaja nisu deo STIT-a |
| Kubernetes | delimično | Manifesti i NetworkPolicy za komponente STIT-a u [deploy/k8s](../deploy/k8s/); nisu primenjeni na klaster. Identitet po workload-u, admission provera i CNI integracija ne postoje |
| Veliki kupac: izdvojena instanca, odvojeni ključevi | delimično | Svaka instalacija ima svoje ključeve i CA. Regionalni parovi gateway-a nisu opisani ni testirani |
| Uvoz potpisanih paketa bez internet veze | nije implementirano | Paket stiže samo kroz `/agent/v1/sync` |
| OT i industrija | delimično | Agent radi samo čitanje ([stit-agent inventory](../agent/crates/stit-agent/src/inventory/mod.rs)). Industrijski adapteri ne postoje |

## §4 Tokovi koji određuju bezbednost

### §4.1 Privatni servis

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| 1. Servis sa fiksnim identifikatorom, lokacijom i odredištem; klijent ne dostavlja adresu | implementirano | `Service` u [internal/policy/types.go](../internal/policy/types.go); `unknown_services_are_refused_and_the_destination_comes_from_the_bundle` |
| 1. Drugi administrator potvrđuje kritičan cilj | implementirano | Svaka revizija traži odobrenje osobe koja nije autor; nema posebnog pravila samo za kritične servise. `TestPolicyLifecycle` |
| 2. Konektor otvara izlazne mTLS veze prema više zona | implementirano | [stit-connector/src/tunnel.rs](../agent/crates/stit-connector/src/tunnel.rs); `the_relay_identity_is_enforced`, `TestT15ZoneOutageAccess` |
| 2. Relej proverava organizaciju, lokaciju i servis | implementirano | [internal/relay/relay.go](../internal/relay/relay.go); `TestT01NoIdentityNoConnection` |
| 3. OIDC Authorization Code sa PKCE | implementirano | CLI ([internal/cli/login.go](../internal/cli/login.go)) i konzola ([ui/src/auth](../ui/src/auth/)); `TestAuthorizationCodeWithPKCE` |
| 3. Administratori potvrđuju pristup passkey-em | delimično | Privilegovane izmene traže `amr` iz skupa `hwk`, `fido`, `webauthn`, `swk`, `pop` i svežu prijavu (`privileged` u `server.go`). Samu ceremoniju radi IdP |
| 3. AI agent sa workload identitetom i delegiranim pravom | implementirano | [internal/control/operations.go](../internal/control/operations.go), [delegated.go](../internal/control/delegated.go); `TestDelegation` |
| 4. Provera korisnika, uređaja, servisa, namene, vremena, rizika, politike i budžeta | implementirano | `AccessPolicy` polja i `AuthorizeAccess`; `TestAccess`, `TestAccessWindowAndSessionBudget` |
| 4. Kratkotrajna potpisana dozvola vezana za ključ klijenta | implementirano | [internal/grant](../internal/grant/); `TestIssueRequiresKeyBinding`, `TestVectors` |
| 5. Konektor nezavisno proverava potpis, primaoca, rok, dokaz ključa i jednokratni identifikator | implementirano | [stit-core/src/grant.rs](../agent/crates/stit-core/src/grant.rs); zajednički vektori u [testdata/vectors](../testdata/vectors/) |
| 6. Opoziv zatvara aktivne tokove | implementirano | `a_revocation_notice_closes_the_live_flow`, `TestSessionsAndRevocation`, `TestT09RevokingAParentEndsEveryDescendant` |
| 6. Posle prekida se uspostavlja samo transport, bez ponavljanja bajtova | implementirano | Konektor ne ponavlja bajtove; klijentski pool ponavlja samo odbijanja pre uspostavljanja toka (`TestOnlyStatesOfAZoneAreRetried`) |
| TCP: half-close, backpressure, limiti po toku, vremenski limiti | implementirano | `tunnel_relays_bytes_and_preserves_half_close`, `a_slow_destination_slows_the_client_instead_of_filling_memory`, `concurrent_flows_per_session_are_limited`, `unreachable_destinations_and_idle_flows` |
| Pravično raspoređivanje tokova | delimično | Postoje plafoni po sesiji, po konektoru i po releju. Raspoređivač sa težinama ne postoji |
| UDP, multicast, industrijski protokoli | nije implementirano | Konektor otvara samo TCP |

### §4.2 Javni HTTP i API

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| Redosled od jeftinih ka skupim proverama | implementirano | Opis paketa u [internal/gateway/strict.go](../internal/gateway/strict.go); `TestConnectionLimit`, `TestIdentityRoutesAndBudget` |
| Limiti konekcija, zaglavlja, tela i dekompresije | implementirano | `Listener.MaxConns`, `RouteLimits`; `TestConnectionLimit`, `TestArchiveExpansionIsMeasured` |
| Izbacivanje spolja zadatih identitetskih zaglavlja | implementirano | `internalHeader` u [gateway.go](../internal/gateway/gateway.go); `TestIdentityHeadersAreCreatedOnlyByTheGateway` |
| Poverenje u prosleđenu adresu samo sa odobrenog proxy-ja | implementirano | `TrustedProxies`, `clientAddress` |
| Odbijanje nejednoznačnih dužina, putanja i nepoznatih metoda | implementirano | `CheckHead`, `CheckPath`; `TestT03AmbiguousRequestsNeverReachTheApplication`, `TestCheckPath` |
| Odbijanje duplih JSON ključeva | implementirano | [internal/strictjson](../internal/strictjson/); `TestValidate` |
| Backend obrađuje isti resurs za koji je doneta odluka | implementirano | Gateway piše nov zahtev za backend; `TestBackendSeesExactlyWhatWasDecided`, `TestPipelinedRequestsAreEachChecked` |
| Pozitivna šema za nove API-je | implementirano | [internal/schema](../internal/schema/); `TestValidate`, `TestCompileRejectsUnbounded` |
| Stare aplikacije: prvo simulacija i prijava odstupanja | delimično | Simulacija poredi kandidata sa zabeleženim odlukama ([internal/simulate](../internal/simulate/)). Režim „samo prijavi“ na gateway-u ne postoji |
| Webhook proveren nad izvornim bajtovima | implementirano | `verifyWebhook`; `TestWebhookIsVerifiedOverReceivedBytes` |
| WebSocket: trajanje, broj i veličina poruka | implementirano | [websocket.go](../internal/gateway/websocket.go); `TestWebSocketIsBoundedAfterUpgrade` |
| Statički sadržaj bez pokretanja aplikacije | implementirano | `serveStatic`; `TestStaticContentAndExpiredPolicy` |
| Upload u karantin, limiti arhiva, odobrenje za objavu | implementirano | [quarantine.go](../internal/gateway/quarantine.go); `TestUploadsGoToQuarantine`, `TestArchiveExpansionIsMeasured` |
| Bez lokalne autorizacije: privatne rute se odbijaju, ostaje samo statički profil | implementirano | Grana `policy_expired` u `ServeHTTP`; `TestStaticContentAndExpiredPolicy` |
| Ograničenje veličine i struktura odgovora | implementirano | `maxResponseBytes` i šema odgovora; `TestResponsesAreBounded` |
| HTTP/2 i HTTP/3 na javnoj strani | nije implementirano | `CheckHead` prihvata samo `HTTP/1.1`; ALPN je `http/1.1` |

## §5 Šta se dešava nakon preuzimanja aplikacije

### §5.1 Izvršna izolacija

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| Deklaracija izvršnih fajlova, putanja, UID/GID, izlaza i budžeta po servisu | implementirano | `Workload.spec.sandbox` u [internal/policy/types.go](../internal/policy/types.go); profil pokretača u [internal/sandbox](../internal/sandbox/sandbox.go); `TestSandboxArtefacts` |
| Profil „kompatibilni“ | delimično | Podrazumevano traži `no_new_privs` i `rlimits`. Generator systemd jedinice postoji (`SystemdUnit`), ali ga poziva samo test. MAC profil (AppArmor/SELinux) ne postoji. cgroups v2 se pominje samo u generisanoj jedinici |
| Profil „izolovani“ | delimično | Landlock (fajlovi i TCP portovi), seccomp lista zabrana, rlimit-i, namenski korisnik ([stit-sandbox](../agent/crates/stit-sandbox/)); `linux_enforcement.rs`, `t04_takeover.rs`. Rootless kontejner, gVisor i posebna mreža ne postoje |
| Profil „jednokratni“ (`ephemeral`) | nije implementirano | Politika prihvata naziv, a pokretač za `microvm` uvek prijavi nedostatak i ne startuje (test u [plan.rs](../agent/crates/stit-sandbox/src/plan.rs)) |
| Ograničenje procesa, memorije, fajlova | implementirano | rlimit-i u pokretaču; `no_new_privs_seccomp_and_rlimits_are_visible_to_the_workload` |
| Ograničenje CPU-a, logova i prostora | delimično | Polja `cpuPercent`, `logMiB`, `diskMiB` ulaze samo u generisanu systemd jedinicu |
| Ako obavezna mogućnost nije dostupna, profil nije aktivan | implementirano | Izlazni status 78 i `{"active": false, "missing": [...]}`; `contract_profile_is_refused_with_every_mechanism_missing`, `an_unknown_requirement_is_never_satisfied` |
| eBPF praćenje procesa i veza | nije implementirano | Agent samo prijavljuje `bpfLsm` kao mogućnost kernela ([caps.rs](../agent/crates/stit-agent/src/inventory/caps.rs)) |
| Dokaz izolacije iznutra, sa identitetom aplikacije | implementirano | `stit-sandbox probe`, omotano u dokaz u [stit-agent/src/evidence.rs](../agent/crates/stit-agent/src/evidence.rs); `lying_launcher_does_not_pass` |
| PHP-FPM: nezavisni pool-ovi i soketi | delimično | Runtime `php-fpm` je poznat validatoru; T04 pokazuje da namenski korisnici zatvaraju tuđi Unix soket (`t04_dedicated_users_close_another_applications_unix_socket`). Konfiguraciju pool-ova STIT ne generiše |
| Node.js i JVM: poseban profil zbog JIT-a | delimično | `allowJit` isključuje `MemoryDenyWriteExecute` u generisanoj jedinici. Pokretač nema zabranu izvršne memorije |
| Python worker sa jednim poslom | delimično | Primer `report-worker` u [examples/workshop](../examples/workshop/target/); dispečer poslova ne postoji |
| Tanke biblioteke za PHP, TypeScript, Go, Python, Java, .NET | delimično | Samo Go paketi u ovom modulu ([internal/tunnel](../internal/tunnel/), [internal/grant](../internal/grant/)). Ostalih jezika nema |

### §5.2 Mrežni izlazi i lateralno kretanje

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| Polazno stanje je odbijanje | implementirano | [internal/egress](../internal/egress/egress.go); `TestTheStartingStateIsRefusal`. Važi samo ako workload nema drugi put osim proxy-ja |
| Lokalni agent primenjuje dozvoljene tokove | nije implementirano | Host agent samo čita. Izlaz ograničavaju Landlock TCP portovi u pokretaču (po portu, ne po adresi) |
| Odvojeni mrežni sloj ponavlja kritične zabrane | nije implementirano | `Nftables` i `NetworkPolicy` u [internal/sandbox](../internal/sandbox/sandbox.go) vraćaju tekst; niko ga ne primenjuje |
| 1. Inventar: IPv4, IPv6, lokalni soketi, interfejsi | implementirano | [stit-agent/src/inventory](../agent/crates/stit-agent/src/inventory/); `tests/inventory.rs` |
| 1. Inventar: cloud security grupe, objavljeni portovi, load balanceri, VPN | nije implementirano | Inventar čita samo `/proc` i `/sys` lokalnog hosta |
| 2. Odredišta iz registra, kontrolisan resolver | implementirano | Proxy sam razrešava imena; `TestRegisteredServiceIsReachedByNameOnly` |
| 2. Provera konačne IP adrese pri svakoj konekciji, uključujući preusmeravanja | implementirano | Svaka razrešena adresa se proverava, preusmeravanja se ne prate; `TestTheFinalAddressDecides`; klase adresa u [internal/netguard](../internal/netguard/) |
| 3. Aplikativni posrednik za metodu i putanju | implementirano | Proxy sam otvara TLS kad pravilo ima metode ili putanje; `TestAllowedRequestLeavesEncryptedAndChecked` |
| Izlazni proxy kao pokrenuta komponenta | implementirano | [`cmd/stit-egress`](../cmd/stit-egress/) sa sinhronizacijom politike; `TestGatewayAndBroker` u [test/smoke](../test/smoke/) ga pokreće kao sidecar i proverava odbijanje i propuštanje |
| 4. Slanje mejla po šablonu i potvrđenom primaocu | nije implementirano | Nema takve operacije |
| 5. Ograničenje kolona i objekata pre ulaska u proces | implementirano | `result.fields`, `maxRows`, `maxBytes` u `OperationPolicy`, tvrdnja `lim` u dozvoli; `TestReadOwnOrder`, `TestT05ForeignDataNeverLeaves` |

### §5.3 Posrednik operacija i tajni

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| Broker prihvata samo imenovane operacije | implementirano | `Register` u [internal/broker/broker.go](../internal/broker/broker.go). Operacije: `order.read`, `order.search`, `order.refund`, `report.generate`, `license.issue` |
| Broker sam pronalazi stvarni resurs | implementirano | `Load` u definiciji operacije; `TestT05ForeignDataNeverLeaves` |
| Primer A — čitanje porudžbine | implementirano | [internal/broker/orders.go](../internal/broker/orders.go); `TestReadOwnOrder`, `TestT05ForeignDataNeverLeaves` |
| Isto pravilo za keš, pool i pretragu | implementirano | `TestT05ForeignDataNeverLeaves` (keš), `TestT05PoolKeepsOrganisationsApart` (pool, traži PostgreSQL) |
| Isto pravilo za izvoz i asinhrone poslove | delimično | `report.generate` postoji. Izvoz i red asinhronih poslova ne postoje |
| Primer B — licenca: jedno pravo po potvrđenoj kupovini | implementirano | [internal/broker/licensing.go](../internal/broker/licensing.go); `TestT14InterruptedIssuanceYieldsOneLicense`, `TestT14OnlyAConfirmedPurchaseEarnsALicense` |
| Potpisnik sam proverava pravo iz nezavisne potvrde | implementirano | [internal/broker/licsigner.go](../internal/broker/licsigner.go), `cmd/stit-license-signer`; potvrda uplate tipa `stit-payment+jwt` |
| HSM zadržava ključ | nije implementirano | Ključ potpisnika licenci je fajl ([internal/keys](../internal/keys/keys.go)) |
| Prekid između potpisa i upisa: usklađivanje po stabilnom ID-u | implementirano | `TestT14ReconciliationFinishesWithoutSigning` |
| Povraćaj novca otvara postupak opoziva | delimično | Poruka `license.revocation_opened` ide u outbox. Dalji postupak nije implementiran |
| Baze, nivo 1: TCP tunel i postojeća DB uloga | implementirano | `TestT16NormalFlows` (PostgreSQL kroz tunel kad je baza dostupna) |
| Baze, nivo 2: protokolski proxy | nije implementirano | Polje `protocol` servisa je opisno; konektor prenosi bajtove |
| Baze, nivo 3: posrednik poslovnih operacija | implementirano | [internal/broker](../internal/broker/) |
| Čišćenje konteksta organizacije u pool-u | implementirano | `TestTenantContextDoesNotLeakThroughPool` |

## §6 Odbrana od distribuirane automatizacije

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| Sloj provajdera i edge-a | nije implementirano | Izvan obuhvata koda; gateway ima samo plafon konekcija i rok za zaglavlje |
| Sloj sesije: aktivne veze, trajanje, tokovi po identitetu | implementirano | `maxFlowsPerSession`, `maxSessionSeconds`, `sessionsPerPrincipalPerHour`; `concurrent_flows_per_session_are_limited`, `TestAccessWindowAndSessionBudget` |
| Sloj aplikacije: ponderisani zahtevi, 429 sa Retry-After | implementirano | `Route.cost`, `RouteBudget`; `TestWeightedBudget`, `TestIdentityRoutesAndBudget` |
| Odloženi posao umesto odbijanja | nije implementirano | Nema reda poslova |
| Sloj podataka: redovi, bajtovi, polja | implementirano | `ResultSpec`; `TestReadOwnOrder` |
| Sloj poslovnog učinka: iznos, broj licenci, dodatno odobrenje | implementirano | `OperationLimits`; `TestAmountLimitsAndApproval`, `TestLicenseConditions`, `TestT07ApprovalIsBoundToWhatWasApproved` |
| Zbirni plafon servisa nezavisno od broja identiteta | implementirano | `TestT08SharedCeilingsHoldForAThousandClients`, `TestConcurrentSharedCeiling`, `TestWeightedSharedPool` |
| Jedna konzistentna evidencija za više zona | implementirano | Tabela `budget_windows`; `TestBudgetLedger`, `TestT06OneGrantOneBindingResult` |
| Pri nedostupnoj evidenciji nema novih kritičnih kvota | implementirano | `TestUnavailableFailsClosed` |
| Odvojen kapacitet za opoziv, telemetriju i oporavak | delimično | Opoziv ide kontrolnim kanalom (`/agent/v1/sync`), odvojeno od puta podataka. Rezervisan kapacitet nije izdvojen |

### §6.1 AI koji radi u ime korisnika

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| Identitet procesa, vlasnik, ID zadatka, rok, limit troška, skup alata | implementirano | `Delegation` u [internal/control/model.go](../internal/control/model.go); `TestDelegation` |
| Podagent nasleđuje presek prava i troši isti budžet | implementirano | `delegateChild` u [operations.go](../internal/control/operations.go); `TestDelegation` |
| Zabrana beskonačnog delegiranja | implementirano | `MaxDelegationDepth` (podrazumevano 3) |
| Opoziv roditelja prekida sve povezane sesije | implementirano | `TestT09RevokingAParentEndsEveryDescendant` |
| Sadržaj dokumenata i odgovora alata ne daje prava | implementirano | Prava dolaze samo iz zapisa delegacije i politike; nema puta kojim sadržaj menja `Tools` |
| Rizičan nalog na zasebnoj pouzdanoj površini | delimično | Odobrenje je vezano za tačan iznos, primaoca i predmet ([internal/approval](../internal/approval/)) i daje se kroz CLI ili konzolu. Zasebna površina izvan konzole ne postoji |
| Promena podataka poništava odobrenje | implementirano | `TestT07ApprovalIsBoundToWhatWasApproved` |

### §6.2 Detekcija anomalija

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| Deterministički pragovi i odstupanje od profila | delimično | [internal/anomaly](../internal/anomaly/); `TestAbsoluteThresholdRestrictsOneIdentityForAWhile`, `TestDeviationFromTheIdentitysOwnProfile`. Kontrolna ravan detektoru šalje samo metriku `refused` (`s.observe`). Podrazumevana pravila `cost-unusual` i `objects-unusual` nemaju izvor merenja |
| Učenje staje tokom incidenta | implementirano | `TestLearningStopsDuringAnIncident` |
| Izmena pravila traži potvrdu | implementirano | `TestRulesChangeOnlyWithASecondPerson` |
| Automatska reakcija je samo vremenski ograničeno smanjenje kvote | implementirano | `TestTheAutomaticReactionCannotBeWide`, `TestAnomalyReactionIsNarrowBoundedAndRecorded` |
| Profili trajni i deljeni među replikama | nije implementirano | Profili su u memoriji jedne replike kontrolne ravni |
| Modeli | nije implementirano | Namerno; vidi [ADR 0010](adr/0010-deterministic-anomaly-detection.md) |

## §7 Ugovor politika i identiteta

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| Redosled odlučivanja: identitet, zabrane, okruženje, servis, objekat, kvota | implementirano | Faze `identity`, `mandatory`, `environment`, `service`, `object`, `quota` u [internal/decision/types.go](../internal/decision/types.go); `TestOperationDenials` |
| Eksplicitna zabrana ima prednost; bez dozvole se odbija | implementirano | `TestMandatoryDenyMatching`, `TestAccess` |
| Nepoznato polje ili nekompatibilna verzija odbijeni pri objavljivanju | implementirano | Stroga obrada u [internal/policy/parse.go](../internal/policy/parse.go); `TestRejections`, `TestUnmarshalUnknownField` |
| Vrste dokumenata | implementirano | `Service`, `Workload`, `AccessPolicy`, `OperationPolicy`, `RoutePolicy`, `EgressPolicy`, `MandatoryDeny` (`apiVersion: stit/v1`) |
| Primer `OperationPolicy` iz specifikacije | implementirano | Ista polja u `OperationPolicySpec`; primer u [examples/workshop/target/40-operations.yaml](../examples/workshop/target/40-operations.yaml); `TestTargetExampleCompilesClean` |
| Sadržaj dozvole (izdavalac, publika, subjekt, servis, operacija, resurs, hash parametara, namera, rokovi, revizija, veza za ključ) | implementirano | [internal/grant](../internal/grant/); [contracts.md](contracts.md) §3 |
| Eksplicitna lista algoritama, bez izbora ključa iz zahteva | implementirano | [internal/jose](../internal/jose/); `TestStrictInputs` |
| Jednokratna dozvola rezervisana atomski | implementirano | `TestConcurrentSingleUse`, `TestReplayStore`, `TestT06OneGrantOneBindingResult` |
| Ponavljanje iste namere vraća prethodni rezultat | implementirano | Oznaka `replayed` u odgovoru brokera; `TestT14InterruptedIssuanceYieldsOneLicense` |

### §7.1 Administrativne uloge

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| Uloge: vlasnik servisa, bezbednosni pregled, operater, revizor, hitni pristup | implementirano | Konstante u [internal/authn/authn.go](../internal/authn/authn.go); čitaju se iz tvrdnje `stit_roles` |
| Bezbednosni pregled ne odobrava sopstveni predlog | implementirano | `ErrSelfApproval`, okidač u bazi; `TestRevisionsAndApprovals` |
| Operater ne menja sadržaj potpisanog paketa | implementirano | Kosigner ponovo kompajlira izvor i poredi sadržaj; `TestCosignRefusals` |
| Revizor vidi redigovane događaje | implementirano | `redact` u [internal/control/views.go](../internal/control/views.go); `TestAuditTrail` |
| Hitni pristup: ograničeno vreme, nezavisan kanal, bez brisanja tragova | implementirano | `POST /v1/break-glass`, poruka `breakglass` u outbox-u; `TestBreakGlassAndContainment` |
| SSO preko OIDC | implementirano | [internal/authn](../internal/authn/authn.go) |
| SCIM | implementirano | SCIM 2.0 `/scim/v2/Users` i `/Groups` ([internal/control/scim.go](../internal/control/scim.go)); token po organizaciji (u konfiguraciji samo SHA-256). Deaktivacija ili brisanje opoziva sve izdato osobi u svim okruženjima i blokira novu prijavu; ponovna aktivacija dozvoljava novu prijavu bez vraćanja starog. Grupe se samo čuvaju — prava i dalje daje politika. `TestSCIMDeprovisioningCutsAPersonOff` |
| Passkeys za privilegovane izmene | delimično | Provera `amr` tvrdnje i svežine prijave. WebAuthn u STIT-u ne postoji |
| Dva hardverska ključa za oporavak | nije implementirano | Nema koda ni procedure |
| Potvrda dve osobe i sveža autentifikacija za najosetljivije operacije | implementirano | `privileged` u `server.go`, odobrenja revizija i operacija; `TestPolicyLifecycle` |

### §7.2 Distribucija i opoziv

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| Paket nosi reviziju, hash, cilj, verziju šeme, minimalnu verziju agenta, vreme aktivacije i isteka | implementirano | Manifest u [internal/bundle](../internal/bundle/) i [stit-core/src/bundle.rs](../agent/crates/stit-core/src/bundle.rs); `TestVectors` |
| Potpis tek nakon odobrenja | implementirano | [internal/signer](../internal/signer/signer.go); `TestCosignRefusals` |
| Potpis tek nakon provere testova | delimično | Proveravaju se validacija, odobrenja i invarijanta upravljanja. Pokretanje testova politike nije uslov potpisa |
| Monotona revizija, atomska zamena, potvrda sa hash-om ili razlog odbijanja | implementirano | `TestRejections`, `a_stale_bundle_is_rejected_and_acknowledged_as_rejected`, `TestT10OldAndUnsignedPoliciesAreNotTaken` |
| Povratak kao nova revizija uz očuvanje opoziva | implementirano | `TestRollbackKeepsRevocations`, `TestRollback`, `TestCosignIsMonotonicAcrossRestarts` |
| Prioritetni kanal za hitne opozive | delimično | Opoziv budi instance koje čekaju u dugom upitu `/agent/v1/sync` (`TestRevocationWakesWaitingInstances`, `revocations_from_the_control_plane_close_flows_too`). Konektor prihvata i `POST /stit/v1/revocations` kroz tunel (`a_revocation_notice_closes_the_live_flow`), ali `Relay.Broadcast` niko ne poziva, pa taj drugi kanal u praksi ne radi |
| Operater vidi instance koje nisu potvrdile | implementirano | `GET /v1/revocations`, `GET /v1/releases/{id}` (statusi `confirmed`, `pending`, `rejected`, `silent`) |

## §8 Podaci, API i izolacija organizacija

### §8.1 Domen i trajna evidencija

Tabele su u [internal/store/migrations/0001_init.sql](../internal/store/migrations/0001_init.sql).
Većina entiteta kontrolne ravni su JSON dokumenti u tabeli `documents`
(vrste u [internal/control/model.go](../internal/control/model.go)).

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| Organization / Environment | delimično | Tabela `tenants`; okruženje je kolona. Region, vlasnik i rok čuvanja nisu polja |
| Site / Connector | implementirano | Dokument `instance` (identitet iz sertifikata, verzija, poslednja potvrda); `TestInstanceIdentityComesFromTheCertificate` |
| Workload / Service | implementirano | Deo izvora politike u `policy_revisions` |
| Dependency | delimično | Zavisnosti su deklarisane kao `holds` i `EgressPolicy`. Poseban entitet naučene zavisnosti sa poreklom dokaza i rokom ne postoji |
| PolicyRevision / Approval | implementirano | Tabele `policy_revisions` i `approvals`, složeni strani ključ na hash; `TestRevisionsAndApprovals` |
| Session / Grant | implementirano | Dokumenti `session` i `delegation`; `TestSessionsAndRevocation` |
| Reservation / Outcome | implementirano | `budget_windows`, `replay_uses`, dokument `issuance`; `TestBudgetLedger`, `TestT14InterruptedIssuanceYieldsOneLicense` |
| Finding / Evidence | implementirano | Dokumenti `finding` i `evidence`; `TestInventoryFindingsAndCoverage` |
| AuditEvent | implementirano | Tabela `audit_events` sa rednim brojem izvora i lancem hash-eva; `TestAuditChain`, `TestEventGapsAreRecorded`, `TestTrackerSeesGapsAndDuplicates` |
| `tenant_id` u svakoj tabeli i složeni strani ključevi | implementirano | Migracija; `TestRowLevelSecurity` |
| Odvojene DB uloge | implementirano | Uloga `stit_app` (`NOBYPASSRLS`), `FORCE ROW LEVEL SECURITY`; `TestRowLevelSecurity`, `TestAppendOnly` |
| Odvajanje keša, redova i pretrage po organizaciji | delimično | Keš brokera i pool su testirani. Pretraga i object storage ne postoje kao komponente |
| Odvajanje rezervnih kopija i izvoza | nije implementirano | Rezervne kopije su stvar postavljanja; izvoz ne postoji |
| Zasebna baza, KMS ključ i instanca za strože kupce | nije implementirano | Moguća je zasebna instalacija; KMS ne postoji |

### §8.2 API v1

Stvarna tabela ruta je u `Handler()` i `InstanceHandler()`
([internal/control/server.go](../internal/control/server.go)); opis je u
[api/openapi.yaml](../api/openapi.yaml).

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| `GET /v1/services` | implementirano | `listServices`; nivo zaštite i starost dokaza; parametar `cursor` |
| `POST /v1/policies/validate` | implementirano | `validatePolicy`; `TestPolicyLifecycle` |
| `POST /v1/simulations` | implementirano | `simulate`; izveštaj sa `newAllows`, `newDenials`, `affected`, `blindSpots`; `TestChangesAreCounted` |
| `POST /v1/releases` sa 202 | implementirano | `createRelease`; polje je `expectedStable`, 412 `stale_revision` kad se ne slaže |
| `GET /v1/releases/{id}` | implementirano | `getRelease` |
| `POST /v1/sessions/{id}/revoke` | implementirano | `revokeSession`, 202 i putanja za potvrde (`/v1/revocations?epoch=`) |
| `POST /v1/operations/{name}/authorize` | implementirano | Na API-ju instanci (mTLS); `TestAuthorizeOperation` |
| `GET /v1/exposure/{service}` | implementirano | `exposureOf`, parametri `revision` i scenario |
| `GET /v1/audit` | implementirano | `listAudit`, filteri i `after`/`before`; redigovano po ulozi |
| `Idempotency-Key` vezan za organizaciju, subjekta, metodu i telo | implementirano | `user` u `server.go`; `TestIdempotency`, `TestIdempotencyAndPreconditions` |
| Isti ključ sa drugim sadržajem vraća 409 | implementirano | Kod `idempotency_key_reused` |
| `If-Match` i 412 | implementirano | Za nacrte i dokument upravljanja (`precondition` u [policies.go](../internal/control/policies.go)); bez zaglavlja 428 |
| Ne otkriva se postojanje resursa druge organizacije | implementirano | `TestOrganisationsAreIsolated`, `TestNoExistenceOracle` |
| Greške sa stabilnim kodom, statusom i ID-jem | implementirano | `writeError`: `{"error": {"code", "message", "status", "requestId"}}` |
| Dozvole se ne prenose kroz query string | implementirano | Kod `credential_in_query`; `TestBearer` |
| Izvoz kao zasebna operacija | nije implementirano | Nema rute za izvoz |

## §9 Upravljanje proizvodom i korisnički tok

Konzola je u [ui/src](../ui/src/); rute su u [ui/src/router.ts](../ui/src/router.ts).
Konzola nije pokrivena testovima od kraja do kraja; postoje jedinični testovi
za pomoćne module.

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| Početni ekran | implementirano | `HomeView.vue`, `GET /v1/overview` |
| Pregled kompromitacije (graf) | implementirano | `ExposureView.vue`, `ExposureGraph.vue`; računa se na serveru u [internal/exposure](../internal/exposure/) |
| Moguća, nepotvrđena veza prikazana odvojeno | implementirano | `Unknown` u izveštaju; `TestFindingsAndUnverifiedSites` |
| Čarobnjak uvođenja | delimično | `OnboardingView.vue` postoji. Postepeno uključivanje po procentima radi objava; prikaz komande za povratak po koraku nije proveren testom |
| Centar za incidente | implementirano | `IncidentsView.vue`, `IncidentDetailView.vue`; akcije `freeze-service`, `end-sessions`, `unfreeze-service`; `TestBreakGlassAndContainment` |
| Izolacija pojedinačnog workload-a | delimično | Zamrzavanje servisa zaustavlja nove sesije i završava postojeće. Izolacija procesa na hostu ne postoji |
| Odvojeno vreme naredbe i potvrda izvršenja | implementirano | `RevocationProgress.vue`, `GET /v1/revocations` |
| Zaštita kanala upravljanja od samoizolacije | implementirano | Dokument upravljanja i provera `release_breaks_management`; `TestReleaseThatBreaksManagementIsRefused`, `TestT11PolicyThatCutsManagementDoesNotSpread` |
| Politike, objave, revizioni trag, instance | implementirano | `PoliciesView.vue`, `ReleaseView.vue`, `AuditView.vue`, `InstancesView.vue` |
| CLI | implementirano | Komande `ca`, `keys`, `config`, `login`, `whoami`, `device`, `policy`, `approve`, `connect`, `sessions`, `revoke`, `instances`, `audit`; zastavice: `stit <komanda> --help` |

## §10 Pouzdanost i ponašanje tokom otkaza

### §10.1 Projektni ciljevi

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| Dostupnost regionalnog pristupa 99,95% | nije implementirano | Nema merenja dostupnosti. `TestT15ZoneOutageAccess` pokazuje samo da sintetička sesija prolazi kad jedna od tri zone nestane |
| Dodatno kašnjenje HTTP odluke p95 do 5 ms, p99 do 15 ms | delimično | `BenchmarkAuthorizeRoute` meri odluku. Poređenje sa istom rutom bez STIT-a ne postoji |
| Lokalna evaluacija p99 do 3 ms | implementirano | `TestEvaluationLatency` pada preko 3 ms (5.000 evaluacija, jedna mašina) |
| Kritičan opoziv p99 do 10 s | delimično | `TestT15ZoneOutageAccess` i `TestT09…` zahtevaju prekid toka u roku od 10 s. To je jedan uzorak po pokretanju, ne p99 |
| Odsečen kritičan konektor: najviše 60 s | implementirano | `lease.MaxTTL` je 60 s kod izdavaoca i proverioca; `TestT10ControlLinkLost`, `TestLease`, `critical_services_need_a_lease` |
| Regionalni oporavak: RTO 30 min, RPO 5 min | nije implementirano | Nema procedure ni merenja |
| Obavezujuće operacije bez duplog efekta | implementirano | `TestT06OneGrantOneBindingResult`, `TestT14InterruptedIssuanceYieldsOneLicense`, `TestT15ZoneOutageKeepsConfirmedObligations` |
| Sinhrona potvrda kvoruma za opozive | nije implementirano | Jedna PostgreSQL baza; replikacija je stvar postavljanja |
| Blokada do usklađivanja kad nedostaje dokaz kontinuiteta | implementirano | `state_inconsistent` i `POST /v1/recovery/reconcile`; `TestT12RestoredControlPlaneIssuesNothingUntilReconciled`, `TestT12RestoredConnectorDoesNoWorkUntilConfirmed` |

### §10.2 Referentni test opterećenja

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| 10.000 HTTP zahteva/s, 20.000 tokova, 200 sesija/s, 5.000 pravila | nije implementirano | Nema alata ni rezultata za to opterećenje |
| Zagrevanje, dva sata rada, 24 sata stabilnosti | nije implementirano | Nema testa trajanja |
| Merenje p50/p95 po scenariju | delimično | `TestT16NormalFlows` beleži p50, p95 i maksimum po koraku na jednoj mašini, uz važeće limite. Komentar testa kaže da brojevi opisuju tu mašinu i debug build |
| Ponavljanje sa gubitkom zone | delimično | `TestT15ZoneOutageAccess`: šest klijenata na loopback-u, tri zone |
| CPU, RSS, deskriptori, cena po milionu odluka | nije implementirano | Ne meri se |

### §10.3 Matrica otkaza

Ponašanje po izvršnoj tački, kodovi razloga i testovi su u
[otkazi.md](otkazi.md).

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| Kontrolni API nedostupan | implementirano | `TestT10ControlLinkLost`, `TestStillValid` |
| IdP nedostupan | delimično | Nova prijava ne može bez IdP-a; postojeći tokeni važe do isteka. Nema namenskog testa |
| Agent prijavi slabiji profil | delimično | Dokaz `sandbox-isolation` pada i nivo zaštite se uklanja; događaj `sandbox.inactive` ide u trag. Izdvajanje servisa je ručna akcija u incidentu |
| Broker ili skladište kvota nedostupno | implementirano | `TestUnavailableFailsClosed`, `TestT13NoBindingEffectWithoutARecord` |
| Audit odredište nedostupno, lokalni red pun | implementirano | `TestQueueFailsClosedWhenFull`, `TestT13NoPrivilegedChangeWithoutARecord`, `a_full_event_queue_refuses_new_flows`. Go red je šifrovan na disku (`TestQueuePersistenceIsEncryptedAndGapFree`); red konektora je u memoriji, trajan je samo brojač |
| Otkaz releja | implementirano | `TestT15ZoneOutageAccess`, `restart_keeps_policy_and_redial_recovers_the_tunnel` |
| Sumnja na ključ izdavaoca | delimično | Opoziv po `kid` postoji u skupu opoziva (`keys`). Procedura novog domena poverenja ne postoji |
| Nedozvoljeno odstupanje sata | delimično | Dozvole, dokazi i lease imaju stroge granice (`grant_not_yet_valid`, `proof_stale`, lease `iat > now + 5`). Detekcija odstupanja sata i alarm ne postoje |

## §11 Bezbedan razvoj, privatnost i rad tima

| Stavka iz specifikacije | Status | Dokaz ili razlog |
|---|---|---|
| Zaključane zavisnosti | implementirano | `go.sum`, `agent/Cargo.lock`, `ui/pnpm-lock.yaml` |
| CI | implementirano | [.github/workflows/ci.yml](../.github/workflows/ci.yml): Rust, Go sa PostgreSQL-om, T04 pod root-om, konzola |
| Izolovani build poslovi sa kratkotrajnim identitetom | nije implementirano | CI nema posebne mere izolacije ni identiteta |
| SBOM, provera porekla, potpis izdanja | nije implementirano | Pretraga po `sbom`, `cyclonedx`, `spdx`, `slsa` ne daje pogodak |
| Agent prihvata samo potpisane deklarativne izmene, nema udaljene komande | implementirano | Jedini ulaz je paket sa pragom potpisa; `without_a_valid_bundle_nothing_is_authorised` |
| Privilegovani helper proverava lokalnog pozivaoca | nije implementirano | Nema takvog helpera |
| Kanal nadogradnje sa zaštitom od povratka verzije | nije implementirano | Postoji samo `minAgentVersion` u paketu (`bundle_agent_too_old`) |
| `security.txt`, trijaža ranjivosti | nije implementirano | Nema u repozitorijumu |
| Ne čuvati sadržaj zahteva, tokene i ključeve | implementirano | Događaji nose samo identifikatore ([contracts.md](contracts.md) §8); redigovanje u `listAudit`; konektor beleži dozvole samo po `jti` |
| Rokovi čuvanja 30 i 180 dana | nije implementirano | Nema podešavanja ni brisanja po isteku |
| Potpisani kontrolni zbirovi u nezavisno skladište | delimično | [internal/audit/checkpoint.go](../internal/audit/checkpoint.go), `FileAnchor`; `TestCheckpointsDetectRewriteAndTruncation`. Nezavisnost zavisi od toga gde je direktorijum |
| Otkrivanje preskočenog događaja | implementirano | `TestTrackerSeesGapsAndDuplicates`, `TestEventGapsAreRecorded` |
| Dežurstvo i operativne procedure | nije implementirano | Organizaciona stavka; nema dokumenta u repozitorijumu |

## §12 Verifikacija i kriterijumi za isporuku

Testovi u [internal/lab](../internal/lab/) pokreću pravi `stit-connector`.
Preskaču se ako binarni fajl nije izgrađen (`cargo build -p stit-connector`).

| ID | Status | Test i uslovi |
|---|---|---|
| T01 | implementirano | `TestT01NoIdentityNoConnection` ([acceptance_test.go](../internal/lab/acceptance_test.go)) |
| T02 | implementirano | `TestT02DirectPathsAreClosedOrUnverified`; preskače se na mašini koja ima samo loopback adresu |
| T03 | implementirano | `TestT03AmbiguousRequestsNeverReachTheApplication` ([gateway_test.go](../internal/gateway/gateway_test.go)) |
| T04 | implementirano | `t04_profile_alone_keeps_a_taken_over_process_inside_its_own_application`, `t04_dedicated_users_close_another_applications_unix_socket` ([t04_takeover.rs](../agent/crates/stit-sandbox/tests/t04_takeover.rs)); samo Linux; druga polovina traži root |
| T05 | implementirano | `TestT05ForeignDataNeverLeaves`, `TestT05PoolKeepsOrganisationsApart` ([business_test.go](../internal/lab/business_test.go)); drugi traži PostgreSQL (`STIT_TEST_DATABASE_URL`) |
| T06 | implementirano | `TestT06OneGrantOneBindingResult` |
| T07 | implementirano | `TestT07ApprovalIsBoundToWhatWasApproved` |
| T08 | implementirano | `TestT08SharedCeilingsHoldForAThousandClients`; klijenti su sintetički, u jednom procesu |
| T09 | implementirano | `TestT09RevokingAParentEndsEveryDescendant` |
| T10 | implementirano | `TestT10ControlLinkLost`, `TestT10OldAndUnsignedPoliciesAreNotTaken`; lease je 4 s osim sa `STIT_ACCEPTANCE_FULL`, kada je 60 s |
| T11 | implementirano | `TestT11PolicyThatCutsManagementDoesNotSpread` |
| T12 | implementirano | `TestT12RestoredConnectorDoesNoWorkUntilConfirmed`, `TestT12RestoredControlPlaneIssuesNothingUntilReconciled` |
| T13 | implementirano | `TestT13NoPrivilegedChangeWithoutARecord` ([t13_test.go](../internal/control/t13_test.go)), `TestT13NoBindingEffectWithoutARecord` |
| T14 | implementirano | `TestT14InterruptedIssuanceYieldsOneLicense`, `TestT14OnlyAConfirmedPurchaseEarnsALicense`, `TestT14ReconciliationFinishesWithoutSigning` |
| T15 | implementirano | `TestT15ZoneOutageAccess`, `TestT15ZoneOutageKeepsConfirmedObligations` ([zone_test.go](../internal/lab/zone_test.go)); drugi koristi PostgreSQL kad je dostupan |
| T16 | implementirano | `TestT16NormalFlows` ([flows_test.go](../internal/lab/flows_test.go)); korak sa bazom se preskače bez PostgreSQL-a na TCP-u |

| Uslov pre produkcije | Status | Dokaz ili razlog |
|---|---|---|
| Potvrđeni T01–T16 za svaki profil | delimično | Testovi postoje i rade na jednoj mašini preko loopback-a. Profil „jednokratni“ ne postoji |
| Nezavisan bezbednosni pregled | nije implementirano | Nema zapisa o pregledu |
| Test vraćanja prethodne verzije | implementirano | `TestRollback`, `TestRollbackKeepsRevocations` |
| Vežba gubitka zone | delimično | `TestT15…` u laboratoriji; ne na odvojenim hostovima |
| Vežba oporavka ključeva | nije implementirano | Nema procedure ni testa |

## §13 Plan isporuke

Ovde se ne ocenjuju rokovi. Navodi se samo koji rezultati faza postoje u kodu.

| Faza | Status | Šta postoji |
|---|---|---|
| 0 · Granice i ugovori | implementirano | [model-pretnji.md](model-pretnji.md), [contracts.md](contracts.md), [adr/](adr/), laboratorija u [internal/lab](../internal/lab/), primer u [examples/workshop](../examples/workshop/) |
| 1 · Vidljivost | implementirano | Agent za čitanje, inventar, graf izloženosti, simulacija, CLI |
| 2 · Privatni pristup | implementirano | Konektor, relej, OIDC, mTLS, autorizacija, opoziv, revizioni trag; T01, T02, T10, T11 |
| 3 · Izolacija i javni gateway | delimično | Gateway i profil „izolovani“ postoje; T03 i T04. Izlazni proxy nije povezan u binarni fajl; nftables i systemd se samo generišu. T16 nije rađen na PHP, Node i nativnom servisu, već na zamenskim servisima u testu |
| 4 · Operacije i budžeti | implementirano | Broker porudžbina i licenci, delegacija, budžeti, idempotentnost; T05–T09, T14 |
| 5 · Otpornost | delimično | Više zona, izolacija organizacija, oporavak posle vraćanja baze; T12, T13, T15. SIEM je samo webhook; kontrolisane nadogradnje i merenje kapaciteta ne postoje |
| 6 · Nezavisna validacija | nije implementirano | Nema pilot okruženja ni revizije u repozitorijumu |
| §13.2 Postepeno uvođenje 5%, 25%, 100% | implementirano | `Stages` (podrazumevano 5, 25, 100), `Soak`; `TestStagedRolloutHaltsOnRejection` |
| §13.2 Automatsko zaustavljanje: odbijen paket ili instanca koja zaćuti | implementirano | `tick` u [releases.go](../internal/control/releases.go); `TestStagedRolloutHaltsOnRejection`, `TestRolloutHaltsWhenCanaryGoesSilent` |
| §13.2 Automatsko zaustavljanje: porast grešaka 0,5 p.p. ili rast p99 preko 20% | nije implementirano | Objava ne čita metrike grešaka ni kašnjenja |
| §13.2 Novo nedozvoljeno pravo zaustavlja objavu | delimično | Simulacija prijavljuje `newAllows`; objava se odbija samo kad revizija kida upravljanje (`release_breaks_management`) |

## §14 Glavne odluke

Od sedam odluka iz §14, kod odstupa samo u izboru mehanizama, ne u samim
odlukama. Pristup po servisu, odvojen javni i privatni ulaz, lokalna
evaluacija potpisanih politika, poslovni broker i deterministička ovlašćenja
su sprovedeni. „Izolacija prema vrsti servisa“ je sprovedena za dva od tri
profila.

## Odstupanja od specifikacije

Mesta gde kod namerno radi drugačije nego što specifikacija predlaže:

- **Odluke.** Umesto lokalnog OPA koristi se sopstveni deterministički
  mehanizam ([internal/decision](../internal/decision/)). Vidi
  [ADR 0001](adr/0001-native-decision-engine.md).
- **Javni gateway.** Umesto Envoy-a sa ext_authz i xDS koristi se sopstveni Go
  proces sa strogim čitačem HTTP/1.1 zaglavlja
  ([internal/gateway](../internal/gateway/)). Konfiguracija stiže kao isti
  potpisani paket politika, ne preko xDS-a.
- **Identitet servisa.** Umesto SPIRE-a koristi se organizacijski CA sa SPIFFE
  URI SAN ([internal/identity](../internal/identity/)).
- **Klijent → relej.** Specifikacija navodi HTTP/2 CONNECT sa mTLS. Kod
  koristi TLS 1.3 i HTTP/1.1 `CONNECT <servis>:443`, jedan tok po TLS vezi,
  bez klijentskog sertifikata. Klijenta dokazuju dozvola i dokaz posedovanja
  ključa. HTTP/2 i mTLS važe na strani konektor → relej. Vidi
  [ADR 0003](adr/0003-reverse-tunnel.md) i [ADR 0004](adr/0004-proof-of-possession-grants.md).
- **Javni HTTP.** Samo HTTP/1.1; pokušaj HTTP/2 se odbija kodom
  `unsupported_http_version`.
- **Profil „jednokratni“.** U politici se zove `ephemeral`. Pokretač ga ne
  može ispuniti i zato ne startuje workload.
- **Ime polja pri objavi.** Specifikacija kaže „očekivana revizija“; polje je
  `expectedStable`.
- **Entiteti.** Sesije, instance, dokazi, nalazi, incidenti i delegacije su
  JSON dokumenti u jednoj tabeli (`documents`), ne zasebne tabele.
- **Revizioni trag.** Lanac hash-eva je u istoj PostgreSQL bazi kao i
  konfiguracija; izvan baze idu samo potpisane kontrolne tačke. Vidi
  [ADR 0006](adr/0006-postgresql-rls-audit-chain-outbox.md).
- **Lokalni red događaja.** Red u Go izvršnim tačkama je šifrovan na disku.
  Red konektora i agenta je u memoriji; na disku je samo brojač.
- **Passkeys.** STIT ne sprovodi WebAuthn. Veruje `amr` tvrdnji pinovanog
  IdP-a.
- **Mrežni sloj.** Specifikacija traži da lokalni agent primenjuje tokove i da
  odvojeni sloj ponavlja zabrane. Agent samo čita; izlaz ograničavaju
  Landlock portovi u pokretaču i izlazni proxy kao biblioteka.
