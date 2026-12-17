# Model pretnji

Ovaj dokument opisuje model pretnji onako kako je sproveden u kodu. Polazna
osnova je poglavlje 2 specifikacije. Za svaku pretnju navedeni su kontrola koja
na nju odgovara, paket ili crate koji je sprovodi, test koji je dokazuje i
rizik koji ostaje. Tamo gde test ne postoji, piše „nema testa“.

Povezani dokumenti: [arhitektura.md](arhitektura.md), [otkazi.md](otkazi.md),
[contracts.md](contracts.md), [status.md](status.md).

## 1. Obuhvat i granica obećanja

### 1.1 Šta se tvrdi

- Privatni servis ne prima nijednu vezu bez važeće dozvole vezane za ključ
  klijenta. Provera je brojač veza na samom odredištu
  (`TestT01NoIdentityNoConnection`).
- Klijent nikada ne zadaje adresu odredišta. Konektor je uzima iz potpisanog
  paketa politika
  (`unknown_services_are_refused_and_the_destination_comes_from_the_bundle`).
- Opoziv zatvara otvorene tokove i čini već izdate dozvole nevažećim
  (`TestT09RevokingAParentEndsEveryDescendant`,
  `a_revocation_notice_closes_the_live_flow`,
  `revocations_from_the_control_plane_close_flows_too`).
- Kritičan servis ne radi duže od 60 s bez veze sa kontrolnom ravni. Granicu
  sprovodi onaj ko proverava lease, ne podešavanje (`TestT10ControlLinkLost`,
  `TestLease`).
- Paket politika se prihvata samo sa dva nezavisna potpisa i samo sa većom
  revizijom (`TestT10OldAndUnsignedPoliciesAreNotTaken`).
- Obavezujuća poslovna operacija se izvršava najviše jednom po nameri, i samo
  uz zapis (`TestT06OneGrantOneBindingResult`, `TestT13NoBindingEffectWithoutARecord`).
- Preuzeta aplikacija ne dobija od posrednika operacija tuđe podatke
  (`TestT05ForeignDataNeverLeaves`).
- Oznaka zaštite servisa prati dokaz. Neproverena putanja ne dobija oznaku
  (`TestT02DirectPathsAreClosedOrUnverified`).

### 1.2 Šta se ne tvrdi

- Javni HTTP mora da primi anonimne zahteve. Gateway odbija dvosmislene zahteve
  pre aplikacije (`TestT03AmbiguousRequestsNeverReachTheApplication`), ali
  formalno ispravan zahtev može da aktivira nepoznatu grešku aplikacije.
- Ako aplikacija sme da pročita podatak, preuzeti proces može da ga vrati kroz
  legitiman odgovor. Kod to prikazuje kao stalnu putanju u pregledu izloženosti
  (komentar „Responses over legitimate sessions always remain a channel“ u
  [`internal/exposure/exposure.go`](../internal/exposure/exposure.go)).
- Ako napadač upravlja kernelom ili ima root na hostu, lokalni agent i
  pokretač sandbox-a nisu pouzdani. Zaštitu tada nose samo komponente van tog
  hosta (posrednik operacija, potpisnik licenci, kosigner, kontrolna ravan).
- Zagušenje veze pre gateway-a i releja nije predmet koda.
- TCP tunel prenosi bajtove bez parsiranja. Nema kontrole pojedinačnih SQL
  komandi ili SSH radnji unutar otvorenog toka.

### 1.3 Uslovi pod kojima testovi važe

- Testovi u [`internal/lab`](../internal/lab) koji pokreću konektor preskaču se
  ako binarni fajl `stit-connector` nije izgrađen (`startWith` poziva `t.Skip`).
- `TestT02DirectPathsAreClosedOrUnverified` se preskače na mašini koja nema
  nijednu adresu osim loopback-a.
- `TestT05PoolKeepsOrganisationsApart` zahteva PostgreSQL
  (`STIT_TEST_DATABASE_URL`). Bez njega se preskače.
- T04 testovi rade samo na Linuxu. Prvi zahteva Landlock ABI 4 i seccomp.
  Drugi zahteva root i inače ispisuje „SKIP“.
- `TestT10ControlLinkLost` podrazumevano koristi lease od 4 s. Sa
  `STIT_ACCEPTANCE_FULL` koristi punih 60 s.
- Brojevi iz `TestT16NormalFlows` i `TestT15ZoneOutageAccess` opisuju jednu
  mašinu i debug izdanje. Nisu merenje kapaciteta.

## 2. Dobra koja se štite

| Dobro | Gde živi | Šta ga štiti |
|---|---|---|
| Privatni servisi (TCP odredišta) | iza konektora; adresa samo u paketu politika | dozvola + dokaz posedovanja ključa, provera na konektoru ([`stit-connector`](../agent/crates/stit-connector/src/handler.rs)) |
| Ključ za potpis dozvola | kontrolna ravan (`Keys.Grant`) | odvojen ključ po nameni ([`internal/keys`](../internal/keys/keys.go)); verifikatori zakucavaju `kid` i izdavaoca |
| Ključevi za potpis paketa | kontrolna ravan (`bundle`) i kosigner (`cosign`) | prag 2 u korenu poverenja agenta ([`internal/bundle`](../internal/bundle), [`internal/signer`](../internal/signer/signer.go)) |
| Ključ za lease i ključ za obaveštenja o opozivu | kontrolna ravan | odvojeni ključevi, odvojeni koreni poverenja na instanci |
| Revizijski trag | baza kontrolne ravni, lanac heševa po organizaciji | tabele samo za dodavanje, potpisane kontrolne tačke u nezavisnom skladištu ([`internal/audit`](../internal/audit), [`internal/store`](../internal/store)) |
| Obavezujući poslovni efekti (povraćaj novca, licenca) | zapisi posrednika operacija i potpisnika licenci | rezervacija po nameri, jedinstven zapis ishoda ([`internal/broker`](../internal/broker)) |
| Ključ za potpis licenci | potpisnik licenci (`entitle`) | posrednik ga nikad ne vidi; potpisnik odlučuje iz potvrde uplate ([`licsigner.go`](../internal/broker/licsigner.go)) |
| Podaci organizacije | PostgreSQL sa RLS, zapisi posrednika | organizacija je svojstvo transakcije ([`internal/store/postgres.go`](../internal/store/postgres.go)) |
| Lista opoziva | baza, paket politika, obaveštenja, stanje instance | samo raste; epoha se ne vraća ([`internal/revocation`](../internal/revocation/revocation.go)) |

## 3. Pretpostavljene sposobnosti napadača

Redosled prati tabelu u poglavlju 2 specifikacije.

### 3.1 Distribuirana grupa AI agenata

**Pretpostavka.** Veliki broj identiteta. Svaki zahtev je pojedinačno ispravan.
Sesije su automatizovane. Agenti mogu da delegiraju zadatke podagentima.

**Kontrole.**

- Budžeti su ponderisane atomske rezervacije. Jedan zahtev mora da stane u sve
  svoje budžete odjednom ili ni u jedan ([`internal/budget`](../internal/budget/budget.go),
  knjiga u [`internal/store`](../internal/store)). Prekoračenje daje
  `budget_exhausted` sa statusom 429 i zaglavljem `Retry-After`.
- Zajednički plafon važi za ceo servis, ne po identitetu. Hiljadu klijenata
  dobija ukupno 30 izveštaja u minutu, a dnevni plafon povraćaja se ne
  prekoračuje (`TestT08SharedCeilingsHoldForAThousandClients`,
  `TestConcurrentSharedCeiling`, `TestBudgetLedger`).
- Gateway naplaćuje ponderisan trošak po klijentu i ograničava broj veza
  (`TestIdentityRoutesAndBudget`, `TestConnectionLimit`).
- Konektor ograničava broj istovremenih tokova po sesiji: `flow_limit`, 429
  (`concurrent_flows_per_session_are_limited`).
- Relej ima plafon tokova i odgovara `relay_overloaded`, 429
  ([`internal/relay`](../internal/relay/relay.go)). Nema testa za sam plafon.
- Delegirani zadatak dobija presek alata roditelja, troši roditeljev budžet,
  ne može da nadživi roditelja i ne može dublje od tri nivoa
  (`MaxDelegationDepth`). Dokaz: `TestDelegation` (`tool_not_delegated`,
  `delegation_budget_exhausted`, `delegation_too_deep`).
- Opoziv roditelja gasi sve potomke i njihove otvorene tokove
  (`TestT09RevokingAParentEndsEveryDescendant`).
- Detekcija anomalija je deterministička. Jedina automatska reakcija je
  vremenski ograničeno smanjenje budžeta jednog identiteta ili procesa
  ([`internal/anomaly`](../internal/anomaly/anomaly.go)). Kontrolna ravan
  detektoru šalje samo jednu metriku: broj odbijanja (`refused`) po identitetu
  i po procesu. Dokaz: `TestAnomalyReactionIsNarrowBoundedAndRecorded`,
  `TestTheAutomaticReactionCannotBeWide`.

**Preostali rizik.** Zagušenje pre gateway-a. Plafon je garancija samo ako svi
primerci dele jednu konzistentnu knjigu budžeta; knjiga u memoriji važi za
jedan proces (komentar paketa `budget`). Profili anomalija žive u memoriji
jedne replike kontrolne ravni. U kodu nema posebnog rezervisanog kapaciteta za
opoziv; T08 pokazuje samo da opoziv prolazi dok su budžeti iscrpljeni.

### 3.2 Ukraden korisnički nalog

**Pretpostavka.** Napadač zna lozinku ili drži aktivan token. Može da iskopira
dozvolu sa mreže ili iz memorije klijenta.

**Kontrole.**

- Dozvola je vezana za ključ klijenta (`cnf.jkt`). Svaka upotreba traži svež
  dokaz posedovanja ključa, najviše 30 s star, sa jednokratnim `jti`
  ([`internal/grant`](../internal/grant/grant.go),
  [`stit-core/src/grant.rs`](../agent/crates/stit-core/src/grant.rs)). Ukradena
  dozvola bez ključa daje `proof_key_mismatch` (`TestT01NoIdentityNoConnection`,
  `TestSessionsAndRevocation`, `TestProofReplay`).
- Sesija ka privatnom servisu traži registrovan uređaj (`device_not_verified`).
  Registracija uređaja traži passkey ili hardverski ključ
  (`strong_authentication_required`).
- Privilegovane izmene traže jaku i svežu prijavu: 15 minuta podrazumevano
  (`PrivilegedFreshness`), 5 minuta za hitni pristup
  (`fresh_authentication_required`). Dokaz: `TestPolicyLifecycle`,
  `TestBreakGlassAndContainment`.
- Sesija traje koliko pravilo dozvoli, a nikad duže od 12 h (`grant_lifetime_exceeded`).
- Opoziv sesije ili subjekta: konektor odgovara `grant_revoked` i zatvara
  tokove; izdavanje operativnih dozvola odgovara `identity_unverified`
  (`TestSessionsAndRevocation`, `TestT08SharedCeilingsHoldForAThousandClients`).
- Kontrolni API odbija prijavu stariju od opoziva subjekta sa
  `subject_revoked`, 401 (`subjectLive` u
  [`approvals.go`](../internal/control/approvals.go)). Nema testa za ovaj kod.
- Iznos iznad praga traži odobrenje druge osobe sa njenim uređajem. Odobrenje
  važi samo za tačan objekat, iznos, parametre, podnosioca i nameru
  (`TestT07ApprovalIsBoundToWhatWasApproved`).

**Preostali rizik.** Potpuno preuzet uređaj (token i ključ uređaja) je
legitimna sesija do opoziva ili isteka. Gateway ne konsultuje listu opoziva:
token za javne HTTP rute važi dok ga provajder identiteta smatra važećim
(u [`internal/gateway`](../internal/gateway/gateway.go) nema provere opoziva).

### 3.3 Preuzet aplikacioni proces

**Pretpostavka.** Proizvoljan kod sa svim pravima servisa, uključujući njegov
sertifikat radnog opterećenja. Proces može da zove posrednika operacija,
izlazni proxy i API instanci kontrolne ravni pod svojim identitetom.

**Kontrole.**

- Pokretač sandbox-a primenjuje `no_new_privs`, Landlock (fajlovi i TCP
  portovi), seccomp listu zabrana, ograničenja resursa i namenskog korisnika
  ([`stit-sandbox`](../agent/crates/stit-sandbox/src)). Ako obavezan mehanizam
  nedostaje, proces se ne pokreće (izlazni kod 78). Dokaz:
  `t04_profile_alone_keeps_a_taken_over_process_inside_its_own_application`,
  `t04_dedicated_users_close_another_applications_unix_socket`.
- Dokaz izolacije se prikuplja iznutra: proba primeni profil na sebe i pokuša
  zabranjene radnje. Host agent šalje rezultat kontrolnoj ravni. Profil koji
  nije aktivan ne daje nivo zaštite
  (`inventory_evidence_and_inactive_events_reach_the_control_plane`,
  `TestInventoryFindingsAndCoverage`).
- Posrednik operacija prima samo imenovane operacije. Objekat nalazi sam, u
  svojim zapisima. Nepostojeći, tuđi i objekat druge organizacije daju isti
  odgovor: `object_not_accessible` (`TestT05ForeignDataNeverLeaves`,
  `TestNoExistenceOracle`). Generička operacija daje `operation_unknown`.
- Dozvola važi za tačne parametre i iznos: `grant_not_bound_to_request`,
  `grant_scope_mismatch`.
- Potpisnik licenci ne veruje posredniku. Potpisuje samo uz potvrdu uplate
  koju je potpisala evidencija uplata, i samo poznato pravo
  (`TestT14OnlyAConfirmedPurchaseEarnsALicense`).
- Izlazni proxy polazi od odbijanja. Imena razrešava sam i proverava svaku
  adresu iz odgovora ([`internal/egress`](../internal/egress/egress.go),
  [`internal/netguard`](../internal/netguard)). Dokaz:
  `TestTheStartingStateIsRefusal`, `TestTheFinalAddressDecides`. Paket je
  biblioteka: uvozi ga samo sopstveni test, i nijedan binarni fajl u `cmd/` ga
  ne pokreće.
- Gateway sam stvara identitetska zaglavlja i ograničava odgovor po ugovoru i
  veličini (`TestIdentityHeadersAreCreatedOnlyByTheGateway`,
  `TestResponsesAreBounded`).

**Preostali rizik.** Podaci u memoriji procesa i sve što proces legitimno sme
da vrati. Landlock pre ABI 9 ne posreduje `connect(2)` na pathname Unix sokete
(`pathname_unix_sockets_are_reported_truthfully`); to zatvaraju namenski
korisnici i modovi fajlova, što traži pokretanje kao root. Mrežna pravila
Landlock-a traže ABI 4 i važe po portu, ne po adresi. Seccomp je lista zabrana,
ne lista dozvola. Kontrola izlaznog saobraćaja zavisi od postavke: izlazni
proxy nije povezan ni u jedan binarni fajl, a štiti samo ako proces ne može da
se poveže mimo njega. Nftables pravila i Kubernetes NetworkPolicy se generišu
([`internal/sandbox`](../internal/sandbox)), ali ih STIT ne primenjuje.

### 3.4 Preuzet administrator jedne organizacije

**Pretpostavka.** Napadač drži nalog sa administrativnom ulogom u svojoj
organizaciji. Može da predlaže politike i, zavisno od uloge, da ih objavljuje.

**Kontrole.**

- Organizacija se izvodi iz verifikovanog identiteta (tvrdnja `stit_tenant` u
  tokenu, URI u sertifikatu), nikad iz tela zahteva. Tuđi resurs izgleda isto
  kao nepostojeći: 404 `not_found` (`TestOrganisationsAreIsolated`).
- U PostgreSQL-u granicu sprovodi i RLS vezan za podešavanje transakcije
  (`TestRowLevelSecurity`, `TestTenantContextDoesNotLeakThroughPool`,
  `TestT05PoolKeepsOrganisationsApart`).
- Zabrane platforme se proveravaju pri validaciji i ne mogu se isključiti
  politikom: kodovi `forbidden_*` u
  [`internal/policy/validate.go`](../internal/policy/validate.go), na primer
  `forbidden_fail_open`. Takva revizija se odbija sa 422 `policy_invalid`
  (`TestPolicyLifecycle`).
- Autor ne može da odobri sopstveni predlog (`self_approval`), ni kada drži
  obe uloge. Objava bez tuđeg odobrenja daje `approval_required`.
- Kosigner sam prevodi odobreni izvor i poredi sadržaj. Kontrolna ravan ne
  može da doda odredište ili oslabi sandbox (`TestCosignRefusals`).
- Invarijante upravljanja: objava koja bi operaterima oduzela pristup odbija
  se sa 422 `release_breaks_management`
  (`TestReleaseThatBreaksManagementIsRefused`,
  `TestT11PolicyThatCutsManagementDoesNotSpread`).
- Revizijski trag je samo za dodavanje i ulančan heševima; kontrolne tačke
  potpisuje ključ koji baza ne drži (`TestAppendOnly`, `TestAuditChain`,
  `TestCheckpointsDetectRewriteAndTruncation`). Bez zapisa nema promene
  (`TestT13NoPrivilegedChangeWithoutARecord`).
- Pravila detekcije anomalija menja tek druga osoba
  (`TestAnomalyReactionIsNarrowBoundedAndRecorded`).

**Preostali rizik.** Šteta u domenu sopstvenih prava. Dva saglasna ili dva
preuzeta naloga (autor i odobravalac) prolaze dvostruku kontrolu. Potpis
odobrenja je opcion u API-ju, a kosigner sa `MinApprovals = 0` ga ne proverava
(komentar u `signer.go`: „do that only in a lab“). Nosilac uloge za hitni
pristup dobija pristup imenovanom servisu bez pravila; to se beleži i
obaveštenje ide kroz outbox, ali se ne sprečava.

### 3.5 Kompromitovan gateway ili relej

**Pretpostavka.** Napadač upravlja relejem ili javnim gateway-em. Vidi tokove
koji kroz njega prolaze i može da ih prekine.

**Kontrole.**

- Relej nema politiku ni adrese odredišta. Dozvolu samo pregleda radi
  rutiranja; obavezujuću odluku donosi konektor
  ([`internal/relay`](../internal/relay/relay.go)).
- Konektor nezavisno proverava potpis, primaoca, rok, opoziv, dokaz i
  jednokratnost. Relej ne može da otvori tok bez dozvole vezane za ključ koji
  nikad ne vidi (`grant_and_proof_denials_carry_the_exact_reason`).
- Konektor prihvata samo relej sa URI identitetom `…/relay/…` iz zakucanog CA
  i sa ALPN `stit-tunnel/1` (`the_relay_identity_is_enforced`).
- Relej prima samo konektore ovog CA; konektor druge organizacije nikad ne
  dobija tuđe tokove (`TestT01NoIdentityNoConnection`).
- Gateway ne može da izda dozvolu. Izdavanje operativne dozvole traži
  sertifikat radnog opterećenja; druga uloga dobija 401 `identity_required`
  (`TestAuthorizeOperation`).
- Posrednik operacija sam proverava dozvolu i sertifikat pozivaoca; ne veruje
  zaglavljima koja je postavio gateway.

**Preostali rizik.** Relej vidi bajtove toka; zato unutrašnji TLS ili SSH treba
da se završi na samom servisu (komentar paketa `relay`). Relej vidi i
metapodatke: ko, kada, koji servis, koliko. Gateway završava TLS javnog HTTP-a,
pa vidi sadržaj i tokene korisnika koji kroz njega prolaze, i može da
prosledi lažna identitetska zaglavlja aplikaciji. Oba mogu da prekinu uslugu.

### 3.6 Root na origin-u

**Pretpostavka.** Napadač ima root na hostu aplikacije ili konektora. Lokalna
pravila, inventar i telemetrija mogu biti lažni. Čita sve lokalne podatke i
ključeve tog hosta.

**Kontrole van njegove moći.**

- Posrednik operacija, potpisnik licenci, kosigner i kontrolna ravan su
  odvojeni procesi sa odvojenim ključevima. Root na hostu aplikacije ne daje
  ključ za licence ni pristup zapisima posrednika.
- Paket politika se ne može krivotvoriti lokalno; instanca ga samo proverava.
- Događaji imaju neprekinute redne brojeve. Rupa se beleži kao `audit.gap`
  (`TestEventGapsAreRecorded`). Instanca koja prijavi starije stanje beleži se
  kao `instance.regressed`.
- Dokaz o zatvorenoj direktnoj putanji dolazi i spolja: proba iz druge tačke
  ([`internal/pathprobe`](../internal/pathprobe)), ne samo iz inventara hosta
  (`TestT02DirectPathsAreClosedOrUnverified`). Probu pokreće samo taj test;
  ništa u kodu je ne pokreće periodično.

**Preostali rizik.** Svi lokalni podaci i svi legitimni identiteti tog hosta do
opoziva. Konektor pod root-om zna adrese odredišta svoje lokacije i može da im
pristupi mimo STIT-a. Dokaz izolacije sa takvog hosta nema vrednost. U kodu
nema provere opoziva sertifikata (CRL ili OCSP); sertifikat instance važi do
isteka, najduže 30 dana (`MaxLeafTTL` u
[`internal/identity/ca.go`](../internal/identity/ca.go)).

### 3.7 Kompromitovan sistem za distribuciju politika

**Pretpostavka.** Napadač može da ponudi instanci zlonameran, star ili
nepotpisan paket. U težem slučaju drži ključ za objavu kontrolne ravni.

**Kontrole.**

- Paket je DSSE omotnica sa pragom 2. Potpis nepoznatog ključa se ne broji;
  isti potpis naveden dvaput je jedan potpisnik
  ([ADR 0002](adr/0002-dsse-bundles-threshold-signatures.md)).
- Instanca odbija manju ili jednaku reviziju, nazadovanje epohe opoziva, tuđu
  organizaciju, tuđi cilj i istekao paket, i šalje potvrdu sa razlogom
  (`TestRejections`, `a_stale_bundle_is_rejected_and_acknowledged_as_rejected`).
- Sam ključ za objavu nije dovoljan: paket potpisan samo njime instanca odbija
  (`TestT10OldAndUnsignedPoliciesAreNotTaken`, slučaj „signed by the release
  key alone“).
- Kosigner pamti na disku šta je potpisao. Ne potpisuje istu ili manju
  reviziju, ni listu opoziva koja je izgubila unos
  (`TestCosignIsMonotonicAcrossRestarts`).
- Povratak na staru politiku je nova revizija koja nosi tekuću listu opoziva
  (`TestRollbackKeepsRevocations`).
- Objava ide u fazama (podrazumevano 5, 25, 100 %). Odbijanje ili ćutanje
  prve instance zaustavlja širenje (`TestStagedRolloutHaltsOnRejection`,
  `TestRolloutHaltsWhenCanaryGoesSilent`).
- Potvrda o paketu koji kontrolna ravan nije poslala beleži se kao
  `bundle.foreign`.

**Preostali rizik.** Koordinisan gubitak oba ključa za potpis paketa. Zaštita
kanala nadogradnje samih binarnih fajlova (spec §11) nije proveravana za ovaj
dokument; videti [status.md](status.md).

## 4. Testovi prihvatanja T01–T16

| ID | Test | Šta test tvrdi |
|---|---|---|
| T01 | `TestT01NoIdentityNoConnection` ([acceptance_test.go](../internal/lab/acceptance_test.go)) | Deset vrsta lažnih ili ukradenih dozvola, tuđi sertifikati i konektor druge organizacije: odredište broji nula veza; pravi korisnik tačno jednu. |
| T02 | `TestT02DirectPathsAreClosedOrUnverified` (isti fajl) | Nivo 1 tek kad su IPv4, IPv6 i segment dokazano zatvoreni; otvorena putanja ili promena adrese vraća nivo 0; probe ne dodiruju servis. |
| T03 | `TestT03AmbiguousRequestsNeverReachTheApplication` ([gateway_test.go](../internal/gateway/gateway_test.go)) | 68 dvosmislenih zahteva: tačno jedan odgovor sa kodom, aplikacija nije pozvana, svako odbijanje zabeleženo. |
| T04 | `t04_profile_alone_keeps_a_taken_over_process_inside_its_own_application`, `t04_dedicated_users_close_another_applications_unix_socket` ([t04_takeover.rs](../agent/crates/stit-sandbox/tests/t04_takeover.rs)) | Fajl druge aplikacije, njen TCP i Unix soket i glavni ključ: `EACCES`; sadržaj fajlova nepromenjen. Test ne proverava trag van hosta; prenos dokaza pokriva `inventory_evidence_and_inactive_events_reach_the_control_plane`. |
| T05 | `TestT05ForeignDataNeverLeaves`, `TestT05PoolKeepsOrganisationsApart` ([business_test.go](../internal/lab/business_test.go)) | Tuđa porudžbina kroz keš, tri replike, pretragu i izveštaj: nijedno tuđe polje; kroz pool na PostgreSQL-u druga organizacija ne vidi nijedan red. |
| T06 | `TestT06OneGrantOneBindingResult` | Jedna dozvola, devet paralelnih pokušaja na tri replike: tačno jedan uspeh, ostalo `grant_uses_exhausted` ili `grant_replayed`. |
| T07 | `TestT07ApprovalIsBoundToWhatWasApproved` | Izmena iznosa, objekta, podnosioca, parametara ili namere posle odobrenja: `approval_mismatch`, nula izvršenih povraćaja. |
| T08 | `TestT08SharedCeilingsHoldForAThousandClients` | 1.000 klijenata: 30 izveštaja u minutu, dnevni plafon povraćaja tačno dostignut i ne prekoračen; opoziv radi usred opterećenja. |
| T09 | `TestT09RevokingAParentEndsEveryDescendant` | Opoziv roditeljskog zadatka zatvara tokove roditelja, deteta i unuka u roku od 10 s; nepovezan zadatak i vlasnikova sesija ostaju. |
| T10 | `TestT10ControlLinkLost`, `TestT10OldAndUnsignedPoliciesAreNotTaken` | Kritična sesija prestaje u roku lease-a; običan tok nastavlja; stari, izmenjen, nepotpisan i jednom potpisan paket se odbijaju i prijavljuju. |
| T11 | `TestT11PolicyThatCutsManagementDoesNotSpread` | Simulacija i objava odbijaju zaključavanje operatera; oštećen kandidat staje na jednoj od četiri instance; hitni pristup radi. |
| T12 | `TestT12RestoredConnectorDoesNoWorkUntilConfirmed`, `TestT12RestoredControlPlaneIssuesNothingUntilReconciled` | Vraćen konektor ne otvara ništa do potvrde; vraćena kontrolna ravan ne izdaje ništa do usklađivanja; opozvana dozvola ostaje opozvana. |
| T13 | `TestT13NoPrivilegedChangeWithoutARecord` ([t13_test.go](../internal/control/t13_test.go)), `TestT13NoBindingEffectWithoutARecord`, `a_full_event_queue_refuses_new_flows` ([tunnel.rs](../agent/crates/stit-connector/tests/tunnel.rs)) | Dok trag ne prima zapise, nijedna od trinaest privilegovanih promena ne prolazi; pun lokalni red zaustavlja obavezujuće operacije i nove tokove. |
| T14 | `TestT14InterruptedIssuanceYieldsOneLicense`, `TestT14OnlyAConfirmedPurchaseEarnsALicense`, `TestT14ReconciliationFinishesWithoutSigning` | Prekid u osam tačaka izdavanja: tačno jedna potpisana i jedna zabeležena licenca; neplaćena ili tuđa kupovina ne dobija licencu. |
| T15 | `TestT15ZoneOutageAccess`, `TestT15ZoneOutageKeepsConfirmedObligations` ([zone_test.go](../internal/lab/zone_test.go)) | Jedna od tri zone ugašena: nijedna proba ne pada, opoziv završava za manje od 10 s; 60 povraćaja potvrđeno i zabeleženo tačno jednom. |
| T16 | `TestT16NormalFlows` ([flows_test.go](../internal/lab/flows_test.go)) | Web, WebSocket, SSH, baza, zakazan posao i obračun prolaze kroz zaštitu; trajanja i važeća ograničenja se ispisuju. Scenario baze se preskače bez PostgreSQL-a na TCP-u. |

## 5. Poverljive komponente

Kompromitovanje sledećih komponenti ne pokriva nijedna kontrola iz poglavlja 3.

| Komponenta | Šta kompromitovanje znači |
|---|---|
| Ključ za potpis dozvola | Proizvoljne dozvole za svaki servis koji je u paketu. Konektor proverava da je pravilo iz dozvole (`pol`) na listi servisa, ali rezervisano ime `break-glass` uvek prolazi. Istim ključem se potpisuju i odobrenja operacija ([`approvals.go`](../internal/control/approvals.go)). |
| Ključ za objavu paketa zajedno sa ključem kosignera | Proizvoljna politika, uključujući odredišta i sandbox profile. Svaki ključ sam nije dovoljan. |
| Ključ za lease | Kritični servisi mogu da rade bez kontrolne ravni, u koracima od najviše 60 s po lease-u. |
| Ključ za obaveštenja o opozivu | Lažni opozivi (uskraćivanje usluge). Opoziv se ne može ukloniti: lista samo raste. |
| Ključ za kontrolne tačke revizije i nezavisno skladište | Prepravka traga u bazi ostaje neotkrivena samo ako napadač uz bazu drži i ovaj ključ ili skladište kontrolnih tačaka. |
| CA organizacije | Lažni identiteti svih uloga: konektor, relej, radno opterećenje, kontrolna ravan. |
| Posrednik operacija | Sve imenovane operacije nad svojim zapisima, bez dozvole. Ne može da potpiše licencu bez potvrde uplate. |
| Potpisnik licenci i evidencija uplata | Proizvoljne licence. |
| Provajder identiteta | Proizvoljni korisnici, uloge i organizacije u tokenima, uključujući tvrdnju o jakoj prijavi koja je uslov za registraciju uređaja. |
| Kernel hosta | Sandbox, inventar i dokazi sa tog hosta nemaju vrednost. |

Ključevi se čuvaju kao fajlovi sa modom 0600; fajl čitljiv drugima se odbija
([`internal/keys/keys.go`](../internal/keys/keys.go)). U kodu nema podrške za
HSM ili KMS.

## 6. Preostali rizici

1. **Odgovori preko legitimne sesije su kanal curenja.** Priznato u
   `internal/exposure/exposure.go` i u tabeli `residuals` istog fajla.
2. **Landlock pre ABI 9 ne posreduje pathname Unix sokete.** Priznato u
   zaglavlju `t04_takeover.rs` i u testu
   `pathname_unix_sockets_are_reported_truthfully`. Zatvara se namenskim
   korisnicima, što traži root pri pokretanju.
3. **Mrežna pravila Landlock-a postoje od ABI 4 i važe po portu.**
   `LANDLOCK_ABI_NET` u [`plan.rs`](../agent/crates/stit-sandbox/src/plan.rs).
   Na starijem kernelu profil koji ih zahteva se ne pokreće.
4. **Profili anomalija, nalazi i stanje učenja su u memoriji jedne replike.**
   Komentar uz `detectors` u
   [`internal/control/anomalies.go`](../internal/control/anomalies.go).
   Ograničenja i pravila su u bazi.
5. **Brojač upotreba dozvole u memoriji važi za jedan proces.** `MemoryReplay`
   u `internal/grant/grant.go`: tačan za jedan konektor; komponente u više
   primeraka moraju da dele konzistentno skladište. Konektor ga drži u
   memoriji, pa se dozvola sa `uses > 1` posle restarta konektora ili na
   drugom konektoru iste lokacije broji iznova.
6. **Plafon budžeta je garancija samo uz jednu konzistentnu knjigu.** Komentar
   paketa `budget`.
7. **Relej vidi bajtove i metapodatke toka.** Komentar paketa `relay`.
8. **Gateway završava TLS i ne proverava listu opoziva.** Videti 3.2 i 3.5.
9. **Lokalni red događaja konektora je u memoriji.** `events: VecDeque` u
   [`node.rs`](../agent/crates/stit-runtime/src/node.rs). Pad procesa gubi
   neposlate događaje; brojač je na disku, pa se gubitak vidi kao `audit.gap`.
   Šifrovan red na disku postoji samo u Go tačkama sprovođenja
   ([`internal/audit/queue.go`](../internal/audit/queue.go)).
10. **Rutinski događaji se odbacuju kad je red pun.** Odbacivanje se broji i
    prijavljuje poljem `eventsLostBefore`; sadržaj odbačenih događaja je
    izgubljen.
11. **Nema opoziva ključa izdavaoca kroz API.** Lista opoziva ima polje `keys`
    i verifikatori ga poštuju, ali nijedna ruta kontrolne ravni ga ne
    popunjava.
12. **Nema opoziva sertifikata.** Videti 3.6.
13. **Ključevi su fajlovi na disku.** Videti poglavlje 5.
14. **`internal/devidp` nije provajder identiteta za produkciju.** Komentar
    paketa: korisnici su statična lista, prijava je izbor korisnika.
15. **Vraćena baza ne zna šta je opozvano posle rezervne kopije.** Usklađivanje
    zato poništava sve ranije izdato za celu organizaciju (`tenant/*`); svi se
    prijavljuju ponovo. Videti [otkazi.md](otkazi.md#7-baza-vraćena-iz-starije-rezervne-kopije).
16. **Inventar i dokazi dolaze sa hosta koji se štiti.** Kontrolna ravan ih ne
    može proveriti ako je host preuzet; nezavisna je samo proba putanje spolja.
17. **Izlazni proxy nije deo nijednog binarnog fajla.** `internal/egress`
    uvozi samo sopstveni test. Kontrola izlaza postoji kao testirana
    biblioteka, ne kao komponenta koja se može pokrenuti.
18. **Spoljna proba putanje se ne pokreće sama.** `internal/pathprobe` koristi
    samo `TestT02DirectPathsAreClosedOrUnverified`. Dokaz o zatvorenoj putanji
    u radu zavisi od toga ko i kada pošalje rezultat probe.
19. **Opoziv do konektora stiže samo kroz sinhronizaciju.** `Relay.Broadcast`
    nema pozivaoca. Kontrolna ravan budi instance koje čekaju u dugom upitu
    (`TestRevocationWakesWaitingInstances`); kašnjenje opoziva je ograničeno
    sinhronizacijom, ne guranjem kroz relej. Konektor bez veze sa kontrolnom
    ravni saznaje za opoziv tek kad se veza vrati; za kritične servise to
    ograničava lease.
20. **Dozvola se troši pre povezivanja na odredište.** Konektor upiše
    upotrebu pre nego što pozove odredište, pa `destination_unreachable`
    košta jednu upotrebu
    ([`handler.rs`](../agent/crates/stit-connector/src/handler.rs)).
21. **Detekcija anomalija vidi samo odbijanja.** Kontrolna ravan detektoru
    šalje samo metriku `refused`. Zloupotreba koja ne izaziva odbijanja ne
    ostavlja nalaz.
