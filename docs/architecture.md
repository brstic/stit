# STIT — arhitektura kako je izgrađena

Ovaj dokument opisuje sistem kakav postoji u kodu. Tamo gde se kod razlikuje od
[tehničke specifikacije](status.md), opisan je kod, a razlika je navedena.
Formati i protokoli između procesa su u [contracts.md](contracts.md).
Administrativni API je u [api/openapi.yaml](../api/openapi.yaml). Odluke i
razlozi su u [adr/](adr/). Pretnje su u [model-pretnji.md](model-pretnji.md),
ponašanje pri otkazu u [otkazi.md](otkazi.md), stanje implementacije u
[status.md](status.md).

Rečnik: dozvola = grant, dokaz posedovanja ključa = proof, paket politika =
bundle, opoziv = revocation, organizacija = tenant, okruženje = environment,
tačka sprovođenja = enforcement point, revizijski trag = audit trail, objava =
release.
Reč „lease" ostaje na engleskom.

## 1. Osnovno pravilo

Odluka se donosi lokalno, na tački sprovođenja, iz poslednjeg potpisanog
paketa politika koji je ta tačka sama proverila. Kontrolna ravan nije na putu
podataka. Kad kontrolna ravan nije dostupna, postojeća pravila važe do isteka
paketa, a ništa novo se ne izdaje. Svaka tačka sprovođenja proverava dozvolu
sama, iz sopstvenog skladišta poverenja. Nijedna ne veruje da je prethodna
komponenta to već uradila.

## 2. Komponente

```mermaid
flowchart TD
    subgraph UPR[Upravljanje]
        UI[Konzola] --> API[Kontrolna ravan]
        CLI[CLI stit] --> API
        API --> PG[(PostgreSQL)]
        API -->|paket na supotpis| SIG[Potpisnik]
    end
    subgraph PRIV[Privatni pristup]
        K["Klijent: CLI ili biblioteka"] -->|TLS 1.3, CONNECT| R1[Relej zona A]
        K -.-> R2[Relej zona B]
        C[Konektor] -->|izlazna mTLS veza, HTTP/2| R1
        C -->|izlazna mTLS veza, HTTP/2| R2
        C --> S[Privatni TCP servis]
    end
    subgraph JAV[Javni HTTP]
        J[Javni klijent] --> G[Gateway]
        G --> A[Aplikacija u sandbox-u]
        A -->|dozvola + dokaz| B[Posrednik operacija]
        B --> PG2[(Podaci posrednika)]
        B --> LS[Potpisnik licenci]
    end
    HA[Host agent] --> SB[Pokretač sandbox-a]
    C -.->|sync, mTLS| API
    HA -.->|sync, mTLS| API
    G -.->|sync, mTLS| API
    B -.->|sync, mTLS| API
    A -.->|authorize, mTLS| API
```

Isprekidane linije su kontrolni kanal. Pune linije su put podataka.

| Komponenta | Uloga | Jezik | Kod |
|---|---|---|---|
| Kontrolna ravan | Registar revizija politika, odobrenja i objava. Postepeno uvođenje potpisanih paketa. Sesije, delegirani zadaci, opoziv. Pregled izloženosti. Revizijski trag (audit). Izdaje dozvole, lease i obaveštenja o opozivu. | Go | [internal/control](../internal/control), [cmd/stit-control](../cmd/stit-control) |
| Potpisnik (kosigner) | Drugi, nezavisni potpis paketa. Sam ponovo kompajlira odobreni izvor politike i poredi ga sa sadržajem paketa. Pamti šta je potpisao. | Go | [internal/signer](../internal/signer), [cmd/stit-signer](../cmd/stit-signer) |
| Relej | Mesto susreta. Konektori se javljaju njemu. Klijenti traže servis po imenu. Relej ne drži politiku ni adrese odredišta. | Go | [internal/relay](../internal/relay), [cmd/stit-relay](../cmd/stit-relay) |
| Konektor | Jedino mesto koje zna adresu privatnog servisa. Donosi obavezujuću odluku o toku. | Rust | [stit-connector](../agent/crates/stit-connector), [stit-runtime](../agent/crates/stit-runtime), [stit-core](../agent/crates/stit-core) |
| Host agent | Inventar hosta samo čitanjem. Pokreće probe izolacije i šalje dokaze. | Rust | [stit-agent](../agent/crates/stit-agent) |
| Pokretač sandbox-a | Primenjuje profil na proces: uid/gid, okruženje, rlimit, `no_new_privs`, Landlock, seccomp, pa `execve`. Ne startuje ako obavezan mehanizam nedostaje. | Rust | [stit-sandbox](../agent/crates/stit-sandbox); profil generiše [internal/sandbox](../internal/sandbox) |
| Gateway | Javni HTTP ulaz. Stroga provera HTTP/1.1 zaglavlja i okvira, ruta, identitet, budžet, pa aplikacija. | Go | [internal/gateway](../internal/gateway), [cmd/stit-gateway](../cmd/stit-gateway) |
| Posrednik operacija | Drži ono što aplikacija ne sme: pristup podacima, evidenciju uplata, put do potpisnika licenci. Izvršava samo imenovane operacije nad jednim objektom. | Go | [internal/broker](../internal/broker), [cmd/stit-broker](../cmd/stit-broker) |
| Potpisnik licenci | Drži ključ za licence. Sam gradi sadržaj licence iz potvrde uplate. Jedan zapis po organizaciji, stavci kupovine i pravu. | Go | [internal/broker/licsigner.go](../internal/broker/licsigner.go), [cmd/stit-license-signer](../cmd/stit-license-signer) |
| Izlazni proxy | HTTP proxy za veze koje aplikacija sama otvara. Sam razrešava imena i proverava svaku adresu. | Go | [internal/egress](../internal/egress), [internal/netguard](../internal/netguard). Program [`cmd/stit-egress`](../cmd/stit-egress): zajednički (mTLS, workload iz sertifikata) ili kao sidecar jednog workload-a na loopback-u. |
| Konzola | Veb interfejs nad administrativnim API-jem. | TypeScript, Vue | [ui/](../ui) |
| CLI | `stit`: CA i ključevi, prijava, ključ uređaja, politike, odobrenja, `connect`, sesije, opoziv, instance, audit. Opcije: `stit --help`. | Go | [internal/cli](../internal/cli), [cmd/stit](../cmd/stit); klijentska biblioteka [internal/tunnel](../internal/tunnel) |

Zajednički delovi:

| Deo | Kod |
|---|---|
| Model politika, parser, validacija | [internal/policy](../internal/policy) |
| Kompajler politike u sadržaj paketa | [internal/compile](../internal/compile) |
| Mašina odluka | [internal/decision](../internal/decision) |
| Budžeti kao atomske rezervacije | [internal/budget](../internal/budget) |
| Dozvola i dokaz | [internal/grant](../internal/grant), [stit-core/src/grant.rs](../agent/crates/stit-core/src/grant.rs) |
| Paket i DSSE koverta | [internal/bundle](../internal/bundle), [internal/dsse](../internal/dsse), [stit-core/src/bundle.rs](../agent/crates/stit-core/src/bundle.rs) |
| Opoziv, lease | [internal/revocation](../internal/revocation), [internal/lease](../internal/lease) |
| Zajedničko ponašanje Go tačaka sprovođenja | [internal/enforce](../internal/enforce) |
| Identitet servisa (X.509, SPIFFE URI) | [internal/identity](../internal/identity) |
| Prijava korisnika (OIDC) | [internal/authn](../internal/authn); razvojni IdP [internal/devidp](../internal/devidp) |
| Skladište | [internal/store](../internal/store) |
| Audit: kontrolne tačke, lokalni red | [internal/audit](../internal/audit) |
| Simulacija, izloženost, anomalije | [internal/simulate](../internal/simulate), [internal/exposure](../internal/exposure), [internal/anomaly](../internal/anomaly) |
| Provera direktnog puta | [internal/pathprobe](../internal/pathprobe). Biblioteka; koristi je samo test T02. |
| Laboratorija na loopback-u | [internal/lab](../internal/lab). Na njoj rade testovi prihvatanja. |

Kontrolna ravan ima dva odvojena HTTP interfejsa. Administrativni API prima
bearer token korisnika. API instanci zahteva mTLS i prima konektore, agente,
gateway, posrednike i aplikacije (`/agent/v1/sync`,
`/v1/operations/{name}/authorize`, `/v1/delegations/{id}/children`,
`/v1/delegations/{id}/sessions`).

## 3. Granice poverenja

```mermaid
flowchart LR
    subgraph D1[Domen kontrolne ravni]
        CP[Kontrolna ravan<br/>ključevi: grant, lease, revocation, bundle, audit]
        DB[(PostgreSQL)]
    end
    subgraph D2[Domen potpisnika]
        SG[Potpisnik<br/>ključ: cosign<br/>pinovani ključevi odobravalaca]
    end
    subgraph D3[Zona releja]
        RL[Relej<br/>bez politike, bez adresa]
    end
    subgraph D4[Privatna lokacija]
        CN[Konektor<br/>pinovani javni ključevi]
        SV[Servis]
    end
    subgraph D5[Host aplikacije]
        AP[Aplikacija<br/>može biti preuzeta]
    end
    subgraph D6[Domen posrednika]
        BR[Posrednik]
        LS[Potpisnik licenci<br/>ključ: entitle]
    end
    CP -- paket sa 1 potpisom --> SG
    SG -- paket sa 2 potpisa --> CP
    CP -. sync .-> CN
    RL == tok ==> CN
    CN --> SV
    AP -- dozvola vezana za ključ aplikacije --> BR
    BR --> LS
```

| Granica | Šta je štiti |
|---|---|
| Kontrolna ravan ↔ tačke sprovođenja | Paket važi samo sa dva potpisa: ključ objave kontrolne ravni i ključ potpisnika (prag jednak broju pinovanih ključeva, [internal/keys](../internal/keys)). Preuzeta kontrolna ravan sama ne može da razdeli politiku. |
| Kontrolna ravan ↔ potpisnik | Potpisnik traži da sadržaj bude tačno ono što odobreni izvor daje pri kompajliranju, da odobrenja potpišu osobe različite od autora ključevima pinovanim kod njega, da revizija raste i da lista opoziva ne opada. |
| Relej ↔ konektor | Relej vidi bajtove tokova koji kroz njega prolaze. Ne može da otvori tok: za to treba dozvola vezana za ključ koji relej nikad ne vidi. Zato unutrašnji TLS ili SSH treba da se završi na servisu. |
| Klijent ↔ odredište | Klijent nikad ne šalje adresu. Adresa je u potpisanom paketu konektora. |
| Aplikacija ↔ podaci | Aplikacija ne drži pristup bazi ni ključ. Posrednik sam nalazi objekat u svojoj evidenciji i odlučuje nad njim. |
| Posrednik ↔ potpisnik licenci | Potpisnik ne prima uputstvo šta da potpiše. Gradi pravo iz potvrde uplate koju je potpisala evidencija uplata. |
| Organizacija ↔ organizacija | `tenant_id` u svakom redu i RLS u PostgreSQL-u; identitet servisa nosi organizaciju u sertifikatu. |
| Baza ↔ audit | Lanac heševa dokazuje samo unutrašnju doslednost. Potpisane kontrolne tačke u nezavisnom skladištu (`audit.Anchor`) otkrivaju prepisivanje i skraćivanje. |

Svaka namena ima svoj ključ: `grant`, `lease`, `revocation`, `bundle`,
`cosign`, `audit`, `entitle`. Ključevi su Ed25519 i čuvaju se kao fajlovi sa
dozvolom 0600; fajl koji drugi mogu da čitaju se odbija. Podrške za HSM ili KMS
nema u kodu.

Identitet servisa je X.509 sertifikat organizacionog CA sa SPIFFE URI-jem u
SAN polju. Strane proveravaju lanac do pinovanog CA i URI, a ne ime hosta. TLS
je isključivo 1.3 između komponenti.

## 4. Tok: privatni servis kroz obrnuti tunel

```mermaid
sequenceDiagram
    participant K as Klijent
    participant CP as Kontrolna ravan
    participant R as Relej
    participant C as Konektor
    participant S as Servis
    C->>R: TLS 1.3, ALPN stit-tunnel/1, sertifikat konektora
    Note over C,R: uloge se obrću: konektor je HTTP/2 server
    R->>C: GET /stit/v1/hello
    C-->>R: stanje i servisi
    K->>CP: POST /v1/sessions (token, Stit-Proof ključem uređaja)
    CP->>CP: odluka: identitet, zabrane, okruženje, pravilo, uslovi, budžet
    CP-->>K: dozvola (aud connector:lokacija, cnf.jkt, pol, sid)
    K->>R: CONNECT servis:443 + Stit-Grant + Stit-Proof
    R->>R: pregled dozvole i dokaza bez potrošnje
    R->>C: CONNECT + stit-service, stit-grant, stit-proof, stit-flow
    C->>C: paket, servis, lease, dozvola, pravilo, dokaz, upotreba, limit tokova
    C->>S: TCP ka odredištu iz paketa
    C-->>R: 200
    R-->>K: 200 Connection Established
    K->>S: bajtovi u oba smera
    CP-->>C: opoziv kroz sync
    C->>C: zatvara tok (grant_revoked)
```

1. Konektor poziva svaki podešeni relej. Ništa ne sluša na strani privatne
   mreže. Posle TLS rukovanja konektor postaje HTTP/2 server na toj vezi.
   Ponovno povezivanje ide sa eksponencijalnim čekanjem od 0,5 s do 30 s.
2. Korisnik se prijavljuje preko OIDC-a. Ključ uređaja se registruje uz jaku i
   svežu prijavu (`POST /v1/devices`).
3. `POST /v1/sessions` vraća dozvolu za jedan servis i jednu lokaciju, vezanu
   za ključ uređaja. Dozvola nosi ime pravila pristupa (`pol`).
4. Klijent otvara TLS vezu ka releju i šalje `CONNECT <servis>:443` preko
   HTTP/1.1. Jedna TLS veza nosi jedan tok. Biblioteka
   [`tunnel.Pool`](../internal/tunnel/pool.go) ide redom kroz zone kad je
   razlog odbijanja stanje jednog releja ili konektora; odluku ne ponavlja.
5. Relej proverava potpis, rok, publiku i dokaz, ali ništa ne troši. Bira
   konektor iste organizacije, okruženja i lokacije.
6. Konektor radi sve provere ponovo i troši dokaz i jednu upotrebu dozvole.
   Tek tada otvara TCP vezu ka odredištu iz paketa. Redosled provera i kodovi
   razloga su u [contracts.md §6.2](contracts.md#62-reverse-tunnel-connector--relay).
7. Tok se zatvara kad istekne dozvola, kad se opozove dozvola, sesija, roditelj,
   ključ ili subjekat, kad kritičan servis izgubi lease, kad istekne paket, kad
   novi paket povuče pravilo ili promeni odredište, ili posle perioda bez
   saobraćaja. Konektor nikad ne ponavlja aplikativne bajtove.

Odstupanje od specifikacije §3.1: klijent ka releju koristi HTTP/1.1 CONNECT
preko TLS 1.3 bez klijentskog sertifikata, a ne HTTP/2 sa mTLS. HTTP/2 i mTLS
su između releja i konektora. Identitet klijenta nosi dozvola sa dokazom
posedovanja ključa.

Testovi: `TestPrivatePathEndToEnd`, `TestT01NoIdentityNoConnection`,
`TestT16NormalFlows` u [internal/lab](../internal/lab);
[stit-connector/tests/tunnel.rs](../agent/crates/stit-connector/tests/tunnel.rs).

## 5. Tok: javni HTTP kroz gateway

Redosled obrade jednog zahteva u [internal/gateway/gateway.go](../internal/gateway/gateway.go):

1. Zaglavlje mora biti nedvosmislen HTTP/1.1. Inače odbijanje i zatvaranje
   veze.
2. Putanja mora imati jedno čitanje. Inače odbijanje.
3. Mora postojati aktivna, potvrđena politika. Inače `503 policy_unavailable`.
4. Ako je token prisutan, mora biti ispravan. Inače `401 invalid_token`.
5. Odluka o ruti: host, metoda, putanja, identitet, zabrane, budžet. Odbijanje
   nosi kod razloga odluke.
6. Ako je politika istekla, služi se samo javni statički sadržaj.
7. Dozvoljen zahtev ide po vrsti rute: proxy ka aplikaciji, statički sadržaj,
   upload u karantin ili WebSocket sa ograničenjima.


- [`gateway.Listener`](../internal/gateway/strict.go) proverava svako zaglavlje
  zahteva pre nego što ga HTTP parser vidi i sam određuje granice tela: tačan
  `Content-Length` ili delovi bez ekstenzija i bez trailer-a. Bajtovi posle
  tela su novo zaglavlje i proveravaju se ponovo.
- Gateway zahtev parsira jednom i zatim piše nov zahtev za backend. Backend
  vidi tačno metodu, putanju i telo za koje je odluka doneta. Interne
  identitetske header-e stvara samo gateway.
- Prisutan a neispravan token se nikad ne spušta na anonimni zahtev.
- Adresa backend-a dolazi iz konfiguracije, nikad iz zahteva.
- Kad je paket istekao, služi se samo ruta označena kao javni statički
  sadržaj. Ništa se ne prosleđuje na origin.

Odstupanje od specifikacije §3.1: gateway je sopstveni Go proces, a ne Envoy sa
ext_authz i xDS.

Testovi: `TestT03AmbiguousRequestsNeverReachTheApplication`,
`TestBackendSeesExactlyWhatWasDecided`,
`TestIdentityHeadersAreCreatedOnlyByTheGateway`,
`TestPipelinedRequestsAreEachChecked`, `TestStaticContentAndExpiredPolicy` u
[internal/gateway/gateway_test.go](../internal/gateway/gateway_test.go).

## 6. Tok: operacija kroz posrednika, sa odobrenjem

```mermaid
sequenceDiagram
    participant W as Aplikacija
    participant CP as Kontrolna ravan
    participant O as Odobravalac
    participant B as Posrednik
    participant D as Evidencija posrednika
    W->>CP: POST /v1/operations/order.refund/authorize<br/>(mTLS, token korisnika, objekat, params, amount, intent, jwk)
    CP->>CP: odluka bez objekta: identitet, zabrane, okruženje, pravilo
    CP-->>W: dozvola (res, phash, amt, intent, pol, cnf.jkt)
    W->>B: POST /v1/operations/order.refund + Stit-Grant + Stit-Proof
    B->>B: dozvola, dokaz, upotreba u zajedničkom skladištu
    B->>D: učitaj objekat po ID-u iz dozvole
    B->>B: odluka nad objektom: vlasništvo, uslovi, iznos, budžeti
    B-->>W: 403 approval_required
    O->>CP: POST /v1/operations/order.refund/approvals<br/>(jaka sveža prijava, Stit-Proof, tačan objekat, iznos, intent)
    CP-->>O: odobrenje (stit-approval+jwt)
    W->>CP: authorize ponovo, isti intent
    CP-->>W: nova dozvola
    W->>B: operacija + approval
    B->>B: odobrenje pokriva tačno ovu operaciju, jednokratno
    B->>B: zapis u lokalni red pre efekta
    B->>D: efekat, zapis u tragu i outbox u jednoj transakciji
    B-->>W: rezultat ograničen na polja pravila
    W->>B: isti intent ponovo (odgovor izgubljen)
    B-->>W: zabeleženi ishod, replayed: true
```

- Izdavalac odlučuje sve što se može odlučiti bez objekta. Posrednik odlučuje
  nad samim objektom, koji sam nalazi u svojoj evidenciji.
- Dozvola vezuje operaciju, objekat, heš kanonskih parametara, iznos i nameru.
  Posrednik traži da parametri i iznos zahteva budu jednaki onima u dozvoli.
- Odobrenje važi samo ako se svako polje poklapa: publika, organizacija,
  okruženje, aplikacija, operacija, objekat, parametri, iznos, namera,
  podnosilac. Odobravalac nije podnosilac. Jedno odobrenje, jedno izvršenje.
- Obavezujući efekat se beleži pre nego što se desi. Ako zapis ne može da se
  sačuva, efekta nema (`audit_unavailable`).
- Ponovljen zahtev sa istom namerom, iznosom i subjektom dobija zabeleženi
  ishod. Ništa se ne proverava, ne naplaćuje i ne ponavlja.
- Licenca: rezervacija jedinstvena po stavci kupovine i pravu, potpisnik se
  pita po stabilnom ID-u, ishod se upisuje zajedno sa stanjem kupovine. Kad je
  ishod potpisnika nepoznat, izdavanje ostaje rezervisano i čeka usklađivanje.

Detalji i kodovi razloga: [contracts.md §11](contracts.md#11-operation-broker).
Testovi: `TestT05ForeignDataNeverLeaves`, `TestT06OneGrantOneBindingResult`,
`TestT07ApprovalIsBoundToWhatWasApproved`,
`TestT14InterruptedIssuanceYieldsOneLicense`,
`TestT15ZoneOutageKeepsConfirmedObligations` u
[internal/lab](../internal/lab).

## 7. Mašina odluka

[internal/decision](../internal/decision) je sopstvena, deterministička mašina.
Nema OPA ni Rego ([ADR 0001](adr/0001-native-decision-engine.md)). Redosled
faza je fiksan:

1. identitet — verifikovan identitet ove organizacije
2. obavezne zabrane — eksplicitna zabrana ima prednost
3. okruženje — politika važi i odnosi se na ovo okruženje
4. servis — postoji pravilo za ovog pozivaoca, servis i operaciju
5. objekat — pozivalac sme da dira baš ovaj objekat
6. kvota — ima budžeta (atomska rezervacija)

Bez pravila koje dozvoljava, zahtev se odbija. Svaka odluka nosi trag faza.
Posle isteka paketa (`notAfter`) mašina odbija sve (`policy_expired`).

Vrste dokumenata politike: `Service`, `Workload`, `AccessPolicy`,
`OperationPolicy`, `RoutePolicy`, `EgressPolicy`, `MandatoryDeny`
([internal/policy/types.go](../internal/policy/types.go)). Go tačke sprovođenja
dobijaju izvor politike u paketu i kompajliraju ga istim kodom, pa ne mogu da
se raziđu. Rust agenti dobijaju već pripremljene odeljke (`services`,
`workloads`) i ne nose kompajler.

## 8. Životni ciklus politike

```mermaid
stateDiagram-v2
    state "Nacrt" as Nacrt
    state "Predložena" as Predlozena
    state "Odobrena" as Odobrena
    state "Uvođenje" as Uvodjenje
    state "Aktivna" as Aktivna
    state "Zaustavljena" as Zaustavljena
    [*] --> Nacrt: PUT /v1/drafts uz If-Match
    Nacrt --> Nacrt: POST /v1/policies/validate
    Nacrt --> Predlozena: POST /v1/policies, vlasnik servisa
    Predlozena --> Predlozena: POST /v1/simulations
    Predlozena --> Odobrena: odobrenje tačnog heša, druga osoba
    Odobrena --> Uvodjenje: POST /v1/releases, operater
    Uvodjenje --> Uvodjenje: sledeća faza, 5 pa 25 pa 100 procenata
    Uvodjenje --> Aktivna: sve ciljane instance potvrdile
    Uvodjenje --> Zaustavljena: instanca odbila paket ili ućutala, ili operater
    Zaustavljena --> Predlozena: prethodna politika se vraća kao nov potpisan paket
    Aktivna --> [*]
```

1. **Nacrt.** Radna kopija po okruženju. Izmena traži `If-Match`; zastarela
   verzija daje 412.
2. **Validacija.** Parser i kompajler odbijaju nepoznata polja, konflikte i
   zabranjene privilegije. Ništa se ne čuva.
3. **Revizija.** `POST /v1/policies` čuva nepromenljivu reviziju. Heš se računa
   nad kanonskim kompajliranim dokumentima, pa izmena formata ne pravi novu
   reviziju. Revizija sama ne daje ništa.
4. **Simulacija.** Kandidat i aktivna politika se izvršavaju nad zabeleženim
   odlukama iz revizijskog traga. Izveštaj broji nove dozvole i zabrane i proverava
   invarijante upravljanja.
5. **Odobrenje.** Bezbednosni pregled, uz jaku i svežu prijavu, odobrava tačan
   heš. Autor ne može da odobri svoju reviziju: to odbijaju API
   (`self_approval`) i okidač u bazi. Odobrenje može nositi potpis ključem
   uređaja; taj potpis proverava potpisnik.
6. **Objava.** Operater pokreće objavu odobrene revizije. Objava se odbija ako
   nema nezavisnog odobrenja, ako je druga objava u toku, ako `expectedStable`
   ne odgovara (412) ili ako revizija uklanja pristup proglašen neophodnim za
   upravljanje (`release_breaks_management`).
7. **Paket.** Za svaku instancu kontrolna ravan pravi manifest sa rastućom
   revizijom po cilju, rokom (podrazumevano 15 min) i tekućom listom opoziva,
   potpisuje ga i traži drugi potpis. Bez drugog potpisa ništa se ne šalje
   ([ADR 0002](adr/0002-dsse-bundles-threshold-signatures.md)).
8. **Uvođenje.** Kandidat prvo dobija deo instanci. Faza napreduje kad svaka
   ciljana instanca potvrdi kandidata heš-om koji stvarno radi i kad prođe
   vreme zadržavanja.
9. **Zaustavljanje.** Objava staje kad instanca odbije paket (i onaj koji ne
   može ni da pročita), kad instanca koja je dobila kandidata prestane da se
   javlja duže od 45 s, ili na zahtev operatera. Instance koje su dobile
   kandidata dobijaju prethodnu politiku kao nov potpisan paket sa većom
   revizijom i tekućom listom opoziva. Povratak nikad ne vraća opozvano.

Instanca aktivira paket atomski: privremeni fajl, `fsync`, `rename`. Posle
svakog pokušaja šalje potvrdu sa stvarnim hešom ili razlogom odbijanja.

Testovi: `TestPolicyLifecycle`, `TestStagedRolloutHaltsOnRejection`,
`TestRolloutHaltsWhenCanaryGoesSilent`,
`TestReleaseThatBreaksManagementIsRefused` u
[internal/control/control_test.go](../internal/control/control_test.go);
`TestT11PolicyThatCutsManagementDoesNotSpread`,
`TestT10OldAndUnsignedPoliciesAreNotTaken` u
[internal/lab/acceptance_test.go](../internal/lab/acceptance_test.go);
`TestCosignRefusals` u [internal/signer](../internal/signer).

## 9. Opoziv i lease

**Opoziv** je skup koji samo raste: dozvole, sesije, ključevi izdavaoca i
subjekti sa trenutkom preseka. Svaka izmena dobija sledeću epohu. Skup putuje
dvama putevima: u svakom paketu i kao potpisano obaveštenje u odgovoru na
sync. Obaveštenje potpisuje jedan ključ, jer može samo da oduzme pristup.
Instanca nikad ne uklanja unos i odbija paket sa nižom epohom od one koju drži.
Opoziv budi sve instance koje čekaju u dugom sync pozivu. Opoziv je završen kad
ga svaka instanca potvrdi (`GET /v1/revocations`).

**Lease** je kratkotrajan dokaz da je instanca u kontaktu sa kontrolnom ravni.
Kritičan servis se služi samo dok instanca drži važeći lease i dok njena epoha
opoziva nije iza epohe iz lease-a. Najduži život lease-a je 60 s. To proverava
i onaj ko izdaje i onaj ko prima, u Go-u i u Rust-u
([ADR 0005](adr/0005-lease-for-critical-services.md)). Kad se kontrolni kanal
prekine, a transport i dalje radi, kritični tokovi se zatvaraju u roku života
lease-a. Obični servisi rade na poslednjem paketu do njegovog isteka.

**Posle restarta** instanca ne otvara ništa novo dok kontrolna ravan ne odgovori
jednom u tom životu procesa (`state_unconfirmed`). Stanje sa diska može biti
vraćena rezervna kopija, starija od opoziva koji je instanca nekad znala.

**Posle vraćanja baze** kontrolna ravan primećuje da instanca prijavljuje višu
epohu od one u bazi. Okruženje postaje neusaglašeno i novi pristup se ne
izdaje (`state_inconsistent`) dok operater ne uradi usklađivanje. Usklađivanje
poništava sve izdato do tog trenutka za celu organizaciju i pomera epohu iznad
najviše prijavljene ([ADR 0008](adr/0008-revocation-epochs-and-recovery.md)).

Testovi: `TestT09RevokingAParentEndsEveryDescendant`, `TestT10ControlLinkLost`,
`TestT12RestoredConnectorDoesNoWorkUntilConfirmed`,
`TestT12RestoredControlPlaneIssuesNothingUntilReconciled` u
[internal/lab/acceptance_test.go](../internal/lab/acceptance_test.go).

## 10. Izolacija procesa i dokazi

Politika `Workload` opisuje dozvoljene fajlove, portove, limite i zabranjene
sistemske pozive. Kontrolna ravan iz nje pravi profil
([internal/sandbox](../internal/sandbox)) i šalje ga host agentu u paketu.
`stit-sandbox run` primenjuje profil pa pokreće aplikaciju. Ako mehanizam iz
`require` nije dostupan na tom kernelu, aplikacija se ne pokreće i izlazni kod
je 78. Slabiji profil se nikad ne primenjuje prećutno.

`stit-sandbox probe` primenjuje profil na sebe i zatim pokušava zabranjene
radnje iznutra. Host agent rezultat šalje kao dokaz. Dokaz važi samo za heš
politike i digest image-a na kojima je prikupljen.

Isti paket [internal/sandbox](../internal/sandbox) generiše i systemd drop-in,
nftables pravila i Kubernetes NetworkPolicy kao tekst. U kodu ih ništa ne
primenjuje.

Pregled izloženosti ([internal/exposure](../internal/exposure)) računa se iz
odobrene politike, inventara i dokaza. Ne napada mrežu. Nivo zaštite servisa
(0–4) raste samo kad svaki zahtev tog i nižih nivoa ima važeći dokaz. Put koji
niko nije proverio ostaje „nepoznato".

Testovi: `t04_profile_alone_keeps_a_taken_over_process_inside_its_own_application`,
`t04_dedicated_users_close_another_applications_unix_socket` u
[stit-sandbox/tests/t04_takeover.rs](../agent/crates/stit-sandbox/tests/t04_takeover.rs);
`TestCoverageLevels` u [internal/exposure](../internal/exposure);
`TestT02DirectPathsAreClosedOrUnverified` u
[internal/lab/acceptance_test.go](../internal/lab/acceptance_test.go).

## 11. Model podataka i izolacija organizacija

Šema je u [internal/store/migrations/0001_init.sql](../internal/store/migrations/0001_init.sql).

| Tabela | Sadržaj | Pravilo |
|---|---|---|
| `tenants` | organizacije | |
| `documents` | verzionisani JSON dokumenti po vrsti | optimistička provera verzije pri upisu |
| `policy_revisions` | nepromenljive revizije politike | `UPDATE` i `DELETE` odbija okidač; jedinstven heš po okruženju |
| `approvals` | odobrenja tačnog heša | složeni strani ključ ka reviziji; okidač odbija autora kao odobravaoca; samo dodavanje |
| `revocation_epochs`, `revocations` | epoha i unosi opoziva | `DELETE` odbija okidač; presek subjekta se pomera samo unapred |
| `audit_heads`, `audit_events` | glava i događaji revizijskog traga | samo dodavanje; redni broj bez rupa po organizaciji |
| `outbox` | poruke za druge sisteme | upis u istoj transakciji sa promenom |
| `idempotency_keys` | zapamćeni odgovori po ključu | ključ vezan za organizaciju, subjekta i metodu |
| `budget_windows` | potrošnja budžeta po prozoru | atomska rezervacija preko svih budžeta zahteva |
| `replay_uses` | jednokratne upotrebe dozvola, dokaza i odobrenja | prva zabeležena granica važi |

Vrste dokumenata u tabeli `documents`: nacrt, pravila upravljanja, stanje
uvođenja, objava, instanca, izdat paket, brojač revizija, uređaj, sesija,
delegacija, dokaz, nalaz, incident, potpis odobrenja, zamrznut servis, stanje
oporavka, ograničenje i pravila anomalija. Posrednici u isto skladište upisuju
svoje vrste: porudžbina, povraćaj, stavka knjige, kupovina, uplata, izdavanje,
licenca, opoziv licence. Potpisnik licenci upisuje vrstu „pravo" (`entitlement`).

**Izolacija organizacija.** Svaka tabela sa podacima kupca ima `tenant_id` i
politiku RLS vezanu za podešavanje transakcije `stit.tenant`. `FORCE ROW LEVEL
SECURITY` čini da politika važi i za vlasnika tabele. Aplikacija u svakoj
transakciji prelazi na ulogu `stit_app` bez prava zaobilaženja RLS. Upit koji
zaboravi `WHERE` i dalje ne prelazi granicu. Outbox se čita preko dve
`SECURITY DEFINER` funkcije, a ne ulogom koja zaobilazi RLS. `budget_windows`
i `replay_uses` nemaju `tenant_id`: ključevi već sadrže organizaciju i tabele
drže brojače, ne podatke kupca.

**Revizijski trag.** Svaki događaj nosi `seq`, `prevHash` i `hash` nad kanonskim
oblikom svih polja. Događaji instanci ulaze u isti lanac sa rednim brojem
izvora, pa je rupa vidljiva (`audit.gap`). `GET /v1/audit/verify` proverava
lanac i kontrolne tačke. Kontrolna tačka je DSSE koverta potpisana ključem
`audit` i dodata u nezavisno skladište.

**Outbox.** Promena, njen zapis u revizijskom tragu i poruka za drugi sistem nastaju u
istoj transakciji ili ne nastaju.

**Idempotentnost API-ja.** `Idempotency-Key` je vezan za organizaciju,
subjekta i metodu. Isti ključ sa istim zahtevom vraća zapamćen odgovor. Isti
ključ sa drugim zahtevom daje 409. Pamte se samo određeni ishodi; posle 5xx
zahtev sme da se ponovi.

Postoje dve implementacije skladišta: memorijska (testovi, laboratorija) i
PostgreSQL. Obe prolaze isti skup testova.

Testovi: `TestRowLevelSecurity`, `TestTenantContextDoesNotLeakThroughPool`,
`TestAppendOnly` u [internal/store/postgres_test.go](../internal/store/postgres_test.go);
`TestAuditChain`, `TestOutbox`, `TestIdempotency`, `TestRevocationsOnlyGrow` u
[internal/store/store_test.go](../internal/store/store_test.go);
`TestCheckpointsDetectRewriteAndTruncation` u [internal/audit](../internal/audit);
`TestOrganisationsAreIsolated` u [internal/control/control_test.go](../internal/control/control_test.go).
Više: [ADR 0006](adr/0006-postgresql-rls-audit-chain-outbox.md).

## 12. Anomalije

Detekcija je deterministička: pragovi po minutu i odstupanje od profila istog
identiteta. Jedina automatska reakcija je vremenski ograničeno smanjenje
budžeta jednog identiteta ili jednog procesa: najduže 60 minuta, nikad ispod
10 %. Šire mere nemaju putanju u kodu. Učenje staje dok je incident otvoren.
Izmena pravila je predlog dok je druga osoba ne potvrdi. Kontrolna ravan
trenutno hrani detektor jednom metrikom: brojem odbijanja. Profili žive u
memoriji jedne replike ([ADR 0010](adr/0010-deterministic-anomaly-detection.md)).

## 13. Raspoređivanje

Primeri konfiguracije, Docker, Compose, Kubernetes manifesti i systemd jedinice
su u [deploy/](../deploy). Opcije binarnih fajlova: `<binarni> --help`.
Laboratorija ([internal/lab](../internal/lab)) podiže kontrolnu ravan sa
potpisnikom, releje u dve zone, prave procese konektora i zamenska odredišta na
loopback-u.
