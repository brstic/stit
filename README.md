<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/img/logo-wordmark-dark.svg">
    <img src="docs/img/logo-wordmark.svg" alt="STIT" width="320">
  </picture>
</p>

<p align="center">
  <b>Zaštita aplikacija, servera i mrežnih servisa koja pretpostavlja da je napadač već preuzeo aplikaciju.</b>
</p>

<p align="center">
  <a href="https://github.com/brstic/stit/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/brstic/stit/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Go" src="https://img.shields.io/badge/Go-kontrolna%20ravan-2B50D8">
  <img alt="Rust" src="https://img.shields.io/badge/Rust-konektor%20%C2%B7%20sandbox-2B50D8">
  <img alt="Vue" src="https://img.shields.io/badge/Vue-konzola-2B50D8">
  <img alt="T01–T16" src="https://img.shields.io/badge/prijemni%20testovi-T01%E2%80%93T16-1F7A4D">
</p>

---

STIT stoji između ljudi, programa i servisa jedne organizacije. Nijedna veza ne
postoji dok je ne odobri potpisana politika, nijedna dozvola ne traje duže nego
što mora, a svaka poslovna radnja koja nešto menja ima jedan ishod i jedan
zapis. Ako napadač preuzme proces aplikacije, dobija samo ono što je taj proces
u tom trenutku smeo — ne tuđe fajlove, ne glavni ključ, ne nove izlazne veze,
ne tuđe podatke kroz zajednički keš.

<p align="center">
  <img src="docs/img/screens/home.png" alt="Konzola: pregled organizacije" width="900">
</p>

## Sadržaj

- [Šta radi](#šta-radi)
- [Kako je sastavljen](#kako-je-sastavljen)
- [Prijemni kriterijumi T01–T16](#prijemni-kriterijumi-t01t16)
- [Izmereno](#izmereno)
- [Konzola](#konzola)
- [Brzi početak](#brzi-početak)
- [Repozitorijum](#repozitorijum)
- [Šta nije urađeno](#šta-nije-urađeno)
- [Dokumentacija](#dokumentacija)

## Šta radi

| | |
|---|---|
| **Privatni servisi bez otvorenih portova** | Konektor u privatnoj mreži sam otvara vezu ka relejima. Baza i SSH nemaju javni ulaz; direktan put se meri (IPv4, IPv6, segment) i prikazuje kao „zatvoren“ ili „neprovereno“, nikad kao pretpostavka. |
| **Kratke dozvole vezane za ključ** | Dozvola je potpisani JWS vezan za ključ uređaja (`cnf.jkt`) i važi uz dokaz posedovanja. Za kritične servise zakup traje najviše 60 s: kad kontrolna ravan nestane, sesija se gasi. |
| **Politika kao potpisani paket** | Nacrt → provera → simulacija nad stvarnim tokovima → odobrenje drugog lica → paket sa dva potpisa (kontrolna ravan + nezavisni potpisnik) → uvođenje po fazama sa automatskim zaustavljanjem. Stariji ili nepotpisan paket se ne prihvata. |
| **Opoziv za delić sekunde** | Opoziv osobe, sesije ili AI zadatka zatvara i tokove koji su već otvoreni. Opoziv roditeljskog zadatka gasi sve potomke. |
| **Javni HTTP sa jednim tumačenjem** | Gateway odbija dvosmislene zahteve (dupli `Content-Length`, `TE`+`CL`, kodirane kose crte…), proverava šeme, limite, WebSocket, potpis webhooka i stavlja upload u karantin. |
| **Poslovne radnje sa namerom** | Povraćaj novca ili izdavanje licence ide kroz posrednika: odobrenje važi samo za tačne parametre, jedna namera daje jedan ishod i posle prekida veze, a efekat bez zapisa u reviziji se ne dešava. |
| **Izolacija preuzetog procesa** | `stit-sandbox` primenjuje Landlock, seccomp, poseban korisnik i limite; proverava ih iznutra i prijavljuje dokaz. |
| **AI agenti u ime ljudi** | Zadatak ima vlasnika, rok, budžet i spisak alata; podzadatak dobija presek prava i troši isti budžet. |
| **Odbrana od automatizacije** | Atomske rezervacije budžeta po osobi, organizaciji i servisu; zajednički plafon za hiljade klijenata; deterministički detektor anomalija sa jedinom automatskom reakcijom — vremenski ograničenim smanjenjem kvote jednog identiteta. |
| **Odlazak zaposlenog** | SCIM 2.0 iz IdP-a (Entra ID, Okta): deaktivacija opoziva sve sesije i dozvole osobe u svim okruženjima i blokira novu prijavu. |
| **Revizija koja se ne može preskočiti** | Lanac heševa sa nezavisnim kontrolnim tačkama. Ako revizija ne prima zapise, privilegovane promene se ne dešavaju. |

## Kako je sastavljen

<p align="center">
  <img src="docs/diagrams/arhitektura.svg" alt="Arhitektura STIT-a" width="100%">
</p>

| Deo | Jezik | Gde | Uloga |
|---|---|---|---|
| Kontrolna ravan | Go | [`cmd/stit-control`](cmd/stit-control), [`internal/control`](internal/control) | API v1, odluke, dozvole, politike, uvođenje, opoziv, revizija, anomalije, oporavak posle vraćanja iz rezervne kopije |
| Nezavisni potpisnik | Go | [`cmd/stit-signer`](cmd/stit-signer), [`internal/signer`](internal/signer) | drugi potpis paketa politike posle sopstvene provere |
| Relej | Go | [`cmd/stit-relay`](cmd/stit-relay), [`internal/relay`](internal/relay) | spaja klijenta i konektor; ne vidi sadržaj; više zona |
| Konektor | Rust | [`agent/crates/stit-connector`](agent/crates/stit-connector) | izlazna veza ka relejima, provera dozvole i paketa, zatvaranje tokova |
| Host agent i sandbox | Rust | [`agent/crates/stit-agent`](agent/crates/stit-agent), [`agent/crates/stit-sandbox`](agent/crates/stit-sandbox) | inventar, profil izolacije, probe i dokazi |
| Gateway | Go | [`cmd/stit-gateway`](cmd/stit-gateway), [`internal/gateway`](internal/gateway) | javni HTTP, WebSocket, webhook, upload |
| Posrednik operacija | Go | [`cmd/stit-broker`](cmd/stit-broker), [`internal/broker`](internal/broker) | poslovne radnje sa namerom, odobrenja, licence |
| Potpisnik licenci | Go | [`cmd/stit-license-signer`](cmd/stit-license-signer) | izolovan ključ za licence |
| Izlazni posrednik | Go | [`cmd/stit-egress`](cmd/stit-egress), [`internal/egress`](internal/egress) | izlazne veze samo po pravilu, provera svake adrese |
| Konzola | Vue 3 + TS | [`ui`](ui) | pregled, izloženost, politike, incidenti, sesije |
| CLI | Go | [`cmd/stit`](cmd/stit), [`internal/cli`](internal/cli) | PKI, prijava, uređaj, politike, `stit connect`, opoziv, revizija |

Detaljno: [arhitektura](docs/arhitektura.md) · [ugovori na žici](docs/contracts.md) · [OpenAPI](api/openapi.yaml) · [odluke (ADR)](docs/adr).

## Prijemni kriterijumi T01–T16

Specifikacija (poglavlje 12) definiše šesnaest kriterijuma isporuke. Svaki je
automatski test koji se izvršava u CI-ju. Testovi T01–T16 (osim T04) pokreću
pravi Rust konektor, prave releje i kontrolnu ravan nad PostgreSQL-om; T04 se
izvršava na Linux kernelu, i kao običan korisnik i kao root.

| | Kriterijum | Test | Šta se proverava |
|---|---|---|---|
| T01 | Bez identiteta nema veze | [`TestT01NoIdentityNoConnection`](internal/lab/acceptance_test.go) | bez dozvole, sa tuđim ključem, sa isteklom dozvolom: odredište ne vidi nijednu vezu |
| T02 | Direktan put | [`TestT02DirectPathsAreClosedOrUnverified`](internal/lab/acceptance_test.go) | IPv4, IPv6 i privatni segment se mere; neprovereni segment ne dobija oznaku zaštite |
| T03 | Dvosmislen HTTP | [`TestT03AmbiguousRequestsNeverReachTheApplication`](internal/gateway/gateway_test.go) | nijedan dvosmislen zahtev ne stiže do aplikacije |
| T04 | Preuzet proces | [`t04_takeover.rs`](agent/crates/stit-sandbox/tests/t04_takeover.rs) | ne čita tuđi fajl, ne dolazi do tuđeg soketa, ne čita glavni ključ (Linux) |
| T05 | Tuđi podaci kroz keš i pool | [`TestT05…`](internal/lab/business_test.go) | ni keš ni zajednički pool veza ne mešaju organizacije |
| T06 | Jedna dozvola, jedan ishod | [`TestT06OneGrantOneBindingResult`](internal/lab/business_test.go) | ista dozvola u tri zone daje jedan obavezujući rezultat |
| T07 | Izmena posle odobrenja | [`TestT07ApprovalIsBoundToWhatWasApproved`](internal/lab/business_test.go) | promenjen iznos, primalac ili predmet poništava odobrenje |
| T08 | 1.000 klijenata | [`TestT08SharedCeilingsHoldForAThousandClients`](internal/lab/business_test.go) | zajednički plafon važi i za hiljadu klijenata; opoziv deluje odmah |
| T09 | Opoziv AI zadatka | [`TestT09RevokingAParentEndsEveryDescendant`](internal/lab/acceptance_test.go) | opoziv roditelja zatvara tokove svih potomaka |
| T10 | Gubitak kontrolne veze | [`TestT10…`](internal/lab/acceptance_test.go) | stara ili nepotpisana politika ne povećava prava; kritična sesija se gasi u roku zakupa |
| T11 | Politika koja preseca upravljanje | [`TestT11PolicyThatCutsManagementDoesNotSpread`](internal/lab/acceptance_test.go) | simulacija ili prva faza zaustavlja uvođenje; nezavisan pristup ostaje |
| T12 | Vraćanje iz rezervne kopije | [`TestT12…`](internal/lab/acceptance_test.go) | posle vraćanja ništa novo se ne izdaje dok operater ne uskladi stanje; opozvano ostaje opozvano |
| T13 | Revizija nedostupna | [`TestT13…`](internal/control/t13_test.go) | bez zapisa nema privilegovane promene ni obavezujućeg efekta |
| T14 | Jedna kupovina, jedna licenca | [`TestT14…`](internal/lab/business_test.go) | najviše jedna licenca i uz prekide; samo potvrđena uplata |
| T15 | Ispad zone tokom merenja | [`TestT15…`](internal/lab/zone_test.go) | pristup ostaje dostupan; potvrđene obaveze se ne gube |
| T16 | Normalni tokovi | [`TestT16NormalFlows`](internal/lab/flows_test.go) | web, WebSocket, SSH, baza, obračun, zakazan posao — sa izmerenim trajanjem i limitima |

Pokretanje:

```sh
make acceptance          # T01–T16 sa izveštajem u .lab/report
make test                # svi Go i Rust testovi (-race)
```

## Izmereno

Brojevi su sa razvojnog računara (Apple M-serija, debug build, sve na
loopback-u). Opisuju jedno pokretanje, nisu obećanje; CI pravi isti izveštaj
na Linuxu kao artefakt `acceptance-report`.

**Bezbednosne granice**

| Situacija | Rezultat |
|---|---|
| Kritična sesija posle gubitka kontrolne ravni (zakup 4 s u testu, najviše 60 s) | ugašena posle 3,2–3,3 s |
| Opoziv delegiranog zadatka → zatvoreni tokovi svih potomaka | ≈ 33 ms |
| Ispad jedne od tri zone pod opterećenjem (6 radnika, 410 zahteva) | 0 neuspelih, dostupnost 100 %, p50 71 ms / p95 106 ms / p99 127 ms |
| Opoziv izdat tokom ispada zone | primenjen za 88 ms |
| 60 povraćaja, 21 prekinut gubitkom zone | 60 potvrđenih, 60 zapisanih, nijedan dupli |

**Normalni tokovi (T16)**

| Tok | Korak | p50 | p95 | Limiti na snazi |
|---|---|---:|---:|---|
| web | `GET /products/{sku}` direktno ka aplikaciji | 0,05 ms | 0,08 ms | — |
| web | isto kroz gateway (TLS 1.3, ≈ 8 KiB) | 0,11 ms | 0,25 ms | zaglavlja ≤ 16 KiB, odgovor ≤ 8 MiB, 600/min po klijentu |
| web | `POST /cart/items` (prijavljen kupac, JSON šema) | 0,09 ms | 0,20 ms | telo ≤ 2 KiB |
| web | webhook plaćanja (HMAC) | 0,08 ms | 0,18 ms | potpis ≤ 300 s star |
| WebSocket | poruka ≈ 220 B tamo i nazad | 0,03 ms | 0,06 ms | poruka ≤ 4 KiB, veza ≤ 3600 s |
| SSH | od zahteva za sesiju do prve komande | 15,2 ms | 15,2 ms | sesija ≤ 3600 s, uređaj obavezan |
| SSH | komanda preko otvorene veze | 0,22 ms | 0,33 ms | najviše 2 toka po sesiji |
| baza | povezivanje na PostgreSQL kroz tunel | 21,1 ms | — | sesija ≤ 1800 s, 6 sesija/h po osobi |
| baza | `SELECT` po ključu | 0,11 ms | 0,17 ms | — |
| baza | 2.000 redova (≈ 2 MB) kroz tunel | 3,0 ms | 3,1 ms | — |
| zakazan posao | sesija zadatka + tunel + SSH + komanda | 15,3 ms | 15,4 ms | samo `connect:admin-ssh`, budžet 6 |
| obračun | izdavanje licence | 0,31 ms | 1,71 ms | jedna licenca po plaćenoj kupovini |
| obračun | povraćaj ispod praga odobrenja | 0,19 ms | 0,21 ms | ≤ 5.000.000, odobrenje iznad 500.000 |

## Konzola

<table>
  <tr>
    <td width="50%"><img src="docs/img/screens/exposure.png" alt="Pregled kompromitacije"><br><sub><b>Pregled kompromitacije.</b> Šta napadač dosegne ako preuzme proces ili ukrade nalog — prema politici i dokazima.</sub></td>
    <td width="50%"><img src="docs/img/screens/policy-rollout.png" alt="Uvođenje politike"><br><sub><b>Objava politike.</b> Faze, potvrde instanci i dugme za zaustavljanje.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/img/screens/incident.png" alt="Incident"><br><sub><b>Centar za incidente.</b> Opoziv naloga ili sesije, zamrzavanje servisa, širenje opoziva po instancama i celovitost traga.</sub></td>
    <td><img src="docs/img/screens/sessions.png" alt="Sesije"><br><sub><b>Sesije i ovlašćenja.</b> Ko ima pristup, po kom pravilu i dokle — hitni pristup, AI zadaci, odobrenja operacija.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/img/screens/wizard.png" alt="Uvođenje kod korisnika"><br><sub><b>Čarobnjak za uvođenje.</b> Inventar → politika → provera → simulacija nad zabeleženim odlukama → predlog → odobrenje → objava.</sub></td>
    <td><img src="docs/img/screens/home-dark.png" alt="Tamna tema"><br><sub><b>Tamna tema.</b></sub></td>
  </tr>
</table>

Konzolu sa demo podacima pokreće:

```sh
pnpm -C ui install && pnpm -C ui build
go run ./cmd/stit-demo -ui ui/dist      # http://127.0.0.1:8088
```

## Brzi početak

Potrebno: Go 1.27, Rust (stable), Node 22 + pnpm, po želji PostgreSQL 17.

```sh
git clone https://github.com/brstic/stit && cd stit
make build                      # bin/ i agent/target/debug/
scripts/dev-stack.sh --bootstrap
```

`dev-stack.sh` na loopback interfejsu pravi CA i ključeve, pokreće kontrolnu
ravan, nezavisnog potpisnika, dva releja i konektor, i objavljuje primer
politike „Radionica“. Zatim:

```sh
# skripta na kraju ispiše tačne komande sa svojim putanjama, npr.:
stit connect orders-db -L 15432 --purpose maintenance --home "$U/mila"
psql -h 127.0.0.1 -p 15432 …
```

Za proveru na jednoj mašini sa Docker-om postoji [`deploy/docker-compose.yml`](deploy);
za servere [systemd jedinice](deploy/systemd), za klaster [Kubernetes manifesti](deploy/k8s).
Šta od toga je zaista izvršeno piše u [`deploy/README.md`](deploy/README.md).

## Repozitorijum

```
cmd/            programi: stit-control, stit-signer, stit-relay, stit-gateway,
                stit-broker, stit-license-signer, stit-egress, stit (CLI),
                stit-demo
internal/       Go paketi: control, decision, policy, compile, bundle, dsse,
                grant, lease, revocation, relay, tunnel, gateway, broker,
                egress, anomaly, audit, store, identity, … i lab (T01–T16)
agent/          Rust radni prostor: stit-core, stit-runtime, stit-connector,
                stit-agent, stit-sandbox
ui/             konzola (Vue 3, TypeScript, Vite)
examples/       primer organizacije „Radionica“ pre i posle uvođenja
deploy/         Docker, Compose, systemd, Kubernetes
docs/           arhitektura, ugovori, model pretnji, otkazi, status, ADR
testdata/       zlatni vektori koje proveravaju i Go i Rust
```

## Šta nije urađeno

STIT je kompletan za kriterijume T01–T16, ali specifikacija opisuje i delove
koji ovde ne postoje ili postoje samo delimično. Potpun pregled po poglavljima
je u [docs/status.md](docs/status.md); najvažnije:

- nema Terraform provajdera ni Envoy/ext_authz adaptera;
- nezavisni mrežni sloj (eBPF/nftables) koji ponavlja kritične zabrane nije napravljen;
- profili detektora anomalija žive u memoriji jedne instance kontrolne ravni
  (ograničenja i pravila su u bazi);
- ključevi se čuvaju u fajlovima, ne u HSM-u/KMS-u;
- referentni test opterećenja iz poglavlja 10.2 nije izveden u punoj razmeri.

## Dokumentacija

| Dokument | Sadržaj |
|---|---|
| [docs/arhitektura.md](docs/arhitektura.md) | delovi, granice poverenja, tokovi, životni ciklus politike |
| [docs/contracts.md](docs/contracts.md) | formati na žici: dozvole, paketi, zakup, opoziv, tunel, događaji |
| [api/openapi.yaml](api/openapi.yaml) | API kontrolne ravni |
| [docs/model-pretnji.md](docs/model-pretnji.md) | pretnje, kontrole i testovi koji ih dokazuju, preostali rizici |
| [docs/otkazi.md](docs/otkazi.md) | matrica otkaza: šta svaka tačka radi kad nešto nestane |
| [docs/status.md](docs/status.md) | stanje implementacije prema specifikaciji |
| [docs/adr](docs/adr) | arhitektonske odluke i odbačene alternative |
| [deploy/README.md](deploy/README.md) | puštanje u rad |
