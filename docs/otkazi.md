# Matrica otkaza

Ovaj dokument opisuje šta svaka tačka sprovođenja radi kad joj nešto otkaže,
onako kako je sprovedeno u kodu. Polazna osnova je poglavlje 10.3
specifikacije. Tamo gde se kod razlikuje od specifikacije, to piše. Tamo gde
test ne postoji, piše „nema testa“.

Povezani dokumenti: [arhitektura.md](arhitektura.md),
[model-pretnji.md](model-pretnji.md), [contracts.md](contracts.md),
[status.md](status.md).

## Pravilo

Podrazumevano ponašanje je odbijanje. Tačka sprovođenja koja ne može da
proveri uslov ponaša se kao da uslov nije ispunjen. Jedini izuzeci su
nabrojani ovde: običan (nekritičan) tok nastavlja po poslednjem važećem paketu
politika do njegovog isteka, a javan statičan sadržaj se služi i posle isteka
paketa.

Kod razloga se vidi na tri mesta:

| Komponenta | Gde je kod |
|---|---|
| relej, konektor, izlazni proxy | zaglavlje `Stit-Reason` uz HTTP status |
| posrednik operacija | zaglavlje `Stit-Reason` i telo `{"error":{"code","status"}}` |
| kontrolna ravan (API i API instanci), gateway | telo `{"error":{"code",...}}` |
| potvrda paketa i događaji | polje `reason` u sinhronizaciji; ulazi u revizijski trag |

Vremenske granice u tabelama su podrazumevane vrednosti iz koda:
`lease.MaxTTL` 60 s, `BundleTTL` 15 min, `SilenceHalt` 45 s, starost dokaza
30 s, tolerancija sata 5 s.

## 1. Kontrolna ravan nedostupna

Instance drže poslednji potvrđen paket politika i poslednju listu opoziva.
Lease se više ne obnavlja.

| Tačka sprovođenja | Ponašanje | Kod razloga | Granica | Test |
|---|---|---|---|---|
| konektor, kritičan servis | otvoreni tokovi se prekidaju, novi se odbijaju; događaj `lease.lost` jednom | `lease_expired` (503) | istek lease-a, najviše 60 s | `TestT10ControlLinkLost`, `critical_services_need_a_lease` |
| konektor, kritičan servis, lista opoziva starija od lease-a | odbijanje | `revocations_behind` (503) | odmah | `critical_services_need_current_revocations` |
| konektor, običan servis | otvoreni tokovi rade; postojeća dozvola otvara nove tokove | nema | do `notAfter` paketa (15 min od izdavanja) | `TestT10ControlLinkLost` |
| konektor, posle `notAfter` | svi tokovi se prekidaju, novi se odbijaju | `bundle_expired` (503) | trenutak `notAfter` | `without_a_valid_bundle_nothing_is_authorised` |
| gateway, posle `notAfter` | sve osim javnog statičnog sadržaja se odbija | `policy_expired` (503) | trenutak `notAfter` | `TestStaticContentAndExpiredPolicy` |
| posrednik operacija, kritičan | odbijanje | `lease_expired` (503) | 60 s | `TestT14OnlyAConfirmedPurchaseEarnsALicense` (61 s bez kontrolne ravni) |
| posrednik operacija, posle `notAfter` | odbijanje | `policy_expired` (503) | trenutak `notAfter` | `TestExpiredPolicyDeniesEverything` (motor odluka) |
| klijent | ne može da dobije novu dozvolu; izdata važi do svog isteka | — | rok dozvole, najviše 12 h | `TestT10ControlLinkLost` |

Posledica: opoziv ne stiže do instance dok je veza prekinuta. Obične dozvole
zato rade do isteka paketa, kritične do isteka lease-a. Instance ponavljaju
sinhronizaciju sa rastućim razmakom: konektor i host agent 0,5–30 s, Go tačke
sprovođenja 0,5 s pa dvostruko do oko 15 s.

Kada se veza vrati, rad se nastavlja bez ručne radnje (`TestT10ControlLinkLost`).

## 2. Relej ili zona izgubljeni

| Tačka sprovođenja | Ponašanje | Kod razloga | Granica | Test |
|---|---|---|---|---|
| tokovi kroz izgubljen relej | prekidaju se; tokovi kroz druge releje ostaju | — | odmah po prekidu veze | `TestT15ZoneOutageAccess` |
| klijent (`tunnel.Pool`) | pokušava sledeću zonu na grešku transporta i na 502, 503, 504, 429 | — | 3 s po pokušaju | `TestOnlyStatesOfAZoneAreRetried`, `TestT15ZoneOutageAccess` |
| klijent | ne pokušava drugu zonu za `lease_expired` i `bundle_expired`, ni za odluke (403) | originalni kod | — | `TestOnlyStatesOfAZoneAreRetried` |
| relej bez konektora za servis | odbijanje | `relay_no_connector` (503) | — | `TestT01NoIdentityNoConnection` |
| relej na plafonu tokova | odbijanje | `relay_overloaded` (429) | — | nema testa |
| konektor | ponovo uspostavlja tunel ka releju | — | razmak 0,5–30 s | `restart_keeps_policy_and_redial_recovers_the_tunnel`, `TestT15ZoneOutageAccess` (povratak u obnovljenu zonu) |
| opoziv tokom otkaza zone | zatvara tok kroz preostale zone | — | u testu manje od 10 s | `TestT15ZoneOutageAccess` |
| obavezujuća operacija prekinuta u zoni | odgovor 500; ponavljanje sa istom namerom u drugoj zoni vraća zabeležen ishod | `interrupted` (tačke prekida u testu) | — | `TestT15ZoneOutageKeepsConfirmedObligations` |

Tok je vezan za jedan relej; ne seli se. Klijent otvara nov tok. Dozvola sa
jednom upotrebom je posle prekida potrošena: konektor upisuje upotrebu pre
povezivanja na odredište.

T15 radi sa tri zone u jednom procesu na jednoj mašini. Otkaz stvarnog regiona
nije proveren.

## 3. Restart konektora ili tačke sprovođenja

| Tačka sprovođenja | Ponašanje | Kod razloga | Granica | Test |
|---|---|---|---|---|
| konektor posle restarta | paket sa diska se učita, ali nijedan tok (običan ni kritičan) se ne otvara dok kontrolna ravan ne potvrdi stanje | `state_unconfirmed` (503) | do prve uspešne sinhronizacije | `restart_keeps_policy_and_redial_recovers_the_tunnel` |
| konektor vraćen iz starije kopije stanja | isto; kontrolna ravan beleži `instance.regressed`; opozvana dozvola ostaje opozvana | `state_unconfirmed` (503), zatim `grant_revoked` (403) | do prve uspešne sinhronizacije | `TestT12RestoredConnectorDoesNoWorkUntilConfirmed` |
| konektor bez ijednog paketa | odbijanje | `no_policy` (503) | do prvog paketa | `without_a_valid_bundle_nothing_is_authorised` |
| gateway, posrednik operacija posle restarta | `Runner.Current()` je prazan do prve sinhronizacije | `policy_unavailable` (503) | do prve uspešne sinhronizacije | `TestStaticContentAndExpiredPolicy` (slučaj bez politike) |
| konektor pri urednom gašenju | zatvara tokove, isporučuje događaje, odbija nove | `shutting_down` (503) | — | `graceful_shutdown_closes_flows_and_delivers_events` |
| redni brojevi događaja | nastavljaju se preko restarta | — | — | `restart_keeps_policy_and_redial_recovers_the_tunnel` |

Razlika između komponenti: konektor kaže `state_unconfirmed`, Go tačke
sprovođenja isto stanje prijavljuju kao `policy_unavailable`
([`internal/enforce`](../internal/enforce)). Bez politike gateway ne služi ni
statičan sadržaj.

Brojač upotreba dozvole je u memoriji konektora i ne preživljava restart.
Neposlati događaji iz lokalnog reda takođe; gubitak se vidi kao `audit.gap`.

## 4. Zastareo, nepotpisan ili star paket politika

Instanca zadržava paket koji ima. Odbijeni paket se ne upisuje. Odbijanje se
šalje u potvrdi i ulazi u revizijski trag (`bundle.ack`, ishod `deny`).

| Šta je ponuđeno | Kod razloga u potvrdi | Test |
|---|---|---|
| revizija manja ili jednaka aktivnoj | `bundle_stale_revision` | `TestRejections`, `a_stale_bundle_is_rejected_and_acknowledged_as_rejected` |
| manje od dva važeća potpisa | `bundle_signer_threshold` | `TestRejections`, `a_stale_bundle_is_rejected_and_acknowledged_as_rejected` |
| izmenjen sadržaj pod starim potpisima | `bundle_bad_signature` | `TestRejections`, `a_stale_bundle_is_rejected_and_acknowledged_as_rejected` |
| istekao paket | `bundle_expired` | `TestRejections`, `without_a_valid_bundle_nothing_is_authorised` |
| `notBefore` u budućnosti | `bundle_not_yet_active` | `TestRejections` |
| lista opoziva sa manjom epohom | `bundle_revocation_regression` | `TestRejections` |
| tuđa organizacija, tuđi cilj | `bundle_wrong_tenant`, `bundle_wrong_target` | `TestRejections` |
| heš sadržaja se ne slaže | `bundle_content_hash_mismatch` | `TestRejections` |
| nepoznata šema, prestar agent | `bundle_schema_unsupported`, `bundle_agent_too_old` | `TestRejections` |
| nije paket | `bundle_malformed` | `TestRejections` |

`TestT10OldAndUnsignedPoliciesAreNotTaken` proverava isto s kraja na kraj, na
pravom konektoru: osam vrsta lošeg paketa (stariji, izmenjen, bez potpisa,
nepoznat ključ, samo ključ za objavu, isti ključ dvaput, nepoznat drugi
potpisnik, nešto što nije paket). Za svaki tvrdi da je odbijanje stiglo u trag,
da se revizija nije promenila i da odredište nije videlo novu vezu. Tačan kod
razloga taj test ne proverava.

Granice i posledice:

- Isti odbijeni paket se prijavljuje jednom u 60 s, ne pri svakoj
  sinhronizaciji (`REJECTION_REPEAT_SECONDS`).
- Dozvola izdata po pravilu koje je nova revizija uklonila odbija se sa
  `policy_withdrawn` (403), a njeni tokovi se zatvaraju
  (`a_withdrawn_rule_takes_its_grants_with_it`).
- Potvrda o paketu koji kontrolna ravan nije poslala beleži se kao
  `bundle.foreign`.
- Odbijanje kandidata u toku fazne objave zaustavlja objavu (odeljak 10).

## 5. Revizijski trag nedostupan i pun lokalni red

| Tačka sprovođenja | Ponašanje | Kod razloga | Granica | Test |
|---|---|---|---|---|
| kontrolna ravan, trag ne prima zapise | nijedna privilegovana promena ne prolazi; stanje ostaje isto; lanac se posle toga proverava ispravno | test tvrdi samo status ≥ 400; po kodu: izdavanje sesije i operativne dozvole `audit_unavailable` (503), ostalo 500 `internal` | dok trag ne proradi | `TestT13NoPrivilegedChangeWithoutARecord` |
| kontrolna ravan, prijem događaja instanci | događaji se ne potvrđuju; instanca ih zadržava | `control_unavailable` (503) | dok trag ne proradi | `TestT13NoPrivilegedChangeWithoutARecord` |
| konektor, lokalni red pun | nov tok se odbija; primljeni tokovi rade | `audit_unavailable` (503) | kapacitet reda (`max_queued_events`) | `a_full_event_queue_refuses_new_flows` |
| posrednik operacija, lokalni red pun | obavezujuća operacija se odbija; čitanja rade, a njihovi događaji se odbacuju i broje | `audit_unavailable` (503) | kapacitet reda | `TestT13NoBindingEffectWithoutARecord`, `TestQueueFailsClosedWhenFull` |
| rupa u rednim brojevima događaja | beleži se `audit.gap` sa razlogom `events_missing` | — | — | `TestEventGapsAreRecorded`, `TestTrackerSeesGapsAndDuplicates` |
| nezavisno skladište kontrolnih tačaka | kontrolna tačka se ne izdaje | `anchor_unavailable` (503) | — | nema testa za otkaz |

Odstupanja od specifikacije:

- Dok trag ne prima zapise, kontrolna ravan odbija i opoziv sesije i opoziv
  subjekta. Test to izričito tvrdi. Opoziv dakle nije izuzet od pravila „nema
  promene bez zapisa“.
- Lokalni red konektora je u memoriji i nije šifrovan. Šifrovan red na disku
  (AES-GCM) postoji u Go tačkama sprovođenja kada im se zada direktorijum
  (`TestQueuePersistenceIsEncryptedAndGapFree`).

## 6. Knjiga budžeta ili skladište upotreba nedostupni

| Tačka sprovođenja | Ponašanje | Kod razloga | Granica | Test |
|---|---|---|---|---|
| motor odluka, knjiga budžeta ne odgovara | odbijanje u fazi kvote | `dependency_unavailable` | — | `TestBudgets`, `TestUnavailableFailsClosed` |
| kontrolna ravan, gateway, posrednik operacija | isti kod sa statusom 503 | `dependency_unavailable` (503) | — | nema testa na nivou komponente |
| provera dozvole, skladište upotreba ne odgovara | odbijanje; posrednik operacija odgovara sa 503 | `replay_store_unavailable` | — | `TestDenials` (slučaj bez skladišta, paket `grant`); nema testa na posredniku |
| posrednik operacija, skladište zapisa ne odgovara | odbijanje | `store_unavailable` (503) | — | nema testa |
| budžet iscrpljen (nije otkaz) | odbijanje uz `Retry-After` | `budget_exhausted` (429) | do kraja prozora | `TestT08SharedCeilingsHoldForAThousandClients` |

Odstupanje od specifikacije: kod ne pravi razliku između obavezujućih
operacija i čitanja. Pravilo koje ima budžet odbija se bez knjige u oba
slučaja. „Zamrznute lokalne kvote“ za čitanja ne postoje.

## 7. Baza vraćena iz starije rezervne kopije

Kontrolna ravan to prepoznaje kad joj instanca prijavi epohu opoziva veću od
one koju sama drži.

| Tačka sprovođenja | Ponašanje | Kod razloga | Granica | Test |
|---|---|---|---|---|
| kontrolna ravan, nov rad | odbija nove sesije, hitni pristup, odobrenja operacija, delegacije, objave, odobrenja politika i izdavanje operativnih dozvola | `state_inconsistent` (503) | do usklađivanja | `TestT12RestoredControlPlaneIssuesNothingUntilReconciled` |
| kontrolna ravan, opoziv | radi i dalje (202) | — | — | isti test |
| kontrolna ravan, trag | beleži `control.state_regressed` | — | — | isti test |
| `GET /v1/recovery` | prijavljuje `consistent: false` | — | — | isti test |
| konektor | tokovi otvoreni pre vraćanja se ne prekidaju samim vraćanjem | — | — | isti test |
| `POST /v1/recovery/reconcile` | traži ulogu operatera, jaku svežu prijavu i razlog; dodaje opoziv `organizacija/*` sa epohom za jedan većom od prijavljene | `reason_required` bez razloga; 403 bez prava | — | isti test |
| posle usklađivanja | sve ranije izdate dozvole se odbijaju, stari tokovi se zatvaraju; nove prijave rade | `grant_revoked` (403) | u testu do 10 s | isti test |

Kosigner ima sopstveno pamćenje poslednje potpisane revizije i liste opoziva.
Paket sa manjom revizijom ili kraćom listom ne potpisuje:
`revision_not_increasing`, `revocations_regress`
(`TestCosignIsMonotonicAcrossRestarts`). Videti
[ADR 0008](adr/0008-revocation-epochs-and-recovery.md).

## 8. Potpisnik nedostupan

### 8.1 Kosigner paketa

| Tačka sprovođenja | Ponašanje | Kod razloga | Granica | Test |
|---|---|---|---|---|
| kontrolna ravan, kosigner odbija | paket se ne distribuira; trag beleži `bundle.refuse` | kod kosignera, npr. `content_differs_from_approved_policy`, `approvals_insufficient`, `validity_out_of_bounds` | — | `TestCosignRefusals` |
| kontrolna ravan, kosigner nedostupan | objava se prima (202), paket se ne distribuira; `bundle.refuse` sa praznim razlogom | — | — | nema testa |
| kosigner ne može da upiše svoje stanje | ne potpisuje | `state_unavailable` | — | nema testa |
| instance | rade po paketu koji imaju | zatim `bundle_expired` / `policy_expired` | do `notAfter` (15 min) | nema testa za ovaj put |

Paket se obnavlja na pola roka, i obnova takođe traži kosignera. Ako kosigner
ostane nedostupan duže od preostalog roka paketa, sve instance staju kao u
odeljku 1. Ovo sledi iz koda ([`releases.go`](../internal/control/releases.go));
nije pokriveno testom.

### 8.2 Potpisnik licenci

| Tačka sprovođenja | Ponašanje | Kod razloga | Granica | Test |
|---|---|---|---|---|
| posrednik operacija, potpisnik nedostupan ili odgovor izgubljen | izdavanje ostaje rezervisano; ništa se ne ponavlja naslepo | `outcome_reconciling` (503) | do usklađivanja | `TestT14InterruptedIssuanceYieldsOneLicense` |
| posrednik operacija, pad između koraka | odgovor 500; ponovljen zahtev vraća istu licencu | `interrupted` (tačke prekida u testu) | — | `TestT14InterruptedIssuanceYieldsOneLicense` |
| posrednik operacija, zapis potpisnika se ne slaže sa kupovinom | odbijanje | `outcome_conflict` (409) | — | nema testa |
| potpisnik odbija (nema potvrde uplate, nepoznato pravo) | odbijanje | `signer_refused` (403) | — | `TestT14OnlyAConfirmedPurchaseEarnsALicense` proverava odbijanje na samom potpisniku; nema testa za kod `signer_refused` |
| `broker.Reconcile` | dovršava rezervisana izdavanja pitanjem potpisnika po stabilnom identifikatoru, bez novog potpisa | — | — | `TestT14ReconciliationFinishesWithoutSigning` |

Ishod u svih osam scenarija prekida: tačno jedna potpisana i jedna zabeležena
licenca.

## 9. Odstupanje sata

Kod ne meri odstupanje sata i ne prijavljuje ga kao poseban događaj. Posledice
se vide kroz postojeće provere.

| Provera | Ponašanje | Kod razloga | Granica | Test |
|---|---|---|---|---|
| dozvola izdata „u budućnosti“ | odbijanje | `grant_not_yet_valid` | tolerancija 5 s | `TestDenials`, `grant_and_proof_denials_carry_the_exact_reason` |
| dozvola istekla | odbijanje; otvoren tok se zatvara na isteku | `grant_expired` | — | `TestDenials`, `a_flow_is_closed_when_its_grant_expires` |
| dokaz posedovanja ključa | odbijanje ako je stariji od 30 s ili više od 5 s u budućnosti | `proof_stale` | 30 s / 5 s | `TestDenials`, `grant_and_proof_denials_carry_the_exact_reason` |
| lease izdat „u budućnosti“ ili duži od 60 s | lease se ne prihvata; kritičan servis staje | `lease_expired` (503) | tolerancija 5 s | `TestLease`, `critical_services_need_a_lease` |
| paket čiji `notBefore` još nije nastupio | odbijanje paketa | `bundle_not_yet_active` | `notBefore` je 30 s pre izdavanja | `TestRejections` |
| paket posle `notAfter` | odeljak 1 | `bundle_expired` / `policy_expired` | — | odeljak 1 |
| kosigner, predug rok paketa | ne potpisuje | `validity_out_of_bounds` | `MaxValidity` | `TestCosignRefusals` |

Instanca čiji sat kasni više od 30 s ne prima nove pakete. Instanca čiji sat
žuri gubi lease i paket ranije. U oba slučaja ishod je odbijanje.

Odstupanje od specifikacije: nema posebnog upozorenja o satu, ni ograničenja
samo na osetljive tokove. Provere važe jednako za sve tokove.

## 10. Prva instanca u faznoj objavi odbija ili zaćuti

| Tačka sprovođenja | Ponašanje | Kod razloga | Granica | Test |
|---|---|---|---|---|
| kontrolna ravan, instanca odbije kandidata | objava prelazi u `halted`; trag beleži `release.halt` | razlog `bundle_rejected` | prva potvrda o odbijanju | `TestStagedRolloutHaltsOnRejection`, `TestT11PolicyThatCutsManagementDoesNotSpread` |
| kontrolna ravan, instanca iz tekuće faze se ne javlja | objava prelazi u `halted` | razlog `instance_silent` | 45 s (`SilenceHalt`) | `TestRolloutHaltsWhenCanaryGoesSilent` |
| ostale instance | ne dobijaju kandidata; ostaju na stabilnoj reviziji | — | faze 5, 25, 100 % | `TestStagedRolloutHaltsOnRejection` (1 od 20, zatim 5 od 20) |
| instance koje su kandidata već primile | vraćaju se napred, na novu reviziju sa stabilnim sadržajem; nikad na manji broj | — | — | `TestStagedRolloutHaltsOnRejection` |
| objava koja bi presekla upravljanje | odbija se pre prve instance | `release_breaks_management` (422) | — | `TestReleaseThatBreaksManagementIsRefused` |

## 11. DNS odgovor se menja

| Tačka sprovođenja | Ponašanje | Kod razloga | Granica | Test |
|---|---|---|---|---|
| izlazni proxy | sam razrešava ime pri svakoj vezi i proverava svaku adresu iz odgovora; povezuje se na proverenu adresu, ne ponovo na ime | — | po vezi | `TestTheFinalAddressDecides` |
| izlazni proxy, odgovor sadrži privatnu, loopback, link-local ili metadata adresu | odbijanje; nema odlazne veze | `egress_destination_protected` (403) | — | `TestTheFinalAddressDecides` |
| izlazni proxy, odgovor se promeni između dve veze | druga veza se odlučuje po drugom odgovoru | isto | — | `TestTheFinalAddressDecides` |
| izlazni proxy, ime se ne razrešava | odbijanje | `name_not_resolved` (502) | — | nema testa |
| izlazni proxy, odredište ne odgovara | odbijanje | `destination_unreachable` (502) | 10 s za povezivanje | nema testa |
| konektor | adresu odredišta uzima iz paketa; klijent je ne zadaje | `service_unknown` (403) za nepoznat servis | — | `unknown_services_are_refused_and_the_destination_comes_from_the_bundle` |
| dokaz o zatvorenoj putanji | promena odredišta u novoj reviziji poništava dokaz | — | do nove probe | `TestT02DirectPathsAreClosedOrUnverified` |

Izlazni proxy je biblioteka ([`internal/egress`](../internal/egress/egress.go)).
Nijedan binarni fajl ga ne pokreće, pa ovo ponašanje važi za paket i njegove
testove, ne za postavljen sistem.

## 12. Provajder identiteta nedostupan

Kod nema posebnu granu ni poseban kod razloga za ovaj otkaz. Nema testa.

| Tačka sprovođenja | Ponašanje | Kod razloga | Granica |
|---|---|---|---|
| kontrolna ravan pri pokretanju | `authn.NewOIDC` vraća grešku ako otkrivanje izdavaoca ne uspe | — | — |
| kontrolna ravan, token koji se ne može proveriti | odbijanje | `token_rejected` (401) | — |
| gateway, token koji se ne može proveriti | odbijanje | `invalid_token` (401) | — |
| konektor, posrednik operacija | ne zovu provajdera; već izdate dozvole važe do isteka | — | rok dozvole, najviše 12 h |
| opoziv | ne zavisi od provajdera u samoj proveri, ali operater mora imati važeći token da ga pozove | — | — |

Da li se već učitani ključevi provajdera koriste dok je on nedostupan zavisi
od biblioteke `go-oidc` i nije provereno. Specifikacija traži da aktivne
sesije traju „najviše do kratkog definisanog isteka“; u kodu je ta granica rok
dozvole koji zadaje pravilo.

## 13. Agent prijavi slabiji sandbox profil

| Tačka sprovođenja | Ponašanje | Kod razloga | Granica | Test |
|---|---|---|---|---|
| pokretač sandbox-a | ne pokreće proces ako obavezan mehanizam nedostaje; nema tihog spuštanja | izlazni kod 78 | — | `an_unknown_requirement_is_never_satisfied` |
| pokretač sandbox-a, proba | prijavljuje stvarni ishod; mehanizam koji ne posreduje radnju daje `passed: false` | izlazni kod 1 | — | `pathname_unix_sockets_are_reported_truthfully` |
| host agent | šalje dokaz sa `active: false`, `passed: false` i jedan događaj `sandbox.inactive` po paketu i razlogu | razlog npr. `missing:landlock,landlock_net` | — | `inventory_evidence_and_inactive_events_reach_the_control_plane` |
| kontrolna ravan | upisuje dokaz; trag beleži `evidence.sandbox` sa ishodom `deny`; nivo zaštite servisa pada | — | do novog dokaza | `TestInventoryFindingsAndCoverage` (sa nivoa 3 na 1) |

Odstupanje od specifikacije: kontrolna ravan ne povlači dozvole ni tajne i ne
izoluje servis kad stigne slabiji dokaz. Ishod je niži prikazan nivo i zapis u
tragu. Zaustavljanje je samo lokalno: pokretač odbija da pokrene proces.

## Veza sa specifikacijom §10.3

| Red u §10.3 | Odeljak | Stanje |
|---|---|---|
| Kontrolni API nedostupan | [1](#1-kontrolna-ravan-nedostupna) | sprovedeno; „standardne sesije do isteka lokalno potpisane politike“ = `notAfter` paketa |
| IdP nedostupan | [12](#12-provajder-identiteta-nedostupan) | nema posebnog ponašanja; nema testa |
| Agent prijavi slabiji profil | [13](#13-agent-prijavi-slabiji-sandbox-profil) | delimično: pokretač ne pokreće proces; kontrolna ravan ne povlači dozvole |
| Broker ili skladište kvota nedostupno | [6](#6-knjiga-budžeta-ili-skladište-upotreba-nedostupni) | odbijanje za sve; nema zamrznutih kvota za čitanja |
| Audit odredište nedostupno | [5](#5-revizijski-trag-nedostupan-i-pun-lokalni-red) | sprovedeno; red konektora nije šifrovan; opoziv se takođe odbija |
| Otkaz releja | [2](#2-relej-ili-zona-izgubljeni) | sprovedeno u laboratoriji sa tri zone |
| Sumnja na ključ izdavaoca | — | nije sprovedeno kao radnja (videti dole) |
| Nedozvoljeno odstupanje sata | [9](#9-odstupanje-sata) | odbijanje kroz postojeće provere; nema upozorenja |

Odeljci 3, 4, 7, 8, 10 i 11 nemaju svoj red u §10.3. Oni pokrivaju testove
T10, T11, T12 i T14 iz poglavlja 12 specifikacije.

## Šta iz §10.3 nije sprovedeno ili se razlikuje

- **Opoziv ključa izdavaoca.** Lista opoziva ima polje `keys`, i provera
  dozvole ga poštuje. Nijedna ruta kontrolne ravni ga ne popunjava. Nema
  rotacije ključa kroz API ni testa „manje od 60 s“.
- **Opoziv nezavisan od revizijskog traga.** Kontrolna ravan odbija opoziv dok
  trag ne prima zapise.
- **Šifrovan lokalni red na konektoru.** Red je u memoriji.
- **Zamrznute lokalne kvote za čitanja.** Ne postoje.
- **Povlačenje dozvola i tajni posle slabijeg dokaza izolacije.** Ne postoji.
- **Upozorenje o odstupanju sata.** Ne postoji.
- **Ponašanje pri nedostupnom provajderu identiteta.** Nije posebno
  sprovedeno ni testirano.
- **Guranje opoziva kroz relej.** `Relay.Broadcast` nema pozivaoca. Opoziv
  stiže kroz sinhronizaciju; instance koje čekaju u dugom upitu se bude odmah
  (`TestRevocationWakesWaitingInstances`).
- **Otkaz kosignera.** Ponašanje sledi iz koda (odeljak 8.1); nema testa.
- **Otkaz stvarnog regiona.** T15 radi u jednom procesu.
