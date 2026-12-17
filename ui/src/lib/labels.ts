// Serbian names for the codes the API uses. A code without an entry is shown
// as it is: the console never replaces something it does not know with a
// guess.

export type Tone = 'ok' | 'warn' | 'danger' | 'info' | 'neutral' | 'unknown'

function lookup(map: Record<string, string>, code: string | undefined | null): string {
  if (!code) return '—'
  return map[code] ?? code
}

const roles: Record<string, string> = {
  'service-owner': 'Vlasnik servisa',
  'security-reviewer': 'Bezbednosni pregled',
  operator: 'Operater',
  auditor: 'Revizor',
  'break-glass': 'Hitni pristup',
}
export const roleLabel = (r: string) => lookup(roles, r)

/** What each administrative role may do (specification §7.1). */
export const roleDuty: Record<string, string> = {
  'service-owner': 'Definiše zavisnosti i predlaže politiku',
  'security-reviewer': 'Odobrava promenu, ne i sopstveni predlog',
  operator: 'Pokreće odobrenu objavu i prekida sesije',
  auditor: 'Pregleda redigovane odluke i dokaze',
  'break-glass': 'Vremenski ograničen pristup jednom servisu uz nezavisan trag',
}

const revisionStates: Record<string, string> = {
  proposed: 'Predložena',
  approved: 'Odobrena',
  rolling: 'U objavi',
  active: 'Aktivna',
}
export const revisionStateLabel = (s: string) => lookup(revisionStates, s)
export function revisionStateTone(s: string): Tone {
  return s === 'active' ? 'ok' : s === 'rolling' ? 'info' : s === 'approved' ? 'neutral' : 'warn'
}

const releaseStates: Record<string, string> = { rolling: 'U toku', completed: 'Završena', halted: 'Zaustavljena' }
export const releaseStateLabel = (s: string) => lookup(releaseStates, s)
export function releaseStateTone(s: string): Tone {
  return s === 'completed' ? 'ok' : s === 'rolling' ? 'info' : s === 'halted' ? 'danger' : 'neutral'
}

const instanceStatuses: Record<string, string> = {
  confirmed: 'Potvrdila',
  pending: 'Čeka potvrdu',
  rejected: 'Odbila paket',
  silent: 'Ne odgovara',
  'not-targeted': 'Nije u ovoj fazi',
}
export const instanceStatusLabel = (s: string) => lookup(instanceStatuses, s)
export function instanceStatusTone(s: string): Tone {
  return s === 'confirmed' ? 'ok' : s === 'pending' ? 'warn' : s === 'rejected' || s === 'silent' ? 'danger' : 'neutral'
}

const health: Record<string, string> = {
  healthy: 'Ispravna',
  silent: 'Ne odgovara',
  'revocations-behind': 'Kasni sa opozivima',
  'bundle-rejected': 'Odbila paket',
  pending: 'Čeka potvrdu paketa',
}
export const healthLabel = (s: string) => lookup(health, s)
export function healthTone(s: string): Tone {
  return s === 'healthy' ? 'ok' : s === 'pending' ? 'warn' : 'danger'
}

const acks: Record<string, string> = { active: 'primenjen', rejected: 'odbijen', pending: 'primljen, još nije primenjen' }
export const ackLabel = (s: string) => lookup(acks, s)

const instanceKinds: Record<string, string> = { connector: 'Konektor', agent: 'Agent', gateway: 'Gateway', broker: 'Posrednik', workload: 'Proces' }
export const instanceKindLabel = (s: string) => lookup(instanceKinds, s)

const sessionStates: Record<string, string> = { active: 'Aktivna', expired: 'Istekla', revoked: 'Opozvana' }
export const sessionStateLabel = (s: string) => lookup(sessionStates, s)
export function sessionStateTone(s: string): Tone {
  return s === 'active' ? 'info' : s === 'revoked' ? 'danger' : 'neutral'
}

const severities: Record<string, string> = { critical: 'Kritičan', high: 'Visok', medium: 'Srednji', low: 'Nizak' }
export const severityLabel = (s: string) => lookup(severities, s)
export function severityTone(s: string): Tone {
  return s === 'critical' || s === 'high' ? 'danger' : s === 'medium' ? 'warn' : 'neutral'
}

const checkStatuses: Record<string, string> = { ok: 'Potvrđeno', missing: 'Nedostaje', stale: 'Zastarelo', unknown: 'Nepoznato' }
export const checkStatusLabel = (s: string) => lookup(checkStatuses, s)
export function checkStatusTone(s: string): Tone {
  return s === 'ok' ? 'ok' : s === 'missing' ? 'danger' : s === 'stale' ? 'warn' : 'unknown'
}

const exposures: Record<string, string> = { private: 'Privatan', public: 'Javan' }
export const exposureLabel = (s: string | undefined) => lookup(exposures, s)

const classifications: Record<string, string> = { public: 'Javno', internal: 'Interno', confidential: 'Poverljivo', restricted: 'Strogo poverljivo' }
export const classificationLabel = (s: string | undefined) => lookup(classifications, s)

const scenarios: Record<string, string> = { 'process-takeover': 'Preuzet proces', 'stolen-account': 'Ukraden nalog' }
export const scenarioLabel = (s: string) => lookup(scenarios, s)

const vias: Record<string, string> = { holds: 'drži', operation: 'operacija', egress: 'izlaz', access: 'pristup', listener: 'slušalac' }
export const viaLabel = (s: string) => lookup(vias, s)

const resourceKinds: Record<string, string> = { data: 'Podaci', secret: 'Tajna', service: 'Servis', external: 'Spoljno odredište', files: 'Fajlovi' }
export const resourceKindLabel = (s: string) => lookup(resourceKinds, s)

const refKinds: Record<string, string> = {
  workload: 'Proces',
  broker: 'Posrednik',
  service: 'Servis',
  group: 'Grupa',
  role: 'Uloga',
  user: 'Korisnik',
  agent: 'AI agent',
  files: 'Fajlovi',
  external: 'Spoljno odredište',
  object: 'Objekat',
  secret: 'Tajna',
  responses: 'Odgovori',
  network: 'Mreža',
  client: 'Klijent',
}
export const refKindLabel = (s: string) => lookup(refKinds, s)

const accessVerbs: Record<string, string> = { read: 'čitanje', write: 'upis', execute: 'izvršavanje', connect: 'povezivanje', send: 'slanje' }
export const accessLabel = (s: string) => lookup(accessVerbs, s)

const scopes: Record<string, string> = { object: 'jedan objekat', tenant: 'cela organizacija', all: 'bez ograničenja opsega' }
export const scopeLabel = (s: string) => lookup(scopes, s)

const claims: Record<string, string> = {
  'path-closed:ipv4': 'Zatvoren direktan put — IPv4',
  'path-closed:ipv6': 'Zatvoren direktan put — IPv6',
  'path-closed:segment': 'Zatvoren direktan put — privatni segment',
  'sandbox-isolation': 'Izolacija procesa (proba)',
  'recovery-test': 'Test oporavka',
  'independent-review': 'Nezavisna revizija',
}
export const claimLabel = (s: string) => lookup(claims, s)

const findingKinds: Record<string, string> = {
  'direct-listener': 'Direktan slušalac',
  'unapproved-dependency': 'Neodobrena zavisnost',
  'unverified-segment': 'Neproveren segment',
}
export const findingKindLabel = (s: string) => lookup(findingKinds, s)

/** Reasons of decisions and refusals (decision.Reason* and handler codes). */
const reasons: Record<string, string> = {
  ok: 'Dozvoljeno',
  identity_unverified: 'Identitet nije verifikovan',
  tenant_mismatch: 'Druga organizacija',
  mandatory_deny: 'Obavezna zabrana',
  environment_mismatch: 'Drugo okruženje',
  policy_expired: 'Politika je istekla',
  no_matching_policy: 'Nijedno pravilo ne dozvoljava',
  service_unknown: 'Nepoznat servis',
  caller_not_declared_workload: 'Pozivalac nije deklarisan proces',
  device_not_verified: 'Uređaj nije registrovan',
  authentication_too_old: 'Prijava je prestara',
  risk_too_high: 'Previsok rizik',
  outside_time_window: 'Van vremenskog prozora',
  purpose_not_allowed: 'Svrha nije dozvoljena',
  object_not_accessible: 'Objekat nije dostupan',
  business_condition_not_met: 'Poslovni uslov nije ispunjen',
  amount_exceeds_limit: 'Iznos prelazi limit',
  budget_exhausted: 'Budžet je potrošen',
  dependency_unavailable: 'Zavisnost nedostupna',
  route_not_allowed: 'Ruta nije dozvoljena',
  method_not_allowed: 'Metoda nije dozvoljena',
  authentication_required: 'Potrebna je prijava',
  egress_not_allowed: 'Izlaz nije dozvoljen',
  egress_destination_protected: 'Zaštićeno odredište',
  evaluation_timeout: 'Istek vremena odlučivanja',
  service_frozen: 'Servis je zamrznut',
  session_revoked: 'Sesija je opozvana',
  delegation_ended: 'Zadatak je završen ili opozvan',
  delegation_invalid: 'Nepoznat zadatak',
  delegation_budget_exhausted: 'Budžet zadatka je potrošen',
  delegation_too_deep: 'Predubok lanac zadataka',
  tool_not_delegated: 'Alat nije delegiran',
  proof_key_mismatch: 'Ključ ne pripada zadatku',
  self_approval: 'Sopstveno odobrenje',
  not_an_approver: 'Uloga ne sme da odobri',
  approval_required: 'Nedostaje odobrenje',
  release_breaks_management: 'Objava bi prekinula upravljanje',
  bundle_rejected: 'Instanca je odbila paket',
  instance_silent: 'Instanca je prestala da se javlja',
  revocations_older_than_published: 'Opozivi u bazi stariji od objavljenih',
  events_missing: 'Nedostaju događaji',
  state_older_than_reported_before: 'Stanje starije od ranije prijavljenog',
}
export const reasonLabel = (s: string | undefined | null) => lookup(reasons, s)

/** Messages for failures of the console's own requests, by API error code. */
const errors: Record<string, string> = {
  network: 'Kontrolna ravan nije dostupna. Proverite vezu i pokušajte ponovo.',
  forbidden: 'Vaša uloga nema pravo na ovu radnju.',
  not_found: 'Traženi resurs ne postoji ili vam nije dostupan.',
  conflict: 'Resurs je u međuvremenu promenjen ili već postoji.',
  internal: 'Zahtev nije mogao da se izvrši. Sačuvajte ID zahteva za istragu.',
  authentication_required: 'Potrebna je prijava.',
  token_rejected: 'Prijava više nije važeća. Prijavite se ponovo.',
  subject_revoked: 'Pristup za ovaj nalog je opozvan. Prijavite se ponovo.',
  strong_authentication_required: 'Ova promena zahteva prijavu passkey-em ili hardverskim ključem.',
  fresh_authentication_required: 'Ova promena zahteva svežu prijavu. Prijavite se ponovo i ponovite radnju.',
  self_approval: 'Autor promene ne može da odobri sopstveni predlog.',
  already_approved: 'Već ste odobrili ovu reviziju.',
  hash_mismatch: 'Hash se ne poklapa sa revizijom: sadržaj koji ste pregledali više nije taj.',
  approval_required: 'Revizija nema odobrenje osobe koja nije njen autor.',
  release_in_progress: 'Druga objava je još u toku. Sačekajte da se završi ili je zaustavite.',
  stale_revision: 'Aktivna revizija se promenila otkako ste učitali stranicu. Osvežite prikaz.',
  already_active: 'Ova revizija je već aktivna.',
  policy_invalid: 'Politika ima greške i ne može da se sačuva.',
  release_breaks_management: 'Revizija uklanja pristup koji je proglašen neophodnim za upravljanje sistemom.',
  release_not_rolling: 'Objava više nije u toku.',
  invalid_stages: 'Faze moraju biti rastući procenti koji se završavaju sa 100.',
  precondition_required: 'Nedostaje verzija dokumenta koji menjate.',
  precondition_failed: 'Dokument je u međuvremenu izmenjen. Učitajte ga ponovo.',
  idempotency_key_reused: 'Isti ključ zahteva je upotrebljen za drugačiji zahtev.',
  request_in_progress: 'Isti zahtev se već izvršava.',
  proof_missing: 'Nedostaje dokaz posedovanja ključa uređaja.',
  proof_invalid: 'Dokaz posedovanja ključa uređaja nije prihvaćen.',
  proof_stale: 'Dokaz posedovanja ključa uređaja je zastareo. Pokušajte ponovo.',
  proof_replayed: 'Dokaz posedovanja je već iskorišćen. Pokušajte ponovo.',
  proof_unavailable: 'Ova radnja traži dokaz ključa uređaja, a konzola ga u ovom okruženju ne može napraviti.',
  no_demo_device: 'Demo ne drži ključ uređaja za ovaj nalog.',
  device_not_verified: 'Hitni pristup zahteva registrovan uređaj.',
  reason_required: 'Navedite razlog (najmanje deset znakova).',
  mandatory_deny: 'Obavezna zabrana pokriva ovaj zahtev.',
  title_required: 'Incident mora imati naslov.',
  unknown_action: 'Nepoznata mera izolacije.',
  unknown_claim: 'Ova vrsta dokaza ne može da se podnese.',
  self_review: 'Vlasnik servisa ne može biti njegov nezavisni revizor.',
  not_an_approver: 'Vaša uloga ne sme da odobri ovu operaciju.',
  amount_exceeds_limit: 'Iznos je iznad najvećeg koji ova operacija sme da pomeri.',
  no_policy: 'U ovom okruženju nijedna politika nije objavljena.',
  body_malformed: 'Zahtev nije ispravno popunjen.',
  body_required: 'Zahtev je prazan.',
  params_malformed: 'Parametri moraju biti ispravan JSON.',
  invalid_invariant: 'Stavka mora imati naziv servisa i ispravnog principala.',
  anchor_unavailable: 'Nezavisno skladište kontrolnih tačaka nije dostupno.',
  audit_unavailable: 'Odluka nije mogla da se zabeleži, pa dozvola nije izdata.',
  state_inconsistent: 'Kontrolna ravan je vraćena na stanje starije od objavljenog. Dok operater ne uskladi stanje, novi pristup se ne izdaje.',
  credential_in_query: 'Akreditivi se ne šalju u adresi zahteva.',
}
export function errorText(code: string, fallback?: string): string {
  return errors[code] ?? fallback ?? code
}

/** Audit actions, for the trail and the timelines. */
const actions: Record<string, string> = {
  'decision.access': 'Odluka o pristupu servisu',
  'decision.operation': 'Odluka o operaciji',
  'session.revoke': 'Opoziv sesije',
  'subject.revoke': 'Opoziv subjekta',
  'breakglass.open': 'Hitni pristup',
  'delegation.create': 'Novi AI zadatak',
  'delegation.child': 'Podzadatak AI agenta',
  'delegation.revoke': 'Opoziv AI zadatka',
  'operation.approve': 'Odobrenje operacije',
  'policy.propose': 'Predlog revizije politike',
  'policy.approve': 'Odobrenje revizije',
  'release.start': 'Početak objave',
  'release.advance': 'Sledeća faza objave',
  'release.complete': 'Objava završena',
  'release.halt': 'Objava zaustavljena',
  'release.refuse': 'Objava odbijena',
  'bundle.issue': 'Izdat paket politike',
  'bundle.ack': 'Potvrda paketa',
  'bundle.refuse': 'Potpisnik odbio paket',
  'instance.join': 'Nova instanca',
  'instance.regressed': 'Instanca prijavila starije stanje',
  'device.register': 'Registracija uređaja',
  'device.remove': 'Uklanjanje uređaja',
  'evidence.submit': 'Podnet dokaz',
  'evidence.sandbox': 'Proba izolacije procesa',
  'incident.open': 'Incident otvoren',
  'incident.contain': 'Mera izolacije',
  'incident.close': 'Incident zatvoren',
  'management.update': 'Izmena upravljačkog pristupa',
  'control.reconcile': 'Usklađivanje posle oporavka',
  'control.state_regressed': 'Otkriveno stanje starije od objavljenog',
  'anomaly.finding': 'Neuobičajeno ponašanje',
  'anomaly.incident': 'Incident otvoren zbog anomalije',
  'bundle.foreign': 'Paket tuđeg potpisnika',
  'audit.gap': 'Prekid niza događaja',
  'flow.open': 'Tok otvoren',
  'flow.close': 'Tok zatvoren',
  'flow.deny': 'Tok odbijen',
  'lease.lost': 'Izgubljen zakup',
  'sandbox.inactive': 'Profil izolacije nije aktivan',
}
export const actionLabel = (s: string) => lookup(actions, s)

const containActions: Record<string, string> = {
  'freeze-service': 'Servis zamrznut',
  'unfreeze-service': 'Servis odmrznut',
  'end-sessions': 'Sesije prekinute',
}
export const containLabel = (s: string) => lookup(containActions, s)

const outcomes: Record<string, string> = { ok: 'Uspeh', deny: 'Odbijeno' }
export const outcomeLabel = (s: string) => lookup(outcomes, s)

const issueSeverities: Record<string, string> = { error: 'Greška', warning: 'Upozorenje', info: 'Napomena' }
export const issueSeverityLabel = (s: string) => lookup(issueSeverities, s)

const summaryKeys: Record<string, string> = {
  services: 'Servisi',
  workloads: 'Procesi',
  accessPolicies: 'Pravila pristupa',
  operationPolicies: 'Pravila operacija',
  routePolicies: 'Pravila ruta',
  egressPolicies: 'Pravila izlaza',
  mandatoryDenies: 'Obavezne zabrane',
}
export const summaryKeyLabel = (s: string) => lookup(summaryKeys, s)

/** "allow" / "deny:<reason>" as the simulation reports outcomes. */
export function simOutcomeLabel(s: string): string {
  if (s === 'allow') return 'dozvoljeno'
  if (s.startsWith('deny:')) return `odbijeno — ${reasonLabel(s.slice(5)).toLowerCase()}`
  if (s === 'deny') return 'odbijeno'
  return s
}

// The control plane reports why a release halted as an English sentence, not
// a code. The three shapes it produces are rendered in Serbian; anything else
// is shown as received.
export function haltReasonText(reason: string | undefined | null): string {
  if (!reason) return ''
  let m = /^halted by operator: (.*)$/s.exec(reason)
  if (m) return `Zaustavio operater: ${m[1]}`
  m = /^instance (\S+) rejected the bundle: (.*)$/s.exec(reason)
  if (m) return `Instanca ${m[1]} je odbila paket: ${reasonLabel(m[2])}`
  m = /^instance (\S+) stopped reporting after receiving the candidate$/.exec(reason)
  if (m) return `Instanca ${m[1]} je prestala da se javlja pošto je primila kandidata`
  return reasonLabel(reason)
}
