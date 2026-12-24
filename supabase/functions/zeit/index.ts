// Völzke Team Tools – Zeiterfassung (Server-Funktion)
// Alle Datenzugriffe laufen hierüber. Die Tabellen sind per RLS für den Browser gesperrt.
import { createClient } from "jsr:@supabase/supabase-js@2";

const db = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
  { auth: { persistSession: false } },
);

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "content-type, authorization, apikey, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const SITZUNG_TAGE = 180;
const GERAET_MAX = 5;          // falsche PINs pro Gerät ...
const GERAET_SPERRE_MIN = 15;  // ... dann 15 Min. Pause
const IP_MAX = 20;             // falsche PINs pro Internet-Anschluss ...
const IP_SPERRE_MIN = 60;      // ... dann 1 Std. Pause
const DOPPEL_SEK = 60;          // zweiter Scan innerhalb dieser Zeit wird ignoriert
const OFFEN_MAX_STUNDEN = 16;   // länger offenes "Kommen" gilt als vergessenes Gehen
const ANLERN_MIN = 3;

class Fehler extends Error {
  status: number;
  constructor(msg: string, status = 400) { super(msg); this.status = status; }
}

function antwort(daten: unknown, status = 200) {
  return new Response(JSON.stringify(daten), {
    status,
    headers: { ...CORS, "Content-Type": "application/json" },
  });
}

const enc = new TextEncoder();
function hex(buf: ArrayBuffer) {
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function sha256(s: string) {
  return hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
}
async function pinHash(pin: string, salt: string) {
  const key = await crypto.subtle.importKey("raw", enc.encode(pin), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations: 100000 },
    key,
    256,
  );
  return hex(bits);
}
function zufall(bytes = 32) {
  const a = crypto.getRandomValues(new Uint8Array(bytes));
  return btoa(String.fromCharCode(...a)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function pruefePin(pin: unknown) {
  if (typeof pin !== "string" || !/^\d{6}$/.test(pin)) throw new Fehler("Die PIN muss aus 6 Ziffern bestehen");
  if (/^(\d)\1{5}$/.test(pin) || "0123456789".includes(pin) || "9876543210".includes(pin)) {
    throw new Fehler("Diese PIN ist zu einfach – bitte keine Reihen oder gleichen Ziffern");
  }
  return pin;
}
function normUid(uid: unknown) {
  const u = String(uid ?? "").toUpperCase().replace(/[^0-9A-Z]/g, "");
  if (u.length < 4 || u.length > 40) throw new Fehler("Chip-Nummer ungültig");
  return u;
}
function maskeUid(u: string | null) {
  return u ? "…" + u.slice(-4) : null;
}
function datum(v: unknown, feld: string) {
  const d = new Date(String(v ?? ""));
  if (isNaN(d.getTime())) throw new Fehler(`${feld} ist kein gültiges Datum`);
  return d;
}
async function log(akteur: string | null, aktion: string, details: unknown) {
  await db.from("protokoll").insert({ akteur_id: akteur, aktion, details });
}
function pruefe<T>(r: { data: T; error: { message: string } | null }): T {
  if (r.error) throw new Fehler("Datenbankfehler: " + r.error.message, 500);
  return r.data;
}

// ---------- Sitzungen ----------
async function neueSitzung(mitarbeiterId: string) {
  const token = zufall();
  const ablauf = new Date(Date.now() + SITZUNG_TAGE * 864e5).toISOString();
  pruefe(await db.from("sitzungen").insert({ token_hash: await sha256(token), mitarbeiter_id: mitarbeiterId, ablauf }));
  return token;
}

type MA = {
  id: string; name: string; rolle: string; aktiv: boolean; soll_wochenstunden: number;
  chip_uid: string | null; hero_user_id: string | null; pin_muss_neu: boolean; email: string | null;
};

async function nutzerAusToken(token: unknown): Promise<MA> {
  if (typeof token !== "string" || token.length < 20) throw new Fehler("Bitte neu anmelden", 401);
  const th = await sha256(token);
  const s = pruefe(await db.from("sitzungen").select("mitarbeiter_id, ablauf, zuletzt_am").eq("token_hash", th).maybeSingle());
  if (!s || new Date(s.ablauf) < new Date()) throw new Fehler("Bitte neu anmelden", 401);
  const m = pruefe(await db.from("mitarbeiter").select("id, name, rolle, aktiv, soll_wochenstunden, chip_uid, hero_user_id, pin_muss_neu, email").eq("id", s.mitarbeiter_id).maybeSingle());
  if (!m || !m.aktiv) throw new Fehler("Zugang deaktiviert", 401);
  if (Date.now() - new Date(s.zuletzt_am).getTime() > 864e5) {
    await db.from("sitzungen").update({
      zuletzt_am: new Date().toISOString(),
      ablauf: new Date(Date.now() + SITZUNG_TAGE * 864e5).toISOString(),
    }).eq("token_hash", th);
  }
  return m as MA;
}

async function terminalAusToken(token: unknown) {
  if (typeof token !== "string" || token.length < 20) throw new Fehler("Terminal nicht eingerichtet", 401);
  const t = pruefe(await db.from("terminals").select("id, name, aktiv").eq("token_hash", await sha256(token)).maybeSingle());
  if (!t || !t.aktiv) throw new Fehler("Terminal nicht eingerichtet", 401);
  await db.from("terminals").update({ zuletzt_am: new Date().toISOString() }).eq("id", t.id);
  return t as { id: string; name: string };
}

// ---------- Datum (Europe/Berlin) ----------
const fmtTag = new Intl.DateTimeFormat("sv-SE", { timeZone: "Europe/Berlin" });
function berlinTag(d: Date | string) { return fmtTag.format(new Date(d)); }
function plusTageStr(tag: string, n: number) {
  const d = new Date(tag + "T12:00:00Z"); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10);
}
function montagVonTag(tag: string) {
  const d = new Date(tag + "T12:00:00Z"); d.setUTCDate(d.getUTCDate() - ((d.getUTCDay() + 6) % 7)); return d.toISOString().slice(0, 10);
}
function berlinOffsetMin(d: Date) {
  const p: Record<string, string> = {};
  new Intl.DateTimeFormat("en-US", { timeZone: "Europe/Berlin", hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" })
    .formatToParts(d).forEach((x) => { p[x.type] = x.value; });
  const lokal = Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour, +p.minute, +p.second);
  return Math.round((lokal - d.getTime()) / 60000);
}
function berlinMitternacht(tag: string) {
  const g = new Date(tag + "T00:00:00Z");
  return new Date(g.getTime() - berlinOffsetMin(g) * 60000);
}
function pruefeTag(v: unknown) {
  const s = String(v ?? "");
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) throw new Fehler("Tag ungültig");
  return s;
}
// Wochen-Cut: Sonntag 23:59 – ab Montag 0:00 ist die Vorwoche für Mitarbeiter gesperrt
function istGesperrt(tag: string) { return tag < montagVonTag(berlinTag(new Date())); }

// ---------- Tagesrechnung (wie in der App) ----------
const PAUSE_AB = 360, PAUSE = 45;
type St = { typ: string; zeit: string; storniert?: boolean };
function bruttoProTag(stempel: St[]) {
  const proTag: Record<string, number> = {};
  let offen: St | null = null;
  stempel.filter((s) => !s.storniert).sort((a, b) => a.zeit.localeCompare(b.zeit)).forEach((s) => {
    if (s.typ === "kommen") { offen = s; return; }
    if (offen) {
      const tag = berlinTag(offen.zeit);
      proTag[tag] = (proTag[tag] ?? 0) + Math.max(0, (new Date(s.zeit).getTime() - new Date(offen.zeit).getTime()) / 60000);
    }
    offen = null;
  });
  return proTag;
}
function offeneMinutenWoche(stempel: St[], verteilung: { tag: string; art: string; minuten: number }[]) {
  const brutto = bruttoProTag(stempel);
  let offen = 0;
  for (const [tag, b] of Object.entries(brutto)) {
    const zeilen = verteilung.filter((v) => v.tag === tag);
    const pause = b > PAUSE_AB ? PAUSE : zeilen.filter((v) => v.art === "pause").reduce((s, v) => s + v.minuten, 0);
    const verteilt = zeilen.filter((v) => v.art !== "pause").reduce((s, v) => s + v.minuten, 0);
    offen += Math.max(0, b - pause - verteilt);
  }
  return Math.round(offen);
}

// ---------- Hero (nur lesend) ----------
const HERO = "https://login.hero-software.de/api/external/v7/graphql";
function heroAktiv() { return !!Deno.env.get("HERO_API_KEY"); }
async function hero(query: string) {
  const key = Deno.env.get("HERO_API_KEY");
  if (!key) throw new Fehler("Hero ist noch nicht verbunden", 503);
  const r = await fetch(HERO, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${key}` },
    body: JSON.stringify({ query }),
  });
  const d = await r.json().catch(() => ({}));
  if (d.errors?.length) throw new Error("Hero: " + d.errors.map((e: { message: string }) => e.message).join("; "));
  return d.data ?? {};
}
type HeroEvent = {
  id: number; title?: string; start: string; end: string; all_day?: boolean; deleted?: boolean;
  partners?: { id: number; first_name?: string; full_name?: string }[];
  project_match?: { id: number; project_nr?: string; name?: string; customer?: { full_name?: string; company_name?: string }; address?: { city?: string; street?: string; zipcode?: string } } | null;
};
async function heroEvents(von: string, bis: string): Promise<HeroEvent[]> {
  const s = berlinMitternacht(von).toISOString(), e = berlinMitternacht(bis).toISOString();
  const felder = (addr: string) =>
    `id title start end all_day deleted partners { id first_name full_name } project_match { id project_nr name customer { full_name company_name } ${addr} }`;
  const q = (addr: string) => `{ calendar_events(start: ${JSON.stringify(s)}, end: ${JSON.stringify(e)}, first: 500) { ${felder(addr)} } }`;
  let d;
  try { d = await hero(q("address { street city zipcode }")); }
  catch (err) {
    if (err instanceof Fehler) throw err;
    d = await hero(q("")); // Adressfelder heißen evtl. anders – dann ohne Ort
  }
  return (d.calendar_events ?? []).filter((ev: HeroEvent) => !ev.deleted);
}
function heroZuTermin(ev: HeroEvent) {
  const pm = ev.project_match;
  const kunde = pm?.customer?.company_name || pm?.customer?.full_name || "";
  return {
    hero_termin_id: String(ev.id),
    titel: ev.title || pm?.name || "",
    kunde: kunde || ev.title || "",
    ort: pm?.address?.city || "",
    projekt: pm?.project_nr || "",
    start: ev.start, end: ev.end, ganztags: !!ev.all_day,
  };
}
function findePartner(events: HeroEvent[], name: string) {
  const n = name.trim().toLowerCase();
  const kandidaten = new Map<number, string>();
  events.forEach((ev) => (ev.partners ?? []).forEach((p) => {
    const fn = (p.first_name ?? "").trim().toLowerCase(), full = (p.full_name ?? "").trim().toLowerCase();
    if (fn === n || full === n || full.startsWith(n + " ")) kandidaten.set(p.id, p.full_name ?? "");
  }));
  return kandidaten.size === 1 ? [...kandidaten.keys()][0] : null;
}

// ---------- Stempel-Logik ----------
async function letzterStempel(mid: string) {
  return pruefe(await db.from("stempel").select("id, typ, zeit, gebucht_um")
    .eq("mitarbeiter_id", mid).eq("storniert", false)
    .order("zeit", { ascending: false }).limit(1).maybeSingle());
}
function istOffen(letzter: { typ: string; zeit: string } | null) {
  return !!letzter && letzter.typ === "kommen" &&
    Date.now() - new Date(letzter.zeit).getTime() < OFFEN_MAX_STUNDEN * 36e5;
}
async function stempeln(mid: string, extra: Record<string, unknown>) {
  const letzter = await letzterStempel(mid);
  if (letzter && Date.now() - new Date(letzter.gebucht_um).getTime() < DOPPEL_SEK * 1000) {
    return { doppelt: true, typ: letzter.typ, zeit: letzter.zeit };
  }
  const typ = istOffen(letzter) ? "gehen" : "kommen";
  const jetzt = new Date().toISOString();
  const neu = pruefe(await db.from("stempel").insert({ mitarbeiter_id: mid, typ, zeit: jetzt, gebucht_um: jetzt, ...extra })
    .select("id, typ, zeit").single());
  return { doppelt: false, typ: neu.typ, zeit: neu.zeit };
}

// ---------- Aktionen ----------
type Body = Record<string, unknown>;

const STEMPEL_FELDER = "id, mitarbeiter_id, typ, zeit, gebucht_um, quelle, lat, lng, genauigkeit, standort_fehler, grund, storniert, storniert_grund, storniert_am";
async function wocheDaten(montag: string, mid: string | null) {
  // Stempel ab Montag 0:00; bis Montag der Folgewoche + 16 h, damit ein Gehen nach Mitternacht am Sonntag noch dazugehört
  const von = berlinMitternacht(montag).toISOString();
  const bis = new Date(berlinMitternacht(plusTageStr(montag, 7)).getTime() + OFFEN_MAX_STUNDEN * 36e5).toISOString();
  let qs = db.from("stempel").select(STEMPEL_FELDER).gte("zeit", von).lt("zeit", bis).order("zeit");
  let qv = db.from("verteilung").select("id, mitarbeiter_id, tag, art, kunde, ort, minuten, hero_termin_id, notiz, geaendert_von, aenderungsgrund")
    .gte("tag", montag).lt("tag", plusTageStr(montag, 7)).order("erstellt_am");
  let qk = db.from("korrekturen").select("id, mitarbeiter_id, stempel_id, typ, zeit, grund, status, antwort, bearbeitet_am, erstellt_am")
    .gte("zeit", von).lt("zeit", bis).order("zeit");
  if (mid) { qs = qs.eq("mitarbeiter_id", mid); qv = qv.eq("mitarbeiter_id", mid); qk = qk.eq("mitarbeiter_id", mid); }
  const [s, v, k] = await Promise.all([qs, qv, qk]);
  return { montag, stempel: pruefe(s), verteilung: pruefe(v), korrekturen: pruefe(k) };
}

const ARTEN = ["kunde", "lager", "fahrzeug", "werkstatt", "sonstiges", "pause"];
async function verteilungSpeichern(ich: MA, b: Body) {
  const tag = pruefeTag(b.tag);
  const fuer = b.mitarbeiter_id ? String(b.mitarbeiter_id) : ich.id;
  const fremd = fuer !== ich.id;
  if ((fremd || istGesperrt(tag)) && ich.rolle !== "admin") {
    throw new Fehler(fremd ? "Keine Berechtigung" : "Diese Woche ist abgeschlossen (Sonntag 23:59) – Änderungen nur noch übers Büro", 403);
  }
  const grund = String(b.grund ?? "").trim();
  if (fremd && grund.length < 3) throw new Fehler("Bitte einen Grund für die Änderung angeben");
  const zeilen = Array.isArray(b.zeilen) ? b.zeilen : [];
  if (zeilen.length > 30) throw new Fehler("Zu viele Einträge");
  const t = (v: unknown, max = 120) => String(v ?? "").trim().slice(0, max);
  const neu = zeilen.map((z: Record<string, unknown>) => {
    const art = ARTEN.includes(String(z.art)) ? String(z.art) : "kunde";
    const minuten = Math.round(Number(z.minuten));
    if (!(minuten > 0 && minuten <= 1440)) throw new Fehler("Bitte bei jedem Eintrag die Stunden angeben");
    const kunde = t(z.kunde);
    if (art === "kunde" && !kunde) throw new Fehler("Bitte bei jedem Kundeneintrag den Kunden angeben");
    return {
      mitarbeiter_id: fuer, tag, art, minuten,
      kunde: art === "kunde" ? kunde : null,
      ort: art === "kunde" ? t(z.ort) || null : null,
      hero_termin_id: z.hero_termin_id ? t(z.hero_termin_id, 40) : null,
      notiz: t(z.notiz, 300) || null,
      geaendert_von: fremd ? ich.id : null,
      aenderungsgrund: fremd ? grund : null,
    };
  });
  pruefe(await db.from("verteilung").delete().eq("mitarbeiter_id", fuer).eq("tag", tag));
  if (neu.length) pruefe(await db.from("verteilung").insert(neu));
  if (fremd || istGesperrt(tag)) await log(ich.id, "verteilung_geaendert", { mitarbeiter_id: fuer, tag, grund, eintraege: neu.length });
  return { ok: true };
}

async function oeffentlich(a: string, b: Body, ip: string) {
  if (a === "namen") {
    const liste = pruefe(await db.from("mitarbeiter").select("id, name").eq("aktiv", true).not("pin_hash", "is", null).order("name"));
    const { count } = await db.from("mitarbeiter").select("id", { count: "exact", head: true }).eq("rolle", "admin");
    return { eingerichtet: (count ?? 0) > 0, mitarbeiter: liste };
  }
  if (a === "login") {
    // Sperre pro Gerät (nicht pro Name!), damit niemand einen Kollegen aussperren kann.
    // Zusätzlich eine großzügigere Sperre pro Internet-Anschluss gegen massenhaftes Durchprobieren.
    const geraet = String(b.geraet ?? "").slice(0, 80);
    const schluessel = [
      ...(geraet.length >= 8 ? [{ k: "g:" + await sha256(geraet), max: GERAET_MAX, min: GERAET_SPERRE_MIN }] : []),
      ...(ip ? [{ k: "ip:" + await sha256(ip), max: IP_MAX, min: IP_SPERRE_MIN }] : []),
    ];
    type Sperre = { schluessel: string; fehlversuche: number; gesperrt_bis: string | null; zuletzt: string };
    const sperren: Sperre[] = schluessel.length
      ? pruefe(await db.from("login_sperren").select("schluessel, fehlversuche, gesperrt_bis, zuletzt").in("schluessel", schluessel.map((x) => x.k))) as Sperre[]
      : [];
    for (const sp of sperren) {
      if (sp.gesperrt_bis && new Date(sp.gesperrt_bis) > new Date()) {
        const min = Math.ceil((new Date(sp.gesperrt_bis).getTime() - Date.now()) / 60000);
        throw new Fehler(`Zu viele falsche Versuche auf diesem Gerät – bitte in ${min} Min. erneut versuchen oder im Büro melden`, 429);
      }
    }
    const pin = String(b.pin ?? "");
    if (!/^(\d{4}|\d{6})$/.test(pin)) throw new Fehler("PIN falsch", 403);
    const m = pruefe(await db.from("mitarbeiter").select("id, name, rolle, aktiv, pin_hash, pin_salt, pin_muss_neu")
      .eq("id", String(b.mitarbeiter_id ?? "")).maybeSingle());
    const ok = !!m && m.aktiv && !!m.pin_hash && (await pinHash(pin, m.pin_salt)) === m.pin_hash;
    if (!ok) {
      for (const x of schluessel) {
        const alt = sperren.find((sp) => sp.schluessel === x.k);
        // Zähler verfällt nach einer Stunde ohne Fehlversuch
        const frisch = !alt || Date.now() - new Date(alt.zuletzt).getTime() > 36e5;
        const n = (frisch ? 0 : alt.fehlversuche) + 1;
        await db.from("login_sperren").upsert({
          schluessel: x.k, zuletzt: new Date().toISOString(),
          fehlversuche: n >= x.max ? 0 : n,
          gesperrt_bis: n >= x.max ? new Date(Date.now() + x.min * 60000).toISOString() : null,
        });
      }
      throw new Fehler("PIN falsch", 403);
    }
    if (schluessel.length) await db.from("login_sperren").delete().in("schluessel", schluessel.map((x) => x.k));
    return { token: await neueSitzung(m.id), id: m.id, name: m.name, rolle: m.rolle, pin_neu: !!m.pin_muss_neu };
  }
  return undefined;
}

async function alsMitarbeiter(a: string, b: Body, ich: MA) {
  if (a === "ich") {
    const letzter = await letzterStempel(ich.id);
    return {
      id: ich.id, name: ich.name, rolle: ich.rolle, soll_wochenstunden: ich.soll_wochenstunden,
      chip: !!ich.chip_uid, offen: istOffen(letzter) ? letzter!.zeit : null,
      pin_neu: !!ich.pin_muss_neu, email: ich.email,
    };
  }
  if (a === "pin_aendern") {
    const pin = pruefePin(b.neue_pin);
    const salt = zufall(16);
    pruefe(await db.from("mitarbeiter").update({ pin_salt: salt, pin_hash: await pinHash(pin, salt), pin_muss_neu: false }).eq("id", ich.id));
    // andere Geräte abmelden, dieses bleibt angemeldet
    const th = await sha256(String(b.token));
    await db.from("sitzungen").delete().eq("mitarbeiter_id", ich.id).neq("token_hash", th);
    await log(ich.id, "pin_geaendert", {});
    return { ok: true };
  }
  if (a === "stempeln") {
    const lat = typeof b.lat === "number" ? b.lat : null;
    const lng = typeof b.lng === "number" ? b.lng : null;
    return await stempeln(ich.id, {
      quelle: "handy", lat, lng,
      genauigkeit: typeof b.genauigkeit === "number" ? Math.round(b.genauigkeit) : null,
      standort_fehler: lat == null ? String(b.standort_fehler ?? "kein Standort").slice(0, 120) : null,
    });
  }
  if (a === "meine_stempel") {
    const von = datum(b.von, "von"), bis = datum(b.bis, "bis");
    const liste = pruefe(await db.from("stempel")
      .select("id, typ, zeit, gebucht_um, quelle, lat, lng, genauigkeit, standort_fehler, grund, storniert, storniert_grund, storniert_am")
      .eq("mitarbeiter_id", ich.id).gte("zeit", von.toISOString()).lt("zeit", bis.toISOString()).order("zeit"));
    return { stempel: liste };
  }
  if (a === "meine_woche") {
    const montag = montagVonTag(pruefeTag(b.montag));
    return { ...(await wocheDaten(montag, ich.id)), gesperrt: istGesperrt(montag), hero: heroAktiv() && !!ich.hero_user_id, hero_verbunden: heroAktiv() };
  }
  if (a === "hero_termine") {
    const tag = pruefeTag(b.tag);
    if (!heroAktiv()) return { termine: [], hinweis: "Hero ist noch nicht verbunden" };
    const ev = await heroEvents(tag, plusTageStr(tag, 1));
    let pid = ich.hero_user_id ? Number(ich.hero_user_id) : null;
    if (!pid) {
      pid = findePartner(ev, ich.name);
      if (pid) await db.from("mitarbeiter").update({ hero_user_id: String(pid) }).eq("id", ich.id);
    }
    if (!pid) return { termine: [], hinweis: "Du bist noch keinem Hero-Mitarbeiter zugeordnet – bitte im Büro melden" };
    const termine = ev.filter((e) => (e.partners ?? []).some((p) => p.id === pid))
      .sort((x, y) => x.start.localeCompare(y.start)).map(heroZuTermin);
    return { termine };
  }
  if (a === "verteilung_speichern") {
    return await verteilungSpeichern(ich, b);
  }
  if (a === "korrektur_stellen") {
    const grund = String(b.grund ?? "").trim();
    if (grund.length < 3) throw new Fehler("Bitte kurz begründen");
    const zeit = datum(b.zeit, "Zeit");
    if (zeit.getTime() > Date.now() + 5 * 60000) throw new Fehler("Die Zeit liegt in der Zukunft");
    if (istGesperrt(berlinTag(zeit))) throw new Fehler("Diese Woche ist abgeschlossen – bitte direkt im Büro melden");
    let stempelId: string | null = null;
    if (b.stempel_id) {
      const st = pruefe(await db.from("stempel").select("id, mitarbeiter_id, storniert").eq("id", String(b.stempel_id)).maybeSingle());
      if (!st || st.mitarbeiter_id !== ich.id || st.storniert) throw new Fehler("Stempel nicht gefunden");
      stempelId = st.id;
    }
    const typ = b.typ === "gehen" ? "gehen" : "kommen";
    pruefe(await db.from("korrekturen").insert({ mitarbeiter_id: ich.id, stempel_id: stempelId, typ, zeit: zeit.toISOString(), grund }));
    return { ok: true };
  }
  if (a === "korrektur_zurueckziehen") {
    pruefe(await db.from("korrekturen").update({ status: "zurueckgezogen" })
      .eq("id", String(b.id ?? "")).eq("mitarbeiter_id", ich.id).eq("status", "offen"));
    return { ok: true };
  }
  if (a === "abmelden") {
    await db.from("sitzungen").delete().eq("token_hash", await sha256(String(b.token)));
    return { ok: true };
  }
  return undefined;
}

async function alsAdmin(a: string, b: Body, ich: MA) {
  if (a === "ma_liste") {
    const liste = pruefe(await db.from("mitarbeiter")
      .select("id, name, rolle, aktiv, chip_uid, soll_wochenstunden, gesperrt_bis, pin_hash, hero_user_id, email, pin_muss_neu").order("name"));
    const anlern = pruefe(await db.from("chip_anlernen").select("id, mitarbeiter_id, gueltig_bis")
      .eq("erledigt", false).gt("gueltig_bis", new Date().toISOString()));
    return {
      mitarbeiter: liste.map((m: Record<string, unknown>) => ({
        id: m.id, name: m.name, rolle: m.rolle, aktiv: m.aktiv, soll_wochenstunden: m.soll_wochenstunden,
        chip: maskeUid(m.chip_uid as string | null), pin: !!m.pin_hash, gesperrt_bis: m.gesperrt_bis,
        hero_user_id: m.hero_user_id, email: m.email, pin_neu: !!m.pin_muss_neu,
      })),
      gesperrte_geraete: (pruefe(await db.from("login_sperren").select("schluessel").gt("gesperrt_bis", new Date().toISOString())) as unknown[]).length,
      hero_verbunden: heroAktiv(),
      anlernen: anlern,
    };
  }
  if (a === "ma_speichern") {
    const name = String(b.name ?? "").trim();
    if (name.length < 2) throw new Fehler("Bitte Namen eingeben");
    const rolle = b.rolle === "admin" ? "admin" : "monteur";
    const soll = Number(b.soll_wochenstunden ?? 40);
    if (!(soll >= 0 && soll <= 60)) throw new Fehler("Sollstunden ungültig");
    const daten: Record<string, unknown> = { name, rolle, soll_wochenstunden: soll, aktiv: b.aktiv !== false };
    if (b.email !== undefined) {
      const email = String(b.email ?? "").trim().toLowerCase().slice(0, 120);
      if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Fehler("E-Mail-Adresse ungültig");
      daten.email = email || null;
    }
    if (b.hero_user_id !== undefined) daten.hero_user_id = b.hero_user_id ? String(b.hero_user_id).slice(0, 20) : null;
    if (b.pin) {
      const salt = zufall(16);
      daten.pin_salt = salt;
      daten.pin_hash = await pinHash(pruefePin(b.pin), salt);
      daten.pin_muss_neu = true; // vom Büro vergebene PIN ist nur vorläufig
      daten.fehlversuche = 0;
      daten.gesperrt_bis = null;
    }
    if (b.id) {
      if (b.id === ich.id && (rolle !== "admin" || daten.aktiv === false)) throw new Fehler("Du kannst dir selbst die Admin-Rechte nicht nehmen");
      const r = await db.from("mitarbeiter").update(daten).eq("id", String(b.id));
      if (r.error) throw new Fehler(r.error.code === "23505" ? "Name ist schon vergeben" : r.error.message);
      if (daten.aktiv === false || daten.pin_hash) await db.from("sitzungen").delete().eq("mitarbeiter_id", String(b.id));
      await log(ich.id, "ma_geaendert", { id: b.id, name, rolle, aktiv: daten.aktiv, pin_neu: !!b.pin });
      return { ok: true };
    }
    if (!b.pin) throw new Fehler("Bitte eine PIN vergeben");
    const r = await db.from("mitarbeiter").insert(daten).select("id").single();
    if (r.error) throw new Fehler(r.error.code === "23505" ? "Name ist schon vergeben" : r.error.message);
    await log(ich.id, "ma_angelegt", { id: r.data.id, name, rolle });
    return { ok: true, id: r.data.id };
  }
  if (a === "sperren_aufheben") {
    await db.from("login_sperren").delete().neq("schluessel", "");
    await log(ich.id, "sperren_aufgehoben", {});
    return { ok: true };
  }
  if (a === "chip_anlernen") {
    const mid = String(b.mitarbeiter_id ?? "");
    await db.from("chip_anlernen").update({ erledigt: true }).eq("erledigt", false);
    const bis = new Date(Date.now() + ANLERN_MIN * 60000).toISOString();
    pruefe(await db.from("chip_anlernen").insert({ mitarbeiter_id: mid, gueltig_bis: bis, angefordert_von: ich.id }));
    return { gueltig_bis: bis };
  }
  if (a === "chip_abbrechen") {
    await db.from("chip_anlernen").update({ erledigt: true }).eq("erledigt", false);
    return { ok: true };
  }
  if (a === "chip_entfernen") {
    pruefe(await db.from("mitarbeiter").update({ chip_uid: null }).eq("id", String(b.mitarbeiter_id ?? "")));
    await log(ich.id, "chip_entfernt", { mitarbeiter_id: b.mitarbeiter_id });
    return { ok: true };
  }
  if (a === "stempel_liste") {
    const von = datum(b.von, "von"), bis = datum(b.bis, "bis");
    let q = db.from("stempel")
      .select("id, mitarbeiter_id, typ, zeit, gebucht_um, quelle, lat, lng, genauigkeit, standort_fehler, grund, storniert, storniert_grund, erstellt_von")
      .gte("zeit", von.toISOString()).lt("zeit", bis.toISOString()).order("zeit");
    if (b.mitarbeiter_id) q = q.eq("mitarbeiter_id", String(b.mitarbeiter_id));
    return { stempel: pruefe(await q) };
  }
  if (a === "stempel_neu") {
    const grund = String(b.grund ?? "").trim();
    if (grund.length < 3) throw new Fehler("Bitte einen Grund angeben");
    const typ = b.typ === "gehen" ? "gehen" : "kommen";
    const zeit = datum(b.zeit, "Zeit");
    const neu = pruefe(await db.from("stempel").insert({
      mitarbeiter_id: String(b.mitarbeiter_id ?? ""), typ, zeit: zeit.toISOString(), quelle: "buero",
      erstellt_von: ich.id, grund,
    }).select("id").single());
    await log(ich.id, "stempel_neu", { id: neu.id, mitarbeiter_id: b.mitarbeiter_id, typ, zeit, grund });
    return { ok: true };
  }
  if (a === "stempel_storno") {
    const grund = String(b.grund ?? "").trim();
    if (grund.length < 3) throw new Fehler("Bitte einen Grund angeben");
    pruefe(await db.from("stempel").update({
      storniert: true, storniert_grund: grund, storniert_von: ich.id, storniert_am: new Date().toISOString(),
    }).eq("id", String(b.id ?? "")));
    await log(ich.id, "stempel_storno", { id: b.id, grund });
    return { ok: true };
  }
  if (a === "woche_alle") {
    const montag = montagVonTag(pruefeTag(b.montag));
    return { ...(await wocheDaten(montag, null)), gesperrt: istGesperrt(montag), hero_verbunden: heroAktiv() };
  }
  if (a === "korrekturen_offen") {
    return { korrekturen: pruefe(await db.from("korrekturen")
      .select("id, mitarbeiter_id, stempel_id, typ, zeit, grund, status, erstellt_am").eq("status", "offen").order("zeit")) };
  }
  if (a === "korrektur_entscheiden") {
    const k = pruefe(await db.from("korrekturen").select("*").eq("id", String(b.id ?? "")).maybeSingle());
    if (!k || k.status !== "offen") throw new Fehler("Antrag nicht (mehr) offen");
    const antwort = String(b.antwort ?? "").trim().slice(0, 300);
    if (b.genehmigt) {
      const g = "Korrekturantrag: " + k.grund;
      if (k.stempel_id) {
        pruefe(await db.from("stempel").update({
          storniert: true, storniert_grund: "ersetzt durch Korrektur", storniert_von: ich.id, storniert_am: new Date().toISOString(),
        }).eq("id", k.stempel_id));
      }
      pruefe(await db.from("stempel").insert({
        mitarbeiter_id: k.mitarbeiter_id, typ: k.typ, zeit: k.zeit, quelle: "buero", erstellt_von: ich.id, grund: g.slice(0, 300),
      }));
    } else if (antwort.length < 3) throw new Fehler("Bitte bei einer Ablehnung kurz begründen");
    pruefe(await db.from("korrekturen").update({
      status: b.genehmigt ? "genehmigt" : "abgelehnt", antwort: antwort || null, bearbeitet_von: ich.id, bearbeitet_am: new Date().toISOString(),
    }).eq("id", k.id));
    await log(ich.id, b.genehmigt ? "korrektur_genehmigt" : "korrektur_abgelehnt", { id: k.id, antwort });
    return { ok: true };
  }
  if (a === "hero_partner") {
    if (!heroAktiv()) return { partner: [], hinweis: "Hero ist noch nicht verbunden" };
    const heute = berlinTag(new Date());
    const ev = await heroEvents(plusTageStr(heute, -30), plusTageStr(heute, 14));
    const m = new Map<number, string>();
    ev.forEach((e) => (e.partners ?? []).forEach((p) => m.set(p.id, p.full_name || p.first_name || String(p.id))));
    return { partner: [...m.entries()].map(([id, name]) => ({ id: String(id), name })).sort((x, y) => x.name.localeCompare(y.name)) };
  }
  if (a === "terminal_einrichten") {
    const token = zufall();
    const name = String(b.name ?? "Terminal").trim().slice(0, 60) || "Terminal";
    const t = pruefe(await db.from("terminals").insert({ name, token_hash: await sha256(token), erstellt_von: ich.id })
      .select("id").single());
    await log(ich.id, "terminal_eingerichtet", { id: t.id, name });
    return { terminal_token: token, name };
  }
  if (a === "terminal_liste") {
    return { terminals: pruefe(await db.from("terminals").select("id, name, aktiv, erstellt_am, zuletzt_am").order("erstellt_am")) };
  }
  if (a === "terminal_deaktivieren") {
    pruefe(await db.from("terminals").update({ aktiv: false }).eq("id", String(b.id ?? "")));
    await log(ich.id, "terminal_deaktiviert", { id: b.id });
    return { ok: true };
  }
  return undefined;
}

async function alsTerminal(a: string, b: Body) {
  if (a === "term_status") {
    const t = await terminalAusToken(b.terminal_token);
    const liste = pruefe(await db.from("mitarbeiter").select("id, name").eq("aktiv", true).order("name"));
    const seit = new Date(Date.now() - OFFEN_MAX_STUNDEN * 36e5).toISOString();
    const st = pruefe(await db.from("stempel").select("mitarbeiter_id, typ, zeit")
      .eq("storniert", false).gte("zeit", seit).order("zeit"));
    const letzte: Record<string, { typ: string; zeit: string }> = {};
    st.forEach((s: { mitarbeiter_id: string; typ: string; zeit: string }) => { letzte[s.mitarbeiter_id] = s; });
    const anlern = pruefe(await db.from("chip_anlernen").select("mitarbeiter_id, gueltig_bis")
      .eq("erledigt", false).gt("gueltig_bis", new Date().toISOString()).limit(1).maybeSingle());
    let anlernName = null;
    if (anlern) anlernName = liste.find((m: { id: string }) => m.id === anlern.mitarbeiter_id)?.name ?? null;
    return {
      terminal: t.name,
      mitarbeiter: liste.map((m: { id: string; name: string }) => ({ name: m.name, drin: letzte[m.id]?.typ === "kommen" })),
      anlernen: anlern ? { name: anlernName, gueltig_bis: anlern.gueltig_bis } : null,
    };
  }
  if (a === "term_scan") {
    const t = await terminalAusToken(b.terminal_token);
    const uid = normUid(b.uid);
    const m = pruefe(await db.from("mitarbeiter").select("id, name, aktiv").eq("chip_uid", uid).maybeSingle());
    if (!m) {
      const anlern = pruefe(await db.from("chip_anlernen").select("id, mitarbeiter_id")
        .eq("erledigt", false).gt("gueltig_bis", new Date().toISOString()).limit(1).maybeSingle());
      if (!anlern) return { ergebnis: "unbekannt" };
      pruefe(await db.from("mitarbeiter").update({ chip_uid: uid }).eq("id", anlern.mitarbeiter_id));
      await db.from("chip_anlernen").update({ erledigt: true }).eq("id", anlern.id);
      const ma = pruefe(await db.from("mitarbeiter").select("name").eq("id", anlern.mitarbeiter_id).single());
      await log(null, "chip_zugewiesen", { mitarbeiter_id: anlern.mitarbeiter_id, terminal: t.id, chip: maskeUid(uid) });
      return { ergebnis: "angelernt", name: ma.name };
    }
    if (!m.aktiv) return { ergebnis: "inaktiv", name: m.name };
    const r = await stempeln(m.id, { quelle: "terminal", terminal_id: t.id });
    let woche_offen_min: number | null = null;
    const wt = new Date(berlinTag(new Date()) + "T12:00:00Z").getUTCDay();
    if (!r.doppelt && r.typ === "gehen" && (wt === 5 || wt === 6 || wt === 0)) {
      try {
        const w = await wocheDaten(montagVonTag(berlinTag(new Date())), m.id);
        woche_offen_min = offeneMinutenWoche(w.stempel, w.verteilung);
      } catch { /* Hinweis ist optional */ }
    }
    return { ergebnis: r.doppelt ? "doppelt" : "gestempelt", name: m.name, typ: r.typ, zeit: r.zeit, woche_offen_min };
  }
  return undefined;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  if (req.method !== "POST") return antwort({ fehler: "Nur POST" }, 405);
  try {
    const b = (await req.json().catch(() => ({}))) as Body;
    const a = String(b.aktion ?? "");
    const ip = (req.headers.get("x-forwarded-for") ?? "").split(",")[0].trim();
    let r: unknown = await oeffentlich(a, b, ip);
    if (r !== undefined) return antwort(r);
    r = await alsTerminal(a, b);
    if (r !== undefined) return antwort(r);
    const ich = await nutzerAusToken(b.token);
    if (ich.pin_muss_neu && !["ich", "pin_aendern", "abmelden"].includes(a)) {
      return antwort({ fehler: "Bitte zuerst eine neue 6-stellige PIN festlegen", code: "PIN_NEU" }, 403);
    }
    r = await alsMitarbeiter(a, b, ich);
    if (r !== undefined) return antwort(r);
    if (ich.rolle !== "admin") throw new Fehler("Keine Berechtigung", 403);
    r = await alsAdmin(a, b, ich);
    if (r !== undefined) return antwort(r);
    throw new Fehler("Unbekannte Aktion");
  } catch (e) {
    const status = e instanceof Fehler ? e.status : 500;
    const msg = e instanceof Error ? e.message : "Fehler";
    if (status >= 500) console.error(e);
    return antwort({ fehler: msg }, status);
  }
});
