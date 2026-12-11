import { api, APIError, Header } from "encore.dev/api";
import { db, KrampusRun } from "./types";
import { newId, toIso, isAdult18Plus, requireSession, requireCompletedUser } from "./security";
import { fetchGroupById } from "./groups";

interface RunRow {
  id: string; title: string; date_time: string; country: string; city: string; district: string;
  federal_state: string; lat: number; lng: number; street_or_venue: string; description: string;
  organizer_user_id: string; organizer_name: string; organizer_group_id: string;
  organizer_birth_date: string; event_category?: string; created_at: Date | string;
}

function mapRun(row: RunRow, participantGroupIds: string[]): KrampusRun & { eventCategory?: string } {
  return {
    id: row.id, title: row.title, dateTime: row.date_time, country: row.country || "Österreich",
    city: row.city, district: row.district, federalState: row.federal_state, lat: row.lat, lng: row.lng,
    streetOrVenue: row.street_or_venue, description: row.description, organizerUserId: row.organizer_user_id,
    organizerName: row.organizer_name, organizerGroupId: row.organizer_group_id || undefined,
    organizerBirthDate: row.organizer_birth_date, participantGroupIds,
    eventCategory: row.event_category || "Krampuslauf", createdAt: toIso(row.created_at),
  };
}

function assertValidBrauchtumEvent(title: string, description: string, category?: string) {
  const text = `${title} ${description} ${category ?? ""}`.toLowerCase();
  const forbidden = [
    "nikolaus", "nikolausschulung", "nikolausaktion", "nikolausbesuch", "nikolofeier",
    "engerl", "engel", "christkind", "ork", "orks", "zauberer", "magier",
    "halloween", "fasching", "karneval", "zombie", "cosplay"
  ];
  for (const word of forbidden) {
    if (text.includes(word)) {
      throw APIError.invalidArgument(`Veranstaltung blockiert: „${word}“ gehört nicht in den Krampus- & Perchten-Kalender.`);
    }
  }
}

function calcSimilarity(a: string, b: string): number {
  const s1 = a.toLowerCase().replace(/[^a-z0-9äöüß]/g, "");
  const s2 = b.toLowerCase().replace(/[^a-z0-9äöüß]/g, "");
  if (!s1 || !s2) return 0;
  if (s1 === s2) return 1;
  const longer = s1.length >= s2.length ? s1 : s2;
  const shorter = s1.length >= s2.length ? s2 : s1;
  const costs = new Array<number>(shorter.length + 1);
  for (let i = 0; i <= longer.length; i++) {
    let lastValue = i;
    for (let j = 0; j <= shorter.length; j++) {
      if (i === 0) {
        costs[j] = j;
      } else if (j > 0) {
        let newValue = costs[j - 1];
        if (longer.charAt(i - 1) !== shorter.charAt(j - 1)) {
          newValue = Math.min(Math.min(newValue, lastValue), costs[j]) + 1;
        }
        costs[j - 1] = lastValue;
        lastValue = newValue;
      }
    }
    if (i > 0) costs[shorter.length] = lastValue;
  }
  return (longer.length - costs[shorter.length]) / longer.length;
}

export const listRuns = api<void, { runs: KrampusRun[] }>(
  { expose: true, method: "GET", path: "/api/runs" },
  async () => {
    const participantsMap = new Map<string, string[]>();
    for await (const p of db.query<{ run_id: string; group_id: string }>`SELECT run_id, group_id FROM run_participants ORDER BY created_at ASC`) {
      const arr = participantsMap.get(p.run_id) ?? [];
      arr.push(p.group_id);
      participantsMap.set(p.run_id, arr);
    }
    const runs: KrampusRun[] = [];
    for await (const r of db.query<RunRow>`SELECT * FROM krampus_runs ORDER BY date_time ASC`) runs.push(mapRun(r, participantsMap.get(r.id) ?? []));
    return { runs };
  }
);

export const createRun = api<{
  authorization?: Header<"Authorization">; title?: string; dateTime?: string; country?: string; city?: string;
  district?: string; federalState?: string; lat?: number; lng?: number; streetOrVenue?: string;
  description?: string; organizerBirthDate?: string; eventCategory?: string;
}, { run: KrampusRun }>(
  { expose: true, method: "POST", path: "/api/runs" },
  async (req) => {
    const { userRow } = await requireSession(req.authorization);
    const currentUser = requireCompletedUser(userRow);
    const isJudgeOrMod = currentUser.role === "super_admin" || currentUser.role === "co_judge";

    if (currentUser.role === "member") throw APIError.permissionDenied("Normale Mitglieder können keine eigenen Läufe anlegen.");
    if (currentUser.autoLocked) throw APIError.permissionDenied("Konto durch Sicherheits-Schutz gesperrt.");

    const title = (req.title ?? "").trim() || (isJudgeOrMod ? "Krampus- / Perchtenlauf" : "");
    const dateTime = (req.dateTime ?? "").trim() || (isJudgeOrMod ? new Date().toISOString().slice(0, 16) : "");
    const city = (req.city ?? "").trim() || (isJudgeOrMod ? "Ort folgt" : "");

    if (!isJudgeOrMod) {
      if (!isAdult18Plus(req.organizerBirthDate ?? "")) throw APIError.invalidArgument("Mindestalter ist 18 Jahre.");
      if (!title || !dateTime || !city) throw APIError.invalidArgument("Titel, Datum/Uhrzeit und Ort sind Pflichtfelder.");
    }
    assertValidBrauchtumEvent(title, req.description ?? "", req.eventCategory);

    const datePart = dateTime.slice(0, 10);
    const newSignature = `${datePart}|${city}|${title}|${req.streetOrVenue ?? ""}`;
    for await (const ex of db.query<RunRow>`SELECT * FROM krampus_runs`) {
      const exDatePart = (ex.date_time || "").slice(0, 10);
      const exSignature = `${exDatePart}|${ex.city}|${ex.title}|${ex.street_or_venue}`;
      const overallSim = calcSimilarity(newSignature, exSignature);
      const sameDayAndPlace = datePart && exDatePart === datePart && calcSimilarity(city, ex.city) >= 0.85 && calcSimilarity(title, ex.title) >= 0.7;
      if (overallSim >= 0.85 || sameDayAndPlace) {
        throw APIError.alreadyExists(`Doppelter Eintrag blockiert: Diese Veranstaltung („${ex.title}“ in ${ex.city} am ${exDatePart}) ist bereits vorhanden.`);
      }
    }

    let organizerName = isJudgeOrMod ? "Admin" : currentUser.displayName;
    if (!isJudgeOrMod && currentUser.groupId) {
      const grp = await fetchGroupById(currentUser.groupId);
      if (grp?.moderation.status === "banned") throw APIError.permissionDenied("Gesperrte Gruppen können keine Läufe anlegen.");
      if (grp) organizerName = grp.name;
    }

    const id = newId("run");
    const category = (req.eventCategory || "Krampuslauf").trim().slice(0, 80);
    await db.exec`
      INSERT INTO krampus_runs (id, title, date_time, country, city, district, federal_state, lat, lng, street_or_venue, description, organizer_user_id, organizer_name, organizer_group_id, organizer_birth_date, event_category)
      VALUES (${id}, ${title.slice(0, 160)}, ${dateTime.slice(0, 64)}, ${(req.country || "Österreich").trim().slice(0, 80)}, ${city.slice(0, 100)}, ${(req.district ?? "").trim().slice(0, 100)}, ${(req.federalState ?? "").trim().slice(0, 100)}, ${Number.isFinite(req.lat) ? Number(req.lat) : 47.5162}, ${Number.isFinite(req.lng) ? Number(req.lng) : 14.5501}, ${(req.streetOrVenue ?? "").trim().slice(0, 200)}, ${(req.description ?? "").trim().slice(0, 2000)}, ${currentUser.id}, ${organizerName}, ${isJudgeOrMod ? "" : (currentUser.groupId ?? "")}, ${isJudgeOrMod ? "1980-01-01" : (req.organizerBirthDate ?? "")}, ${category})
    `;
    if (!isJudgeOrMod && currentUser.groupId) {
      await db.exec`INSERT INTO run_participants (run_id, group_id) VALUES (${id}, ${currentUser.groupId}) ON CONFLICT DO NOTHING`;
    }
    const row = await db.queryRow<RunRow>`SELECT * FROM krampus_runs WHERE id = ${id}`;
    return { run: mapRun(row!, !isJudgeOrMod && currentUser.groupId ? [currentUser.groupId] : []) };
  }
);

async function getParticipantIds(runId: string): Promise<string[]> {
  const ids: string[] = [];
  for await (const row of db.query<{ group_id: string }>`SELECT group_id FROM run_participants WHERE run_id = ${runId} ORDER BY created_at ASC`) ids.push(row.group_id);
  return ids;
}

export const addRunParticipant = api<{ authorization?: Header<"Authorization">; runId: string; groupId: string }, { participantGroupIds: string[] }>(
  { expose: true, method: "POST", path: "/api/runs/:runId/participants" },
  async ({ authorization, runId, groupId }) => {
    const { userRow } = await requireSession(authorization);
    const currentUser = requireCompletedUser(userRow);
    const group = await fetchGroupById(groupId);
    const run = await db.queryRow<{ organizer_user_id: string }>`SELECT organizer_user_id FROM krampus_runs WHERE id = ${runId}`;
    const isAdmin = ["super_admin", "co_judge"].includes(currentUser.role);
    const isRunOrganizer = run?.organizer_user_id === currentUser.id;
    const isGroupOwner = group && (group.ownerUserId === currentUser.id || currentUser.groupId === groupId);
    if (!group || (!isAdmin && !isRunOrganizer && !isGroupOwner)) throw APIError.permissionDenied("Keine Berechtigung.");
    await db.exec`INSERT INTO run_participants (run_id, group_id) VALUES (${runId}, ${groupId}) ON CONFLICT DO NOTHING`;
    return { participantGroupIds: await getParticipantIds(runId) };
  }
);

export const removeRunParticipant = api<{ authorization?: Header<"Authorization">; runId: string; groupId: string }, { participantGroupIds: string[] }>(
  { expose: true, method: "DELETE", path: "/api/runs/:runId/participants/:groupId" },
  async ({ authorization, runId, groupId }) => {
    const { userRow } = await requireSession(authorization);
    const currentUser = requireCompletedUser(userRow);
    const group = await fetchGroupById(groupId);
    const run = await db.queryRow<{ organizer_user_id: string }>`SELECT organizer_user_id FROM krampus_runs WHERE id = ${runId}`;
    const isAdmin = ["super_admin", "co_judge"].includes(currentUser.role);
    const isRunOrganizer = run?.organizer_user_id === currentUser.id;
    const isGroupOwner = group && (group.ownerUserId === currentUser.id || currentUser.groupId === groupId);
 if (!group || (!isAdmin && !isRunOrganizer && !isGroupOwner)) throw APIError.permissionDenied("Keine Berechtigung.");
    await db.exec`DELETE FROM run_participants WHERE run_id = ${runId} AND group_id = ${groupId}`;
    return { participantGroupIds: await getParticipantIds(runId) };
  }
);
