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
    eventCategory: row.event_category || "krampuslauf", createdAt: toIso(row.created_at),
  };
}

function assertValidBrauchtumEvent(title: string, description: string, category?: string) {
  const allowedCategories = ["krampuslauf", "perchtenlauf", "maskenausstellung", "brauchtumsmesse"];
  const cat = (category || "krampuslauf").toLowerCase().trim();
  if (!allowedCategories.includes(cat)) {
    throw APIError.invalidArgument("Erlaubt sind ausschließlich: Krampuslauf, Perchtenlauf, Maskenausstellung oder Brauchtumsmesse.");
  }
  const text = `${title} ${description}`.toLowerCase();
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

export const createRun = api<{ authorization?: Header<"Authorization">; title: string; dateTime: string; country: string; city: string; district: string; federalState: string; lat: number; lng: number; streetOrVenue: string; description: string; organizerBirthDate: string; eventCategory?: string; }, { run: KrampusRun }>(
  { expose: true, method: "POST", path: "/api/runs" },
  async (req) => {
    const { userRow } = await requireSession(req.authorization);
    const currentUser = requireCompletedUser(userRow);
    if (currentUser.role === "member") throw APIError.permissionDenied("Normale Mitglieder können keine eigenen Läufe anlegen.");
    if (currentUser.autoLocked) throw APIError.permissionDenied("Konto durch JUDGE-Auto-Schutz gesperrt.");
    if (!isAdult18Plus(req.organizerBirthDate)) throw APIError.invalidArgument("Mindestalter ist 18 Jahre.");
    assertValidBrauchtumEvent(req.title, req.description, req.eventCategory);
    let organizerName = currentUser.displayName;
    if (currentUser.groupId) {
      const grp = await fetchGroupById(currentUser.groupId);
      if (grp?.moderation.status === "banned") throw APIError.permissionDenied("Gesperrte Gruppen können keine Läufe anlegen.");
      if (grp) organizerName = grp.name;
    }
    const id = newId("run");
    const category = (req.eventCategory || "krampuslauf").toLowerCase().trim();
    await db.exec`INSERT INTO krampus_runs (id, title, date_time, country, city, district, federal_state, lat, lng, street_or_venue, description, organizer_user_id, organizer_name, organizer_group_id, organizer_birth_date, event_category) VALUES (${id}, ${req.title.trim().slice(0, 160)}, ${req.dateTime.slice(0, 64)}, ${(req.country || "Österreich").trim().slice(0, 80)}, ${req.city.trim().slice(0, 100)}, ${req.district.trim().slice(0, 100)}, ${req.federalState.trim().slice(0, 100)}, ${Number.isFinite(req.lat) ? req.lat : 47.5162}, ${Number.isFinite(req.lng) ? req.lng : 14.5501}, ${req.streetOrVenue.trim().slice(0, 200)}, ${req.description.trim().slice(0, 2000)}, ${currentUser.id}, ${organizerName}, ${currentUser.groupId ?? ""}, ${req.organizerBirthDate}, ${category})`;
    if (currentUser.groupId) await db.exec`INSERT INTO run_participants (run_id, group_id) VALUES (${id}, ${currentUser.groupId}) ON CONFLICT DO NOTHING`;
    const row = await db.queryRow<RunRow>`SELECT * FROM krampus_runs WHERE id = ${id}`;
    return { run: mapRun(row!, currentUser.groupId ? [currentUser.groupId] : []) };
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
    if (!group || (currentUser.role !== "super_admin" && group.ownerUserId !== currentUser.id && currentUser.groupId !== groupId)) throw APIError.permissionDenied("Keine Berechtigung.");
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
    if (!group || (currentUser.role !== "super_admin" && group.ownerUserId !== currentUser.id && currentUser.groupId !== groupId)) throw APIError.permissionDenied("Keine Berechtigung.");
    await db.exec`DELETE FROM run_participants WHERE run_id = ${runId} AND group_id = ${groupId}`;
    return { participantGroupIds: await getParticipantIds(runId) };
  }
);
