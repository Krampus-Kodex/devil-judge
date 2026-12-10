import { api, APIError, Header } from "encore.dev/api";
import { db, KrampusRun } from "./types";
import { toIso, requireSession, requireCompletedUser } from "./security";

export const updateRun = api<{
  authorization?: Header<"Authorization">; runId: string; title?: string; dateTime?: string;
  country?: string; city?: string; district?: string; federalState?: string;
  lat?: number; lng?: number; streetOrVenue?: string; description?: string; eventCategory?: string;
}, { run: KrampusRun }>(
  { expose: true, method: "PATCH", path: "/api/runs/:runId" },
  async (req) => {
    const { userRow } = await requireSession(req.authorization);
    const currentUser = requireCompletedUser(userRow);
    const ex = await db.queryRow<any>`SELECT * FROM krampus_runs WHERE id = ${req.runId}`;
    if (!ex) throw APIError.notFound("Veranstaltung nicht gefunden.");
    const isOwner = ex.organizer_user_id === currentUser.id || (ex.organizer_group_id !== "" && ex.organizer_group_id === currentUser.groupId);
    if (currentUser.role !== "super_admin" && !isOwner) throw APIError.permissionDenied("Keine Berechtigung.");

    const title = req.title !== undefined ? req.title.trim().slice(0, 160) : ex.title;
    const dateTime = req.dateTime !== undefined ? req.dateTime.trim().slice(0, 64) : ex.date_time;
    const country = req.country !== undefined ? req.country.trim().slice(0, 80) : ex.country;
    const city = req.city !== undefined ? req.city.trim().slice(0, 100) : ex.city;
    const district = req.district !== undefined ? req.district.trim().slice(0, 100) : ex.district;
    const federalState = req.federalState !== undefined ? req.federalState.trim().slice(0, 100) : ex.federal_state;
    const lat = Number.isFinite(req.lat) ? Number(req.lat) : ex.lat;
    const lng = Number.isFinite(req.lng) ? Number(req.lng) : ex.lng;
    const streetOrVenue = req.streetOrVenue !== undefined ? req.streetOrVenue.trim().slice(0, 200) : ex.street_or_venue;
    const description = req.description !== undefined ? req.description.trim().slice(0, 2000) : ex.description;
    const eventCategory = req.eventCategory !== undefined ? req.eventCategory.trim().slice(0, 80) : (ex.event_category || "Krampuslauf");

    const text = `${title} ${description} ${eventCategory}`.toLowerCase();
    for (const w of ["nikolaus", "nikolausschulung", "engerl", "engel", "christkind", "ork", "orks", "zauberer", "halloween", "fasching"]) {
      if (text.includes(w)) throw APIError.invalidArgument(`Blockiert: „${w}“ ist nicht erlaubt.`);
    }

    await db.exec`UPDATE krampus_runs SET title=${title}, date_time=${dateTime}, country=${country}, city=${city}, district=${district}, federal_state=${federalState}, lat=${lat}, lng=${lng}, street_or_venue=${streetOrVenue}, description=${description}, event_category=${eventCategory} WHERE id=${req.runId}`;
    const u = await db.queryRow<any>`SELECT * FROM krampus_runs WHERE id = ${req.runId}`;
    const ids: string[] = [];
    for await (const row of db.query<{ group_id: string }>`SELECT group_id FROM run_participants WHERE run_id = ${req.runId}`) ids.push(row.group_id);
    return { run: { id: u.id, title: u.title, dateTime: u.date_time, country: u.country, city: u.city, district: u.district, federalState: u.federal_state, lat: u.lat, lng: u.lng, streetOrVenue: u.street_or_venue, description: u.description, organizerUserId: u.organizer_user_id, organizerName: u.organizer_name, organizerGroupId: u.organizer_group_id || undefined, organizerBirthDate: u.organizer_birth_date, participantGroupIds: ids, createdAt: toIso(u.created_at) } };
  }
);

export const deleteRun = api<{ authorization?: Header<"Authorization">; runId: string }, { ok: boolean }>(
  { expose: true, method: "DELETE", path: "/api/runs/:runId" },
  async ({ authorization, runId }) => {
    const { userRow } = await requireSession(authorization);
    const currentUser = requireCompletedUser(userRow);
    const ex = await db.queryRow<any>`SELECT * FROM krampus_runs WHERE id = ${runId}`;
    if (!ex) throw APIError.notFound("Veranstaltung nicht gefunden.");
    const isOwner = ex.organizer_user_id === currentUser.id || (ex.organizer_group_id !== "" && ex.organizer_group_id === currentUser.groupId);
    if (currentUser.role !== "super_admin" && !isOwner) throw APIError.permissionDenied("Keine Berechtigung.");
    await db.exec`DELETE FROM krampus_runs WHERE id = ${runId}`;
    return { ok: true };
  }
);
