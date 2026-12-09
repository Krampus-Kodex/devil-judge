import { api, APIError, Header } from "encore.dev/api";
import {
  db, ensureSchema, newId, toIso, hashPassword, verifyPassword,
  sanitizeImageUrl, isAdult18Plus, detectJudgeAbuse,
  mapAuthUser, mapAppUser, createSession, requireSession,
  requireCompletedUser, requireJudge, mapMember, mapGroup, fetchGroupById,
  UserRole, ModerationStatus, ReportStatus, AuthSessionUser, AppUser,
  GroupMember, KrampusGroup, KrampusRun, IncidentReport, ChatMessage,
  BannedPerson, UserRow, GroupRow, MemberRow
} from "./helpers";

interface RegisterRequest { username: string; email: string; password: string; }
interface LoginRequest { email: string; password: string; }
interface AuthResponse { token: string; authUser: AuthSessionUser; user: AppUser | null; }
interface AuthHeaderOnly { authorization?: Header<"Authorization">; }
interface MeResponse { authUser: AuthSessionUser; user: AppUser | null; }
interface OkResponse { ok: boolean; }

export const register = api<RegisterRequest, AuthResponse>(
  { expose: true, method: "POST", path: "/api/auth/register" },
  async ({ username, email, password }) => {
    await ensureSchema();
    const cleanUsername = username.trim().slice(0, 120);
    const cleanEmail = email.trim().toLowerCase();
    if (cleanUsername.length < 2) throw APIError.invalidArgument("Bitte einen Benutzernamen mit mindestens 2 Zeichen eingeben.");
    if (!cleanEmail || !cleanEmail.includes("@")) throw APIError.invalidArgument("Bitte eine gültige E-Mail-Adresse eingeben.");
    if (!password || password.length < 6) throw APIError.invalidArgument("Das Passwort muss mindestens 6 Zeichen lang sein.");
    const existing = await db.queryRow<{ id: string }>`SELECT id FROM app_users WHERE email = ${cleanEmail}`;
    if (existing) throw APIError.alreadyExists("Diese E-Mail-Adresse ist bereits registriert.");
    const id = newId("usr");
    const passwordHash = await hashPassword(password);
    await db.exec`INSERT INTO app_users (id, email, username, password_hash, email_verified) VALUES (${id}, ${cleanEmail}, ${cleanUsername}, ${passwordHash}, TRUE)`;
    const userRow = await db.queryRow<UserRow>`SELECT * FROM app_users WHERE id = ${id}`;
    const token = await createSession(id);
    return { token, authUser: mapAuthUser(userRow!), user: null };
  }
);

export const login = api<LoginRequest, AuthResponse>(
  { expose: true, method: "POST", path: "/api/auth/login" },
  async ({ email, password }) => {
    await ensureSchema();
    const cleanEmail = email.trim().toLowerCase();
    const userRow = await db.queryRow<UserRow>`SELECT * FROM app_users WHERE email = ${cleanEmail}`;
    if (!userRow || !(await verifyPassword(password, userRow.password_hash))) {
      throw APIError.unauthenticated("E-Mail-Adresse oder Passwort ist falsch.");
    }
    const token = await createSession(userRow.id);
    return { token, authUser: mapAuthUser(userRow), user: mapAppUser(userRow) };
  }
);

export const judgeLogin = api<LoginRequest, AuthResponse>(
  { expose: true, method: "POST", path: "/api/auth/judge-login" },
  async ({ email, password }) => {
    await ensureSchema();
    const cleanEmail = email.trim().toLowerCase();
    if (!cleanEmail || !cleanEmail.includes("@") || !password) {
      throw APIError.invalidArgument("Bitte JUDGE E-Mail-Adresse und Passwort eingeben.");
    }
    const existingJudge = await db.queryRow<UserRow>`SELECT * FROM app_users WHERE role = 'super_admin' LIMIT 1`;
    if (!existingJudge) {
      const existingUser = await db.queryRow<UserRow>`SELECT * FROM app_users WHERE email = ${cleanEmail}`;
      if (existingUser) {
        if (!(await verifyPassword(password, existingUser.password_hash))) throw APIError.unauthenticated("Falsches Passwort.");
        await db.exec`UPDATE app_users SET role = 'super_admin', display_name = 'JUDGE' WHERE id = ${existingUser.id}`;
        const promoted = await db.queryRow<UserRow>`SELECT * FROM app_users WHERE id = ${existingUser.id}`;
        const token = await createSession(promoted!.id);
        return { token, authUser: mapAuthUser(promoted!), user: mapAppUser(promoted!) };
      }
      if (password.length < 8) throw APIError.invalidArgument("Das JUDGE-Passwort muss beim Erst-Setup mindestens 8 Zeichen haben.");
      const id = newId("judge");
      const passwordHash = await hashPassword(password);
      await db.exec`INSERT INTO app_users (id, email, username, password_hash, email_verified, display_name, role) VALUES (${id}, ${cleanEmail}, 'JUDGE', ${passwordHash}, TRUE, 'JUDGE', 'super_admin')`;
      const created = await db.queryRow<UserRow>`SELECT * FROM app_users WHERE id = ${id}`;
      const token = await createSession(created!.id);
      return { token, authUser: mapAuthUser(created!), user: mapAppUser(created!) };
    }
    const target = await db.queryRow<UserRow>`SELECT * FROM app_users WHERE email = ${cleanEmail} AND role = 'super_admin'`;
    if (!target || !(await verifyPassword(password, target.password_hash))) {
      throw APIError.permissionDenied("Zugriff verweigert: Ungültige JUDGE-Zugangsdaten.");
    }
    const token = await createSession(target.id);
    return { token, authUser: mapAuthUser(target), user: mapAppUser(target) };
  }
);

export const authMe = api<AuthHeaderOnly, MeResponse>(
  { expose: true, method: "GET", path: "/api/auth/me" },
  async ({ authorization }) => {
    const { userRow } = await requireSession(authorization);
    return { authUser: mapAuthUser(userRow), user: mapAppUser(userRow) };
  }
);

export const logout = api<AuthHeaderOnly, OkResponse>(
  { expose: true, method: "POST", path: "/api/auth/logout" },
  async ({ authorization }) => {
    const { tokenHash } = await requireSession(authorization);
    await db.exec`DELETE FROM user_sessions WHERE token_hash = ${tokenHash}`;
    return { ok: true };
  }
);

export const resendVerification = api<AuthHeaderOnly, OkResponse>(
  { expose: true, method: "POST", path: "/api/auth/resend-verification" },
  async ({ authorization }) => {
    const { userRow } = await requireSession(authorization);
    await db.exec`UPDATE app_users SET email_verified = TRUE WHERE id = ${userRow.id}`;
    return { ok: true };
  }
);

interface CompleteRegistrationRequest {
  authorization?: Header<"Authorization">; role: "organizer" | "group"; displayName: string; birthDate: string;
  groupName?: string; country?: string; originCity?: string; originDistrict?: string; federalState?: string;
  foundedYear?: number; description?: string; logoUrl?: string; bannerUrl?: string; lat?: number; lng?: number;
}
interface CompleteRegistrationResponse { user: AppUser; group?: KrampusGroup; }

export const completeRegistration = api<CompleteRegistrationRequest, CompleteRegistrationResponse>(
  { expose: true, method: "POST", path: "/api/users/complete-registration" },
  async (req) => {
    const { userRow } = await requireSession(req.authorization);
    const displayName = req.displayName.trim().slice(0, 120);
    if (!displayName) throw APIError.invalidArgument("Bitte einen vollständigen Namen angeben.");
    if (!isAdult18Plus(req.birthDate)) throw APIError.invalidArgument("Altersprüfung fehlgeschlagen: Mindestalter ist 18 Jahre.");
    if (req.role === "organizer") {
      await db.exec`UPDATE app_users SET display_name = ${displayName}, role = 'organizer', birth_date = ${req.birthDate} WHERE id = ${userRow.id}`;
      const updated = await db.queryRow<UserRow>`SELECT * FROM app_users WHERE id = ${userRow.id}`;
      return { user: mapAppUser(updated!)! };
    }
    const groupName = (req.groupName ?? "").trim().slice(0, 140);
    const country = (req.country ?? "Österreich").trim().slice(0, 80) || "Österreich";
    const originCity = (req.originCity ?? "").trim().slice(0, 100);
    const originDistrict = (req.originDistrict ?? "").trim().slice(0, 100);
    const federalState = (req.federalState ?? "").trim().slice(0, 100);
    const foundedYear = Number(req.foundedYear);
    const currentYear = new Date().getFullYear();
    if (!groupName || !originCity || !federalState || Number.isNaN(foundedYear) || foundedYear < 1850 || foundedYear > currentYear) {
      throw APIError.invalidArgument("Bitte alle Pflichtfelder der Gruppe ausfüllen.");
    }
    const groupId = userRow.group_id || newId("grp");
    const lat = Number.isFinite(req.lat) ? Number(req.lat) : 47.5162;
    const lng = Number.isFinite(req.lng) ? Number(req.lng) : 14.5501;
    const logoUrl = sanitizeImageUrl(req.logoUrl);
    const bannerUrl = sanitizeImageUrl(req.bannerUrl);
    const description = (req.description ?? "").trim().slice(0, 1500);
    await db.exec`
      INSERT INTO krampus_groups (id, name, country, origin_city, origin_district, federal_state, founded_year, lat, lng, description, leader_name, logo_url, banner_url, owner_user_id)
      VALUES (${groupId}, ${groupName}, ${country}, ${originCity}, ${originDistrict}, ${federalState}, ${foundedYear}, ${lat}, ${lng}, ${description}, ${displayName}, ${logoUrl}, ${bannerUrl}, ${userRow.id})
      ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, country = EXCLUDED.country, origin_city = EXCLUDED.origin_city, origin_district = EXCLUDED.origin_district, federal_state = EXCLUDED.federal_state, founded_year = EXCLUDED.founded_year, lat = EXCLUDED.lat, lng = EXCLUDED.lng, description = EXCLUDED.description, leader_name = EXCLUDED.leader_name, logo_url = EXCLUDED.logo_url, banner_url = EXCLUDED.banner_url
    `;
    await db.exec`UPDATE app_users SET display_name = ${displayName}, role = 'group', birth_date = ${req.birthDate}, group_id = ${groupId} WHERE id = ${userRow.id}`;
    const updatedUser = await db.queryRow<UserRow>`SELECT * FROM app_users WHERE id = ${userRow.id}`;
    const createdGroup = await fetchGroupById(groupId);
    return { user: mapAppUser(updatedUser!)!, group: createdGroup ?? undefined };
  }
);

export const autoLockSelf = api<{ authorization?: Header<"Authorization">; reason: string }, OkResponse>(
  { expose: true, method: "POST", path: "/api/users/auto-lock" },
  async ({ authorization, reason }) => {
    const { userRow } = await requireSession(authorization);
    if (userRow.role === "super_admin") return { ok: true };
    const nowIso = new Date().toISOString();
    const cleanReason = reason.trim().slice(0, 600) || "JUDGE-Auto-Schutz ausgelöst.";
    await db.exec`UPDATE app_users SET auto_locked = TRUE, auto_lock_reason = ${cleanReason}, auto_locked_at = ${nowIso}, judge_red_star = TRUE, judge_red_star_reason = ${cleanReason}, judge_red_star_at = ${nowIso} WHERE id = ${userRow.id}`;
    return { ok: true };
  }
);

export const listUsers = api<AuthHeaderOnly, { users: AppUser[] }>(
  { expose: true, method: "GET", path: "/api/users" },
  async ({ authorization }) => {
    const { userRow } = await requireSession(authorization);
    requireJudge(userRow);
    const users: AppUser[] = [];
    for await (const row of db.query<UserRow>`SELECT * FROM app_users ORDER BY created_at DESC`) {
      const mapped = mapAppUser(row);
      if (mapped) users.push(mapped);
    }
    return { users };
  }
);

export const unlockUser = api<{ authorization?: Header<"Authorization">; userId: string }, { user: AppUser }>(
  { expose: true, method: "PATCH", path: "/api/users/:userId/unlock" },
  async ({ authorization, userId }) => {
    const { userRow } = await requireSession(authorization);
    requireJudge(userRow);
    await db.exec`UPDATE app_users SET auto_locked = FALSE, auto_lock_reason = '', auto_locked_at = '' WHERE id = ${userId}`;
    const target = await db.queryRow<UserRow>`SELECT * FROM app_users WHERE id = ${userId}`;
    if (!target || !target.role) throw APIError.notFound("Benutzer nicht gefunden.");
    return { user: mapAppUser(target)! };
  }
);



  interface RunRow {
  id: string; title: string; date_time: string; country: string; city: string; district: string;
  federal_state: string; lat: number; lng: number; street_or_venue: string; description: string;
  organizer_user_id: string; organizer_name: string; organizer_group_id: string;
  organizer_birth_date: string; created_at: Date | string;
}

function mapRun(row: RunRow, participantGroupIds: string[]): KrampusRun {
  return {
    id: row.id, title: row.title, dateTime: row.date_time, country: row.country || "Österreich",
    city: row.city, district: row.district, federalState: row.federal_state, lat: row.lat, lng: row.lng,
    streetOrVenue: row.street_or_venue, description: row.description, organizerUserId: row.organizer_user_id,
    organizerName: row.organizer_name, organizerGroupId: row.organizer_group_id || undefined,
    organizerBirthDate: row.organizer_birth_date, participantGroupIds, createdAt: toIso(row.created_at),
  };
}

export const listRuns = api<void, { runs: KrampusRun[] }>(
  { expose: true, method: "GET", path: "/api/runs" },
  async () => {
    await ensureSchema();
    const participantsMap = new Map<string, string[]>();
    for await (const p of db.query<{ run_id: string; group_id: string }>`SELECT run_id, group_id FROM run_participants ORDER BY created_at ASC`) {
      const arr = participantsMap.get(p.run_id) ?? [];
      arr.push(p.group_id);
      participantsMap.set(p.run_id, arr);
    }
    const runs: KrampusRun[] = [];
    for await (const r of db.query<RunRow>`SELECT * FROM krampus_runs ORDER BY date_time ASC`) {
      runs.push(mapRun(r, participantsMap.get(r.id) ?? []));
    }
    return { runs };
  }
);

export const createRun = api<{
  authorization?: Header<"Authorization">; title: string; dateTime: string; country: string; city: string;
  district: string; federalState: string; lat: number; lng: number; streetOrVenue: string;
  description: string; organizerBirthDate: string;
}, { run: KrampusRun }>(
  { expose: true, method: "POST", path: "/api/runs" },
  async (req) => {
    const { userRow } = await requireSession(req.authorization);
    const currentUser = requireCompletedUser(userRow);
    if (currentUser.autoLocked) throw APIError.permissionDenied("Konto durch JUDGE-Auto-Schutz gesperrt.");
    if (!isAdult18Plus(req.organizerBirthDate)) throw APIError.invalidArgument("Altersprüfung fehlgeschlagen: Mindestalter 18 Jahre.");
    let organizerName = currentUser.displayName;
    if (currentUser.groupId) {
      const grp = await fetchGroupById(currentUser.groupId);
      if (grp?.moderation.status === "banned") throw APIError.permissionDenied("Gesperrte Gruppen können keine neuen Läufe anlegen.");
      if (grp) organizerName = grp.name;
    }
    const title = req.title.trim().slice(0, 160);
    const city = req.city.trim().slice(0, 100);
    const streetOrVenue = req.streetOrVenue.trim().slice(0, 200);
    if (!title || !req.dateTime.trim() || !city || !streetOrVenue) {
      throw APIError.invalidArgument("Titel, Datum/Uhrzeit, Ort und Treffpunkt sind Pflichtfelder.");
    }
    const id = newId("run");
    const lat = Number.isFinite(req.lat) ? req.lat : 47.5162;
    const lng = Number.isFinite(req.lng) ? req.lng : 14.5501;
    await db.exec`
      INSERT INTO krampus_runs (id, title, date_time, country, city, district, federal_state, lat, lng, street_or_venue, description, organizer_user_id, organizer_name, organizer_group_id, organizer_birth_date)
      VALUES (${id}, ${title}, ${req.dateTime.slice(0, 64)}, ${(req.country || "Österreich").trim().slice(0, 80)}, ${city}, ${req.district.trim().slice(0, 100)}, ${req.federalState.trim().slice(0, 100)}, ${lat}, ${lng}, ${streetOrVenue}, ${req.description.trim().slice(0, 2000)}, ${currentUser.id}, ${organizerName}, ${currentUser.groupId ?? ""}, ${req.organizerBirthDate})
    `;
    if (currentUser.groupId) {
      await db.exec`INSERT INTO run_participants (run_id, group_id) VALUES (${id}, ${currentUser.groupId}) ON CONFLICT DO NOTHING`;
    }
    const row = await db.queryRow<RunRow>`SELECT * FROM krampus_runs WHERE id = ${id}`;
    return { run: mapRun(row!, currentUser.groupId ? [currentUser.groupId] : []) };
  }
);

async function getParticipantGroupIds(runId: string): Promise<string[]> {
  const ids: string[] = [];
  for await (const row of db.query<{ group_id: string }>`SELECT group_id FROM run_participants WHERE run_id = ${runId} ORDER BY created_at ASC`) {
    ids.push(row.group_id);
  }
  return ids;
}

export const addRunParticipant = api<{ authorization?: Header<"Authorization">; runId: string; groupId: string }, { participantGroupIds: string[] }>(
  { expose: true, method: "POST", path: "/api/runs/:runId/participants" },
  async ({ authorization, runId, groupId }) => {
    const { userRow } = await requireSession(authorization);
    const currentUser = requireCompletedUser(userRow);
    const group = await fetchGroupById(groupId);
    if (!group) throw APIError.notFound("Gruppe nicht gefunden.");
    if (currentUser.role !== "super_admin" && group.ownerUserId !== currentUser.id && currentUser.groupId !== groupId) {
      throw APIError.permissionDenied("Keine Berechtigung für diese Gruppe.");
    }
    if (currentUser.autoLocked || group.moderation.status === "banned") {
      throw APIError.permissionDenied("Gesperrte Nutzer oder Gruppen dürfen keinem Lauf beitreten.");
    }
    const runExists = await db.queryRow<{ id: string }>`SELECT id FROM krampus_runs WHERE id = ${runId}`;
    if (!runExists) throw APIError.notFound("Lauf nicht gefunden.");
    await db.exec`INSERT INTO run_participants (run_id, group_id) VALUES (${runId}, ${groupId}) ON CONFLICT DO NOTHING`;
    return { participantGroupIds: await getParticipantGroupIds(runId) };
  }
);

export const removeRunParticipant = api<{ authorization?: Header<"Authorization">; runId: string; groupId: string }, { participantGroupIds: string[] }>(
  { expose: true, method: "DELETE", path: "/api/runs/:runId/participants/:groupId" },
  async ({ authorization, runId, groupId }) => {
    const { userRow } = await requireSession(authorization);
    const currentUser = requireCompletedUser(userRow);
    const group = await fetchGroupById(groupId);
    if (!group) throw APIError.notFound("Gruppe nicht gefunden.");
    if (currentUser.role !== "super_admin" && group.ownerUserId !== currentUser.id && currentUser.groupId !== groupId) {
      throw APIError.permissionDenied("Keine Berechtigung für diese Gruppe.");
    }
    await db.exec`DELETE FROM run_participants WHERE run_id = ${runId} AND group_id = ${groupId}`;
    return { participantGroupIds: await getParticipantGroupIds(runId) };
  }
);

export const listGroups = api<void, { groups: KrampusGroup[] }>(
  { expose: true, method: "GET", path: "/api/groups" },
  async () => {
    await ensureSchema();
    const membersMap = new Map<string, GroupMember[]>();
    for await (const m of db.query<MemberRow>`SELECT * FROM group_members ORDER BY added_at ASC`) {
      const list = membersMap.get(m.group_id) ?? [];
      list.push(mapMember(m));
      membersMap.set(m.group_id, list);
    }
    const groups: KrampusGroup[] = [];
    for await (const g of db.query<GroupRow>`SELECT * FROM krampus_groups ORDER BY name ASC`) {
      groups.push(mapGroup(g, membersMap.get(g.id) ?? []));
    }
    return { groups };
  }
);

export const updateGroup = api<{
  authorization?: Header<"Authorization">; groupId: string; name: string; country: string; originCity: string;
  originDistrict: string; federalState: string; foundedYear: number; lat: number; lng: number;
  description: string; leaderName: string; logoUrl?: string; bannerUrl?: string;
}, { group: KrampusGroup }>(
  { expose: true, method: "PATCH", path: "/api/groups/:groupId" },
  async (req) => {
    const { userRow } = await requireSession(req.authorization);
    const currentUser = requireCompletedUser(userRow);
    const group = await fetchGroupById(req.groupId);
    if (!group) throw APIError.notFound("Gruppe nicht gefunden.");
    if (currentUser.role !== "super_admin" && group.ownerUserId !== currentUser.id && currentUser.groupId !== req.groupId) {
      throw APIError.permissionDenied("Keine Berechtigung zum Bearbeiten dieser Gruppe.");
    }
    const logoUrl = req.logoUrl !== undefined ? sanitizeImageUrl(req.logoUrl) : group.logoUrl ?? "";
    const bannerUrl = req.bannerUrl !== undefined ? sanitizeImageUrl(req.bannerUrl) : group.bannerUrl ?? "";
    await db.exec`
      UPDATE krampus_groups SET name = ${req.name.trim().slice(0, 140)}, country = ${(req.country.trim() || "Österreich").slice(0, 80)}, origin_city = ${req.originCity.trim().slice(0, 100)}, origin_district = ${req.originDistrict.trim().slice(0, 100)}, federal_state = ${req.federalState.trim().slice(0, 100)}, founded_year = ${Number(req.foundedYear)}, lat = ${Number.isFinite(req.lat) ? req.lat : group.lat}, lng = ${Number.isFinite(req.lng) ? req.lng : group.lng}, description = ${req.description.trim().slice(0, 1500)}, leader_name = ${(req.leaderName.trim() || group.leaderName).slice(0, 120)}, logo_url = ${logoUrl}, banner_url = ${bannerUrl}
      WHERE id = ${req.groupId}
    `;
    return { group: (await fetchGroupById(req.groupId))! };
  }
);

export const addGroupMember = api<{
  authorization?: Header<"Authorization">; groupId: string; displayName: string; clubRole: string;
  runRole: string; isUnder18: boolean; photoUrl?: string; consentConfirmed: boolean;
}, { member: GroupMember }>(
  { expose: true, method: "POST", path: "/api/groups/:groupId/members" },
  async (req) => {
    const { userRow } = await requireSession(req.authorization);
    const currentUser = requireCompletedUser(userRow);
    const group = await fetchGroupById(req.groupId);
    if (!group) throw APIError.notFound("Gruppe nicht gefunden.");
    if (currentUser.role !== "super_admin" && group.ownerUserId !== currentUser.id && currentUser.groupId !== req.groupId) {
