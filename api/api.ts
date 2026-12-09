import crypto from "node:crypto";
import { promisify } from "node:util";
import { APIError } from "encore.dev/api";
import { SQLDatabase } from "encore.dev/storage/sqldb";

const scryptAsync = promisify(crypto.scrypt);
export const db = new SQLDatabase("deviljudge", { migrations: "./migrations" });

export type UserRole = "super_admin" | "organizer" | "group";
export type ModerationStatus = "clean" | "warned" | "brutal" | "banned";
export type ReportStatus = "open" | "reviewed" | "dismissed";

export interface AuthSessionUser {
  id: string;
  email: string;
  username?: string;
  emailVerified: boolean;
}

export interface AppUser {
  id: string;
  email: string;
  displayName: string;
  role: UserRole;
  birthDate?: string;
  groupId?: string;
  createdAt: string;
  autoLocked?: boolean;
  autoLockReason?: string;
  autoLockedAt?: string;
  judgeRedStar?: boolean;
  judgeRedStarReason?: string;
  judgeRedStarAt?: string;
}

export interface GroupMember {
  id: string;
  displayName: string;
  clubRole: string;
  runRole: string;
  isUnder18: boolean;
  photoUrl?: string;
  consentConfirmed: true;
  addedAt: string;
}

export interface GroupModeration {
  status: ModerationStatus;
  incidentEvent: string;
  incidentDescription: string;
  incidentSource: string;
  updatedAt: string;
  updatedBy: string;
}

export interface KrampusGroup {
  id: string;
  name: string;
  country: string;
  originCity: string;
  originDistrict: string;
  federalState: string;
  foundedYear: number;
  lat: number;
  lng: number;
  description: string;
  leaderName: string;
  logoUrl?: string;
  bannerUrl?: string;
  ownerUserId: string;
  members: GroupMember[];
  moderation: GroupModeration;
  createdAt: string;
}

export interface KrampusRun {
  id: string;
  title: string;
  dateTime: string;
  country?: string;
  city: string;
  district: string;
  federalState: string;
  lat: number;
  lng: number;
  streetOrVenue: string;
  description: string;
  organizerUserId: string;
  organizerName: string;
  organizerGroupId?: string;
  organizerBirthDate: string;
  participantGroupIds: string[];
  createdAt: string;
}

export interface IncidentReport {
  id: string;
  eventName: string;
  groupName: string;
  description: string;
  reporterSource: string;
  status: ReportStatus;
  createdAt: string;
}

export interface ChatMessage {
  id: string;
  senderUserId: string;
  senderName: string;
  senderRole: UserRole;
  senderGroupId?: string;
  text: string;
  createdAt: string;
}

export interface BannedPerson {
  id: string;
  fullName: string;
  associatedGroupName: string;
  photoUrl?: string;
  incidentEvent: string;
  banReason: string;
  incidentSource: string;
  createdByUserId: string;
  createdAt: string;
  updatedAt: string;
}

export async function ensureSchema(): Promise<void> {
  // Migrationen laufen automatisch über api/migrations/1_init.up.sql
}

export function newId(prefix: string): string {
  return `${prefix}_${crypto.randomUUID()}`;
}

export function toIso(value: Date | string | null | undefined): string {
  if (!value) return new Date().toISOString();
  if (value instanceof Date) return value.toISOString();
  return String(value);
}

export async function hashPassword(password: string): Promise<string> {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = (await scryptAsync(password, salt, 64)) as Buffer;
  return `${salt}:${derived.toString("hex")}`;
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const [salt, keyHex] = stored.split(":");
  if (!salt || !keyHex) return false;
  const derived = (await scryptAsync(password, salt, 64)) as Buffer;
  const keyBuf = Buffer.from(keyHex, "hex");
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

export function hashToken(rawToken: string): string {
  return crypto.createHash("sha256").update(rawToken).digest("hex");
}

export function sanitizeImageUrl(url?: string): string {
  const trimmed = (url ?? "").trim();
  if (!trimmed) return "";
  if (trimmed.length > 2_000_000) {
    throw APIError.invalidArgument("Bilddaten sind zu groß (max. 2 MB).");
  }
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  if (/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(trimmed)) {
    return trimmed;
  }
  throw APIError.invalidArgument("Ungültige Bild-URL (nur HTTP(S) oder Base64-Bilder erlaubt).");
}

export function isAdult18Plus(birthDate: string): boolean {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(birthDate.trim());
  if (!match) return false;
  const year = Number(match[1]);
  const month = Number(match[2]) - 1;
  const day = Number(match[3]);
  const dob = new Date(Date.UTC(year, month, day));
  if (Number.isNaN(dob.getTime())) return false;
  const now = new Date();
  let age = now.getUTCFullYear() - dob.getUTCFullYear();
  const mDiff = now.getUTCMonth() - dob.getUTCMonth();
  if (mDiff < 0 || (mDiff === 0 && now.getUTCDate() < dob.getUTCDate())) {
    age--;
  }
  return age >= 18;
}

export function detectJudgeAbuse(rawText: string): { isAbusive: boolean; reason?: string } {
  const normalized = rawText
    .toLowerCase()
    .replace(/0/g, "o").replace(/1/g, "i").replace(/3/g, "e")
    .replace(/4/g, "a").replace(/5/g, "s").replace(/7/g, "t")
    .replace(/@/g, "a").replace(/\$/g, "s").replace(/ß/g, "ss")
    .replace(/[._\-*#!?/\\]+/g, " ").replace(/\s+/g, " ").trim();
  if (!normalized) return { isAbusive: false };

  const compact = normalized.replace(/\s+/g, "");
  const directPhrases = [
    "fuck judge", "fuck the judge", "scheiss judge", "drecks judge",
    "dreckiger judge", "dummer judge", "blöder judge", "bloeder judge",
    "judge ist dumm", "judge hat keine ahnung", "judge verpiss"
  ];
  for (const phrase of directPhrases) {
    if (normalized.includes(phrase) || compact.includes(phrase.replace(/\s+/g, ""))) {
      return { isAbusive: true, reason: `Direkte Beleidigung/Angriff gegen den JUDGE erkannt („${phrase}“).` };
    }
  }

  const mentionsJudge = /\b(judge|devil\s*judge|admin|moderator|betreiber)\b/.test(normalized) || compact.includes("judge");
  const abuseTerms = [
    "arschloch", "oaschloch", "vollidiot", "idiot", "trottel", "trottl",
    "volltrottel", "depp", "deppat", "wappler", "wichser", "wixer",
    "hurensohn", "missgeburt", "fotze", "bastard", "verpiss",
    "umbringen", "toeten", "töten", "abstechen", "zusammenschlagen", "fick dich"
  ];

  for (const term of abuseTerms) {
    if (!normalized.includes(term) && !compact.includes(term.replace(/\s+/g, ""))) continue;
    const isSevere = [
      "umbringen", "toeten", "töten", "abstechen", "zusammenschlagen",
      "fick dich", "hurensohn", "missgeburt", "arschloch", "oaschloch", "wichser", "fotze"
    ].includes(term);

    if (mentionsJudge || isSevere) {
      return {
        isAbusive: true,
        reason: mentionsJudge
          ? `Beleidigung bzw. Angriff gegen den JUDGE erkannt („${term}“).`
          : `Schwere Beschimpfung / Drohung erkannt („${term}“).`,
      };
    }
  }
  return { isAbusive: false };
}

export interface UserRow {
  id: string; email: string; username: string; password_hash: string;
  email_verified: boolean; display_name: string; role: string; birth_date: string;
  group_id: string; auto_locked: boolean; auto_lock_reason: string; auto_locked_at: string;
  judge_red_star: boolean; judge_red_star_reason: string; judge_red_star_at: string;
  created_at: Date | string;
}

export function mapAuthUser(row: UserRow): AuthSessionUser {
  return { id: row.id, email: row.email, username: row.username || undefined, emailVerified: row.email_verified };
}

export function mapAppUser(row: UserRow): AppUser | null {
  if (!row.role) return null;
  return {
    id: row.id, email: row.email, displayName: row.display_name || row.username || "Mitglied",
    role: row.role as UserRole, birthDate: row.birth_date || undefined, groupId: row.group_id || undefined,
    createdAt: toIso(row.created_at), autoLocked: row.auto_locked,
    autoLockReason: row.auto_lock_reason || undefined, autoLockedAt: row.auto_locked_at || undefined,
    judgeRedStar: row.judge_red_star, judgeRedStarReason: row.judge_red_star_reason || undefined,
    judgeRedStarAt: row.judge_red_star_at || undefined,
  };
}

export async function createSession(userId: string): Promise<string> {
  const rawToken = crypto.randomBytes(32).toString("hex");
  const tokenHash = hashToken(rawToken);
  const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
  await db.exec`
    INSERT INTO user_sessions (token_hash, user_id, expires_at)
    VALUES (${tokenHash}, ${userId}, ${expiresAt}::timestamptz)
  `;
  return rawToken;
}

export async function requireSession(authorization?: string): Promise<{ userRow: UserRow; tokenHash: string }> {
  if (!authorization || !authorization.startsWith("Bearer ")) {
    throw APIError.unauthenticated("Bitte melde dich zuerst an.");
  }
  const rawToken = authorization.slice("Bearer ".length).trim();
  if (!rawToken) throw APIError.unauthenticated("Ungültiges Sitzungs-Token.");
  const tokenHash = hashToken(rawToken);
  const session = await db.queryRow<{ user_id: string }>`
    SELECT user_id FROM user_sessions WHERE token_hash = ${tokenHash} AND expires_at > NOW()
  `;
  if (!session) throw APIError.unauthenticated("Sitzung abgelaufen. Bitte erneut anmelden.");
  const userRow = await db.queryRow<UserRow>`SELECT * FROM app_users WHERE id = ${session.user_id}`;
  if (!userRow) throw APIError.unauthenticated("Benutzerkonto wurde nicht gefunden.");
  return { userRow, tokenHash };
}

export function requireCompletedUser(userRow: UserRow): AppUser {
  const appUser = mapAppUser(userRow);
  if (!appUser) {
    throw APIError.permissionDenied("Bitte schließe zuerst deine Registrierung als Veranstalter oder Gruppe ab.");
  }
  return appUser;
}

export function requireJudge(userRow: UserRow): AppUser {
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
