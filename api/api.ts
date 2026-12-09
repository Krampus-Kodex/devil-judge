import crypto from "node:crypto";
import { promisify } from "node:util";
import { api, APIError, Header } from "encore.dev/api";
import { SQLDatabase } from "encore.dev/storage/sqldb";

const scryptAsync = promisify(crypto.scrypt);
const db = new SQLDatabase("deviljudge");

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

let schemaPromise: Promise<void> | null = null;

async function ensureSchema(): Promise<void> {
  if (!schemaPromise) {
    schemaPromise = (async () => {
      await db.exec`
        CREATE TABLE IF NOT EXISTS app_users (
          id TEXT PRIMARY KEY,
          email TEXT NOT NULL UNIQUE,
          username TEXT NOT NULL DEFAULT '',
          password_hash TEXT NOT NULL,
          email_verified BOOLEAN NOT NULL DEFAULT TRUE,
          display_name TEXT NOT NULL DEFAULT '',
          role TEXT NOT NULL DEFAULT '',
          birth_date TEXT NOT NULL DEFAULT '',
          group_id TEXT NOT NULL DEFAULT '',
          auto_locked BOOLEAN NOT NULL DEFAULT FALSE,
          auto_lock_reason TEXT NOT NULL DEFAULT '',
          auto_locked_at TEXT NOT NULL DEFAULT '',
          judge_red_star BOOLEAN NOT NULL DEFAULT FALSE,
          judge_red_star_reason TEXT NOT NULL DEFAULT '',
          judge_red_star_at TEXT NOT NULL DEFAULT '',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `;
      await db.exec`
        CREATE TABLE IF NOT EXISTS user_sessions (
          token_hash TEXT PRIMARY KEY,
          user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
          expires_at TIMESTAMPTZ NOT NULL,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `;
      await db.exec`
        CREATE TABLE IF NOT EXISTS krampus_groups (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          country TEXT NOT NULL DEFAULT 'Österreich',
          origin_city TEXT NOT NULL,
          origin_district TEXT NOT NULL DEFAULT '',
          federal_state TEXT NOT NULL,
          founded_year INTEGER NOT NULL,
          lat DOUBLE PRECISION NOT NULL,
          lng DOUBLE PRECISION NOT NULL,
          description TEXT NOT NULL DEFAULT '',
          leader_name TEXT NOT NULL,
          logo_url TEXT NOT NULL DEFAULT '',
          banner_url TEXT NOT NULL DEFAULT '',
          owner_user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
          mod_status TEXT NOT NULL DEFAULT 'clean',
          mod_incident_event TEXT NOT NULL DEFAULT '',
          mod_incident_description TEXT NOT NULL DEFAULT '',
          mod_incident_source TEXT NOT NULL DEFAULT '',
          mod_updated_at TEXT NOT NULL DEFAULT '',
          mod_updated_by TEXT NOT NULL DEFAULT '',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `;
      await db.exec`
        CREATE TABLE IF NOT EXISTS group_members (
          id TEXT PRIMARY KEY,
          group_id TEXT NOT NULL REFERENCES krampus_groups(id) ON DELETE CASCADE,
          display_name TEXT NOT NULL,
          club_role TEXT NOT NULL,
          run_role TEXT NOT NULL,
          is_under_18 BOOLEAN NOT NULL DEFAULT FALSE,
          photo_url TEXT NOT NULL DEFAULT '',
          consent_confirmed BOOLEAN NOT NULL DEFAULT TRUE,
          added_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `;
      await db.exec`
        CREATE TABLE IF NOT EXISTS krampus_runs (
          id TEXT PRIMARY KEY,
          title TEXT NOT NULL,
          date_time TEXT NOT NULL,
          country TEXT NOT NULL DEFAULT 'Österreich',
          city TEXT NOT NULL,
          district TEXT NOT NULL DEFAULT '',
          federal_state TEXT NOT NULL,
          lat DOUBLE PRECISION NOT NULL,
          lng DOUBLE PRECISION NOT NULL,
          street_or_venue TEXT NOT NULL,
          description TEXT NOT NULL DEFAULT '',
          organizer_user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
          organizer_name TEXT NOT NULL,
          organizer_group_id TEXT NOT NULL DEFAULT '',
          organizer_birth_date TEXT NOT NULL,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `;
      await db.exec`
        CREATE TABLE IF NOT EXISTS run_participants (
          run_id TEXT NOT NULL REFERENCES krampus_runs(id) ON DELETE CASCADE,
          group_id TEXT NOT NULL REFERENCES krampus_groups(id) ON DELETE CASCADE,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          PRIMARY KEY (run_id, group_id)
        )
      `;
      await db.exec`
        CREATE TABLE IF NOT EXISTS chat_messages (
          id TEXT PRIMARY KEY,
          sender_user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
          sender_name TEXT NOT NULL,
          sender_role TEXT NOT NULL,
          sender_group_id TEXT NOT NULL DEFAULT '',
          text TEXT NOT NULL,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `;
      await db.exec`
        CREATE TABLE IF NOT EXISTS banned_persons (
          id TEXT PRIMARY KEY,
          full_name TEXT NOT NULL,
          associated_group_name TEXT NOT NULL DEFAULT '',
          photo_url TEXT NOT NULL DEFAULT '',
          incident_event TEXT NOT NULL,
          ban_reason TEXT NOT NULL,
          incident_source TEXT NOT NULL,
          created_by_user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `;
      await db.exec`
        CREATE TABLE IF NOT EXISTS incident_reports (
          id TEXT PRIMARY KEY,
          event_name TEXT NOT NULL,
          group_name TEXT NOT NULL,
          description TEXT NOT NULL,
          reporter_source TEXT NOT NULL,
          reporter_user_id TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'open',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `;
    })().catch((err) => {
      schemaPromise = null;
      throw err;
    });
  }
  await schemaPromise;
}

function newId(prefix: string): string {
  return `${prefix}_${crypto.randomUUID()}`;
}

function toIso(value: Date | string | null | undefined): string {
  if (!value) return new Date().toISOString();
  if (value instanceof Date) return value.toISOString();
  return String(value);
}

async function hashPassword(password: string): Promise<string> {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = (await scryptAsync(password, salt, 64)) as Buffer;
  return `${salt}:${derived.toString("hex")}`;
}

async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const [salt, keyHex] = stored.split(":");
  if (!salt || !keyHex) return false;
  const derived = (await scryptAsync(password, salt, 64)) as Buffer;
  const keyBuf = Buffer.from(keyHex, "hex");
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function hashToken(rawToken: string): string {
  return crypto.createHash("sha256").update(rawToken).digest("hex");
}

function sanitizeImageUrl(url?: string): string {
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

function isAdult18Plus(birthDate: string): boolean {
function isAdult18Plus(birthDate: string): boolean {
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

function detectJudgeAbuse(rawText: string): { isAbusive: boolean; reason?: string } {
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

interface UserRow {
  id: string; email: string; username: string; password_hash: string;
  email_verified: boolean; display_name: string; role: string; birth_date: string;
  group_id: string; auto_locked: boolean; auto_lock_reason: string; auto_locked_at: string;
  judge_red_star: boolean; judge_red_star_reason: string; judge_red_star_at: string;
  created_at: Date | string;
}

function mapAuthUser(row: UserRow): AuthSessionUser {
  return { id: row.id, email: row.email, username: row.username || undefined, emailVerified: row.email_verified };
}

function mapAppUser(row: UserRow): AppUser | null {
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

async function createSession(userId: string): Promise<string> {
  const rawToken = crypto.randomBytes(32).toString("hex");
  const tokenHash = hashToken(rawToken);
  const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
  await db.exec`
    INSERT INTO user_sessions (token_hash, user_id, expires_at)
    VALUES (${tokenHash}, ${userId}, ${expiresAt}::timestamptz)
  `;
  return rawToken;
}

async function requireSession(authorization?: string): Promise<{ userRow: UserRow; tokenHash: string }> {
  await ensureSchema();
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

function requireCompletedUser(userRow: UserRow): AppUser {
  const appUser = mapAppUser(userRow);
  if (!appUser) {
    throw APIError.permissionDenied("Bitte schließe zuerst deine Registrierung als Veranstalter oder Gruppe ab.");
  }
  return appUser;
}

function requireJudge(userRow: UserRow): AppUser {
  const appUser = requireCompletedUser(userRow);
  if (appUser.role !== "super_admin") {
    throw APIError.permissionDenied("Zugriff verweigert: Nur der JUDGE hat diese Berechtigung.");
  }
  return appUser;
}

  interface GroupRow {
  id: string; name: string; country: string; origin_city: string; origin_district: string;
  federal_state: string; founded_year: number; lat: number; lng: number; description: string;
  leader_name: string; logo_url: string; banner_url: string; owner_user_id: string;
  mod_status: string; mod_incident_event: string; mod_incident_description: string;
  mod_incident_source: string; mod_updated_at: string; mod_updated_by: string;
  created_at: Date | string;
}

interface MemberRow {
  id: string; group_id: string; display_name: string; club_role: string; run_role: string;
  is_under_18: boolean; photo_url: string; consent_confirmed: boolean; added_at: Date | string;
}

function mapMember(row: MemberRow): GroupMember {
  return {
    id: row.id, displayName: row.display_name, clubRole: row.club_role, runRole: row.run_role,
    isUnder18: row.is_under_18, photoUrl: row.photo_url || undefined, consentConfirmed: true,
    addedAt: toIso(row.added_at),
  };
}

function mapGroup(row: GroupRow, members: GroupMember[]): KrampusGroup {
  return {
    id: row.id, name: row.name, country: row.country || "Österreich", originCity: row.origin_city,
    originDistrict: row.origin_district, federalState: row.federal_state, foundedYear: row.founded_year,
    lat: row.lat, lng: row.lng, description: row.description, leaderName: row.leader_name,
    logoUrl: row.logo_url || undefined, bannerUrl: row.banner_url || undefined, ownerUserId: row.owner_user_id,
    members,
    moderation: {
      status: (row.mod_status || "clean") as ModerationStatus,
      incidentEvent: row.mod_incident_event || "",
      incidentDescription: row.mod_incident_description || "",
      incidentSource: row.mod_incident_source || "",
      updatedAt: row.mod_updated_at || toIso(row.created_at),
      updatedBy: row.mod_updated_by || "SYSTEM",
    },
    createdAt: toIso(row.created_at),
  };
}

async function fetchGroupById(groupId: string): Promise<KrampusGroup | null> {
  const row = await db.queryRow<GroupRow>`SELECT * FROM krampus_groups WHERE id = ${groupId}`;
  if (!row) return null;
  const members: GroupMember[] = [];
  for await (const m of db.query<MemberRow>`SELECT * FROM group_members WHERE group_id = ${groupId} ORDER BY added_at ASC`) {
    members.push(mapMember(m));
  }
  return mapGroup(row, members);
}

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
