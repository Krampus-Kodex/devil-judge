import crypto from "node:crypto";
import { promisify } from "node:util";
import { APIError } from "encore.dev/api";
import { db, AuthSessionUser, AppUser, UserRole, UserRow } from "./types";

const scryptAsync = promisify(crypto.scrypt);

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
  if (trimmed.length > 2_000_000) throw APIError.invalidArgument("Bilddaten sind zu groß (max. 2 MB).");
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  if (/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(trimmed)) return trimmed;
  throw APIError.invalidArgument("Ungültige Bild-URL.");
}

export function isAdult18Plus(birthDate: string): boolean {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(birthDate.trim());
  if (!match) return false;
  const dob = new Date(Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3])));
  if (Number.isNaN(dob.getTime())) return false;
  const now = new Date();
  let age = now.getUTCFullYear() - dob.getUTCFullYear();
  const mDiff = now.getUTCMonth() - dob.getUTCMonth();
  if (mDiff < 0 || (mDiff === 0 && now.getUTCDate() < dob.getUTCDate())) age--;
  return age >= 18;
}

export function detectJudgeAbuse(rawText: string): { isAbusive: boolean; reason?: string } {
  const normalized = rawText.toLowerCase()
    .replace(/0/g, "o").replace(/1/g, "i").replace(/3/g, "e").replace(/4/g, "a")
    .replace(/5/g, "s").replace(/7/g, "t").replace(/@/g, "a").replace(/\$/g, "s")
    .replace(/ß/g, "ss").replace(/[._\-*#!?/\\]+/g, " ").replace(/\s+/g, " ").trim();
  if (!normalized) return { isAbusive: false };
  const compact = normalized.replace(/\s+/g, "");
  const mentionsJudge = /\b(judge|devil\s*judge|admin|moderator|betreiber)\b/.test(normalized) || compact.includes("judge");
  const abuseTerms = ["arschloch", "oaschloch", "vollidiot", "idiot", "trottel", "trottl", "volltrottel", "depp", "deppat", "wappler", "wichser", "wixer", "hurensohn", "missgeburt", "fotze", "bastard", "verpiss", "umbringen", "toeten", "töten", "abstechen", "zusammenschlagen", "fick dich"];
  for (const term of abuseTerms) {
    if (!normalized.includes(term) && !compact.includes(term.replace(/\s+/g, ""))) continue;
    const isSevere = ["umbringen", "toeten", "töten", "abstechen", "zusammenschlagen", "fick dich", "hurensohn", "missgeburt", "arschloch", "oaschloch", "wichser", "fotze"].includes(term);
    if (mentionsJudge || isSevere) {
      return { isAbusive: true, reason: `Beleidigung oder Drohung erkannt („${term}“).` };
    }
  }
  return { isAbusive: false };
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
  await db.exec`INSERT INTO user_sessions (token_hash, user_id, expires_at) VALUES (${tokenHash}, ${userId}, ${expiresAt}::timestamptz)`;
  return rawToken;
}

export async function requireSession(authorization?: string): Promise<{ userRow: UserRow; tokenHash: string }> {
  if (!authorization || !authorization.startsWith("Bearer ")) throw APIError.unauthenticated("Bitte melde dich zuerst an.");
  const rawToken = authorization.slice("Bearer ".length).trim();
  if (!rawToken) throw APIError.unauthenticated("Ungültiges Sitzungs-Token.");
  const tokenHash = hashToken(rawToken);
  const session = await db.queryRow<{ user_id: string }>`SELECT user_id FROM user_sessions WHERE token_hash = ${tokenHash} AND expires_at > NOW()`;
  if (!session) throw APIError.unauthenticated("Sitzung abgelaufen. Bitte erneut anmelden.");
  const userRow = await db.queryRow<UserRow>`SELECT * FROM app_users WHERE id = ${session.user_id}`;
  if (!userRow) throw APIError.unauthenticated("Benutzerkonto wurde nicht gefunden.");
  return { userRow, tokenHash };
}

export function requireCompletedUser(userRow: UserRow): AppUser {
  const appUser = mapAppUser(userRow);
  if (!appUser) throw APIError.permissionDenied("Bitte schließe zuerst deine Registrierung ab.");
  return appUser;
}

export function requireJudge(userRow: UserRow): AppUser {
  const appUser = requireCompletedUser(userRow);
  if (appUser.role !== "super_admin") throw APIError.permissionDenied("Nur der oberste JUDGE hat diese Berechtigung.");
  return appUser;
}

export function requireModerator(userRow: UserRow): AppUser {
  const appUser = requireCompletedUser(userRow);
  if (appUser.role !== "super_admin" && appUser.role !== "co_judge") {
    throw APIError.permissionDenied("Keine Moderator-Berechtigung.");
  }
  return appUser;
}
