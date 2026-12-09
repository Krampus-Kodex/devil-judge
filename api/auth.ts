import { api, APIError, Header } from "encore.dev/api";
import { db, AuthHeaderOnly, OkResponse, AuthSessionUser, AppUser, UserRow } from "./types";
import { newId, hashPassword, verifyPassword, mapAuthUser, mapAppUser, createSession, requireSession, requireJudge } from "./security";

interface RegisterRequest { username: string; email: string; password: string; }
interface LoginRequest { email: string; password: string; }
interface AuthResponse { token: string; authUser: AuthSessionUser; user: AppUser | null; }
interface MeResponse { authUser: AuthSessionUser; user: AppUser | null; }

export const register = api<RegisterRequest, AuthResponse>(
  { expose: true, method: "POST", path: "/api/auth/register" },
  async ({ username, email, password }) => {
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
    const cleanEmail = email.trim().toLowerCase();
    if (!cleanEmail || !cleanEmail.includes("@") || !password) throw APIError.invalidArgument("Bitte JUDGE E-Mail-Adresse und Passwort eingeben.");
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
    if (!target || !(await verifyPassword(password, target.password_hash))) throw APIError.permissionDenied("Zugriff verweigert: Ungültige JUDGE-Zugangsdaten.");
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
