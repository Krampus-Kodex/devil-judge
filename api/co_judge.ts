import { api, APIError, Header } from "encore.dev/api";
import { db, AppUser, UserRow } from "./types";
import { mapAppUser, requireSession, requireJudge } from "./security";

export const promoteToCoJudge = api<{ authorization?: Header<"Authorization">; userId: string }, { user: AppUser }>(
  { expose: true, method: "PATCH", path: "/api/users/:userId/promote-co-judge" },
  async ({ authorization, userId }) => {
    const { userRow } = await requireSession(authorization);
    requireJudge(userRow);
    const target = await db.queryRow<UserRow>`SELECT * FROM app_users WHERE id = ${userId}`;
    if (!target || !target.role) throw APIError.notFound("Benutzer nicht gefunden.");
    if (target.role === "super_admin") throw APIError.invalidArgument("Oberster JUDGE kann nicht geändert werden.");
    await db.exec`UPDATE app_users SET previous_role = ${target.role}, role = 'co_judge' WHERE id = ${userId}`;
    const updated = await db.queryRow<UserRow>`SELECT * FROM app_users WHERE id = ${userId}`;
    return { user: mapAppUser(updated!)! };
  }
);

export const demoteCoJudge = api<{ authorization?: Header<"Authorization">; userId: string }, { user: AppUser }>(
  { expose: true, method: "PATCH", path: "/api/users/:userId/demote-co-judge" },
  async ({ authorization, userId }) => {
    const { userRow } = await requireSession(authorization);
    requireJudge(userRow);
    const target = await db.queryRow<UserRow & { previous_role?: string }>`SELECT * FROM app_users WHERE id = ${userId}`;
    if (!target) throw APIError.notFound("Benutzer nicht gefunden.");
    if (target.role === "super_admin") throw APIError.invalidArgument("Oberster JUDGE kann nicht degradiert werden.");
    const fallback = target.previous_role && target.previous_role !== "co_judge" ? target.previous_role : (target.group_id ? "group" : "member");
    await db.exec`UPDATE app_users SET role = ${fallback}, previous_role = '' WHERE id = ${userId}`;
    const updated = await db.queryRow<UserRow>`SELECT * FROM app_users WHERE id = ${userId}`;
    return { user: mapAppUser(updated!)! };
  }
);
