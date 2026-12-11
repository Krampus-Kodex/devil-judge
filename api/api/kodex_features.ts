import { api, APIError, Header } from "encore.dev/api";
import { db, AuthHeaderOnly } from "./types";
import { newId, toIso, requireSession, requireCompletedUser } from "./security";

export interface RunRatingItem {
  id: string; runId: string; raterRole: string; targetType: "group" | "organizer";
  targetId: string; scoreReliability: number; scoreBehavior: number; scoreOrganization: number;
  totalPoints: number; comment: string; createdAt: string;
}

export const submitRunRating = api<{
  authorization?: Header<"Authorization">;
  runId: string;
  targetType: "group" | "organizer";
  targetId: string;
  scoreReliability: number;
  scoreBehavior: number;
  scoreOrganization: number;
  comment?: string;
}, { ok: boolean }>(
  { expose: true, method: "POST", path: "/api/ratings" },
  async (req) => {
    const { userRow } = await requireSession(req.authorization);
    const currentUser = requireCompletedUser(userRow);
    if (currentUser.role === "member") throw APIError.permissionDenied("Nur Obmänner, Veranstalter und JUDGE dürfen bewerten.");

    const clamp = (n: number) => Math.max(0, Math.min(5, Math.round(Number(n) || 0)));
    const r1 = clamp(req.scoreReliability);
    const r2 = clamp(req.scoreBehavior);
    const r3 = clamp(req.scoreOrganization);
    const total = r1 + r2 + r3;
    const comment = (req.comment ?? "").trim().slice(0, 1000);

    await db.exec`
      INSERT INTO run_ratings (id, run_id, rater_user_id, rater_role, target_type, target_id, score_reliability, score_behavior, score_organization, total_points, comment)
      VALUES (${newId("rat")}, ${req.runId}, ${currentUser.id}, ${currentUser.role}, ${req.targetType}, ${req.targetId}, ${r1}, ${r2}, ${r3}, ${total}, ${comment})
      ON CONFLICT (run_id, rater_user_id, target_type, target_id)
      DO UPDATE SET score_reliability = ${r1}, score_behavior = ${r2}, score_organization = ${r3}, total_points = ${total}, comment = ${comment}
    `;
    return { ok: true };
  }
);

export const listRunRatings = api<AuthHeaderOnly, { ratings: RunRatingItem[] }>(
  { expose: true, method: "GET", path: "/api/ratings" },
  async ({ authorization }) => {
    const { userRow } = await requireSession(authorization);
    const currentUser = requireCompletedUser(userRow);
    if (currentUser.role === "member") throw APIError.permissionDenied("Keine Berechtigung.");

    const ratings: RunRatingItem[] = [];
    for await (const row of db.query<any>`SELECT * FROM run_ratings ORDER BY created_at DESC LIMIT 500`) {
      ratings.push({
        id: row.id, runId: row.run_id, raterRole: row.rater_role,
        targetType: row.target_type === "organizer" ? "organizer" : "group",
        targetId: row.target_id, scoreReliability: row.score_reliability,
        scoreBehavior: row.score_behavior, scoreOrganization: row.score_organization,
        totalPoints: row.total_points, comment: row.comment, createdAt: toIso(row.created_at),
      });
    }
    return { ratings };
  }
);

export const sendDirectInquiry = api<{
  authorization?: Header<"Authorization">;
  senderName: string;
  senderContact: string;
  targetType: "group" | "run" | "outfitter";
  targetId: string;
  targetName: string;
  message: string;
}, { ok: boolean }>(
  { expose: true, method: "POST", path: "/api/inquiries" },
  async (req) => {
    const name = (req.senderName ?? "").trim().slice(0, 120);
    const contact = (req.senderContact ?? "").trim().slice(0, 160);
    const msg = (req.message ?? "").trim().slice(0, 2000);
    if (!name || !contact || msg.length < 5) {
      throw APIError.invalidArgument("Bitte Name, Kontaktmöglichkeit und Nachricht ausfüllen.");
    }
    let senderUserId = "";
    try {
      const { userRow } = await requireSession(req.authorization);
      senderUserId = userRow.id;
    } catch {}

    await db.exec`
      INSERT INTO direct_inquiries (id, sender_user_id, sender_name, sender_contact, target_type, target_id, target_name, message)
      VALUES (${newId("inq")}, ${senderUserId}, ${name}, ${contact}, ${req.targetType}, ${req.targetId}, ${(req.targetName ?? "").slice(0, 160)}, ${msg})
    `;
    return { ok: true };
  }
);

export const listMyInquiries = api<AuthHeaderOnly, { inquiries: any[] }>(
  { expose: true, method: "GET", path: "/api/inquiries" },
  async ({ authorization }) => {
    const { userRow } = await requireSession(authorization);
    const currentUser = requireCompletedUser(userRow);
    const isJudgeOrMod = currentUser.role === "super_admin" || currentUser.role === "co_judge";

    const inquiries: any[] = [];
    for await (const row of db.query<any>`SELECT * FROM direct_inquiries ORDER BY created_at DESC LIMIT 300`) {
      let allowed = isJudgeOrMod;
      if (!allowed && row.target_type === "group" && currentUser.groupId === row.target_id) allowed = true;
      if (!allowed && row.target_type === "run") {
        const r = await db.queryRow<{ organizer_user_id: string }>`SELECT organizer_user_id FROM krampus_runs WHERE id = ${row.target_id}`;
        if (r && r.organizer_user_id === currentUser.id) allowed = true;
      }
      if (!allowed) continue;
      inquiries.push({
        id: row.id, senderName: row.sender_name, senderContact: row.sender_contact,
        targetType: row.target_type, targetId: row.target_id, targetName: row.target_name,
        message: row.message, createdAt: toIso(row.created_at),
      });
    }
    return { inquiries };
  }
);
