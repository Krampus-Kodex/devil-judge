import { api, APIError, Header } from "encore.dev/api";
import { db, AuthHeaderOnly, ReportStatus } from "./types";
import { newId, toIso, requireSession, requireCompletedUser } from "./security";

export interface EventFeedbackItem {
  id: string; runId: string; eventName: string; groupId: string; groupName: string;
  reportType: "praise" | "incident"; description: string; reporterSource: string;
  status: ReportStatus; createdAt: string;
}

export const submitEventFeedback = api<{
  authorization?: Header<"Authorization">;
  runId?: string;
  eventName: string;
  groupId?: string;
  groupName?: string;
  reportType: "praise" | "incident";
  description: string;
  reporterName?: string;
  reporterContact?: string;
}, { ok: boolean }>(
  { expose: true, method: "POST", path: "/api/feedback" },
  async (req) => {
    const cleanDesc = (req.description ?? "").trim().slice(0, 2000);
    if (cleanDesc.length < 5) {
      throw APIError.invalidArgument("Bitte gib eine kurze Beschreibung mit mindestens 5 Zeichen ein.");
    }
    const type = req.reportType === "praise" ? "praise" : "incident";
    let eventName = (req.eventName ?? "").trim().slice(0, 160);
    let groupName = (req.groupName ?? "").trim().slice(0, 160);
    const runId = (req.runId ?? "").trim();
    const groupId = (req.groupId ?? "").trim();

    if (runId) {
      const r = await db.queryRow<{ title: string }>`SELECT title FROM krampus_runs WHERE id = ${runId}`;
      if (r) eventName = r.title;
    }
    if (groupId) {
      const g = await db.queryRow<{ name: string }>`SELECT name FROM krampus_groups WHERE id = ${groupId}`;
      if (g) groupName = g.name;
    }
    if (!eventName) throw APIError.invalidArgument("Bitte wähle eine Veranstaltung aus.");

    let reporterUserId = "";
    let reporterSource = [req.reporterName, req.reporterContact].map((s) => (s ?? "").trim()).filter(Boolean).join(" · ") || "Zuseher (anonym)";
    try {
      const { userRow } = await requireSession(req.authorization);
      reporterUserId = userRow.id;
      if (!req.reporterName?.trim()) {
        reporterSource = `${userRow.display_name || userRow.username || "Mitglied"} (${userRow.email})`;
      }
    } catch {
      // Zuseher ohne Login dürfen ebenfalls melden
    }

    const id = newId("fb");
    await db.exec`
      INSERT INTO incident_reports (id, run_id, event_name, group_id, group_name, report_type, description, reporter_source, reporter_user_id, status)
      VALUES (${id}, ${runId}, ${eventName}, ${groupId}, ${groupName || "Allgemein / Nicht angegeben"}, ${type}, ${cleanDesc}, ${reporterSource.slice(0, 200)}, ${reporterUserId}, 'open')
    `;
    return { ok: true };
  }
);

export const listTargetedFeedback = api<AuthHeaderOnly, { items: EventFeedbackItem[] }>(
  { expose: true, method: "GET", path: "/api/feedback" },
  async ({ authorization }) => {
    const { userRow } = await requireSession(authorization);
    const currentUser = requireCompletedUser(userRow);
    const isJudgeOrMod = currentUser.role === "super_admin" || currentUser.role === "co_judge";

    const items: EventFeedbackItem[] = [];
    for await (const row of db.query<any>`SELECT * FROM incident_reports ORDER BY created_at DESC LIMIT 300`) {
      let allowed = isJudgeOrMod;
      if (!allowed && row.run_id) {
        const run = await db.queryRow<{ organizer_user_id: string; organizer_group_id: string }>`
          SELECT organizer_user_id, organizer_group_id FROM krampus_runs WHERE id = ${row.run_id}
        `;
        if (run && (run.organizer_user_id === currentUser.id || (run.organizer_group_id && run.organizer_group_id === currentUser.groupId))) {
          allowed = true;
        }
      }
      if (!allowed && row.group_id && currentUser.role === "group" && currentUser.groupId === row.group_id) {
        allowed = true;
      }
      if (!allowed) continue;

      items.push({
        id: row.id,
        runId: row.run_id || "",
        eventName: row.event_name,
        groupId: row.group_id || "",
        groupName: row.group_name,
        reportType: row.report_type === "praise" ? "praise" : "incident",
        description: row.description,
        reporterSource: row.reporter_source,
        status: (row.status || "open") as ReportStatus,
        createdAt: toIso(row.created_at),
      });
    }
    return { items };
  }
);
