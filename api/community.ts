import { api, APIError, Header } from "encore.dev/api";
import { db, AuthHeaderOnly, OkResponse, UserRole, ReportStatus, ChatMessage, BannedPerson, IncidentReport } from "./types";
import { newId, toIso, sanitizeImageUrl, detectJudgeAbuse, requireSession, requireCompletedUser, requireJudge } from "./security";
import { fetchGroupById } from "./groups";

interface ChatRow { id: string; sender_user_id: string; sender_name: string; sender_role: string; sender_group_id: string; text: string; created_at: Date | string; }
function mapChat(row: ChatRow): ChatMessage {
  return { id: row.id, senderUserId: row.sender_user_id, senderName: row.sender_name, senderRole: row.sender_role as UserRole, senderGroupId: row.sender_group_id || undefined, text: row.text, createdAt: toIso(row.created_at) };
}

export const listChatMessages = api<void, { messages: ChatMessage[] }>(
  { expose: true, method: "GET", path: "/api/chat/messages" },
  async () => {
    const messages: ChatMessage[] = [];
    for await (const row of db.query<ChatRow>`SELECT * FROM chat_messages ORDER BY created_at ASC LIMIT 500`) messages.push(mapChat(row));
    return { messages };
  }
);

export const sendChatMessage = api<{ authorization?: Header<"Authorization">; text: string }, { message: ChatMessage }>(
  { expose: true, method: "POST", path: "/api/chat/messages" },
  async ({ authorization, text }) => {
    const { userRow } = await requireSession(authorization);
    const currentUser = requireCompletedUser(userRow);
    const trimmed = text.trim().slice(0, 1200);
    if (!trimmed) throw APIError.invalidArgument("Bitte eine Nachricht eingeben.");
    if (currentUser.autoLocked) throw APIError.permissionDenied("SYSTEM-SPERRE AKTIV.");
    let senderName = currentUser.displayName;
    if (currentUser.groupId) {
      const grp = await fetchGroupById(currentUser.groupId);
      if (grp?.moderation.status === "banned") throw APIError.permissionDenied("Gesperrte Gruppen haben nur Leserecht.");
      if (grp) senderName = grp.name;
    }
    if (currentUser.role !== "super_admin") {
      const abuse = detectJudgeAbuse(trimmed);
      if (abuse.isAbusive) {
        const nowIso = new Date().toISOString();
        const lockReason = `${abuse.reason} Blockiert: „${trimmed.slice(0, 140)}“`;
        await db.exec`UPDATE app_users SET auto_locked = TRUE, auto_lock_reason = ${lockReason}, auto_locked_at = ${nowIso}, judge_red_star = TRUE, judge_red_star_reason = ${lockReason}, judge_red_star_at = ${nowIso} WHERE id = ${currentUser.id}`;
        throw APIError.permissionDenied("AUTO-SCHUTZ AUSGELÖST: Konto gesperrt.");
      }
    }
    const id = newId("msg");
    await db.exec`INSERT INTO chat_messages (id, sender_user_id, sender_name, sender_role, sender_group_id, text) VALUES (${id}, ${currentUser.id}, ${senderName}, ${currentUser.role}, ${currentUser.groupId ?? ""}, ${trimmed})`;
    const row = await db.queryRow<ChatRow>`SELECT * FROM chat_messages WHERE id = ${id}`;
    return { message: mapChat(row!) };
  }
);

export const deleteChatMessage = api<{ authorization?: Header<"Authorization">; messageId: string }, OkResponse>(
  { expose: true, method: "DELETE", path: "/api/chat/messages/:messageId" },
  async ({ authorization, messageId }) => {
    const { userRow } = await requireSession(authorization);
    requireJudge(userRow);
    await db.exec`DELETE FROM chat_messages WHERE id = ${messageId}`;
    return { ok: true };
  }
);

export const listBannedPersons = api<AuthHeaderOnly, { bannedPersons: BannedPerson[] }>(
  { expose: true, method: "GET", path: "/api/banned-persons" },
  async ({ authorization }) => {
    try {
      const { userRow } = await requireSession(authorization);
      const isOrganizer = userRow.role === "super_admin" || userRow.role === "organizer";
      const hasOwnRun = await db.queryRow<{ id: string }>`
        SELECT id FROM krampus_runs
        WHERE organizer_user_id = ${userRow.id}
           OR (organizer_group_id <> '' AND organizer_group_id = ${userRow.group_id})
        LIMIT 1
      `;
      if (!isOrganizer && !hasOwnRun) {
        return { bannedPersons: [] };
      }
      const bannedPersons: BannedPerson[] = [];
      for await (const row of db.query<BannedPersonRow>`SELECT * FROM banned_persons ORDER BY created_at DESC`) {
        bannedPersons.push(mapBannedPerson(row));
      }
      return { bannedPersons };
    } catch {
      return { bannedPersons: [] };
    }
  }
);

  async () => {
    const bannedPersons: BannedPerson[] = [];
    for await (const row of db.query<BannedPersonRow>`SELECT * FROM banned_persons ORDER BY created_at DESC`) bannedPersons.push(mapBannedPerson(row));
    return { bannedPersons };
  }
);

export const createBannedPerson = api<{ authorization?: Header<"Authorization">; fullName: string; associatedGroupName?: string; photoUrl?: string; incidentEvent: string; banReason: string; incidentSource: string; }, { bannedPerson: BannedPerson }>(
  { expose: true, method: "POST", path: "/api/banned-persons" },
  async (req) => {
    const { userRow } = await requireSession(req.authorization);
    const judge = requireJudge(userRow);
    const id = newId("bp");
    await db.exec`INSERT INTO banned_persons (id, full_name, associated_group_name, photo_url, incident_event, ban_reason, incident_source, created_by_user_id) VALUES (${id}, ${req.fullName.trim().slice(0, 140)}, ${(req.associatedGroupName ?? "").trim().slice(0, 140)}, ${sanitizeImageUrl(req.photoUrl)}, ${req.incidentEvent.trim().slice(0, 200)}, ${req.banReason.trim().slice(0, 1500)}, ${req.incidentSource.trim().slice(0, 300)}, ${judge.id})`;
    const row = await db.queryRow<BannedPersonRow>`SELECT * FROM banned_persons WHERE id = ${id}`;
    return { bannedPerson: mapBannedPerson(row!) };
  }
);

export const deleteBannedPerson = api<{ authorization?: Header<"Authorization">; personId: string }, OkResponse>(
  { expose: true, method: "DELETE", path: "/api/banned-persons/:personId" },
  async ({ authorization, personId }) => {
    const { userRow } = await requireSession(authorization);
    requireJudge(userRow);
    await db.exec`DELETE FROM banned_persons WHERE id = ${personId}`;
    return { ok: true };
  }
);

interface ReportRow { id: string; event_name: string; group_name: string; description: string; reporter_source: string; status: string; created_at: Date | string; }
function mapReport(row: ReportRow): IncidentReport {
  return { id: row.id, eventName: row.event_name, groupName: row.group_name, description: row.description, reporterSource: row.reporter_source, status: row.status as ReportStatus, createdAt: toIso(row.created_at) };
}

export const listReports = api<AuthHeaderOnly, { reports: IncidentReport[] }>(
  { expose: true, method: "GET", path: "/api/reports" },
  async ({ authorization }) => {
    const { userRow } = await requireSession(authorization);
    requireJudge(userRow);
    const reports: IncidentReport[] = [];
    for await (const row of db.query<ReportRow>`SELECT * FROM incident_reports ORDER BY created_at DESC`) reports.push(mapReport(row));
    return { reports };
  }
);

export const createReport = api<{ authorization?: Header<"Authorization">; eventName: string; groupName: string; description: string; reporterSource: string; }, { report: IncidentReport }>(
  { expose: true, method: "POST", path: "/api/reports" },
  async (req) => {
    const { userRow } = await requireSession(req.authorization);
    const currentUser = requireCompletedUser(userRow);
    const id = newId("rep");
    await db.exec`INSERT INTO incident_reports (id, event_name, group_name, description, reporter_source, reporter_user_id, status) VALUES (${id}, ${req.eventName.trim().slice(0, 160)}, ${req.groupName.trim().slice(0, 160)}, ${req.description.trim().slice(0, 2000)}, ${req.reporterSource.trim().slice(0, 200)}, ${currentUser.id}, 'open')`;
    const row = await db.queryRow<ReportRow>`SELECT * FROM incident_reports WHERE id = ${id}`;
    return { report: mapReport(row!) };
  }
);

export const updateReportStatus = api<{ authorization?: Header<"Authorization">; reportId: string; status: ReportStatus }, OkResponse>(
  { expose: true, method: "PATCH", path: "/api/reports/:reportId" },
  async ({ authorization, reportId, status }) => {
    const { userRow } = await requireSession(authorization);
    requireJudge(userRow);
    await db.exec`UPDATE incident_reports SET status = ${status} WHERE id = ${reportId}`;
    return { ok: true };
  }
);
