import { api, APIError, Header } from "encore.dev/api";
import { db, OkResponse } from "./types";
import { newId, toIso, requireSession, requireCompletedUser } from "./security";
import { fetchGroupById } from "./groups";

export interface RosterEntry {
  id: string; runId: string; groupId: string; positionNo: number;
  memberName: string; runRole: string; isUnder18: boolean;
  assignedBibNumber: string; groupStartNumber: string; contactPhone: string; updatedAt: string;
}

export const getRunRoster = api<{ authorization?: Header<"Authorization">; runId: string; groupId?: string }, { entries: RosterEntry[] }>(
  { expose: true, method: "GET", path: "/api/runs/:runId/roster" },
  async ({ authorization, runId, groupId }) => {
    const { userRow } = await requireSession(authorization);
    const currentUser = requireCompletedUser(userRow);
    const run = await db.queryRow<{ organizer_user_id: string; organizer_group_id: string }>`SELECT organizer_user_id, organizer_group_id FROM krampus_runs WHERE id = ${runId}`;
    if (!run) throw APIError.notFound("Lauf nicht gefunden.");

    const isAdminOrOrganizer = currentUser.role === "super_admin" || currentUser.role === "co_judge" || run.organizer_user_id === currentUser.id || (run.organizer_group_id && run.organizer_group_id === currentUser.groupId);
    const targetGroupId = isAdminOrOrganizer ? (groupId || "") : (currentUser.groupId || "");
    if (!isAdminOrOrganizer && !targetGroupId) throw APIError.permissionDenied("Keine Berechtigung.");

    const entries: RosterEntry[] = [];
    const query = targetGroupId
      ? db.query<any>`SELECT * FROM run_roster_entries WHERE run_id = ${runId} AND group_id = ${targetGroupId} ORDER BY group_id ASC, position_no ASC`
      : db.query<any>`SELECT * FROM run_roster_entries WHERE run_id = ${runId} ORDER BY group_id ASC, position_no ASC`;

    for await (const r of query) {
      entries.push({
        id: r.id, runId: r.run_id, groupId: r.group_id, positionNo: r.position_no,
        memberName: r.member_name, runRole: r.run_role, isUnder18: r.is_under_18,
        assignedBibNumber: r.assigned_bib_number, groupStartNumber: r.group_start_number,
        contactPhone: r.contact_phone, updatedAt: toIso(r.updated_at),
      });
    }
    return { entries };
  }
);

export const saveGroupRoster = api<{
  authorization?: Header<"Authorization">; runId: string; groupId: string;
  groupStartNumber?: string; contactPhone?: string;
  items: { positionNo: number; memberName: string; runRole: string; isUnder18: boolean; assignedBibNumber?: string }[];
}, OkResponse>(
  { expose: true, method: "POST", path: "/api/runs/:runId/roster/:groupId" },
  async (req) => {
    const { userRow } = await requireSession(req.authorization);
    const currentUser = requireCompletedUser(userRow);
    const group = await fetchGroupById(req.groupId);
    const run = await db.queryRow<{ organizer_user_id: string }>`SELECT organizer_user_id FROM krampus_runs WHERE id = ${req.runId}`;
    if (!group || !run) throw APIError.notFound("Lauf oder Gruppe nicht gefunden.");

    const allowed = ["super_admin", "co_judge"].includes(currentUser.role) || group.ownerUserId === currentUser.id || currentUser.groupId === req.groupId || run.organizer_user_id === currentUser.id;
    if (!allowed) throw APIError.permissionDenied("Keine Berechtigung zum Bearbeiten dieser Anmeldeliste.");

    await db.exec`DELETE FROM run_roster_entries WHERE run_id = ${req.runId} AND group_id = ${req.groupId}`;
    for (const item of req.items.slice(0, 120)) {
      if (!item.memberName.trim()) continue;
      await db.exec`
        INSERT INTO run_roster_entries (id, run_id, group_id, position_no, member_name, run_role, is_under_18, assigned_bib_number, group_start_number, contact_phone)
        VALUES (${newId("rst")}, ${req.runId}, ${req.groupId}, ${Number(item.positionNo) || 1}, ${item.memberName.trim().slice(0, 120)}, ${item.runRole.trim().slice(0, 60)}, ${Boolean(item.isUnder18)}, ${(item.assignedBibNumber ?? "").trim().slice(0, 40)}, ${(req.groupStartNumber ?? "").trim().slice(0, 40)}, ${(req.contactPhone ?? "").trim().slice(0, 60)})
      `;
    }
    return { ok: true };
  }
);
