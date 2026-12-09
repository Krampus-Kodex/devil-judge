import { api, APIError, Header } from "encore.dev/api";
import { db, AuthHeaderOnly, OkResponse, ModerationStatus, AppUser, GroupMember, KrampusGroup, UserRow, GroupRow, MemberRow } from "./types";
import { newId, toIso, sanitizeImageUrl, isAdult18Plus, mapAppUser, requireSession, requireCompletedUser, requireJudge } from "./security";

export function mapMember(row: MemberRow): GroupMember {
  return { id: row.id, displayName: row.display_name, clubRole: row.club_role, runRole: row.run_role, isUnder18: row.is_under_18, photoUrl: row.photo_url || undefined, consentConfirmed: true, addedAt: toIso(row.added_at) };
}

export function mapGroup(row: GroupRow & { current_year_group_photo_url?: string; current_year_photo_year?: number }, members: GroupMember[]): KrampusGroup & { currentYearGroupPhotoUrl?: string; currentYearPhotoYear?: number } {
  return {
    id: row.id, name: row.name, country: row.country || "Österreich", originCity: row.origin_city,
    originDistrict: row.origin_district, federalState: row.federal_state, foundedYear: row.founded_year,
    lat: row.lat, lng: row.lng, description: row.description, leaderName: row.leader_name,
    logoUrl: row.logo_url || undefined, bannerUrl: row.banner_url || undefined, ownerUserId: row.owner_user_id, members,
    currentYearGroupPhotoUrl: row.current_year_group_photo_url || undefined,
    currentYearPhotoYear: row.current_year_photo_year || 2026,
    moderation: { status: (row.mod_status || "clean") as ModerationStatus, incidentEvent: row.mod_incident_event || "", incidentDescription: row.mod_incident_description || "", incidentSource: row.mod_incident_source || "", updatedAt: row.mod_updated_at || toIso(row.created_at), updatedBy: row.mod_updated_by || "SYSTEM" },
    createdAt: toIso(row.created_at),
  };
}

export async function fetchGroupById(groupId: string): Promise<KrampusGroup | null> {
  const row = await db.queryRow<GroupRow>`SELECT * FROM krampus_groups WHERE id = ${groupId}`;
  if (!row) return null;
  const members: GroupMember[] = [];
  for await (const m of db.query<MemberRow>`SELECT * FROM group_members WHERE group_id = ${groupId} ORDER BY added_at ASC`) members.push(mapMember(m));
  return mapGroup(row, members);
}

export const completeRegistration = api<{
  authorization?: Header<"Authorization">; role: "organizer" | "group" | "member"; displayName: string; birthDate: string;
  memberFunction?: string; groupName?: string; country?: string; originCity?: string; originDistrict?: string; federalState?: string;
  foundedYear?: number; description?: string; logoUrl?: string; bannerUrl?: string; currentYearGroupPhotoUrl?: string; lat?: number; lng?: number;
}, { user: AppUser & { memberFunction?: string }; group?: KrampusGroup }>(
  { expose: true, method: "POST", path: "/api/users/complete-registration" },
  async (req) => {
    const { userRow } = await requireSession(req.authorization);
    const displayName = req.displayName.trim().slice(0, 120);
    if (!displayName) throw APIError.invalidArgument("Bitte einen vollständigen Namen angeben.");
    if (!isAdult18Plus(req.birthDate)) throw APIError.invalidArgument("Mindestalter ist 18 Jahre.");
    if (req.role === "organizer") {
      await db.exec`UPDATE app_users SET display_name = ${displayName}, role = 'organizer', birth_date = ${req.birthDate} WHERE id = ${userRow.id}`;
      const updated = await db.queryRow<UserRow>`SELECT * FROM app_users WHERE id = ${userRow.id}`;
      return { user: mapAppUser(updated!)! };
    }
    if (req.role === "member") {
      const fn = (req.memberFunction ?? "Läufer").trim().slice(0, 80);
      await db.exec`UPDATE app_users SET display_name = ${displayName}, role = 'member', birth_date = ${req.birthDate}, member_function = ${fn} WHERE id = ${userRow.id}`;
      const updated = await db.queryRow<UserRow & { member_function?: string }>`SELECT * FROM app_users WHERE id = ${userRow.id}`;
      return { user: { ...mapAppUser(updated!)!, memberFunction: updated?.member_function || fn } };
    }
    const groupName = (req.groupName ?? "").trim().slice(0, 140);
    const originCity = (req.originCity ?? "").trim().slice(0, 100);
    const federalState = (req.federalState ?? "").trim().slice(0, 100);
    const foundedYear = Number(req.foundedYear);
    if (!groupName || !originCity || !federalState || Number.isNaN(foundedYear)) throw APIError.invalidArgument("Bitte alle Pflichtfelder der Gruppe ausfüllen.");
    const groupId = userRow.group_id || newId("grp");
    const yearPhoto = sanitizeImageUrl(req.currentYearGroupPhotoUrl);
    await db.exec`
      INSERT INTO krampus_groups (id, name, country, origin_city, origin_district, federal_state, founded_year, lat, lng, description, leader_name, logo_url, banner_url, current_year_group_photo_url, current_year_photo_year, owner_user_id)
      VALUES (${groupId}, ${groupName}, ${(req.country ?? "Österreich").trim().slice(0, 80)}, ${originCity}, ${(req.originDistrict ?? "").trim().slice(0, 100)}, ${federalState}, ${foundedYear}, ${Number.isFinite(req.lat) ? Number(req.lat) : 47.5162}, ${Number.isFinite(req.lng) ? Number(req.lng) : 14.5501}, ${(req.description ?? "").trim().slice(0, 1500)}, ${displayName}, ${sanitizeImageUrl(req.logoUrl)}, ${sanitizeImageUrl(req.bannerUrl)}, ${yearPhoto}, ${new Date().getFullYear()}, ${userRow.id})
      ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, country = EXCLUDED.country, origin_city = EXCLUDED.origin_city, origin_district = EXCLUDED.origin_district, federal_state = EXCLUDED.federal_state, founded_year = EXCLUDED.founded_year, lat = EXCLUDED.lat, lng = EXCLUDED.lng, description = EXCLUDED.description, leader_name = EXCLUDED.leader_name, logo_url = EXCLUDED.logo_url, banner_url = EXCLUDED.banner_url, current_year_group_photo_url = EXCLUDED.current_year_group_photo_url, current_year_photo_year = EXCLUDED.current_year_photo_year
    `;
    await db.exec`UPDATE app_users SET display_name = ${displayName}, role = 'group', birth_date = ${req.birthDate}, group_id = ${groupId} WHERE id = ${userRow.id}`;
    const updatedUser = await db.queryRow<UserRow>`SELECT * FROM app_users WHERE id = ${userRow.id}`;
    return { user: mapAppUser(updatedUser!)!, group: (await fetchGroupById(groupId)) ?? undefined };
  }
);export const listGroups = api<AuthHeaderOnly, { groups: KrampusGroup[] }>(
  { expose: true, method: "GET", path: "/api/groups" },
  async ({ authorization }) => {
    let canSeeModeration = false;
    try {
      const { userRow } = await requireSession(authorization);
      canSeeModeration = ["super_admin", "organizer", "group"].includes(userRow.role);
    } catch {
      canSeeModeration = false;
    }

    const membersMap = new Map<string, GroupMember[]>();
    for await (const m of db.query<MemberRow>`SELECT * FROM group_members ORDER BY added_at ASC`) {
      const list = membersMap.get(m.group_id) ?? [];
      list.push(mapMember(m));
      membersMap.set(m.group_id, list);
    }

    const groups: KrampusGroup[] = [];
    for await (const g of db.query<GroupRow>`SELECT * FROM krampus_groups ORDER BY name ASC`) {
      const mapped = mapGroup(g, membersMap.get(g.id) ?? []);
      if (!canSeeModeration) {
        mapped.moderation = {
          status: "clean",
          incidentEvent: "",
          incidentDescription: "",
          incidentSource: "",
          updatedAt: mapped.createdAt,
          updatedBy: "SYSTEM",
        };
      }
      groups.push(mapped);
    }
    return { groups };
  }
);
    const groups: KrampusGroup[] = [];
    for await (const g of db.query<GroupRow>`SELECT * FROM krampus_groups ORDER BY name ASC`) groups.push(mapGroup(g, membersMap.get(g.id) ?? []));
    return { groups };
  }
);

export const updateGroup = api<{ authorization?: Header<"Authorization">; groupId: string; name: string; country: string; originCity: string; originDistrict: string; federalState: string; foundedYear: number; lat: number; lng: number; description: string; leaderName: string; logoUrl?: string; bannerUrl?: string; currentYearGroupPhotoUrl?: string; }, { group: KrampusGroup }>(
  { expose: true, method: "PATCH", path: "/api/groups/:groupId" },
  async (req) => {
    const { userRow } = await requireSession(req.authorization);
    const currentUser = requireCompletedUser(userRow);
    const group = await fetchGroupById(req.groupId);
    if (!group) throw APIError.notFound("Gruppe nicht gefunden.");
    if (currentUser.role !== "super_admin" && group.ownerUserId !== currentUser.id && currentUser.groupId !== req.groupId) throw APIError.permissionDenied("Keine Berechtigung.");
    const yearPhoto = req.currentYearGroupPhotoUrl !== undefined ? sanitizeImageUrl(req.currentYearGroupPhotoUrl) : (group as any).currentYearGroupPhotoUrl ?? "";
    await db.exec`UPDATE krampus_groups SET name = ${req.name.trim().slice(0, 140)}, country = ${(req.country.trim() || "Österreich").slice(0, 80)}, origin_city = ${req.originCity.trim().slice(0, 100)}, origin_district = ${req.originDistrict.trim().slice(0, 100)}, federal_state = ${req.federalState.trim().slice(0, 100)}, founded_year = ${Number(req.foundedYear)}, lat = ${Number.isFinite(req.lat) ? req.lat : group.lat}, lng = ${Number.isFinite(req.lng) ? req.lng : group.lng}, description = ${req.description.trim().slice(0, 1500)}, leader_name = ${(req.leaderName.trim() || group.leaderName).slice(0, 120)}, logo_url = ${req.logoUrl !== undefined ? sanitizeImageUrl(req.logoUrl) : group.logoUrl ?? ""}, banner_url = ${req.bannerUrl !== undefined ? sanitizeImageUrl(req.bannerUrl) : group.bannerUrl ?? ""}, current_year_group_photo_url = ${yearPhoto}, current_year_photo_year = ${new Date().getFullYear()} WHERE id = ${req.groupId}`;
    return { group: (await fetchGroupById(req.groupId))! };
  }
);

export const addGroupMember = api<{ authorization?: Header<"Authorization">; groupId: string; displayName: string; clubRole: string; runRole: string; isUnder18: boolean; photoUrl?: string; consentConfirmed: boolean; }, { member: GroupMember }>(
  { expose: true, method: "POST", path: "/api/groups/:groupId/members" },
  async (req) => {
    const { userRow } = await requireSession(req.authorization);
    const currentUser = requireCompletedUser(userRow);
    const group = await fetchGroupById(req.groupId);
    if (!group || (currentUser.role !== "super_admin" && group.ownerUserId !== currentUser.id && currentUser.groupId !== req.groupId)) throw APIError.permissionDenied("Keine Berechtigung.");
    const memberId = newId("mem");
    await db.exec`INSERT INTO group_members (id, group_id, display_name, club_role, run_role, is_under_18, photo_url, consent_confirmed) VALUES (${memberId}, ${req.groupId}, ${req.displayName.trim().slice(0, 120)}, ${req.clubRole.slice(0, 60)}, ${req.runRole.slice(0, 60)}, ${Boolean(req.isUnder18)}, ${sanitizeImageUrl(req.photoUrl)}, TRUE)`;
    const row = await db.queryRow<MemberRow>`SELECT * FROM group_members WHERE id = ${memberId}`;
    return { member: mapMember(row!) };
  }
);

export const updateGroupMember = api<{ authorization?: Header<"Authorization">; groupId: string; memberId: string; displayName: string; clubRole: string; runRole: string; isUnder18: boolean; photoUrl?: string; }, { member: GroupMember }>(
  { expose: true, method: "PATCH", path: "/api/groups/:groupId/members/:memberId" },
  async (req) => {
    const { userRow } = await requireSession(req.authorization);
    const currentUser = requireCompletedUser(userRow);
    const group = await fetchGroupById(req.groupId);
    if (!group || (currentUser.role !== "super_admin" && group.ownerUserId !== currentUser.id && currentUser.groupId !== req.groupId)) throw APIError.permissionDenied("Keine Berechtigung.");
    const photoUrl = req.photoUrl !== undefined ? sanitizeImageUrl(req.photoUrl) : undefined;
    if (photoUrl !== undefined) await db.exec`UPDATE group_members SET display_name = ${req.displayName.trim().slice(0, 120)}, club_role = ${req.clubRole.slice(0, 60)}, run_role = ${req.runRole.slice(0, 60)}, is_under_18 = ${Boolean(req.isUnder18)}, photo_url = ${photoUrl} WHERE id = ${req.memberId} AND group_id = ${req.groupId}`;
    else await db.exec`UPDATE group_members SET display_name = ${req.displayName.trim().slice(0, 120)}, club_role = ${req.clubRole.slice(0, 60)}, run_role = ${req.runRole.slice(0, 60)}, is_under_18 = ${Boolean(req.isUnder18)} WHERE id = ${req.memberId} AND group_id = ${req.groupId}`;
    const row = await db.queryRow<MemberRow>`SELECT * FROM group_members WHERE id = ${req.memberId} AND group_id = ${req.groupId}`;
    if (!row) throw APIError.notFound("Mitglied nicht gefunden.");
    return { member: mapMember(row) };
  }
);

export const deleteGroupMember = api<{ authorization?: Header<"Authorization">; groupId: string; memberId: string }, OkResponse>(
  { expose: true, method: "DELETE", path: "/api/groups/:groupId/members/:memberId" },
  async ({ authorization, groupId, memberId }) => {
    const { userRow } = await requireSession(authorization);
    const currentUser = requireCompletedUser(userRow);
    const group = await fetchGroupById(groupId);
    if (!group || (currentUser.role !== "super_admin" && group.ownerUserId !== currentUser.id && currentUser.groupId !== groupId)) throw APIError.permissionDenied("Keine Berechtigung.");
    await db.exec`DELETE FROM group_members WHERE id = ${memberId} AND group_id = ${groupId}`;
    return { ok: true };
  }
);

export const updateGroupModeration = api<{ authorization?: Header<"Authorization">; groupId: string; status: ModerationStatus; incidentEvent: string; incidentDescription: string; incidentSource: string; }, { group: KrampusGroup }>(
  { expose: true, method: "PATCH", path: "/api/groups/:groupId/moderation" },
  async (req) => {
    const { userRow } = await requireSession(req.authorization);
    const judge = requireJudge(userRow);
    await db.exec`UPDATE krampus_groups SET mod_status = ${req.status}, mod_incident_event = ${req.status === "clean" ? "" : req.incidentEvent.trim().slice(0, 200)}, mod_incident_description = ${req.status === "clean" ? "" : req.incidentDescription.trim().slice(0, 1500)}, mod_incident_source = ${req.status === "clean" ? "" : req.incidentSource.trim().slice(0, 300)}, mod_updated_at = ${new Date().toISOString()}, mod_updated_by = ${judge.displayName} WHERE id = ${req.groupId}`;
    const updated = await fetchGroupById(req.groupId);
    if (!updated) throw APIError.notFound("Gruppe nicht gefunden.");
    return { group: updated };
  }
);
