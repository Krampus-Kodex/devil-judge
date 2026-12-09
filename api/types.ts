import { Header } from "encore.dev/api";
import { SQLDatabase } from "encore.dev/storage/sqldb";

export const db = new SQLDatabase("deviljudge", { migrations: "./migrations" });

export type UserRole = "super_admin" | "co_judge" | "organizer" | "group" | "member";
export type ModerationStatus = "clean" | "warned" | "brutal" | "banned";
export type ReportStatus = "open" | "reviewed" | "dismissed";

export interface AuthHeaderOnly { authorization?: Header<"Authorization">; }
export interface OkResponse { ok: boolean; }

export interface AuthSessionUser {
  id: string; email: string; username?: string; emailVerified: boolean;
}

export interface AppUser {
  id: string; email: string; displayName: string; role: UserRole;
  birthDate?: string; groupId?: string; createdAt: string;
  autoLocked?: boolean; autoLockReason?: string; autoLockedAt?: string;
  judgeRedStar?: boolean; judgeRedStarReason?: string; judgeRedStarAt?: string;
}

export interface GroupMember {
  id: string; displayName: string; clubRole: string; runRole: string;
  isUnder18: boolean; photoUrl?: string; consentConfirmed: true; addedAt: string;
}

export interface GroupModeration {
  status: ModerationStatus; incidentEvent: string; incidentDescription: string;
  incidentSource: string; updatedAt: string; updatedBy: string;
}

export interface KrampusGroup {
  id: string; name: string; country: string; originCity: string; originDistrict: string;
  federalState: string; foundedYear: number; lat: number; lng: number; description: string;
  leaderName: string; logoUrl?: string; bannerUrl?: string; ownerUserId: string;
  members: GroupMember[]; moderation: GroupModeration; createdAt: string;
}

export interface KrampusRun {
  id: string; title: string; dateTime: string; country?: string; city: string;
  district: string; federalState: string; lat: number; lng: number;
  streetOrVenue: string; description: string; organizerUserId: string;
  organizerName: string; organizerGroupId?: string; organizerBirthDate: string;
  participantGroupIds: string[]; createdAt: string;
}

export interface IncidentReport {
  id: string; eventName: string; groupName: string; description: string;
  reporterSource: string; status: ReportStatus; createdAt: string;
}

export interface ChatMessage {
  id: string; senderUserId: string; senderName: string; senderRole: UserRole;
  senderGroupId?: string; text: string; createdAt: string;
}

export interface BannedPerson {
  id: string; fullName: string; associatedGroupName: string; photoUrl?: string;
  incidentEvent: string; banReason: string; incidentSource: string;
  createdByUserId: string; createdAt: string; updatedAt: string;
}

export interface UserRow {
  id: string; email: string; username: string; password_hash: string;
  email_verified: boolean; display_name: string; role: string; birth_date: string;
  group_id: string; auto_locked: boolean; auto_lock_reason: string; auto_locked_at: string;
  judge_red_star: boolean; judge_red_star_reason: string; judge_red_star_at: string;
  created_at: Date | string;
}

export interface GroupRow {
  id: string; name: string; country: string; origin_city: string; origin_district: string;
  federal_state: string; founded_year: number; lat: number; lng: number; description: string;
  leader_name: string; logo_url: string; banner_url: string; owner_user_id: string;
  mod_status: string; mod_incident_event: string; mod_incident_description: string;
  mod_incident_source: string; mod_updated_at: string; mod_updated_by: string;
  created_at: Date | string;
}

export interface MemberRow {
  id: string; group_id: string; display_name: string; club_role: string; run_role: string;
  is_under_18: boolean; photo_url: string; consent_confirmed: boolean; added_at: Date | string;
}
