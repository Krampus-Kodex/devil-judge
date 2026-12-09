import { api, APIError, Header } from "encore.dev/api";
import { db } from "./types";
import { newId, toIso, sanitizeImageUrl, requireSession, requireCompletedUser } from "./security";

export interface CraftVendor {
  id: string; name: string; category: string; country: string; city: string;
  federalState: string; description: string; websiteOrContact: string;
  photoUrl?: string; ownerUserId: string; createdAt: string;
}

export const listVendors = api<void, { vendors: CraftVendor[] }>(
  { expose: true, method: "GET", path: "/api/vendors" },
  async () => {
    const vendors: CraftVendor[] = [];
    for await (const r of db.query<any>`SELECT * FROM craft_vendors ORDER BY name ASC`) {
      vendors.push({
        id: r.id, name: r.name, category: r.category, country: r.country, city: r.city,
        federalState: r.federal_state, description: r.description, websiteOrContact: r.website_or_contact,
        photoUrl: r.photo_url || undefined, ownerUserId: r.owner_user_id, createdAt: toIso(r.created_at),
      });
    }
    return { vendors };
  }
);

export const createVendor = api<{
  authorization?: Header<"Authorization">; name: string; category: string; country: string;
  city: string; federalState: string; description: string; websiteOrContact: string; photoUrl?: string;
}, { vendor: CraftVendor }>(
  { expose: true, method: "POST", path: "/api/vendors" },
  async (req) => {
    const { userRow } = await requireSession(req.authorization);
    const currentUser = requireCompletedUser(userRow);
    if (currentUser.autoLocked) throw APIError.permissionDenied("Konto gesperrt.");
    if (!req.name.trim() || !req.category.trim() || !req.city.trim()) {
      throw APIError.invalidArgument("Name, Kategorie und Ort sind Pflichtfelder.");
    }
    const id = newId("vnd");
    const photoUrl = sanitizeImageUrl(req.photoUrl);
    await db.exec`
      INSERT INTO craft_vendors (id, name, category, country, city, federal_state, description, website_or_contact, photo_url, owner_user_id)
      VALUES (${id}, ${req.name.trim().slice(0, 140)}, ${req.category.trim().slice(0, 80)}, ${(req.country || "Österreich").trim().slice(0, 80)}, ${req.city.trim().slice(0, 100)}, ${req.federalState.trim().slice(0, 100)}, ${req.description.trim().slice(0, 1500)}, ${req.websiteOrContact.trim().slice(0, 200)}, ${photoUrl}, ${currentUser.id})
    `;
    const r = await db.queryRow<any>`SELECT * FROM craft_vendors WHERE id = ${id}`;
    return {
      vendor: {
        id: r.id, name: r.name, category: r.category, country: r.country, city: r.city,
        federalState: r.federal_state, description: r.description, websiteOrContact: r.website_or_contact,
        photoUrl: r.photo_url || undefined, ownerUserId: r.owner_user_id, createdAt: toIso(r.created_at),
      },
    };
  }
);
