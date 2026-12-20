/** Hold one demo OP's short-lived OIDC sessions and its federation-approved clients. */
import type { Adapter, AdapterPayload } from "oidc-provider";

export function demoAdapter(capacity = 4096) {
	const stores = new Map<string, Adapter>();
	return (model: string): Adapter => {
		const existing = stores.get(model);
		if (existing) return existing;
		const records = new Map<string, { payload: AdapterPayload; expires: number }>();
		function read(id: string) {
			const entry = records.get(id);
			if (entry && entry.expires > Date.now()) return structuredClone(entry.payload);
			records.delete(id);
		}
		function by(field: "uid" | "userCode", value: string) {
			for (const id of records.keys()) {
				const payload = read(id);
				if (payload?.[field] === value) return payload;
			}
		}
		const adapter: Adapter = {
			async find(id) {
				return read(id);
			},
			async findByUid(uid) {
				return by("uid", uid);
			},
			async findByUserCode(code) {
				return by("userCode", code);
			},
			async upsert(id, payload, ttl) {
				for (const [key, entry] of records) if (entry.expires <= Date.now()) records.delete(key);
				if (model === "ReplayDetection" && records.has(id))
					throw new Error("Duplicate replay record");
				if (!records.has(id) && records.size >= capacity)
					throw Object.assign(new Error("Demo provider capacity reached"), { statusCode: 503 });
				records.set(id, {
					payload: structuredClone(payload),
					expires: Date.now() + (ttl ?? 600) * 1000,
				});
			},
			async destroy(id) {
				records.delete(id);
			},
			async consume(id) {
				const entry = records.get(id);
				if (!entry || entry.expires <= Date.now() || entry.payload.consumed)
					throw new Error("Record unavailable for consumption");
				entry.payload.consumed = Math.floor(Date.now() / 1000);
			},
			async revokeByGrantId(grantId) {
				for (const [id, entry] of records)
					if (entry.payload.grantId === grantId) records.delete(id);
			},
		};
		stores.set(model, adapter);
		return adapter;
	};
}
