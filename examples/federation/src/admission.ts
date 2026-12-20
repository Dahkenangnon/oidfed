/** Bound new public operations while allowing existing login transactions to finish. */
import { randomUUID } from "node:crypto";
import { isIP } from "node:net";
import type { Request, RequestHandler } from "express";
import ipaddr from "ipaddr.js";

/** Treat IPv4-mapped peers as IPv4 and group native IPv6 visitors by network prefix. */
export function addressBucket(address: string) {
	if (!isIP(address)) return "unknown";
	const peer = ipaddr.process(address);
	if (peer instanceof ipaddr.IPv6)
		return `${peer.parts
			.slice(0, 4)
			.map((part) => part.toString(16))
			.join(":")}::/64`;
	return peer.toString();
}

export function clientBucket(req: Request) {
	const peer = req.socket.remoteAddress ?? "";
	const forwarded = req.get("x-real-ip");
	const loopback = isIP(peer) && ipaddr.process(peer).range() === "loopback";
	return addressBucket(
		process.env.DEMO_TRUST_LOOPBACK_PROXY === "1" && loopback && forwarded && isIP(forwarded)
			? forwarded
			: peer,
	);
}

export function admissionSlots(maximum: number, perClient: number) {
	const slots = new Map<string, { address: string; expires: number }>();
	return {
		reserve(handle: string, address: string, now: number, expires: number) {
			let used = 0;
			for (const [key, slot] of slots) {
				if (slot.expires <= now) slots.delete(key);
				else if (slot.address === address) used++;
			}
			if (used >= perClient) return 429;
			if (slots.size >= maximum) return 503;
			slots.set(handle, { address, expires });
			return 200;
		},
		release(handle: string) {
			slots.delete(handle);
		},
	};
}

/** Count starts through the full window, including requests that finish immediately. */
export function limitStarts(): RequestHandler {
	const slots = admissionSlots(500, 20);
	return (req, res, next) => {
		const now = Date.now();
		const status = slots.reserve(randomUUID(), clientBucket(req), now, now + 300_000);
		if (status === 200) next();
		else res.set("retry-after", "300").sendStatus(status);
	};
}
