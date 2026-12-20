/** Adapt SDK Fetch handlers to Express and dispatch requests only to configured Entity IDs. */
import express from "express";

/** Serve one federation request using the participant’s canonical origin, including on host aliases. */
export function federationRoute(
	id: string,
	handle: (request: Request) => Promise<Response>,
): express.RequestHandler {
	return async (req, res) => {
		if (!req.originalUrl.startsWith("/") || req.originalUrl.startsWith("//")) {
			res.sendStatus(400);
			return;
		}
		const url = new URL(id + req.originalUrl);
		const headers = new Headers();
		for (const [name, value] of Object.entries(req.headers))
			if (typeof value === "string") headers.set(name, value);
		const result = await handle(
			new Request(url, {
				method: req.method,
				headers,
				...(Buffer.isBuffer(req.body) ? { body: req.body.toString("utf8") } : {}),
			}),
		);
		result.headers.forEach((value, name) => {
			res.setHeader(name, value);
		});
		res.status(result.status).send(Buffer.from(await result.arrayBuffer()));
	};
}

/** Dispatch virtual hosts to isolated participant apps. Unknown hostnames receive a 404. */
export function virtualHosts(hosts: ReadonlyMap<string, express.Express>): express.Express {
	const app = express();
	app.disable("x-powered-by");
	app.use((req, res, next) => {
		const host = (req.headers.host ?? "").toLowerCase().split(":")[0] ?? "";
		const target = hosts.get(host);
		if (!target) {
			res.sendStatus(404);
			return;
		}
		target(req, res, next);
	});
	return app;
}
