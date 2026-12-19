/** Show the federation integration contact in OidFed application footers. */
export function IntegrationContact() {
	const email = "dah.kenangnon@gmail.com";
	return (
		<span className="normal-case tracking-normal">
			Federation integration help:{" "}
			<a href={`mailto:${email}`} className="underline underline-offset-2 hover:text-foreground">
				{email}
			</a>
		</span>
	);
}
