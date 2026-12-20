/** Copy a scenario command and give feedback beside that command. */
for (const block of document.querySelectorAll(".command-block")) {
	const button = block.querySelector<HTMLButtonElement>(".copy-command");
	const command = block.querySelector("code");
	const feedback = block.querySelector<HTMLElement>(".copy-feedback");
	if (!button || !command || !feedback) continue;
	button.hidden = false;
	const title = button.title;
	let reset: number | undefined;
	button.addEventListener("click", async () => {
		window.clearTimeout(reset);
		button.removeAttribute("data-copied");
		button.title = title;
		feedback.textContent = "";
		feedback.classList.remove("copy-error");
		try {
			await navigator.clipboard.writeText(command.textContent ?? "");
			button.setAttribute("data-copied", "");
			button.title = "Copied";
			feedback.textContent = "Command copied.";
			window.clearTimeout(reset);
			reset = window.setTimeout(() => {
				button.removeAttribute("data-copied");
				button.title = title;
				feedback.textContent = "";
			}, 1800);
		} catch {
			const range = document.createRange();
			range.selectNodeContents(command);
			const selection = window.getSelection();
			selection?.removeAllRanges();
			selection?.addRange(range);
			feedback.classList.add("copy-error");
			feedback.textContent = "Use your browser’s Copy action to copy the command.";
		}
	});
}
