// Explains a missing or too short passphrase next to its field. The rule itself stays with the
// browser: `required` and `minlength` still stop the form. Only the browser's own message is
// replaced, because it rewrites itself with every character until the passphrase is long enough.

function problemId(input: HTMLInputElement): string {
  return `${input.id}-problem`;
}

export function clearPassphraseProblem(input: HTMLInputElement): void {
  document.getElementById(problemId(input))?.remove();
  input.removeAttribute("aria-invalid");
  input.removeAttribute("aria-describedby");
}

function showPassphraseProblem(input: HTMLInputElement): void {
  clearPassphraseProblem(input);
  const problem = document.createElement("p");
  problem.id = problemId(input);
  problem.className = "field-problem";
  problem.setAttribute("role", "alert");
  problem.textContent = input.validity.valueMissing
    ? "Enter the passphrase."
    : `The passphrase must have at least ${input.minLength} characters.`;
  input.setAttribute("aria-invalid", "true");
  input.setAttribute("aria-describedby", problem.id);
  input.insertAdjacentElement("afterend", problem);
}

/** Shows one message per rejected submission, until the user types again. Covers every required passphrase field on the page. */
export function explainPassphraseProblems(): void {
  for (const input of document.querySelectorAll<HTMLInputElement>('input[type="password"][required]')) {
    input.addEventListener("invalid", (event) => {
      event.preventDefault();
      showPassphraseProblem(input);
      // The browser does this only with its own message. If an earlier field is also missing,
      // it still takes the user to that one.
      input.focus();
    });
    input.addEventListener("input", () => clearPassphraseProblem(input));
  }
}
