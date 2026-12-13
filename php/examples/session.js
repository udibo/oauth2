const state = document.querySelector("#status");
const headers = { "x-csrf": "1" };
async function showSession() {
  const response = await fetch("/auth/session", { headers, cache: "no-store" });
  if (!response.ok) throw new Error();
  const session = await response.json();
  document.querySelector("#sign-in").hidden = session.isAuthenticated;
  document.querySelector("#sign-out").hidden = !session.isAuthenticated;
  state.textContent = session.isAuthenticated
    ? "Signed in as " + (session.user?.name ?? "a local user")
    : "Signed out";
}
document.querySelector("#sign-out").addEventListener("click", async () => {
  try {
    const response = await fetch("/auth/logout", { method: "POST", headers });
    if (!response.ok) throw new Error();
    await showSession();
  } catch {
    state.textContent = "Could not sign out";
  }
});
showSession().catch(() => { state.textContent = "Could not read session"; });
