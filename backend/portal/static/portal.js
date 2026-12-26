// What the pages of the portal do besides links and forms. Without this file all of
// it still works, see "With and without script" in docs/portal.md.

const every = (selector, root = document) => [...root.querySelectorAll(selector)];

// says tells something to somebody who only hears the page.
const region = document.createElement("p");
region.className = "hidden";
region.setAttribute("role", "status");
document.body.append(region);
const says = (text) => { region.textContent = text; };

// Moments are in UTC in the page, and here in the zone of the visitor.
const day = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "long", year: "numeric" });
const clock = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" });
const moment = (at) => `${day.format(at)}, ${clock.format(at)}`;

// wake gives the parts of a page what needs a script.
function wake(root) {
  for (const time of every("time[datetime]", root)) {
    const at = new Date(time.dateTime);
    if (!Number.isNaN(at.getTime())) {
      time.title = time.textContent;
      time.textContent = moment(at);
    }
  }
  if (navigator.clipboard) {
    for (const button of every("[data-copy]", root)) button.hidden = false;
  }
  for (const box of every("[data-again]", root)) {
    setTimeout(() => box.querySelector("form")?.requestSubmit(), 1000 * box.dataset.again);
  }
}

addEventListener("click", async (event) => {
  const button = event.target.closest?.("[data-copy]");
  if (!button) return;
  try {
    await navigator.clipboard.writeText(button.dataset.copy);
    const word = button.firstChild.textContent;
    button.firstChild.textContent = "Copied";
    says("Copied");
    setTimeout(() => { button.firstChild.textContent = word; }, 2000);
  } catch { /* the text stands beside the button */ }
});

// The link of an invitation, or for a new password, has its secret behind the #, which
// a browser sends to nobody. It leaves the address bar and goes into a form.
function follow() {
  const link = location.hash.slice(1);
  if (!link || !["/portal/invite", "/portal/password"].includes(location.pathname)) return;
  history.replaceState(null, "", location.pathname);
  const form = document.createElement("form"), field = document.createElement("input");
  form.method = "post";
  form.hidden = true;
  field.name = "link";
  field.value = link;
  form.append(field);
  document.body.append(form);
  form.submit();
}
addEventListener("hashchange", follow);
follow();

// The menu of a phone. Without a script its address opens it.
const opener = document.querySelector(".menu-button"), menu = document.getElementById("menu");
if (opener && menu) {
  opener.setAttribute("role", "button");
  opener.setAttribute("aria-expanded", "false");
  opener.addEventListener("click", (event) => {
    event.preventDefault();
    opener.setAttribute("aria-expanded", String(menu.classList.toggle("open")));
  });
}

// A form is sent once, and its button says that something happens. The server
// answers after 3 minutes at most.
const sent = new Map();
const free = (form) => {
  const button = sent.get(form);
  if (!button) return;
  sent.delete(form);
  button.removeAttribute("aria-disabled");
  if (button.dataset.word) button.firstChild.textContent = button.dataset.word;
};
addEventListener("submit", (event) => {
  const form = event.target;
  if (form.getAttribute("method") !== "post") return;
  if (sent.has(form)) {
    event.preventDefault();
    return;
  }
  const button = event.submitter ?? form.querySelector("button");
  if (!button) return;
  sent.set(form, button);
  button.setAttribute("aria-disabled", "true");
  if (button.firstChild) {
    button.dataset.word = button.firstChild.textContent;
    button.firstChild.textContent = "One moment…";
  }
  says("One moment, it is being done.");
  setTimeout(free, 200_000, form);
});
addEventListener("pageshow", (event) => {
  if (event.persisted) for (const form of [...sent.keys()]) free(form); // back from the next page
});

// quiet is a request that belongs to no click: the server keeps the line for the
// next page, and leaves out what takes long. It is about the virtual datacenter of this
// page, whatever another tab has opened since.
const quiet = { headers: { "X-Portal-Live": "1", "X-Portal-In": encodeURIComponent(document.querySelector("main")?.dataset.in ?? "") }, cache: "no-store" };
const read = async (address) => {
  const answer = await fetch(address, quiet);
  if (!answer.ok || answer.redirected) throw new Error("another page came");
  return new DOMParser().parseFromString(await answer.text(), "text/html");
};

// A question opens on top of the page it is about. If anything is in the way, the
// link leads to its page as always.
addEventListener("click", async (event) => {
  const link = event.target.closest?.("a[data-ask]");
  if (!link || event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
  event.preventDefault();
  try {
    const page = await read(link.href);
    const main = page.querySelector("main"), title = main.querySelector("h1");
    if (!main.querySelector("form")) throw new Error("it asks nothing");
    main.querySelector(".crumb")?.remove();
    const dialog = document.createElement("dialog");
    for (const e of every("[id], [for], [aria-describedby]", main)) {
      for (const name of ["id", "for", "aria-describedby"]) { // the page can have the same names
        if (e.hasAttribute(name)) e.setAttribute(name, e.getAttribute(name).split(" ").map((id) => `ask-${id}`).join(" "));
      }
    }
    const heading = document.createElement("h2");
    heading.id = "ask-title";
    heading.textContent = title.textContent;
    title.replaceWith(heading);
    dialog.setAttribute("aria-labelledby", heading.id);
    dialog.append(...main.childNodes);
    dialog.addEventListener("close", () => dialog.remove());
    for (const leave of every(".send > a", dialog)) {
      leave.addEventListener("click", (e) => { e.preventDefault(); dialog.close(); });
    }
    document.body.append(dialog);
    wake(dialog);
    dialog.showModal();
  } catch {
    location.assign(link.href);
  }
});

// Parts that stay fresh. Each of them says after how many seconds. All of them come
// with one request for the page they are on.
const idle = 10 * 60_000; // each request counts as a use of the session
const served = new WeakMap(); // a part as the server sent it
let used = Date.now(), next = 0, reading = false, over = ""; // why it is not read any more
for (const kind of ["keydown", "pointerdown"]) addEventListener(kind, () => { used = Date.now(); }, { capture: true, passive: true });

const seconds = (parts) => Math.min(...parts.map((p) => Number(p.dataset.live ?? Infinity))); // without it, nothing changes there any more
const inUse = (part) => part.contains(document.activeElement);
const states = (part) => every(".state", part).map((s) => s.textContent.trim()).join(", ");

// old is one line above everything, which stays in sight.
const old = document.createElement("p");
old.className = "stale";
function stale(was) {
  const text = `This is how it was at ${clock.format(was)}. ${over || "The server does not answer."}`;
  if (old.isConnected && old.textContent === text) return;
  old.textContent = text;
  document.querySelector("main").prepend(old);
  says(old.textContent);
}

let last = new Date();
async function refresh() {
  const parts = every("[data-live]");
  const now = Date.now();
  if (over || reading || !parts.length || now < next || document.hidden || now - used > idle || document.querySelector("dialog[open]") || parts.every(inUse)) return;
  reading = true;
  const busy = seconds(parts) < 15;
  try {
    const answer = await fetch(location.href, quiet);
    if (answer.redirected) over = "You are signed out. Load the page again.";
    else if (answer.status === 404) over = "It is not there any more.";
    if (!answer.ok || over) throw new Error("another page came");
    const page = new DOMParser().parseFromString(await answer.text(), "text/html");
    old.remove();
    for (const part of parts) {
      const fresh = page.getElementById(part.id);
      if (!fresh || inUse(part)) continue;
      if (fresh.dataset.live) part.dataset.live = fresh.dataset.live;
      else delete part.dataset.live;
      if (fresh.innerHTML === served.get(part)) continue;
      const before = states(part);
      served.set(part, fresh.innerHTML);
      part.replaceChildren(...fresh.childNodes);
      wake(part);
      if (states(part) !== before && states(part)) says(states(part));
    }
    last = new Date();
    // The work has ended. What takes long to read is worth it now.
    if (busy && seconds(parts) >= 15 && document.activeElement === document.body && !document.querySelector("dialog[open]")) location.reload();
  } catch {
    stale(last);
  } finally {
    reading = false;
    next = Date.now() + 1000 * seconds(parts);
  }
}
for (const part of every("[data-live]")) served.set(part, part.innerHTML);
if (every("[data-live]").length) {
  next = Date.now() + 1000 * seconds(every("[data-live]"));
  setInterval(refresh, 1000);
}
wake(document);
