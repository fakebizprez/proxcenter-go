// The screen of a machine, with noVNC. The page has the address of the socket and
// the password, which work once and only for half a minute.
import RFB from "./novnc/core/rfb.js";
import keysyms from "./novnc/core/input/keysymdef.js";

const box = document.getElementById("screen");
const state = document.getElementById("screen-state");
const tools = document.getElementById("screen-tools");

function connect() {
  const address = new URL(box.dataset.socket, location.href);
  address.protocol = location.protocol === "https:" ? "wss:" : "ws:";
  const password = box.dataset.password;
  delete box.dataset.password;
  delete box.dataset.socket;

  const screen = new RFB(box, address.href, { credentials: { password } });
  screen.scaleViewport = true; // it follows the size of the box
  screen.showDotCursor = true; // a machine can send an empty pointer
  let refused = "";
  screen.addEventListener("connect", () => {
    state.textContent = "Connected. The keyboard belongs to the machine while its screen has the focus. Click beside it to get it back.";
    tools.hidden = false;
    screen.focus();
  });
  screen.addEventListener("securityfailure", (event) => { refused = event.detail.reason || "The machine refused the connection."; });
  screen.addEventListener("credentialsrequired", () => { refused = "The machine wants another password."; screen.disconnect(); });
  screen.addEventListener("disconnect", (event) => {
    tools.hidden = true;
    state.textContent = refused || (event.detail.clean ? "The connection has ended." : "The connection broke, or it could not be made. The machine may be off.");
  });

  document.getElementById("screen-reset").addEventListener("click", () => { screen.sendCtrlAltDel(); screen.focus(); });
  document.getElementById("screen-full").addEventListener("click", () => { box.requestFullscreen?.().then(() => screen.focus()); });
  document.getElementById("screen-type").addEventListener("click", async () => {
    const text = document.getElementById("screen-text");
    await type(screen, text.value);
    text.value = "";
    screen.focus();
  });
}

const shift = 0xffe1;
const shifted = /[A-Z~!@#$%^&*()_+{}|:"<>?]/; // on the keyboard of the United States, which QEMU has
const special = { "\n": 0xff0d, "\t": 0xff09 };

// type presses the keys of a text one after the other. A text console has no
// clipboard, and loses keys that come too fast.
async function type(screen, text) {
  for (const letter of text.replaceAll("\r\n", "\n")) {
    const key = special[letter] ?? keysyms.lookup(letter.codePointAt(0));
    const up = shifted.test(letter);
    if (up) screen.sendKey(shift, "ShiftLeft", true);
    screen.sendKey(key, null);
    if (up) screen.sendKey(shift, "ShiftLeft", false);
    await new Promise((done) => { setTimeout(done, 15); });
  }
}

if (box?.dataset.socket) connect();
