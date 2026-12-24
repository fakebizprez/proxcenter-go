package vnc

import "github.com/egoist/mygo/ui"

// Key is a key as VNC names it.
type Key struct {
	Symbol uint32 // what it types, as X11 numbers it
	Code   uint32 // its place, as the scan code of a PC, or 0
}

// Keys to press without a keyboard.
var (
	Control = Key{0xffe3, 0x1d}
	Alt     = Key{0xffe9, 0x38}
	Shift   = Key{0xffe1, 0x2a}
	Delete  = Key{0xffff, 0xd3}
)

// far marks the keys that a PC sends with a byte of 0xe0 before the code.
const far = 0x80

// codes are the places of the keys. The keys of a keyboard that no PC had are
// left out.
var codes = map[ui.KeyCode]uint32{
	ui.CodeEscape: 0x01, ui.CodeDigit1: 0x02, ui.CodeDigit2: 0x03, ui.CodeDigit3: 0x04, ui.CodeDigit4: 0x05, ui.CodeDigit5: 0x06, ui.CodeDigit6: 0x07, ui.CodeDigit7: 0x08,
	ui.CodeDigit8: 0x09, ui.CodeDigit9: 0x0a, ui.CodeDigit0: 0x0b, ui.CodeMinus: 0x0c, ui.CodeEqual: 0x0d, ui.CodeBackspace: 0x0e, ui.CodeTab: 0x0f,
	ui.CodeKeyQ: 0x10, ui.CodeKeyW: 0x11, ui.CodeKeyE: 0x12, ui.CodeKeyR: 0x13, ui.CodeKeyT: 0x14, ui.CodeKeyY: 0x15, ui.CodeKeyU: 0x16, ui.CodeKeyI: 0x17, ui.CodeKeyO: 0x18, ui.CodeKeyP: 0x19,
	ui.CodeBracketLeft: 0x1a, ui.CodeBracketRight: 0x1b, ui.CodeEnter: 0x1c, ui.CodeControlLeft: 0x1d,
	ui.CodeKeyA: 0x1e, ui.CodeKeyS: 0x1f, ui.CodeKeyD: 0x20, ui.CodeKeyF: 0x21, ui.CodeKeyG: 0x22, ui.CodeKeyH: 0x23, ui.CodeKeyJ: 0x24, ui.CodeKeyK: 0x25, ui.CodeKeyL: 0x26,
	ui.CodeSemicolon: 0x27, ui.CodeQuote: 0x28, ui.CodeBackquote: 0x29, ui.CodeShiftLeft: 0x2a, ui.CodeBackslash: 0x2b,
	ui.CodeKeyZ: 0x2c, ui.CodeKeyX: 0x2d, ui.CodeKeyC: 0x2e, ui.CodeKeyV: 0x2f, ui.CodeKeyB: 0x30, ui.CodeKeyN: 0x31, ui.CodeKeyM: 0x32,
	ui.CodeComma: 0x33, ui.CodePeriod: 0x34, ui.CodeSlash: 0x35, ui.CodeShiftRight: 0x36, ui.CodeNumpadMultiply: 0x37, ui.CodeAltLeft: 0x38, ui.CodeSpace: 0x39, ui.CodeCapsLock: 0x3a,
	ui.CodeF1: 0x3b, ui.CodeF2: 0x3c, ui.CodeF3: 0x3d, ui.CodeF4: 0x3e, ui.CodeF5: 0x3f, ui.CodeF6: 0x40, ui.CodeF7: 0x41, ui.CodeF8: 0x42, ui.CodeF9: 0x43, ui.CodeF10: 0x44,
	ui.CodeNumLock: 0x45, ui.CodeScrollLock: 0x46, ui.CodeNumpad7: 0x47, ui.CodeNumpad8: 0x48, ui.CodeNumpad9: 0x49, ui.CodeNumpadSubtract: 0x4a, ui.CodeNumpad4: 0x4b, ui.CodeNumpad5: 0x4c,
	ui.CodeNumpad6: 0x4d, ui.CodeNumpadAdd: 0x4e, ui.CodeNumpad1: 0x4f, ui.CodeNumpad2: 0x50, ui.CodeNumpad3: 0x51, ui.CodeNumpad0: 0x52, ui.CodeNumpadDecimal: 0x53,
	ui.CodeIntlBackslash: 0x56, ui.CodeF11: 0x57, ui.CodeF12: 0x58,
	ui.CodeNumpadEnter: far | 0x1c, ui.CodeControlRight: far | 0x1d, ui.CodeNumpadDivide: far | 0x35, ui.CodeAltRight: far | 0x38, ui.CodeHome: far | 0x47, ui.CodeArrowUp: far | 0x48,
	ui.CodePageUp: far | 0x49, ui.CodeArrowLeft: far | 0x4b, ui.CodeArrowRight: far | 0x4d, ui.CodeEnd: far | 0x4f, ui.CodeArrowDown: far | 0x50, ui.CodePageDown: far | 0x51,
	ui.CodeInsert: far | 0x52, ui.CodeDelete: far | 0x53, ui.CodeSuperLeft: far | 0x5b, ui.CodeSuperRight: far | 0x5c, ui.CodeContextMenu: far | 0x5d,
}

// named are the symbols of the keys that type nothing.
var named = map[ui.Key]uint32{
	ui.KeyBackspace: 0xff08, ui.KeyTab: 0xff09, ui.KeyEnter: 0xff0d, ui.KeyEscape: 0xff1b, ui.KeyInsert: 0xff63, ui.KeyDelete: 0xffff, ui.KeyHome: 0xff50, ui.KeyEnd: 0xff57,
	ui.KeyPageUp: 0xff55, ui.KeyPageDown: 0xff56, ui.KeyLeft: 0xff51, ui.KeyUp: 0xff52, ui.KeyRight: 0xff53, ui.KeyDown: 0xff54, ui.KeyContextMenu: 0xff67,
	ui.KeyF1: 0xffbe, ui.KeyF2: 0xffbf, ui.KeyF3: 0xffc0, ui.KeyF4: 0xffc1, ui.KeyF5: 0xffc2, ui.KeyF6: 0xffc3, ui.KeyF7: 0xffc4, ui.KeyF8: 0xffc5, ui.KeyF9: 0xffc6, ui.KeyF10: 0xffc7,
	ui.KeyF11: 0xffc8, ui.KeyF12: 0xffc9,
}

// typed are the characters of the other keys, without and with Shift, on the
// keyboard of the United States.
var typed = map[ui.Key]string{
	ui.KeySpace: "  ", ui.KeyMinus: "-_", ui.KeyEqual: "=+", ui.KeyComma: ",<", ui.KeyPeriod: ".>", ui.KeySlash: "/?", ui.KeySemicolon: ";:", ui.KeyQuote: `'"`, ui.KeyBracketLeft: "[{",
	ui.KeyBracketRight: "]}", ui.KeyBackslash: `\|`, ui.KeyBackquote: "`~", ui.Key0: "0)", ui.Key1: "1!", ui.Key2: "2@", ui.Key3: "3#", ui.Key4: "4$", ui.Key5: "5%", ui.Key6: "6^", ui.Key7: "7&",
	ui.Key8: "8*", ui.Key9: "9(",
	ui.KeyA: "aA", ui.KeyB: "bB", ui.KeyC: "cC", ui.KeyD: "dD", ui.KeyE: "eE", ui.KeyF: "fF", ui.KeyG: "gG", ui.KeyH: "hH", ui.KeyI: "iI", ui.KeyJ: "jJ", ui.KeyK: "kK", ui.KeyL: "lL", ui.KeyM: "mM",
	ui.KeyN: "nN", ui.KeyO: "oO", ui.KeyP: "pP", ui.KeyQ: "qQ", ui.KeyR: "rR", ui.KeyS: "sS", ui.KeyT: "tT", ui.KeyU: "uU", ui.KeyV: "vV", ui.KeyW: "wW", ui.KeyX: "xX", ui.KeyY: "yY", ui.KeyZ: "zZ",
}

// keyOf names a key of the window for VNC.
func keyOf(e ui.KeyEvent) Key {
	k := Key{Symbol: named[e.Key], Code: codes[e.Code]}
	if two := typed[e.Key]; two != "" {
		i := 0
		if e.Mods&ui.Shift != 0 {
			i = 1
		}
		k.Symbol = uint32(two[i])
	}
	return k
}
