package filerestore

import (
	"encoding/base64"
	"unicode/utf16"
)

// The scripts the guest agent runs. A path never becomes part of a script: sh
// gets it as an argument, and PowerShell reads it as JSON from its input.

// script is one task in the two languages.
type script struct{ sh, powerShell string }

const (
	// shParts looks at every part of the path $1. A link must belong to root:
	// that is so for /bin in many systems, and no other user can plant one.
	shParts = `p=""; o=$IFS; IFS=/; for c in $1; do [ -n "$c" ] || continue; p="$p/$c"; if [ -L "$p" ]; then u=$(stat -c %u -- "$p" 2>/dev/null) || exit 2; [ "$u" = 0 ] || { echo "$p is a symlink owned by uid $u" >&2; exit 3; }; fi; done; IFS=$o`
	// psParts does so for $p. No link will do.
	psParts = `$acc=""; foreach ($c in ($p -split "[\\/]+")) { if (-not $c) { continue }; $acc = if ($acc) { $acc + "\" + $c } else { $c }; if ($acc -match "^[A-Za-z]:$") { continue }; $it=Get-Item -LiteralPath $acc -Force -ErrorAction SilentlyContinue; if ($it -and ($it.Attributes -band [IO.FileAttributes]::ReparsePoint)) { [Console]::Error.WriteLine("$acc is a reparse point"); exit 3 } }`
	psInput = `$j=[Console]::In.ReadToEnd()|ConvertFrom-Json; `
	psStop  = `$ErrorActionPreference='Stop'; `
)

// Exit codes of a refusal.
const (
	exitLink   = 3
	exitFolder = 5
)

var (
	existsScript = script{
		`test -e "$1" || test -L "$1"`,
		psInput + `if (Test-Path -LiteralPath $j.path) { exit 0 } else { exit 1 }`,
	}
	// folderScript: The path is looked at before and after, so that nothing is made through a planted link.
	folderScript = script{
		shParts + `; mkdir -p -- "$1" || exit 1; ` + shParts + `; [ -d "$1" ] || exit 4; exit 0`,
		psInput + `$p=[string]$j.path; ` + psParts + `; New-Item -ItemType Directory -Force -LiteralPath $p | Out-Null; ` + psParts + `; exit 0`,
	}
	// stagingScript: $1 is the folder for all jobs, which only root may write, and $2 the form of the new name.
	stagingScript = script{
		`r="$1"; [ -L "$r" ] && exit 5; mkdir -p -m 0700 -- "$r" || exit 1; [ -d "$r" ] && [ "$(stat -c %u -- "$r")" = 0 ] || exit 6; chmod 0700 -- "$r" && mktemp -d -- "$r/$2"`,
		psStop + `$d=Join-Path $env:TEMP ('pxc-restore-' + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Path $d | Out-Null; Write-Output $d`,
	}
	homeScript = script{
		`h=$(getent passwd 0 2>/dev/null | cut -d: -f6); printf %s "${h:-/root}"`,
		"",
	}
	// joinScript: $1 is the file, and the rest are its parts in order.
	joinScript = script{
		`t="$1"; shift; cat -- "$@" >> "$t" && rm -f -- "$@"`,
		psStop + psInput + `$out=[IO.File]::Open([string]$j.target,[IO.FileMode]::Append); try { foreach ($p in @($j.parts)) { $in=[IO.File]::OpenRead([string]$p); try { $in.CopyTo($out) } finally { $in.Dispose() } } } finally { $out.Dispose() }; foreach ($p in @($j.parts)) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }; exit 0`,
	}
	// placeScript: $1 is the finished file, $2 its place, then mode, owner, time, and 1 to replace a link.
	placeScript = script{
		`s="$1"; t="$2"; if [ -L "$t" ] && [ "$6" != 1 ]; then echo "$t is a symlink" >&2; exit 3; fi; if [ -d "$t" ] && [ ! -L "$t" ]; then echo "$t is a directory" >&2; exit 5; fi; if [ -n "$3" ]; then chmod "$3" -- "$s" || exit 1; fi; if [ -n "$4" ]; then chown -h "$4" -- "$s" 2>/dev/null; fi; if [ -n "$5" ]; then touch -d "@$5" -- "$s" 2>/dev/null; fi; mv -fT -- "$s" "$t"`,
		psStop + psInput + `$t=[string]$j.target; $s=[string]$j.staged; $it=Get-Item -LiteralPath $t -Force -ErrorAction SilentlyContinue; if ($it -and ($it.Attributes -band [IO.FileAttributes]::ReparsePoint) -and -not $j.overwrite) { [Console]::Error.WriteLine("$t is a reparse point"); exit 3 }; if ($it -and $it.PSIsContainer -and -not ($it.Attributes -band [IO.FileAttributes]::ReparsePoint)) { [Console]::Error.WriteLine("$t is a directory"); exit 5 }; if ($j.mtime) { (Get-Item -LiteralPath $s).LastWriteTimeUtc=[DateTimeOffset]::FromUnixTimeSeconds([int64]$j.mtime).UtcDateTime }; Move-Item -LiteralPath $s -Destination $t -Force; exit 0`,
	}
	// setScript: $1 is a folder, then mode, owner and time.
	setScript = script{
		`f="$1"; if [ -L "$f" ]; then exit 3; fi; if [ -n "$2" ]; then chmod "$2" -- "$f" 2>/dev/null; fi; if [ -n "$3" ]; then chown -h "$3" -- "$f" 2>/dev/null; fi; if [ -n "$4" ]; then touch -d "@$4" -- "$f" 2>/dev/null; fi; exit 0`,
		"",
	}
	// linkScript: $1 is the link, $2 where it leads and $3 its owner.
	linkScript = script{
		`if [ -d "$1" ] && [ ! -L "$1" ]; then echo "$1 is a directory" >&2; exit 5; fi; ln -sfn -- "$2" "$1" || exit $?; if [ -n "$3" ]; then chown -h "$3" -- "$1" 2>/dev/null; fi; exit 0`,
		"",
	}
	removeScript = script{
		`if [ -d "$1" ] && [ ! -L "$1" ]; then rm -rf -- "$1"; fi`,
		psInput + `Remove-Item -LiteralPath $j.path -Recurse -Force -ErrorAction SilentlyContinue; exit 0`,
	}
	hostnameScript = script{
		`hostname 2>/dev/null || cat /etc/hostname 2>/dev/null`,
		`[System.Net.Dns]::GetHostName()`,
	}
	ownerScript = script{
		`stat -c %u:%g -- "$1"`,
		"",
	}
)

func shell(s script, args ...string) []string {
	return append([]string{"sh", "-c", s.sh, "sh"}, args...)
}

func powerShell(s script) []string {
	var encoded []byte
	for _, unit := range utf16.Encode([]rune(s.powerShell)) {
		encoded = append(encoded, byte(unit), byte(unit>>8))
	}
	return []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(encoded)}
}
