package hypervisors

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"net/http"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/fakebizprez/proxcenter-go/backend/ids"
)

// winRM runs PowerShell on a Windows host through WS-Management.
type winRM struct {
	remote remote
	url    string
	auth   string
}

const (
	winShell   = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
	winTimeout = 30 * time.Second
	// The host answers a request for output within a minute, with or without
	// some. The request must outlive that.
	winWait = 75 * time.Second
	// winLimit is how long a script may take.
	winLimit = 2 * time.Minute
)

// element returns the content of the first element of a name, whatever its
// prefix.
func element(text, name string) string {
	return first(`<(?:[a-zA-Z0-9_]+:)?`+name+`[^>]*>([\s\S]*?)</(?:[a-zA-Z0-9_]+:)?`+name+`>`, text)
}

func (w *winRM) post(ctx context.Context, within time.Duration, action, extra, body string) (string, error) {
	message := `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="` + winShell + `">
<s:Header><wsa:To>` + escape(w.url) + `</wsa:To><wsman:ResourceURI s:mustUnderstand="true">` + winShell + `/cmd</wsman:ResourceURI><wsa:ReplyTo><wsa:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address></wsa:ReplyTo><wsa:Action s:mustUnderstand="true">` + action + `</wsa:Action><wsa:MessageID>uuid:` + ids.UUID() + `</wsa:MessageID><wsman:OperationTimeout>PT60S</wsman:OperationTimeout>` + extra + `</s:Header>
<s:Body>` + body + `</s:Body></s:Envelope>`
	res, raw, err := w.remote.send(ctx, within, http.MethodPost, w.url, map[string]string{"Content-Type": "application/soap+xml;charset=UTF-8", "Authorization": w.auth}, message)
	if err != nil {
		return "", err
	}
	text := string(raw)
	if !good(res) {
		return "", failed("WinRM HTTP %d: %s", res.StatusCode, either(either(element(text, "Text"), element(text, "faultstring")), head(text, 500)))
	}
	if fault := element(text, "Fault"); fault != "" {
		return "", failed("WinRM SOAP Fault: %s", strings.TrimSpace(either(either(element(fault, "Text"), element(fault, "faultstring")), head(fault, 500))))
	}
	return text, nil
}

// run runs a script and returns what it printed. A script that printed only
// errors has failed.
func (w *winRM) run(ctx context.Context, script string) (string, error) {
	text, err := w.post(ctx, winTimeout, "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create", `<wsman:OptionSet><wsman:Option Name="WINRS_NOPROFILE">TRUE</wsman:Option><wsman:Option Name="WINRS_CODEPAGE">65001</wsman:Option></wsman:OptionSet>`,
		`<rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>`)
	if err != nil {
		return "", err
	}
	shell := strings.TrimSpace(element(text, "ShellId"))
	if shell == "" {
		return "", failed("WinRM: failed to create shell. Response: %s", head(text, 1000))
	}
	in := `<wsman:SelectorSet><wsman:Selector Name="ShellId">` + shell + `</wsman:Selector></wsman:SelectorSet>`
	defer func() {
		_, _ = w.post(context.WithoutCancel(ctx), winTimeout, "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete", in, "")
	}()
	// Progress would come as errors.
	text, err = w.post(ctx, winTimeout, winShell+"/Command", in, `<rsp:CommandLine><rsp:Command>powershell.exe</rsp:Command><rsp:Arguments>-NoProfile -NonInteractive -EncodedCommand `+encodeScript("$ProgressPreference = 'SilentlyContinue'\n"+script)+`</rsp:Arguments></rsp:CommandLine>`)
	if err != nil {
		return "", err
	}
	command := strings.TrimSpace(element(text, "CommandId"))
	if command == "" {
		return "", failed("WinRM: failed to run command. Response: %s", head(text, 1000))
	}
	stdout, stderr, err := w.output(ctx, in, command)
	if err != nil {
		return "", err
	}
	_, _ = w.post(ctx, winTimeout, winShell+"/Signal", in, `<rsp:Signal CommandId="`+command+`"><rsp:Code>`+winShell+`/signal/terminate</rsp:Code></rsp:Signal>`)
	if problem := powerShellErrors(stderr); strings.TrimSpace(stdout) == "" && problem != "" {
		return "", failed("PowerShell error: %s", head(problem, 2000))
	}
	return stdout, nil
}

func (w *winRM) output(ctx context.Context, in, command string) (stdout, stderr string, err error) {
	streams := map[string]*strings.Builder{"stdout": {}, "stderr": {}}
	for end := time.Now().Add(winLimit); time.Now().Before(end); wait(ctx, 500*time.Millisecond) {
		text, err := w.post(ctx, winWait, winShell+"/Receive", in, `<rsp:Receive><rsp:DesiredStream CommandId="`+command+`">stdout stderr</rsp:DesiredStream></rsp:Receive>`)
		if err != nil {
			// The script has printed nothing for a minute and still runs.
			if pattern(`(?i)TimedOut|OperationTimeout`).MatchString(err.Error()) {
				continue
			}
			return "", "", err
		}
		for _, m := range pattern(`<(?:[a-zA-Z0-9_]+:)?Stream[^>]*Name="(stdout|stderr)"[^>]*>([^<]*)</(?:[a-zA-Z0-9_]+:)?Stream>`).FindAllStringSubmatch(text, -1) {
			part, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(m[2]), ""))
			if err != nil {
				return "", "", failed("The Hyper-V host sent output that cannot be read")
			}
			if streams[m[1]].Len()+len(part) > maxAnswer {
				return "", "", failed("The Hyper-V host sent too long an answer")
			}
			streams[m[1]].Write(part)
		}
		if strings.Contains(first(`<(?:[a-zA-Z0-9_]+:)?CommandState[^>]*?State="([^"]*)"`, text), "Done") {
			return streams["stdout"].String(), streams["stderr"].String(), nil
		}
	}
	return "", "", &Error{Message: "The Hyper-V host did not finish in time", Timeout: true}
}

func wait(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done(): // the next request fails
	case <-time.After(d):
	}
}

// encodeScript is the form powershell.exe takes a script in.
func encodeScript(script string) string {
	units := utf16.Encode([]rune(script))
	raw := make([]byte, 0, 2*len(units))
	for _, u := range units {
		raw = binary.LittleEndian.AppendUint16(raw, u)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// powerShellErrors takes the errors out of what a script wrote beside its
// output. Over WinRM that is XML, which also holds progress and warnings.
func powerShellErrors(text string) string {
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, "#< CLIXML") {
		return text
	}
	var out []string
	for _, m := range pattern(`<S S="Error">([\s\S]*?)</S>`).FindAllStringSubmatch(text, -1) {
		if line := strings.TrimSpace(unescape(strings.NewReplacer("_x000D__x000A_", "\n", "_x000A_", "\n").Replace(m[1]))); line != "" {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}
