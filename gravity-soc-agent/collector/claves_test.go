package collector

import (
	"strings"
	"testing"
)

func TestTapaLasClaves(t *testing.T) {
	const s = "Inventada-123"
	for _, o := range []string{
		`programa --password ` + s, `programa --password=` + s + ` --user ana`, `programa /pwd:` + s, `x -Password "` + s + ` con espacios"`,
		`curl -H "Authorization: Bearer ` + s + `abc" https://a.invalid`, `curl https://ana:` + s + `@a.invalid/x`, `set CLIENT_SECRET=` + s + `&& x`,
		`curl -d '{"token": "` + s + `"}' https://a.invalid`, `https://a.invalid/x?api_key=` + s + `&y=1`, `net user ana ` + s + ` /add`,
		`cmd.exe /c ""C:\Program Files\Splunk\bin\splunk.exe" show-decrypted --value ` + s + `"`, `x $7$` + s + `==`, `git push https://ghp_` + strings.Repeat("a", 36) + `@a.invalid`,
	} {
		r := tapaClaves(o)
		if strings.Contains(r, s) || strings.Contains(r, "ghp_") || !strings.Contains(r, tapada) {
			t.Errorf("%s\n queda %s", o, r)
		}
	}
	if r := tapaClaves(`curl https://ana:x1@a.invalid/x?api_key=2&y=1`); r != `curl https://ana:[oculto]@a.invalid/x?api_key=[oculto]&y=1` {
		t.Errorf("se come lo de al lado: %s", r)
	}
	// Lo que no es una clave se queda como esta
	for _, o := range []string{
		`powershell -NoProfile -File C:\x\password-policy.ps1`, `git status --porcelain`, `programa --token-file C:\x.txt`, `cd C:\repo && dir`,
		`net user hacker /delete`, `net user ana * /add`, `vssadmin delete shadows /all /quiet`, `https://a.invalid:8443/x@y`, `powershell -enc JAB1ACAAPQAgACcAaAB0`,
	} {
		if r := tapaClaves(o); r != o {
			t.Errorf("%s\n cambia a %s", o, r)
		}
	}
	e := uno(t, eventoXML(1, 1, "Image", `C:\a.exe`, "CommandLine", "a --password "+s, "ParentCommandLine", "b --token "+s))
	if strings.Contains(e.Process.CommandLine+e.Process.ParentCommand, s) {
		t.Errorf("el evento lleva la clave: %+v", e.Process)
	}
}
