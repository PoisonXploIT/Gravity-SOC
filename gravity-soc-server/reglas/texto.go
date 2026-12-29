package reglas

import (
	"encoding/base64"
	"encoding/binary"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const maxOrden = 32 << 10 // no se analiza mas: Windows tampoco admite ordenes mas largas

// al da la vuelta a un texto. Los nombres de herramientas de ataque se guardan
// al reves: si no, un antivirus podria tomar este programa por una de ellas.
func al(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

func base(ruta string) string {
	return ruta[strings.LastIndexAny(ruta, `\/`)+1:]
}

var (
	reCodificada = regexp.MustCompile(`(?i)[\s"'][-/\x{2013}\x{2014}]e(?:c|n[a-z]*)?\s+["']?([a-z0-9+/=]{16,})`)
	reBase64     = regexp.MustCompile(`(?i)frombase64string\(\s*["']([a-z0-9+/=\s]{16,})["']`)
	reUnion      = regexp.MustCompile(`["']\s*\+\s*["']`)
	reEspacios   = regexp.MustCompile(`\s+`)
	reNumeros    = regexp.MustCompile(`[0-9a-f]{8,}|\d+`)
)

// descifrar saca lo que esconde una orden de PowerShell en base64, tambien si
// dentro hay otra. Devuelve "" si no hay nada escondido, y ok falso si lo hay
// pero no se entiende.
func descifrar(orden string) (claro string, hay, ok bool) {
	ok = true
	for i := 0; i < 4; i++ {
		var trozo string
		if m := reCodificada.FindStringSubmatch(orden); m != nil {
			trozo = m[1]
		} else if m := reBase64.FindStringSubmatch(orden); m != nil {
			trozo = m[1]
		} else {
			break
		}
		hay = true
		t, bien := deBase64(trozo)
		if !bien {
			return strings.TrimSpace(claro), true, false
		}
		claro += t + "\n"
		orden = " " + t
	}
	if len(claro) > maxOrden {
		claro = strings.ToValidUTF8(claro[:maxOrden], "")
	}
	return strings.TrimSpace(claro), hay, ok
}

func deBase64(s string) (string, bool) {
	s = strings.TrimRight(reEspacios.ReplaceAllString(s, ""), "=")
	b, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		return "", false
	}
	if len(b)%2 == 0 { // PowerShell usa UTF-16
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(b[2*i:])
		}
		if t := string(utf16.Decode(u)); legible(t) {
			return t, true
		}
	}
	if t := string(b); utf8.ValidString(t) && legible(t) {
		return t, true
	}
	return "", false
}

func legible(s string) bool {
	bien, total := 0, 0
	for _, r := range s {
		total++
		if r < 0x250 && (unicode.IsPrint(r) || unicode.IsSpace(r)) {
			bien++
		}
	}
	return total > 0 && bien*100 >= total*90
}

// limpiar quita los trucos para partir palabras: a^c, `a`c y "a"+"c"
func limpiar(s string) string {
	s = strings.NewReplacer("^", "", "`", "").Replace(s)
	s = reUnion.ReplaceAllString(s, "")
	return strings.ToLower(strings.TrimSpace(reEspacios.ReplaceAllString(s, " ")))
}

// trucos cuenta las senales de que una orden esta escrita para no entenderse
func trucos(s string) int {
	n := 0
	if c := strings.Count(s, "^") + strings.Count(s, "`"); c >= 5 {
		n++
	}
	if strings.Count(strings.ToLower(s), "[char]") >= 4 || strings.Count(s, "}{") >= 6 {
		n++
	}
	if len(reUnion.FindAllString(s, 8)) >= 5 {
		n++
	}
	return n
}

// esqueleto es una orden sin sus numeros: la misma tarea de todos los dias
// cambia de fecha o de identificador, pero no de esqueleto
func esqueleto(s string) string { return reNumeros.ReplaceAllString(limpiar(s), "#") }

var (
	// Sitios donde un programa normal no vive
	carpetasRaras = []string{`\users\public\`, `\perflogs\`, `\$recycle.bin\`, `\windows\temp\`, `\windows\tasks\`, `\windows\tracing\`,
		`\windows\fonts\`, `\windows\debug\`, `\windows\system32\tasks\`, `\windows\system32\spool\drivers\color\`, `\intel\logs\`}
	// Sitios donde escribe cualquier usuario, y por eso tambien quien lo engane
	carpetasUsuario = []string{`\appdata\`, `\downloads\`, `\descargas\`, `\desktop\`, `\documents\`, `\programdata\`, `\temp\`, `\tmp\`, `\onedrive`}
)

func contiene(s string, l []string) string {
	for _, x := range l {
		if strings.Contains(s, x) {
			return x
		}
	}
	return ""
}

func escribible(rutaMinusculas string) bool {
	return contiene(rutaMinusculas, carpetasRaras) != "" || contiene(rutaMinusculas, carpetasUsuario) != ""
}

func recorta(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
