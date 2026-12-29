package collector

import "regexp"

const tapada = "[oculto]"

// Formas habituales de poner una clave en una orden. El primer grupo se
// conserva y el resto se tapa.
var claves = []*regexp.Regexp{
	// --password x, /pwd:x, "token": "x", CLIENT_SECRET=x
	regexp.MustCompile(`(?i)((?:^|[\s"'&?;,{(])(?:--?|/)?[\w.-]*(?:password|passwd|passphrase|contrase[nñ]a|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|pwd)["']?\s*(?:[=:]|\s)\s*)(?:"[^"]*"|'[^']*'|[^\s"'&|;,<>(){}]+)`),
	regexp.MustCompile(`(?i)(show-(?:de|en)crypted\s+--value\s+)(?:"[^"]*"|'[^']*'|\S+)`),
	regexp.MustCompile(`(?i)(\bnet1?(?:\.exe)?"?\s+user\s+(?:"[^"]*"|[^\s/]\S*)\s+)[^\s/*]\S*`),
	regexp.MustCompile(`(?i)(\b(?:bearer|basic)\s+)[a-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`(://[^\s/:@]+:)[^\s/@]+(?:@)`),
	// Claves que se reconocen por su forma
	regexp.MustCompile(`()\$\d[a-z]?\$[^\s"']{8,}`),
	regexp.MustCompile(`()\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|AKIA[0-9A-Z]{16}|sk-[\w-]{20,}|xox[abprs]-[\w-]{10,}|eyJ[\w-]{10,}\.[\w-]+\.[\w-]+)`),
}

// tapaClaves quita las claves de una orden antes de guardarla. El registro de
// seguridad no debe ser el sitio donde encontrarlas todas juntas.
func tapaClaves(orden string) string {
	for i, r := range claves {
		cola := ""
		if i == 4 { // la @ separa la clave del servidor
			cola = "@"
		}
		orden = r.ReplaceAllString(orden, "${1}"+tapada+cola)
	}
	return orden
}
