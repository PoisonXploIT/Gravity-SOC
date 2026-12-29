// Package reglas busca comportamientos sospechosos en lo que hacen los
// programas de cada equipo. Junta los indicios de una misma cadena de procesos
// en un caso, y avisa cuando suman bastante.
package reglas

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"gravity-soc-server/models"
)

const (
	Media   = 60
	Alta    = 100
	Critica = 150

	vidaCaso    = 30 * time.Minute // sin indicios nuevos, el caso se cierra
	vidaProceso = 2 * time.Hour    // cuanto se recuerda quien abrio a quien
	maxProcesos = 60000
	heredar     = 20 // puntos desde los que lo que abre un programa entra en su caso
)

// Indicio es una regla que se ha cumplido
type Indicio struct {
	Regla    string    `json:"regla"`
	Nombre   string    `json:"nombre"`
	Porque   string    `json:"porque"`
	Puntos   int       `json:"puntos"`
	Tecnica  string    `json:"tecnica"`
	Detalle  string    `json:"detalle"`
	Programa string    `json:"programa"`
	Cuando   time.Time `json:"cuando"`
}

// Caso es una cadena de procesos con indicios
type Caso struct {
	AgentID  string    `json:"-"`
	Equipo   string    `json:"-"`
	Usuario  string    `json:"usuario"`
	Programa string    `json:"-"`
	Guid     string    `json:"-"`
	Orden    string    `json:"orden"`
	Descifra string    `json:"descifrada"`
	Padre    string    `json:"padre"`
	OrdenPad string    `json:"orden_padre"`
	Cadena   []string  `json:"cadena"` // de quien empezo a quien dio el primer indicio
	Hash     string    `json:"hash"`
	Huella   string    `json:"huella"` // reconoce la misma tarea otro dia
	Puntos   int       `json:"puntos"`
	Indicios []Indicio `json:"indicios"`
	Inicio   time.Time `json:"-"`
	Ultimo   time.Time `json:"-"`
	Alerta   int64     `json:"-"` // la que ya se ha creado, si la hay
	avisado  int       // puntos del ultimo aviso
}

// Titulo es el indicio de mas peso
func (c *Caso) Titulo() string {
	m := c.Indicios[0]
	for _, i := range c.Indicios {
		if i.Puntos > m.Puntos {
			m = i
		}
	}
	return m.Nombre
}

// Gravedad resume los puntos
func Gravedad(puntos int) string {
	switch {
	case puntos >= Critica:
		return "critica"
	case puntos >= Alta:
		return "alta"
	}
	return "media"
}

// Excepcion es algo que el usuario ha dado por normal
type Excepcion struct {
	Huella string
	Reglas []string
}

type proceso struct {
	programa, orden, padre string
	clavePadre             string
	visto                  time.Time
	caso                   *Caso
	excusadas              []string // reglas que no cuentan para el

	// para lo que se ve a lo largo del tiempo
	doblesExt map[string]bool
	carpetas  map[string]bool
	notas     map[string]map[string]bool
	subdom    map[string]map[string]bool
	desde     time.Time
}

// Motor guarda lo que hace falta recordar entre un evento y el siguiente
type Motor struct {
	Umbral int // desde cuantos puntos se avisa

	mu          sync.Mutex
	reloj       time.Time
	procesos    map[string]*proceso
	reconocen   map[string]map[string]time.Time // padre -> ordenes de reconocimiento
	vistos      map[string]bool                 // equipo|programa
	hayPasado   map[string]bool                 // equipos con historia suficiente
	excepciones map[string][]string
	n           int
}

// Nuevo crea un motor
func Nuevo(umbral int) *Motor {
	return &Motor{Umbral: umbral, procesos: map[string]*proceso{}, reconocen: map[string]map[string]time.Time{},
		vistos: map[string]bool{}, hayPasado: map[string]bool{}, excepciones: map[string][]string{}}
}

// Recordar le dice que programas se habian visto ya en un equipo
func (m *Motor) Recordar(equipo string, programas []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hayPasado[equipo] = true
	for _, p := range programas {
		m.vistos[equipo+"|"+strings.ToLower(p)] = true
	}
}

// Excusar cambia la lista de lo que el usuario da por normal
func (m *Motor) Excusar(l []Excepcion) {
	e := make(map[string][]string, len(l))
	for _, x := range l {
		e[x.Huella] = append(e[x.Huella], x.Reglas...)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.excepciones = e
}

func clave(agente, guid string) string {
	if guid == "" || strings.Trim(guid, "{}0-") == "" {
		return ""
	}
	return agente + "|" + guid
}

// huellaDe reconoce la misma tarea aunque cambien sus fechas o numeros. Si el
// programa esta donde escribe cualquiera cuenta tambien su contenido: cambiarlo
// por otro no aprovecha la excepcion.
func huellaDe(programa, orden, descifrada, hash string) string {
	if !escribible(programa) {
		hash = ""
	}
	s := sha256.Sum256([]byte(programa + "\x00" + esqueleto(reCodificada.ReplaceAllString(orden, " -e")) + "\x00" + esqueleto(descifrada) + "\x00" + hash))
	return hex.EncodeToString(s[:16])
}

// Evaluar mira un evento. Devuelve una copia del caso si hay que avisar por
// primera vez o si ha empeorado, y nil en lo demas.
func (m *Motor) Evaluar(e models.Event) *Caso {
	if e.OS != "windows" || e.EventType == "agent_heartbeat" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	// Un equipo con la fecha adelantada no debe hacer olvidar lo de los demas
	cuando := e.Timestamp
	if limite := time.Now().Add(5 * time.Minute); cuando.IsZero() || cuando.After(limite) {
		cuando = time.Now()
	}
	if cuando.After(m.reloj) {
		m.reloj = cuando
	}
	if m.n++; m.n%2000 == 0 || len(m.procesos) > maxProcesos {
		m.olvidar()
	}

	k := clave(e.AgentID, e.Process.ProcessGuid)
	p := m.procesos[k]
	if e.EventType == "process_creation" {
		return m.creado(e, k, cuando)
	}
	if p == nil { // arranco antes que nosotros
		p = &proceso{programa: strings.ToLower(e.Process.Name), visto: cuando}
		p.excusadas = m.excepciones[huellaDe(p.programa, "", "", "")]
		if k != "" {
			m.procesos[k] = p
		}
	}
	p.visto = cuando
	var l []Indicio
	for _, r := range Despues {
		if slices.Contains(r.tipos, e.EventType) {
			if d := r.ve(m, p, &e, cuando); d != "" {
				l = append(l, indicio(r.Regla, d, e.Process.Name, cuando))
			}
		}
	}
	return m.suma(p, e, l, cuando, "")
}

func indicio(r Regla, detalle, programa string, cuando time.Time) Indicio {
	return Indicio{r.ID, r.Nombre, r.Porque, r.Puntos, r.Tecnica, detalle, base(programa), cuando}
}

func (m *Motor) creado(e models.Event, k string, cuando time.Time) *Caso {
	orden := e.Process.CommandLine
	if len(orden) > maxOrden {
		orden = strings.ToValidUTF8(orden[:maxOrden], "")
	}
	clavePadre := clave(e.AgentID, e.Process.ParentGuid)
	padre := e.Process.ParentImage
	pp := m.procesos[clavePadre]
	if (padre == "" || padre == "-") && pp != nil { // Sysmon no lo sabia, pero aqui se vio arrancar
		padre = pp.programa
	}
	if padre == "-" {
		padre = ""
	}
	descifrada, oculta, ok := "", false, true
	d := &dato{programa: strings.ToLower(e.Process.Name), padre: strings.ToLower(padre), cruda: orden, original: strings.ToLower(e.Process.Original)}
	d.nombre, d.nombrePadre = base(d.programa), base(d.padre)
	if powershell[d.nombre] || strings.HasPrefix(d.original, "powershell") || strings.HasPrefix(d.original, "pwsh") || strings.Contains(strings.ToLower(orden), "powershell") {
		descifrada, oculta, ok = descifrar(orden)
	}
	d.oculta, d.seDescifra = oculta, ok
	d.orden = limpiar(orden)
	if descifrada != "" {
		claro := limpiar(descifrada)
		d.peligrosa = rePeligro.MatchString(claro) || reDescarga.MatchString(claro) || reEjecuta.MatchString(claro)
		d.orden += "\n" + claro
	}
	visto := e.AgentID + "|" + d.programa
	d.nuevo = m.hayPasado[e.AgentID] && !m.vistos[visto]
	m.vistos[visto] = true

	huella := huellaDe(d.programa, orden, descifrada, e.Process.HashSHA256)
	p := &proceso{programa: e.Process.Name, orden: orden, padre: padre, clavePadre: clavePadre, visto: cuando, excusadas: m.excepciones[huella]}
	if k != "" {
		m.procesos[k] = p
	}
	if pp != nil {
		pp.visto = cuando
		if c := pp.caso; c != nil && c.Puntos >= heredar && cuando.Sub(c.Ultimo) < vidaCaso {
			p.caso = c
		}
	}

	var l []Indicio
	for _, r := range AlCrear {
		if x := r.ve(d); x != "" {
			l = append(l, indicio(r, x, e.Process.Name, cuando))
		}
	}
	if x := m.reconocimiento(e, d, clavePadre, cuando); x != "" {
		l = append(l, indicio(Reconocimiento, x, e.Process.Name, cuando))
	}
	return m.suma(p, e, l, cuando, descifrada)
}

// suma anade los indicios al caso del proceso. Cada regla cuenta una sola vez
// por caso: repetir mil veces lo mismo no lo hace mas grave.
func (m *Motor) suma(p *proceso, e models.Event, l []Indicio, cuando time.Time, descifrada string) *Caso {
	l = slices.DeleteFunc(l, func(i Indicio) bool { return slices.Contains(p.excusadas, i.Regla) })
	if len(l) == 0 {
		return nil
	}
	c := p.caso
	if c != nil && cuando.Sub(c.Ultimo) > vidaCaso {
		c = nil
	}
	if c == nil {
		c = &Caso{AgentID: e.AgentID, Equipo: e.Source.Hostname, Usuario: e.Source.User, Programa: e.Process.Name, Guid: e.Process.ProcessGuid,
			Orden: recorta(p.orden, 4000), Descifra: recorta(descifrada, 8000), Padre: p.padre, OrdenPad: recorta(e.Process.ParentCommand, 2000),
			Cadena: m.cadena(p), Hash: e.Process.HashSHA256, Inicio: cuando,
			Huella: huellaDe(strings.ToLower(e.Process.Name), p.orden, descifrada, e.Process.HashSHA256)}
		p.caso = c
	}
	antes := c.Puntos
	for _, i := range l {
		if !slices.ContainsFunc(c.Indicios, func(x Indicio) bool { return x.Regla == i.Regla }) && len(c.Indicios) < 40 {
			c.Indicios = append(c.Indicios, i)
			c.Puntos += i.Puntos
		}
	}
	if cuando.After(c.Ultimo) {
		c.Ultimo = cuando
	}
	if c.Descifra == "" {
		c.Descifra = recorta(descifrada, 8000)
	}
	if c.Puntos == antes || c.Puntos < m.Umbral {
		return nil
	}
	copia := *c
	copia.Indicios = slices.Clone(c.Indicios)
	return &copia
}

// Apunta guarda en el caso vivo la alerta que se ha creado para el. Dice si
// hay que avisar: la primera vez y cuando sube de gravedad.
func (m *Motor) Apunta(c *Caso, alerta int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.procesos[clave(c.AgentID, c.Guid)]
	if p == nil || p.caso == nil {
		return true
	}
	p.caso.Alerta = alerta
	avisar := p.caso.avisado == 0 || Gravedad(p.caso.avisado) != Gravedad(c.Puntos)
	p.caso.avisado = c.Puntos
	return avisar
}

// cadena va del programa que lo empezo todo al actual
func (m *Motor) cadena(p *proceso) []string {
	l := []string{base(p.programa)}
	for i := 0; i < 6; i++ {
		pp := m.procesos[p.clavePadre]
		if p.clavePadre == "" || pp == nil {
			if p.padre != "" {
				l = append(l, base(p.padre))
			}
			break
		}
		l = append(l, base(pp.programa))
		p = pp
	}
	slices.Reverse(l)
	return l
}

func (m *Motor) olvidar() {
	limite := m.reloj.Add(-vidaProceso)
	for i := 0; i < 4; i++ {
		for k, p := range m.procesos {
			if p.visto.Before(limite) {
				delete(m.procesos, k)
			}
		}
		if len(m.procesos) <= maxProcesos*3/4 {
			break
		}
		limite = limite.Add(vidaProceso / 4) // un aluvion: se guarda menos tiempo
	}
	if len(m.procesos) > maxProcesos {
		m.procesos = map[string]*proceso{}
	}
	for k, x := range m.reconocen {
		for o, t := range x {
			if m.reloj.Sub(t) > ventanaReconoce {
				delete(x, o)
			}
		}
		if len(x) == 0 {
			delete(m.reconocen, k)
		}
	}
}

const ventanaReconoce = 5 * time.Minute

// Reconocimiento mira varias ordenes seguidas del mismo programa
var Reconocimiento = Regla{ID: "reconocimiento", Nombre: "Alguien está explorando el equipo", Puntos: 70, Tecnica: "T1082", Grupo: "Qué busca",
	Porque: "El mismo programa ha preguntado en pocos minutos quién eres, qué permisos tienes y cómo es la red. Es lo primero que hace quien acaba de entrar."}

// quien eres y que permisos tienes: sin alguna de estas, mirar la red es normal
var identidad = conjunto("whoami nltest quser qwinsta net net1 dsquery klist cmdkey systeminfo")

func (m *Motor) reconocimiento(e models.Event, d *dato, clavePadre string, cuando time.Time) string {
	x := reReconoce.FindStringSubmatch(d.orden)
	if x == nil || sinExe(d.nombre) != x[1] {
		return ""
	}
	if clavePadre == "" {
		clavePadre = e.AgentID + "|" + d.padre
	}
	l := m.reconocen[clavePadre]
	if l == nil {
		l = map[string]time.Time{}
		m.reconocen[clavePadre] = l
	}
	l[strings.TrimSuffix(x[1], "1")] = cuando
	var hechas []string
	quien := 0
	for o, t := range l {
		if cuando.Sub(t) <= ventanaReconoce {
			hechas = append(hechas, o)
			if identidad[o] {
				quien++
			}
		}
	}
	if len(hechas) < 5 || quien < 2 {
		return ""
	}
	slices.Sort(hechas)
	return strings.Join(hechas, ", ")
}

// ReglaDespues se fija en lo que hace un programa que ya corre
type ReglaDespues struct {
	Regla
	tipos []string
	ve    func(*Motor, *proceso, *models.Event, time.Time) string
}

var (
	reArranque  = regexp.MustCompile(`\\(?:currentversion\\(?:run|runonce|runonceex|runservices|policies\\explorer\\run)|windows\\load)\\`)
	reSecuestro = regexp.MustCompile(`\\winlogon\\(?:shell|userinit|notify)|\\image file execution options\\[^\\]+\\(?:debugger|globalflag)|\\silentprocessexit\\|\\windows\\appinit_dlls|\\lsa\\(?:security packages|authentication packages|notification packages)|\\session manager\\(?:bootexecute|appcertdlls)|\\(?:ms-settings|mscfile|exefile)\\shell\\open\\command`)
	reRegDef    = regexp.MustCompile(`\\windows defender\\.*(?:disable|exclusions)|\\amsi\\providers|\\eventlog\\.*\\(?:start|enabled)`)
	reInicio    = regexp.MustCompile(`\\start menu\\programs\\startup\\[^\\]+$`)
	reDato      = regexp.MustCompile(`(?i)details=(.*)$`)
	reDobleFin  = regexp.MustCompile(`\.(?:docx?|xlsx?|pptx?|pdf|jpe?g|png|txt|csv|odt|ods|zip|rar|7z|sql|mdb|psd|dwg|mp4|kdbx)(\.[a-z0-9_-]{2,20}(?:\][a-z0-9.]*)?)$`)
	reNota      = regexp.MustCompile(`(?:read_?me|decrypt|restore|recover|how[_ -]?to|ransom|rescat|descifr|recuperar)[^\\]*\.(?:txt|html?|hta|rtf|png|bmp)$`)
	copiasBien  = conjunto(".bak .tmp .temp .old .orig .crdownload .part .partial .download .gz .bz2 .xz .zip .7z .rar .lnk .log .sha256 .sha256sums .md5 .asc .sig .json .meta .lock .swp .br .map .url .aes .gpg .torrent")
	hostilesRed = conjunto("wscript.exe cscript.exe mshta.exe regsvr32.exe rundll32.exe certutil.exe installutil.exe regasm.exe msbuild.exe cmstp.exe wmic.exe notepad.exe calc.exe")
)

func objetivo(e *models.Event, prefijo string) string {
	return strings.ToLower(strings.TrimPrefix(e.RawMessage, prefijo))
}

// Despues son las reglas sobre lo que hace un programa en marcha
var Despues = []ReglaDespues{
	{Regla{ID: "arranque-raro", Nombre: "Un programa se pone en el arranque de Windows", Porque: "Se ha añadido al arranque una consola, un script o un programa de una carpeta donde escribe cualquiera.", Puntos: 80, Tecnica: "T1547.001", Grupo: "Cómo se queda"},
		[]string{"registry_event"}, func(_ *Motor, _ *proceso, e *models.Event, _ time.Time) string {
			s := strings.ToLower(e.RawMessage)
			if !strings.HasPrefix(s, "setvalue") || !reArranque.MatchString(s) {
				return ""
			}
			x := reDato.FindStringSubmatch(s)
			if x == nil {
				return ""
			}
			v := limpiar(x[1])
			if contiene(v, []string{"powershell", "mshta", "wscript", "cscript", "regsvr32", "rundll32", "cmd /c", "cmd.exe /c", `\temp\`, `\downloads\`, ".vbs", ".js", ".hta", ".bat"}) != "" || contiene(v, carpetasRaras) != "" {
				return recorta(v, 160)
			}
			return ""
		}},
	{Regla{ID: "arranque-nuevo", Nombre: "Un programa se añade al arranque", Porque: "Muchos programas normales lo hacen al instalarse.", Puntos: 20, Tecnica: "T1547.001", Grupo: "Cómo se queda"},
		[]string{"registry_event"}, func(_ *Motor, _ *proceso, e *models.Event, _ time.Time) string {
			s := strings.ToLower(e.RawMessage)
			return si(strings.HasPrefix(s, "setvalue") && reArranque.MatchString(s), trozo(reArranque, s))
		}},
	{Regla{ID: "registro-secuestro", Nombre: "Se cambia una pieza delicada del arranque de Windows", Porque: "Se ha tocado un ajuste que hace que Windows ejecute otro programa sin que se note.", Puntos: 110, Tecnica: "T1546", Grupo: "Cómo se queda"},
		[]string{"registry_event"}, func(_ *Motor, p *proceso, e *models.Event, _ time.Time) string {
			s := strings.ToLower(e.RawMessage)
			if !strings.HasPrefix(s, "setvalue") || strings.HasSuffix(strings.ToLower(p.programa), `\windows\servicing\trustedinstaller.exe`) {
				return ""
			}
			return trozo(reSecuestro, s)
		}},
	{Regla{ID: "registro-antivirus", Nombre: "Se cambia el antivirus desde el registro", Porque: "Se desactiva Defender, se le añade una excepción o se apaga un registro de Windows.", Puntos: 100, Tecnica: "T1562.001", Grupo: "Qué rompe"},
		[]string{"registry_event"}, func(_ *Motor, p *proceso, e *models.Event, _ time.Time) string {
			s := strings.ToLower(e.RawMessage)
			return si(strings.HasPrefix(s, "setvalue") && base(strings.ToLower(p.programa)) != "msmpeng.exe", trozo(reRegDef, s))
		}},
	{Regla{ID: "carpeta-inicio", Nombre: "Se deja un fichero en la carpeta de Inicio", Porque: "Todo lo que hay en esa carpeta se abre solo al entrar en Windows.", Puntos: 60, Tecnica: "T1547.001", Grupo: "Cómo se queda"},
		[]string{"file_creation"}, func(_ *Motor, _ *proceso, e *models.Event, _ time.Time) string {
			f := objetivo(e, "TargetFilename=")
			return si(!strings.HasSuffix(f, "desktop.ini") && !strings.HasSuffix(f, ".tmp"), trozo(reInicio, f))
		}},
	{Regla{ID: "cifrado-masivo", Nombre: "Se están cifrando ficheros", Porque: "Un mismo programa añade una extensión desconocida a muchos documentos de varias carpetas. Es un secuestro de ficheros en marcha: desconecta el equipo de la red y apágalo.", Puntos: 220, Tecnica: "T1486", Grupo: "Qué rompe"},
		[]string{"file_creation"}, func(_ *Motor, p *proceso, e *models.Event, t time.Time) string {
			f := objetivo(e, "TargetFilename=")
			x := reDobleFin.FindStringSubmatch(f)
			if x == nil || copiasBien[x[1]] || propias[x[1]] {
				return ""
			}
			if p.doblesExt == nil || t.Sub(p.desde) > 5*time.Minute {
				p.doblesExt, p.carpetas, p.desde = map[string]bool{}, map[string]bool{}, t
			}
			if len(p.doblesExt) < 100 {
				p.doblesExt[f] = true
				p.carpetas[f[:strings.LastIndexByte(f, '\\')+1]] = true
			}
			return si(len(p.doblesExt) >= 15 && len(p.carpetas) >= 3, fmt.Sprintf("%d documentos con la extensión %s", len(p.doblesExt), x[1]))
		}},
	{Regla{ID: "nota-rescate", Nombre: "Aparece una nota de rescate", Porque: "El mismo fichero de instrucciones aparece en muchas carpetas, como en un secuestro de ficheros.", Puntos: 160, Tecnica: "T1486", Grupo: "Qué rompe"},
		[]string{"file_creation"}, func(_ *Motor, p *proceso, e *models.Event, _ time.Time) string {
			f := objetivo(e, "TargetFilename=")
			n := base(f)
			if !reNota.MatchString(n) || strings.Contains(f, `\node_modules\`) || strings.Contains(f, `\site-packages\`) || strings.Contains(f, `\.git\`) {
				return ""
			}
			if n == "readme.txt" || n == "readme.html" || n == "read_me.txt" { // demasiado comun
				return ""
			}
			if p.notas == nil {
				p.notas = map[string]map[string]bool{}
			}
			if p.notas[n] == nil {
				if len(p.notas) > 20 {
					return ""
				}
				p.notas[n] = map[string]bool{}
			}
			if len(p.notas[n]) < 50 {
				p.notas[n][f] = true
			}
			return si(len(p.notas[n]) >= 8, fmt.Sprintf("%s en %d carpetas", n, len(p.notas[n])))
		}},
	{Regla{ID: "consola-deja-programa", Nombre: "Una consola deja un ejecutable", Porque: "Una consola o un script ha creado un programa en una carpeta donde escribe cualquiera.", Puntos: 30, Tecnica: "T1105", Grupo: "Qué ejecuta"},
		[]string{"file_creation"}, func(_ *Motor, p *proceso, e *models.Event, _ time.Time) string {
			f, n := objetivo(e, "TargetFilename="), base(strings.ToLower(p.programa))
			i := strings.LastIndexByte(f, '.')
			if i < 0 || !consolas[n] && !oficina[n] || n == "bash.exe" || strings.Contains(f, "__psscriptpolicytest_") {
				return ""
			}
			return si(propias[f[i:]] && f[i:] != ".lnk" && escribible(f), base(f))
		}},
	{Regla{ID: "documento-deja-programa", Nombre: "Un documento deja un programa en el equipo", Porque: "Word, Excel o un lector de PDF han creado un fichero ejecutable.", Puntos: 90, Tecnica: "T1204.002", Grupo: "Cómo entra"},
		[]string{"file_creation"}, func(_ *Motor, p *proceso, e *models.Event, _ time.Time) string {
			f, n := objetivo(e, "TargetFilename="), base(strings.ToLower(p.programa))
			i := strings.LastIndexByte(f, '.')
			return si(i >= 0 && oficina[n] && n != "outlook.exe" && n != "olk.exe" && propias[f[max(i, 0):]] && f[max(i, 0):] != ".lnk", base(f))
		}},
	{Regla{ID: "herramienta-conecta", Nombre: "Una herramienta de Windows se conecta a internet", Porque: "Ese programa no tiene por qué salir a internet. Suele ser código de otro usando su nombre.", Puntos: 70, Tecnica: "T1218", Grupo: "Con quién habla"},
		[]string{"network_connection"}, func(_ *Motor, p *proceso, e *models.Event, _ time.Time) string {
			n := base(strings.ToLower(p.programa))
			return si(hostilesRed[n] && publica(e.Destination.IP), fmt.Sprintf("%s → %s:%d", n, e.Destination.IP, e.Destination.Port))
		}},
	{Regla{ID: "powershell-conecta", Nombre: "PowerShell se conecta a internet", Porque: "Es normal al instalar módulos o administrar la nube, pero también al descargar algo malo.", Puntos: 20, Tecnica: "T1071.001", Grupo: "Con quién habla"},
		[]string{"network_connection"}, func(_ *Motor, p *proceso, e *models.Event, _ time.Time) string {
			return si(powershell[base(strings.ToLower(p.programa))] && publica(e.Destination.IP), fmt.Sprintf("%s:%d", e.Destination.IP, e.Destination.Port))
		}},
	{Regla{ID: "raro-conecta", Nombre: "Un programa de una carpeta impropia habla con internet", Porque: "Está en una carpeta donde no viven los programas y se comunica con fuera.", Puntos: 80, Tecnica: "T1071", Grupo: "Con quién habla"},
		[]string{"network_connection"}, func(_ *Motor, p *proceso, e *models.Event, _ time.Time) string {
			return si(publica(e.Destination.IP) && contiene(strings.ToLower(p.programa), carpetasRaras) != "", e.Destination.IP)
		}},
	{Regla{ID: "puerto-raro", Nombre: "Conexión a un puerto típico de control remoto", Porque: "El puerto es de los que usan por defecto las herramientas de ataque.", Puntos: 35, Tecnica: "T1571", Grupo: "Con quién habla"},
		[]string{"network_connection"}, func(_ *Motor, p *proceso, e *models.Event, _ time.Time) string {
			switch e.Destination.Port {
			case 4444, 4445, 1337, 31337, 6666, 6667, 5554, 9001, 50050:
				return si(publica(e.Destination.IP) && !navegador[base(strings.ToLower(p.programa))], fmt.Sprintf("puerto %d", e.Destination.Port))
			}
			return ""
		}},
	{Regla{ID: "dns-tunel", Nombre: "Datos que salen escondidos en consultas DNS", Porque: "Muchas consultas con nombres larguísimos y distintos al mismo dominio. Es una forma de sacar datos sin abrir una conexión.", Puntos: 90, Tecnica: "T1071.004", Grupo: "Con quién habla"},
		[]string{"network_dns"}, func(_ *Motor, p *proceso, e *models.Event, t time.Time) string {
			x := strings.Split(e.Destination.Domain, ".")
			if len(x) < 3 || len(x[0]) < 25 || navegador[base(strings.ToLower(p.programa))] {
				return ""
			}
			d := strings.Join(x[len(x)-2:], ".")
			if p.subdom == nil || len(p.subdom) > 200 {
				p.subdom = map[string]map[string]bool{}
			}
			if p.subdom[d] == nil {
				p.subdom[d] = map[string]bool{}
			}
			if len(p.subdom[d]) < 100 {
				p.subdom[d][x[0]] = true
			}
			return si(len(p.subdom[d]) >= 30, fmt.Sprintf("%d nombres distintos en %s", len(p.subdom[d]), d))
		}},
	{Regla{ID: "inyeccion", Nombre: "Un programa mete código en otro", Porque: "Lo hacen algunos antivirus y depuradores, y también quien quiere esconderse dentro de un programa normal.", Puntos: 45, Tecnica: "T1055", Grupo: "Cómo se esconde"},
		[]string{"create_remote_thread"}, func(_ *Motor, p *proceso, e *models.Event, _ time.Time) string {
			o, s := objetivo(e, "TargetImage="), strings.ToLower(p.programa)
			if s == o || strings.HasPrefix(s, `c:\windows\system32\`) && !hostilesRed[base(s)] && !powershell[base(s)] {
				return ""
			}
			return base(s) + " → " + base(o)
		}},
	{Regla{ID: "inyeccion-peligrosa", Nombre: "Un programa mete código en una pieza de Windows", Porque: "El programa está donde escribe cualquiera, o es una consola, y se mete en otro proceso.", Puntos: 75, Tecnica: "T1055", Grupo: "Cómo se esconde"},
		[]string{"create_remote_thread"}, func(_ *Motor, p *proceso, e *models.Event, _ time.Time) string {
			o, s := objetivo(e, "TargetImage="), strings.ToLower(p.programa)
			return si(s != o && (escribible(s) && !strings.Contains(s, `\programdata\microsoft\`) || powershell[base(s)] || base(o) == "lsass.exe" && !strings.HasPrefix(s, `c:\windows\system32\`)), base(s)+" → "+base(o))
		}},
	{Regla{ID: "lsass", Nombre: "Un programa lee la memoria de las contraseñas", Porque: "Ha pedido permiso para leer el proceso donde Windows guarda las contraseñas de quien ha entrado.", Puntos: 110, Tecnica: "T1003.001", Grupo: "Qué busca"},
		[]string{"process_access"}, func(_ *Motor, p *proceso, e *models.Event, _ time.Time) string {
			s, r := strings.ToLower(p.programa), strings.ToLower(e.RawMessage)
			_, permiso, _ := strings.Cut(r, "grantedaccess=0x")
			var n uint64
			fmt.Sscanf(permiso, "%x", &n)
			if !strings.Contains(r, `\lsass.exe`) || n&0x10 == 0 { // 0x10: leer memoria
				return ""
			}
			bien := strings.HasPrefix(s, `c:\windows\system32\`) && !consolas[base(s)] && !hostilesRed[base(s)] || strings.HasPrefix(s, `c:\program files\`) || strings.HasPrefix(s, `c:\program files (x86)\`) || strings.HasPrefix(s, `c:\programdata\microsoft\windows defender\`)
			return si(!bien, base(s)+" lee lsass")
		}},
	{Regla{ID: "suplantado", Nombre: "Un programa ha sido cambiado por dentro", Porque: "El contenido en memoria no es el del fichero: alguien ha vaciado un programa normal y ha puesto otro.", Puntos: 65, Tecnica: "T1055.012", Grupo: "Cómo se esconde"},
		[]string{"process_tampering"}, func(_ *Motor, p *proceso, e *models.Event, _ time.Time) string {
			n := base(strings.ToLower(p.programa))
			return si(!navegador[n] && n != "setup.exe", recorta(e.RawMessage, 80))
		}},
	{Regla{ID: "wmi-permanente", Nombre: "Una orden escondida dentro de Windows (WMI)", Porque: "Se ha registrado una acción que Windows ejecutará sola cuando pase algo. No aparece en el arranque ni en las tareas.", Puntos: 100, Tecnica: "T1546.003", Grupo: "Cómo se queda"},
		[]string{"wmi_persistence"}, func(_ *Motor, _ *proceso, e *models.Event, _ time.Time) string {
			r := strings.ToLower(e.RawMessage)
			return si(!strings.Contains(r, "scm event log"), recorta(e.RawMessage, 160))
		}},
	{Regla{ID: "controlador", Nombre: "Un controlador sin firma válida", Porque: "Un controlador manda más que el propio Windows. Sin firma válida no debería cargarse.", Puntos: 100, Tecnica: "T1014", Grupo: "Cómo se esconde"},
		[]string{"driver_load"}, func(_ *Motor, _ *proceso, e *models.Event, _ time.Time) string { return recorta(e.RawMessage, 160) }},
}

// Todas devuelve la lista completa, para ensenarla
func Todas() []Regla {
	l := slices.Clone(AlCrear)
	l = append(l, Reconocimiento)
	for _, r := range Despues {
		l = append(l, r.Regla)
	}
	return l
}
