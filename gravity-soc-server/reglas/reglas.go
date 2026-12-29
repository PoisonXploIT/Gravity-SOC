package reglas

import (
	"net/netip"
	"regexp"
	"strings"
)

// Regla es una senal que se busca. Una fuerte avisa por si sola; las debiles
// solo si se juntan varias en el mismo caso.
type Regla struct {
	ID      string `json:"id"`
	Nombre  string `json:"nombre"`  // titulo de la alerta
	Porque  string `json:"porque"`  // que significa, en claro
	Puntos  int    `json:"puntos"`  // 60 avisa; 100, alta; 150, critica
	Tecnica string `json:"tecnica"` // MITRE ATT&CK
	Grupo   string `json:"grupo"`

	ve func(*dato) string // devuelve en que se ha fijado, o ""
}

// dato es un proceso nuevo, preparado para compararlo
type dato struct {
	programa, nombre   string // en minusculas
	padre, nombrePadre string
	orden              string // limpia y con lo descifrado al final
	cruda              string
	original           string // nombre con el que se compilo
	oculta, seDescifra bool   // lleva una orden escondida, y se entiende
	peligrosa          bool   // lo que hace podria hacer dano
	nuevo              bool   // no se habia visto antes en este equipo
}

func conjunto(s string) map[string]bool {
	m := map[string]bool{}
	for _, x := range strings.Fields(s) {
		m[x] = true
	}
	return m
}

var (
	oficina    = conjunto("winword.exe excel.exe powerpnt.exe outlook.exe onenote.exe onenotem.exe msaccess.exe mspub.exe visio.exe olk.exe acrord32.exe acrobat.exe foxitpdfreader.exe foxitreader.exe sumatrapdf.exe soffice.bin eqnedt32.exe hh.exe")
	navegador  = conjunto("chrome.exe msedge.exe firefox.exe brave.exe opera.exe vivaldi.exe iexplore.exe")
	servicios  = conjunto("w3wp.exe httpd.exe nginx.exe php-cgi.exe php.exe tomcat9.exe tomcat10.exe sqlservr.exe mysqld.exe mariadbd.exe postgres.exe ums.exe")
	consolas   = conjunto("cmd.exe powershell.exe pwsh.exe wscript.exe cscript.exe mshta.exe rundll32.exe regsvr32.exe bash.exe wsl.exe")
	prestadas  = conjunto("certutil.exe bitsadmin.exe msbuild.exe installutil.exe regasm.exe regsvcs.exe cmstp.exe wmic.exe curl.exe schtasks.exe msiexec.exe forfiles.exe odbcconf.exe msdt.exe")
	powershell = conjunto("powershell.exe pwsh.exe powershell_ise.exe")
	// Programas de Windows que solo pueden estar en su sitio
	deSistema = conjunto("svchost.exe lsass.exe csrss.exe services.exe winlogon.exe smss.exe wininit.exe taskhostw.exe dllhost.exe conhost.exe spoolsv.exe lsaiso.exe dwm.exe fontdrvhost.exe sihost.exe runtimebroker.exe rundll32.exe regsvr32.exe logonui.exe userinit.exe wmiprvse.exe searchindexer.exe")
	propias   = conjunto(".com .exe .scr .pif .bat .cmd .vbs .vbe .js .jse .wsf .hta .ps1 .lnk .msi .dll .cpl .jar")
)

var (
	reDescarga        = regexp.MustCompile(`downloadstring|downloaddata|downloadfile|openread\(|invoke-webrequest|invoke-restmethod|start-bitstransfer|net\.webclient|net\.http|xmlhttp|\b(?:iwr|irm|curl|wget)\b[^|;&]*(?:https?:|\$\w)`)
	reEjecuta         = regexp.MustCompile(`invoke-expression|\biex\b|reflection\.assembly|assembly\]?::load|scriptblock\]?::create|\.invoke\(|invokecommand\.|\|\s*(?:sh|bash|cmd|powershell|pwsh)\b`)
	rePeligro         = regexp.MustCompile(`https?://|start-process|dllimport|frombase64|invoke-(?:command|wmi|cim)|wscript\.shell|new-service|set-itemproperty|new-itemproperty|register-scheduledtask|createremotethread|virtualalloc|sockets?\.|add-mppreference|set-mppreference|compress-archive|\\\\[a-z0-9.]+\\`)
	reAMSI            = regexp.MustCompile(`(?i)(?:` + al("slitUisma") + `|` + al("deliaFtinIisma") + `|` + al("reffuBnacSismA") + `|etweventwrite)`)
	reDefender        = regexp.MustCompile(`set-mppreference[^;|]*-disable\w+\s+(?:\$true|1)|add-mppreference[^;|]*-exclusion|\b(?:sc|net|net1)(?:\.exe)?"?\s+(?:stop|delete|config)\s+"?(?:windefend|wdnissvc|sense|wscsvc|securityhealthservice)|disableantispyware|disablerealtimemonitoring|disabletamperprotection|removedefinitions\s+-all`)
	reOculta          = regexp.MustCompile(`\s[-/]w(?:i|in|ind|indo|indow|indows|indowst|indowsty|indowstyl|indowstyle)?\s+(?:h|hid|hidd|hidde|hidden|1)\b`)
	reSinPolitica     = regexp.MustCompile(`\s[-/]ex?(?:ec|p|ecutionpolicy)?\s+(?:bypass|unrestricted)\b|\s[-/]ep\s+(?:bypass|unrestricted)\b`)
	rePSAntiguo       = regexp.MustCompile(`\s[-/]v(?:e|er|ers|ersi|ersio|ersion)?\s+2(?:\.0)?\b`)
	reCertutil        = regexp.MustCompile(`[-/](?:urlcache|verifyctl|decode|decodehex|encode)\b`)
	reMshta           = regexp.MustCompile(`https?:|javascript:|vbscript:|about:`)
	reRegsvr          = regexp.MustCompile(`/i:\s*"?(?:https?:|\\\\)|scrobj\.dll`)
	reRundll          = regexp.MustCompile(`javascript:|vbscript:|https?:|mshtml|url\.dll,\s*(?:openurl|fileprotocolhandler)|shell32\.dll,\s*shellexec_rundll|advpack\.dll,\s*(?:launchinf|registerocx)`)
	reWmic            = regexp.MustCompile(`process\s+call\s+create|/format:\s*"?(?:https?:|\\\\)|/node:`)
	reLsass           = regexp.MustCompile(al("pmudinim") + `|comsvcs(?:\.dll)?[^|;]*(?:#\+?0*24|` + al("pmudinim") + `)|(?:procdump|dumpert|nanodump)[^|;]*lsass|lsass[^|;]*\.dmp|` + al("aslrukes") + `|` + al("pmudasl") + `|out-minidump`)
	reHives           = regexp.MustCompile(`\breg(?:\.exe)?"?\s+(?:save|export)\s+"?(?:hklm|hkey_local_machine)\\(?:sam|security|system)\b|ntds\.dit|ntdsutil[^|;]*(?:ifm|snapshot)|esentutl[^|;]*(?:/y|/vss)[^|;]*(?:sam|ntds)`)
	reNavegadorClaves = regexp.MustCompile(`\\login data\b|\\cookies\.sqlite|\\key4\.db|\\logins\.json|vaultcli|vaultcmd[^|;]*/list`)
	reTarea           = regexp.MustCompile(`schtasks(?:\.exe)?"?[^|]*\s/create\b|register-scheduledtask|new-scheduledtask`)
	reServicio        = regexp.MustCompile(`\bsc(?:\.exe)?"?\s+(?:\\\\\S+\s+)?create\s|new-service\b`)
	reUsuario         = regexp.MustCompile(`\bnet1?(?:\.exe)?"?\s+(?:user|localgroup)\s[^|&]*/add\b|new-localuser|add-localgroupmember`)
	reCopias          = regexp.MustCompile(`vssadmin(?:\.exe)?"?\s+(?:delete\s+shadows|resize\s+shadowstorage)|shadowcopy\s+delete|win32_shadowcopy[^;]*(?:delete|remove)|wbadmin(?:\.exe)?"?\s+delete\s+(?:catalog|systemstatebackup|backup)|bcdedit[^|]*(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)|delete-?shadow`)
	reRegistros       = regexp.MustCompile(`wevtutil(?:\.exe)?"?\s+(?:cl|clear-log)\s|clear-eventlog|remove-eventlog|fsutil(?:\.exe)?"?\s+usn\s+deletejournal|limit-eventlog`)
	reCortafuegos     = regexp.MustCompile(`advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+(?:mode=)?disable|set-netfirewallprofile[^|;]*-enabled\s+(?:\$?false|0)`)
	reVigilancia      = regexp.MustCompile(`\b(?:sc|net|net1)(?:\.exe)?"?\s+(?:stop|delete|config|pause)\s+"?(?:sysmon|sysmon64|gravityservidor|gravityagente|eventlog)\b|sysmon(?:64)?(?:\.exe)?"?\s+[-/]u\b|fltmc(?:\.exe)?"?\s+unload\s+sysmondrv|(?:stop|remove|set|suspend)-service[^|;]*(?:sysmon|gravity|eventlog)|taskkill[^|]*(?:gravity-agent|gravity-server|sysmon)`)
	reHerramienta     = regexp.MustCompile(strings.Join([]string{al("ztakimim"), al("suebur"), al("dnuohprahs"), al("dnuohdoolb"), al("sagnewzal") + `?`, `\blazagne`, `winpeas`, `seatbelt\.exe`, al("retsaoreberek"), al("weivrewop"), al("puerewop"), `inveigh`, al("tekcapmi"), `chisel(?:\.exe)?"?\s+client`, `cobaltstrike`, al("tiolpsatem"), al("reterpretem"), `sharpdpapi`, `safetykatz`, `crackmapexec`, `netexec\.exe`, `invoke-` + al("ztakimim")}, `|`))
	rePsexec          = regexp.MustCompile(`\bpsexe(?:c|svc)(?:64)?(?:\.exe)?\b|\bpaexec\b|remcom`)
	reNetcat          = regexp.MustCompile(`\bnc(?:at|64)?(?:\.exe)?"?\s[^|]*-(?:e|c)\s+(?:cmd|powershell|/bin|bash)|sockets\.tcpclient[^;]*;.*getstream`)
	reIP              = regexp.MustCompile(`https?://(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b`)
	reDescargaExe     = regexp.MustCompile(`(?:-o|-outfile|--output|/transfer)\b[^|;]*\.(?:exe|dll|scr|ps1|bat|cmd|vbs|js|hta|msi)\b`)
	reDoble           = regexp.MustCompile(`\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|zip|rar|mp[34]|html?|csv)\s*\.(?:exe|scr|com|pif|bat|cmd|vbs|vbe|js|jse|wsf|hta|ps1|lnk|msi)\b`)
	reComprimido      = regexp.MustCompile(`\\temp\\(?:temp\d+_[^\\]*\.zip|rar\$[^\\]*|7z[^\\]*|bnz\.[^\\]*)\\`)
	reReconoce        = regexp.MustCompile(`^(?:"?[^"]*\\)?(whoami|systeminfo|nltest|quser|qwinsta|hostname|ipconfig|arp|route|netstat|tasklist|net1?|dsquery|klist|cmdkey|getmac|nslookup)(?:\.exe)?"?(?:\s|$)`)
)

// publica dice si una direccion es de internet
func publica(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && a.IsGlobalUnicast() && !a.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(a.Unmap())
}

func trozo(re *regexp.Regexp, s string) string {
	i := re.FindStringIndex(s)
	if i == nil {
		return ""
	}
	return recorta(strings.TrimSpace(s[max(0, i[0]):min(len(s), max(i[1], i[0]+90))]), 120)
}

func si(c bool, s string) string {
	if c {
		return s
	}
	return ""
}

// AlCrear son las reglas sobre un programa que arranca
var AlCrear = []Regla{
	// Como entra
	{"documento-abre-consola", "Un documento abre una consola", "Word, Excel, el correo o un lector de PDF no necesitan abrir consolas ni herramientas del sistema. Es la forma clásica de entrar con un documento trampa.", 100, "T1204.002", "Cómo entra",
		func(d *dato) string {
			return si(oficina[d.nombrePadre] && (consolas[d.nombre] || prestadas[d.nombre]), d.nombrePadre+" → "+d.nombre)
		}},
	{"navegador-abre-consola", "El navegador abre una consola", "Una web no debería acabar en una consola. Algunas extensiones con programa propio lo hacen, pero se reconocen y no cuentan.", 70, "T1189", "Cómo entra",
		func(d *dato) string {
			return si(navegador[d.nombrePadre] && consolas[d.nombre] && !strings.Contains(d.orden, "nativemessaging") && !strings.Contains(d.orden, "--parent-window") && !strings.Contains(d.orden, "chrome-extension://"), d.nombrePadre+" → "+d.nombre)
		}},
	{"servicio-abre-consola", "Un servidor web o una base de datos abre una consola", "Suele significar que alguien ha encontrado un fallo en ese servicio y ya ejecuta órdenes en el equipo.", 90, "T1190", "Cómo entra",
		func(d *dato) string {
			return si(servicios[d.nombrePadre] && (consolas[d.nombre] || d.nombre == "whoami.exe") && d.llama() == "", d.nombrePadre+" → "+d.nombre)
		}},
	{"servicio-llama-programa", "Un servicio llama a un programa instalado", "Pasa por una consola solo para abrir un programa de «Archivos de programa», y nada más. Es normal en bases de datos que cifran o copian con ayuda de otro programa.", 15, "T1059.003", "Cómo entra",
		func(d *dato) string { return si(servicios[d.nombrePadre], d.llama()) }},
	{"script-descargado", "Se ejecuta un script descargado", "Un script abierto desde Descargas, Temp o dentro de un .zip. Es lo que pasa al abrir un adjunto malicioso.", 65, "T1059.005", "Cómo entra",
		func(d *dato) string {
			if d.nombre != "wscript.exe" && d.nombre != "cscript.exe" && d.nombre != "mshta.exe" {
				return ""
			}
			if reComprimido.MatchString(d.orden) {
				return "dentro de un archivo comprimido"
			}
			return contiene(d.orden, []string{`\downloads\`, `\descargas\`, `\temp\`, `\appdata\local\microsoft\windows\inetcache\`, `\users\public\`})
		}},
	{"doble-extension", "Un programa se hace pasar por un documento", "El nombre termina en dos extensiones, como factura.pdf.exe, para que parezca un documento.", 110, "T1036.007", "Cómo entra",
		func(d *dato) string {
			if strings.ContainsRune(d.cruda, '\u202e') || strings.ContainsRune(d.programa, '\u202e') {
				return "usa un carácter que escribe el nombre al revés"
			}
			if m := reDoble.FindString(d.nombre); m != "" {
				return m
			}
			return si(consolas[d.nombre], reDoble.FindString(d.orden))
		}},

	// Como se esconde
	{"nombre-de-sistema", "Un programa usa el nombre de otro de Windows", "Se llama como una pieza de Windows, pero no está donde Windows la pone.", 150, "T1036.005", "Cómo se esconde",
		func(d *dato) string {
			if !strings.Contains(d.programa, `:\`) || !deSistema[d.nombre] && d.nombre != "explorer.exe" {
				return ""
			}
			dir := d.programa[2 : len(d.programa)-len(d.nombre)]
			bien := dir == `\windows\system32\` || dir == `\windows\syswow64\` || strings.HasPrefix(dir, `\windows\winsxs\`) || strings.HasPrefix(dir, `\windows\softwaredistribution\`) ||
				dir == `\windows\system32\wbem\` || dir == `\windows\syswow64\wbem\` || d.nombre == "explorer.exe" && dir == `\windows\`
			return si(!bien, d.programa)
		}},
	{"renombrado", "Una herramienta de Windows con otro nombre", "Es una copia renombrada de una herramienta del sistema. Se hace para esquivar a quien vigila por el nombre.", 110, "T1036.003", "Cómo se esconde",
		func(d *dato) string {
			o := strings.TrimSuffix(strings.TrimSuffix(d.original, ".mui"), ".exe")
			for _, x := range []string{"powershell", "cmd", "certutil", "mshta", "wscript", "cscript", "regsvr32", "rundll32", "wmic", "bitsadmin", "psexec.c", "procdump", "vssadmin", "schtasks"} {
				if o == x && !strings.HasPrefix(d.nombre, strings.TrimSuffix(x, ".c")) {
					return d.nombre + " es en realidad " + d.original
				}
			}
			return ""
		}},
	{"orden-oculta", "PowerShell con una orden escondida", "La orden va codificada y, al descifrarla, hace cosas delicadas o no se entiende.", 50, "T1027.010", "Cómo se esconde",
		func(d *dato) string {
			return si(d.oculta && (!d.seDescifra || d.peligrosa), map[bool]string{true: "descifrada abajo", false: "no se puede descifrar"}[d.seDescifra])
		}},
	{"orden-codificada", "PowerShell con una orden codificada", "La orden va codificada, pero al descifrarla no se ve nada delicado. Muchas herramientas normales lo hacen.", 5, "T1027.010", "Cómo se esconde",
		func(d *dato) string { return si(d.oculta && d.seDescifra && !d.peligrosa, "descifrada abajo") }},
	{"ventana-oculta", "PowerShell sin ventana", "Se ha pedido que no se vea la ventana.", 20, "T1564.003", "Cómo se esconde",
		func(d *dato) string { return si(powershell[d.nombre], strings.TrimSpace(reOculta.FindString(d.orden))) }},
	{"sin-politica", "PowerShell sin la protección de scripts", "Se salta la política que limita qué scripts se ejecutan. Es habitual en herramientas normales.", 10, "T1059.001", "Cómo se esconde",
		func(d *dato) string {
			return si(powershell[d.nombre], strings.TrimSpace(reSinPolitica.FindString(d.orden)))
		}},
	{"powershell-antiguo", "PowerShell en su versión 2", "Se usa la versión antigua porque no deja registro ni la revisa el antivirus.", 65, "T1562.010", "Cómo se esconde",
		func(d *dato) string { return si(powershell[d.nombre], trozo(rePSAntiguo, d.orden)) }},
	{"orden-enrevesada", "Una orden escrita para que no se entienda", "Está llena de símbolos de relleno o de letras sueltas. Nadie escribe así a mano.", 50, "T1027", "Cómo se esconde",
		func(d *dato) string {
			return si((consolas[d.nombre] || prestadas[d.nombre]) && trucos(d.cruda) > 0, "símbolos de relleno")
		}},
	{"carpeta-rara", "Un programa arranca desde una carpeta impropia", "Los programas no viven en carpetas públicas, temporales de Windows o la papelera.", 70, "T1036", "Cómo se esconde",
		func(d *dato) string { return contiene(d.programa, carpetasRaras) }},
	{"desde-comprimido", "Un programa arranca sin salir de un archivo comprimido", "Se ha abierto directamente desde un .zip o .rar.", 35, "T1204.002", "Cómo se esconde",
		func(d *dato) string { return trozo(reComprimido, d.programa) }},
	{"desde-temporal", "Un programa arranca desde Temp o Descargas", "Los instaladores normales también lo hacen.", 10, "T1204", "Cómo se esconde",
		func(d *dato) string {
			return contiene(d.programa, []string{`\appdata\local\temp\`, `\downloads\`, `\descargas\`})
		}},
	{"nunca-visto", "Un programa que no se había visto nunca aquí", "Es la primera vez que arranca en este equipo y está en una carpeta donde puede escribir cualquiera.", 20, "T1204", "Cómo se esconde",
		func(d *dato) string { return si(d.nuevo && escribible(d.programa), d.nombre) }},

	// Que trae y ejecuta
	{"descarga-y-ejecuta", "Descarga código y lo ejecuta sin guardarlo", "Trae un programa de internet y lo pone en marcha en memoria, sin dejar un fichero que revisar.", 100, "T1059.001", "Qué ejecuta",
		func(d *dato) string {
			return si(reDescarga.MatchString(d.orden) && reEjecuta.MatchString(d.orden), trozo(reDescarga, d.orden))
		}},
	{"descarga-ejecutable", "Descarga un ejecutable desde una consola", "Una consola descarga un programa o un script.", 35, "T1105", "Qué ejecuta",
		func(d *dato) string {
			return si((consolas[d.nombre] || prestadas[d.nombre] || d.nombre == "wget.exe") && strings.Contains(d.orden, "http"), trozo(reDescargaExe, d.orden))
		}},
	{"descarga-de-ip", "Descarga desde una dirección sin nombre", "La dirección es una IP de internet y no un dominio, como haría una web normal.", 40, "T1105", "Qué ejecuta",
		func(d *dato) string {
			m := reIP.FindStringSubmatch(d.orden)
			if m == nil || !publica(m[1]) || !consolas[d.nombre] && !prestadas[d.nombre] {
				return ""
			}
			return m[0]
		}},
	{"certutil", "Certutil descarga o descifra un fichero", "Certutil es para certificados. Los atacantes la usan para traer programas sin llamar la atención.", 90, "T1140", "Qué ejecuta",
		func(d *dato) string {
			return si(d.nombre == "certutil.exe" || d.original == "certutil.exe", trozo(reCertutil, d.orden))
		}},
	{"bitsadmin", "Una descarga escondida en las actualizaciones", "Usa el servicio de descargas de Windows Update para traer un fichero.", 60, "T1197", "Qué ejecuta",
		func(d *dato) string {
			return si(d.nombre == "bitsadmin.exe" && strings.Contains(d.orden, "/transfer"), "/transfer")
		}},
	{"mshta", "Mshta ejecuta código de una web", "Una herramienta antigua de Windows ejecuta código que llega de fuera.", 110, "T1218.005", "Qué ejecuta",
		func(d *dato) string { return si(d.nombre == "mshta.exe", trozo(reMshta, d.orden)) }},
	{"regsvr32", "Regsvr32 ejecuta código de fuera", "Se usa una herramienta de confianza de Windows para saltarse los controles.", 120, "T1218.010", "Qué ejecuta",
		func(d *dato) string { return si(d.nombre == "regsvr32.exe", trozo(reRegsvr, d.orden)) }},
	{"rundll32", "Rundll32 ejecuta algo impropio", "Se usa una herramienta de confianza de Windows para ejecutar un script o una dirección web.", 90, "T1218.011", "Qué ejecuta",
		func(d *dato) string { return si(d.nombre == "rundll32.exe", trozo(reRundll, d.orden)) }},
	{"biblioteca-suelta", "Se carga una biblioteca desde una carpeta impropia", "Rundll32 o regsvr32 cargan un fichero de una carpeta donde escribe cualquiera.", 55, "T1218.011", "Qué ejecuta",
		func(d *dato) string {
			if d.nombre != "rundll32.exe" && d.nombre != "regsvr32.exe" {
				return ""
			}
			if x := contiene(d.orden, carpetasRaras); x != "" {
				return x
			}
			return contiene(d.orden, []string{`\appdata\local\temp\`, `\downloads\`, `\descargas\`, `\appdata\roaming\`})
		}},
	{"wmic", "WMI arranca un programa", "Se usa la administración remota de Windows para arrancar un programa sin que se vea quién lo pidió.", 80, "T1047", "Qué ejecuta",
		func(d *dato) string { return si(d.nombre == "wmic.exe", trozo(reWmic, d.orden)) }},
	{"cmstp", "Cmstp instala un perfil desconocido", "Una herramienta casi en desuso que sirve para saltarse los controles.", 90, "T1218.003", "Qué ejecuta",
		func(d *dato) string {
			return si(d.nombre == "cmstp.exe" && strings.Contains(d.orden, ".inf"), "cmstp con un .inf")
		}},
	{"compilador", "Se compila un programa desde una carpeta temporal", "Msbuild, installutil o regasm trabajan con un fichero de una carpeta temporal.", 65, "T1127.001", "Qué ejecuta",
		func(d *dato) string {
			return si(d.nombre == "msbuild.exe" || d.nombre == "installutil.exe" || d.nombre == "regasm.exe" || d.nombre == "regsvcs.exe", contiene(d.orden, []string{`\temp\`, `\downloads\`, `\users\public\`, `\programdata\`}))
		}},
	{"consola-remota", "Alguien ha abierto una consola hacia fuera", "La orden conecta una consola de este equipo con otro. Es tomar el control a distancia.", 160, "T1059", "Qué ejecuta",
		func(d *dato) string { return d.hace(reNetcat) }},
	{"herramienta-ataque", "Una herramienta de ataque conocida", "El nombre coincide con una herramienta para robar contraseñas o moverse por la red.", 160, "T1588.002", "Qué ejecuta",
		func(d *dato) string {
			if x := reHerramienta.FindString(d.nombre + " " + d.original); x != "" {
				return x
			}
			return d.hace(reHerramienta)
		}},
	{"psexec", "Psexec, control de otros equipos", "Sirve para ejecutar programas en otros equipos. La usan administradores y también atacantes.", 45, "T1569.002", "Qué ejecuta",
		func(d *dato) string { return rePsexec.FindString(d.nombre + " " + d.original) }},

	// Que roba
	{"contrasenas-memoria", "Intento de sacar contraseñas de la memoria", "Copia la memoria del proceso de Windows que guarda las contraseñas.", 170, "T1003.001", "Qué busca",
		func(d *dato) string { return d.hace(reLsass) }},
	{"contrasenas-sistema", "Copia de la base de contraseñas de Windows", "Guarda la parte del registro donde están las contraseñas de las cuentas.", 160, "T1003.002", "Qué busca",
		func(d *dato) string { return d.hace(reHives) }},
	{"contrasenas-navegador", "Alguien toca las contraseñas del navegador", "Una consola maneja el fichero donde el navegador guarda contraseñas o sesiones.", 90, "T1555.003", "Qué busca",
		func(d *dato) string {
			return si(consolas[d.nombre] || prestadas[d.nombre], d.hace(reNavegadorClaves))
		}},

	// Como se queda
	{"tarea-programada", "Una tarea programada sospechosa", "Se crea una tarea que ejecuta una consola o un fichero de una carpeta donde escribe cualquiera.", 70, "T1053.005", "Cómo se queda",
		func(d *dato) string {
			if !reTarea.MatchString(d.orden) {
				return ""
			}
			if x := contiene(d.orden, []string{"mshta", "wscript", "cscript", "regsvr32", "rundll32", "-enc", "frombase64", `\users\public\`, `\temp\`, `\perflogs\`, "http:", "https:"}); x != "" {
				return x
			}
			return si(strings.Contains(d.orden, "powershell") && reOculta.MatchString(d.orden), "PowerShell sin ventana")
		}},
	{"tarea-nueva", "Se crea una tarea programada", "Muchos programas normales lo hacen al instalarse.", 15, "T1053.005", "Cómo se queda",
		func(d *dato) string { return si(reTarea.MatchString(d.orden), "crea una tarea") }},
	{"servicio-raro", "Un servicio nuevo desde una carpeta impropia", "Se instala un servicio cuyo programa está donde escribe cualquiera, o que es una consola.", 95, "T1543.003", "Cómo se queda",
		func(d *dato) string {
			if !reServicio.MatchString(d.orden) {
				return ""
			}
			if x := contiene(d.orden, carpetasRaras); x != "" {
				return x
			}
			return contiene(d.orden, []string{`\temp\`, `\appdata\`, `\downloads\`, "cmd.exe /c", "cmd /c", "%comspec%", "powershell"})
		}},
	{"servicio-nuevo", "Se crea un servicio", "Muchos programas normales lo hacen al instalarse.", 20, "T1543.003", "Cómo se queda",
		func(d *dato) string { return si(reServicio.MatchString(d.orden), "crea un servicio") }},
	{"usuario-nuevo", "Se crea un usuario o se le hace administrador", "Si no has sido tú, alguien se está guardando una puerta para volver.", 80, "T1136.001", "Cómo se queda",
		func(d *dato) string { return d.hace(reUsuario) }},

	// Como se defiende y que rompe
	{"antivirus", "Alguien desactiva el antivirus", "Apaga Defender o le dice que no mire una carpeta.", 120, "T1562.001", "Qué rompe",
		func(d *dato) string { return d.hace(reDefender) }},
	{"amsi", "Intento de cegar al antivirus", "Toca la pieza por la que el antivirus revisa los scripts antes de ejecutarlos.", 170, "T1562.001", "Qué rompe",
		func(d *dato) string { return d.hace(reAMSI) }},
	{"cortafuegos", "Alguien apaga el cortafuegos", "Deja el equipo abierto a la red.", 100, "T1562.004", "Qué rompe",
		func(d *dato) string { return d.hace(reCortafuegos) }},
	{"vigilancia", "Alguien intenta parar la vigilancia", "Para o quita Sysmon, Gravity o el registro de Windows. Si no has sido tú, quieren trabajar sin que se vea.", 160, "T1562.001", "Qué rompe",
		func(d *dato) string { return d.hace(reVigilancia) }},
	{"borra-registros", "Alguien borra los registros de Windows", "Se borran las huellas de lo que ha pasado en el equipo.", 130, "T1070.001", "Qué rompe",
		func(d *dato) string { return d.hace(reRegistros) }},
	{"borra-copias", "Alguien borra las copias de seguridad", "Es lo que hace un secuestro de ficheros justo antes de cifrarlos. Desconecta el equipo de la red.", 200, "T1490", "Qué rompe",
		func(d *dato) string { return d.hace(reCopias) }},
}

// buscaTexto son programas que manejan texto: que mencionen una herramienta no
// quiere decir que la ejecuten
var buscaTexto = conjunto("grep rg ag findstr sed awk git gh code notepad notepad++ find head tail cat less more type echo printf write-host write-output select-string sls get-content gc strings chrome brave msedge firefox vim nano ssh")

func sinExe(s string) string { return strings.TrimSuffix(s, ".exe") }

// hace busca en lo que la orden ejecuta, no en lo que solo menciona: buscar una
// palabra con grep no es usarla
func (d *dato) hace(re *regexp.Regexp) string {
	if buscaTexto[sinExe(d.nombre)] || !re.MatchString(d.orden) {
		return ""
	}
	if !consolas[d.nombre] {
		return trozo(re, d.orden)
	}
	for _, p := range partes(d.orden) {
		if x := trozo(re, p); x != "" && !buscaTexto[sinExe(base(primera(p)))] {
			return x
		}
	}
	return ""
}

// interpretes ejecutan lo que se les diga, asi que llamarlos no es rutina
var interpretes = conjunto("python.exe python3.exe pythonw.exe node.exe perl.exe ruby.exe php.exe java.exe javaw.exe deno.exe bun.exe sh.exe zsh.exe psql.exe ssh.exe nc.exe ncat.exe wget.exe curl.exe")

// llama devuelve el programa al que se limita a llamar una consola: uno solo,
// instalado en Archivos de programa, sin nada encadenado ni redirigido
func (d *dato) llama() string {
	if d.nombre != "cmd.exe" || d.oculta || trucos(d.cruda) > 0 || strings.ContainsAny(d.orden, "&|<>;%!\n") {
		return ""
	}
	_, resto, ok := strings.Cut(d.orden, " /c ")
	resto = strings.TrimSpace(resto)
	if strings.HasPrefix(resto, `""`) { // cmd /c ""ruta con espacios" argumentos"
		resto = resto[1:]
	}
	p := primera(resto)
	n := base(p)
	if !ok || !strings.HasPrefix(p, `c:\program files\`) && !strings.HasPrefix(p, `c:\program files (x86)\`) || strings.Contains(p, "..") ||
		!strings.HasSuffix(n, ".exe") || consolas[n] || prestadas[n] || interpretes[n] {
		return ""
	}
	return n
}

var reEnvoltorio = regexp.MustCompile(`^(?:"[^"]*"|\S+)\s+(?:\S+\s+)*?(?:/[ck]|-l?c|-command|-c)\s+`)

// partes separa los pasos de una orden de consola sin romper lo entrecomillado
func partes(orden string) []string {
	var l []string
	for _, linea := range strings.Split(orden, "\n") {
		if m := reEnvoltorio.FindString(linea); m != "" {
			linea = strings.TrimSpace(linea[len(m):])
			if len(linea) > 1 && (linea[0] == '"' || linea[0] == '\'') && linea[len(linea)-1] == linea[0] {
				linea = linea[1 : len(linea)-1]
			}
		}
		comilla, ini := rune(0), 0
		for i, r := range linea {
			switch {
			case comilla != 0:
				if r == comilla {
					comilla = 0
				}
			case r == '"' || r == '\'':
				comilla = r
			case strings.ContainsRune(";|&(){", r):
				l = append(l, strings.TrimSpace(linea[ini:i]))
				ini = i + 1
			}
		}
		l = append(l, strings.TrimSpace(linea[ini:]))
	}
	return l
}

// primera es el programa de un paso
func primera(p string) string {
	if p != "" && (p[0] == '"' || p[0] == '\'') {
		if i := strings.IndexByte(p[1:], p[0]); i >= 0 {
			return p[1 : i+1]
		}
	}
	x, _, _ := strings.Cut(p, " ")
	return x
}
