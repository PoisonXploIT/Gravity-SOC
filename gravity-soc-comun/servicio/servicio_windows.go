package servicio

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"gravity-soc-comun/config"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	marcaVentana     = "--ventana" // se ha abierto una consola nueva para instalar
	grupoLectores    = "S-1-5-32-573"
	claveDesinstalar = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\`
)

func (s Servicio) nombre() string {
	return "Gravity" + strings.ToUpper(s.Corto[:1]) + s.Corto[1:]
}
func (s Servicio) cuenta() string { return `NT SERVICE\` + s.nombre() }

// conocida devuelve una carpeta del sistema. No se usan variables de entorno,
// que puede cambiar quien lanza el instalador.
func conocida(id *windows.KNOWNFOLDERID, defecto string) string {
	if r, err := windows.KnownFolderPath(id, 0); err == nil {
		return r
	}
	return defecto
}

func raiz() string {
	return filepath.Join(conocida(windows.FOLDERID_ProgramData, `C:\ProgramData`), "Gravity SOC")
}

// Rutas donde queda instalado
func (s Servicio) Rutas() Rutas {
	return Rutas{Programa: filepath.Join(conocida(windows.FOLDERID_ProgramFiles, `C:\Program Files`), "Gravity SOC", s.Programa+".exe"),
		Config: filepath.Join(raiz(), s.Corto+".env"), Datos: filepath.Join(raiz(), s.Corto)}
}

/* ---------- permisos ---------- */

// Admin dice si se puede instalar
func Admin() bool { return windows.GetCurrentProcessToken().IsElevated() }

// Elevar vuelve a abrir el programa como administrador, en otra ventana
func Elevar() (bool, error) {
	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	args := make([]string, 0, len(os.Args))
	for _, a := range append(slices.Clone(os.Args[1:]), marcaVentana) {
		args = append(args, windows.EscapeArg(a))
	}
	p := func(t string) *uint16 { u, _ := windows.UTF16PtrFromString(t); return u }
	if err := windows.ShellExecute(0, p("runas"), p(exe), p(strings.Join(args, " ")), p(filepath.Dir(exe)), windows.SW_SHOWNORMAL); err != nil {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return false, errors.New("no se ha dado permiso de administrador: no se ha cambiado nada")
		}
		return false, err
	}
	return true, nil
}

// PausaFinal evita que la ventana nueva se cierre sin poder leerla
func PausaFinal() {
	if slices.Contains(os.Args, marcaVentana) {
		fmt.Print("\nPulsa Intro para cerrar esta ventana. ")
		bufio.NewReader(os.Stdin).ReadString('\n')
	}
}

func (s Servicio) bajarPrivilegios() error { return nil }

func orden(nombre string, args ...string) error {
	c := exec.Command(filepath.Join(conocida(windows.FOLDERID_System, `C:\Windows\System32`), nombre), args...)
	if b, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w: %s", nombre, err, strings.TrimSpace(string(b)))
	}
	return nil
}

// protege deja una carpeta o un fichero solo para el sistema, los
// administradores y, si se indica, la cuenta del servicio. Tambien cambia el
// dueno: quien crea algo puede volver a darse permisos.
func protege(ruta, permisoServicio string, cuenta *windows.SID) error {
	herencia := ""
	if i, err := os.Lstat(ruta); err != nil {
		return err
	} else if i.IsDir() {
		herencia = "OICI"
	}
	sddl := fmt.Sprintf("O:BAD:P(A;%s;FA;;;SY)(A;%s;FA;;;BA)", herencia, herencia)
	if cuenta != nil {
		sddl += fmt.Sprintf("(A;%s;%s;;;%s)", herencia, permisoServicio, cuenta)
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dueno, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(ruta, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, dueno, nil, dacl, nil)
}

// raizSegura crea la carpeta de datos. En ProgramData cualquiera puede crear
// carpetas: si ya existia y no la creo un administrador, dentro podria haber
// una clave o un usuario puestos por otra persona.
func raizSegura() error {
	r := raiz()
	i, err := os.Lstat(r)
	if errors.Is(err, fs.ErrNotExist) {
		if err := os.Mkdir(r, 0o700); err != nil {
			return err
		}
		return protege(r, "", nil)
	}
	if err != nil {
		return err
	}
	ajena := fmt.Errorf("ya existe %q y no la creó un administrador. Mira qué contiene, cámbiale el nombre y vuelve a empezar", r)
	if !i.IsDir() || i.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return ajena
	}
	sd, err := windows.GetNamedSecurityInfo(r, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dueno, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if !dueno.IsWellKnown(windows.WinBuiltinAdministratorsSid) && !dueno.IsWellKnown(windows.WinLocalSystemSid) {
		return ajena
	}
	return protege(r, "", nil)
}

var (
	netapi32 = windows.NewLazySystemDLL("netapi32.dll")
	netAnade = netapi32.NewProc("NetLocalGroupAddMembers")
	netQuita = netapi32.NewProc("NetLocalGroupDelMembers")
)

// lectorDeEventos mete o saca a la cuenta del servicio del grupo «Lectores del
// registro de eventos». Asi el agente lee Sysmon sin ser administrador.
func lectorDeEventos(cuenta *windows.SID, poner bool) error {
	g, err := windows.StringToSid(grupoLectores)
	if err != nil {
		return err
	}
	nombre, _, _, err := g.LookupAccount("") // el nombre depende del idioma de Windows
	if err != nil {
		return err
	}
	n, err := windows.UTF16PtrFromString(nombre)
	if err != nil {
		return err
	}
	f := netQuita
	if poner {
		f = netAnade
	}
	miembro := struct{ sid *windows.SID }{cuenta}
	r, _, _ := f.Call(0, uintptr(unsafe.Pointer(n)), 0, uintptr(unsafe.Pointer(&miembro)), 1)
	if e := windows.Errno(r); r != 0 && e != windows.ERROR_MEMBER_IN_ALIAS && e != windows.ERROR_MEMBER_NOT_IN_ALIAS {
		return fmt.Errorf("grupo %q: %w", nombre, e)
	}
	return nil
}

/* ---------- el servicio ---------- */

type mando struct{ f func(context.Context) error }

func (m mando) Execute(_ []string, pide <-chan svc.ChangeRequest, dice chan<- svc.Status) (bool, uint32) {
	ctx, parar := context.WithCancel(context.Background())
	defer parar()
	fin := make(chan error, 1)
	go func() { fin <- m.f(ctx) }()
	ahora := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	dice <- ahora
	for {
		select {
		case err := <-fin:
			if err != nil {
				log.Printf("[CRITICAL] %v", err)
				return true, 1
			}
			return false, 0
		case c := <-pide:
			switch c.Cmd {
			case svc.Interrogate:
				dice <- ahora
			case svc.Stop, svc.Shutdown:
				ahora = svc.Status{State: svc.StopPending, WaitHint: 15000}
				dice <- ahora
				parar()
			}
		}
	}
}

// Ejecutar trabaja hasta que Windows o Ctrl+C pidan parar. Como servicio no hay
// consola: lo que se escribiria en ella va a registro.log, en la carpeta de datos.
func (s Servicio) Ejecutar(f func(context.Context) error) error {
	es, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !es {
		return enConsola(f)
	}
	return svc.Run(s.nombre(), mando{f})
}

// PreparaRegistro manda el registro a un fichero cuando se corre como servicio
func (s Servicio) PreparaRegistro() {
	if es, err := svc.IsWindowsService(); err != nil || !es {
		return
	}
	d := s.Rutas().Datos
	log.SetOutput(&Registro{Ruta: filepath.Join(d, "registro.log"), Max: 5 << 20})
	if err := os.Chdir(d); err != nil { // Windows arranca los servicios en System32
		log.Fatalf("[CRITICAL] %v", err)
	}
}

// abre abre el servicio con los permisos justos, para poder mirarlo sin ser administrador
func (s Servicio) abre(permisos uint32) (*mgr.Service, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(m)
	n, err := windows.UTF16PtrFromString(s.nombre())
	if err != nil {
		return nil, err
	}
	h, err := windows.OpenService(m, n, permisos)
	if err != nil {
		return nil, err
	}
	return &mgr.Service{Name: s.nombre(), Handle: h}, nil
}

// Instalado dice si ya hay una instalacion
func (s Servicio) Instalado() bool {
	x, err := s.abre(windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	x.Close()
	return true
}

// Estado en una palabra: "en marcha", "parado" o "sin instalar"
func (s Servicio) Estado() string {
	x, err := s.abre(windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return "sin instalar"
	}
	defer x.Close()
	if q, err := x.Query(); err != nil || q.State != svc.Running {
		return "parado"
	}
	return "en marcha"
}

func (s Servicio) crea() (*mgr.Service, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, err
	}
	defer m.Disconnect()
	if x, err := m.OpenService(s.nombre()); err == nil {
		return x, nil
	}
	x, err := m.CreateService(s.nombre(), s.Rutas().Programa, mgr.Config{DisplayName: s.Titulo, Description: s.Descripcion,
		StartType: mgr.StartAutomatic, ErrorControl: mgr.ErrorNormal, ServiceStartName: s.cuenta()})
	if err != nil {
		return nil, err
	}
	// Si se cae, Windows lo vuelve a arrancar
	otra := mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: 5 * time.Second}
	despues := mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: time.Minute}
	if err := errors.Join(x.SetRecoveryActions([]mgr.RecoveryAction{otra, otra, despues}, 86400), x.SetRecoveryActionsOnNonCrashFailures(true)); err != nil {
		x.Close()
		return nil, err
	}
	return x, nil
}

// Preparar copia el programa y crea el servicio, su cuenta y sus carpetas, sin
// arrancarlo. Sobre una instalacion anterior solo cambia el programa, y la
// configuracion si se da otra.
func (s Servicio) Preparar(o Opciones) error {
	if !Admin() {
		return ErrSinPermiso
	}
	r := s.Rutas()
	if err := raizSegura(); err != nil {
		return errors.Join(err, ErrAntes)
	}
	if s.Instalado() {
		if err := s.Parar(); err != nil {
			return err
		}
	}
	if !s.SoyElInstalado() {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(r.Programa), 0o755); err != nil {
			return err
		}
		if err := copiarPrograma(exe, r.Programa); err != nil {
			return err
		}
	}
	x, err := s.crea()
	if err != nil {
		return fmt.Errorf("creando el servicio: %w", err)
	}
	x.Close()
	cuenta, _, _, err := windows.LookupSID("", s.cuenta())
	if err != nil {
		return fmt.Errorf("cuenta %s: %w", s.cuenta(), err)
	}
	if err := os.MkdirAll(r.Datos, 0o700); err != nil {
		return err
	}
	if err := protege(r.Datos, "0x1301bf", cuenta); err != nil { // modificar, sin poder cambiar permisos
		return err
	}
	if o.Config != nil {
		b, err := config.Escribir(s.Titulo, o.Config)
		if err != nil {
			return err
		}
		nuevo := r.Config + ".nuevo"
		if err := os.WriteFile(nuevo, []byte(strings.ReplaceAll(string(b), "\n", "\r\n")), 0o600); err != nil {
			return err
		}
		if err := os.Rename(nuevo, r.Config); err != nil {
			return err
		}
	}
	if err := protege(r.Config, "FR", cuenta); err != nil {
		return err
	}
	if o.LeeEventos {
		if err := lectorDeEventos(cuenta, true); err != nil {
			return err
		}
	}
	if o.Puerto != "" {
		s.cierraPuerto()
		if err := orden("netsh.exe", "advfirewall", "firewall", "add", "rule", "name="+s.Titulo, "dir=in", "action=allow",
			"protocol=TCP", "localport="+o.Puerto, "program="+r.Programa, "profile=private,domain"); err != nil {
			return err
		}
	}
	return s.apunta()
}

func (s Servicio) cierraPuerto() {
	orden("netsh.exe", "advfirewall", "firewall", "delete", "rule", "name="+s.Titulo) // falla si no la hay
}

// apunta lo anade a «Aplicaciones instaladas»
func (s Servicio) apunta() error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, claveDesinstalar+s.nombre(), registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	p := s.Rutas().Programa
	for n, v := range map[string]string{"DisplayName": s.Titulo, "DisplayVersion": Version, "Publisher": "Gravity SOC", "InstallLocation": filepath.Dir(p),
		"UninstallString": `"` + p + `" desinstalar`} {
		if err := k.SetStringValue(n, v); err != nil {
			return err
		}
	}
	return errors.Join(k.SetDWordValue("NoModify", 1), k.SetDWordValue("NoRepair", 1))
}

func (s Servicio) espera(quiero svc.State, limite time.Duration) (bool, error) {
	x, err := s.abre(windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false, err
	}
	defer x.Close()
	for fin := time.Now().Add(limite); ; time.Sleep(200 * time.Millisecond) {
		q, err := x.Query()
		if err != nil {
			return false, err
		}
		if q.State == quiero {
			return true, nil
		}
		if time.Now().After(fin) {
			return false, nil
		}
	}
}

// Arrancar lo pone en marcha. Con cada encendido arranca solo.
func (s Servicio) Arrancar() error {
	x, err := s.abre(windows.SERVICE_START | windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	defer x.Close()
	if err := x.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	ok, err := s.espera(svc.Running, 30*time.Second)
	if err != nil {
		return err
	}
	time.Sleep(1500 * time.Millisecond)
	if !ok || s.Estado() != "en marcha" {
		return fmt.Errorf("el servicio no se mantiene en marcha. Mira %s", s.ComoVerRegistro())
	}
	return nil
}

// Parar lo detiene y espera a que termine. Windows da el servicio por parado un
// poco antes de que se cierre su proceso, y hasta entonces no suelta el fichero.
func (s Servicio) Parar() error {
	x, err := s.abre(windows.SERVICE_STOP | windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	defer x.Close()
	var proceso windows.Handle
	if q, err := x.Query(); err == nil && q.ProcessId != 0 {
		if h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, q.ProcessId); err == nil {
			proceso = h
			defer windows.CloseHandle(h)
		}
	}
	if _, err := x.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return err
	}
	ok, err := s.espera(svc.Stopped, 30*time.Second)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("el servicio no se ha parado en 30 segundos")
	}
	if proceso != 0 {
		windows.WaitForSingleObject(proceso, 15000)
	}
	return nil
}

// Desinstalar quita el servicio y el programa. Los datos y la configuracion,
// solo si se pide.
func (s Servicio) Desinstalar(borrarDatos bool) error {
	if !Admin() {
		return ErrSinPermiso
	}
	r := s.Rutas()
	var err error
	if s.Instalado() {
		if cuenta, _, _, e := windows.LookupSID("", s.cuenta()); e == nil {
			err = lectorDeEventos(cuenta, false)
		}
		if e := s.Parar(); e != nil {
			return errors.Join(err, e)
		}
		x, e := s.abre(windows.DELETE)
		if e != nil {
			return errors.Join(err, e)
		}
		e = x.Delete()
		x.Close()
		if e != nil {
			return errors.Join(err, e)
		}
	}
	s.cierraPuerto()
	if e := registry.DeleteKey(registry.LOCAL_MACHINE, claveDesinstalar+s.nombre()); e != nil && !errors.Is(e, registry.ErrNotExist) {
		err = errors.Join(err, e)
	}
	err = errors.Join(err, quitaPrograma(r.Programa, s.SoyElInstalado()))
	if borrarDatos {
		err = errors.Join(err, quita(r.Config), os.RemoveAll(r.Datos))
		os.Remove(raiz()) // solo si queda vacia: puede estar el otro programa
	}
	return err
}

// quitaPrograma borra el ejecutable y su carpeta. Un programa no puede borrarse
// a si mismo mientras corre: entonces lo hace Windows en el proximo encendido.
func quitaPrograma(ruta string, soyYo bool) error {
	err := quita(ruta)
	// Un antivirus puede retenerlo unos segundos
	for i := 0; err != nil && !soyYo && i < 50; i++ {
		time.Sleep(200 * time.Millisecond)
		err = quita(ruta)
	}
	if err != nil {
		for _, x := range []string{ruta, filepath.Dir(ruta)} {
			p, e := windows.UTF16PtrFromString(x)
			if e != nil {
				return e
			}
			if e := windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT); e != nil {
				return errors.Join(err, e)
			}
		}
		fmt.Printf("%s se borrará al reiniciar Windows.\n", ruta)
		return nil
	}
	os.Remove(filepath.Dir(ruta)) // solo si queda vacia
	return nil
}

func quita(ruta string) error {
	if err := os.Remove(ruta); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// ComoVerRegistro dice donde mirar que esta haciendo
func (s Servicio) ComoVerRegistro() string { return filepath.Join(s.Rutas().Datos, "registro.log") }

// PuedeLeer no se usa en Windows: el agente lee Sysmon por su grupo
func (s Servicio) PuedeLeer(string) (string, bool) { return "", true }
