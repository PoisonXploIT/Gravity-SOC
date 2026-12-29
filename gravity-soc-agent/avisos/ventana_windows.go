package main

import (
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	winmm    = windows.NewLazySystemDLL("winmm.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	comctl32 = windows.NewLazyDLL("comctl32.dll") // la version 6 la elige el manifiesto

	pRegisterClassEx  = user32.NewProc("RegisterClassExW")
	pCreateWindowEx   = user32.NewProc("CreateWindowExW")
	pDefWindowProc    = user32.NewProc("DefWindowProcW")
	pDestroyWindow    = user32.NewProc("DestroyWindow")
	pPostQuit         = user32.NewProc("PostQuitMessage")
	pGetMessage       = user32.NewProc("GetMessageW")
	pTranslateMessage = user32.NewProc("TranslateMessage")
	pDispatchMessage  = user32.NewProc("DispatchMessageW")
	pSendMessage      = user32.NewProc("SendMessageW")
	pPostMessage      = user32.NewProc("PostMessageW")
	pFindWindow       = user32.NewProc("FindWindowW")
	pLoadIcon         = user32.NewProc("LoadIconW")
	pRegisterMessage  = user32.NewProc("RegisterWindowMessageW")
	pCreateMenu       = user32.NewProc("CreatePopupMenu")
	pAppendMenu       = user32.NewProc("AppendMenuW")
	pTrackMenu        = user32.NewProc("TrackPopupMenu")
	pDestroyMenu      = user32.NewProc("DestroyMenu")
	pGetCursorPos     = user32.NewProc("GetCursorPos")
	pSetForeground    = user32.NewProc("SetForegroundWindow")
	pSetWindowPos     = user32.NewProc("SetWindowPos")
	pMessageBox       = user32.NewProc("MessageBoxW")
	pOpenClipboard    = user32.NewProc("OpenClipboard")
	pCloseClipboard   = user32.NewProc("CloseClipboard")
	pGetClipboard     = user32.NewProc("GetClipboardData")
	pEmptyClipboard   = user32.NewProc("EmptyClipboard")
	pGlobalLock       = kernel32.NewProc("GlobalLock")
	pGlobalUnlock     = kernel32.NewProc("GlobalUnlock")
	pGlobalSize       = kernel32.NewProc("GlobalSize")
	pRtlMoveMemory    = kernel32.NewProc("RtlMoveMemory")
	pNotifyIcon       = shell32.NewProc("Shell_NotifyIconW")
	pPlaySound        = winmm.NewProc("PlaySoundW")
	pTaskDialog       = comctl32.NewProc("TaskDialogIndirect")
)

func u16(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }

/* ---------- sonido ---------- */

var sonido = alarma() // tiene que seguir en memoria mientras suena

func suena() {
	const enMemoria, sinEsperar, sinDefecto = 4, 1, 2
	pPlaySound.Call(uintptr(unsafe.Pointer(&sonido[0])), 0, enMemoria|sinEsperar|sinDefecto)
}

func calla() { pPlaySound.Call(0, 0, 0) }

/* ---------- ventanas con botones ---------- */

type boton struct {
	id    int32
	texto string
}

// ventana es un cuadro siempre visible, con sus botones
type ventana struct {
	titular, detalle string
	aviso            bool // con icono de advertencia
	botones          []boton
	sonar            bool                      // repite el sonido el primer minuto
	cierra           func() bool               // si devuelve true, la ventana se cierra sola
	otra             atomic.Pointer[[2]string] // texto nuevo, sin cerrarla
	ultimoTono       time.Time
	abierta          time.Time
}

var (
	ventanasMu sync.Mutex
	ventanas   = map[uintptr]*ventana{}
	siguiente  uintptr
	respuesta  = windows.NewCallback(func(hwnd, mensaje, w, l, dato uintptr) uintptr {
		const creada, reloj, pulsar = 0, 4, 0x400 + 102 // TDN_CREATED, TDN_TIMER, TDM_CLICK_BUTTON
		ventanasMu.Lock()
		v := ventanas[dato]
		ventanasMu.Unlock()
		if v == nil {
			return 0
		}
		switch mensaje {
		case creada:
			const encima, sinMover, sinTamano, ensena = ^uintptr(0), 2, 1, 0x40
			pSetWindowPos.Call(hwnd, encima, 0, 0, 0, 0, sinMover|sinTamano|ensena)
			pSetForeground.Call(hwnd)
			v.abierta = time.Now()
		case reloj:
			if t := v.otra.Swap(nil); t != nil { // ha cambiado con la ventana abierta: vuelve a sonar
				const ponTexto, detalle, titular = 0x400 + 108, 0, 3 // TDM_SET_ELEMENT_TEXT
				a, b := u16(t[0]), u16(t[1])
				pSendMessage.Call(hwnd, ponTexto, titular, uintptr(unsafe.Pointer(a)))
				pSendMessage.Call(hwnd, ponTexto, detalle, uintptr(unsafe.Pointer(b)))
				v.abierta, v.ultimoTono = time.Now(), time.Time{}
			}
			if v.sonar && time.Since(v.ultimoTono) >= 8*time.Second && time.Since(v.abierta) < time.Minute {
				v.ultimoTono = time.Now()
				suena()
			}
			if v.cierra != nil && v.cierra() {
				pPostMessage.Call(hwnd, pulsar, 2, 0)
			}
		}
		return 0
	})
)

// ensena muestra la ventana y devuelve el boton pulsado; 2 si se cierra
func (v *ventana) ensena() int32 {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer calla()
	if pulsado, err := v.conBotones(); err == nil {
		return pulsado
	}
	// Sin esa ventana, la de toda la vida: Aceptar es el primer boton
	if v.sonar {
		suena()
	}
	const aceptarCancelar, encima, delante, advertencia = 1, 0x40000, 0x10000, 0x30
	r, _, _ := pMessageBox.Call(0, uintptr(unsafe.Pointer(u16(v.titular+"\n\n"+v.detalle+"\n\nAceptar: "+v.botones[0].texto))), uintptr(unsafe.Pointer(u16("Gravity SOC"))), aceptarCancelar|encima|delante|advertencia)
	if r == 1 {
		return v.botones[0].id
	}
	return 2
}

func (v *ventana) conBotones() (int32, error) {
	if err := pTaskDialog.Find(); err != nil {
		return 0, err
	}
	ventanasMu.Lock()
	siguiente++
	yo := siguiente
	ventanas[yo] = v
	ventanasMu.Unlock()
	defer func() { ventanasMu.Lock(); delete(ventanas, yo); ventanasMu.Unlock() }()

	// TASKDIALOGCONFIG va sin huecos entre campos: se escribe byte a byte
	titulo, titular, detalle := u16("Gravity SOC"), u16(v.titular), u16(v.detalle)
	var textos []*uint16
	bot := make([]byte, 0, 12*len(v.botones))
	for _, b := range v.botones {
		t := u16(b.texto)
		textos = append(textos, t)
		bot = binary.LittleEndian.AppendUint32(bot, uint32(b.id))
		bot = binary.LittleEndian.AppendUint64(bot, uint64(uintptr(unsafe.Pointer(t))))
	}
	const cerrable, conReloj, enlaces = 0x8, 0x800, 0x10 // TDF_ALLOW_DIALOG_CANCELLATION, TDF_CALLBACK_TIMER, TDF_USE_COMMAND_LINKS
	icono := uint64(0xFFFD)                              // TD_INFORMATION_ICON
	if v.aviso {
		icono = 0xFFFF // TD_WARNING_ICON
	}
	c := make([]byte, 160)
	p32 := func(donde int, x uint32) { binary.LittleEndian.PutUint32(c[donde:], x) }
	p64 := func(donde int, x uint64) { binary.LittleEndian.PutUint64(c[donde:], x) }
	p32(0, 160)
	p32(20, cerrable|conReloj|enlaces)
	p64(28, uint64(uintptr(unsafe.Pointer(titulo))))
	p64(36, icono)
	p64(44, uint64(uintptr(unsafe.Pointer(titular))))
	p64(52, uint64(uintptr(unsafe.Pointer(detalle))))
	p32(60, uint32(len(v.botones)))
	p64(64, uint64(uintptr(unsafe.Pointer(&bot[0]))))
	p32(72, uint32(v.botones[0].id))
	p64(140, uint64(respuesta))
	p64(148, uint64(yo))
	p32(156, 260) // ancho, en unidades de ventana
	var pulsado int32
	hr, _, _ := pTaskDialog.Call(uintptr(unsafe.Pointer(&c[0])), uintptr(unsafe.Pointer(&pulsado)), 0, 0)
	runtime.KeepAlive(titulo)
	runtime.KeepAlive(titular)
	runtime.KeepAlive(detalle)
	runtime.KeepAlive(textos)
	runtime.KeepAlive(bot)
	if int32(hr) < 0 {
		return 0, fmt.Errorf("TaskDialogIndirect: %#x", uint32(hr))
	}
	return pulsado, nil
}

func dice(titular, detalle string) {
	(&ventana{titular: titular, detalle: detalle, botones: []boton{{2, "Cerrar"}}}).ensena()
}

/* ---------- portapapeles ---------- */

func portapapeles() string {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if r, _, _ := pOpenClipboard.Call(0); r == 0 {
		return ""
	}
	defer pCloseClipboard.Call()
	const textoUnicode = 13
	h, _, _ := pGetClipboard.Call(textoUnicode)
	if h == 0 {
		return ""
	}
	p, _, _ := pGlobalLock.Call(h)
	if p == 0 {
		return ""
	}
	defer pGlobalUnlock.Call(h)
	n, _, _ := pGlobalSize.Call(h)
	if n < 2 || n > 1<<16 {
		return ""
	}
	b := make([]uint16, n/2)
	pRtlMoveMemory.Call(uintptr(unsafe.Pointer(&b[0])), p, uintptr(len(b)*2))
	return windows.UTF16ToString(b)
}

// vaciaPortapapeles quita la clave de donde cualquiera podria pegarla
func vaciaPortapapeles() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if r, _, _ := pOpenClipboard.Call(0); r != 0 {
		pEmptyClipboard.Call()
		pCloseClipboard.Call()
	}
}

/* ---------- icono junto al reloj ---------- */

const (
	clase       = "GravitySOCAvisos"
	msgIcono    = 0x8001 // WM_APP + 1
	msgCerrar   = 0x0010 // WM_CLOSE
	msgDestruir = 0x0002 // WM_DESTROY
)

type claseVentana struct {
	tam, estilo                     uint32
	proc                            uintptr
	extraClase, extraVentana        int32
	instancia, icono, cursor, fondo uintptr
	menu, nombre                    *uint16
	iconoPequeno                    uintptr
}

type datosIcono struct {
	tam          uint32
	hwnd         uintptr
	id, que      uint32
	mensaje      uint32
	icono        uintptr
	pista        [128]uint16
	estado, masc uint32
	texto        [256]uint16
	version      uint32
	titulo       [64]uint16
	tipo         uint32
	guid         windows.GUID
	iconoMensaje uintptr
}

func escribe(destino []uint16, s string) {
	u := utf16.Encode([]rune(s))
	n := copy(destino[:len(destino)-1], u)
	clear(destino[n:])
}

// bandeja es el icono junto al reloj, con su menu
type bandeja struct {
	hwnd   uintptr
	icono  uintptr
	creado uint32 // mensaje de Windows cuando se reinicia el escritorio
	pista  atomic.Value
	menu   func() []boton // id 0: separador
	elige  func(int32)
	pulsa  func()
}

func (b *bandeja) manda(orden uintptr, d *datosIcono) bool {
	d.tam, d.hwnd, d.id = uint32(unsafe.Sizeof(*d)), b.hwnd, 1
	r, _, _ := pNotifyIcon.Call(orden, uintptr(unsafe.Pointer(d)))
	return r != 0
}

func (b *bandeja) pon() {
	const anade, conMensaje, conIcono, conPista = 0, 1, 2, 4
	d := datosIcono{que: conMensaje | conIcono | conPista, mensaje: msgIcono, icono: b.icono}
	escribe(d.pista[:], b.pista.Load().(string))
	// Al iniciar sesion el escritorio puede tardar en estar listo
	for i := 0; i < 30 && !b.manda(anade, &d); i++ {
		time.Sleep(time.Second)
	}
}

// cuenta cambia lo que se lee al pasar el raton por encima
func (b *bandeja) cuenta(s string) {
	if b.pista.Swap(s) == s {
		return
	}
	const cambia, conPista = 1, 4
	d := datosIcono{que: conPista}
	escribe(d.pista[:], s)
	b.manda(cambia, &d)
}

// anuncia saca un mensaje de Windows, que queda en el centro de notificaciones
func (b *bandeja) anuncia(s string) {
	const cambia, conTexto, advertencia = 1, 0x10, 2
	d := datosIcono{que: conTexto, tipo: advertencia}
	escribe(d.titulo[:], "Gravity SOC")
	escribe(d.texto[:], s)
	b.manda(cambia, &d)
}

func (b *bandeja) despliega() {
	const separador, abajo, devuelve = 0x800, 0x20, 0x100
	m, _, _ := pCreateMenu.Call()
	defer pDestroyMenu.Call(m)
	for _, x := range b.menu() {
		if x.id == 0 {
			pAppendMenu.Call(m, separador, 0, 0)
		} else {
			pAppendMenu.Call(m, 0, uintptr(x.id), uintptr(unsafe.Pointer(u16(x.texto))))
		}
	}
	var punto struct{ x, y int32 }
	pGetCursorPos.Call(uintptr(unsafe.Pointer(&punto)))
	pSetForeground.Call(b.hwnd) // si no, el menu no se cierra al pulsar fuera
	r, _, _ := pTrackMenu.Call(m, abajo|devuelve, uintptr(punto.x), uintptr(punto.y), 0, b.hwnd, 0)
	if r != 0 {
		go b.elige(int32(r))
	}
}

func icono() uintptr {
	var yo windows.Handle
	windows.GetModuleHandleEx(0, nil, &yo)
	h, _, _ := pLoadIcon.Call(uintptr(yo), 1) // el del programa
	if h == 0 {
		h, _, _ = pLoadIcon.Call(0, 32512)
	}
	return h
}

// atiende crea el icono y no vuelve hasta que se cierra el programa
func (b *bandeja) atiende(listo func()) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var yo windows.Handle
	windows.GetModuleHandleEx(0, nil, &yo)
	b.icono = icono()
	r, _, _ := pRegisterMessage.Call(uintptr(unsafe.Pointer(u16("TaskbarCreated"))))
	b.creado = uint32(r)
	c := claseVentana{nombre: u16(clase), instancia: uintptr(yo), proc: windows.NewCallback(func(hwnd, m, w, l uintptr) uintptr {
		const izquierdo, derecho, pulsado = 0x202, 0x205, 0x405 // WM_LBUTTONUP, WM_RBUTTONUP, NIN_BALLOONUSERCLICK
		switch {
		case m == msgIcono && l&0xffff == derecho:
			b.despliega()
		case m == msgIcono && (l&0xffff == izquierdo || l&0xffff == pulsado):
			go b.pulsa()
		case m == msgDestruir:
			const quita = 2
			b.manda(quita, &datosIcono{})
			pPostQuit.Call(0)
		case m == uintptr(b.creado) && b.creado != 0:
			b.pon()
		default:
			r, _, _ := pDefWindowProc.Call(hwnd, m, w, l)
			return r
		}
		return 0
	})}
	c.tam = uint32(unsafe.Sizeof(c))
	if r, _, err := pRegisterClassEx.Call(uintptr(unsafe.Pointer(&c))); r == 0 {
		return fmt.Errorf("registrando la ventana: %w", err)
	}
	h, _, err := pCreateWindowEx.Call(0, uintptr(unsafe.Pointer(u16(clase))), uintptr(unsafe.Pointer(u16("Gravity SOC"))), 0, 0, 0, 0, 0, 0, 0, uintptr(yo), 0)
	if h == 0 {
		return fmt.Errorf("creando la ventana: %w", err)
	}
	b.hwnd = h
	b.pon()
	go listo()
	var m [8]uintptr // MSG
	for {
		r, _, err := pGetMessage.Call(uintptr(unsafe.Pointer(&m[0])), 0, 0, 0)
		if int32(r) == 0 {
			return nil
		}
		if int32(r) == -1 {
			return fmt.Errorf("esperando mensajes: %w", err)
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&m[0])))
		pDispatchMessage.Call(uintptr(unsafe.Pointer(&m[0])))
	}
}

func (b *bandeja) cierra() { pPostMessage.Call(b.hwnd, msgCerrar, 0, 0) }

// enMarcha busca otro gravity-avisos de esta sesion
func enMarcha() uintptr {
	h, _, _ := pFindWindow.Call(uintptr(unsafe.Pointer(u16(clase))), 0)
	return h
}

// paraElOtro cierra el que este en marcha, para poder cambiarlo
func paraElOtro() error {
	for i := 0; i < 50; i++ {
		h := enMarcha()
		if h == 0 {
			time.Sleep(300 * time.Millisecond) // que suelte su fichero
			return nil
		}
		if i%10 == 0 {
			pPostMessage.Call(h, msgCerrar, 0, 0)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("no se ha podido cerrar el programa de avisos que ya estaba en marcha")
}

func abre(url string) error {
	return windows.ShellExecute(0, u16("open"), u16(url), nil, nil, windows.SW_SHOWNORMAL)
}
