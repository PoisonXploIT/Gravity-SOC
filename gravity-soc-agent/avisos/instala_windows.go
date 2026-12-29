package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// sitios que usa, todos de quien lo instala: no hace falta administrador
type sitios struct{ programa, ajustes, escritorio, arranque string }

func rutas() (s sitios, err error) {
	carpeta := func(id *windows.KNOWNFOLDERID) string {
		r, e := windows.KnownFolderPath(id, windows.KF_FLAG_DEFAULT)
		err = errors.Join(err, e)
		return r
	}
	local := carpeta(windows.FOLDERID_LocalAppData)
	return sitios{
		programa:   filepath.Join(local, "Programs", "Gravity SOC", "gravity-avisos.exe"),
		ajustes:    filepath.Join(local, "Gravity SOC", "avisos.json"),
		escritorio: filepath.Join(carpeta(windows.FOLDERID_Desktop), "Gravity SOC.lnk"),
		arranque:   filepath.Join(carpeta(windows.FOLDERID_Startup), "Gravity SOC avisos.lnk"),
	}, err
}

/* ---------- ajustes ---------- */

type guardado struct {
	ajustes
	Cifrada []byte `json:"clave_cifrada"` // con DPAPI: solo la abre este usuario en este equipo
}

func trozo(b []byte) *windows.DataBlob {
	return &windows.DataBlob{Size: uint32(len(b)), Data: unsafe.SliceData(b)}
}

func suelta(d *windows.DataBlob) []byte {
	b := append([]byte(nil), unsafe.Slice(d.Data, d.Size)...)
	windows.LocalFree(windows.Handle(unsafe.Pointer(d.Data)))
	return b
}

func (s sitios) lee() (ajustes, error) {
	b, err := os.ReadFile(s.ajustes)
	if err != nil {
		return ajustes{}, err
	}
	var g guardado
	if err := json.Unmarshal(b, &g); err != nil || len(g.Cifrada) == 0 {
		return ajustes{}, errors.New("los ajustes guardados están dañados")
	}
	var claro windows.DataBlob
	if err := windows.CryptUnprotectData(trozo(g.Cifrada), nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &claro); err != nil {
		return ajustes{}, fmt.Errorf("no se puede abrir la clave guardada: %w", err)
	}
	g.Clave = string(suelta(&claro))
	return g.ajustes, nil
}

func (s sitios) guarda(a ajustes) error {
	var cifrada windows.DataBlob
	if err := windows.CryptProtectData(trozo([]byte(a.Clave)), nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &cifrada); err != nil {
		return err
	}
	b, err := json.MarshalIndent(guardado{a, suelta(&cifrada)}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.ajustes), 0o700); err != nil {
		return err
	}
	return os.WriteFile(s.ajustes, b, 0o600)
}

/* ---------- programa y accesos directos ---------- */

func (s sitios) instalado(yo string) bool { return strings.EqualFold(filepath.Clean(yo), s.programa) }

// copia pone este programa en su sitio
func (s sitios) copia(yo string) error {
	if s.instalado(yo) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.programa), 0o755); err != nil {
		return err
	}
	de, err := os.Open(yo)
	if err != nil {
		return err
	}
	defer de.Close()
	nuevo := s.programa + ".nuevo"
	a, err := os.Create(nuevo)
	if err != nil {
		return err
	}
	_, err = io.Copy(a, de)
	if err = errors.Join(err, a.Close()); err == nil {
		err = os.Rename(nuevo, s.programa)
	}
	return err
}

func (s sitios) accesos() error {
	return errors.Join(
		acceso(s.escritorio, s.programa, "", "Abre Gravity en el navegador"),
		acceso(s.arranque, s.programa, "inicio", "Avisa de las alertas de Gravity"))
}

// quita deshace la instalacion. El programa en marcha no se puede borrar a si
// mismo, asi que se queda en su carpeta, sin arrancar.
func (s sitios) quita() error {
	var err error
	for _, f := range []string{s.arranque, s.escritorio, s.ajustes} {
		if e := os.Remove(f); e != nil && !errors.Is(e, fs.ErrNotExist) {
			err = errors.Join(err, e)
		}
	}
	return err
}

type objeto struct{ tabla *[32]uintptr }

func (o *objeto) llama(n int, args ...uintptr) error {
	r, _, _ := syscall.SyscallN(o.tabla[n], append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)...)
	if int32(r) < 0 {
		return syscall.Errno(uint32(r))
	}
	return nil
}

// acceso crea un acceso directo de Windows, con el icono del programa
func acceso(ruta, programa, argumentos, descripcion string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err != nil && err != syscall.Errno(1) { // 1: ya lo estaba
		return err
	}
	defer windows.CoUninitialize()
	clase := windows.GUID{Data1: 0x00021401, Data4: [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
	enlaceW := windows.GUID{Data1: 0x000214f9, Data4: [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
	fichero := windows.GUID{Data1: 0x0000010b, Data4: [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
	var l, f *objeto
	crea := windows.NewLazySystemDLL("ole32.dll").NewProc("CoCreateInstance")
	if r, _, _ := crea.Call(uintptr(unsafe.Pointer(&clase)), 0, 1, uintptr(unsafe.Pointer(&enlaceW)), uintptr(unsafe.Pointer(&l))); int32(r) < 0 {
		return fmt.Errorf("creando el acceso directo: %w", syscall.Errno(uint32(r)))
	}
	defer l.llama(2) // Release
	txt := func(s string) uintptr { return uintptr(unsafe.Pointer(u16(s))) }
	err := errors.Join(
		l.llama(20, txt(programa)),
		l.llama(11, txt(argumentos)),
		l.llama(7, txt(descripcion)),
		l.llama(9, txt(filepath.Dir(programa))),
		l.llama(17, txt(programa), 0),
		l.llama(0, uintptr(unsafe.Pointer(&fichero)), uintptr(unsafe.Pointer(&f))))
	if err != nil || f == nil {
		return fmt.Errorf("creando el acceso directo: %w", errors.Join(err, errors.New("sin fichero")))
	}
	defer f.llama(2)
	if err := f.llama(6, txt(ruta), 1); err != nil { // Save
		return fmt.Errorf("guardando %s: %w", ruta, err)
	}
	return nil
}
