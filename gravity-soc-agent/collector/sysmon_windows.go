package collector

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"gravity-soc-agent/models"
)

const canal = "Microsoft-Windows-Sysmon/Operational"

// Con la ruta completa nadie puede colar otro wevtutil por el PATH, que con
// permisos de administrador seria grave.
var rutaWevtutil = filepath.Join(os.Getenv("SystemRoot"), "System32", "wevtutil.exe")

// Check comprueba que se puede leer el registro de Sysmon. Es lo unico que
// necesita el agente: ser administrador o estar en el grupo "Lectores del
// registro de eventos".
func Check(ctx context.Context) error {
	err := exec.CommandContext(ctx, rutaWevtutil, "qe", canal, "/c:1", "/rd:true", "/f:xml").Run()
	var salida *exec.ExitError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &salida) && salida.ExitCode() == 5:
		return errors.New("sin permiso para leer el registro de Sysmon: ejecuta el agente como administrador o anade su usuario al grupo Lectores del registro de eventos")
	case errors.As(err, &salida) && salida.ExitCode() == 15007:
		return errors.New("no existe el registro de Sysmon: hay que instalar Sysmon")
	}
	return fmt.Errorf("no se puede leer el registro de Sysmon: %w", err)
}

// StartSysmonCollector lee Sysmon con wevtutil cada 3 s. Se usa wevtutil y no
// EvtSubscribe para poder compilar sin CGO.
func StartSysmonCollector(ctx context.Context, dataDir, hostname string, emitir func([]models.Event) error) {
	log.Println("Sensor L1 (Windows) leyendo Sysmon")
	newColector(dataDir, hostname, wevtutil, emitir).run(ctx)
}

func wevtutil(ctx context.Context, desde uint64, n int, recientes bool) ([]byte, error) {
	args := []string{"qe", canal, "/f:xml", "/c:" + strconv.Itoa(n), "/rd:" + strconv.FormatBool(recientes),
		fmt.Sprintf("/q:*[System[(EventID=1 or EventID=3 or EventID=8 or EventID=11 or EventID=12 or EventID=13 or EventID=22 or EventID=6 or EventID=10 or EventID=19 or EventID=20 or EventID=21 or EventID=25) and (EventRecordID>%d)]]", desde)}
	// En Unicode no se pierden las letras con acento ni la ñ
	if out, err := exec.CommandContext(ctx, rutaWevtutil, append(args, "/uni:true")...).Output(); err == nil {
		return out, nil
	}
	return exec.CommandContext(ctx, rutaWevtutil, args...).Output()
}
