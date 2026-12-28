package collector

import (
	"context"
	"fmt"
	"log"
	"os/exec"
	"strconv"

	"gravity-soc-agent/models"
)

const canal = "Microsoft-Windows-Sysmon/Operational"

// StartSysmonCollector lee Sysmon con wevtutil cada 3 s. Se usa wevtutil y no
// EvtSubscribe para poder compilar sin CGO.
func StartSysmonCollector(ctx context.Context, dataDir, hostname string, emitir func([]models.Event) error) {
	log.Println("Sensor L1 (Windows) leyendo Sysmon")
	newColector(dataDir, hostname, wevtutil, emitir).run(ctx)
}

func wevtutil(ctx context.Context, desde uint64, n int, recientes bool) ([]byte, error) {
	args := []string{"qe", canal, "/f:xml", "/c:" + strconv.Itoa(n), "/rd:" + strconv.FormatBool(recientes),
		fmt.Sprintf("/q:*[System[(EventID=1 or EventID=3 or EventID=8 or EventID=11 or EventID=12 or EventID=13 or EventID=22) and (EventRecordID>%d)]]", desde)}
	// En Unicode no se pierden las letras con acento ni la ñ
	if out, err := exec.CommandContext(ctx, "wevtutil", append(args, "/uni:true")...).Output(); err == nil {
		return out, nil
	}
	return exec.CommandContext(ctx, "wevtutil", args...).Output()
}
