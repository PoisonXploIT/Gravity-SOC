.PHONY: all paquetes pruebas clean

# Servidor y agente para este equipo, en bin/
all:
	cd gravity-soc-server && CGO_ENABLED=0 go build -o ../bin/ .
	cd gravity-soc-agent && CGO_ENABLED=0 go build -o ../bin/ .

# Paquetes con instalador para Windows, Linux y Raspberry Pi, en dist/
#   make paquetes VERSION=3.0.0
paquetes:
	cd gravity-soc-comun && go run ./empaquetar -version $(VERSION)

pruebas:
	for m in comun agent server; do (cd gravity-soc-$$m && go vet ./... && go test ./...) || exit 1; done

clean:
	rm -rf bin dist
