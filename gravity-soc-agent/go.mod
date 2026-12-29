module gravity-soc-agent

go 1.22

replace gravity-soc-comun => ../gravity-soc-comun

require (
	github.com/nxadm/tail v1.4.11
	gravity-soc-comun v0.0.0
)

require (
	github.com/fsnotify/fsnotify v1.6.0 // indirect
	golang.org/x/sys v0.28.0 // indirect
	gopkg.in/tomb.v1 v1.0.0-20141024135613-dd632973f1e7 // indirect
)
