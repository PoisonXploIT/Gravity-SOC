#!/bin/bash
# Instala, usa, actualiza y quita Gravity con systemd de verdad.
# SOLO en una maquina desechable: borra lo que haya de Gravity al terminar.
# Uso: sudo instalador-linux.sh CARPETA_CON_LOS_PROGRAMAS
set -u
[ "$(id -u)" = 0 ] && [ -n "${GRAVITY_MAQUINA_DESECHABLE:-}" ] || { echo "Hace falta root y GRAVITY_MAQUINA_DESECHABLE=1"; exit 2; }
unset GRAVITY_MAQUINA_DESECHABLE
cd "$1" || exit 2
S=/usr/local/bin/gravity-server; A=/usr/local/bin/gravity-agent; mal=0; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
va() { if [ "$2" = 0 ]; then echo "OK    $1"; else echo "FALLO $1"; mal=$((mal + 1)); [ -f "$T/s" ] && sed 's/^/      /' "$T/s"; fi; }
es() { [ "$2" = "$3" ]; va "$1${4:+ ($2)}" $?; }
corre() { "$@" > "$T/s" 2>&1; }
limpio() { ! ls /etc/gravity-soc /var/lib/gravity-soc $S $A /etc/systemd/system/gravity-* > /dev/null 2>&1 && ! getent passwd gravity-servidor gravity-agente > /dev/null && ! getent group gravity-servidor gravity-agente > /dev/null; }
limpio || { echo "Aqui ya hay algo de Gravity"; exit 2; }
cp ./gravity-server $S; GRAVITY_PORT=127.0.0.1:18999 GRAVITY_LISTAS=off GRAVITY_DB_PATH=$T/suelta.db timeout 3 $S > "$T/s" 2>&1; grep -q '18999' "$T/s"; va "copiado a mano en su sitio, sin instalar, tambien arranca" $?; rm -f $S

echo "== Lo que no debe instalarse"
corre ./gravity-server instalar --si --modo enpresa; es "un modo mal escrito" $? 1
python3 -m http.server 8443 --bind 127.0.0.1 > /dev/null 2>&1 & O=$!; sleep 1
corre ./gravity-server instalar --si; es "un puerto ocupado" $? 1; kill $O; wait $O 2> /dev/null
printf 'GRAVITY_SERVER_URL=http://192.0.2.1:8443/api/v1/events\nGRAVITY_API_KEY=x\n' | corre ./gravity-agent instalar --si; es "un agente sin cifrar por la red" $? 1
runuser -u nobody -- ./gravity-server instalar --si > "$T/s" 2>&1; es "sin ser root" $? 1
mkdir -p /var/lib/gravity-soc/servidor; echo suyo > /var/lib/gravity-soc/servidor/cosa
corre ./gravity-server instalar --si; es "sobre datos sin configuracion" $? 1; [ -s /var/lib/gravity-soc/servidor/cosa ]; va "y no los toca" $?; rm -r /var/lib/gravity-soc
limpio; va "no queda nada de los intentos" $?

echo "== Servidor para la red, con preguntas"
printf '1\n2\nana\nn\n' | corre ./gravity-server instalar; va "se instala" $?
clave=$(sed -n 's/^  Contraseña *\([^ ]*\).*/\1/p' "$T/s")
es "corre con su cuenta" "$(systemctl show gravity-servidor -p User --value)" gravity-servidor
es "arrancara al encender" "$(systemctl is-enabled gravity-servidor)" enabled
es "la carpeta de datos es privada" "$(stat -c '%U %a' /var/lib/gravity-soc/servidor)" "gravity-servidor 700"
es "la clave del certificado, tambien" "$(stat -c '%U %a' /var/lib/gravity-soc/servidor/gravity-tls/clave.pem)" "gravity-servidor 600"
runuser -u nobody -- $S clave lista > "$T/s" 2>&1; es "otro usuario no puede dar ordenes" $? 1
U=https://127.0.0.1:8443/api/v1
es "se entra con el usuario creado" "$(curl -sk -o /dev/null -w '%{http_code}' -H 'X-Gravity: 1' -H 'Content-Type: application/json' -d "{\"usuario\":\"ana\",\"contrasena\":\"$clave\"}" $U/ui/entrar)" 200
corre $S clave lista; va "las ordenes con sudo funcionan" $?
es "y no dejan ficheros de root" "$(find /var/lib/gravity-soc/servidor -user root | wc -l)" 0

echo "== Agente"
mkdir -p /var/log/pihole; useradd -r registro-prueba 2> /dev/null; : > /var/log/pihole/pihole.log; chown -R root:registro-prueba /var/log/pihole; chmod 750 /var/log/pihole; chmod 640 /var/log/pihole/pihole.log
h=$($S huella 2> /dev/null); k=$($S clave crear agente pi-prueba 2> /dev/null); l=$($S clave crear lectura panel 2> /dev/null)
datos() { printf 'GRAVITY_SERVER_URL=%s/events\nGRAVITY_SERVER_FINGERPRINT=%s\nGRAVITY_API_KEY=%s\n\n' $U "$1" "$2"; }
datos "$h" mala | corre ./gravity-agent instalar --si; es "con una clave mala no se instala" $? 1
datos "sha256:$(printf '0%.0s' {1..64})" "$k" | corre ./gravity-agent instalar --si; es "ni con otra huella" $? 1
[ ! -e $A ]; va "y no deja nada" $?
datos "$h" "$k" | corre ./gravity-agent instalar --si; va "se instala" $?
es "lee el registro solo por su grupo" "$(systemctl show gravity-agente -p SupplementaryGroups --value)" registro-prueba
llegan() { curl -sk -H "X-API-Key: $l" "$U/events/recent?limit=500" | grep -o "$1" | sort -u | wc -l; }
espera() { for _ in $(seq 40); do [ "$(llegan "$1")" = "$2" ] && return 0; sleep .5; done; return 1; }
echo 'Jan  1 10:00:00 dnsmasq[1]: query[A] uno.invalid from 192.0.2.10' >> /var/log/pihole/pihole.log
espera uno.invalid 1; va "una consulta DNS llega al servidor" $?

echo "== Se recupera solo"
for s in servidor agente; do systemctl kill -s KILL gravity-$s; done; sleep 1
echo 'Jan  1 10:00:00 dnsmasq[1]: query[A] perdible.invalid from 192.0.2.10' >> /var/log/pihole/pihole.log
sleep 9; es "vuelven tras caerse" "$(systemctl is-active gravity-servidor gravity-agente | tr '\n' ' ')" "active active "
echo 'Jan  1 10:00:00 dnsmasq[1]: query[A] dos.invalid from 192.0.2.10' >> /var/log/pihole/pihole.log
espera dos.invalid 1; va "y siguen enviando" $?

echo "== Actualizar"
antes=$(sha256sum /etc/gravity-soc/*.env); corre ./gravity-server instalar --si; va "el servidor" $?
corre ./gravity-agent instalar --si < /dev/null; va "el agente" $?
es "conserva la configuracion" "$(sha256sum /etc/gravity-soc/*.env)" "$antes"
espera uno.invalid 1; va "y los datos" $?

echo "== Quitar"
corre $S desinstalar --si; va "el servidor, sin borrar datos" $?
[ ! -e $S ] && [ ! -e /etc/systemd/system/gravity-servidor.service ] && [ -s /var/lib/gravity-soc/servidor/gravity-soc.db ]; va "quedan los datos y nada mas" $?
corre ./gravity-server instalar --si; va "al volver a instalar los usa" $?
espera uno.invalid 1; va "y siguen ahi" $?
corre $A desinstalar --si; corre ./gravity-agent instalar --si < /dev/null; va "el agente tambien se puede quitar y volver a poner" $?
es "y recupera su permiso de lectura" "$(systemctl show gravity-agente -p SupplementaryGroups --value)" registro-prueba
corre $A desinstalar --si --borrar-datos; va "el agente, con sus datos" $?
corre $S desinstalar --si --borrar-datos; va "el servidor, con los suyos" $?
limpio; va "no queda nada" $?
printf '1\n1\nana\ns\n' | corre ./gravity-server instalar; va "los dos a la vez, solo para este equipo" $?
es "quedan en marcha" "$(systemctl is-active gravity-servidor gravity-agente | tr '\n' ' ')" "active active "; grep -q 'http://127.0.0.1:8443' "$T/s"; va "sin certificado, porque no sale del equipo" $?
corre $A desinstalar --si --borrar-datos; corre $S desinstalar --si --borrar-datos; limpio; va "y tampoco queda nada" $?
rm -rf /var/log/pihole; userdel registro-prueba 2> /dev/null
echo "RESULTADO: $([ $mal = 0 ] && echo TODO BIEN || echo "$mal FALLOS")"; [ $mal = 0 ]
