# Sesiones Wi-Fi de laboratorio

`rogueAPAttack` prepara un AP de laboratorio con `hostapd` y `dnsmasq`. Configura
`ap_adapter`, `masq_interface`, `ssid` y `ap_channel` antes de ejecutarlo. Los dos
adaptadores deben ser distintos y estar dedicados al laboratorio. El comando valida
los valores y pide confirmación antes de cambiar el estado de la red.

Las configuraciones y el journal quedan en `{NETSPION_RESULTS_DIR}/Wifi/`. Los
servicios se lanzan mediante el supervisor normal: respetan `exec_mode`, generan logs
y aparecen en `check_processes`. Si un servicio no arranca o termina, el callback de
la sesión intenta detener sus demás tareas y restaurar su red.

Para captura, `monitor_mode` usa `airmon-ng start`. Configura después `adapter` con
el nombre monitor que indique la herramienta; `managed_mode` ejecuta `airmon-ng stop`
para ese adaptador. Los comandos de radio validan interfaz, MAC y canal. El prefijo
de captura queda dentro de `Wifi/` y `capfile` usa el sufijo real `-01.cap` de airodump.

## Restauración

- `stop_rogue_ap` detiene las tareas propias de la sesión del submenú actual.
- Salir del submenú Wi-Fi ejecuta la misma limpieza.
- Tras un fallo, cierre abrupto o reinicio de Netspion, abre `wifi_hacking` y ejecuta
  `restore_network`. También acepta un ID: `restore_network <SESSION_ID>`.
- Los journals `network-session-<SESSION_ID>.json` indican `active`, `restored` o
  `restore_failed`. No borres un journal pendiente antes de restaurar.

La sesión guarda el estado previo de `ip_forward`, el estado UP/DOWN y las direcciones
IPv4 de la interfaz. Añade `192.168.2.1/24` únicamente si no existía; no sustituye ni
vacía las direcciones anteriores. La restauración elimina esa dirección solo si la
sesión la añadió, devuelve el enlace a DOWN solo si lo levantó y restaura el valor
anterior de forwarding solo si lo cambió.

Cada regla de iptables lleva un comentario único `netspion:<SESSION_ID>`. Las reglas
se limitan a las interfaces del laboratorio y a `192.168.2.0/24`, salvo DHCP, que
necesita aceptar descubrimiento con origen `0.0.0.0` y se limita al adaptador del AP
y a los puertos cliente/servidor. La restauración elimina exactamente las reglas
registradas; nunca aplica un snapshot global ni reemplaza reglas de otras aplicaciones.

Los fallos de limpieza conservan el journal para poder reintentar. Si no se puede
comprobar la identidad de una tarea persistida, la sesión informa que necesita revisión
manual en lugar de señalar un PID incierto. Una sesión pendiente en el mismo directorio
impide iniciar otra hasta restaurarla. No coordines sesiones de distintas raíces de
resultados sobre las mismas interfaces; usa un namespace o VM dedicada por laboratorio.

En Kali, inicio, registro de tareas y restauración comparten el mismo bloqueo de archivo.
La restauración vuelve a leer el journal después de adquirirlo: un objeto antiguo de
la sesión A no puede deshacer el estado de una sesión B que comenzó tras restaurar A.

## Portal cautivo

El comando histórico `cpAttack` se conserva y delega la preparación a `Wifi.portal`.
El flujo anterior de `cp`, `sed`, permisos `777`, `tail` de contraseñas y terminación
global de servicios se eliminó del adaptador Wi-Fi. Si hay una sesión AP activa, el
portal añade su task ID a esa sesión y participa en su limpieza.

El portal utiliza POST y una lista argv fija para cowpatty (PHP >=7.4), no un
comando de shell. El candidato existe únicamente en un temporal privado fuera del
document root y se elimina tras verificarlo. No hay attempt.txt ni hit.txt. Un
acierto crea success.json con un booleano; no termina servicios globalmente.
El servicio se vincula solo a 192.168.2.1 y su PID/socket están en su propia carpeta.
Usa únicamente claves desechables del laboratorio: HTTP no cifra las peticiones.

La finalización normal/supervisada del portal limpia temporales interrumpidos. Tras
una interrupción abrupta, cleanup_portals elimina candidatos de sesiones sin tareas
activas ni de identidad desconocida. No borres temporales manualmente durante una
verificación en curso. La limpieza no convierte la eliminación en borrado seguro
del soporte físico (SSD/snapshots siguen siendo un asunto del entorno del laboratorio).

## Verificación

`tests/test_wifi.py` usa un modelo de interfaces, direcciones e iptables en memoria.
Prueba fallos después de cada mutación, restauración tras reiniciar el objeto, reintentos,
reglas ajenas, tareas ajenas y preservación del estado previo. No inicia ningún AP ni
ejecuta comandos de red reales. Las pruebas manuales de `hostapd`, `dnsmasq` y permisos
de kernel siguen requiriendo Kali con adaptadores de laboratorio.
