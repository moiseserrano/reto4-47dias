#!/usr/bin/env bash
# hunt-ioc.sh - Caza basica de indicadores de compromiso (Reto 4, Ubuntu 24.04)
# Detecta: T1136 (cuentas), T1053 (cron) y T1110 (fuerza bruta SSH).
# Solo lectura. Uso: sudo ./hunt-ioc.sh [-s "24 hours ago"] [-t 5] [-o archivo]
set -u

SINCE="24 hours ago"
UMBRAL=5
OUT=""

while getopts "s:t:o:" opt; do
  case "$opt" in
    s) SINCE="$OPTARG" ;;
    t) UMBRAL="$OPTARG" ;;
    o) OUT="$OPTARG" ;;
    *) echo "Uso: sudo $0 [-s desde] [-t umbral] [-o archivo]"; exit 1 ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "Ejecutar con sudo"
  exit 1
fi

# ausearch necesita fecha y hora por separado
if D=$(date -d "$SINCE" +%m/%d/%Y 2>/dev/null) && H=$(date -d "$SINCE" +%H:%M:%S 2>/dev/null); then
  TS=(-ts "$D" "$H")
else
  TS=(-ts today)
fi

# Resume eventos de auditd por clave, sin el ruido de auditctl
resumen_auditd() {
  ausearch -k "$1" -i "${TS[@]}" 2>/dev/null \
    | grep "type=SYSCALL" \
    | grep -vE "exe=(/usr)?/sbin/auditctl" \
    | sed -E 's/.*msg=audit\(([0-9\/]+ [0-9:]+)\.[0-9]+:[0-9]+\).*auid=([^ ]+).*exe=([^ ]+).*/\1 auid=\2 exe=\3/' \
    | sort -u
}

main() {
  echo "=== hunt-ioc.sh | $(hostname) | $(date '+%F %T') | desde: $SINCE | umbral: $UMBRAL ==="

  echo
  echo "--- [T1136] Cambios en cuentas y grupos (key=cuentas) ---"
  R=$(resumen_auditd cuentas)
  if [ -n "$R" ]; then echo "$R"; else echo "Sin eventos."; fi

  echo
  echo "--- [T1053] Cambios en cron (key=cron) ---"
  R=$(resumen_auditd cron)
  if [ -n "$R" ]; then echo "$R"; else echo "Sin eventos."; fi

  echo
  echo "--- [T1110] Fallos de SSH por origen (umbral: $UMBRAL) ---"
  FALLOS=$(journalctl -u ssh --since "$SINCE" --no-pager 2>/dev/null \
    | grep "Failed password" \
    | grep -oE "from [0-9a-fA-F.:]+" | awk '{print $2}' \
    | sort | uniq -c | sort -rn)
  if [ -z "$FALLOS" ]; then
    echo "Sin fallos de autenticacion."
  else
    echo "$FALLOS" | awk -v u="$UMBRAL" '{ if ($1 >= u) print "ALERTA: " $1 " fallos desde " $2; else print "info: " $1 " fallos desde " $2 }'
  fi

  echo
  echo "=== fin ==="
}

if [ -n "$OUT" ]; then
  main | tee "$OUT"
else
  main
fi
