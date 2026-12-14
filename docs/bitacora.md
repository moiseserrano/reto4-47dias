# Bitácora - Reto 4 “47 Días en Silencio” (Silver Suns)

| Fecha | Integrante | Actividad | Resultado / evidencia |
|---|---|---|---|
| 2026-11-12 | moises.serrano7440 | Snapshot “Línea base insegura” en SRV-LNX01 | Creado |
| 2026-11-12 | moises.serrano7440 | Diagnóstico inicial: auditctl, journald, puertos | auditd sin reglas; journald ya era persistente (corrige la nota inicial). `evidencias/linux/` |
| 2026-11-12 | moises.serrano7440 | Lynis inicial | Índice 63 (`lynis-inicial.txt`) |
| 2026-11-13 | moises.serrano7440 | Instalación de DC01 (Windows Server 2022) y promoción a controlador de dominio; snapshot inicial | `evidencias/windows/sistema.txt` |
| 2026-11-13 | moises.serrano7440 | Diagnóstico inicial de Windows | Process Creation y Other Object Access sin auditoría; log de Seguridad de 128 MB |
| 2026-11-20 | moises.serrano7440 | Docker Engine y Compose; nginx sin root en el puerto 8080 | uid 101 (`docker-usuario.txt`), HTTP 200 |
| 2026-12-04 | moises.serrano7440 | Reglas de auditd, journald y simulaciones T1136, T1053 y T1110 en Linux | Detectadas (`t1136`, `t1053`, `t1110-deteccion.txt`, `hunt-ioc-salida.txt`) |
| 2026-12-04 | moises.serrano7440 | Endurecimiento de SSH (solo clave, sin root) | `ssh-config-efectiva.txt` |
| 2026-12-10 | moises.serrano7440 | fail2ban, rkhunter y Lynis final | Índice 70 (`lynis-final.txt`) |
| 2026-12-11 | moises.serrano7440 | GPO Auditoria-Avanzada, Sysmon y HardeningKitty | `gpo-reporte.html`, `hk-final.csv` |
| 2026-12-11 | moises.serrano7440 | Simulaciones y detección con `Hunt-IOC.ps1` | `hunt-ioc-20261211-095649.csv` |
| 2026-12-13 | moises.serrano7440 | Baseline CIS con HardeningKitty | 403 de 481 controles (`hk-baseline.log`) |
| 2026-12-13 | moises.serrano7440 | Auditoría de Kerberos y Directory Service; log de Seguridad a 512 MB | `auditpol-kerberos.txt`, `log-final-512.txt`, `gpo-reporte-final.html` |
| 2026-12-13 | moises.serrano7440 | Nueva simulación después de la baseline | Tres técnicas detectadas en menos de 30 minutos (`hunt-ioc-20261213-131137.csv`) |
| 2026-12-13 | moises.serrano7440 | Contraseñas enmascaradas en reportes | CSV actualizados |
| 2026-12-13 | moises.serrano7440 | Segundo endurecimiento de Linux (`endurecer-lynis.sh`) | Lynis sube de 70 a 74 (`lynis-final2.txt`) |
