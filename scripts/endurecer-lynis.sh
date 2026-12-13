#!/usr/bin/env bash
# endurecer-lynis.sh - Remediaciones de Lynis en SRV-LNX01 (Reto 4, Silver Suns)
# Se puede ejecutar varias veces. Uso: sudo bash endurecer-lynis.sh
set -u
[ "$(id -u)" -eq 0 ] || { echo "Ejecutar con sudo"; exit 1; }
export DEBIAN_FRONTEND=noninteractive

echo "== Paquetes"
apt-get update
for p in libpam-tmpdir apt-listchanges debsums acct sysstat aide libpam-pwquality; do
  apt-get install -y "$p" || echo "AVISO: no se instaló $p"
done
sed -i 's/^ENABLED=.*/ENABLED="true"/' /etc/default/sysstat
systemctl enable --now sysstat acct

echo "== Kernel (no se toca ip_forward: Docker lo necesita)"
cat > /etc/sysctl.d/99-reto4.conf <<'CONF'
dev.tty.ldisc_autoload = 0
fs.protected_fifos = 2
fs.protected_regular = 2
fs.suid_dumpable = 0
kernel.core_uses_pid = 1
kernel.kptr_restrict = 2
kernel.sysrq = 0
kernel.unprivileged_bpf_disabled = 1
kernel.perf_event_paranoid = 3
net.core.bpf_jit_harden = 2
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
CONF
sysctl --system >/dev/null

echo "== Core dumps y módulos no usados"
echo '* hard core 0' > /etc/security/limits.d/99-reto4.conf
for m in dccp sctp rds tipc usb-storage; do echo "install $m /bin/false"; done > /etc/modprobe.d/reto4.conf

echo "== Contraseñas y umask"
def() { if grep -qE "^#?\s*$1\s" /etc/login.defs; then sed -ri "s/^#?\s*$1\s.*/$1 $2/" /etc/login.defs; else echo "$1 $2" >> /etc/login.defs; fi; }
def PASS_MAX_DAYS 90
def PASS_MIN_DAYS 1
def UMASK 027
def SHA_CRYPT_MIN_ROUNDS 5000
def SHA_CRYPT_MAX_ROUNDS 10000

echo "== Permisos"
chmod 600 /etc/crontab /etc/ssh/sshd_config /boot/grub/grub.cfg
chmod 700 /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly
chmod 750 /usr/bin/x86_64-linux-gnu-as 2>/dev/null

echo "== Banners"
aviso='Sistema del Municipio de Puerto Esperanza. Solo acceso autorizado. La actividad se registra.'
echo "$aviso" > /etc/issue
echo "$aviso" > /etc/issue.net
command -v postconf >/dev/null && postconf -e 'smtpd_banner = $myhostname ESMTP' && systemctl reload postfix

echo "== fail2ban"
[ -f /etc/fail2ban/jail.local ] || cp /etc/fail2ban/jail.conf /etc/fail2ban/jail.local
systemctl restart fail2ban

echo "== SSH"
cat > /etc/ssh/sshd_config.d/01-reto4-lynis.conf <<'CONF'
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
TCPKeepAlive no
Compression no
MaxSessions 2
LogLevel VERBOSE
Banner /etc/issue.net
CONF
if sshd -t; then systemctl reload ssh; else rm /etc/ssh/sshd_config.d/01-reto4-lynis.conf; echo "ERROR: SSH sin cambios"; fi

echo "== AIDE (tarda varios minutos)"
aideinit -y -f

echo "Listo. Reinicie y ejecute: sudo lynis audit system"
