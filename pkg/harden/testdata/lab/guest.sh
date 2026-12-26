#!/bin/bash
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
#
# Runs inside the throwaway virtual machine of run.sh, as root.
set -euo pipefail
export PATH=/usr/local/bin:$PATH KESTIRO_HOME=/root/lab LC_ALL=C DEBIAN_FRONTEND=noninteractive
. /etc/os-release
deb=false; [ -e /etc/debian_version ] && deb=true
fail() { echo "FAIL $*"; exit 1; }
trap 'echo "FAIL line $LINENO: $BASH_COMMAND"' ERR

# Everything a change may touch: content, rights, owner and links of files,
# kernel values, services and the firewall.
snapshot() (
  set +e; trap - ERR
  find /etc /usr/local/bin $(ls /var/lib/pgsql/data/*.conf 2>/dev/null) /srv -xdev \( -name '*-' -o -name '.pwd.lock' -o -path /etc/selinux/targeted -o -name 'ld.so.cache' \) -prune -o -type f -printf '%p %m %U:%G ' -exec sha256sum {} \; 2>/dev/null | awk '{print $1,$2,$3,$4}'
  find /etc -xdev -type l -printf '%p -> %l\n'
  stat -c '%n %a %u:%g' /tmp /var/tmp /etc/cron.d /etc/cron.daily /etc/ssh /etc/sudoers.d
  sysctl -a 2>/dev/null | grep -E '^(kernel\.(randomize|yama|kptr|dmesg|unpriv)|fs\.(protected|suid)|net\.ipv[46]\.(conf\.(all|default)|tcp_syn|icmp))'
  for u in ssh sshd nginx apache2 httpd php-fpm redis redis-server mariadb postgresql telnet.socket auditd chronyd chrony systemd-timesyncd ufw firewalld; do
    echo "$u $(systemctl is-active $u 2>/dev/null || true) $(systemctl is-enabled $u 2>/dev/null || true)"
  done
  command -v ufw >/dev/null && ufw status verbose
  command -v firewall-cmd >/dev/null && firewall-cmd --list-all 2>&1
  command -v getenforce >/dev/null && ls -Z /etc/ssh/sshd_config /etc/httpd/conf/httpd.conf /etc/php.ini /var/lib/pgsql/data/pg_hba.conf /etc/crypto-policies/config
  true
)

seed() {
  mkdir -p $KESTIRO_HOME
  if $deb; then
    systemctl stop unattended-upgrades apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
    cloud-init status --wait >/dev/null 2>&1 || true
    apt-get -qq update
    apt-get -qq -y install jq curl openssl procps iproute2 ufw nginx apache2 php-fpm redis-server postgresql mariadb-server cron sudo tmux unattended-upgrades python3 >/root/install.log 2>&1 || { sed -i 's/^Listen 80$/Listen 8080/' /etc/apache2/ports.conf; dpkg --configure -a >>/root/install.log 2>&1; }
    sed -i 's/^Listen 80$/Listen 8080/' /etc/apache2/ports.conf
    sed -i 's/\*:80>/*:8080>/' /etc/apache2/sites-available/000-default.conf
    a2enmod -q ssl >/dev/null; a2dismod -q -f ssl >/dev/null 2>&1; a2enmod -q ssl > /dev/null
    sed -i 's/^\(\s*\)Listen 443/\1Listen 8443/' /etc/apache2/ports.conf
    printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "0";\n' > /etc/apt/apt.conf.d/20auto-upgrades
    aconf=/etc/apache2/conf-enabled/zz-a-lab.conf asvc=apache2 ngx=/etc/nginx/sites-enabled/default redis=/etc/redis/redis.conf rsvc=redis-server
    ini=$(ls /etc/php/*/fpm/php.ini) pool=$(ls /etc/php/*/fpm/pool.d/www.conf) fpm=$(basename /lib/systemd/system/php*-fpm.service .service)
    hba=$(ls /etc/postgresql/*/main/pg_hba.conf) my=/etc/mysql/mariadb.conf.d/99-lab.cnf psvc=postgresql
    sed -i 's/^SSLProtocol.*/SSLProtocol all -SSLv3/' /etc/apache2/mods-available/ssl.conf
  else
    dnf -q -y install jq curl openssl nginx httpd mod_ssl php-fpm redis postgresql-server mariadb-server cronie firewalld dnf-automatic telnet-server python3 tar tmux audit chrony >/root/install.log 2>&1
    postgresql-setup --initdb >/dev/null
    sed -i 's/^Listen 80$/Listen 8080/' /etc/httpd/conf/httpd.conf
    sed -i 's/^Listen 443 https/Listen 8443 https/;s/_default_:443/_default_:8443/' /etc/httpd/conf.d/ssl.conf
    sed -i '/<VirtualHost/a SSLProtocol all -SSLv3' /etc/httpd/conf.d/ssl.conf
    semanage port -l >/dev/null 2>&1 || dnf -q -y install policycoreutils-python-utils >>/root/install.log 2>&1
    aconf=/etc/httpd/conf.d/lab.conf asvc=httpd ngx=/etc/nginx/conf.d/lab.conf redis=/etc/redis/redis.conf rsvc=redis
    ini=/etc/php.ini pool=/etc/php-fpm.d/www.conf fpm=php-fpm hba=/var/lib/pgsql/data/pg_hba.conf my=/etc/my.cnf.d/lab.cnf psvc=postgresql
    systemctl disable -q --now firewalld dnf-automatic.timer dnf-automatic-install.timer 2>/dev/null || true
    update-crypto-policies --set LEGACY >/dev/null 2>&1
    systemctl enable -q --now telnet.socket
    systemctl disable -q --now chronyd
  fi
  # SSH
  rm -f /etc/ssh/sshd_config.d/*.conf
  sed -i -E '/^\s*(PermitRootLogin|PasswordAuthentication|MaxAuthTries|LoginGraceTime|X11Forwarding|ClientAlive|PermitEmptyPasswords)/d' /etc/ssh/sshd_config
  sed -i '1i PermitRootLogin yes\nPasswordAuthentication yes\nPermitEmptyPasswords yes\nHostbasedAuthentication yes\nPermitUserEnvironment yes\nMaxAuthTries 10\nLoginGraceTime 600\nX11Forwarding yes\nCiphers aes256-gcm@openssh.com,aes256-ctr,aes128-cbc\nMACs hmac-sha2-256,hmac-md5' /etc/ssh/sshd_config
  sshd -t && systemctl reload $($deb && echo ssh || echo sshd)
  chmod 644 /etc/ssh/ssh_host_ed25519_key
  # Accounts, sudo, files
  useradd -m deploy; useradd -m ops; useradd -m guest2; passwd -d guest2 >/dev/null; useradd -o -u 0 -g 0 -M toor
  echo 'oldie:$1$saltsalt$qjXMvbEw8oaL.CzflDtaK/' > /tmp/p; useradd -M oldie; chpasswd -e < /tmp/p; rm /tmp/p
  echo 'deploy ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/90-deploy; chmod 666 /etc/sudoers.d/90-deploy # sudo ignores a file like that
  echo 'ops ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/91-ops; chmod 440 /etc/sudoers.d/91-ops
  # Everyone with a rule like that has a password, so it can be taken away.
  for u in deploy $(sed -nE 's/^([a-z][a-z0-9_-]*)[[:space:]].*NOPASSWD:[[:space:]]*ALL.*/\1/p' /etc/sudoers /etc/sudoers.d/* | sort -u); do
    if id "$u" >/dev/null 2>&1; then echo "$u:$(openssl rand -hex 12)" | chpasswd
    else sed -i "/^$u[[:space:]].*NOPASSWD/d" /etc/sudoers /etc/sudoers.d/*; fi # left over from the image
  done
  chmod 644 /etc/shadow; chmod 666 /etc/crontab
  printf '#!/bin/sh\n' > /usr/local/bin/backup.sh; chmod 777 /usr/local/bin/backup.sh
  chmod 777 /var/tmp
  # Kernel
  sysctl -q -w kernel.randomize_va_space=0 fs.protected_symlinks=0 fs.protected_hardlinks=0 kernel.kptr_restrict=0 kernel.dmesg_restrict=0 fs.suid_dumpable=1 \
    net.ipv4.tcp_syncookies=0 net.ipv4.conf.all.accept_redirects=1 net.ipv4.conf.default.accept_redirects=1 net.ipv4.conf.all.send_redirects=1 net.ipv4.conf.default.send_redirects=1 \
    net.ipv4.conf.all.accept_source_route=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.icmp_echo_ignore_broadcasts=0
  sysctl -q -w kernel.yama.ptrace_scope=0 2>/dev/null || true
  # Certificates and web servers
  mkdir -p /etc/ssl/lab /srv/files; echo hi > /srv/files/a.txt; chmod 755 /srv /srv/files
  openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj /CN=lab.test -keyout /etc/ssl/lab/shop.key -out /etc/ssl/lab/shop.pem 2>/dev/null
  chmod 644 /etc/ssl/lab/shop.key
  $deb || { restorecon -R /etc/ssl/lab; chcon -R -t httpd_sys_content_t /srv/files; }
  cat > $ngx <<N
server {
    listen 80 default_server;
    listen 443 ssl;
    ssl_certificate /etc/ssl/lab/shop.pem;
    ssl_certificate_key /etc/ssl/lab/shop.key;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    location / { return 200 "ok\n"; }
    location /files { alias /srv/files; autoindex on; }
}
N
  $deb || sed -i '/^    server {/,/^    }/d' /etc/nginx/nginx.conf
  sed -i '/ssl_protocols\|server_tokens/d' /etc/nginx/nginx.conf
  chmod 666 /etc/nginx/nginx.conf # edited later for the version as well
  printf 'ServerTokens OS\nServerSignature On\nTraceEnable On\n<Directory /srv/files>\n  Options Indexes FollowSymLinks\n  Require all granted\n</Directory>\nAlias /files /srv/files\n' > $aconf
  sed -i 's/^expose_php.*/expose_php = On/;s/^display_errors.*/display_errors = On/;s/^allow_url_include.*/allow_url_include = On/' $ini
  sed -i 's/^listen = .*/listen = 9000/;s/^listen.allowed_clients.*//' $pool
  # Databases
  sed -i 's/^bind .*/bind 0.0.0.0/;s/^protected-mode .*/protected-mode no/' $redis
  echo 'host all all 0.0.0.0/0 trust' >> $hba
  echo "listen_addresses = '*'" >> $(dirname $hba)/postgresql.conf
  printf '[mysqld]\nbind-address=0.0.0.0\nskip-grant-tables\nskip-networking=0\n' > $my
  printf 'net:\n  bindIp: 0.0.0.0\n' > /etc/mongod.conf
  mkdir -p /etc/elasticsearch; echo 'xpack.security.enabled: false' > /etc/elasticsearch/elasticsearch.yml
  # Programs that listen: a debugger that is open and a control port
  cat > /srv/app.py <<'P'
import http.server, sys
http.server.HTTPServer(("0.0.0.0", 2375), http.server.SimpleHTTPRequestHandler).serve_forever()
P
  cat > /etc/systemd/system/lab-debug.service <<'U'
[Service]
ExecStart=/usr/bin/python3 /srv/app.py --inspect=0.0.0.0:9229
WorkingDirectory=/srv
[Install]
WantedBy=multi-user.target
U
  systemctl daemon-reload
  systemctl enable -q nginx $asvc $fpm $rsvc mariadb $psvc lab-debug >/dev/null 2>&1
  for s in nginx $asvc $fpm $rsvc mariadb $psvc lab-debug; do systemctl restart $s || { journalctl -u $s -n 15 --no-pager; fail "$s does not start"; }; done
  $deb && ufw --force disable >/dev/null
  systemctl disable -q --now systemd-timesyncd 2>/dev/null || true
  echo "$asvc $fpm $rsvc" > /root/services
  echo "seeded"
}

# What must be found. Three items depend on the image and are printed only.
expected() {
  echo ssh_root_login ssh_password_login ssh_empty_passwords ssh_host_trust ssh_user_environment ssh_max_tries ssh_login_time ssh_x11_forwarding ssh_weak_encryption \
    sudo_without_password sudo_file_permissions extra_root_accounts empty_passwords password_hashing automatic_updates firewall open_ports database_exposed control_port_exposed \
    net_redirects net_source_route net_spoofing net_broadcast net_syncookies kernel_memory kernel_links kernel_dumps kernel_addresses \
    account_file_permissions ssh_file_permissions schedule_file_permissions files_anyone_can_change shared_temp_folders certificates certificate_keys \
    nginx_version nginx_encryption nginx_file_lists apache_version apache_encryption apache_trace apache_file_lists php_settings \
    redis_login postgresql_login mysql_login mongodb_login elasticsearch_login time_sync
  $deb || echo old_services crypto_policy
}

get() { curl -s -o /dev/null -m 5 -w '%{http_code}' "$1"; }
healthy() {
  [ "$(get http://127.0.0.1/)" = 200 ] || fail "$1: nginx does not answer"
  [ "$(get http://127.0.0.1:8080/files/a.txt)" = 200 ] || fail "$1: Apache does not answer"
  redis-cli ping | grep -q PONG || fail "$1: Redis does not answer"
  systemctl is-active -q $(cat /root/services) nginx mariadb || fail "$1: a service is down"
}

# What the settings do, and not only what the files say.
effects() { # open or closed
  local ip=$(hostname -I | cut -d' ' -f1) got want
  got="sudo:$(su ops -s /bin/sh -c 'sudo -n true' >/dev/null 2>&1 && echo open || echo closed)"
  got+=" postgresql:$(PGCONNECT_TIMEOUT=5 psql -h $ip -U postgres -w -tAc 'select 1' >/dev/null 2>&1 && echo open || echo closed)"
  got+=" php:$(timeout 3 bash -c "exec 3<>/dev/tcp/$ip/9000" 2>/dev/null && echo open || echo closed)"
  want="sudo:$1 postgresql:$1 php:$1"
  $deb || { got+=" policy:$(update-crypto-policies --show)"; want+=" policy:$([ $1 = open ] && echo LEGACY || echo DEFAULT)"; }
  [ "$got" = "$want" ] || fail "in use now: $got, wanted: $want"
  echo "PASS in use now: $got"
}

check_and_undo() {
  healthy "before"
  effects open
  snapshot > /root/s1
  kestiro harden check --json > /root/check.json || [ $? = 1 ] || fail "check"
  snapshot > /root/s2
  diff /root/s1 /root/s2 || fail "check changed something"
  echo "PASS check changed nothing ($(wc -l < /root/s1) files, settings and services compared)"
  known=$(jq -r '.checks[].id' /root/check.json)
  missing=
  for id in $(expected); do
    grep -qx "linux.$id" <<< "$known" || { missing+=" $id(no such item)"; continue; }
    [ "$(jq -r --arg i "linux.$id" '.checks[]|select(.id==$i).status' /root/check.json)" = fail ] || missing+=" $id"
  done
  [ -z "$missing" ] || { jq -c '.checks[]|select(.status!="fail")|[.id,.status,.current,.detail]' /root/check.json; fail "not found:$missing"; }
  echo "PASS all $(expected | wc -w) seeded settings were found ($(jq -r '"\(.failed) of \(.passed+.failed) items need attention, rating \(.rating)"' /root/check.json))"
  jq -r '.checks[]|select(.status=="unknown")|"     not known: \(.id) \(.detail)"' /root/check.json

  ids=$(jq -r '[.checks[]|select(.status=="fail" and .auto_fix)|.id]|join(",")' /root/check.json)
  # Not over SSH as far as Kestiro can see, so nothing waits for a confirmation.
  systemd-run -q --wait --setenv=KESTIRO_HOME=$KESTIRO_HOME /bin/sh -c "/usr/local/bin/kestiro harden apply --only '$ids' --yes --json > /root/apply.json" || { jq -r '.batch.changes[]|select(.status!="applied")|"     \(.status): \(.check_id) \(.detail)"' /root/apply.json; }
  jq -r '.skipped[]?|"     no change: \(.check_id) \(.reason)"' /root/apply.json
  n=$(jq '[.batch.changes[]|select(.status=="applied")]|length' /root/apply.json)
  t=$(jq '.batch.changes|length' /root/apply.json)
  [ "${n:-0}" -gt 25 ] || fail "only $n changes were made"
  [ "$n" = "$t" ] || { journalctl --no-pager -n 40 -u 'php*' -u postgresql -u mariadb; systemctl --failed --no-pager; true; }
  [ "$n" = "$t" ] || fail "$n of $t changes were kept"
  healthy "after apply"
  effects closed
  kestiro harden check --json > /root/check2.json || true
  for id in $(jq -r '.batch.changes[].check_id' /root/apply.json); do
    s=$(jq -r --arg i "$id" '.checks[]|select(.id==$i).status' /root/check2.json)
    [ "$s" = pass ] || fail "$id is $s after its change"
  done
  echo "PASS $n changes made, each checked; every service still answers; rating now $(jq -r '"\(.rating), score \(.score)"' /root/check2.json)"
  kestiro harden undo > /root/undo.log || { cat /root/undo.log; fail undo; }
  snapshot > /root/s3
  diff /root/s1 /root/s3 || fail "undo did not restore everything"
  healthy "after undo"
  effects open
  echo "PASS undo put everything back exactly"
}

# A change after which SSH dies: the service is set up to stop when it reads
# the new setting. The health check must notice and take the change back.
lockout() {
  svc=$($deb && echo ssh || echo sshd)
  mkdir -p /etc/systemd/system/$svc.service.d
  cat > /etc/systemd/system/$svc.service.d/lab.conf <<'U'
[Service]
ExecReload=
ExecReload=/bin/sh -c 'if grep -q "^MaxAuthTries 4" /etc/ssh/sshd_config; then kill $MAINPID; else kill -HUP $MAINPID; fi'
Restart=no
U
  systemctl daemon-reload
  $deb && systemctl disable -q --now ssh.socket 2>/dev/null && systemctl enable -q --now ssh || true
  # A socket that is still there would start SSH again, and nobody is locked out.
  ! systemctl is-active -q ssh.socket || fail "SSH is still started on demand"
  systemctl is-active -q $svc || fail "SSH does not run"
  cp -a /etc/ssh/sshd_config /root/sshd.before
  systemd-run -q --wait --pipe --setenv=KESTIRO_HOME=$KESTIRO_HOME /usr/local/bin/kestiro harden apply --only linux.ssh_max_tries --yes || true
  cmp /etc/ssh/sshd_config /root/sshd.before || { systemctl --no-pager status $svc ssh.socket; journalctl --no-pager -b -u $svc -u ssh.socket -n 40; fail "the change that broke SSH is still there"; }
  systemctl is-active -q $svc || fail "SSH is not running"
  timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/22; head -c 4 <&3' | grep -q SSH- || fail "SSH does not answer"
  rm -r /etc/systemd/system/$svc.service.d/lab.conf; systemctl daemon-reload
  echo "PASS the change that stopped SSH was taken back and SSH answers"
}

# Ubuntu starts SSH with the first connection. Before that, the SSH server
# cannot even check its files in the usual way.
on_demand() {
  systemctl is-active -q ssh.socket 2>/dev/null || { echo "     this system starts SSH by itself"; return 0; }
  cp -a /etc/ssh/sshd_config /root/sshd.before
  systemctl stop ssh.service
  [ ! -e /run/sshd ] || fail "SSH still has its folder"
  systemd-run -q --wait --pipe --setenv=KESTIRO_HOME=/root/lab-demand /usr/local/bin/kestiro harden apply --only linux.ssh_max_tries --yes || fail "the change was not made"
  # Not "grep -q": it leaves at the first match, and sshd fails on the closed pipe.
  [ "$(sshd -T 2>/dev/null | sed -n 's/^maxauthtries //p')" = 4 ] || fail "SSH does not use the change"
  systemctl stop ssh.service
  systemd-run -q --wait --pipe --setenv=KESTIRO_HOME=/root/lab-demand /usr/local/bin/kestiro harden undo || fail "undo"
  cmp /etc/ssh/sshd_config /root/sshd.before || fail "undo left something"
  echo "PASS a change is made, checked and undone while nobody uses SSH"
}

# Kestiro is killed, and stopped with Stop agents, while SSH reads a new
# setting. Both must leave the old setting.
cut_off() {
  svc=$($deb && echo ssh || echo sshd)
  cp -a /etc/ssh/sshd_config /root/sshd.before
  mkdir -p /etc/systemd/system/$svc.service.d
  printf '[Service]\nExecReload=\nExecReload=/bin/sleep 6\nExecReload=/bin/kill -HUP $MAINPID\n' > /etc/systemd/system/$svc.service.d/lab.conf
  systemctl daemon-reload
  changed() { for _ in $(seq 100); do grep -q '^MaxAuthTries 4' /etc/ssh/sshd_config && return; sleep 0.1; done; journalctl -b --no-pager -o cat -u lab-apply -u lab-stop | tail -20; fail "the change never started"; }
  systemd-run -q --unit=lab-apply --setenv=KESTIRO_HOME=/root/lab-cut /usr/local/bin/kestiro harden apply --only linux.ssh_max_tries --yes
  # systemctl complains when a child of the program has just ended by itself.
  changed; systemctl kill -s KILL lab-apply 2>/dev/null || true; sleep 0.5
  systemctl is-active -q lab-apply && fail "the program still runs"
  systemctl reset-failed lab-apply 2>/dev/null || true
  grep -q '^MaxAuthTries 4' /etc/ssh/sshd_config || fail "the change is gone already"
  sleep 7
  KESTIRO_HOME=/root/lab-cut kestiro harden undo || fail "undo after a kill"
  cmp /etc/ssh/sshd_config /root/sshd.before || fail "undo after a kill left something"
  echo "PASS killed in the middle of a change, undo still puts it back"
  systemd-run -q --unit=lab-stop --setenv=KESTIRO_HOME=/root/lab-stop /usr/local/bin/kestiro harden apply --only linux.ssh_max_tries,linux.net_spoofing --yes
  changed; KESTIRO_HOME=/root/lab-stop kestiro guard kill --all --reason lab >/dev/null
  sleep 1.5
  cmp /etc/ssh/sshd_config /root/sshd.before || fail "the change is still there after Stop agents"
  for _ in $(seq 60); do systemctl is-active -q lab-stop || break; sleep 0.5; done
  systemctl is-active -q lab-stop && fail "it goes on after Stop agents"
  systemctl reset-failed lab-stop 2>/dev/null || true
  journalctl -b --no-pager -o cat -u lab-stop > /root/stop.log
  grep -q 'stopped before the change was checked' /root/stop.log || { cat /root/stop.log; fail "nothing says why"; }
  ! grep -q '^\[done\]' /root/stop.log || { cat /root/stop.log; fail "a change was made after Stop agents"; }
  rm -r /etc/systemd/system/$svc.service.d/lab.conf; systemctl daemon-reload; systemctl reload $svc
  echo "PASS Stop agents takes the change that is under way back"
}

# A rule from before that shuts out SSH as soon as the firewall is on.
firewall_trap() {
  if $deb; then
    sed -i '/^# allow all on loopback/i -A ufw-before-input -p tcp --dport 22 ! -i lo -j DROP' /etc/ufw/before.rules
  else
    firewall-offline-cmd --direct --add-rule ipv4 filter INPUT 0 -p tcp --dport 22 '!' -i lo -j DROP >/dev/null
  fi
}
firewall_clean() {
  if $deb; then
    ufw status | grep -q inactive || fail "the firewall is still on"
    sed -i '/--dport 22 ! -i lo -j DROP/d' /etc/ufw/before.rules
  else
    ! systemctl is-active -q firewalld || fail "the firewall is still on"
    firewall-offline-cmd --direct --remove-rule ipv4 filter INPUT 0 -p tcp --dport 22 '!' -i lo -j DROP >/dev/null
  fi
}
case $1 in
  seed) seed ;;
  check-and-undo) check_and_undo ;;
  lockout) lockout ;;
  cut-off) cut_off ;;
  on-demand) on_demand ;;
  firewall-trap) firewall_trap ;;
  firewall-clean) firewall_clean ;;
esac
