#!/bin/bash
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
#
# Tests `kestiro harden` on a throwaway virtual machine with real SSH, sudo,
# web servers and databases. Nothing outside the virtual machine changes.
#
#   run.sh <name> <cloud image (qcow2)> <kestiro binary for Linux>
#
# Needs /dev/kvm, qemu-system-x86_64, qemu-img, cloud-localds, ssh and internet
# access for the packages. MEM (default 1536) is the memory in MB.
set -euo pipefail
name=$1 image=$(readlink -f "$2") bin=$(readlink -f "$3") here=$(dirname "$(readlink -f "$0")")
work=$(mktemp -d) port=2222
trap 'kill $vm 2>/dev/null || true; rm -rf "$work"' EXIT
cd "$work"
ssh-keygen -q -t ed25519 -N '' -f key -C lab
cat > user-data <<C
#cloud-config
users:
  - name: lab
    sudo: "ALL=(ALL) NOPASSWD: ALL"
    shell: /bin/bash
    ssh_authorized_keys: ["$(cat key.pub)"]
growpart: {mode: auto, devices: ["/"]}
C
printf 'instance-id: lab-%s\nlocal-hostname: lab-%s\n' "$name" "$name" > meta-data
cloud-localds seed.img user-data meta-data
qemu-img create -q -f qcow2 -F qcow2 -b "$image" disk.img 12G
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m "${MEM:-1536}" -nographic -serial file:console.log -monitor none \
  -drive file=disk.img,if=virtio,cache=unsafe -drive file=seed.img,if=virtio,format=raw \
  -netdev user,id=n,hostfwd=tcp:127.0.0.1:$port-:22 -device virtio-net-pci,netdev=n > /dev/null 2>&1 &
vm=$!
opts="-q -i key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o BatchMode=yes -o IdentitiesOnly=yes"
in_vm() { ssh $opts -p $port lab@127.0.0.1 "$@"; }
up() { for _ in $(seq "$1"); do in_vm true 2>/dev/null && return; sleep 2; done; return 1; }
up 90 || { echo "FAIL the virtual machine did not start"; tail -30 console.log; exit 1; }
echo "== $name: $(in_vm '. /etc/os-release; echo $PRETTY_NAME, $(uname -r)')"
scp $opts -P $port "$bin" "$here/guest.sh" lab@127.0.0.1:/tmp/ >/dev/null
in_vm 'sudo install -m 755 /tmp/kestiro /usr/local/bin/kestiro; sudo install -m 755 /tmp/guest.sh /root/guest.sh; rm -f /tmp/kestiro /tmp/guest.sh'
in_vm 'sudo /root/guest.sh seed'
in_vm 'sudo /root/guest.sh check-and-undo'
in_vm 'sudo /root/guest.sh on-demand'
in_vm 'sudo /root/guest.sh lockout'
in_vm 'sudo /root/guest.sh cut-off'
up 10 || { echo "FAIL no SSH after the changes that were cut off"; exit 1; } # it reads its settings again

echo "-- a firewall that shuts out SSH, turned on over SSH"
in_vm 'sudo /root/guest.sh firewall-trap'
in_vm 'sudo KESTIRO_HOME=/root/lab /usr/local/bin/kestiro harden apply --only linux.firewall --confirm-within 1m --yes' > apply.log 2>&1 || true
cat apply.log
if in_vm true 2>/dev/null; then echo "FAIL the seeded firewall did not shut out SSH"; exit 1; fi
echo "locked out, as seeded; waiting for the way back"
start=$(date +%s)
up 40 || { echo "FAIL still locked out"; exit 1; }
echo "PASS SSH works again after $(( $(date +%s) - start )) seconds"
in_vm 'sudo /root/guest.sh firewall-clean'

echo "-- a good change made over SSH"
in_vm 'sudo KESTIRO_HOME=/root/lab /usr/local/bin/kestiro harden apply --only linux.ssh_max_tries --confirm-within 1m --yes' > apply.log 2>&1 || { cat apply.log; exit 1; }
id=$(grep -o 'harden confirm [^ ]*' apply.log | head -1 | cut -d' ' -f3)
in_vm "sudo KESTIRO_HOME=/root/lab /usr/local/bin/kestiro harden confirm $id"
sleep 65
in_vm 'sudo sshd -T | grep -x "maxauthtries 4"' > /dev/null && echo "PASS a confirmed change stays"
in_vm "sudo KESTIRO_HOME=/root/lab /usr/local/bin/kestiro harden undo $id"

apply="KESTIRO_HOME=/root/lab KESTIRO harden apply --only linux.ssh_max_tries --yes --confirm-within"
tries() { in_vm 'sudo sshd -T | sed -n "s/^maxauthtries //p"'; }
echo "-- a connection from before the change confirms nothing"
ssh $opts -p $port -o ControlMaster=yes -o ControlPath="$work/cm" -fN lab@127.0.0.1
in_vm "sudo ${apply/KESTIRO harden//usr/local/bin/kestiro harden} 10m" > apply.log 2>&1 || { cat apply.log; exit 1; }
[ "$(tries)" = 4 ] || { echo "FAIL the change was not made"; exit 1; }
out=$(ssh $opts -p $port -o ControlPath="$work/cm" lab@127.0.0.1 'sudo KESTIRO_HOME=/root/lab /usr/local/bin/kestiro harden confirm' 2>&1) && { echo "FAIL an old connection confirmed the change"; exit 1; }
echo "$out"; grep -q 'opened before the change' <<< "$out" || { echo "FAIL another reason"; exit 1; }
ssh $opts -p $port -o ControlPath="$work/cm" -O exit lab@127.0.0.1 2>/dev/null || true
echo "PASS an old connection confirms nothing"

echo "-- the machine is restarted before anyone confirms"
in_vm 'sudo systemctl reboot' || true
sleep 15; up 60 || { echo "FAIL no SSH after the restart"; exit 1; }
for _ in $(seq 30); do [ "$(tries)" = 10 ] && break; sleep 2; done
[ "$(tries)" = 10 ] || { echo "FAIL the change survived the restart"; in_vm 'sudo journalctl -b --no-pager -u "kestiro-undo*"'; exit 1; }
in_vm '! ls /etc/systemd/system/kestiro-undo* /etc/systemd/system/multi-user.target.wants/kestiro-undo* 2>/dev/null' || { echo "FAIL something was left"; exit 1; }
echo "PASS a restart takes the unconfirmed change back"

echo "-- inside tmux, with the program in a home folder"
in_vm 'cp /usr/local/bin/kestiro ~/kestiro'
in_vm "tmux new-session -d 'sudo ${apply/KESTIRO harden//home/lab/kestiro harden} 1m > /tmp/tmux.log 2>&1'"
for _ in $(seq 40); do in_vm 'grep -q "harden undo" /tmp/tmux.log' && break; sleep 1; done
in_vm 'cat /tmp/tmux.log; grep -q "harden confirm" /tmp/tmux.log' || { echo "FAIL nobody is asked to confirm"; exit 1; }
[ "$(tries)" = 4 ] || { echo "FAIL the change was not made"; exit 1; }
sleep 70
[ "$(tries)" = 10 ] || { echo "FAIL the unconfirmed change is still there"; exit 1; }
echo "PASS a change made in tmux waits for a person too"
echo "== $name: all passed"
