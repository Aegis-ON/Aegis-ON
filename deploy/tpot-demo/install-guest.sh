#!/bin/sh
set -eu
app="$HOME/aegis-demo/app"
runtime="$HOME/aegis-demo"
tpot=/opt/aegis-tpot
cd "$app"
packages="docker.io docker-compose-v2 python3-venv curl logrotate"
for package in $packages; do
    if ! dpkg-query -W -f='${Status}' "$package" 2>/dev/null | grep -q 'install ok installed'; then
        sudo apt-get -o Acquire::Retries=3 -qq update
        sudo env DEBIAN_FRONTEND=noninteractive apt-get -qq install -y $packages
        break
    fi
done
getent group 2000 >/dev/null || sudo groupadd --gid 2000 tpot-logs
sudo systemctl enable --now docker
python3 -m venv "$runtime/venv"
"$runtime/venv/bin/pip" -q install -r requirements.txt
sudo install -d -m 755 "$tpot"
sudo install -m 644 deploy/tpot-demo/compose.yaml "$tpot/compose.yaml"
cd "$tpot"
if ! sudo test -s .env; then
    envtmp=$(mktemp)
    curl -fsSL https://raw.githubusercontent.com/telekom-security/tpotce/9c3ae4aea976a63ef1f655598a4383c0cb7e140c/.env -o "$envtmp"
    python3 - "$envtmp" <<'PY'
import base64, pathlib, secrets, sys
file = pathlib.Path(sys.argv[1])
values = {'TPOT_TYPE':'SENSOR', 'TPOT_HIVE_IP':'127.0.0.1',
          'TPOT_HIVE_USER':base64.b64encode(('demo:'+secrets.token_hex(20)).encode()).decode(),
          'TPOT_DOCKER_COMPOSE':'./compose.yaml','TPOT_PULL_POLICY':'missing'}
file.write_text('\n'.join(line.partition('=')[0]+'='+values[line.partition('=')[0]]
                          if line.partition('=')[0] in values else line for line in file.read_text().splitlines())+'\n')
PY
    sudo install -m 600 "$envtmp" .env
    unlink "$envtmp"
fi
rulefile=$(mktemp)
trap 'rm -f "$rulefile"' EXIT
if sudo test -s agentic.rules; then
    sudo cat agentic.rules >"$rulefile"
else
    curl -fsSL https://github.com/ThreatDefence/agentic-attack-detections/releases/download/v2.12.0/agentic-attack-detections.rules -o "$rulefile"
fi
echo "b19a06ae5156ceaf49af11994786e7fefcd153ecf421dd42172dbc4b3d2945b7  $rulefile" | sha256sum --check --status
sudo install -m644 "$rulefile" agentic.rules
sudo docker compose pull --policy missing
image=$(sudo docker compose config --images | grep '/conpot:')
sudo docker run --rm --network none --entrypoint cat "$image" /etc/conpot/conpot.cfg |
    sed '/^\[fetch_public_ip\]/,/^\[/s/^enabled = True/enabled = False/' |
    sudo tee conpot.cfg >/dev/null
sudo test -s conpot.cfg
sudo docker compose up -d
cd "$app"
sudo install -m644 deploy/tpot-demo/api.service /etc/systemd/system/aegis-api.service
sudo install -m644 deploy/tpot-demo/follow@.service /etc/systemd/system/aegis-follow@.service
sudo systemctl daemon-reload
sudo systemctl enable aegis-api aegis-follow@conpot aegis-follow@suricata
sudo systemctl restart aegis-api aegis-follow@conpot aegis-follow@suricata
