"""Start the locally authenticated demo API from persistent guest state."""
import os
from pathlib import Path
import secrets

import uvicorn
from aegis_on.auth_sessions import hash_password
from aegis_on.collector_auth import CollectorExists, CollectorRegistry
from aegis_on.history_store import SQLiteHistory

state = Path.home() / 'aegis-demo/state'
os.umask(0o077)
state.mkdir(mode=0o700, exist_ok=True)
login = state / 'local-login.txt'
if not login.exists():
    staged = login.with_suffix('.new')
    staged.write_text('analyst\n' + secrets.token_urlsafe(20) + '\n')
    staged.replace(login)
user, password = login.read_text().splitlines()
db = state / 'history.sqlite3'
os.environ.update(
    AEGIS_HISTORY_DB=str(db), AEGIS_AUTH_DB=str(state / 'sessions.sqlite3'),
    AEGIS_ANALYST_NAME=user, AEGIS_LOGIN_USERNAME=user,
    AEGIS_LOGIN_PASSWORD_HASH=hash_password(password), AEGIS_SESSION_TTL_SECONDS='28800',
    AEGIS_THREATDEFENCE_RULES='/opt/aegis-tpot/agentic.rules',
)
registry = CollectorRegistry(SQLiteHistory(str(db)))
for source in ('conpot', 'suricata'):
    name = 'tpot-' + source
    path = state / (name + '.token')
    if not path.exists():
        pending = path.with_suffix('.pending')
        if not pending.exists():
            staged = path.with_suffix('.new')
            staged.write_text(secrets.token_urlsafe(32))
            staged.replace(pending)
        secret = pending.read_text().strip()
        try:
            registry.register(name, prepared_secret=secret)
        except CollectorExists:
            if not registry.authenticate(name, secret):
                raise RuntimeError(f'Collector {name} needs its original token restored') from None
        pending.replace(path)
uvicorn.run('aegis_on.api:app', host='127.0.0.1', port=8766, access_log=False)
