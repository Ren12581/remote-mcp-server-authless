set -eu
uid=$(id -u);gid=$(id -g)
export MOBILE_OAUTH_DATABASE_URL='synthetic-do-not-pass' MOBILE_OAUTH_STATE_KEY_B64='synthetic-do-not-pass' MOBILE_OAUTH_INIT_DATABASE_URL='synthetic-do-not-pass' YUEJING_MOBILE_OWNER_USER='fixture-owner' YUEJING_MOBILE_OWNER_PASSWORD='synthetic-do-not-pass'
# The order is identical to corrected production line; keep-groups is required
# for this unprivileged host. Container runs the real --clear-groups as root.
env -u MOBILE_OAUTH_DATABASE_URL -u MOBILE_OAUTH_STATE_KEY_B64 -u MOBILE_OAUTH_INIT_DATABASE_URL -u YUEJING_MOBILE_OWNER_USER -u YUEJING_MOBILE_OWNER_PASSWORD \
    HOME=/run/yuejing-mobile/home XDG_CONFIG_HOME=/run/yuejing-mobile/home/.config XDG_CACHE_HOME=/run/yuejing-mobile/home/.cache \
    setpriv --reuid "$uid" --regid "$gid" --keep-groups python3 - <<'PY'
import os
assert os.environ["HOME"]=="/run/yuejing-mobile/home"
assert os.environ["XDG_CONFIG_HOME"]=="/run/yuejing-mobile/home/.config"
assert os.environ["XDG_CACHE_HOME"]=="/run/yuejing-mobile/home/.cache"
assert not any(k in os.environ for k in ("MOBILE_OAUTH_DATABASE_URL","MOBILE_OAUTH_STATE_KEY_B64","MOBILE_OAUTH_INIT_DATABASE_URL","YUEJING_MOBILE_OWNER_USER","YUEJING_MOBILE_OWNER_PASSWORD"))
print("PASS corrected clean-env assignments execute setpriv/Python, environment and sensitive-key absence")
PY
env -i PATH=/usr/local/bin:/usr/bin:/bin MOBILE_PUBLIC_ORIGIN=https://fixture.example \
  setpriv --reuid "$uid" --regid "$gid" --keep-groups python3 - <<'PY'
import os
assert os.environ["MOBILE_PUBLIC_ORIGIN"]=="https://fixture.example"
assert not any(k.startswith("MOBILE_OAUTH") or k.startswith("YUEJING_MOBILE_OWNER") for k in os.environ)
print("PASS guard minimal env assignment precedes executable")
PY
# Gateway receives only runtime fixture secrets, and never owner/init.
unset MOBILE_OAUTH_INIT_DATABASE_URL YUEJING_MOBILE_OWNER_USER YUEJING_MOBILE_OWNER_PASSWORD
HOME=/run/yuejing-mobile/home XDG_CONFIG_HOME=/run/yuejing-mobile/home/.config XDG_CACHE_HOME=/run/yuejing-mobile/home/.cache \
  setpriv --reuid "$uid" --regid "$gid" --keep-groups python3 - <<'PY'
import os,ctypes,subprocess,sys
assert os.environ.get("MOBILE_OAUTH_DATABASE_URL")=="synthetic-do-not-pass"
assert os.environ.get("MOBILE_OAUTH_STATE_KEY_B64")=="synthetic-do-not-pass"
assert "MOBILE_OAUTH_INIT_DATABASE_URL" not in os.environ and "YUEJING_MOBILE_OWNER_PASSWORD" not in os.environ
assert os.environ["HOME"]=="/run/yuejing-mobile/home"
assert ctypes.CDLL(None,use_errno=True).prctl(4,0,0,0,0)==0
os.environ.pop("MOBILE_OAUTH_DATABASE_URL");os.environ.pop("MOBILE_OAUTH_STATE_KEY_B64")
subprocess.run([sys.executable,"-c","import os; assert not any(k.startswith('MOBILE_OAUTH') or k.startswith('YUEJING_MOBILE_OWNER') for k in os.environ)"],check=True)
print("PASS gateway command ordering, runtime-only synthetic env and cleaned child")
PY
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin python3 - <<'PY'
import os
assert not any(k.startswith("MOBILE_OAUTH") or k.startswith("YUEJING_MOBILE_OWNER") for k in os.environ)
print("PASS nginx-style clean env ordering")
PY
