import base64, hashlib, json, os, secrets, urllib.parse, time
cfg = json.load(open(os.path.expanduser("~/.openclaw/tiktok_mcp.json")))
AUTH = "https://www.tiktok.com/v2/auth/authorize/"
state = secrets.token_urlsafe(24)
verifier = secrets.token_urlsafe(48)
ch = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
params = {"client_key": cfg["client_key"], "scope": cfg["scopes"], "response_type": "code",
          "redirect_uri": cfg["redirect_uri"], "state": state,
          "code_challenge": ch, "code_challenge_method": "S256"}
url = AUTH + "?" + urllib.parse.urlencode(params)
open(os.path.expanduser("~/.openclaw/tiktok_login_state.json"),"w").write(json.dumps({"state": state, "verifier": verifier}))
os.chmod(os.path.expanduser("~/.openclaw/tiktok_login_state.json"), 0o600)
print("URL:")
print(url)
