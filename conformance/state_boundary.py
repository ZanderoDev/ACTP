"""Exercise native state management across concurrent CLI processes."""
import concurrent.futures
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile


def cli(*args,status=0):
    proc=subprocess.run([sys.argv[1],"--home",home,*args],capture_output=True,timeout=10)
    assert proc.returncode==status,(args,proc.returncode,proc.stdout,proc.stderr)
    return json.loads(proc.stdout)


def mint(_):
    return cli("tokens","create","--principal","alice","--harness","test")["token_id"]


with tempfile.TemporaryDirectory() as root:
    path=Path(root)
    home=path/"missing"
    assert not cli("doctor",status=1)["ok"] and not home.exists()
    target=path/"ordinary"
    target.mkdir()
    target.chmod(0o755)
    home.symlink_to(target)
    cli("doctor","--init",status=1)
    assert not list(target.iterdir()) and target.stat().st_mode&0o777==0o755
    home=target
    cli("doctor",status=1)
    assert target.stat().st_mode&0o777==0o755
    home.chmod(0o700)
    cli("doctor","--init")
    lock=home/"policies.lock"
    lock.unlink(missing_ok=True)
    lock.mkdir()
    cli("doctor",status=1)
    lock.rmdir()
    policy=home/"policies.toml"
    policy.write_text("[gateway]\ncas_mode='persistent'")
    def checks(status):
        return {c["check"]:c["ok"] for c in cli("doctor",status=status)["checks"]}
    assert checks(1)["cas_db_integrity"] is False
    cas=home/"cas.db"
    assert not cas.exists()
    with sqlite3.connect(cas) as db:
        db.executescript("CREATE TABLE cas_meta(handle TEXT); CREATE TABLE cas_objects(cid TEXT);")
    db.close()
    cas.chmod(0o600)
    assert checks(0)["cas_db_integrity"]
    cas.chmod(0o644)
    assert not checks(1)["cas.db_permissions"]
    cas.chmod(0o600)
    cas.write_bytes(b"corrupt database"*10)
    assert not checks(1)["cas_db_integrity"]
    policy.write_text("[gateway]\ncas_ttl_sec=31536001")
    cli("list",status=1)
    policy.write_text("")
    for name,command in [("tokens.json",("tokens","list")),("policies.toml",("list",))]:
        p=home/name
        backup=p.rename(home/(name+".bak"))
        p.symlink_to(backup)
        cli(*command,status=1)
        p.unlink()
        os.mkfifo(p,0o600)
        cli(*command,status=1)
        p.unlink()
        backup.rename(p)
    tokens=home/"tokens.json"
    tokens.write_text('{"tokens":{"a":{}}}')
    cli("tokens","list",status=1)
    tokens.unlink()
    config=home/"mcp.json"
    for raw in ['{"extra":'+'['*5000+']'*5000+'}', '{// comment\n}', 'invalid']:
        config.write_text(raw)
        cli("install","vscode","--output",config,"--apply",status=1)
        assert config.read_text()==raw and cli("tokens","list")["tokens"]==[]
    first=mint(0)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        jobs=[pool.submit(mint,i) for i in range(80)]
        cli("tokens","revoke",first)
        minted={job.result() for job in jobs}
    records=cli("tokens","list")["tokens"]
    assert len(records)==81 and {t["token_id"] for t in records}==minted|{first}
    assert [t["token_id"] for t in records if t["revoked"]]==[first]
    cli("tokens","create","--principal","alice","--harness","test","--scopes","native",status=1)
    (home/"registry.db").write_bytes(b"not a SQLite database"*10)
    assert not cli("list",status=1)["ok"]
