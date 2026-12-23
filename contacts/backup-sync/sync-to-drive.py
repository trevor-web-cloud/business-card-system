#!/usr/bin/env python3
"""Pull latest encrypted contacts backup from your-server and upload to
Google Drive root (only place allowed for backups). Idempotent: skips
files already in Drive root with same name+size. Keeps newest 14 daily
backups in Drive (older ones trashed, reversible). Also pulls the
newest monthly DB archive (contacts-YYYYMM.db.gz.gpg) when present.
Monthly archives are NEVER deleted (user rule 2026-12-23), on the
host or in Drive; this script has no archive-deletion logic. Prints one OK line;
exits non-zero on any failure. Ciphertext only - never decrypts."""
import hashlib, json, os, subprocess, sys
from pathlib import Path

BASE = Path.home() / "workspace/contacts-manager/backup-sync"
STAGE = BASE / "staging"
LOG = BASE / "sync.log"
SSH = ["ssh", "-i", str(Path.home() / ".ssh/your-server"),
       "-o", f"ProxyCommand=python3 {Path.home()}/workspace/your-server/ssh_proxy.py %h %p",
       "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=30",
       "ubuntu@203.0.113.10"]
DRIVE = os.environ.get("DRIVE_CLI", "/path/to/drive-cli")  # set DRIVE_CLI to your Google Drive CLI
KEEP = 14

def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=600, **kw)

def drive_list():
    q = "name contains 'contacts-manager-backup-' and trashed=false"
    r = run([DRIVE, "drive", "files", "list", "--params",
             json.dumps({"q": q, "pageSize": 100,
                         "fields": "files(id,name,size,parents,modifiedTime)"})])
    if r.returncode != 0:
        raise RuntimeError(f"drive list failed: {r.stderr[-500:]}")
    return json.loads(r.stdout).get("files", [])


def drive_list_archive():
    q = "name contains 'contacts-20' and name contains '.db.gz.gpg' and trashed=false"
    r = run([DRIVE, "drive", "files", "list", "--params",
             json.dumps({"q": q, "pageSize": 100,
                         "fields": "files(id,name,size,parents,modifiedTime)"})])
    if r.returncode != 0:
        raise RuntimeError(f"drive archive list failed: {r.stderr[-500:]}")
    return json.loads(r.stdout).get("files", [])

def sync_monthly_archive():
    """Upload newest monthly archive trio; archives are never deleted.
    Returns a status fragment for the OK line. No archive on host is
    not an error (monthly job may not have run yet)."""
    r = run(SSH + ["sudo ls -t /var/backups/contacts-manager/contacts-*.db.gz.gpg 2>/dev/null | head -1"])
    remote = r.stdout.strip()
    if r.returncode != 0 or not remote:
        return "archive=none-on-host"
    name = os.path.basename(remote)
    ym = name.replace("contacts-", "").replace(".db.gz.gpg", "")
    files = [name, name + ".sha256", f"contacts-{ym}.manifest.txt"]
    for f in files:
        local = STAGE / f
        with open(local, "wb") as fh:
            p = subprocess.run(SSH + [f"sudo cat /var/backups/contacts-manager/{f}"],
                               stdout=fh, stderr=subprocess.PIPE, timeout=600)
        if p.returncode != 0 or local.stat().st_size == 0:
            raise RuntimeError(f"archive pull failed {f}: {p.stderr.decode()[-500:]}")
    expect = (STAGE / (name + ".sha256")).read_text().split()[0]
    h = hashlib.sha256()
    with open(STAGE / name, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    if h.hexdigest() != expect:
        raise RuntimeError(f"archive sha256 mismatch local={h.hexdigest()} expect={expect}")
    size = (STAGE / name).stat().st_size
    existing_pairs = {(f["name"], str(f.get("size"))) for f in drive_list_archive()}
    uploaded = []
    for f in files:
        lsize = str((STAGE / f).stat().st_size)
        if (f, lsize) in existing_pairs:
            continue
        r = run([DRIVE, "drive", "+upload", str(STAGE / f), "--parent", "root"])
        if r.returncode != 0:
            raise RuntimeError(f"drive archive upload failed {f}: {(r.stdout + r.stderr)[-500:]}")
        uploaded.append(f)
    after = drive_list_archive()
    if (name, str(size)) not in {(f["name"], str(f.get("size"))) for f in after}:
        raise RuntimeError("drive archive verify failed: missing or size mismatch")
    gpg_names = sorted([f["name"] for f in after if f["name"].endswith(".db.gz.gpg")], reverse=True)
    for f in files:
        (STAGE / f).unlink(missing_ok=True)
    return (f"archive={name} archive_size={size} archive_sha256={expect} "
            f"archive_uploaded={','.join(uploaded) or 'none(already-in-drive)'} "
            f"drive_archives={len(gpg_names)} archive_deleted=never")


def main():
    STAGE.mkdir(parents=True, exist_ok=True)
    # Latest encrypted backup name on host
    r = run(SSH + ["sudo ls -t /var/backups/contacts-manager/contacts-manager-backup-*.tar.gz.gpg | head -1"])
    if r.returncode != 0 or not r.stdout.strip():
        raise RuntimeError(f"no encrypted backup on host: {r.stderr[-500:]}")
    remote = r.stdout.strip()
    name = os.path.basename(remote)
    date = name.replace("contacts-manager-backup-", "").replace(".tar.gz.gpg", "")
    files = [name, name + ".sha256", f"contacts-manager-backup-{date}.manifest.txt"]
    for f in files:
        local = STAGE / f
        with open(local, "wb") as fh:
            p = subprocess.run(SSH + [f"sudo cat /var/backups/contacts-manager/{f}"],
                               stdout=fh, stderr=subprocess.PIPE, timeout=600)
        if p.returncode != 0 or local.stat().st_size == 0:
            raise RuntimeError(f"pull failed {f}: {p.stderr.decode()[-500:]}")
    # Verify ciphertext sha256 against sidecar before upload
    expect = (STAGE / (name + ".sha256")).read_text().split()[0]
    h = hashlib.sha256()
    with open(STAGE / name, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    if h.hexdigest() != expect:
        raise RuntimeError(f"sha256 mismatch local={h.hexdigest()} expect={expect}")
    size = (STAGE / name).stat().st_size
    existing_pairs = {(f["name"], str(f.get("size"))) for f in drive_list()}
    uploaded = []
    for f in files:
        lsize = str((STAGE / f).stat().st_size)
        if (f, lsize) in existing_pairs:
            continue
        r = run([DRIVE, "drive", "+upload", str(STAGE / f), "--parent", "root"])
        if r.returncode != 0:
            raise RuntimeError(f"drive upload failed {f}: {(r.stdout + r.stderr)[-500:]}")
        uploaded.append(f)
    # Verify arrival + prune to newest KEEP daily backups (trash, reversible)
    after = drive_list()
    by_name = {f["name"]: f for f in after}
    if (name, str(size)) not in {(f["name"], str(f.get("size"))) for f in after}:
        raise RuntimeError("drive verify failed: backup missing or size mismatch")
    gpg_names = sorted([f["name"] for f in after if f["name"].endswith(".tar.gz.gpg")], reverse=True)
    trashed = []
    for old in gpg_names[KEEP:]:
        d = old.replace("contacts-manager-backup-", "").replace(".tar.gz.gpg", "")
        for victim in [old, old + ".sha256", f"contacts-manager-backup-{d}.manifest.txt"]:
            if victim in by_name:
                r = run([DRIVE, "drive", "files", "update", "--params",
                         json.dumps({"fileId": by_name[victim]["id"]}),
                         "--json", json.dumps({"trashed": True})])
                if r.returncode == 0:
                    trashed.append(victim)
    for f in files:
        (STAGE / f).unlink(missing_ok=True)
    archive_status = sync_monthly_archive()
    line = (f"OK file={name} size={size} sha256={expect} "
            f"uploaded={','.join(uploaded) or 'none(already-in-drive)'} "
            f"drive_backups={min(len(gpg_names), KEEP)} trashed={','.join(trashed) or 'none'} "
            + archive_status)
    with open(LOG, "a") as fh:
        fh.write(line + "\n")
    print(line)

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        msg = f"ERROR contacts backup sync: {e}"
        with open(LOG, "a") as fh:
            fh.write(msg + "\n")
        print(msg, file=sys.stderr)
        sys.exit(1)
