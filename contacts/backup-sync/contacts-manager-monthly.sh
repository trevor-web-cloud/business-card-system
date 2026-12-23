#!/bin/bash
# Contacts Manager monthly DB archive + VACUUM maintenance (2026-12-23)
# Main data fully retained; search unaffected (no old-data eviction).
# 1) One independent database file per month: consistent SQLite snapshot
#    (online-backup API) contacts-YYYYMM.db, independently queryable
# 2) gzip compress + GPG public-key encryption (your-backup-key, same key as
#    daily backup; private key NOT on this host)
# 3) Monthly archives are NEVER deleted (user rule 2026-12-23): one
#    archive database per month, kept permanently on host and in Drive.
#    This script contains no old-archive deletion logic.
# 4) Main DB VACUUM + ANALYZE + integrity_check, results logged
# Failure leaves a log line and does not stop the service.
set -uo pipefail
umask 077
export TZ=Asia/Taipei
YM="$(date +%Y%m)"
DEST=/var/backups/contacts-manager
DB=/var/lib/contacts-manager/contacts.db
LOG=/var/log/contacts-manager-monthly.log
export GNUPGHOME=/etc/contacts-manager/gnupg
FPR=YOUR_GPG_KEY_FINGERPRINT
# Set FPR above to your own GPG public-key fingerprint before use.
if [ "$FPR" = "YOUR_GPG_KEY_FINGERPRINT" ]; then echo "ERROR=set FPR to your GPG key fingerprint first" >&2; exit 1; fi
mkdir -p "$DEST"
log() { echo "$(date '+%Y-%m-%d %H:%M:%S %Z') $*" | tee -a "$LOG"; }
fail() { log "ERROR monthly archive $YM: $*"; exit 1; }

STAGE="$(mktemp -d "$DEST/.mstage.XXXXXX")" || fail "mktemp"
trap 'rm -rf "$STAGE"' EXIT

# Pre-check + consistent snapshot
python3 - "$DB" "$STAGE/contacts-$YM.db" << 'PYEOF' || fail "snapshot"
import sqlite3, sys
src = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
ic = src.execute("PRAGMA integrity_check").fetchone()[0]
if ic != "ok":
    print(f"integrity_check={ic}", file=sys.stderr); sys.exit(1)
dst = sqlite3.connect(sys.argv[2])
src.backup(dst)
n = dst.execute("SELECT COUNT(*) FROM contacts").fetchone()[0]
dst.close(); src.close()
print(f"snapshot_contacts={n}")
PYEOF

PLAIN="$STAGE/contacts-$YM.db.gz"
gzip -c "$STAGE/contacts-$YM.db" > "$PLAIN" || fail "gzip"
PLAIN_SHA="$(sha256sum "$PLAIN" | awk '{print $1}')"
ENC_NAME="contacts-$YM.db.gz.gpg"
ENC_TMP="$DEST/.$ENC_NAME.tmp"
gpg --batch --yes --trust-model always --encrypt --recipient "$FPR" \
    --output "$ENC_TMP" "$PLAIN" || { rm -f "$ENC_TMP"; fail "gpg encrypt"; }
if [ ! -s "$ENC_TMP" ] || ! { gpg --batch --list-packets "$ENC_TMP" 2>/dev/null || true; } | grep -q ':pubkey enc packet:'; then
  rm -f "$ENC_TMP"; fail "ciphertext structural check"
fi
mv "$ENC_TMP" "$DEST/$ENC_NAME"
chmod 600 "$DEST/$ENC_NAME"
ENC_SHA="$(sha256sum "$DEST/$ENC_NAME" | awk '{print $1}')"
ENC_SIZE="$(stat -c %s "$DEST/$ENC_NAME")"
printf '%s  %s\n' "$ENC_SHA" "$ENC_NAME" > "$DEST/$ENC_NAME.sha256"
cat > "$DEST/contacts-$YM.manifest.txt" << MEOF
archive=contacts-manager-monthly-db
month=$YM
file=$ENC_NAME
encrypted_size=$ENC_SIZE
encrypted_sha256=$ENC_SHA
plaintext_sha256=$PLAIN_SHA
enc_recipient=your-backup-key
enc_key_fingerprint=$FPR
restore=gpg --decrypt $ENC_NAME > contacts-$YM.db.gz then verify sha256 equals plaintext_sha256, then gunzip to get contacts-$YM.db, an independent SQLite database that can be opened and queried directly (DB snapshot only; photos are in the daily backup). Monthly archives are never deleted.
MEOF
chmod 600 "$DEST/$ENC_NAME.sha256" "$DEST/contacts-$YM.manifest.txt"
log "OK archive file=$ENC_NAME size=$ENC_SIZE sha256=$ENC_SHA plaintext_sha256=$PLAIN_SHA"

# No retention pruning: monthly archives are never deleted.

# Main DB maintenance as the service user (brief lock during VACUUM).
sudo -u contacts-mgr python3 - "$DB" << 'PYEOF' >> "$LOG" 2>&1
import os, sqlite3, sys, time
p = sys.argv[1]
before = os.path.getsize(p)
c = sqlite3.connect(p, timeout=30)
c.execute("PRAGMA busy_timeout=30000")
t0 = time.time()
c.execute("VACUUM")
c.execute("ANALYZE")
ic = c.execute("PRAGMA integrity_check").fetchone()[0]
n = c.execute("SELECT COUNT(*) FROM contacts").fetchone()[0]
c.close()
print(f"maintenance vacuum+analyze ok integrity={ic} contacts={n} "
      f"db_bytes {before}->{os.path.getsize(p)} elapsed={time.time()-t0:.2f}s")
PYEOF
[ $? -eq 0 ] || fail "vacuum maintenance (archive already saved)"
tail -1 "$LOG"
log "OK monthly done $YM"
