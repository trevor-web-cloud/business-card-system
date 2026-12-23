#!/bin/bash
# Contacts Manager daily encrypted backup (2026-12-23)
# Encrypts to the user's GPG public key only (your-backup-key,
# fingerprint YOUR_GPG_KEY_FINGERPRINT, use your own
# backup key). Private key is NOT on this host;
# restore requires the user's private key on their own computer.
# Scope matches the previous plaintext job: /var/lib/contacts-manager
# (SQLite via online-backup API + photos/ + attachments/). /etc/contacts-manager.env
# is intentionally excluded (contains secrets; recreate on restore).
# Retention: newest 14 encrypted backups (+ .sha256/.manifest sidecars).
# Legacy plaintext backup-*.tar.gz files are deleted only after a new
# encrypted backup succeeds.
set -euo pipefail
umask 077
export TZ=Asia/Taipei
DATE="$(date +%Y%m%d)"
DEST=/var/backups/contacts-manager
export GNUPGHOME=/etc/contacts-manager/gnupg
FPR=YOUR_GPG_KEY_FINGERPRINT
# Set FPR above to your own GPG public-key fingerprint before use.
if [ "$FPR" = "YOUR_GPG_KEY_FINGERPRINT" ]; then echo "ERROR=set FPR to your GPG key fingerprint first" >&2; exit 1; fi
mkdir -p "$DEST"
STAGE="$(mktemp -d /var/backups/contacts-manager/.stage.XXXXXX)"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/contacts-manager"
python3 - << 'PYEOF' "$STAGE/contacts-manager/contacts.db"
import sqlite3, sys
src = sqlite3.connect("file:/var/lib/contacts-manager/contacts.db?mode=ro", uri=True)
dst = sqlite3.connect(sys.argv[1])
src.backup(dst)
dst.close(); src.close()
PYEOF
cp -a /var/lib/contacts-manager/photos "$STAGE/contacts-manager/photos"
# Interaction attachments (interview files) live beside photos; include when present.
if [ -d /var/lib/contacts-manager/attachments ]; then
  cp -a /var/lib/contacts-manager/attachments "$STAGE/contacts-manager/attachments"
fi
PLAIN="$STAGE/contacts-manager-backup-$DATE.tar.gz"
tar czf "$PLAIN" -C "$STAGE" contacts-manager
tar tzf "$PLAIN" > "$STAGE/listing.txt"
FILES="$(wc -l < "$STAGE/listing.txt")"
PLAIN_SHA="$(sha256sum "$PLAIN" | awk '{print $1}')"
ENC_NAME="contacts-manager-backup-$DATE.tar.gz.gpg"
ENC_TMP="$DEST/.$ENC_NAME.tmp"
gpg --batch --yes --trust-model always --encrypt --recipient "$FPR" \
    --output "$ENC_TMP" "$PLAIN"
if [ ! -s "$ENC_TMP" ] || ! { gpg --batch --list-packets "$ENC_TMP" 2>/dev/null || true; } | grep -q ':pubkey enc packet:'; then
  rm -f "$ENC_TMP"
  echo "ERROR=gpg ciphertext structural check failed" >&2
  exit 1
fi
mv "$ENC_TMP" "$DEST/$ENC_NAME"
chmod 600 "$DEST/$ENC_NAME"
ENC_SHA="$(sha256sum "$DEST/$ENC_NAME" | awk '{print $1}')"
ENC_SIZE="$(stat -c %s "$DEST/$ENC_NAME")"
printf '%s  %s\n' "$ENC_SHA" "$ENC_NAME" > "$DEST/$ENC_NAME.sha256"
cat > "$DEST/contacts-manager-backup-$DATE.manifest.txt" << MEOF
backup=contacts-manager
date=$DATE
file=$ENC_NAME
encrypted_size=$ENC_SIZE
encrypted_sha256=$ENC_SHA
plaintext_sha256=$PLAIN_SHA
plaintext_files=$FILES
enc_recipient=your-backup-key
enc_key_fingerprint=$FPR
restore=gpg --decrypt $ENC_NAME > contacts-manager-backup-$DATE.tar.gz then verify sha256 equals plaintext_sha256, then tar xzf and restore contacts.db + photos/ + attachments/ into /var/lib/contacts-manager (recreate /etc/contacts-manager.env separately)
MEOF
chmod 600 "$DEST/$ENC_NAME.sha256" "$DEST/contacts-manager-backup-$DATE.manifest.txt"
# Retention: keep newest 14 encrypted backups with their sidecars.
ls -t "$DEST"/contacts-manager-backup-*.tar.gz.gpg 2>/dev/null | tail -n +15 | while read -r old; do
  base="${old%.tar.gz.gpg}"
  rm -f "$old" "$old.sha256" "$base.manifest.txt"
done
# Legacy plaintext backups: remove only now that encryption succeeded.
rm -f "$DEST"/backup-*.tar.gz
echo "OK file=$ENC_NAME size=$ENC_SIZE sha256=$ENC_SHA plaintext_sha256=$PLAIN_SHA files=$FILES"
