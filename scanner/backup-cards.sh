#!/bin/bash
# Daily backup for business-card-scanner data/ (cards.jsonl + card photos).
# Runs on your-server via cron; keeps 7 days of tar.gz under <app dir>/backups/.
# Usage: backup-cards.sh            (writes backups/cards-YYYYMMDD-HHMMSS.tar.gz)
# Cron:  0 3 * * * /home/ubuntu/business-card-scanner/backup-cards.sh >> /home/ubuntu/business-card-scanner/backups/backup.log 2>&1
set -euo pipefail
APP_DIR="$(cd "$(dirname "$0")" && pwd)"
BACKUP_DIR="$APP_DIR/backups"
mkdir -p "$BACKUP_DIR"
TS="$(date +%Y%m%d-%H%M%S)"
OUT="$BACKUP_DIR/cards-$TS.tar.gz"
tar -czf "$OUT" -C "$APP_DIR" data
# Keep 7 days (files older than 6 days are removed).
find "$BACKUP_DIR" -maxdepth 1 -name 'cards-*.tar.gz' -mtime +6 -delete
echo "$(date -Is) backup $OUT ($(du -h "$OUT" | cut -f1))"
