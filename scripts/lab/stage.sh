#!/usr/bin/env bash
set -euo pipefail
dst=/var/tmp/soc_lab_inputs
if ! sudo test -d "$dst"; then sudo install -d -o socadmin -g splunk -m 750 "$dst"; fi
test "$(sudo stat -c '%U:%G:%a' "$dst")" = socadmin:splunk:750
case "$1" in
 recorded) files=(normalized/DS-*.jsonl);;
 dev11|pilot11|control11_a|control11_b|dev|pilot|control_a|control_b|replay) files=(sets/"$1"/*.jsonl);;
 *) exit 2;;
esac
for f in "${files[@]}"; do
 name=$(basename "$f")
 label="$1"
 if [[ "$label" == recorded ]]; then label=$(basename "$f" .jsonl); fi
 target="$dst/$label-$name"
 if sudo test -e "$target"; then sudo cmp "$f" "$target"; else sudo install -m 640 -o socadmin -g splunk "$f" "$target"; fi
done
