#!/bin/bash
# Prove lemmas one at a time, one tamarin-prover process per lemma, with a wall-clock limit.
#
# Usage (from the repository root):
#   [TLIM=seconds] [MEM=5G] bash scripts/tamarin/run_lemmas.sh <model.spthy> <out-prefix> lemma1 [lemma2 ...]
#
# Writes <out-prefix>_<lemma>.txt (full Tamarin output plus a trailing "# wall-clock" line)
# and appends one line per lemma to <out-prefix>_timing.txt.
#
# Environment:
#   TLIM       wall-clock limit per lemma in seconds (default 1200); exit code 137 = killed at the limit
#   MEM        GHC heap limit passed as +RTS -M<MEM> -RTS (default 5G)
#   MAUDE_LIB  Maude library directory; defaults to $HOME/opt/maude if that directory exists
#   TAMARIN    tamarin-prover executable (default: tamarin-prover on PATH; $HOME/.local/bin is prepended)
if [ -z "$MAUDE_LIB" ] && [ -d "$HOME/opt/maude" ]; then export MAUDE_LIB="$HOME/opt/maude"; fi
export PATH="$HOME/.local/bin:$PATH"
TAMARIN="${TAMARIN:-tamarin-prover}"
F="$1"; P="$2"; shift 2
mkdir -p "$(dirname "$P")"
for L in "$@"; do
  OUT="${P}_${L}.txt"
  S=$(date +%s.%N)
  timeout -s KILL ${TLIM:-1200} "$TAMARIN" --prove="$L" "$F" --auto-sources --derivcheck-timeout=0 +RTS -M${MEM:-5G} -RTS > "$OUT" 2>&1
  RC=$?
  E=$(date +%s.%N)
  printf "%s\trc=%s\twall=%.1fs\n" "$L" "$RC" "$(echo "$E - $S" | bc)" | tee -a "${P}_timing.txt"
  echo "# wall-clock: $(echo "$E - $S" | bc) s, exit code $RC (137 = killed at the ${TLIM:-1200} s limit)" >> "$OUT"
done
