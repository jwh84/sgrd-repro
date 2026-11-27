#!/bin/bash
# As run_lemmas.sh, but also watches the resident memory (RSS) of the tamarin-prover process,
# kills it when RSS exceeds RSSKB, and records the peak RSS.
#
# Usage (from the repository root):
#   [TLIM=seconds] [RSSKB=KB] [MEM=5G] [EXTRA="extra tamarin args"] \
#     bash scripts/tamarin/run_guard.sh <model.spthy> <out-prefix> lemma1 [lemma2 ...]
#
# Writes <out-prefix>_<lemma>.txt and appends to <out-prefix>_timing.txt
# (fields: lemma, exit code, wall-clock, end reason, peak RSS in KB, extra arguments).
#
# Environment:
#   TLIM       wall-clock limit per lemma in seconds (default 1200)
#   RSSKB      RSS limit in KB (default 6000000, about 6 GB)
#   MEM        GHC heap limit passed as +RTS -M<MEM> -RTS (default 5G)
#   EXTRA      additional tamarin-prover arguments (default none)
#   MAUDE_LIB  Maude library directory; defaults to $HOME/opt/maude if that directory exists
#   TAMARIN    tamarin-prover executable (default: tamarin-prover on PATH; $HOME/.local/bin is prepended)
if [ -z "$MAUDE_LIB" ] && [ -d "$HOME/opt/maude" ]; then export MAUDE_LIB="$HOME/opt/maude"; fi
export PATH="$HOME/.local/bin:$PATH"
TAMARIN="${TAMARIN:-tamarin-prover}"
F="$1"; P="$2"; shift 2
mkdir -p "$(dirname "$P")"
LIM=${TLIM:-1200}; RL=${RSSKB:-6000000}
for L in "$@"; do
  OUT="${P}_${L}.txt"
  S=$(date +%s.%N)
  "$TAMARIN" --prove="$L" "$F" --auto-sources --derivcheck-timeout=0 $EXTRA +RTS -M${MEM:-5G} -RTS > "$OUT" 2>&1 &
  TP=$!
  WHY="done"; MAXR=0
  while kill -0 $TP 2>/dev/null; do
    R=$(ps -o rss= -p $TP 2>/dev/null | tr -d ' '); R=${R:-0}
    [ "$R" -gt "$MAXR" ] && MAXR=$R
    NOW=$(date +%s)
    if [ "$R" -gt "$RL" ]; then WHY="rss>${RL}KB"; kill -9 $TP; break; fi
    if [ $(( NOW - ${S%.*} )) -ge "$LIM" ]; then WHY="time>${LIM}s"; kill -9 $TP; break; fi
    sleep 2
  done
  wait $TP; RC=$?
  E=$(date +%s.%N)
  printf "%s\trc=%s\twall=%.1fs\tend=%s\tmaxrss=%sKB\textra=%s\n" "$L" "$RC" "$(echo "$E - $S" | bc)" "$WHY" "$MAXR" "$EXTRA" | tee -a "${P}_timing.txt"
  echo "# wall-clock: $(echo "$E - $S" | bc) s, exit code $RC, end=$WHY, max RSS ${MAXR} KB, extra='$EXTRA'" >> "$OUT"
done
