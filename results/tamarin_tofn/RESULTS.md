# Tamarin t-of-n models: results (release thesis-v1.3)

This directory holds the Tamarin outputs for the threshold configurations
2-of-3, 2-of-4 and 3-of-4 of the online restoration exchange, together with the
2-of-2 baseline. Models are in `models/tofn/` (2-of-2: `models/sgrd_restore.spthy`),
generators and runners in `scripts/tamarin/`.

## Model

The 2-of-2 model is generalised by replicated secret sharing.

- K_e is a tuple of shares p_T, one for each holder subset T of size t-1.
  Holder Hi holds every p_T with i not in T. Any t holders together hold all
  shares; any t-1 holders (that is, some T) lack p_T. No equational theory is
  needed.
- The platform has one accept rule per holder set of size t and per episode
  (Ep1, Ep2). Each accept rule checks the custody attestation and the t token
  signatures.
- Request, custody attestation, holder release, corruption rules, the two
  episodes and the restrictions are as in the 2-of-2 model.
- Lemmas carry the meaning of the 2-of-2 lemmas over to t:
  `threshold_authorisation` requires, for t distinct holders, that each signed
  or is corrupted; `ke_secrecy` holds unless t distinct holders or the
  attestation key AK are corrupted. Two controls: `ke_secrecy_without_ak_condition`
  (expected to be falsified) and `ke_leaks_if_*_corrupt` (exists-trace: K_e
  leaks when t holders are corrupted while the other holders and AK are not).
- Added lemmas: `executable_without_third_holder` / `executable_only_two_holders` /
  `executable_only_t_holders` (acceptance with the remaining n-t holders never
  signing in any episode), `accept_pair_in_cfg` / `accept_set_in_cfg`, and for
  t = 3 `ke_secret_with_t_minus_1_corrupt` and its non-vacuity witness
  `t_minus_1_corrupt_with_accept_possible`.

Replicated secret sharing is a symbolic stand-in for threshold re-encryption;
the cryptographic security of the threshold scheme itself is assumed, not
proved. Results concern the protocol flow (request, token, custody
attestation, acceptance).

## Environment

- Tamarin 1.12.0 (git revision 82780bba), Maude 3.5.1, WSL Ubuntu 24.04 with 7 GB memory.
- Every run: `tamarin-prover --prove=<lemma> <model> --auto-sources --derivcheck-timeout=0 +RTS -M5G -RTS`,
  one lemma per process, one process at a time.
- `scripts/tamarin/run_lemmas.sh`: wall-clock limit 1200 s per lemma (exit code 137 = killed at the limit).
- `scripts/tamarin/run_guard.sh`: same, plus a resident-memory limit of 6 GB; records peak RSS.
- "Steps" and "time" below are the `steps` and `processing time` printed in each
  output's `summary of summaries`. Peak RSS is given where `run_guard.sh` was used.
- Each output ends with a `# wall-clock` line appended by the runner; each prefix
  has a `<prefix>_timing.txt` with one line per lemma.

## Files

| Model (`models/tofn/`) | Configuration | Origin | Output prefix |
|---|---|---|---|
| `sgrd_restore_2of3.spthy` | 2-of-3, accept input `<sig_a, sig_b, cust>` | hand-written | `r3_` |
| `sgrd_restore_2of3_custfirst.spthy` | 2-of-3, accept input `<cust, sig_a, sig_b>` | `sgrd_restore_2of3.spthy` with input order changed | `r3cf_` |
| `sgrd_restore_2of3_gen.spthy` | 2-of-3, cust first | `gen_tofn.py 2 3` | `g23_` |
| `sgrd_restore_2of4.spthy` | 2-of-4, accept input `<sig_a, sig_b, cust>` | `gen_2ofn.py 4` | `r4_` |
| `sgrd_restore_2of4_custfirst.spthy` | 2-of-4, accept input `<cust, sig_a, sig_b>` | `sgrd_restore_2of4.spthy` with input order changed | `r4cf_` |
| `sgrd_restore_3of4_gen.spthy` | 3-of-4, cust first | `gen_tofn.py 3 4` | `g34_` |
| `sgrd_restore_3of4_pos{1,2,3}.spthy` | 3-of-4, accept input `<cust, sig_j, ...>` plus `threshold_authorisation_pos` (position j) and `accept_distinct` | `gen_tofn_pos.py 3 4 j`, theory renamed | `g34p1_`, `g34p2_`, `g34p3_` |
| `sgrd_restore_3of4_akwit.spthy` | 3-of-4, `sgrd_restore_3of4_gen.spthy` plus three exists-trace lemmas for the AK control | hand-extended | `g34akw_` |
| `models/sgrd_restore.spthy` | 2-of-2 baseline | thesis-v1.2 | `r2_all.txt` |

The generators write to standard output; regenerated files are byte-identical
to the committed ones (for `pos{1,2,3}` after renaming the theory to
`SGRD_Restore_3of4_pos<j>`):

```bash
python scripts/tamarin/gen_tofn.py 2 3      > models/tofn/sgrd_restore_2of3_gen.spthy
python scripts/tamarin/gen_tofn.py 3 4      > models/tofn/sgrd_restore_3of4_gen.spthy
python scripts/tamarin/gen_2ofn.py 4        > models/tofn/sgrd_restore_2of4.spthy
python scripts/tamarin/gen_tofn_pos.py 3 4 1 | sed '1s/3of4/3of4_pos1/' > models/tofn/sgrd_restore_3of4_pos1.spthy
```

## 2-of-2 (baseline, `r2_all.txt`)

All eight lemmas in one invocation; total processing time 13.98 s.

| Lemma | Verdict | Steps |
|---|---|---|
| executable (exists-trace) | verified | 17 |
| executable_two_episodes (exists-trace) | verified | 32 |
| token_one_time | verified | 40 |
| custody_bound | verified | 112 |
| threshold_authorisation | verified | 78 |
| ke_secrecy | verified | 23 |
| ke_secrecy_without_ak_condition (control) | falsified (trace found) | 12 |
| ke_leaks_if_both_holders_corrupt (control, exists-trace) | verified | 7 |

## 2-of-3

Model `sgrd_restore_2of3.spthy` (prefix `r3_`, original input order) and
`sgrd_restore_2of3_custfirst.spthy` (prefix `r3cf_`, cust first). Runner
`run_lemmas.sh`. The two input orders give the same verdict for every lemma.

| Lemma | r3 verdict | r3 steps | r3 time | r3cf verdict | r3cf steps | r3cf time |
|---|---|---|---|---|---|---|
| executable (exists-trace) | verified | 17 | 67.38 s | verified | 17 | 54.40 s |
| executable_without_third_holder (exists-trace) | verified | 21 | 17.30 s | verified | 21 | 15.75 s |
| executable_two_episodes (exists-trace) | verified | 32 | 31.63 s | verified | 32 | 28.04 s |
| token_one_time | verified | 304 | 22.62 s | verified | 304 | 18.42 s |
| custody_bound | verified | 1100 | 141.01 s | verified | 104 | 21.97 s |
| threshold_authorisation | verified | 671 | 54.04 s | verified | 1247 | 83.10 s |
| accept_pair_in_cfg | verified | 284 | 13.44 s | verified | 284 | 11.14 s |
| ke_secrecy | verified | 98 | 23.58 s | verified | 98 | 19.82 s |
| ke_secrecy_without_ak_condition (control) | falsified (trace found) | 14 | 17.94 s | falsified (trace found) | 14 | 15.14 s |
| ke_leaks_if_two_holders_corrupt (control, exists-trace) | verified | 9 | 12.97 s | verified | 9 | 10.69 s |

Generator cross-check (`sgrd_restore_2of3_gen.spthy`, prefix `g23_`):
custody_bound verified, 104 steps, 14.56 s; ke_secrecy verified, 98 steps, 20.95 s.

## 2-of-4

Model `sgrd_restore_2of4.spthy` (prefix `r4_`), runner `run_lemmas.sh`.
custody_bound is proved on `sgrd_restore_2of4_custfirst.spthy` (prefix `r4cf_`),
which differs only in the order of the accept rules' input tuple (cust first);
in the original order it did not terminate within 1200 s (`r4_custody_bound.txt`,
exit code 137).

| Lemma | Model | Verdict | Steps | Time |
|---|---|---|---|---|
| executable (exists-trace) | 2of4 | verified | 17 | 397.43 s |
| executable_only_two_holders (exists-trace) | 2of4 | verified | 22 | 55.26 s |
| executable_two_episodes (exists-trace) | 2of4 | verified | 32 | 159.12 s |
| token_one_time | 2of4 | verified | 1540 | 108.10 s |
| custody_bound | 2of4_custfirst | verified | 350 | 56.49 s |
| threshold_authorisation | 2of4 | verified | 3191 | 357.68 s |
| ke_secrecy | 2of4 | verified | 292 | 102.10 s |
| ke_secrecy_without_ak_condition (control) | 2of4 | falsified (trace found) | 16 | 37.75 s |
| ke_leaks_if_two_holders_corrupt (control, exists-trace) | 2of4 | verified | 11 | 30.05 s |

## 3-of-4

Model `sgrd_restore_3of4_gen.spthy` (prefix `g34_`), runner `run_lemmas.sh`.

| Lemma | Verdict | Steps | Time |
|---|---|---|---|
| executable (exists-trace) | verified | 19 | 137.14 s |
| executable_only_t_holders (exists-trace) | verified | 24 | 54.89 s |
| executable_two_episodes (exists-trace) | verified | 36 | 511.27 s |
| token_one_time | verified | 620 | 87.70 s |
| custody_bound | verified | 190 | 54.61 s |
| accept_set_in_cfg | verified | 4050 | 78.09 s |
| ke_secrecy | verified | 483 | 152.36 s |
| ke_secret_with_t_minus_1_corrupt | verified | 2848 | 985.16 s |
| t_minus_1_corrupt_with_accept_possible (exists-trace) | verified | 28 | 103.91 s |
| ke_leaks_if_t_holders_corrupt (control, exists-trace) | verified | 13 | 57.15 s |
| threshold_authorisation | not terminated within 1200 s (exit 137); proved by split, below | – | – |
| ke_secrecy_without_ak_condition (control) | not terminated within 1200 s (exit 137); counterexample shown by witnesses, below | – | – |

### 3-of-4 threshold authorisation (runner `run_guard.sh`)

`threshold_authorisation` is proved as the conjunction of three per-position
lemmas and `accept_distinct`.

| Lemma | Model | Verdict | Steps | Time | Peak RSS |
|---|---|---|---|---|---|
| threshold_authorisation_pos (position 1) | 3of4_pos1 | verified | 550 | 96.49 s | 1,012,944 KB |
| threshold_authorisation_pos (position 2) | 3of4_pos2 | verified | 550 | 106.13 s | 1,035,428 KB |
| threshold_authorisation_pos (position 3) | 3of4_pos3 | verified | 550 | 106.82 s | 1,016,268 KB |
| accept_distinct | 3of4_pos1 | verified | 149 | 46.43 s | 405,856 KB |

### 3-of-4 AK control (runner `run_guard.sh`)

The counterexample to `ke_secrecy_without_ak_condition` is shown by two
narrowed exists-trace witness lemmas in `sgrd_restore_3of4_akwit.spthy`; both
are verified.

| Lemma | Verdict | Steps | Time | Peak RSS |
|---|---|---|---|---|
| ke_leak_ak_only (AK corrupted, no holder corrupted, K_e known) | verified | 27 | 140.12 s | 1,430,864 KB |
| ke_leak_ak_plus_one_holder (AK and H1 corrupted, H2-H4 not, K_e known) | verified | 25 | 354.85 s | 2,814,648 KB |

The same file also contains `ke_secrecy_without_ak_condition_negated`, the
direct exists-trace negation; it is not used for any reported result and its
run is not included.

## Why the reformulations preserve the verdicts

- **Input tuple order** (`custfirst`, `pos j`): only the order of the
  components inside the accept rules' `In(<...>)` changes. The adversary can
  build and split tuples freely, so a tuple in either order can be produced
  exactly when each component is known. The checks (`Eq`), the action facts
  (`Accept`, `AcceptBy`) and all other rules are unchanged, so both models have
  the same set of traces and every lemma has the same truth value; only the
  order in which Tamarin solves goals changes. On 2-of-3 all ten verdicts agree
  between the two orders.
- **Threshold authorisation split**: the lemma has the form
  `All x. AcceptBy(x) ==> (D & C1 & ... & Ct)`, where D states that the
  accepted holders are distinct and Cj that the j-th holder signed or is
  corrupted. Since `All x.(A ==> B & C)` is equivalent to
  `(All x.(A ==> B)) & (All x.(A ==> C))`, proving `accept_distinct` (D) and
  `threshold_authorisation_pos` for j = 1..t proves the original lemma. The
  position-j lemma is proved in the variant whose j-th signature directly
  follows cust; by the previous point that variant has the same traces.
- **AK control witnesses**: each witness formula implies the negation of
  `ke_secrecy_without_ak_condition` (K_e is known while fewer than three
  holders are corrupted). A verified witness therefore exhibits a trace that
  violates the all-traces lemma, which is the same as that lemma being
  falsified.

## Reproducing

From the repository root, with Tamarin and Maude installed (see the runners'
headers for `MAUDE_LIB`, `TAMARIN`, `TLIM`, `RSSKB`, `MEM`). Outputs go to
`out/tamarin_tofn/` so the committed results are not overwritten.

```bash
M=models/tofn; O=out/tamarin_tofn; R=scripts/tamarin
# 2-of-3, original order (r3) and cust first (r3cf)
L23="executable executable_without_third_holder executable_two_episodes token_one_time custody_bound threshold_authorisation accept_pair_in_cfg ke_secrecy ke_secrecy_without_ak_condition ke_leaks_if_two_holders_corrupt"
bash $R/run_lemmas.sh $M/sgrd_restore_2of3.spthy $O/r3 $L23
bash $R/run_lemmas.sh $M/sgrd_restore_2of3_custfirst.spthy $O/r3cf $L23
# 2-of-4 (custody_bound on the cust-first model)
bash $R/run_lemmas.sh $M/sgrd_restore_2of4.spthy $O/r4 executable executable_only_two_holders executable_two_episodes token_one_time threshold_authorisation ke_secrecy ke_secrecy_without_ak_condition ke_leaks_if_two_holders_corrupt
bash $R/run_lemmas.sh $M/sgrd_restore_2of4_custfirst.spthy $O/r4cf custody_bound
# 3-of-4
bash $R/run_lemmas.sh $M/sgrd_restore_3of4_gen.spthy $O/g34 executable executable_only_t_holders executable_two_episodes token_one_time custody_bound accept_set_in_cfg ke_secrecy ke_secret_with_t_minus_1_corrupt t_minus_1_corrupt_with_accept_possible ke_leaks_if_t_holders_corrupt
# 3-of-4 threshold authorisation, split by position
bash $R/run_guard.sh $M/sgrd_restore_3of4_pos1.spthy $O/g34p1 threshold_authorisation_pos accept_distinct
bash $R/run_guard.sh $M/sgrd_restore_3of4_pos2.spthy $O/g34p2 threshold_authorisation_pos
bash $R/run_guard.sh $M/sgrd_restore_3of4_pos3.spthy $O/g34p3 threshold_authorisation_pos
# 3-of-4 AK control witnesses
bash $R/run_guard.sh $M/sgrd_restore_3of4_akwit.spthy $O/g34akw ke_leak_ak_only ke_leak_ak_plus_one_holder
```

Times depend on the machine; the verdicts are the claim.
