# t-of-n 복제 비밀 분산 모델 생성기 (gen_2ofn.py 의 일반화, 받아들이는 규칙 입력은 cust 를 맨 앞에 둔다)
# 조각: 크기 t-1 인 보유자 부분집합 T 마다 하나(C(n, t-1)개). 보유자 Hi 는 i 가 들어 있지 않은 T 의 조각을 모두 가진다.
#   -> 어느 t 명이든 모든 조각을 모으고, t-1 명(= 어떤 T)은 p_T 하나가 빈다.
# 받아들이는 규칙: 크기 t 인 보유자 집합마다, 회차(Ep1, Ep2)마다 하나.
# 사용: python gen_tofn_pos.py t n j > 파일.spthy   (PYTHONIOENCODING=utf-8 필요할 수 있음)
# gen_tofn.py 와 같되, 받아들이는 규칙 입력을 <cust, sig_j, 나머지...> 순서로 두고(뜻은 같고 탐색 순서만 바뀜)
# 위치 j 하나에 대한 임계 인가 보조정리 threshold_authorisation_pos 와 accept_distinct 를 덧붙인다.
import sys
from itertools import combinations

sys.stdout.reconfigure(encoding="utf-8", newline="\n")  # byte-identical output on any platform

t, n, POS = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
assert 1 <= t <= n
idx = list(range(1, n + 1))
H = [f"H{i}" for i in idx]
subsets = list(combinations(idx, t - 1))          # 조각 색인
sets_t = list(combinations(idx, t))               # 받아들이는 보유자 집합

def pname(T):
    return "~p" + ("".join(map(str, T)) if T else "0")

def tup(xs):
    xs = list(xs)
    return xs[0] if len(xs) == 1 else "<" + ", ".join(xs) + ">"

def share_of(i):
    return tup(pname(T) for T in subsets if i not in T)

key = tup(pname(T) for T in subsets)
cfg = ", ".join(H)
cfgS = ", ".join("$" + h for h in H)
qv = " ".join(H)
A = [f"Ha{j}" for j in range(1, t + 1)]           # 받아들인 보유자 변수
Aq = " ".join(A)
Ac = ", ".join(A)

out = []
w = out.append
w(f"theory SGRD_Restore_{t}of{n}\nbegin\n")
w(f"""/*
  SGRD 온라인 복원 기호 모델 — {t}-of-{n} 시험판(gen_tofn.py 로 생성, 원 모델 sgrd_restore.spthy 의 일반화).
  복제 비밀 분산: 크기 {t-1} 인 보유자 부분집합마다 조각 하나, 모두 {len(subsets)}개.
  K_e = {key.replace('~', '')}.
  보유자 Hi 는 자기가 들어 있지 않은 부분집합의 조각을 모두 가진다(보유자마다 {sum(1 for T in subsets if 1 not in T)}개).
  플랫폼은 Cfg 의 서로 다른 {t} 명의 토큰 서명과 관리권 증명을 확인하면 받아들인다(집합마다 규칙 하나, 회차마다).
*/
""")
w("builtins: asymmetric-encryption, signing, hashing\n")
w("""rule Holder_Init:
  [ Fr(~sk) ] --[ HolderInit($H) ]-> [ !LtkH($H, ~sk), !PkH($H, pk(~sk)), Out(pk(~sk)) ]

rule Issuer_Init:
  [ Fr(~sk) ] --[ IssuerInit($I) ]-> [ !LtkI($I, ~sk), !PkI($I, pk(~sk)), Out(pk(~sk)) ]
""")
frs = ", ".join(f"Fr({pname(T)})" for T in subsets)
pks = ", ".join(f"!PkH($H{i}, pk{i})" for i in idx)
neqs = "".join(f"Neq($H{a}, $H{b}), " for a, b in combinations(idx, 2))
shares = ",\n    ".join(f"!Share($H{i}, $S, $I, {share_of(i)})" for i in idx)
w(f"""rule Register:
  [ Fr(~ak), {frs}, Fr(~ep1), Fr(~ep2),
    {pks}, !PkI($I, pkI) ]
  --[ KeyOf($S, {cfgS}, {key}),
      {neqs}Once($S) ]->
  [ !AK($S, ~ak), !PkAK($S, pk(~ak)), Out(pk(~ak)),
    {shares},
    !Cfg($S, {cfgS}, $I),
    Ep1($S, ~ep1, ~ep2), Out(<~ep1, ~ep2>) ]
""")
w("""rule Corrupt_Holder:
  [ !LtkH($H, sk), !Share($H, S, I, p) ] --[ CorruptH($H) ]-> [ Out(<sk, p>) ]

rule Corrupt_Issuer:
  [ !LtkI($I, sk) ] --[ CorruptI($I) ]-> [ Out(sk) ]

rule Corrupt_AK:
  [ !AK($S, ak) ] --[ CorruptAK($S) ]-> [ Out(ak) ]

rule Platform_Request_1:
  [ Ep1(S, ep, nxt), !AK(S, ak), Fr(~n), Fr(~e), Fr(~hsafe), Fr(~hatt) ]
  --[ Request(S, ep, ~n, pk(~e)) ]->
  [ Waiting1(S, ep, nxt, ~n, ~e, ~hsafe, ~hatt),
    Out(<<'req', S, ep, ~n, ~hsafe, ~hatt, pk(~e)>, sign(<'req', S, ep, ~n, ~hsafe, ~hatt, pk(~e)>, ak)>) ]

rule Platform_Request_2:
  [ Ep2(S, ep), !AK(S, ak), Fr(~n), Fr(~e), Fr(~hsafe), Fr(~hatt) ]
  --[ Request(S, ep, ~n, pk(~e)) ]->
  [ Waiting2(S, ep, ~n, ~e, ~hsafe, ~hatt),
    Out(<<'req', S, ep, ~n, ~hsafe, ~hatt, pk(~e)>, sign(<'req', S, ep, ~n, ~hsafe, ~hatt, pk(~e)>, ak)>) ]

rule Issuer_Custody:
  [ !LtkI(I, skI), In(<S, ep, n>) ]
  --[ CustodyRegained(I, S, ep, n) ]->
  [ Out(sign(<'cust', S, ep, n>, skI)) ]

rule Holder_Release:
  [ !LtkH(H, skH), !Share(H, S, I, p), !PkAK(S, pkak), !PkI(I, pkI),
    In(<<'req', S, ep, n, hs, ha, pke>, rsig, cust>) ]
  --[ Eq(verify(rsig, <'req', S, ep, n, hs, ha, pke>, pkak), true),
      Eq(verify(cust, <'cust', S, ep, n>, pkI), true),
      HolderSigned(H, S, ep, n, hs, ha, pke) ]->
  [ Out(<sign(<'tok', S, ep, n, hs, ha, h(cust), pke>, skH), aenc(<'share', S, ep, n, p>, pke)>) ]
""")
for epi in (1, 2):
    for st in sets_t:
        wait = "Waiting1(S, ep, nxt, n, e, hs, ha)" if epi == 1 else "Waiting2(S, ep, n, e, hs, ha)"
        post = "[ Ep2(S, nxt) ]" if epi == 1 else "[ ]"
        pkprem = ", ".join(f"!PkH(H{a}, pk{j})" for j, a in enumerate(st, 1))
        sigs = ", ".join(f"sig{j}" for j in [POS] + [x for x in range(1, t + 1) if x != POS])
        eqs = "".join(f"      Eq(verify(sig{j}, <'tok', S, ep, n, hs, ha, h(cust), pk(e)>, pk{j}), true),\n"
                      for j in range(1, t + 1))
        accH = ", ".join(f"H{a}" for a in st)
        w(f"""rule Platform_Accept_{epi}_{''.join(map(str, st))}:
  [ {wait}, !Cfg(S, {cfg}, I),
    {pkprem}, !PkI(I, pkI), In(<cust, {sigs}>) ]
  --[ Eq(verify(cust, <'cust', S, ep, n>, pkI), true),
{eqs}      Accept(S, ep, n), AcceptBy(S, {accH}, I, ep, n, hs, ha, pk(e)) ]->
  {post}
""")
w("""restriction Eq: "All x y #i. Eq(x, y) @ i ==> x = y"
restriction Neq: "All x y #i. Neq(x, y) @ i ==> not (x = y)"
restriction Once: "All S #i #j. Once(S) @ i & Once(S) @ j ==> #i = #j"
restriction OneHolderKey: "All H #i #j. HolderInit(H) @ i & HolderInit(H) @ j ==> #i = #j"
restriction OneIssuerKey: "All I #i #j. IssuerInit(I) @ i & IssuerInit(I) @ j ==> #i = #j"

lemma executable: exists-trace
  "Ex S ep n #i. Accept(S, ep, n) @ i & not (Ex H #r. CorruptH(H) @ r)
   & not (Ex I #r. CorruptI(I) @ r) & not (Ex S2 #r. CorruptAK(S2) @ r)"
""")
first_t = ", ".join(H[:t])
if n > t:
    absent = "".join(
        f"\n   & not (Ex S2 ep2 n2 hs2 ha2 pe2 #j. HolderSigned(H{i}, S2, ep2, n2, hs2, ha2, pe2) @ j)" for i in idx[t:])
    w(f"""/* 가용성: 나머지 {n-t} 명이 어떤 회차에도 서명하지 않아도 받아들여진다 */
lemma executable_only_t_holders: exists-trace
  "Ex S {qv} I k ep n hs ha pe #r #i.
     KeyOf(S, {cfg}, k) @ r & AcceptBy(S, {first_t}, I, ep, n, hs, ha, pe) @ i{absent}
   & not (Ex H #c. CorruptH(H) @ c)
   & not (Ex I2 #c. CorruptI(I2) @ c) & not (Ex S2 #c. CorruptAK(S2) @ c)"
""")
w(f"""lemma executable_two_episodes: exists-trace
  "Ex S ep1 ep2 n1 n2 #i #j. Accept(S, ep1, n1) @ i & Accept(S, ep2, n2) @ j & #i < #j
   & not (Ex H #r. CorruptH(H) @ r) & not (Ex I #r. CorruptI(I) @ r) & not (Ex S2 #r. CorruptAK(S2) @ r)"

lemma token_one_time:
  "All S ep n1 n2 #i #j. Accept(S, ep, n1) @ i & Accept(S, ep, n2) @ j ==> #i = #j"

lemma custody_bound:
  "All S {Aq} I ep n hs ha pe #i. AcceptBy(S, {Ac}, I, ep, n, hs, ha, pe) @ i ==>
     (Ex #j. CustodyRegained(I, S, ep, n) @ j & #j < #i) | (Ex #r. CorruptI(I) @ r)"
""")
distinct = [f"not ({a} = {b})" for a, b in combinations(A, 2)]
each = [f"((Ex #j. HolderSigned({a}, S, ep, n, hs, ha, pe) @ j & #j < #i) | (Ex #r. CorruptH({a}) @ r))" for a in A]
body = "\n   & ".join(distinct + each)
w(f"""/* 임계 인가: 받아들인 회차에는 서로 다른 {t} 명 각각에 대해 (서명했거나 훼손됨) */
lemma threshold_authorisation:
  "All S {Aq} I ep n hs ha pe #i. AcceptBy(S, {Ac}, I, ep, n, hs, ha, pe) @ i ==>
     {body}"
""")
memb = " | ".join("(" + " & ".join(f"{A[j]} = H{a}" for j, a in enumerate(st)) + ")" for st in sets_t)
w(f"""lemma accept_set_in_cfg:
  "All S {Aq} I ep n hs ha pe #i. AcceptBy(S, {Ac}, I, ep, n, hs, ha, pe) @ i ==>
     Ex {qv} k #r. KeyOf(S, {cfg}, k) @ r & #r < #i
       & ({memb})"
""")
def corrupt_set(st):
    ts = " ".join(f"#r{a}" for a in st)
    return f"(Ex {ts}. " + " & ".join(f"CorruptH(H{a}) @ r{a}" for a in st) + ")"
cond = "\n     | ".join(corrupt_set(st) for st in sets_t)
w(f"""/* 키 비밀성: 서로 다른 {t} 명이 훼손되거나 AK 가 훼손되지 않는 한 공격자는 K_e 를 모른다 */
lemma ke_secrecy:
  "All S {qv} k #i. KeyOf(S, {cfg}, k) @ i ==>
     not (Ex #j. K(k) @ j)
     | {cond}
     | (Ex #a. CorruptAK(S) @ a)"

/* 대조용(거짓이어야 정상) */
lemma ke_secrecy_without_ak_condition:
  "All S {qv} k #i. KeyOf(S, {cfg}, k) @ i ==>
     not (Ex #j. K(k) @ j)
     | {cond}"
""")
notc = "".join(f" & not (Ex #c. CorruptH(H{i}) @ c)" for i in idx[t:])
w(f"""/* 대조용(exists-trace): {t} 명만 훼손되어도(나머지 보유자와 AK 온전) K_e 가 샌다 */
lemma ke_leaks_if_t_holders_corrupt: exists-trace
  "Ex S {qv} k #i #j. KeyOf(S, {cfg}, k) @ i & K(k) @ j
  {notc} & not (Ex S2 #a. CorruptAK(S2) @ a)"
""")
if t >= 3:
    two = " & ".join(f"CorruptH(H{i}) @ c{i}" for i in idx[:t-1])
    twoq = " ".join(f"#c{i}" for i in idx[:t-1])
    rest = "".join(f" & not (Ex #d. CorruptH(H{i}) @ d)" for i in idx[t-1:])
    w(f"""/* {t-1} 명 훼손(H1..H{t-1}, 나머지와 AK 온전)으로는 K_e 가 새지 않는다 — ke_secrecy 의 특수한 경우를 직접 적음 */
lemma ke_secret_with_t_minus_1_corrupt:
  "All S {qv} k #i {twoq}. KeyOf(S, {cfg}, k) @ i & {two}
     {rest} & not (Ex #a. CorruptAK(S) @ a)
     ==> not (Ex #j. K(k) @ j)"

/* 위 보조정리가 공허하지 않음: {t-1} 명이 훼손되고 복원도 받아들여지는 실행이 있다 */
lemma t_minus_1_corrupt_with_accept_possible: exists-trace
  "Ex S {qv} k ep n #i #j {twoq}. KeyOf(S, {cfg}, k) @ i & Accept(S, ep, n) @ j & {two}
     {rest} & not (Ex S2 #a. CorruptAK(S2) @ a)"
""")
w(f"""/* 위치 {POS} 의 보유자에 대한 임계 인가(threshold_authorisation 을 위치별로 나눈 것) */
lemma threshold_authorisation_pos:
  "All S {Aq} I ep n hs ha pe #i. AcceptBy(S, {Ac}, I, ep, n, hs, ha, pe) @ i ==>
     {each[POS-1]}"

lemma accept_distinct:
  "All S {Aq} I ep n hs ha pe #i. AcceptBy(S, {Ac}, I, ep, n, hs, ha, pe) @ i ==>
     {' & '.join(distinct) if distinct else 'T'}"
""")
w("end\n")
sys.stdout.write("\n".join(out))
