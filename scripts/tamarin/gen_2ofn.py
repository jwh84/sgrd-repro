# 2-of-n 복제 비밀 분산 모델 생성기 (sgrd_restore_2of3.spthy 와 같은 구조를 n 명으로 넓힘)
# 사용: python gen_2ofn.py 4 > sgrd_restore_2of4.spthy
import sys
from itertools import combinations

sys.stdout.reconfigure(encoding="utf-8", newline="\n")  # byte-identical output on any platform

n = int(sys.argv[1])
idx = list(range(1, n + 1))
H = [f"H{i}" for i in idx]
pairs = list(combinations(idx, 2))

def share_of(i):
    parts = [f"~p{j}" for j in idx if j != i]
    return "<" + ", ".join(parts) + ">"

key = "<" + ", ".join(f"~p{j}" for j in idx) + ">"
cfg = ", ".join(H)
qv = " ".join(H)  # 한정자용(쉼표 없음)
out = []
w = out.append
w(f"theory SGRD_Restore_2of{n}\nbegin\n")
w(f"""/*
  SGRD 온라인 복원 기호 모델 — 2-of-{n} 시험판(gen_2ofn.py 로 생성).
  K_e = {key.replace('~', '')}. 보유자 Hi 는 자기 번호를 뺀 {n-1}개 조각을 가진다(복제 비밀 분산).
  플랫폼은 Cfg 의 서로 다른 두 보유자의 토큰 서명과 관리권 증명을 확인하면 받아들인다(쌍마다 규칙 하나).
*/
""")
w("builtins: asymmetric-encryption, signing, hashing\n")
w("""rule Holder_Init:
  [ Fr(~sk) ] --[ HolderInit($H) ]-> [ !LtkH($H, ~sk), !PkH($H, pk(~sk)), Out(pk(~sk)) ]

rule Issuer_Init:
  [ Fr(~sk) ] --[ IssuerInit($I) ]-> [ !LtkI($I, ~sk), !PkI($I, pk(~sk)), Out(pk(~sk)) ]
""")
frs = ", ".join(f"Fr(~p{j})" for j in idx)
pks = ", ".join(f"!PkH($H{i}, pk{i})" for i in idx)
neqs = ", ".join(f"Neq($H{a}, $H{b})" for a, b in pairs)
shares = ",\n    ".join(f"!Share($H{i}, $S, $I, {share_of(i)})" for i in idx)
w(f"""rule Register:
  [ Fr(~ak), {frs}, Fr(~ep1), Fr(~ep2),
    {pks}, !PkI($I, pkI) ]
  --[ KeyOf($S, {', '.join('$'+h for h in H)}, {key}),
      {neqs}, Once($S) ]->
  [ !AK($S, ~ak), !PkAK($S, pk(~ak)), Out(pk(~ak)),
    {shares},
    !Cfg($S, {', '.join('$'+h for h in H)}, $I),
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
    for a, b in pairs:
        if epi == 1:
            wait = "Waiting1(S, ep, nxt, n, e, hs, ha)"
            post = "[ Ep2(S, nxt) ]"
        else:
            wait = "Waiting2(S, ep, n, e, hs, ha)"
            post = "[ ]"
        w(f"""rule Platform_Accept_{epi}_{a}{b}:
  [ {wait}, !Cfg(S, {cfg}, I),
    !PkH(H{a}, pka), !PkH(H{b}, pkb), !PkI(I, pkI), In(<siga, sigb, cust>) ]
  --[ Eq(verify(cust, <'cust', S, ep, n>, pkI), true),
      Eq(verify(siga, <'tok', S, ep, n, hs, ha, h(cust), pk(e)>, pka), true),
      Eq(verify(sigb, <'tok', S, ep, n, hs, ha, h(cust), pk(e)>, pkb), true),
      Accept(S, ep, n), AcceptBy(S, H{a}, H{b}, I, ep, n, hs, ha, pk(e)) ]->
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
absent = "\n   & ".join(
    f"not (Ex S2 ep2 n2 hs2 ha2 pe2 #j. HolderSigned(H{i}, S2, ep2, n2, hs2, ha2, pe2) @ j)" for i in idx[2:])
w(f"""lemma executable_only_two_holders: exists-trace
  "Ex S {qv} I k ep n hs ha pe #r #i.
     KeyOf(S, {cfg}, k) @ r & AcceptBy(S, H1, H2, I, ep, n, hs, ha, pe) @ i
   & {absent}
   & not (Ex H #c. CorruptH(H) @ c)
   & not (Ex I2 #c. CorruptI(I2) @ c) & not (Ex S2 #c. CorruptAK(S2) @ c)"
""")
w("""lemma executable_two_episodes: exists-trace
  "Ex S ep1 ep2 n1 n2 #i #j. Accept(S, ep1, n1) @ i & Accept(S, ep2, n2) @ j & #i < #j
   & not (Ex H #r. CorruptH(H) @ r) & not (Ex I #r. CorruptI(I) @ r) & not (Ex S2 #r. CorruptAK(S2) @ r)"

lemma token_one_time:
  "All S ep n1 n2 #i #j. Accept(S, ep, n1) @ i & Accept(S, ep, n2) @ j ==> #i = #j"

lemma custody_bound:
  "All S Ha Hb I ep n hs ha pe #i. AcceptBy(S, Ha, Hb, I, ep, n, hs, ha, pe) @ i ==>
     (Ex #j. CustodyRegained(I, S, ep, n) @ j & #j < #i) | (Ex #r. CorruptI(I) @ r)"

lemma threshold_authorisation:
  "All S Ha Hb I ep n hs ha pe #i. AcceptBy(S, Ha, Hb, I, ep, n, hs, ha, pe) @ i ==>
     not (Ha = Hb)
   & ((Ex #j. HolderSigned(Ha, S, ep, n, hs, ha, pe) @ j & #j < #i) | (Ex #r. CorruptH(Ha) @ r))
   & ((Ex #j. HolderSigned(Hb, S, ep, n, hs, ha, pe) @ j & #j < #i) | (Ex #r. CorruptH(Hb) @ r))"
""")
cond = "\n     | ".join(f"(Ex #r{a} #r{b}. CorruptH(H{a}) @ r{a} & CorruptH(H{b}) @ r{b})" for a, b in pairs)
w(f"""lemma ke_secrecy:
  "All S {qv} k #i. KeyOf(S, {cfg}, k) @ i ==>
     not (Ex #j. K(k) @ j)
     | {cond}
     | (Ex #a. CorruptAK(S) @ a)"

lemma ke_secrecy_without_ak_condition:
  "All S {qv} k #i. KeyOf(S, {cfg}, k) @ i ==>
     not (Ex #j. K(k) @ j)
     | {cond}"
""")
notc = " ".join(f"& not (Ex #c. CorruptH(H{i}) @ c)" for i in idx[2:])
w(f"""lemma ke_leaks_if_two_holders_corrupt: exists-trace
  "Ex S {qv} k #i #j. KeyOf(S, {cfg}, k) @ i & K(k) @ j
   {notc} & not (Ex S2 #a. CorruptAK(S2) @ a)"

end
""")
sys.stdout.write("\n".join(out))
