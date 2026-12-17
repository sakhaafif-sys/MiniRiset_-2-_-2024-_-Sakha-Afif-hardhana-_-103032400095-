import random
from collections import defaultdict

random.seed(42)


# 1. Generate data log sintetis

def gen_ip():
    return f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"

events = []  # (ip, username, success, t)
ground_truth_malicious_ips = set()

t = 0

# --- normal traffic: 20 user sah ---
for _ in range(20):
    ip = gen_ip()
    uname = random.choice(["admin", "deploy", "backup", "svc_app", "monitoring"])
    events.append((ip, uname, True, t))
    t += random.randint(5, 30)

# --- loud brute force: 1 IP nyerang kenceng ---
loud_ip = gen_ip()
ground_truth_malicious_ips.add(loud_ip)
for _ in range(150):
    uname = random.choice(["root", "admin", "test", "ubuntu", "oracle"])
    events.append((loud_ip, uname, False, t))
    t += random.randint(1, 3)
events.append((loud_ip, "root", True, t))  # berhasil di akhir

# --- stealthy distributed brute force: 25 IP, target username sama, pelan ---
target_usernames = ["admin", "root", "jenkins"]
for _ in range(25):
    ip = gen_ip()
    ground_truth_malicious_ips.add(ip)
    for _ in range(random.randint(2, 5)):
        uname = random.choice(target_usernames)
        events.append((ip, uname, False, t))
        t += random.randint(20, 60)

events.sort(key=lambda e: e[3])



# 2. Ekstraksi fitur per IP

ip_stats = defaultdict(lambda: {
    "failed": 0, "success": 0, "usernames": set(), "timestamps": []
})

for ip, uname, success, ts in events:
    s = ip_stats[ip]
    s["timestamps"].append(ts)
    s["usernames"].add(uname)
    if success:
        s["success"] += 1
    else:
        s["failed"] += 1

# fitur koordinasi lintas-IP: berapa IP LAIN yang menarget username yang
# sama persis dalam rentang waktu yang berdekatan (indikasi campaign terkoordinasi)
username_to_ips = defaultdict(set)
for ip, uname, success, ts in events:
    if not success:
        username_to_ips[uname].add(ip)

def coordination_score(ip):
    s = ip_stats[ip]
    other_ips = set()
    for uname in s["usernames"]:
        other_ips |= username_to_ips[uname]
    other_ips.discard(ip)
    return len(other_ips)



# 3. Detektor BASELINE (meniru fail2ban: threshold failed-count per IP)

BASELINE_THRESHOLD = 10

def baseline_flag(ip):
    return ip_stats[ip]["failed"] > BASELINE_THRESHOLD


# 4. Detektor PROPOSED: skor gabungan + penjelasan

WEIGHTS = {
    "failed_count": 0.4,
    "username_diversity": 0.2,
    "coordination": 0.3,
    "success_after_fail": 0.1,
}
SCORE_THRESHOLD = 0.5

def proposed_score(ip):
    s = ip_stats[ip]
    failed = s["failed"]
    uname_div = len(s["usernames"])
    coord = coordination_score(ip)
    succ_after_fail = 1.0 if (s["success"] > 0 and failed > 0) else 0.0

    # normalisasi sederhana (skala 0-1, dibatasi/clip)
    n_failed = min(failed / 20, 1.0)
    n_uname = min(uname_div / 5, 1.0)
    n_coord = min(coord / 10, 1.0)

    score = (WEIGHTS["failed_count"] * n_failed +
             WEIGHTS["username_diversity"] * n_uname +
             WEIGHTS["coordination"] * n_coord +
             WEIGHTS["success_after_fail"] * succ_after_fail)

    reasons = []
    if n_failed > 0.3:
        reasons.append(f"{failed} percobaan gagal")
    if n_uname > 0.3:
        reasons.append(f"{uname_div} username berbeda dicoba")
    if n_coord > 0.3:
        reasons.append(f"terkoordinasi dengan {coord} IP lain pada username yang sama")
    if succ_after_fail:
        reasons.append("berhasil login setelah beberapa kali gagal")

    explanation = "; ".join(reasons) if reasons else "tidak ada indikator kuat"
    return score, explanation


def proposed_flag(ip):
    score, _ = proposed_score(ip)
    return score > SCORE_THRESHOLD



# 5. Evaluasi precision/recall kedua detektor

def evaluate(flag_fn):
    tp = fp = fn = tn = 0
    for ip in ip_stats:
        pred = flag_fn(ip)
        actual = ip in ground_truth_malicious_ips
        if pred and actual:
            tp += 1
        elif pred and not actual:
            fp += 1
        elif not pred and actual:
            fn += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if (tp + fp) else 0
    recall = tp / (tp + fn) if (tp + fn) else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0
    return dict(tp=tp, fp=fp, fn=fn, tn=tn, precision=precision, recall=recall, f1=f1)


if __name__ == "__main__":
    print(f"Total IP unik dalam log: {len(ip_stats)}")
    print(f"Total IP malicious (ground truth): {len(ground_truth_malicious_ips)}")
    print(f"  - loud brute force IP : {loud_ip}")
    print(f"  - stealthy distributed: {len(ground_truth_malicious_ips)-1} IP lain\n")

    print("=" * 70)
    print("HASIL EVALUASI: Baseline (threshold failed-count ala fail2ban)")
    print("=" * 70)
    res_base = evaluate(baseline_flag)
    print(res_base)

    print()
    print("=" * 70)
    print("HASIL EVALUASI: Proposed (multi-feature weighted scoring)")
    print("=" * 70)
    res_prop = evaluate(proposed_flag)
    print(res_prop)

    print()
    print("=" * 70)
    print("Contoh output ter-explain untuk beberapa IP yang di-flag PROPOSED")
    print("tapi TIDAK ter-flag oleh BASELINE (ini bukti nilai tambahnya):")
    print("=" * 70)
    count = 0
    for ip in ip_stats:
        if proposed_flag(ip) and not baseline_flag(ip) and ip in ground_truth_malicious_ips:
            score, expl = proposed_score(ip)
            print(f"IP {ip} | score={score:.2f} | alasan: {expl}")
            count += 1
            if count >= 5:
                break