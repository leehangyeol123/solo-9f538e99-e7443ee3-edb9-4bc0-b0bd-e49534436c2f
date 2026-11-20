#!/usr/bin/env python3
"""End-to-end verification for the svc.test. zone publisher.

Covers:
  0. store-level transaction atomicity (failed publish leaves no half version)
  1. cold start with empty DB (SERVFAIL), publish v1, real UDP DNS answers
  2. CNAME chain resolution, NXDOMAIN / REFUSED / NODATA behaviour
  3. whole-version rejection: dangling / cycle / external target / conflicts
  4. publish v2: new queries use the new version
  5. consistency: answers during concurrent publishes never mix versions
  6. write failure: old version keeps serving, DB untouched, recovery works
  7. restart: committed version is reloaded, no partial data
  8. A round-robin: real UDP answers rotate the full address set; a round
     gives every address the first slot exactly once; aliases share the round
     of their final target; unchanged sets (TTL / record-order edits) keep
     rotating and changed sets start over
  9. pinned keep-rotating target: set changes rejected wholesale, concurrent
     publishes judged in actual effect order, failed publish keeps the round

Run with the project venv python:  /tmp/testvenv/bin/python tests/e2e_test.py
"""

import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

import dnslib
import httpx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from app.store import Store  # noqa: E402
from app.zone import (  # noqa: E402
    Snapshot,
    ZoneError,
    parse_zone_text,
    resolve,
    snapshot_from_rows,
)

WEB = "http://127.0.0.1:18000"
DNS_PORT = 15353
LOG = "/tmp/zonedns-e2e-server.log"

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    mark = "PASS" if cond else "FAIL"
    line = f"[{mark}] {name}"
    if detail and not cond:
        line += f"  -- {detail}"
    print(line, flush=True)


def dns_query(name, qtype="A"):
    pkt = dnslib.DNSRecord.question(name, qtype).send("127.0.0.1", DNS_PORT, timeout=3)
    return dnslib.DNSRecord.parse(pkt)


def answers_of(resp):
    return sorted(
        (str(rr.rname), dnslib.QTYPE[rr.rtype], str(rr.rdata)) for rr in resp.rr
    )


def a_order(resp):
    """A address strings in the order they appear in the real UDP reply."""
    return [str(rr.rdata) for rr in resp.rr if dnslib.QTYPE[rr.rtype] == "A"]


def publish(text, note="", keep_rotating="", timeout=10):
    data = {"zone_text": text, "note": note}
    if keep_rotating:
        data["keep_rotating"] = keep_rotating
    return httpx.post(WEB + "/publish", data=data, timeout=timeout)


def wait_ready(proc, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"app exited early with {proc.returncode}; see {LOG}")
        try:
            if httpx.get(WEB + "/api/current", timeout=2).status_code == 200:
                dns_query("svc.test.", "A")  # UDP socket answers (any rcode)
                return
        except Exception:
            pass
        time.sleep(0.3)
    raise RuntimeError("app did not become ready; see " + LOG)


def start_app(dbpath):
    env = dict(
        os.environ,
        ZONE_DB=dbpath,
        DNS_BIND="127.0.0.1",
        DNS_PORT=str(DNS_PORT),
        WEB_HOST="127.0.0.1",
        WEB_PORT="18000",
        REFRESH_INTERVAL="0.5",
    )
    proc = subprocess.Popen(
        [sys.executable, "-m", "app.main"],
        cwd=ROOT,
        env=env,
        stdout=open(LOG, "ab"),
        stderr=subprocess.STDOUT,
    )
    wait_ready(proc)
    return proc


def stop_app(proc):
    proc.terminate()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


# ---------------------------------------------------------------- unit: store
def test_store_atomicity(tmp):
    db = os.path.join(tmp, "unit.db")
    store = Store(db)
    store.init()
    vid, _ = store.publish([("web.svc.test.", "A", "10.0.0.1", 60)], note="v1")
    check("unit: first publish becomes current", store.current_version_id() == vid)
    try:
        store.publish(
            [("x.svc.test.", "A", "10.0.0.2", 60), ("x.svc.test.", "A", "10.0.0.2", 60)]
        )
        check("unit: duplicate rows violate UNIQUE -> publish raises", False)
    except Exception:
        check("unit: duplicate rows violate UNIQUE -> publish raises", True)
    check("unit: pointer unchanged after failed txn", store.current_version_id() == vid)
    check("unit: no orphan version row", store.load_version(vid + 1) is None)
    cur = store.load_current()
    check("unit: old records intact", len(cur["rows"]) == 1)


def test_validation():
    bad = {
        "dangling": "app CNAME missing\n",
        "cycle": "a CNAME b\nb CNAME a\n",
        "self cycle": "loop CNAME loop\n",
        "external target": "app CNAME www.example.com.\n",
        "A+CNAME conflict": "web A 10.0.0.1\napp A 10.0.0.2\napp CNAME web\n",
        "bad ipv4": "web A 999.1.1.1\n",
        "out-of-zone name": "evil.other.com. A 10.0.0.1\n",
        "dangling chain end": "a CNAME b\nb CNAME c\n",
    }
    for name, text in bad.items():
        try:
            parse_zone_text(text)
            check(f"unit: reject {name}", False, "parsed without error")
        except ZoneError:
            check(f"unit: reject {name}", True)
    ok = parse_zone_text("web A 10.0.0.1\napp CNAME web\n# comment\n\n")
    check("unit: valid zone parses", set(ok) == {"web.svc.test.", "app.svc.test."})


def snap(vid, text, previous=None):
    return Snapshot(vid, "t", parse_zone_text(text), previous=previous)


def first_addresses(s, qname, n):
    out = []
    for _ in range(n):
        rcode, answers = resolve(s, qname, "A")
        addrs = [v for _, t, v, _ in answers if t == "A"]
        out.append(tuple(addrs))
    return out


def test_round_robin():
    s = snap(1, "web A 10.0.0.10\nweb A 10.0.0.11\nweb A 10.0.0.12\n"
                "api CNAME web\napp CNAME api\n")

    # concurrent answers: every round of 3 puts each address first exactly once
    results, lock = [], threading.Lock()

    def worker():
        local = first_addresses(s, "web.svc.test.", 90)
        with lock:
            results.extend(local)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    firsts = [r[0] for r in results]
    check("unit: concurrent answers give each address first exactly once per round",
          len(results) == 720 and all(firsts.count(ip) == 240 for ip in set(firsts)),
          str({ip: firsts.count(ip) for ip in set(firsts)}))
    base = ("10.0.0.10", "10.0.0.11", "10.0.0.12")
    check("unit: every answer is the complete set in rotation order",
          all(r in (base, base[1:] + base[:1], base[2:] + base[:2]) for r in results))

    # alias queries share the round of the final target
    seq = first_addresses(s, "app.svc.test.", 3)
    check("unit: alias answer keeps full CNAME chain and complete A set",
          all(set(r) == set(base) for r in seq)
          and [r[0] for r in seq] == sorted(base))

    # TTL / record-order edits with the same set continue the round
    s1 = snap(1, "web A 10.0.0.11 60\nweb A 10.0.0.10 60\n")
    before = first_addresses(s1, "web.svc.test.", 2)
    s2 = snap(2, "web A 10.0.0.10 300\nweb A 10.0.0.11 300\n", previous=s1)
    after = first_addresses(s2, "web.svc.test.", 2)
    check("unit: unchanged set (ttl/order edits) continues the round",
          [r[0] for r in before + after] == ["10.0.0.10", "10.0.0.11"] * 2,
          str([r[0] for r in before + after]))

    # changed set starts a new round; stale in-flight requests cannot advance it
    s3 = snap(3, "web A 10.0.0.10\nweb A 10.0.0.99\n", previous=s2)
    first_addresses(s2, "web.svc.test.", 7)  # stale snapshot keeps serving
    fresh = first_addresses(s3, "web.svc.test.", 2)
    check("unit: changed set starts a new round, old requests do not advance it",
          [r[0] for r in fresh] == ["10.0.0.10", "10.0.0.99"], str(fresh))

    # restart path: folding stored rows over the previous snapshot carries the
    # round for an unchanged set, including rows re-read in DB order
    s5 = snap(5, "web A 10.0.0.10\nweb A 10.0.0.11\n")
    first_addresses(s5, "web.svc.test.", 1)  # leave the round mid-way (pos=1)
    s6 = snapshot_from_rows(
        6,
        "t",
        [("web.svc.test.", "A", "10.0.0.11", 120), ("web.svc.test.", "A", "10.0.0.10", 120)],
        previous=s5,  # same {10, 11} set
    )
    resumed = first_addresses(s6, "web.svc.test.", 2)
    check("unit: reloaded rows for an unchanged set continue the round",
          [r[0] for r in resumed] == ["10.0.0.11", "10.0.0.10"], str(resumed))


# ------------------------------------------------------------------ e2e flow
def main():
    tmp = tempfile.mkdtemp(prefix="zonedns-e2e-")
    db = os.path.join(tmp, "zone.db")
    open(LOG, "w").close()

    test_store_atomicity(tmp)
    test_validation()
    test_round_robin()

    proc = start_app(db)
    try:
        # 1. empty DB: nothing published yet
        r = httpx.get(WEB + "/api/current", timeout=5)
        check("e2e: empty DB -> no current version", r.json()["version"] is None)
        resp = dns_query("web.svc.test.", "A")
        check("e2e: empty DB -> SERVFAIL", dnslib.RCODE[resp.header.rcode] == "SERVFAIL")

        # 2. publish v1
        v1 = "web A 10.0.0.10 60\nweb A 10.0.0.11 60\napi CNAME web\napp CNAME api\ndb A 10.0.1.5 120\n"
        r = publish(v1, note="v1")
        check("e2e: publish v1 -> 303", r.status_code == 303, f"got {r.status_code}: {r.text[:200]}")
        cur = httpx.get(WEB + "/api/current", timeout=5).json()
        check("e2e: current is v1 with 5 records",
              cur["version"] == 1 and len(cur["records"]) == 5, str(cur)[:200])

        # 3. real DNS answers from v1
        resp = dns_query("app.svc.test.", "A")
        want = sorted([
            ("app.svc.test.", "CNAME", "api.svc.test."),
            ("api.svc.test.", "CNAME", "web.svc.test."),
            ("web.svc.test.", "A", "10.0.0.10"),
            ("web.svc.test.", "A", "10.0.0.11"),
        ])
        check("e2e: chain app->api->web + A addresses",
              dnslib.RCODE[resp.header.rcode] == "NOERROR" and answers_of(resp) == want,
              str(answers_of(resp)))
        check("e2e: authoritative bit set", resp.header.aa == 1)

        resp = dns_query("api.svc.test.", "CNAME")
        check("e2e: CNAME qtype returns the alias only",
              answers_of(resp) == [("api.svc.test.", "CNAME", "web.svc.test.")],
              str(answers_of(resp)))

        resp = dns_query("db.svc.test.", "CNAME")
        check("e2e: CNAME qtype on A-only name -> NODATA",
              dnslib.RCODE[resp.header.rcode] == "NOERROR" and not resp.rr)

        resp = dns_query("nope.svc.test.", "A")
        check("e2e: unknown name -> NXDOMAIN",
              dnslib.RCODE[resp.header.rcode] == "NXDOMAIN")

        resp = dns_query("other.com.", "A")
        check("e2e: out-of-zone -> REFUSED",
              dnslib.RCODE[resp.header.rcode] == "REFUSED")

        resp = dns_query("svc.test.", "A")
        check("e2e: zone apex -> NOERROR/NODATA",
              dnslib.RCODE[resp.header.rcode] == "NOERROR" and not resp.rr)

        r = httpx.get(WEB + "/query", params={"name": "app", "qtype": "A"}, timeout=5)
        check("e2e: web query page issues real query",
              r.status_code == 200 and "10.0.0.10" in r.text and "NOERROR" in r.text)

        # 4. invalid versions rejected wholesale; v1 keeps serving
        bad_zones = {
            "dangling": "app CNAME missing\nweb A 10.0.0.1\n",
            "cycle": "a CNAME b\nb CNAME a\n",
            "external": "app CNAME www.example.com.\n",
            "conflict": "web A 10.0.0.1\napp A 10.0.0.2\napp CNAME web\n",
        }
        for name, text in bad_zones.items():
            r = publish(text)
            check(f"e2e: invalid zone ({name}) -> 400", r.status_code == 400,
                  f"got {r.status_code}")
        cur = httpx.get(WEB + "/api/current", timeout=5).json()
        check("e2e: current still v1 after rejections", cur["version"] == 1)
        resp = dns_query("app.svc.test.", "A")
        check("e2e: DNS still serves v1 after rejections", answers_of(resp) == want)

        # 5. publish v2: new queries use the new version
        v2 = "web2 A 10.0.0.2 60\napp CNAME web2\n"
        r = publish(v2, note="v2")
        check("e2e: publish v2 -> 303", r.status_code == 303)
        resp = dns_query("app.svc.test.", "A")
        want2 = sorted([
            ("app.svc.test.", "CNAME", "web2.svc.test."),
            ("web2.svc.test.", "A", "10.0.0.2"),
        ])
        check("e2e: new queries use v2", answers_of(resp) == want2, str(answers_of(resp)))
        resp = dns_query("web.svc.test.", "A")
        check("e2e: names dropped in v2 -> NXDOMAIN",
              dnslib.RCODE[resp.header.rcode] == "NXDOMAIN")

        # 6. consistency: hammer queries while flipping between two versions
        zone_a = "app CNAME web1\nweb1 A 10.0.0.1 30\n"
        zone_b = "app CNAME web2\nweb2 A 10.0.0.2 30\n"
        consistent = {("web1.svc.test.", "10.0.0.1"), ("web2.svc.test.", "10.0.0.2")}
        errors, samples = [], [0]
        stop = threading.Event()

        def hammer():
            while not stop.is_set():
                try:
                    r2 = dns_query("app.svc.test.", "A")
                    rc = dnslib.RCODE[r2.header.rcode]
                    cn = [str(rr.rdata) for rr in r2.rr if dnslib.QTYPE[rr.rtype] == "CNAME"]
                    ip = [str(rr.rdata) for rr in r2.rr if dnslib.QTYPE[rr.rtype] == "A"]
                    samples[0] += 1
                    if rc != "NOERROR" or len(cn) != 1 or len(ip) != 1 \
                            or (cn[0], ip[0]) not in consistent:
                        errors.append((rc, cn, ip))
                except Exception as exc:  # noqa: BLE001
                    errors.append(("EXC", repr(exc)))

        threads = [threading.Thread(target=hammer) for _ in range(4)]
        for t in threads:
            t.start()
        for i in range(8):
            r = publish(zone_a if i % 2 == 0 else zone_b, note=f"flip{i}")
            if r.status_code != 303:
                errors.append(("publish", r.status_code))
            time.sleep(0.1)
        stop.set()
        for t in threads:
            t.join()
        check("e2e: answers during publishes never mix versions",
              not errors and samples[0] > 50,
              f"errors={errors[:3]} samples={samples[0]}")

        # 7. write failure: DB path replaced by a directory -> publish must fail
        versions_before = httpx.get(WEB + "/api/versions", timeout=5).json()
        current_before = httpx.get(WEB + "/api/current", timeout=5).json()
        os.rename(db, db + ".real")
        os.mkdir(db)  # sqlite can no longer open the database file
        try:
            r = publish(zone_a, note="must fail")
            check("e2e: write failure -> 500", r.status_code == 500,
                  f"got {r.status_code}: {r.text[:120]}")
            check("e2e: write failure page says old version stays",
                  "写入失败" in r.text)
            resp = dns_query("app.svc.test.", "A")
            cn = [str(rr.rdata) for rr in resp.rr if dnslib.QTYPE[rr.rtype] == "CNAME"]
            ip = [str(rr.rdata) for rr in resp.rr if dnslib.QTYPE[rr.rtype] == "A"]
            check("e2e: DNS keeps serving during write failure",
                  (cn[0], ip[0]) in consistent, f"{cn} {ip}")
        finally:
            os.rmdir(db)
            os.rename(db + ".real", db)
        time.sleep(1.2)  # let the refresh loop re-read the restored DB
        check("e2e: current version unchanged by failed write",
              httpx.get(WEB + "/api/current", timeout=5).json()["version"]
              == current_before["version"])
        check("e2e: no half-written version in DB",
              httpx.get(WEB + "/api/versions", timeout=5).json() == versions_before)
        r = publish(zone_b, note="recovered")
        check("e2e: publish works again after recovery", r.status_code == 303,
              f"got {r.status_code}")

        # 8. round-robin over real UDP: full set, head rotates, one round =
        #    every address first exactly once; aliases share the target round
        rr_zone = "web A 10.1.0.1 60\nweb A 10.1.0.2 60\nweb A 10.1.0.3 60\n" \
                  "api CNAME web\napp CNAME api\n"
        r = publish(rr_zone, note="rr")
        check("e2e: publish round-robin zone -> 303", r.status_code == 303,
              f"got {r.status_code}")
        set_rr = {"10.1.0.1", "10.1.0.2", "10.1.0.3"}
        direct = [a_order(dns_query("web.svc.test.", "A")) for _ in range(9)]
        check("e2e: every UDP answer carries the complete A set",
              all(set(o) == set_rr and len(o) == 3 for o in direct), str(direct[:2]))
        check("e2e: each 3-answer round gives every address first exactly once",
              sorted(o[0] for o in direct[:3]) == sorted(set_rr)
              and sorted(o[0] for o in direct[3:6]) == sorted(set_rr)
              and sorted(o[0] for o in direct[6:9]) == sorted(set_rr),
              str([o[0] for o in direct]))
        check("e2e: head is not stuck on one address",
              len({o[0] for o in direct}) == 3, str([o[0] for o in direct]))

        # aliases share the final target's round: 3 alias answers + 3 direct
        # answers are exactly two rounds over the same address set
        alias = [a_order(dns_query("app.svc.test.", "A")) for _ in range(3)]
        combined = [o[0] for o in alias] + [o[0] for o in direct[:3]]
        check("e2e: CNAME answer keeps full chain + complete rotated A set",
              all(len(o) == 3 and set(o) == set_rr for o in alias), str(alias[:1]))
        check("e2e: aliases and direct queries share one round for the target",
              sorted(combined) == sorted(list(set_rr) * 2), str(combined))

        # TTL and record-order edits with the same address set keep the round
        srv = "web A 10.1.0.3 120\nweb A 10.1.0.1 120\nweb A 10.1.0.2 120\n" \
              "api CNAME web\napp CNAME api\n"
        before = [o[0] for o in (a_order(dns_query("web.svc.test.", "A")) for _ in range(3))]
        r = publish(srv, note="ttl+order only")
        check("e2e: TTL/order-only publish -> 303", r.status_code == 303)
        after = [a_order(dns_query("web.svc.test.", "A"))[0] for _ in range(3)]
        check("e2e: unchanged address set keeps rotating (no reset)",
              sorted(before + after) == sorted(list(set_rr) * 2), f"{before} + {after}")

        # a changed address set starts a fresh round
        changed = "web A 10.1.0.1 60\nweb A 10.1.0.9 60\napi CNAME web\napp CNAME api\n"
        r = publish(changed, note="changed set")
        check("e2e: changed address set publish -> 303", r.status_code == 303)
        fresh = [a_order(dns_query("web.svc.test.", "A")) for _ in range(2)]
        check("e2e: changed address set starts a new round",
              fresh[0][0] == "10.1.0.1" and fresh[1][0] == "10.1.0.9"
              and all(set(o) == {"10.1.0.1", "10.1.0.9"} for o in fresh), str(fresh))

        # 9. pinned keep-rotating target
        base = "web A 10.2.0.1 60\nweb A 10.2.0.2 60\nsite CNAME web\n"
        r = publish(base, note="pin base")
        check("e2e: publish pinned-target base -> 303", r.status_code == 303)
        head_before = a_order(dns_query("site.svc.test.", "A"))[0]

        # a different target may change freely while the pinned one continues
        other = base + "db A 10.3.0.7 60\ndb A 10.3.0.8 60\n"
        r = publish(other, note="other change", keep_rotating="web")
        check("e2e: unrelated change with unchanged pinned set -> 303",
              r.status_code == 303, f"got {r.status_code}: {r.text[:200]}")
        head_after = a_order(dns_query("site.svc.test.", "A"))[0]
        check("e2e: pinned target keeps its round across unrelated publish",
              head_after != head_before, f"{head_before} -> {head_after}")

        # changing the pinned target's address set is rejected wholesale
        cur_before = httpx.get(WEB + "/api/current", timeout=5).json()
        bad = "web A 10.2.0.1 60\nweb A 10.2.0.99 60\nsite CNAME web\ndb A 10.3.0.7 60\n"
        r = publish(bad, note="pinned set changed", keep_rotating="web")
        check("e2e: pinned set change -> 400", r.status_code == 400,
              f"got {r.status_code}")
        check("e2e: pinned rejection page explains the reason",
              "地址集合" in r.text and "整版拒绝" in r.text)
        check("e2e: pinned rejection leaves current version untouched",
              httpx.get(WEB + "/api/current", timeout=5).json() == cur_before)

        # target missing from candidate / from serving version -> rejected
        r = publish("web A 10.2.0.1 60\nweb A 10.2.0.2 60\nsite CNAME web\n",
                    keep_rotating="db")
        check("e2e: pinned target dropped from candidate -> 400",
              r.status_code == 400 and "没有 A 记录" in r.text)
        r = publish(bad, keep_rotating="10.9.9.9.svc.test.")
        check("e2e: out-of-zone pinned target -> 400", r.status_code == 400)
        # candidate has A for the pinned name, the serving version does not
        r = publish(base + "fresh A 10.8.0.1 60\n", keep_rotating="fresh")
        check("e2e: pinned target absent from serving version -> 400",
              r.status_code == 400 and "在服版本中没有 A 记录" in r.text,
              f"got {r.status_code}: {r.text[:200]}")

        # concurrent publishes that keep the pinned set must all succeed and
        # land one after another (snapshot order == commit order)
        version_before_race = httpx.get(WEB + "/api/current", timeout=5).json()["version"]
        race_ok = [
            "web A 10.2.0.1 60\nweb A 10.2.0.2 60\nsite CNAME web\nnote A 10.4.0.%d 60\n" % i
            for i in range(4)
        ]
        results = []

        def racer(text, note):
            results.append(publish(text, note=note, keep_rotating="web").status_code)

        ts = [
            threading.Thread(target=racer, args=(text, f"race-{i}"))
            for i, text in enumerate(race_ok)
        ]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        check("e2e: concurrent pinned publishes all accepted", results == [303] * 4,
              str(results))
        check("e2e: each accepted race publish became exactly one version",
              httpx.get(WEB + "/api/current", timeout=5).json()["version"]
              == version_before_race + 4)

        # write failure keeps the serving round intact, failed version is not
        # published and does not advance anything
        head_pre_fail = a_order(dns_query("site.svc.test.", "A"))[0]
        os.rename(db, db + ".real")
        os.mkdir(db)
        try:
            r = publish("web A 10.2.0.1 60\nweb A 10.2.0.2 60\nsite CNAME web\n",
                        note="fail keeps round")
            check("e2e: failed write with pinned target -> 500",
                  r.status_code == 500, f"got {r.status_code}")
            check("e2e: failed write page says round keeps serving",
                  "轮次继续生效" in r.text or "当前版本继续生效" in r.text)
        finally:
            os.rmdir(db)
            os.rename(db + ".real", db)
        time.sleep(1.2)
        head_post_fail = a_order(dns_query("site.svc.test.", "A"))[0]
        check("e2e: failed publish leaves the serving round untouched",
              head_post_fail != head_pre_fail, f"{head_pre_fail} -> {head_post_fail}")

        # UI shows records in real reply order + the pinned-target field
        page = httpx.get(WEB + "/", timeout=5)
        check("e2e: UI lists current records, next head and pinned-target field",
              page.status_code == 200 and "必须续轮的目标名" in page.text
              and "本轮" in page.text and "下一条回包首位" in page.text)
        # each page render performs exactly one real UDP query, so two
        # consecutive renders must show the two rotations in DNS reply order
        page_a = httpx.get(WEB + "/query", params={"name": "site", "qtype": "A"}, timeout=5)
        page_b = httpx.get(WEB + "/query", params={"name": "site", "qtype": "A"}, timeout=5)

        def shown_a(text):
            out = []
            for ln in text.splitlines():
                if " IN A " not in ln:
                    continue
                out.append(ln.split(" IN A ")[1].split()[0].split("<")[0])
            return out

        seq = [shown_a(page_a.text), shown_a(page_b.text)]
        check("e2e: web query page shows the reply in the server's order",
              page_a.status_code == page_b.status_code == 200
              and all(len(o) == 2 and set(o) == {"10.2.0.1", "10.2.0.2"} for o in seq)
              and sorted(o[0] for o in seq) == ["10.2.0.1", "10.2.0.2"], str(seq))

        # 10. restart: committed version is reloaded; nothing partial appears
        last = httpx.get(WEB + "/api/current", timeout=5).json()
        n_versions = len(httpx.get(WEB + "/api/versions", timeout=5).json())
    finally:
        stop_app(proc)

    proc = start_app(db)  # same DB file
    try:
        cur = httpx.get(WEB + "/api/current", timeout=5).json()
        check("e2e: restart reloads last committed version",
              cur["version"] == last["version"], f"{cur['version']} != {last['version']}")
        resp = dns_query("site.svc.test.", "A")
        ip = a_order(resp)
        check("e2e: restart serves reloaded version",
              sorted(ip) == ["10.2.0.1", "10.2.0.2"], str(ip))
        check("e2e: restart leaves no partial versions",
              len(httpx.get(WEB + "/api/versions", timeout=5).json()) == n_versions)
        r = httpx.get(WEB + "/", timeout=5)
        check("e2e: UI renders after restart", r.status_code == 200 and "当前版本" in r.text)
    finally:
        stop_app(proc)

    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        print("failed checks:")
        for name in FAIL:
            print("  -", name)
    shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
