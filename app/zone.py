"""Zone text parsing, whole-version validation, immutable snapshots, and
single-version resolution for the svc.test. authoritative zone."""

import ipaddress
import re
import threading

ZONE = "svc.test."
DEFAULT_TTL = 60
MAX_TTL = 2_147_483_647

_LABEL_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")


class ZoneError(Exception):
    """Raised when a candidate zone version fails validation.

    Carries the full list of human-readable problems; the whole version
    is rejected, nothing is published.
    """

    def __init__(self, errors):
        self.errors = list(errors)
        super().__init__("; ".join(self.errors))


def fqdn(name):
    """Normalize an operator-supplied name to an in-zone FQDN.

    Accepts relative names ("web"), zone FQDNs ("web.svc.test."), and the
    zone apex. Rejects anything outside the zone.
    """
    n = (name or "").strip().lower().rstrip(".")
    if not n:
        raise ValueError("empty name")
    if n == ZONE[:-1]:
        return ZONE
    if n.endswith("." + ZONE[:-1]):
        candidate = n + "."
    elif "." in n:
        raise ValueError(f"name '{name}' is outside zone {ZONE}")
    else:
        candidate = n + "." + ZONE
    _check_name(candidate)
    return candidate


def _check_name(name):
    if len(name) > 253:
        raise ValueError(f"name too long: {name}")
    for label in name.rstrip(".").split("."):
        if not _LABEL_RE.match(label):
            raise ValueError(f"bad label '{label}' in {name}")


def parse_zone_text(text):
    """Parse and validate a full zone version.

    Line format:  <name> <A|CNAME> <value> [ttl]     (# starts a comment)

    Returns {name: {"A": [ip, ...], "CNAME": target|None, "ttl": int}}.
    Raises ZoneError listing every problem found; nothing is half-accepted.
    """
    records = {}
    errors = []

    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 3:
            errors.append(f"line {lineno}: expected '<name> <A|CNAME> <value> [ttl]'")
            continue
        if len(parts) > 4:
            errors.append(f"line {lineno}: too many fields")
            continue
        name_s, rtype, value = parts[0], parts[1].upper(), parts[2]
        ttl = DEFAULT_TTL
        if len(parts) == 4:
            try:
                ttl = int(parts[3])
                if not (0 < ttl <= MAX_TTL):
                    raise ValueError
            except ValueError:
                errors.append(f"line {lineno}: bad ttl '{parts[3]}'")
                continue
        try:
            name = fqdn(name_s)
        except ValueError as exc:
            errors.append(f"line {lineno}: {exc}")
            continue
        rec = records.setdefault(name, {"A": [], "CNAME": None, "ttl": ttl})

        if rtype == "A":
            try:
                ip = str(ipaddress.IPv4Address(value))
            except ValueError:
                errors.append(f"line {lineno}: invalid IPv4 address '{value}'")
                continue
            if ip not in rec["A"]:
                rec["A"].append(ip)
        elif rtype == "CNAME":
            try:
                target = fqdn(value)
            except ValueError:
                errors.append(
                    f"line {lineno}: CNAME target '{value}' is not a name inside {ZONE}"
                )
                continue
            if rec["CNAME"] is not None:
                errors.append(f"line {lineno}: duplicate CNAME for {name}")
                continue
            rec["CNAME"] = target
        else:
            errors.append(f"line {lineno}: unsupported record type '{parts[1]}' (A/CNAME only)")

    errors.extend(validate_records(records))
    if errors:
        raise ZoneError(errors)
    return records


def validate_records(records):
    """Cross-record rules for one candidate version.

    - a name cannot hold both A and CNAME
    - every CNAME target must exist in this same version (no dangling)
    - CNAME chains must be acyclic and terminate at a name with A record(s)
    """
    errors = []
    for name in sorted(records):
        rec = records[name]
        if rec["A"] and rec["CNAME"]:
            errors.append(f"{name}: cannot have both A and CNAME records")

    for name in sorted(records):
        rec = records[name]
        if not rec["CNAME"]:
            continue
        seen = {name}
        node = rec["CNAME"]
        while True:
            target = records.get(node)
            if target is None:
                errors.append(
                    f"{name}: CNAME target {node} is not defined in this version (dangling)"
                )
                break
            if node in seen:
                errors.append(f"{name}: CNAME chain loops back to {node} (cycle)")
                break
            seen.add(node)
            if target["CNAME"]:
                node = target["CNAME"]
                continue
            if target["A"]:
                break  # chain ends at address records: OK
            break  # pragma: no cover - a stored record always has A or CNAME
    return errors


def flatten_records(records):
    """parsed-dict -> list of (name, rtype, value, ttl) rows for storage."""
    rows = []
    for name in sorted(records):
        rec = records[name]
        for ip in rec["A"]:
            rows.append((name, "A", ip, rec["ttl"]))
        if rec["CNAME"]:
            rows.append((name, "CNAME", rec["CNAME"], rec["ttl"]))
    return rows


def _ip_sort_key(ip):
    """Canonical order for A addresses: numeric IPv4, then text fallback.

    Rotation must not depend on the order records happen to be written in a
    zone version, otherwise publishing the same address set in a different
    order could make one address come up first twice in the same round."""
    try:
        return (0, int(ipaddress.IPv4Address(ip)))
    except ValueError:  # pragma: no cover - stored data is validated on publish
        return (1, ip)


def _canonical_addresses(addresses):
    return tuple(sorted(set(addresses), key=_ip_sort_key))


class Round:
    """Thread-safe rotation position for one final target name.

    All responses that carry the A set of the same final target share one
    Round (a query for the target itself and every CNAME alias ending there).
    Taking a position is atomic, so N concurrent answers for an N-address
    target put each address first exactly once per round.

    Round objects are shared between successive snapshots whose address set
    for that name is unchanged; a changed set gets a fresh Round. An in-flight
    query holds the snapshot it captured, therefore it advances the Round of
    that snapshot only and can never move the round of a newly published
    address set."""

    __slots__ = ("size", "_lock", "_next")

    def __init__(self, size):
        self.size = size
        self._lock = threading.Lock()
        self._next = 0

    def take(self):
        with self._lock:
            pos = self._next
            self._next = (self._next + 1) % self.size
            return pos

    def peek(self):
        """Read the next position without advancing the round."""
        with self._lock:
            return self._next


class Snapshot:
    """Immutable view of one published version. A query resolves its whole
    alias chain against the single Snapshot instance captured at query start,
    so the chain and the final A address always come from the same version.

    `previous` is the snapshot that was serving when this version was built.
    For every name whose A address *set* is unchanged, the rotation Round is
    carried over (TTL and record-order changes included); a changed set starts
    a new Round."""

    __slots__ = ("version_id", "created_at", "records", "rounds")

    def __init__(self, version_id, created_at, records, previous=None):
        self.version_id = version_id
        self.created_at = created_at
        prev_records = previous.records if previous is not None else {}
        prev_rounds = previous.rounds if previous is not None else {}

        frozen = {}
        rounds = {}
        for name, rec in records.items():
            # canonical order: rotation must not depend on write order
            addrs = _canonical_addresses(rec["A"])
            frozen[name] = {"A": addrs, "CNAME": rec["CNAME"], "ttl": rec["ttl"]}
            if not addrs:
                continue
            old = prev_records.get(name)
            # an unchanged address *set* keeps rotating from where it was;
            # TTL / record-order changes do not reset the round
            same_set = old is not None and set(old["A"]) == set(addrs)
            rnd = prev_rounds.get(name) if same_set else None
            if rnd is None or rnd.size != len(addrs):
                rnd = Round(len(addrs))
            rounds[name] = rnd
        self.records = frozen
        self.rounds = rounds

    def next_a_order(self, name):
        """Rotated A address tuple for one answer: complete set, new head.

        The head walks the canonical order one address per answer, so each
        round (len(addresses) answers) has every address first exactly once.
        """
        addrs = self.records[name]["A"]
        pos = self.rounds[name].take() % len(addrs)
        return addrs[pos:] + addrs[:pos]

    def peek_a_order(self, name):
        """The order the next answer would use, without consuming the round."""
        addrs = self.records[name]["A"]
        pos = self.rounds[name].peek() % len(addrs)
        return addrs[pos:] + addrs[:pos]

    def zone_text(self):
        lines = []
        for name in sorted(self.records):
            rec = self.records[name]
            for ip in rec["A"]:
                lines.append(f"{name} A {ip} {rec['ttl']}")
            if rec["CNAME"]:
                lines.append(f"{name} CNAME {rec['CNAME']} {rec['ttl']}")
        return "\n".join(lines)


def snapshot_from_rows(version_id, created_at, rows, previous=None):
    """Rebuild a Snapshot from stored rows (name, rtype, value, ttl)."""
    records = {}
    for name, rtype, value, ttl in rows:
        rec = records.setdefault(name, {"A": [], "CNAME": None, "ttl": ttl})
        if rtype == "A":
            rec["A"].append(value)
        else:
            rec["CNAME"] = value
    return Snapshot(version_id, created_at, records, previous=previous)


def a_address_set(records, name):
    """Normalized A address set for `name`, or None when there is no A data.

    Works for both a parsed candidate version and a Snapshot: their record
    mappings share the same shape."""
    rec = records.get(name)
    if rec is None or not rec["A"]:
        return None
    return frozenset(rec["A"])


def validate_keep_target(raw_name, candidate_records, serving):
    """Validate an operator-pinned "must keep rotating" target.

    When the publish form names a target, its A address set in the candidate
    version must match the set of the version actually serving at the moment
    this publish takes effect, and both sides must hold A records for it.
    Otherwise the whole candidate is rejected, so an accidental change cannot
    silently reset a round while someone is troubleshooting. `serving` is a
    Snapshot or None. Returns a list of human-readable errors.
    """
    if not (raw_name or "").strip():
        return []
    try:
        name = fqdn(raw_name)
    except ValueError as exc:
        return [f"必须续轮的目标名无效：{exc}"]

    candidate = a_address_set(candidate_records, name)
    if candidate is None:
        return [f"必须续轮的目标 {name} 在候选版本中没有 A 记录，整版拒绝"]

    serving_records = serving.records if serving is not None else None
    if not serving_records:
        return [f"必须续轮的目标 {name} 当前没有在服版本可供对照，整版拒绝"]
    current = a_address_set(serving_records, name)
    if current is None:
        return [f"必须续轮的目标 {name} 在在服版本中没有 A 记录，整版拒绝"]
    if candidate != current:
        return [
            f"必须续轮的目标 {name} 的地址集合已变化："
            f"候选 {sorted(candidate, key=_ip_sort_key)}，"
            f"在服 {sorted(current, key=_ip_sort_key)}；"
            "为保证轮次连续，整版拒绝"
        ]
    return []


class SnapshotHolder:
    """Atomically-swapped reference to the current Snapshot.

    Publishing swaps the reference only after the SQLite transaction has
    committed; in-flight queries keep using the snapshot they captured, so
    service never pauses and never mixes versions.

    Reads are a single attribute load: DNS queries never take a lock, never
    touch the database, and never wait for a snapshot to be prepared."""

    __slots__ = ("_snap",)

    def __init__(self):
        self._snap = None

    def get(self):
        return self._snap

    def set(self, snap):
        # a plain reference assignment: queries either see the old complete
        # snapshot or the new complete snapshot, never a partial one
        self._snap = snap


def resolve(snapshot, qname, qtype):
    """Resolve qname/qtype against one snapshot.

    Returns (rcode, answers) where answers is a list of
    (name, rtype, value, ttl). qtype is a mnemonic: A, CNAME, ANY, ...
    """
    qname = qname.lower()
    if qname != ZONE and not qname.endswith("." + ZONE):
        return "REFUSED", []

    answers = []
    node = qname
    seen = set()
    while True:
        rec = snapshot.records.get(node)
        if rec is None:
            if answers:
                # A validated version never dangles; degrade gracefully.
                return "NOERROR", answers
            if node == ZONE:
                return "NOERROR", []  # zone apex exists but holds no such data
            return "NXDOMAIN", []
        if rec["CNAME"]:
            if node in seen:  # corrupt data safeguard; validated zones never loop
                return "NOERROR", answers
            seen.add(node)
            answers.append((node, "CNAME", rec["CNAME"], rec["ttl"]))
            if qtype == "CNAME":
                return "NOERROR", answers
            node = rec["CNAME"]
            continue
        if rec["A"]:
            if qtype in ("A", "ANY"):
                # every answer that carries A advances the round of its final
                # target; the full address set is returned, head rotated
                ordered = snapshot.next_a_order(node)
                answers.extend((node, "A", ip, rec["ttl"]) for ip in ordered)
            return "NOERROR", answers
        return "NOERROR", answers  # pragma: no cover
