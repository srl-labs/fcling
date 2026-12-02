"""routing-pol: routing policies, statement by statement, and the sets they use."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any, ClassVar

from ..gnmi.client import DataType
from ..report import Column, NodeState, Read, Record, as_int, as_list, report


class PolicyItem(Record):
    """A policy statement, a policy's default action, or a set and its members."""

    key: ClassVar[tuple[str, ...]] = ("kind", "name", "entry")

    #: ``policy``, ``prefix-set``, ``community-set``, ``extended-community-set``,
    #: ``large-community-set``, ``as-path-set``, ``tag-set``.
    kind: str
    name: str
    #: A statement's name, ``default`` for a policy's default action; a set's member.
    entry: str = ""
    match: dict[str, Any] = {}
    action: dict[str, Any] = {}

    @property
    def result(self) -> str:
        return str(self.action.get("policy-result") or "")


def flatten(value: Any, path: tuple[str, ...] = ()) -> list[str]:
    """``name=value`` for every leaf, named by its last two containers.

    ``bgp/extended-community/extended-community-set`` reads as
    ``extended-community.extended-community-set``: enough to say what it is.
    """
    if isinstance(value, dict):
        return [item for k, v in value.items() for item in flatten(v, (*path, k))]
    name = ".".join(path[-2:]) if len(path) > 1 else "".join(path)
    if isinstance(value, list):
        return [f"{name}={','.join(str(v) for v in value)}"]
    return [f"{name}={value}" if value is not None else name]


#: Each kind of set: the list its members are in, and how a member reads.
_SETS: dict[str, tuple[str, Callable[[Any], str]]] = {
    "prefix-set": ("prefix", lambda p: f"{p.get('ip-prefix')} {p.get('mask-length-range', '')}".strip()),
    "community-set": ("member", str),
    "extended-community-set": ("member", str),
    "large-community-set": ("member", str),
    "as-path-set": ("expression", str),
    "tag-set": ("tag-value", str),
}


@report(
    "routing-pol",
    "Routing policies and the sets they match on",
    record=PolicyItem,
    reads=[Read("/routing-policy", DataType.ALL)],
    columns=[
        Column("kind", "kind"),
        Column("name", "name"),
        Column("entry", "entry"),
        Column("match", lambda i: " ".join(flatten(i.match))),
        Column("result", lambda i: i.result),
        Column(
            "action",
            lambda i: " ".join(flatten({k: v for k, v in i.action.items() if k != "policy-result"})),
        ),
    ],
)
def routing_pol(node: NodeState) -> Iterator[PolicyItem]:
    rp = node.tree.get("/routing-policy") or {}
    for kind, (members, show) in _SETS.items():
        for s in as_list(rp.get(kind)):
            if not isinstance(s, dict):
                continue
            entries = as_list(s.get(members)) or [None]
            for entry in entries:
                yield PolicyItem(
                    node=node.name,
                    kind=kind,
                    name=str(s.get("name") or ""),
                    entry="" if entry is None else show(entry),
                )
    for policy in as_list(rp.get("policy")):
        if not isinstance(policy, dict):
            continue
        name = str(policy.get("name") or "")
        for statement in as_list(policy.get("statement")):
            if isinstance(statement, dict):
                yield PolicyItem(
                    node=node.name,
                    kind="policy",
                    name=name,
                    entry=str(statement.get("name") or ""),
                    match=statement.get("match") or {},
                    action=statement.get("action") or {},
                )
        if policy.get("default-action"):
            yield PolicyItem(
                node=node.name, kind="policy", name=name, entry="default", action=policy["default-action"]
            )


# --------------------------------------------------------------------------- #
# pbf
# --------------------------------------------------------------------------- #


class PbfRule(Record):
    """A policy-based forwarding rule, and the subinterfaces its policy is applied on.

    What a lens needs to say where a packet is steered: the prefixes it
    matches on, the instance and next-hops it forwards to. Anything else it
    matches on - protocol, ports, DSCP, ICMP - is listed in :attr:`conditions`,
    which a packet's addresses alone cannot settle.
    """

    key: ClassVar[tuple[str, ...]] = ("ni", "policy", "rule")
    unordered: ClassVar[tuple[str, ...]] = ("interfaces",)

    ni: str
    policy: str
    rule: int
    type: str = ""
    description: str = ""
    #: The subinterfaces of :attr:`ni` the policy is applied on, on ingress.
    interfaces: tuple[str, ...] = ()
    #: ``ipv4``, ``ipv6``, or ``""`` for a rule that matches on neither.
    family: str = ""
    source: str = ""
    destination: str = ""
    #: ``protocol=tcp``, ``destination-port=443``...: what else the rule matches on.
    conditions: tuple[str, ...] = ()
    #: The instance the packet is forwarded in: :attr:`ni` unless the action names another.
    to_ni: str = ""
    next_hop: str = ""
    next_hop_group: str = ""
    #: The next-hop, or the next-hop-group's: the addresses the packet is steered to.
    next_hops: tuple[str, ...] = ()
    down_override: str = ""
    #: TCAM entries programmed for the rule, over every forwarding complex; ``None``: not reported.
    tcam_entries: int | None = None


def _pbf_conditions(match: dict[str, Any]) -> tuple[str, ...]:
    out = []
    for family in ("ipv4", "ipv6"):
        rest = {
            k: v for k, v in (match.get(family) or {}).items() if k not in ("source-ip", "destination-ip")
        }
        out += flatten(rest)
    out += flatten(match.get("transport") or {})
    out += flatten({k: v for k, v in match.items() if k not in ("ipv4", "ipv6", "transport")})
    return tuple(out)


@report(
    "pbf",
    "Policy-based forwarding rules, and where they are applied",
    record=PbfRule,
    reads=[
        Read("/network-instance[name=*]/policy-forwarding", DataType.ALL),
        Read("/network-instance[name=*]/next-hop-groups", DataType.ALL),
    ],
    columns=[
        Column("NI", "ni"),
        Column("policy", "policy"),
        Column("rule", "rule"),
        Column("applied on", "interfaces"),
        Column("source", "source"),
        Column("destination", "destination"),
        Column("and", "conditions"),
        Column("to NI", "to_ni"),
        Column("next-hop", lambda r: r.next_hop or (f"{r.next_hop_group}: {', '.join(r.next_hops)}")),
        Column("tcam", "tcam_entries"),
    ],
    detail_columns=[Column("type", "type"), Column("description", "description")],
)
def pbf(node: NodeState) -> Iterator[PbfRule]:
    groups = {
        (str(m.keys.get("network-instance")), str(m.value.get("name"))): tuple(
            str(nh["ip-address"])
            for nh in as_list(m.value.get("nexthop"))
            if isinstance(nh, dict) and nh.get("ip-address")
        )
        for m in node.tree.select("/network-instance/next-hop-groups/group")
    }
    applied: dict[tuple[str, str], list[str]] = {}
    for m in node.tree.select("/network-instance/policy-forwarding/interface"):
        value = m.value if isinstance(m.value, dict) else {}
        name = value.get("subinterface")
        policy = value.get("apply-forwarding-policy")
        if name and policy:
            applied.setdefault((str(m.keys.get("network-instance")), str(policy)), []).append(str(name))
    for m in node.tree.select("/network-instance/policy-forwarding/policy"):
        ni, policy = str(m.keys.get("network-instance")), m.value
        if not isinstance(policy, dict):
            continue
        name = str(policy.get("policy-id") or "")
        for rule in as_list(policy.get("rule")):
            if not isinstance(rule, dict):
                continue
            match = rule.get("match") or {}
            action = rule.get("action") or {}
            family = next((f for f in ("ipv4", "ipv6") if f in match), "")
            addresses = match.get(family) or {} if family else {}
            to_ni = str(action.get("network-instance") or ni)
            group = str(action.get("next-hop-group") or "")
            next_hop = str(action.get("next-hop") or "")
            tcam = [
                as_int(f.get("tcam-entries"))
                for f in as_list((rule.get("tcam-entries") or {}).get("forwarding-complex"))
                if isinstance(f, dict)
            ]
            yield PbfRule(
                node=node.name,
                ni=ni,
                policy=name,
                rule=as_int(rule.get("sequence-id")) or 0,
                type=str(policy.get("type") or ""),
                description=str(rule.get("description") or ""),
                interfaces=tuple(sorted(applied.get((ni, name), ()))),
                family=family,
                source=str((addresses.get("source-ip") or {}).get("prefix") or ""),
                destination=str((addresses.get("destination-ip") or {}).get("prefix") or ""),
                conditions=_pbf_conditions(match),
                to_ni=to_ni,
                next_hop=next_hop,
                next_hop_group=group,
                next_hops=(next_hop,)
                if next_hop
                else groups.get((to_ni, group), groups.get((ni, group), ())),
                down_override=str(action.get("down-override") or ""),
                tcam_entries=sum(t for t in tcam if t is not None)
                if any(t is not None for t in tcam)
                else None,
            )
